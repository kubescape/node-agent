// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var (
	pairA = PortPair{Listener: 18443, Health: 18444}
	pairB = PortPair{Listener: 18445, Health: 18446}
)

type fixedProber struct{ h *Health }

func (p fixedProber) Probe(context.Context) Health { return *p.h }

type handoffFixture struct {
	p       *handoffProber
	a, b    *Health
	now     time.Time
	sets    []uint16
	drains  []uint16
	setErr  error
	limited bool
	// limitedFor is the standby the last limited call was asked about.
	limitedFor Health
	flips      int
	errs       []error
}

func servingHealth(started, now time.Time) Health {
	return Health{Envoy: true, Processor: true, CertsAnswered: true, CanDecrypt: true, DecryptValidUntil: now.Add(time.Hour), StartedAt: started, PodUID: "uid-" + started.Format(time.RFC3339Nano)}
}

func newHandoffFixture(t *testing.T) *handoffFixture {
	t.Helper()
	f := &handoffFixture{now: time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC), limited: true}
	f.a, f.b = &Health{}, &Health{}
	f.p = &handoffProber{
		h: Handoff{A: pairA, B: pairB, ActiveFile: filepath.Join(t.TempDir(), ActivePortFile)},
		probe: func(p PortPair) Prober {
			if p == pairA {
				return fixedProber{f.a}
			}
			return fixedProber{f.b}
		},
		set: func(port, drain uint16) error {
			if f.setErr != nil {
				return f.setErr
			}
			f.sets, f.drains = append(f.sets, port), append(f.drains, drain)
			return nil
		},
		limited:    func(standby Health) bool { f.limitedFor = standby; return f.limited },
		healthyFor: 10 * time.Second, certMargin: 5 * time.Minute,
		now:    func() time.Time { return f.now },
		report: func(err error) { f.errs = append(f.errs, err) },
		onFlip: func(uint16, uint16, time.Time) { f.flips++ },
		active: pairA.Listener,
	}
	return f
}

func (f *handoffFixture) probe(after time.Duration) Health {
	f.now = f.now.Add(after)
	return f.p.Probe(context.Background())
}

func (f *handoffFixture) activeFile(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(f.p.h.ActiveFile)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func TestHandoffMovesToTheNewerPodOnceHealthyLongEnough(t *testing.T) {
	f := newHandoffFixture(t)
	old := f.now.Add(-time.Hour)
	*f.a = servingHealth(old, f.now)
	if h := f.probe(0); !h.StartedAt.Equal(old) || f.activeFile(t) != "18443" {
		t.Fatalf("before a new pod: health %+v, file %s", h, f.activeFile(t))
	}
	*f.b = servingHealth(f.now, f.now)
	f.probe(0)
	f.probe(10*time.Second - time.Millisecond)
	if len(f.sets) != 0 {
		t.Fatalf("moved before the healthy period: %v", f.sets)
	}
	h := f.probe(time.Millisecond)
	if len(f.sets) != 1 || f.sets[0] != pairB.Listener || f.drains[0] != pairA.Listener || f.flips != 1 {
		t.Fatalf("sets %v, drains %v, flips %d", f.sets, f.drains, f.flips)
	}
	if f.limitedFor.PodUID != f.b.PodUID {
		t.Fatalf("limit checked for pod %q, want the standby %q", f.limitedFor.PodUID, f.b.PodUID)
	}
	if !h.StartedAt.Equal(f.b.StartedAt) || f.activeFile(t) != "18445" {
		t.Fatalf("after the move: health from %s, file %s", h.StartedAt, f.activeFile(t))
	}
	// The old pod is still healthy while it waits to be stopped: the redirect never goes back to it.
	for range 40 {
		f.probe(time.Second)
	}
	if len(f.sets) != 1 {
		t.Fatalf("moved back to the older pod: %v", f.sets)
	}
}

func TestHandoffTakesAnOlderStandbyOnlyWhenTheActivePodIsDown(t *testing.T) {
	f := newHandoffFixture(t)
	*f.b = servingHealth(f.now.Add(-time.Hour), f.now) // older than the active pod
	*f.a = servingHealth(f.now, f.now)
	f.probe(0)
	f.probe(20 * time.Second)
	if len(f.sets) != 0 {
		t.Fatalf("moved to an older pod: %v", f.sets)
	}
	*f.a = Health{} // the active pod is gone
	f.probe(time.Second)
	if len(f.sets) != 1 || f.sets[0] != pairB.Listener {
		t.Fatalf("sets %v", f.sets)
	}
}

// A certificate answer that does not come is not a stopped pod: the gate keeps its last answer, and the redirect
// stays on the newer pod while Envoy and the processor serve.
func TestHandoffKeepsTheActivePodWithoutItsCertificateAnswer(t *testing.T) {
	f := newHandoffFixture(t)
	*f.b = servingHealth(f.now.Add(-time.Hour), f.now) // older than the active pod
	*f.a = servingHealth(f.now, f.now)
	f.probe(0)
	*f.a = Health{Envoy: true, Processor: true} // no certificate answer, so no start time either
	for range 30 {
		f.probe(time.Second)
	}
	if len(f.sets) != 0 {
		t.Fatalf("moved back to the older pod on a missing certificate answer: %v", f.sets)
	}
}

// Certificates the active pod cannot serve with count as down, as for the gate: an older healthy standby takes over.
func TestHandoffLeavesAnActivePodThatCannotDecrypt(t *testing.T) {
	for name, spoil := range map[string]func(h *Health){
		"cannot decrypt":    func(h *Health) { h.CanDecrypt = false },
		"certs expire soon": func(h *Health) { h.DecryptValidUntil = h.DecryptValidUntil.Add(-58 * time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newHandoffFixture(t)
			*f.b = servingHealth(f.now.Add(-time.Hour), f.now)
			*f.a = servingHealth(f.now, f.now)
			spoil(f.a)
			f.probe(0)
			f.probe(10 * time.Second)
			if len(f.sets) != 1 || f.sets[0] != pairB.Listener {
				t.Fatalf("sets %v", f.sets)
			}
		})
	}
}

// An active pod from an image without the handoff answers its certificates without a start time: any standby is newer.
func TestHandoffMovesFromAPodWithoutAStartTime(t *testing.T) {
	f := newHandoffFixture(t)
	*f.a = servingHealth(time.Time{}, f.now)
	*f.b = servingHealth(f.now, f.now)
	f.probe(0)
	f.probe(10 * time.Second)
	if len(f.sets) != 1 || f.sets[0] != pairB.Listener {
		t.Fatalf("sets %v", f.sets)
	}
}

func TestHandoffWaitsForAHealthyStandby(t *testing.T) {
	cases := map[string]func(h *Health){
		"no start time":     func(h *Health) { h.StartedAt = time.Time{} },
		"processor down":    func(h *Health) { h.Processor = false },
		"cannot decrypt":    func(h *Health) { h.CanDecrypt = false },
		"certs expire soon": func(h *Health) { h.DecryptValidUntil = h.DecryptValidUntil.Add(-58 * time.Minute) },
		"no certs answer":   func(h *Health) { h.CertsAnswered = false },
		"timed out":         func(h *Health) { h.TimedOut = true },
	}
	for name, spoil := range cases {
		t.Run(name, func(t *testing.T) {
			f := newHandoffFixture(t)
			*f.a = servingHealth(f.now.Add(-time.Hour), f.now)
			*f.b = servingHealth(f.now, f.now)
			spoil(f.b)
			for range 30 {
				f.probe(time.Second)
			}
			if len(f.sets) != 0 {
				t.Fatalf("moved to an unhealthy pod: %v", f.sets)
			}
		})
	}
}

func TestHandoffRestartsTheHealthyPeriodForANewStandbyPod(t *testing.T) {
	f := newHandoffFixture(t)
	*f.a = servingHealth(f.now.Add(-time.Hour), f.now)
	*f.b = servingHealth(f.now, f.now)
	f.probe(0)
	f.probe(8 * time.Second)
	*f.b = servingHealth(f.now, f.now) // another pod on the same pair
	f.probe(4 * time.Second)
	if len(f.sets) != 0 {
		t.Fatalf("the healthy period carried over to another pod: %v", f.sets)
	}
	f.probe(10 * time.Second)
	if len(f.sets) != 1 {
		t.Fatalf("sets %v", f.sets)
	}
}

func TestHandoffWaitsForTheGatewayPodsLimit(t *testing.T) {
	f := newHandoffFixture(t)
	f.limited = false
	*f.a = servingHealth(f.now.Add(-time.Hour), f.now)
	*f.b = servingHealth(f.now, f.now)
	f.probe(0)
	f.probe(30 * time.Second)
	if len(f.sets) != 0 {
		t.Fatalf("moved to an unlimited pod: %v", f.sets)
	}
	f.limited = true
	f.probe(time.Second)
	if len(f.sets) != 1 {
		t.Fatalf("sets %v", f.sets)
	}
}

func TestHandoffFailedMoveKeepsTheActivePod(t *testing.T) {
	f := newHandoffFixture(t)
	*f.a = servingHealth(f.now.Add(-time.Hour), f.now)
	*f.b = servingHealth(f.now, f.now)
	f.setErr = errors.New("map write failed")
	f.probe(0)
	h := f.probe(10 * time.Second)
	if !h.StartedAt.Equal(f.a.StartedAt) || f.p.active != pairA.Listener || f.activeFile(t) != "18443" || len(f.errs) == 0 || f.flips != 0 {
		t.Fatalf("health from %s, active %d, file %s, errs %v", h.StartedAt, f.p.active, f.activeFile(t), f.errs)
	}
	f.setErr = nil
	f.probe(time.Second)
	if f.p.active != pairB.Listener || f.activeFile(t) != "18445" {
		t.Fatalf("retry: active %d, file %s", f.p.active, f.activeFile(t))
	}
}

func TestHandoffRewritesTheActiveFileAfterAFailedWrite(t *testing.T) {
	f := newHandoffFixture(t)
	dir := filepath.Dir(f.p.h.ActiveFile)
	f.p.h.ActiveFile = filepath.Join(dir, "missing", ActivePortFile)
	f.probe(0)
	if len(f.errs) == 0 {
		t.Fatal("a failed write is not reported")
	}
	if err := os.Mkdir(filepath.Join(dir, "missing"), 0o755); err != nil {
		t.Fatal(err)
	}
	f.probe(time.Second)
	if got := f.activeFile(t); got != "18443" {
		t.Fatalf("file %q", got)
	}
	// A file changed or removed by someone else is written again on the next round.
	if err := os.WriteFile(f.p.h.ActiveFile, []byte("18445\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.probe(time.Second)
	if got := f.activeFile(t); got != "18443" {
		t.Fatalf("after a change: file %q", got)
	}
	if err := RemoveActivePort(f.p.h.ActiveFile); err != nil {
		t.Fatal(err)
	}
	f.probe(time.Second)
	if got := f.activeFile(t); got != "18443" {
		t.Fatalf("after a removal: file %q", got)
	}
	if err := RemoveActivePort(f.p.h.ActiveFile); err != nil {
		t.Fatal(err)
	}
	if err := RemoveActivePort(f.p.h.ActiveFile); err != nil {
		t.Fatalf("removing twice: %v", err)
	}
}

func TestHandoffEnabled(t *testing.T) {
	ok := Handoff{A: pairA, B: pairB, ActiveFile: "/run/x/active-port"}
	if !ok.Enabled() {
		t.Fatal("complete handoff is off")
	}
	for name, h := range map[string]Handoff{
		"zero":         {},
		"no file":      {A: pairA, B: pairB},
		"shared port":  {A: pairA, B: PortPair{Listener: 18443, Health: 18446}, ActiveFile: "/x"},
		"missing port": {A: pairA, B: PortPair{Listener: 18445}, ActiveFile: "/x"},
	} {
		if h.Enabled() {
			t.Errorf("%s: enabled", name)
		}
	}
}
