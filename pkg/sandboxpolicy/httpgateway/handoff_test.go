// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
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
	healths []uint16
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
		set: func(port, health, drain uint16) error {
			if f.setErr != nil {
				return f.setErr
			}
			f.sets, f.drains, f.healths = append(f.sets, port), append(f.drains, drain), append(f.healths, health)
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
	if len(f.sets) != 1 || f.sets[0] != pairB.Listener || f.drains[0] != pairA.Listener || f.healths[0] != pairB.Health || f.flips != 1 {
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

// A standby whose sockets are not the pod it claims (a host-network process on the free pair) is refused and reported
// once; the same answers without the check move the redirect.
func TestHandoffRefusesAStandbyNotBoundToItsPod(t *testing.T) {
	for _, checked := range []bool{true, false} {
		t.Run(fmt.Sprintf("checked %v", checked), func(t *testing.T) {
			f := newHandoffFixture(t)
			var asked []string
			if checked {
				f.p.owns = func(_ context.Context, p PortPair, uid string) error {
					asked = append(asked, fmt.Sprintf("%d/%d %s", p.Listener, p.Health, uid))
					return errors.New("a socket listening on port 18445 belongs to cgroup 7, outside the gateway pods")
				}
			}
			*f.a = servingHealth(f.now.Add(-time.Hour), f.now)
			*f.b = servingHealth(f.now, f.now)
			f.probe(0)
			for range 30 {
				f.probe(time.Second)
			}
			if !checked {
				if len(f.sets) != 1 {
					t.Fatalf("without the check: sets %v, want one move", f.sets)
				}
				return
			}
			n := 0
			for _, err := range f.errs {
				if strings.Contains(err.Error(), "outside the gateway pods") {
					n++
				}
			}
			if len(f.sets) != 0 || n != 1 {
				t.Fatalf("sets %v, %d reports; want no move and one report", f.sets, n)
			}
			if want := "18445/18446 " + f.b.PodUID; len(asked) == 0 || asked[0] != want {
				t.Fatalf("asked %v, want %s", asked, want)
			}
			// The active pod down: every healthy round reaches the check, and the same claimed UID with a new start
			// time each round is still one report.
			*f.a = Health{}
			uid := f.b.PodUID
			for i := range 5 {
				*f.b = servingHealth(f.now.Add(time.Duration(i+1)*time.Second), f.now)
				f.b.PodUID = uid
				f.probe(time.Second)
			}
			n = 0
			for _, err := range f.errs {
				if strings.Contains(err.Error(), "outside the gateway pods") {
					n++
				}
			}
			if len(f.sets) != 0 || n != 1 {
				t.Fatalf("active pod down: sets %v, %d reports; want no move and one report", f.sets, n)
			}
		})
	}
}

// A first check that runs past the round's deadline is reported, and the lasting reason that follows it for the same
// claimed UID is reported too, once.
func TestHandoffReportsTheReasonAfterATimedOutCheck(t *testing.T) {
	f := newHandoffFixture(t)
	checks := 0
	f.p.owns = func(context.Context, PortPair, string) error {
		if checks++; checks == 1 {
			return fmt.Errorf("httpgateway: socket diagnostics: %w", context.DeadlineExceeded)
		}
		return errors.New("a socket listening on port 18445 belongs to cgroup 7, outside the gateway pods")
	}
	*f.a = servingHealth(f.now.Add(-time.Hour), f.now)
	*f.b = servingHealth(f.now, f.now)
	f.probe(0)
	for range 30 {
		f.probe(time.Second)
	}
	var timedOut, outside int
	for _, err := range f.errs {
		timedOut += btoi(errors.Is(err, context.DeadlineExceeded))
		outside += btoi(strings.Contains(err.Error(), "outside the gateway pods"))
	}
	if len(f.sets) != 0 || checks < 3 || timedOut != 1 || outside != 1 {
		t.Fatalf("sets %v, %d checks, %d timed-out and %d outside reports; want no move, one of each", f.sets, checks, timedOut, outside)
	}
}

// Reasons that alternate for the same claimed UID (a timed-out check, a foreign socket, ...) are each reported once,
// and reasons that vary each round stop being reported once maxRefusalReasons are.
func TestHandoffReportsEachRefusalReasonOnce(t *testing.T) {
	for _, c := range []struct {
		name string
		why  func(check int) error
		want int
	}{
		{"alternating", func(check int) error {
			if check%2 == 1 {
				return fmt.Errorf("httpgateway: socket diagnostics: %w", context.DeadlineExceeded)
			}
			return errors.New("a socket listening on port 18445 belongs to cgroup 7, outside the gateway pods")
		}, 2},
		{"varying", func(check int) error {
			return fmt.Errorf("a socket listening on port 18445 belongs to cgroup %d, outside the gateway pods", check)
		}, maxRefusalReasons},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newHandoffFixture(t)
			checks := 0
			f.p.owns = func(context.Context, PortPair, string) error { checks++; return c.why(checks) }
			*f.a = servingHealth(f.now.Add(-time.Hour), f.now)
			*f.b = servingHealth(f.now, f.now)
			f.probe(0)
			for range 30 {
				f.probe(time.Second)
			}
			var timedOut, outside int
			for _, err := range f.errs {
				timedOut += btoi(errors.Is(err, context.DeadlineExceeded))
				outside += btoi(strings.Contains(err.Error(), "outside the gateway pods"))
			}
			if c.name == "alternating" && (timedOut != 1 || outside != 1) {
				t.Fatalf("%d checks, %d timed-out and %d outside reports; want one of each", checks, timedOut, outside)
			}
			if len(f.sets) != 0 || checks <= c.want || timedOut+outside != c.want {
				t.Fatalf("sets %v, %d checks, %d reports; want no move and %d reports", f.sets, checks, timedOut+outside, c.want)
			}
		})
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestCheckListeners(t *testing.T) {
	pod, gateways := map[uint64]bool{10: true, 11: true}, map[uint64]bool{20: true}
	ports := []uint16{18445, 18446}
	for _, c := range []struct {
		name string
		all  []listener
		err  string
	}{
		{"the pod's", []listener{{18445, 10}, {18446, 11}, {80, 99}}, ""},
		{"shared with another gateway pod", []listener{{18445, 10}, {18445, 20}, {18446, 11}}, ""},
		{"nothing on the health port", []listener{{18445, 10}}, "no socket of the pod listens on port 18446"},
		{"only another gateway pod", []listener{{18445, 20}, {18446, 11}}, "no socket of the pod listens on port 18445"},
		{"another cgroup", []listener{{18445, 99}, {18446, 11}}, "outside the gateway pods"},
		{"another cgroup beside the pod's", []listener{{18445, 10}, {18445, 99}, {18446, 11}}, "outside the gateway pods"},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := checkListeners(c.all, ports, pod, gateways)
			if (c.err == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.err)) {
				t.Fatalf("err %v, want %q", err, c.err)
			}
		})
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

// The certificate endpoint goes silent while Envoy and the processor answer: as for the gate, the last answer stands,
// so the redirect stays until that answer's validity is inside the margin, then moves to a healthy older standby.
func TestHandoffCertificateSilenceUsesTheLastAnswer(t *testing.T) {
	f := newHandoffFixture(t)
	*f.b = servingHealth(f.now.Add(-time.Hour), f.now) // older than the active pod
	*f.a = servingHealth(f.now, f.now)
	f.a.DecryptValidUntil = f.now.Add(6 * time.Minute)
	f.probe(0)
	*f.a = Health{Envoy: true, Processor: true} // the certificate endpoint is silent from here on
	f.probe(30 * time.Second)
	f.probe(29 * time.Second) // 59 s: the last answer is still valid for more than the 5 min margin
	if len(f.sets) != 0 {
		t.Fatalf("moved on silence alone: %v", f.sets)
	}
	f.probe(2 * time.Second) // 61 s: inside the margin, the gate counts the pod unhealthy
	if len(f.sets) != 1 || f.sets[0] != pairB.Listener {
		t.Fatalf("stayed on a pod whose last certificate answer is inside the margin: %v", f.sets)
	}
	// After the move the new pod's own answers count, not the old pod's.
	if !f.p.haveCerts || !f.p.certs.StartedAt.Equal(f.b.StartedAt) {
		t.Fatalf("certificate state not reset on the move: %+v", f.p.certs)
	}
}

// returningFixture is a start with the handoff off while the redirect used pair B.
func returningFixture(t *testing.T) *handoffFixture {
	f := newHandoffFixture(t)
	f.p.returning, f.p.active = true, pairB.Listener
	return f
}

// Rollback, the gateway first: only pair B's pod serves when node-agent starts with the handoff off. The redirect
// stays on B, then moves to A once A's pod (which reports no start time) is healthy and limited, and never back.
func TestHandoffReturnWaitsForPairA(t *testing.T) {
	f := returningFixture(t)
	*f.b = servingHealth(f.now, f.now)
	if f.probe(0); f.activeFile(t) != "18445" {
		t.Fatalf("file %s, want B while it serves", f.activeFile(t))
	}
	for range 20 {
		f.probe(time.Second)
	}
	if len(f.sets) != 0 {
		t.Fatalf("moved to an empty pair A: %v", f.sets)
	}
	*f.a = servingHealth(time.Time{}, f.now) // the shared-port gateway: no start time
	f.limited = false
	f.probe(0)
	f.probe(20 * time.Second)
	if len(f.sets) != 0 {
		t.Fatalf("moved to an unlimited pod: %v", f.sets)
	}
	f.limited = true
	f.probe(time.Second)
	if len(f.sets) != 1 || f.sets[0] != pairA.Listener || f.drains[0] != pairB.Listener || f.activeFile(t) != "18443" {
		t.Fatalf("sets %v drains %v file %s", f.sets, f.drains, f.activeFile(t))
	}
	*f.b = servingHealth(f.now.Add(time.Hour), f.now) // even a newer pod on B
	for range 30 {
		f.probe(time.Second)
	}
	if len(f.sets) != 1 {
		t.Fatalf("moved away from A while returning: %v", f.sets)
	}
}

// Rollback, node-agent first: A's pod already serves when node-agent starts with the handoff off; the redirect moves
// to it after the healthy period, though B still serves too.
func TestHandoffReturnWithPairAAlreadyServing(t *testing.T) {
	f := returningFixture(t)
	*f.b = servingHealth(f.now, f.now)
	*f.a = servingHealth(time.Time{}, f.now)
	f.probe(0)
	f.probe(10*time.Second - time.Millisecond)
	if len(f.sets) != 0 {
		t.Fatalf("moved before the healthy period: %v", f.sets)
	}
	f.probe(time.Millisecond)
	if len(f.sets) != 1 || f.sets[0] != pairA.Listener {
		t.Fatalf("sets %v", f.sets)
	}
}

// The active port is read only from a small regular file, without blocking: a FIFO, a link, a directory or a large
// file is an error, and the round goes on (the file is written again).
func TestReadActivePortRefusesOddFiles(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]func(path string) error{
		"fifo":      func(p string) error { return syscall.Mkfifo(p, 0o644) },
		"symlink":   func(p string) error { return os.Symlink(filepath.Join(dir, "elsewhere"), p) },
		"directory": func(p string) error { return os.Mkdir(p, 0o755) },
		"large":     func(p string) error { return os.WriteFile(p, []byte(strings.Repeat("1", 4096)), 0o644) },
		"garbage":   func(p string) error { return os.WriteFile(p, []byte("x\n"), 0o644) },
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(dir, name)
			if err := mk(p); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { _, err := readActivePort(p); done <- err }()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("no error")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("blocked")
			}
		})
	}
	ok := filepath.Join(dir, "ok")
	if err := os.WriteFile(ok, []byte("18445\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if port, err := readActivePort(ok); err != nil || port != 18445 {
		t.Fatalf("port %d, %v", port, err)
	}
}

// A FIFO at the active port's name does not stall the probe round, which then writes the file again.
func TestHandoffProbeDoesNotBlockOnAFIFO(t *testing.T) {
	f := newHandoffFixture(t)
	*f.a = servingHealth(f.now, f.now)
	if err := syscall.Mkfifo(f.p.h.ActiveFile, 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { f.probe(0); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the probe round blocked on a FIFO")
	}
	if got := f.activeFile(t); got != "18443" {
		t.Fatalf("file %q", got)
	}
}

// Only a regular file is removed: a socket at the name (a lookup socket) is left alone.
func TestRemoveActivePortLeavesASocket(t *testing.T) {
	p := filepath.Join(shortTempDirFor(t), ActivePortFile)
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	if err := RemoveActivePort(p); err == nil {
		t.Fatal("removing a socket did not report")
	}
	if _, err := os.Lstat(p); err != nil {
		t.Fatalf("socket removed: %v", err)
	}
}

// shortTempDirFor is a directory whose path fits a unix socket name.
func shortTempDirFor(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "ap")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

// The active pod is replaced on its pair by one that gives no certificate answer: the start time kept from the pod
// before is not the new pod's, so an older standby does not take the redirect.
func TestHandoffKeepsAReplacedActivePodWithoutItsAnswer(t *testing.T) {
	for name, missed := range map[string]func(h *Health){
		"no certificate answer": func(h *Health) { *h = Health{Processor: true} },
		// The three requests run apart: Envoy is down while the node controller still answers.
		"certificates answer": func(h *Health) { h.Envoy = false },
	} {
		t.Run(name, func(t *testing.T) {
			f := newHandoffFixture(t)
			start := f.now
			t1 := f.now.Add(-2 * time.Hour)
			*f.a = servingHealth(t1, f.now)
			f.a.DecryptValidUntil = f.now.Add(6 * time.Minute)   // the last certificate answer: six minutes left
			older := servingHealth(f.now.Add(-time.Hour), f.now) // newer than the first pod, older than its replacement
			f.probe(0)
			// The first pod goes (a round with Envoy down), while B is unavailable, so nothing moves.
			missed(f.a)
			f.probe(time.Second)
			*f.a, *f.b = Health{Envoy: true, Processor: true}, older // the replacement answers no certificates
			for f.now.Sub(start) < 59*time.Second {
				f.probe(time.Second)
			}
			if len(f.sets) != 0 {
				t.Fatalf("moved to an older standby on the start time of the pod before: %v", f.sets)
			}
			// The kept validity crosses the margin, as the gate sees it: the older healthy standby takes over.
			for f.now.Sub(start) < 62*time.Second {
				f.probe(time.Second)
			}
			if len(f.sets) != 1 || f.sets[0] != pairB.Listener {
				t.Fatalf("stayed on a pod whose last certificate answer is inside the margin: %v", f.sets)
			}
		})
	}
}

// The active pod answered its certificates once, then its node controller hangs while Envoy and the processor answer:
// a newer healthy standby still gets the redirect after its healthy period, on the kept start time.
func TestHandoffMovesForwardWhileTheActiveCertificatesAreSilent(t *testing.T) {
	f := newHandoffFixture(t)
	*f.a = servingHealth(f.now.Add(-time.Hour), f.now)
	f.probe(0)
	*f.a = Health{Envoy: true, Processor: true}
	*f.b = servingHealth(f.now, f.now)
	f.probe(time.Second)
	f.probe(10 * time.Second)
	if len(f.sets) != 1 || f.sets[0] != pairB.Listener {
		t.Fatalf("a newer standby waited for the silent active pod: %v", f.sets)
	}
}

// With the active pod down, a healthy limited standby gets the redirect on its first healthy round: the gate waits its
// own healthy period after the move.
func TestHandoffMovesAtOnceFromADownPod(t *testing.T) {
	f := newHandoffFixture(t)
	*f.a = servingHealth(f.now.Add(-time.Hour), f.now)
	f.probe(0)
	*f.a = Health{} // the active pod is gone
	*f.b = servingHealth(f.now, f.now)
	f.probe(time.Second)
	if len(f.sets) != 1 || f.sets[0] != pairB.Listener {
		t.Fatalf("waited a healthy period with the active pod down: %v", f.sets)
	}
}

// A process on the free pair that answers with the active pod's own UID is not another gateway pod.
func TestHandoffRefusesAStandbyWithTheActiveUID(t *testing.T) {
	f := newHandoffFixture(t)
	*f.a = servingHealth(f.now.Add(-time.Hour), f.now)
	*f.b = servingHealth(f.now, f.now)
	f.b.PodUID = f.a.PodUID
	f.probe(0)
	for range 20 {
		f.probe(time.Second)
	}
	if len(f.sets) != 0 {
		t.Fatalf("moved to a standby that answers with the active pod's UID: %v", f.sets)
	}
}

// A healthy standby whose limit cannot be confirmed (no UID, or none a refresh lists) is reported once, and waits.
func TestHandoffReportsAnUnconfirmedStandbyOnce(t *testing.T) {
	f := newHandoffFixture(t)
	f.limited = false
	*f.a = servingHealth(f.now.Add(-time.Hour), f.now)
	*f.b = servingHealth(f.now, f.now)
	f.b.PodUID = ""
	f.probe(0)
	for range 30 {
		f.probe(time.Second)
	}
	n := 0
	for _, err := range f.errs {
		if strings.Contains(err.Error(), "outbound limit is not confirmed") {
			n++
		}
	}
	if n != 1 || len(f.sets) != 0 {
		t.Fatalf("%d reports, sets %v; want one report and no move", n, f.sets)
	}
}

// While the active port's directory fails its check nothing is written and the redirect does not move; once the check
// passes again, both resume.
func TestHandoffWaitsForACheckedDirectory(t *testing.T) {
	f := newHandoffFixture(t)
	*f.a = servingHealth(f.now.Add(-time.Hour), f.now)
	*f.b = servingHealth(f.now, f.now)
	bad := true
	f.p.noPublish = true
	f.p.recheck = func() error {
		if bad {
			return errors.New("unsafe")
		}
		return nil
	}
	f.probe(0)
	f.probe(20 * time.Second)
	if _, err := os.Lstat(f.p.h.ActiveFile); !os.IsNotExist(err) || len(f.sets) != 0 {
		t.Fatalf("file %v, sets %v: want nothing written and no move", err, f.sets)
	}
	bad = false
	f.probe(time.Second)
	if len(f.sets) != 1 || f.activeFile(t) != "18445" {
		t.Fatalf("after the check passed: sets %v, file %s", f.sets, f.activeFile(t))
	}
}

// A return: A's pod is replaced by another (no start time, a new UID) shortly before the healthy period ends. The new
// pod waits its own healthy period.
func TestHandoffReturnRestartsTheHealthyPeriodForANewUID(t *testing.T) {
	f := returningFixture(t)
	*f.b = servingHealth(f.now, f.now)
	*f.a = servingHealth(time.Time{}, f.now)
	f.a.PodUID = "a1"
	f.probe(0)
	f.probe(8 * time.Second)
	f.a.PodUID = "a2" // A1 replaced by A2
	f.probe(time.Second)
	f.probe(2 * time.Second) // 11 s after A1 turned healthy, 3 s after A2 did
	if len(f.sets) != 0 {
		t.Fatalf("A2 got the redirect on A1's healthy period: %v", f.sets)
	}
	f.probe(8 * time.Second)
	if len(f.sets) != 1 || f.sets[0] != pairA.Listener {
		t.Fatalf("sets %v", f.sets)
	}
}

// A directory that failed its check gets no active port; a written one is 0644.
func TestHandoffPublishOnlyToACheckedDirectory(t *testing.T) {
	f := newHandoffFixture(t)
	*f.a = servingHealth(f.now, f.now)
	f.p.noPublish = true
	f.probe(0)
	if _, err := os.Lstat(f.p.h.ActiveFile); !os.IsNotExist(err) {
		t.Fatalf("active port written to an unchecked directory: %v", err)
	}
	f.p.noPublish = false
	f.probe(time.Second)
	fi, err := os.Stat(f.p.h.ActiveFile)
	if err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("active port %v, %v; want mode 0644", fi, err)
	}
}

// Right after a move the old pod is still healthy: one slow round from the new pod (a timeout) does not send the
// redirect back, while a refusal does at once.
func TestHandoffTimeoutDoesNotMaskABadCertificate(t *testing.T) {
	for name, c := range map[string]struct {
		canDecrypt bool
		validFor   time.Duration
		move       bool
	}{
		"timeout alone keeps the wait": {true, time.Hour, false},
		"cannot decrypt moves":         {false, time.Hour, true},
		"validity inside the margin":   {true, time.Minute, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newHandoffFixture(t)
			*f.a = servingHealth(f.now.Add(-time.Hour), f.now)
			f.probe(0)
			a := servingHealth(f.a.StartedAt, f.now)
			a.Envoy, a.TimedOut, a.CanDecrypt, a.DecryptValidUntil = false, true, c.canDecrypt, f.now.Add(c.validFor)
			*f.a = a
			*f.b = servingHealth(f.now, f.now)
			f.probe(time.Second)
			if moved := len(f.sets) == 1 && f.sets[0] == pairB.Listener; moved != c.move {
				t.Fatalf("moved %v, want %v: %v", moved, c.move, f.sets)
			}
		})
	}
}

func TestHandoffWaitsOnATimeoutButNotOnARefusal(t *testing.T) {
	f := newHandoffFixture(t)
	*f.a = servingHealth(f.now.Add(-time.Hour), f.now)
	*f.b = servingHealth(f.now, f.now)
	f.probe(0)
	f.probe(10 * time.Second)
	if len(f.sets) != 1 || f.sets[0] != pairB.Listener {
		t.Fatalf("no move to the new pod: %v", f.sets)
	}
	slow := servingHealth(f.b.StartedAt, f.now)
	slow.Envoy, slow.TimedOut = false, true
	*f.b = slow
	f.probe(time.Second)
	if len(f.sets) != 1 {
		t.Fatalf("one slow answer sent the redirect back: %v", f.sets)
	}
	refused := servingHealth(f.b.StartedAt, f.now)
	refused.Envoy = false
	*f.b = refused
	f.probe(time.Second)
	if len(f.sets) != 2 || f.sets[1] != pairA.Listener {
		t.Fatalf("a refusing pod kept the redirect: %v", f.sets)
	}
}

// A terminating gateway pod still limited may share the pair's ports (the shared-port upgrade); the pod itself is not
// its own peer.
func TestGatewayPeers(t *testing.T) {
	got := gatewayPeers(map[string]string{"uid-a": "pods/a", "uid-b": "pods/b"}, []string{"pods/old", "pods/a"}, "pods/a")
	slices.Sort(got)
	if want := []string{"pods/b", "pods/old"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// The ownership check gets the round's context, so the round's deadline bounds it.
func TestHandoffOwnershipCheckGetsTheRoundDeadline(t *testing.T) {
	f := newHandoffFixture(t)
	var deadlines []time.Time
	f.p.owns = func(ctx context.Context, _ PortPair, _ string) error {
		d, _ := ctx.Deadline()
		deadlines = append(deadlines, d)
		return errors.New("refused")
	}
	*f.a = servingHealth(f.now.Add(-time.Hour), f.now)
	*f.b = servingHealth(f.now, f.now)
	f.probe(0)
	f.now = f.now.Add(30 * time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	want, _ := ctx.Deadline()
	f.p.Probe(ctx)
	if len(deadlines) == 0 || !deadlines[len(deadlines)-1].Equal(want) {
		t.Fatalf("deadlines %v, want %v", deadlines, want)
	}
}

// hangProber answers only when the context ends, like an endpoint that accepts and never responds.
type hangProber struct{}

func (hangProber) Probe(ctx context.Context) Health {
	<-ctx.Done()
	return Health{TimedOut: true}
}

// A hanging active endpoint leaves the ownership check a live context, so a healthy standby still takes over.
func TestHandoffOwnershipKeepsTimeWhenTheActivePodHangs(t *testing.T) {
	f := newHandoffFixture(t)
	*f.b = servingHealth(f.now, f.now)
	f.p.probe = func(p PortPair) Prober {
		if p == pairA {
			return hangProber{}
		}
		return fixedProber{f.b}
	}
	var ownErrs []error
	f.p.owns = func(ctx context.Context, _ PortPair, _ string) error {
		ownErrs = append(ownErrs, ctx.Err())
		return ctx.Err()
	}
	for i := 0; i < 4 && len(f.sets) == 0; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		f.p.Probe(ctx)
		cancel()
		f.now = f.now.Add(f.p.healthyFor)
	}
	if len(f.sets) != 1 || f.sets[0] != pairB.Listener {
		t.Fatalf("moves %v, want one to %d; ownership context errors %v", f.sets, pairB.Listener, ownErrs)
	}
	for _, err := range ownErrs {
		if err != nil {
			t.Fatalf("the ownership check got an ended context: %v", ownErrs)
		}
	}
}

func TestProbeContextLeavesTimeForOwnership(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	round, _ := ctx.Deadline()
	pctx, pcancel := probeContext(ctx)
	defer pcancel()
	d, ok := pctx.Deadline()
	if !ok || !d.Before(round.Add(-300*time.Millisecond)) {
		t.Fatalf("probe deadline %v, round deadline %v: want the probes to end well before the round", d, round)
	}
	nctx, ncancel := probeContext(context.Background())
	defer ncancel()
	if _, ok := nctx.Deadline(); ok {
		t.Fatal("a round with no deadline gave the probes one")
	}
}

// deadlineProber records the deadline its context carries; each prober has its own slot (they run concurrently).
type deadlineProber struct {
	h    *Health
	seen *time.Time
}

func (p deadlineProber) Probe(ctx context.Context) Health {
	*p.seen, _ = ctx.Deadline()
	return *p.h
}

// Without a possible ownership check the probes keep the whole round: no owns hook, or a finished return to A.
func TestHandoffProbesKeepTheRoundWhenOwnershipCannotRun(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(f *handoffFixture)
	}{
		{"no owns hook", func(f *handoffFixture) { f.p.owns = nil }},
		{"return to A done", func(f *handoffFixture) {
			f.p.owns = func(context.Context, PortPair, string) error { return nil }
			f.p.returning, f.p.active = true, pairA.Listener
		}},
		{"directory not checked", func(f *handoffFixture) {
			f.p.owns = func(context.Context, PortPair, string) error { return nil }
			f.p.noPublish, f.p.standbySince = true, f.now
		}},
		{"no healthy standby yet", func(f *handoffFixture) {
			f.p.owns = func(context.Context, PortPair, string) error { return nil }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newHandoffFixture(t)
			*f.a = servingHealth(f.now.Add(-time.Hour), f.now)
			*f.b = servingHealth(f.now, f.now)
			var seen [2]time.Time
			f.p.probe = func(p PortPair) Prober {
				if p == pairA {
					return deadlineProber{f.a, &seen[0]}
				}
				return deadlineProber{f.b, &seen[1]}
			}
			tc.set(f)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			want, _ := ctx.Deadline()
			f.p.Probe(ctx)
			if !seen[0].Equal(want) || !seen[1].Equal(want) {
				t.Fatalf("probe deadlines %v, want both %v", seen, want)
			}
		})
	}
}
