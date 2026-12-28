// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// gateFixture is a gate over in-memory maps with a clock the test moves.
type gateFixture struct {
	t     *testing.T
	maps  *fakeMaps
	gate  *HealthGate
	clock time.Time
	pods  []PodState
	// kills are the pod UIDs the killer was called for; killErr is what it
	// returns; atKill is the gate state Status reported during each call.
	kills   []string
	killErr error
	atKill  []Gate
	onKill  func()
}

func (f *gateFixture) Kill(_ context.Context, pod PodState) (KillResult, error) {
	f.kills = append(f.kills, pod.Pod.UID)
	if f.onKill != nil {
		f.onKill()
	}
	// Status takes the gate's lock, which Observe holds: read the map instead.
	// It must still say the window is open while the kill runs.
	for _, b := range f.maps.bindings {
		if b.ID == pod.BindingID {
			f.atKill = append(f.atKill, b.Gate)
			break
		}
	}
	return KillResult{}, f.killErr
}

// newGateFixture has one allow pod (binding 1, cgroups 100 and 101) and one
// deny pod (binding 2, cgroup 200).
func newGateFixture(t *testing.T) *gateFixture {
	f := &gateFixture{t: t, maps: newFakeMaps(), clock: now}
	f.maps.bindings[100] = Binding{ID: 1}
	f.maps.bindings[101] = Binding{ID: 1}
	f.maps.bindings[200] = Binding{ID: 2, Posture: PostureDeny}
	f.pods = []PodState{
		{Pod: Pod{UID: "allow", Namespace: "ns", Name: "allow"}, Decision: Decision{Bound: true}, BindingID: 1},
		{Pod: Pod{UID: "deny", Namespace: "ns", Name: "deny"}, Decision: Decision{Bound: true, Posture: PostureDeny}, BindingID: 2},
	}
	f.gate = NewHealthGate(DefaultGateConfig(), f.maps, f, func() []PodState { return f.pods }, func() time.Time { return f.clock })
	return f
}

func (f *gateFixture) healthy() Health {
	return Health{Envoy: true, Processor: true, CertsAnswered: true, CanDecrypt: true, DecryptValidUntil: f.clock.Add(30 * time.Minute), RootFingerprint: rootA}
}

// step moves the clock and feeds one round.
func (f *gateFixture) step(d time.Duration, h Health) {
	f.t.Helper()
	f.clock = f.clock.Add(d)
	if err := f.gate.Observe(context.Background(), h); err != nil {
		f.t.Fatalf("observe: %v", err)
	}
}

func (f *gateFixture) gates() [3]Gate {
	return [3]Gate{f.maps.bindings[100].Gate, f.maps.bindings[101].Gate, f.maps.bindings[200].Gate}
}

func (f *gateFixture) want(what string, state Gate, gates [3]Gate) {
	f.t.Helper()
	if got := f.gate.Status().State; got != state {
		f.t.Errorf("%s: state %d, want %d", what, got, state)
	}
	if got := f.gates(); got != gates {
		f.t.Errorf("%s: gate values %v, want %v (allow, allow, deny)", what, got, gates)
	}
}

const tick = 500 * time.Millisecond

func TestGateOpensOnFirstFailureAndPerPosture(t *testing.T) {
	for name, fail := range map[string]func(*Health){
		"envoy":         func(h *Health) { h.Envoy = false },
		"processor":     func(h *Health) { h.Processor = false },
		"cannotDecrypt": func(h *Health) { h.CanDecrypt = false },
		"unlimited":     func(h *Health) { h.ProxyUnlimited = true },
	} {
		f := newGateFixture(t)
		f.step(0, f.healthy())
		f.want(name+": healthy", GateRedirecting, [3]Gate{0, 0, 0})
		h := f.healthy()
		fail(&h)
		f.step(tick, h)
		// The allow pod goes direct; the deny pod keeps redirecting.
		f.want(name+": first failed round", GateFailingOpen, [3]Gate{1, 1, 0})
		if st := f.gate.Status(); !st.Unhealthy || st.NodeControllerDegraded {
			t.Errorf("%s: status %+v, want unhealthy and not degraded", name, st)
		}
		if len(f.kills) != 0 {
			t.Errorf("%s: kills %v while opening", name, f.kills)
		}
	}
}

// A certificate probe that stops answering opens nothing by itself; the gate
// opens when the last known expiry comes within the margin, and not before.
func TestGateCertificateSignal(t *testing.T) {
	f := newGateFixture(t)
	h := f.healthy() // valid for 30 more minutes
	f.step(0, h)
	silent := Health{Envoy: true, Processor: true}
	f.step(tick, silent)
	f.want("certs stopped answering", GateRedirecting, [3]Gate{0, 0, 0})
	st := f.gate.Status()
	if !st.NodeControllerDegraded || st.Unhealthy || st.RootFingerprint != rootA || !st.DecryptValidUntil.Equal(h.DecryptValidUntil) {
		t.Errorf("status %+v: want degraded, not unhealthy, the last answer kept", st)
	}
	// 24 minutes 59 seconds after the answer: 5 minutes 1 second left.
	f.step(24*time.Minute+59*time.Second-tick, silent)
	f.want("one second before the margin", GateRedirecting, [3]Gate{0, 0, 0})
	f.step(2*time.Second, silent)
	f.want("inside the margin", GateFailingOpen, [3]Gate{1, 1, 0})

	// The node controller comes back with renewed certificates.
	f.step(tick, f.healthy())
	f.want("renewed, not yet healthy for long enough", GateFailingOpen, [3]Gate{1, 1, 0})
	f.step(10*time.Second, f.healthy())
	f.want("recovered", GateRedirecting, [3]Gate{0, 0, 0})
	if f.gate.Status().NodeControllerDegraded {
		t.Error("still degraded after the node controller answered")
	}

	// Before any answer there is no certificate signal at all.
	fresh := newGateFixture(t)
	fresh.step(0, silent)
	fresh.want("no answer ever", GateRedirecting, [3]Gate{0, 0, 0})
	if !fresh.gate.Status().NodeControllerDegraded {
		t.Error("no answer ever: not reported as degraded")
	}
}

func TestGateRecoveryKillsBeforeTheStatusFlips(t *testing.T) {
	f := newGateFixture(t)
	f.step(0, f.healthy())
	down := Health{CertsAnswered: true, CanDecrypt: true, DecryptValidUntil: f.clock.Add(30 * time.Minute), RootFingerprint: rootA}
	f.step(tick, down)
	f.want("down", GateFailingOpen, [3]Gate{1, 1, 0})

	f.step(tick, f.healthy()) // healthy from here
	f.step(9*time.Second+tick, f.healthy())
	f.want("healthy for 9.5 s", GateFailingOpen, [3]Gate{1, 1, 0})
	if len(f.kills) != 0 {
		t.Fatalf("kills %v before the healthy time passed", f.kills)
	}
	f.step(tick, f.healthy())
	f.want("healthy for 10 s", GateRedirecting, [3]Gate{0, 0, 0})
	// Only the pod that failed open is killed, once, and while its bindings
	// were recovering: redirecting again, not yet reported as restored.
	if !reflect.DeepEqual(f.kills, []string{"allow"}) || !reflect.DeepEqual(f.atKill, []Gate{GateRecovering}) {
		t.Errorf("kills %v with gate values %v, want the allow pod once at recovering", f.kills, f.atKill)
	}
	f.step(tick, f.healthy())
	if len(f.kills) != 1 {
		t.Errorf("kills %v: a healthy round after the recovery killed again", f.kills)
	}
}

func TestGateFlapShorterThanHealthyTimeResetsNothing(t *testing.T) {
	f := newGateFixture(t)
	f.step(0, f.healthy())
	down := Health{}
	f.step(tick, down)
	for i := 0; i < 5; i++ {
		f.step(tick, f.healthy())
		f.step(9*time.Second, f.healthy())
		f.want("healthy for 9 s", GateFailingOpen, [3]Gate{1, 1, 0})
		f.step(tick, down)
		f.want("down again", GateFailingOpen, [3]Gate{1, 1, 0})
	}
	if len(f.kills) != 0 {
		t.Errorf("kills %v: a flapping gateway must not reset connections", f.kills)
	}
}

// A kill that fails keeps the node recovering; a failure then reopens the
// window, and the next recovery kills again.
func TestGateRecoveringCanFailAgain(t *testing.T) {
	f := newGateFixture(t)
	f.step(0, f.healthy())
	f.step(tick, Health{})
	f.step(tick, f.healthy())
	f.killErr = errors.New("boom")
	f.clock = f.clock.Add(10 * time.Second)
	if err := f.gate.Observe(context.Background(), f.healthy()); err == nil {
		t.Fatal("a failed kill was not reported")
	}
	f.want("kill failed", GateRecovering, [3]Gate{2, 2, 0})
	f.step(tick, Health{})
	f.want("failed during recovery", GateFailingOpen, [3]Gate{1, 1, 0})
	f.killErr = nil
	f.step(tick, f.healthy())
	f.step(10*time.Second, f.healthy())
	f.want("recovered", GateRedirecting, [3]Gate{0, 0, 0})
	if !reflect.DeepEqual(f.kills, []string{"allow", "allow"}) {
		t.Errorf("kills %v, want the failed one and the one of the second recovery", f.kills)
	}
}

func TestGateCountsKillsThatCannotRun(t *testing.T) {
	for name, err := range map[string]error{"old kernel": ErrKillUnsupported, "host network": ErrKillSkipped} {
		f := newGateFixture(t)
		f.killErr = err
		f.step(0, f.healthy())
		f.step(tick, Health{})
		f.step(tick, f.healthy())
		f.step(10*time.Second, f.healthy())
		f.want(name, GateRedirecting, [3]Gate{0, 0, 0})
		if got := f.gate.Status().PreAttachBypass; !reflect.DeepEqual(got, map[string]int64{"allow": 1}) {
			t.Errorf("%s: bypass %v, want the allow pod counted once", name, got)
		}
	}
}

// A new process finds a window the last one left open: it stays open until
// the healthy time has passed, and the recovery still kills.
func TestGateAdoptsAnOpenWindow(t *testing.T) {
	f := newGateFixture(t)
	f.maps.bindings[100] = Binding{ID: 1, Gate: GateRecovering}
	f.maps.bindings[101] = Binding{ID: 1, Gate: GateFailingOpen}
	f.step(0, f.healthy())
	if got := f.gate.Status().State; got != GateFailingOpen {
		t.Fatalf("state %d after the first round, want the window still open", got)
	}
	if got := f.gate.InitialGate(PostureAllow); got != GateFailingOpen {
		t.Errorf("a binding created in the window gets gate %d", got)
	}
	if got := f.gate.InitialGate(PostureDeny); got != GateRedirecting {
		t.Errorf("a deny binding created in the window gets gate %d", got)
	}
	f.step(10*time.Second, f.healthy())
	f.want("recovered", GateRedirecting, [3]Gate{0, 0, 0})
	if !reflect.DeepEqual(f.kills, []string{"allow"}) {
		t.Errorf("kills %v", f.kills)
	}
}

// Bound kills a pod bound just now, once; an adopted pod is left alone; a pod
// bound while the window is open is killed by the recovery instead.
func TestGateBound(t *testing.T) {
	f := newGateFixture(t)
	f.step(0, f.healthy())
	fresh := PodState{Pod: Pod{UID: "fresh"}, Decision: Decision{Bound: true}, BindingID: 5, New: true}
	adopted := PodState{Pod: Pod{UID: "adopted"}, Decision: Decision{Bound: true}, BindingID: 6}
	if err := f.gate.Bound(context.Background(), []PodState{fresh, adopted}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(f.kills, []string{"fresh"}) {
		t.Errorf("kills %v, want the new pod only", f.kills)
	}

	f.step(tick, Health{})
	late := PodState{Pod: Pod{UID: "late"}, Decision: Decision{Bound: true}, BindingID: 7, New: true}
	f.maps.bindings[700] = Binding{ID: 7, Gate: f.gate.InitialGate(PostureAllow)}
	if err := f.gate.Bound(context.Background(), []PodState{late}); err != nil {
		t.Fatal(err)
	}
	if len(f.kills) != 1 {
		t.Errorf("kills %v: a pod bound in the window must wait for the recovery", f.kills)
	}
	f.pods = append(f.pods, late)
	f.step(tick, f.healthy())
	f.step(10*time.Second, f.healthy())
	if !reflect.DeepEqual(f.kills, []string{"fresh", "allow", "late"}) || f.maps.bindings[700].Gate != GateRedirecting {
		t.Errorf("kills %v, late pod's gate %d", f.kills, f.maps.bindings[700].Gate)
	}
}

func TestHTTPProber(t *testing.T) {
	validUntil := time.Date(2026, 11, 24, 13, 0, 0, 0, time.UTC)
	processorUp := true
	certs := `{"canDecrypt": true, "decryptValidUntil": "2026-11-24T13:00:00Z", "rootFingerprint": "AA11"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case HealthPathEnvoy:
		case HealthPathProcessor:
			if !processorUp {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		case HealthPathCerts:
			_, _ = w.Write([]byte(certs))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	p := HTTPProber{Base: srv.URL}
	want := Health{Envoy: true, Processor: true, CertsAnswered: true, CanDecrypt: true, DecryptValidUntil: validUntil, RootFingerprint: "aa11"}
	if got := p.Probe(context.Background()); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	certs = `{"canDecrypt": true, "decryptValidUntil": "2026-11-24T13:00:00Z", "rootFingerprint": "AA11", "startedAt": "2026-11-24T12:00:00Z", "podUID": "uid-1"}`
	want.StartedAt, want.PodUID = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC), "uid-1"
	if got := p.Probe(context.Background()); !reflect.DeepEqual(got, want) {
		t.Errorf("with startedAt: got %+v, want %+v", got, want)
	}
	processorUp, certs = false, "not json"
	if got := p.Probe(context.Background()); !reflect.DeepEqual(got, Health{Envoy: true}) {
		t.Errorf("processor down and a bad certs body: %+v", got)
	}
	srv.Close()
	if got := p.Probe(context.Background()); !reflect.DeepEqual(got, Health{}) {
		t.Errorf("listener gone: %+v", got)
	}
}

// Run probes at once, without waiting for the first interval.
func TestGateRunProbesAtOnce(t *testing.T) {
	f := newGateFixture(t)
	cfg := DefaultGateConfig()
	cfg.Interval = time.Hour
	f.gate = NewHealthGate(cfg, f.maps, f, func() []PodState { return f.pods }, nil)
	changed := make(chan struct{}, 4)
	f.gate.OnChange = func() { changed <- struct{}{} }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		f.gate.Run(ctx, proberFunc(func(context.Context) Health { return Health{} }), nil)
		close(done)
	}()
	select {
	case <-changed:
	case <-time.After(5 * time.Second):
		t.Fatal("no probe within 5 s of start")
	}
	cancel()
	<-done
	if got := f.gate.Status().State; got != GateFailingOpen {
		t.Errorf("state %d after a failed first probe", got)
	}
}

type proberFunc func(context.Context) Health

func (p proberFunc) Probe(ctx context.Context) Health { return p(ctx) }

// A recovery round and a reconcile that binds a new pod run at the same time.
// The gate reads the reconciler's pods and the reconciler asks the gate for
// the gate value of a new binding; neither may wait for the other.
func TestGateAndReconcilerDoNotDeadlock(t *testing.T) {
	maps := newFakeMaps()
	rec := NewReconciler(maps)
	kills := 0
	var killMu sync.Mutex
	killer := killerFunc(func(context.Context, PodState) (KillResult, error) {
		killMu.Lock()
		kills++
		killMu.Unlock()
		return KillResult{}, nil
	})
	clock := now
	var clockMu sync.Mutex
	gate := NewHealthGate(DefaultGateConfig(), maps, killer, rec.States, func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		clock = clock.Add(6 * time.Second)
		return clock
	})
	rec.InitialGate = gate.InitialGate
	gate.SetRowLock(rec.Rows)
	healthy := func() Health {
		return Health{Envoy: true, Processor: true, CertsAnswered: true, CanDecrypt: true, DecryptValidUntil: now.Add(1000 * time.Hour), RootFingerprint: rootA}
	}
	ctx := context.Background()
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 400; i++ {
			h := healthy()
			if i%7 == 0 {
				h = Health{} // down: the next healthy rounds recover
			}
			_ = gate.Observe(ctx, h)
		}
	}()
	go func() {
		defer wg.Done()
		var pods []Pod
		for i := 0; i < 400; i++ {
			pods = append(pods, pod(fmt.Sprintf("p%d", i), rootA, uint64(1000+10*i), policy("p", 1)))
			states, _ := rec.Apply(pods, rootA, Rotation{}, now)
			_ = gate.Bound(ctx, states)
		}
	}()
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the gate and the reconciler are waiting on each other")
	}
}

type killerFunc func(context.Context, PodState) (KillResult, error)

func (k killerFunc) Kill(ctx context.Context, pod PodState) (KillResult, error) { return k(ctx, pod) }

// A gate write that fails is tried again on the next round, in each state.
func TestGateRetriesFailedWrites(t *testing.T) {
	f := newGateFixture(t)
	f.step(0, f.healthy())
	f.maps.failBinding = map[uint64]bool{101: true}
	f.clock = f.clock.Add(tick)
	if err := f.gate.Observe(context.Background(), Health{}); !errors.Is(err, errInjected) {
		t.Fatalf("error %v, want the write failure", err)
	}
	f.want("one write failed", GateFailingOpen, [3]Gate{1, 0, 0})
	f.maps.failBinding = nil
	f.step(tick, Health{})
	f.want("retried on the next unhealthy round", GateFailingOpen, [3]Gate{1, 1, 0})

	// Recovery: one binding does not reach recovering, so no kill runs.
	f.step(tick, f.healthy())
	f.maps.failBinding = map[uint64]bool{101: true}
	f.clock = f.clock.Add(10 * time.Second)
	if err := f.gate.Observe(context.Background(), f.healthy()); !errors.Is(err, errInjected) {
		t.Fatalf("error %v", err)
	}
	f.want("recovering write failed", GateRecovering, [3]Gate{2, 1, 0})
	if len(f.kills) != 0 {
		t.Errorf("kills %v while a binding still fails open", f.kills)
	}
	f.maps.failBinding = nil
	f.step(tick, f.healthy())
	f.want("recovered after the retry", GateRedirecting, [3]Gate{0, 0, 0})
	if !reflect.DeepEqual(f.atKill, []Gate{GateRecovering}) {
		t.Errorf("gate values at kill %v, want recovering", f.atKill)
	}

	// The last step: only the write back to redirecting fails. The kill has
	// run by then; the node stays recovering, and the next round finishes it
	// without killing again.
	f.step(tick, Health{})
	f.step(tick, f.healthy())
	f.maps.failWhen = func(cgroup uint64, b Binding) bool { return cgroup == 100 && b.Gate == GateRedirecting }
	f.clock = f.clock.Add(10 * time.Second)
	if err := f.gate.Observe(context.Background(), f.healthy()); !errors.Is(err, errInjected) {
		t.Fatalf("error %v, want the failed final write", err)
	}
	if got := f.gate.Status().State; got != GateRecovering {
		t.Errorf("state %d after a failed final write, want recovering", got)
	}
	if len(f.kills) != 2 {
		t.Fatalf("kills %v, want the second window's kill before the failed write", f.kills)
	}
	f.maps.failWhen = nil
	f.step(tick, f.healthy())
	f.want("final write retried", GateRedirecting, [3]Gate{0, 0, 0})
	if len(f.kills) != 2 {
		t.Errorf("kills %v, want no kill on the retry of the final write", f.kills)
	}
}

// A new allow binding created while the node recovers gets the recovering
// value, and is killed before the window ends.
func TestGateBindingCreatedDuringRecovery(t *testing.T) {
	f := newGateFixture(t)
	f.step(0, f.healthy())
	f.step(tick, Health{})
	f.step(tick, f.healthy())
	f.killErr = errors.New("busy") // hold the node at recovering
	f.clock = f.clock.Add(10 * time.Second)
	_ = f.gate.Observe(context.Background(), f.healthy())
	if got := f.gate.Status().State; got != GateRecovering {
		t.Fatalf("state %d", got)
	}
	if got := f.gate.InitialGate(PostureAllow); got != GateRecovering {
		t.Errorf("a binding created while recovering gets %d, want recovering", got)
	}
	late := PodState{Pod: Pod{UID: "late"}, Decision: Decision{Bound: true}, BindingID: 7, New: true}
	f.maps.bindings[700] = Binding{ID: 7, Gate: f.gate.InitialGate(PostureAllow)}
	if err := f.gate.Bound(context.Background(), []PodState{late}); err != nil {
		t.Fatal(err)
	}
	f.pods = append(f.pods, late)
	f.killErr = nil
	f.kills = nil
	f.step(tick, f.healthy())
	if got := f.gate.Status().State; got != GateRedirecting {
		t.Fatalf("state %d", got)
	}
	if !reflect.DeepEqual(f.kills, []string{"allow", "late"}) || f.maps.bindings[700].Gate != GateRedirecting {
		t.Errorf("kills %v, late gate %d", f.kills, f.maps.bindings[700].Gate)
	}
}

// A pod that turns deny during a window still has its window connections
// closed on recovery.
func TestGateKillsAPodThatTurnedDeny(t *testing.T) {
	f := newGateFixture(t)
	f.step(0, f.healthy())
	f.step(tick, Health{})
	// The reconciler rewrites the allow pod as deny: gate redirecting.
	f.maps.bindings[100] = Binding{ID: 1, Posture: PostureDeny}
	f.maps.bindings[101] = Binding{ID: 1, Posture: PostureDeny}
	f.pods[0].Decision.Posture = PostureDeny
	f.step(tick, f.healthy())
	f.step(10*time.Second, f.healthy())
	f.want("recovered", GateRedirecting, [3]Gate{0, 0, 0})
	if !reflect.DeepEqual(f.kills, []string{"allow"}) {
		t.Errorf("kills %v, want the pod that failed open, now deny", f.kills)
	}
}

// A bind-time kill that fails is tried again on each reconcile until it works.
func TestGateRetriesBindTimeKill(t *testing.T) {
	f := newGateFixture(t)
	f.step(0, f.healthy())
	fresh := PodState{Pod: Pod{UID: "fresh"}, Decision: Decision{Bound: true}, BindingID: 5, New: true}
	f.killErr = errors.New("netns busy")
	if err := f.gate.Bound(context.Background(), []PodState{fresh}); err == nil {
		t.Fatal("the failed kill was not reported")
	}
	fresh.New = false // the next reconcile no longer calls it new
	if err := f.gate.Bound(context.Background(), []PodState{fresh}); err == nil {
		t.Fatal("the second failed kill was not reported")
	}
	f.killErr = nil
	if err := f.gate.Bound(context.Background(), []PodState{fresh}); err != nil {
		t.Fatal(err)
	}
	if err := f.gate.Bound(context.Background(), []PodState{fresh}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(f.kills, []string{"fresh", "fresh", "fresh"}) {
		t.Errorf("kills %v, want three tries and none after the success", f.kills)
	}
}

// A binding written with a gate value that was stale by then (the window
// closed in between) is set back to redirecting on the next Bound.
func TestGateBoundSweepsStaleGateValues(t *testing.T) {
	f := newGateFixture(t)
	f.step(0, f.healthy())
	f.maps.bindings[700] = Binding{ID: 7, Gate: GateFailingOpen}
	if err := f.gate.Bound(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if got := f.maps.bindings[700].Gate; got != GateRedirecting {
		t.Errorf("gate %d, want redirecting", got)
	}
}

// A row written after its pod's kill (a container that started during
// recovery) sends the gate back for another kill before it publishes
// redirecting.
func TestGateRowAddedAfterKill(t *testing.T) {
	f := newGateFixture(t)
	f.step(0, f.healthy())
	f.step(tick, Health{})
	f.step(tick, f.healthy())
	first := true
	f.onKill = func() {
		if first {
			first = false
			// The reconciler binds a new container cgroup of the pod while
			// its kill runs, with the value InitialGate gives now.
			f.maps.bindings[103] = Binding{ID: 1, Gate: f.gate.InitialGate(PostureAllow)}
		}
	}
	f.step(10*time.Second, f.healthy())
	if got := f.gate.Status().State; got != GateRecovering {
		t.Fatalf("state %d: a row written after the kill must hold the window open", got)
	}
	f.step(tick, f.healthy())
	if got := f.gate.Status().State; got != GateRedirecting {
		t.Fatalf("state %d after the second kill", got)
	}
	if !reflect.DeepEqual(f.kills, []string{"allow", "allow"}) || f.maps.bindings[103].Gate != GateRedirecting {
		t.Errorf("kills %v, new row %+v", f.kills, f.maps.bindings[103])
	}
}

// A pod with no network namespace yet keeps the window open for one healthy
// period (its container may have started after the pod list was read), then
// counts as done, with no bypass counted.
func TestGatePodWithoutNamespace(t *testing.T) {
	f := newGateFixture(t)
	f.step(0, f.healthy())
	f.step(tick, Health{})
	f.step(tick, f.healthy())
	f.killErr = ErrKillNotReady
	f.step(10*time.Second, f.healthy())
	f.step(5*time.Second, f.healthy())
	if got := f.gate.Status().State; got != GateRecovering {
		t.Fatalf("state %d: the namespace-less pod must hold the window", got)
	}
	f.killErr = nil
	f.step(tick, f.healthy())
	if got := f.gate.Status().State; got != GateRedirecting {
		t.Fatalf("state %d once the container is there", got)
	}
	if len(f.kills) != 3 || len(f.gate.Status().PreAttachBypass) != 0 {
		t.Errorf("kills %v bypass %v", f.kills, f.gate.Status().PreAttachBypass)
	}

	// Never gets a container: done after one healthy period, no bypass.
	g := newGateFixture(t)
	g.step(0, g.healthy())
	g.step(tick, Health{})
	g.step(tick, g.healthy())
	g.killErr = ErrKillNotReady
	g.step(10*time.Second, g.healthy())
	g.step(10*time.Second, g.healthy())
	if got := g.gate.Status().State; got != GateRedirecting || len(g.gate.Status().PreAttachBypass) != 0 {
		t.Errorf("state %d bypass %v", got, g.gate.Status().PreAttachBypass)
	}
}

// A sweep never overwrites a row the reconciler turned deny. The gate is
// paused inside its sweep, holding the row lock, after it read the rows; the
// reconciler then turns the pod deny. The reconciler must wait for the sweep,
// and the row must end deny and redirecting with no other Apply after.
func TestGateSweepKeepsDenyWrittenMeanwhile(t *testing.T) {
	f := newGateFixture(t)
	rec := NewReconciler(f.maps)
	f.gate.SetRowLock(rec.Rows)
	rec.InitialGate = f.gate.InitialGate
	allow := pod("x", rootA, 300, policy("p", 1))
	allow.Containers = map[string]uint64{"main": 301}
	if _, err := rec.Apply([]Pod{allow}, rootA, Rotation{}, now); err != nil {
		t.Fatal(err)
	}
	f.step(0, f.healthy())

	inSweep, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f.maps.mu.Lock()
	f.maps.onBindings = func() {
		once.Do(func() {
			close(inSweep)
			<-release
		})
	}
	f.maps.mu.Unlock()
	swept := make(chan struct{})
	go func() {
		defer close(swept)
		f.clock = f.clock.Add(tick)
		_ = f.gate.Observe(context.Background(), Health{}) // fails allow rows open
	}()
	<-inSweep
	f.maps.mu.Lock()
	f.maps.onBindings = nil
	f.maps.mu.Unlock()

	deny := policy("p", 2)
	deny.Deny = true
	turned := pod("x", rootA, 300, deny)
	turned.Containers = map[string]uint64{"main": 301}
	applied := make(chan error, 1)
	go func() {
		_, err := rec.Apply([]Pod{turned}, rootA, Rotation{}, now)
		applied <- err
	}()
	select {
	case err := <-applied:
		t.Fatalf("the reconciler wrote while the gate's sweep held the rows (err %v)", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	<-swept
	if err := <-applied; err != nil {
		t.Fatal(err)
	}
	for _, c := range []uint64{300, 301} {
		if b := f.maps.bindings[c]; b.Posture != PostureDeny || b.Gate != GateRedirecting {
			t.Errorf("cgroup %d: %+v, want deny and redirecting while the gateway is down", c, b)
		}
	}
}

// The wait for a namespace counts healthy time only: an unhealthy round in
// between starts it again.
func TestGateNamespaceWaitRestartsAfterUnhealthy(t *testing.T) {
	f := newGateFixture(t)
	f.step(0, f.healthy())
	f.step(tick, Health{})
	f.step(tick, f.healthy())
	f.killErr = ErrKillNotReady
	f.step(10*time.Second, f.healthy()) // the wait starts
	f.step(5*time.Second, Health{})     // down again
	f.step(tick, f.healthy())
	f.step(10*time.Second, f.healthy()) // recovering again: a new wait starts
	if got := f.gate.Status().State; got != GateRecovering {
		t.Fatalf("state %d: the old wait must not end the new one at once", got)
	}
	f.step(10*time.Second, f.healthy())
	if got := f.gate.Status().State; got != GateRedirecting {
		t.Errorf("state %d after a full healthy wait", got)
	}
}

// A row added while the gate waits for a pod's namespace is not covered when
// the wait ends: only the rows the binding had when the wait began are.
func TestGateNamespaceWaitDoesNotCoverNewRows(t *testing.T) {
	f := newGateFixture(t)
	f.step(0, f.healthy())
	f.step(tick, Health{})
	f.step(tick, f.healthy())
	f.killErr = ErrKillNotReady
	f.step(10*time.Second, f.healthy()) // the wait starts with rows 100, 101
	f.maps.bindings[103] = Binding{ID: 1, Gate: f.gate.InitialGate(PostureAllow)}
	f.step(10*time.Second, f.healthy()) // the wait ends; 103 is not covered
	if got := f.gate.Status().State; got != GateRecovering {
		t.Fatalf("state %d: a row added during the wait must keep the window open", got)
	}
	f.killErr = nil // the container's namespace is known now
	f.step(tick, f.healthy())
	if got := f.gate.Status().State; got != GateRedirecting {
		t.Errorf("state %d after the kill", got)
	}
}

// Recovery kills by binding id: a pod reported not bound because a write
// failed still has live rows that failed open, and is killed.
func TestGateRecoveryKillsPodReportedUnbound(t *testing.T) {
	f := newGateFixture(t)
	f.step(0, f.healthy())
	f.step(tick, Health{})
	f.pods[0].Decision.Bound = false // its AI set write failed
	f.step(tick, f.healthy())
	f.step(10*time.Second, f.healthy())
	f.want("recovered", GateRedirecting, [3]Gate{0, 0, 0})
	if len(f.kills) != 1 || f.kills[0] != "allow" {
		t.Errorf("kills %v, want the pod with live rows", f.kills)
	}
}

// TimedOut is set only when every failed liveness probe ran out of time.
func TestHTTPProberTimedOut(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	var hangEnvoy, refuseProcessor atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case HealthPathEnvoy:
			if hangEnvoy.Load() {
				select {
				case <-release:
				case <-r.Context().Done():
				}
			}
		case HealthPathProcessor:
			if refuseProcessor.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		case HealthPathCerts:
			_, _ = w.Write([]byte(`{"canDecrypt": true}`))
		}
	}))
	defer srv.Close()
	p := HTTPProber{Base: srv.URL, Client: &http.Client{Transport: ProbeTransport()}}
	probe := func() Health {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		return p.Probe(ctx)
	}
	if h := probe(); !h.Envoy || !h.Processor || h.TimedOut {
		t.Errorf("healthy: %+v", h)
	}
	hangEnvoy.Store(true)
	if h := probe(); h.Envoy || !h.Processor || !h.TimedOut {
		t.Errorf("envoy hangs: %+v, want TimedOut", h)
	}
	refuseProcessor.Store(true)
	if h := probe(); h.Envoy || h.Processor || h.TimedOut {
		t.Errorf("envoy hangs, processor answers 503: %+v, want not TimedOut", h)
	}
	hangEnvoy.Store(false)
	if h := probe(); !h.Envoy || h.Processor || h.TimedOut {
		t.Errorf("processor answers 503: %+v", h)
	}
	srv.Close()
	if h := probe(); h.Envoy || h.Processor || h.TimedOut {
		t.Errorf("listener gone: %+v, want not TimedOut", h)
	}
}

// A round is starved only when it failed by timing out and node-agent itself
// woke up late meanwhile; any answer that says the gateway cannot serve counts.
func TestGateRoundStarved(t *testing.T) {
	late := Health{Processor: true, CertsAnswered: true, CanDecrypt: true, TimedOut: true}
	refused := Health{Processor: true, CertsAnswered: true, CanDecrypt: true}
	lateCannotDecrypt := late
	lateCannotDecrypt.CanDecrypt = false
	lateUnlimited := late
	lateUnlimited.ProxyUnlimited = true
	for _, tc := range []struct {
		name string
		h    Health
		lag  time.Duration
		want bool
	}{
		{"timeout, node-agent starved", late, 90 * time.Millisecond, true},
		{"timeout, node-agent running", late, 5 * time.Millisecond, false},
		{"refused, node-agent starved", refused, 90 * time.Millisecond, false},
		{"timeout and cannot decrypt", lateCannotDecrypt, 90 * time.Millisecond, false},
		{"timeout and proxy unlimited", lateUnlimited, 90 * time.Millisecond, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := NewHealthGate(DefaultGateConfig(), newFakeMaps(), nil, func() []PodState { return nil }, nil)
			g.lag = func() func() time.Duration { return func() time.Duration { return tc.lag } }
			h, starved := g.round(context.Background(), proberFunc(func(ctx context.Context) Health {
				if _, ok := ctx.Deadline(); !ok {
					t.Error("probe without a deadline")
				}
				return tc.h
			}))
			if starved != tc.want || !reflect.DeepEqual(h, tc.h) {
				t.Errorf("starved %v (want %v), health %+v", starved, tc.want, h)
			}
		})
	}
}

// Starved rounds keep a redirecting gate for StarvedFor, then open it; any
// other round restarts the count, and they never hold a gate that is open.
func TestGateHoldStarved(t *testing.T) {
	f := newGateFixture(t)
	f.step(0, f.healthy())
	for i := 0; i < 9; i++ {
		f.clock = f.clock.Add(tick)
		if !f.gate.holdStarved(true) {
			t.Fatalf("starved round %d not held within %s", i, f.gate.cfg.StarvedFor)
		}
	}
	f.clock = f.clock.Add(tick)
	if f.gate.holdStarved(false) {
		t.Fatal("a round that is not starved was held")
	}
	f.clock = f.clock.Add(tick)
	if !f.gate.holdStarved(true) {
		t.Fatal("the count did not restart")
	}
	f.clock = f.clock.Add(f.gate.cfg.StarvedFor)
	if f.gate.holdStarved(true) {
		t.Fatalf("starved rounds still held after %s", f.gate.cfg.StarvedFor)
	}
	f.step(0, Health{})
	f.want("open", GateFailingOpen, [3]Gate{1, 1, 0})
	if f.gate.holdStarved(true) {
		t.Fatal("a starved round held an open gate")
	}
}

// Through Run: timeouts while node-agent is starved leave the gate
// redirecting; the same timeouts while it runs open it on the first round.
func TestGateRunStarvedTimeouts(t *testing.T) {
	for _, tc := range []struct {
		name string
		lag  time.Duration
		want Gate
	}{
		{"starved", 90 * time.Millisecond, GateRedirecting},
		{"running", 0, GateFailingOpen},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGateFixture(t)
			cfg := DefaultGateConfig()
			cfg.Interval = time.Millisecond
			cfg.StarvedFor = time.Hour
			f.gate = NewHealthGate(cfg, f.maps, f, func() []PodState { return f.pods }, nil)
			f.gate.lag = func() func() time.Duration { return func() time.Duration { return tc.lag } }
			var mu sync.Mutex
			calls := 0
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				f.gate.Run(ctx, proberFunc(func(context.Context) Health {
					mu.Lock()
					defer mu.Unlock()
					calls++
					if calls == 1 {
						h := f.healthy()
						h.DecryptValidUntil = time.Now().Add(time.Hour)
						return h
					}
					return Health{Processor: true, TimedOut: true, CertsAnswered: true, CanDecrypt: true, DecryptValidUntil: time.Now().Add(time.Hour), RootFingerprint: "bb22"}
				}), nil)
				close(done)
			}()
			for {
				mu.Lock()
				n := calls
				mu.Unlock()
				if n >= 10 {
					break
				}
				time.Sleep(time.Millisecond)
			}
			cancel()
			<-done
			if st := f.gate.Status(); st.State != tc.want || st.RootFingerprint != "bb22" {
				t.Errorf("state %d (want %d), root %q (want the held rounds' bb22)", st.State, tc.want, st.RootFingerprint)
			}
		})
	}
}

// A refusal or reset is never a timeout, even when read after the deadline.
func TestProbeErrorTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 0)
	defer cancel()
	<-ctx.Done()
	refused := &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{fmt.Errorf("get: %w", context.DeadlineExceeded), true},
		{&net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}, true},
		{refused, false},
		{&net.OpError{Op: "read", Err: syscall.ECONNRESET}, false},
	} {
		if got := timeout(tc.err); got != tc.want {
			t.Errorf("timeout(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

// Through a real listener with node-agent running: a gateway that hangs opens
// the gate on its first round, within the probe timeout.
func TestGateHungListenerOpensOnFirstRound(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == HealthPathEnvoy {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
	}))
	defer srv.Close()
	f := newGateFixture(t)
	cfg := DefaultGateConfig()
	cfg.Timeout = 100 * time.Millisecond
	f.gate = NewHealthGate(cfg, f.maps, f, func() []PodState { return f.pods }, nil)
	f.gate.lag = func() func() time.Duration { return func() time.Duration { return 0 } }
	start := time.Now()
	h, starved := f.gate.round(context.Background(), HTTPProber{Base: srv.URL, Client: &http.Client{Transport: ProbeTransport()}})
	if elapsed := time.Since(start); elapsed > cfg.Timeout+time.Second {
		t.Errorf("round took %s", elapsed)
	}
	if !h.TimedOut || starved {
		t.Fatalf("health %+v starved %v: want a timeout, not starved", h, starved)
	}
	if err := f.gate.observeRound(context.Background(), h, starved); err != nil {
		t.Fatal(err)
	}
	f.want("hung", GateFailingOpen, [3]Gate{1, 1, 0})
}

// A sampler that first runs after the round ends still counts the delay from
// the round's start.
func TestMeasureLagLateSampler(t *testing.T) {
	startSampler = func(f func()) {
		go func() {
			time.Sleep(100 * time.Millisecond)
			f()
		}()
	}
	t.Cleanup(func() { startSampler = func(f func()) { go f() } })
	if late := measureLag(lagTick)(); late < starvedLag {
		t.Fatalf("lag %s, want at least %s", late, starvedLag)
	}
}

// A starved timeout on startup, with a window the last process left open,
// counts as a failure: it does not start the healthy time.
func TestGateRunStarvedAdoptsOpenWindow(t *testing.T) {
	f := newGateFixture(t)
	f.maps.bindings[100] = Binding{ID: 1, Gate: GateFailingOpen}
	f.maps.bindings[101] = Binding{ID: 1, Gate: GateFailingOpen}
	cfg := DefaultGateConfig()
	cfg.Interval = time.Millisecond
	f.gate = NewHealthGate(cfg, f.maps, f, func() []PodState { return f.pods }, func() time.Time { return f.clock })
	f.gate.lag = func() func() time.Duration { return func() time.Duration { return 90 * time.Millisecond } }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	f.gate.Run(ctx, proberFunc(func(context.Context) Health {
		if calls++; calls > 1 {
			cancel()
		}
		return Health{Processor: true, TimedOut: true}
	}), nil)
	f.gate.mu.Lock()
	since := f.gate.healthySince
	f.gate.mu.Unlock()
	if st := f.gate.Status(); !st.Unhealthy || !since.IsZero() {
		t.Fatalf("unhealthy %v, healthy since %v: want the timeout counted", st.Unhealthy, since)
	}
	f.step(10*time.Second, f.healthy())
	f.want("first healthy round", GateFailingOpen, [3]Gate{1, 1, 0})
}

// A dial refused as the deadline passes is a refusal, though the transport
// reports the deadline.
func TestHTTPProberRefusalAtTheDeadline(t *testing.T) {
	type deadlineKey struct{}
	tr := ProbeTransport()
	tr.DialContext = watchConns(func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Value(deadlineKey{}).(<-chan struct{})
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	})
	p := HTTPProber{Base: "http://gateway.invalid:18444", Client: &http.Client{Transport: tr}}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if h := p.Probe(context.WithValue(ctx, deadlineKey{}, ctx.Done())); h.Envoy || h.Processor || h.TimedOut {
		t.Fatalf("health %+v: want a refusal, not TimedOut", h)
	}
}

// lateReset returns a connection reset only after the probe deadline, as a
// starved node-agent would read it.
type lateReset struct {
	net.Conn
	resets *atomic.Int32
}

func (c lateReset) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if errors.Is(err, syscall.ECONNRESET) {
		c.resets.Add(1)
		time.Sleep(500 * time.Millisecond)
	}
	return n, err
}

// A gateway that accepts and then resets opens the gate on the first round,
// even when node-agent reads the reset after the deadline and was starved.
func TestGateResetAtTheDeadlineOpens(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = conn.(*net.TCPConn).SetLinger(0)
		_ = conn.Close()
	}))
	defer srv.Close()
	var resets atomic.Int32
	tr := ProbeTransport()
	dial := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return lateReset{c, &resets}, nil
	}
	f := newGateFixture(t)
	f.gate.lag = func() func() time.Duration { return func() time.Duration { return 90 * time.Millisecond } }
	h, starved := f.gate.round(context.Background(), HTTPProber{Base: srv.URL, Client: &http.Client{Transport: tr}})
	if resets.Load() == 0 {
		t.Fatal("no reset read")
	}
	if h.TimedOut || starved {
		t.Errorf("health %+v starved %v: want a reset, not a timeout", h, starved)
	}
	if err := f.gate.observeRound(context.Background(), h, starved); err != nil {
		t.Fatal(err)
	}
	f.want("reset", GateFailingOpen, [3]Gate{1, 1, 0})
}

// A reset partway through a 200 body opens the gate on the first round, even
// when node-agent reads it after the deadline and was starved (repro by
// matthyx).
func TestGateBodyResetAtTheDeadlineOpens(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\na"))
		time.Sleep(20 * time.Millisecond)
		_ = conn.(*net.TCPConn).SetLinger(0)
		_ = conn.Close()
	}))
	defer srv.Close()
	var resets atomic.Int32
	tr := ProbeTransport()
	dial := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return lateReset{c, &resets}, nil
	}
	f := newGateFixture(t)
	f.gate.lag = func() func() time.Duration { return func() time.Duration { return 90 * time.Millisecond } }
	h, starved := f.gate.round(context.Background(), HTTPProber{Base: srv.URL, Client: &http.Client{Transport: tr}})
	if n := resets.Load(); n != 3 {
		t.Fatalf("%d reset reads, want 3", n)
	}
	if h.TimedOut || starved {
		t.Errorf("health %+v starved %v: want a reset, not a timeout", h, starved)
	}
	if err := f.gate.observeRound(context.Background(), h, starved); err != nil {
		t.Fatal(err)
	}
	f.want("body reset", GateFailingOpen, [3]Gate{1, 1, 0})
}

// A lease that ran out while no node-agent ran opens a window at the first
// round: the allow pod is killed once the gateway has been healthy for
// HealthyFor, the deny pod never. The rows stay redirecting, the renewed lease
// redirects them again.
func TestGateAdoptsALapsedLease(t *testing.T) {
	f := newGateFixture(t)
	f.maps.lapsed = true
	f.step(0, f.healthy())
	f.want("first round", GateFailingOpen, [3]Gate{0, 0, 0})
	if got := f.gate.InitialGate(PostureAllow); got != GateFailingOpen {
		t.Errorf("a binding created in the window gets gate %d", got)
	}
	f.step(9*time.Second+tick, f.healthy())
	if len(f.kills) != 0 {
		t.Fatalf("kills %v before the healthy time passed", f.kills)
	}
	f.step(tick, f.healthy())
	f.want("recovered", GateRedirecting, [3]Gate{0, 0, 0})
	// The deny pod too: it may have been allow during the lapse. Its kill only closes direct connections.
	if !reflect.DeepEqual(f.kills, []string{"allow", "deny"}) {
		t.Errorf("kills %v, want each pod once", f.kills)
	}
	if f.maps.pending || f.maps.clears != 1 {
		t.Errorf("recovery flag %v after %d clears, want cleared once", f.maps.pending, f.maps.clears)
	}
	if f.maps.renewals != 3 {
		t.Errorf("%d renewals, want one per round (3)", f.maps.renewals)
	}
}

// The control: a lease that did not run out opens nothing.
func TestGateFreshLeaseOpensNothing(t *testing.T) {
	f := newGateFixture(t)
	f.step(0, f.healthy())
	f.step(20*time.Second, f.healthy())
	f.want("fresh lease", GateRedirecting, [3]Gate{0, 0, 0})
	if len(f.kills) != 0 {
		t.Errorf("kills %v with a fresh lease", f.kills)
	}
}

// A lease that runs out while the process runs (starved for LeaseLifetime)
// opens a window too, also in the middle of a recovery: what that recovery
// killed already counts for nothing.
func TestGateLeaseLapsesWhileRunning(t *testing.T) {
	f := newGateFixture(t)
	f.step(0, f.healthy())
	f.maps.lapsed = true
	f.step(tick, f.healthy())
	f.want("lapsed", GateFailingOpen, [3]Gate{0, 0, 0})
	f.step(10*time.Second, f.healthy())
	f.want("recovered", GateRedirecting, [3]Gate{0, 0, 0})
	if !reflect.DeepEqual(f.kills, []string{"allow", "deny"}) {
		t.Fatalf("kills %v, want each pod once", f.kills)
	}

	// A lapse while recovering (a kill failed) waits for the healthy time again, then kills again.
	f.kills = nil
	f.step(tick, Health{})
	f.step(tick, f.healthy())
	f.killErr = errors.New("boom")
	f.clock = f.clock.Add(10 * time.Second)
	if err := f.gate.Observe(context.Background(), f.healthy()); err == nil {
		t.Fatal("a failed kill was not reported")
	}
	f.want("kill failed", GateRecovering, [3]Gate{2, 2, 0})
	f.killErr = nil
	f.maps.lapsed = true
	f.step(tick, f.healthy())
	f.want("lapsed while recovering", GateFailingOpen, [3]Gate{2, 2, 0})
	f.step(9*time.Second, f.healthy())
	if len(f.kills) != 1 {
		t.Fatalf("kills %v before the healthy time passed", f.kills)
	}
	f.step(time.Second, f.healthy())
	f.want("recovered again", GateRedirecting, [3]Gate{0, 0, 0})
	if !reflect.DeepEqual(f.kills, []string{"allow", "allow", "deny"}) {
		t.Errorf("kills %v, want the failed one and both pods after the lapse", f.kills)
	}
}

// A renewal that fails is reported, and the round still runs: an unhealthy
// gateway still opens the allow rows.
func TestGateRenewalFailureDoesNotStopTheRound(t *testing.T) {
	f := newGateFixture(t)
	f.maps.renewErr = errInjected
	err := f.gate.Observe(context.Background(), Health{})
	if !errors.Is(err, errInjected) {
		t.Errorf("observe: %v, want the renewal error", err)
	}
	f.want("unhealthy with a failed renewal", GateFailingOpen, [3]Gate{1, 1, 0})
}

// A recovery the last process left pending (it renewed the lease, then
// stopped before the kill) is adopted at the first renewal, and its flag is
// cleared once the kill ran. Later renewals, the flag still set until then,
// do not open the window again.
func TestGateAdoptsPendingRecovery(t *testing.T) {
	f := newGateFixture(t)
	f.maps.pending = true
	f.step(0, f.healthy())
	f.want("first round", GateFailingOpen, [3]Gate{0, 0, 0})
	f.step(9*time.Second+tick, f.healthy())
	if len(f.kills) != 0 || !f.maps.pending {
		t.Fatalf("kills %v, flag %v before the healthy time passed", f.kills, f.maps.pending)
	}
	f.step(tick, f.healthy())
	f.want("recovered", GateRedirecting, [3]Gate{0, 0, 0})
	if !reflect.DeepEqual(f.kills, []string{"allow", "deny"}) || f.maps.pending {
		t.Errorf("kills %v, flag %v: want each pod killed and the flag cleared", f.kills, f.maps.pending)
	}
}

// A pod that was allow during the lapse and is deny by the first renewal is
// still killed: its direct connections were made while it was allow.
func TestGateLapseKillsBindingTurnedDeny(t *testing.T) {
	f := newGateFixture(t)
	f.maps.bindings[100] = Binding{ID: 1, Posture: PostureDeny}
	f.maps.bindings[101] = Binding{ID: 1, Posture: PostureDeny}
	f.pods[0].Decision.Posture = PostureDeny
	f.pods = f.pods[:1]
	delete(f.maps.bindings, 200)
	f.maps.lapsed = true
	f.step(0, f.healthy())
	f.step(10*time.Second, f.healthy())
	f.want("recovered", GateRedirecting, [3]Gate{0, 0, 0})
	if !reflect.DeepEqual(f.kills, []string{"allow"}) {
		t.Errorf("kills %v, want the pod that turned deny", f.kills)
	}
}

// A lapse whose bindings could not be read is not adopted yet: the older
// window it falls into must not close, or it would clear the pinned flag. A
// process that restarts then still adopts the lapse and cleans up a pod the
// older window never covered (deny at its start, maybe allow during the lapse).
func TestGateUnadoptedLapseKeepsRecoveryPending(t *testing.T) {
	f := newGateFixture(t)
	f.step(0, f.healthy())
	f.step(tick, Health{})
	f.step(tick, f.healthy())
	f.maps.lapsed = true
	f.maps.failBindings = 1
	f.clock = f.clock.Add(10 * time.Second)
	if err := f.gate.Observe(context.Background(), f.healthy()); !errors.Is(err, errInjected) {
		t.Fatalf("observe: %v, want the failed read", err)
	}
	if !f.maps.pending || f.gate.Status().State == GateRedirecting {
		t.Fatalf("flag %v, state %d: the older window closed over a lapse not adopted yet", f.maps.pending, f.gate.Status().State)
	}

	// The next process.
	f.kills = nil
	f.gate = NewHealthGate(DefaultGateConfig(), f.maps, f, func() []PodState { return f.pods }, func() time.Time { return f.clock })
	f.step(0, f.healthy())
	f.step(10*time.Second, f.healthy())
	f.want("recovered", GateRedirecting, [3]Gate{0, 0, 0})
	if !reflect.DeepEqual(f.kills, []string{"allow", "deny"}) || f.maps.pending {
		t.Errorf("kills %v, flag %v: want both pods killed and the flag cleared", f.kills, f.maps.pending)
	}
}

// A process whose renewals all fail does not know yet whether a recovery is
// pending: an adopted window (an open row) must not close and clear the flag
// before a renewal read it. The deny pod, with no open row, is killed once one does.
func TestGateUnreadFlagKeepsRecoveryPending(t *testing.T) {
	f := newGateFixture(t)
	f.maps.bindings[100] = Binding{ID: 1, Gate: GateFailingOpen}
	f.maps.bindings[101] = Binding{ID: 1, Gate: GateFailingOpen}
	f.maps.pending = true
	f.maps.renewErr = errInjected
	for range 21 {
		if err := f.gate.Observe(context.Background(), f.healthy()); !errors.Is(err, errInjected) {
			t.Fatalf("observe: %v, want the failed renewal", err)
		}
		f.clock = f.clock.Add(tick)
	}
	if !f.maps.pending || f.gate.Status().State == GateRedirecting {
		t.Fatalf("flag %v, state %d: the window closed before a renewal read the flag", f.maps.pending, f.gate.Status().State)
	}
	// The adopted row's kill may already have run; the flag's window kills both pods again.
	f.kills = nil
	f.maps.renewErr = nil
	f.step(0, f.healthy())
	f.step(10*time.Second, f.healthy())
	f.want("recovered", GateRedirecting, [3]Gate{0, 0, 0})
	if f.maps.pending || !reflect.DeepEqual(f.kills, []string{"allow", "deny"}) {
		t.Errorf("flag %v, kills %v: want both pods killed and the flag cleared", f.maps.pending, f.kills)
	}
}

// Each window is kept with its start and end, so two windows that open and
// close between two status syncs both reach the status.
func TestGateRecordsEachWindow(t *testing.T) {
	f := newGateFixture(t)
	f.step(0, f.healthy())
	if w := f.gate.Status().Windows; len(w) != 0 {
		t.Fatalf("windows %v before any failure", w)
	}
	var want []GateWindow
	for i := 0; i < 2; i++ {
		f.step(time.Minute, Health{})
		opened := f.clock
		f.want(fmt.Sprintf("window %d open", i), GateFailingOpen, [3]Gate{1, 1, 0})
		got := f.gate.Status().Windows
		if len(got) != i+1 || !got[i].OpenedAt.Equal(opened) || !got[i].ClosedAt.IsZero() {
			t.Fatalf("window %d open: windows %v", i, got)
		}
		f.step(tick, f.healthy())
		f.step(10*time.Second, f.healthy())
		f.want(fmt.Sprintf("window %d closed", i), GateRedirecting, [3]Gate{0, 0, 0})
		want = append(want, GateWindow{OpenedAt: opened, ClosedAt: f.clock, Affected: true})
	}
	if got := f.gate.Status().Windows; !reflect.DeepEqual(got, want) {
		t.Fatalf("windows %v, want %v", got, want)
	}
	// Status returns a copy.
	f.gate.Status().Windows[0].OpenedAt = time.Time{}
	if got := f.gate.Status().Windows; !reflect.DeepEqual(got, want) {
		t.Fatalf("Status shares its windows: %v", got)
	}
	// The policy status of an allow pod carries both, with their times.
	status, _ := PolicyStatus("p", []PodState{statePod("a", true, PostureAllow, false, "p")}, f.gate.Status())
	if len(status.FailOpenWindows) != 2 || status.Gate != api.HTTPGateRedirecting {
		t.Fatalf("policy status %+v", status)
	}
	for i, w := range status.FailOpenWindows {
		if !w.OpenedAt.Time.Equal(want[i].OpenedAt) || w.ClosedAt == nil || !w.ClosedAt.Time.Equal(want[i].ClosedAt) {
			t.Errorf("status window %d = %+v, want %+v", i, w, want[i])
		}
	}
}

// A flap shorter than the healthy time is one window; recovering is still open.
func TestGateWindowSpansFlapsAndRecovery(t *testing.T) {
	f := newGateFixture(t)
	f.step(0, f.healthy())
	f.step(tick, Health{})
	opened := f.clock
	f.step(tick, f.healthy())
	f.step(5*time.Second, Health{})
	f.killErr = errors.New("kill failed")
	f.step(tick, f.healthy())
	f.clock = f.clock.Add(10 * time.Second)
	if err := f.gate.Observe(context.Background(), f.healthy()); err == nil {
		t.Fatal("the failed kill is not reported")
	}
	if st := f.gate.Status(); st.State != GateRecovering || len(st.Windows) != 1 || !st.Windows[0].ClosedAt.IsZero() {
		t.Fatalf("recovering: state %d windows %v, want one open window", st.State, st.Windows)
	}
	f.killErr = nil
	f.step(tick, f.healthy())
	want := []GateWindow{{OpenedAt: opened, ClosedAt: f.clock, Affected: true}}
	if got := f.gate.Status().Windows; !reflect.DeepEqual(got, want) {
		t.Fatalf("windows %v, want %v", got, want)
	}
}

// The gate keeps the latest MaxGateWindows windows; an adopted window is one.
func TestGateKeepsTheLatestWindows(t *testing.T) {
	f := newGateFixture(t)
	f.maps.bindings[101] = Binding{ID: 1, Gate: GateFailingOpen}
	f.step(0, f.healthy())
	first := f.clock
	f.step(10*time.Second, f.healthy())
	f.want("adopted window closed", GateRedirecting, [3]Gate{0, 0, 0})
	if got := f.gate.Status().Windows; len(got) != 1 || !got[0].OpenedAt.Equal(first) || got[0].ClosedAt.IsZero() {
		t.Fatalf("adopted window: %v", got)
	}
	var opened []time.Time
	for i := 0; i < MaxGateWindows+2; i++ {
		f.step(time.Minute, Health{})
		opened = append(opened, f.clock)
		f.step(tick, f.healthy())
		f.step(10*time.Second, f.healthy())
	}
	got := f.gate.Status().Windows
	if len(got) != MaxGateWindows {
		t.Fatalf("%d windows, want %d", len(got), MaxGateWindows)
	}
	for i, w := range got {
		if !w.OpenedAt.Equal(opened[len(opened)-MaxGateWindows+i]) {
			t.Errorf("window %d opened %v, want %v", i, w.OpenedAt, opened[len(opened)-MaxGateWindows+i])
		}
	}
}

// A window in which no allow binding failed open let nothing through: a node
// with only deny pods keeps no window, and a later allow pod lists none.
func TestGateWindowWithoutAnAllowBindingIsNotKept(t *testing.T) {
	f := newGateFixture(t)
	delete(f.maps.bindings, 100)
	delete(f.maps.bindings, 101)
	f.pods = f.pods[1:]
	f.step(0, f.healthy())
	f.step(tick, Health{})
	if w := f.gate.Status().Windows; len(w) != 1 || w[0].Affected {
		t.Fatalf("open window %v, want one not affected", w)
	}
	f.step(tick, f.healthy())
	f.step(10*time.Second, f.healthy())
	if w := f.gate.Status().Windows; len(w) != 0 {
		t.Fatalf("windows %v after the close, want none kept", w)
	}
	status, _ := PolicyStatus("p", []PodState{statePod("a", true, PostureAllow, false, "p")}, f.gate.Status())
	if status.FailOpenWindows != nil {
		t.Fatalf("an allow pod bound later lists %v", status.FailOpenWindows)
	}
}

// A gateway slow to start on a new node opens a window with no binding. It is
// not listed until an allow binding fails open in it, and then it starts there.
func TestGateWindowCountsOnceAnAllowBindingFailsOpen(t *testing.T) {
	f := newGateFixture(t)
	f.maps.bindings = map[uint64]Binding{}
	f.pods = nil
	f.step(0, Health{})
	allow := []PodState{statePod("a", true, PostureAllow, false, "p")}
	if status, _ := PolicyStatus("p", allow, f.gate.Status()); status.FailOpenWindows != nil {
		t.Fatalf("window with no binding listed: %v", status.FailOpenWindows)
	}
	// The reconciler binds an allow pod during the window (InitialGate: failing open).
	f.maps.bindings[300] = Binding{ID: 3, Gate: f.gate.InitialGate(PostureAllow)}
	f.step(tick, Health{})
	// It opens when it first counted: before that nothing could go direct.
	status, _ := PolicyStatus("p", allow, f.gate.Status())
	if len(status.FailOpenWindows) != 1 || status.FailOpenWindows[0].ClosedAt != nil || !status.FailOpenWindows[0].OpenedAt.Time.Equal(f.clock) {
		t.Fatalf("listed %v, want the open window from %v, when it first counted", status.FailOpenWindows, f.clock)
	}
}

// A lapsed lease lets every allow binding go direct, and a binding may have
// turned deny since: the window counts with any binding, and not with none.
func TestGateLapseCountsWithABinding(t *testing.T) {
	for name, tc := range map[string]struct {
		bindings map[uint64]Binding
		want     int
	}{
		"allow binding":     {map[uint64]Binding{100: {ID: 1}}, 1},
		"turned deny":       {map[uint64]Binding{200: {ID: 2, Posture: PostureDeny}}, 1},
		"no binding at all": {map[uint64]Binding{}, 0},
	} {
		f := newGateFixture(t)
		f.maps.bindings, f.pods = tc.bindings, nil
		f.step(0, f.healthy())
		f.maps.lapsed = true
		f.step(tick, f.healthy())
		f.step(10*time.Second, f.healthy())
		if got := f.gate.Status().Windows; len(got) != tc.want || (tc.want == 1 && !got[0].Affected) {
			t.Errorf("%s: windows %v, want %d affected", name, got, tc.want)
		}
	}
}

// With MaxGateWindows affected windows kept, a window that never counts does
// not push the oldest one out.
func TestGateUnaffectedWindowKeepsTheCap(t *testing.T) {
	f := newGateFixture(t)
	f.step(0, f.healthy())
	for i := 0; i < MaxGateWindows; i++ {
		f.step(time.Minute, Health{})
		f.step(tick, f.healthy())
		f.step(10*time.Second, f.healthy())
	}
	first := f.gate.Status().Windows[0]
	f.maps.bindings, f.pods = map[uint64]Binding{}, nil
	f.step(time.Minute, Health{})
	if got := f.gate.Status().Windows; len(got) != MaxGateWindows+1 || got[0] != first {
		t.Fatalf("open unaffected window: %d windows, first %v, want %d and %v", len(got), got[0], MaxGateWindows+1, first)
	}
	f.step(tick, f.healthy())
	f.step(10*time.Second, f.healthy())
	if got := f.gate.Status().Windows; len(got) != MaxGateWindows || got[0] != first {
		t.Fatalf("after the close: %d windows, first %v, want %d and %v", len(got), got[0], MaxGateWindows, first)
	}
}

// A pod bound during the window fails open at once (InitialGate): Bound marks
// the window before the status that follows the bind.
func TestGateBoundMarksTheWindow(t *testing.T) {
	f := newGateFixture(t)
	f.maps.bindings, f.pods = map[uint64]Binding{}, nil
	f.step(0, Health{})
	f.maps.bindings[300] = Binding{ID: 3, Gate: f.gate.InitialGate(PostureAllow)}
	pod := statePod("a", true, PostureAllow, false, "p")
	pod.BindingID, pod.New = 3, true
	if err := f.gate.Bound(context.Background(), []PodState{pod}); err != nil {
		t.Fatal(err)
	}
	if got := f.gate.Status().Windows; len(got) != 1 || !got[0].Affected {
		t.Fatalf("windows %v, want the open window affected", got)
	}
}

// A lapse found by the first renewal before the reconciler runs counts with
// the rows it left, even when the first reconcile deletes them (pods that
// ended while node-agent was down). Without Prime the rows are gone first.
func TestGatePrimeCountsALapseWhoseRowsGo(t *testing.T) {
	for name, prime := range map[string]bool{"primed": true, "not primed": false} {
		f := newGateFixture(t)
		f.maps.lapsed = true
		if prime {
			if err := f.gate.Prime(); err != nil {
				t.Fatal(err)
			}
		}
		// The first reconcile removes every row.
		f.maps.bindings, f.pods = map[uint64]Binding{}, nil
		f.step(0, f.healthy())
		f.step(10*time.Second, f.healthy())
		got := f.gate.Status().Windows
		if prime && (len(got) != 1 || !got[0].Affected || got[0].ClosedAt.IsZero()) {
			t.Errorf("%s: windows %v, want the lapse kept, closed", name, got)
		}
		if !prime && len(got) != 0 {
			t.Errorf("%s: windows %v, want none (the rows were gone)", name, got)
		}
	}
}

// A pod whose binding failed to write in part is reported not bound. A row
// written failing open lets it go direct, so Bound counts the window. With no
// row written, nothing could go direct, so it does not count: the check reads
// the rows, not the pod's binding id alone. Rows that cannot be read count.
func TestGateBoundCountsAPartlyWrittenBinding(t *testing.T) {
	for name, tc := range map[string]struct {
		row, want, readErr bool
	}{"row written": {true, true, false}, "no row": {false, false, false}, "rows not readable": {false, true, true}} {
		f := newGateFixture(t)
		f.maps.bindings, f.pods = map[uint64]Binding{}, nil
		f.step(0, Health{})
		if tc.readErr {
			f.maps.failBindings = 1
		}
		if tc.row {
			f.maps.bindings[300] = Binding{ID: 3, Posture: PostureAllow, Gate: f.gate.InitialGate(PostureAllow)}
		}
		pod := statePod("a", false, PostureAllow, false, "p")
		pod.BindingID = 3
		if err := f.gate.Bound(context.Background(), []PodState{pod}); (err != nil) != tc.readErr {
			t.Fatalf("%s: error %v", name, err)
		}
		if got := f.gate.Status().Windows; len(got) != 1 || got[0].Affected != tc.want {
			t.Errorf("%s: windows %v, want one with affected %v", name, got, tc.want)
		}
	}
}

// While recovering, a row bound now redirects (InitialGate gives
// GateRecovering): binding a pod, or writing it in part, does not count.
func TestGateBoundDoesNotCountWhileRecovering(t *testing.T) {
	f := newGateFixture(t)
	f.maps.bindings, f.pods = map[uint64]Binding{}, nil
	f.maps.renewErr = errors.New("no renewal yet") // keeps the window recovering
	_ = f.gate.Observe(context.Background(), Health{})
	_ = f.gate.Observe(context.Background(), f.healthy())
	f.clock = f.clock.Add(10 * time.Second)
	_ = f.gate.Observe(context.Background(), f.healthy())
	if got := f.gate.Status().State; got != GateRecovering {
		t.Fatalf("state %d, want recovering", got)
	}
	f.maps.bindings[300] = Binding{ID: 3, Posture: PostureAllow, Gate: f.gate.InitialGate(PostureAllow)}
	f.maps.bindings[400] = Binding{ID: 4, Posture: PostureAllow, Gate: GateFailingOpen}
	bound := statePod("a", true, PostureAllow, false, "p")
	bound.BindingID, bound.New = 3, true
	partly := statePod("b", false, PostureAllow, false, "p")
	partly.BindingID = 4
	_ = f.gate.Bound(context.Background(), []PodState{bound, partly})
	if got := f.gate.Status().Windows; len(got) != 1 || got[0].Affected {
		t.Fatalf("windows %v, want one not affected", got)
	}
}

// awaitPrimed retries until a renewal succeeds, and gives up after the limit.
func TestAwaitPrimed(t *testing.T) {
	calls := 0
	ok := awaitPrimed(context.Background(), func() error {
		calls++
		if calls < 3 {
			return errors.New("renewal failed")
		}
		return nil
	}, func() bool { return false }, time.Millisecond, time.Second, nil)
	if !ok || calls != 3 {
		t.Fatalf("ok %v after %d calls, want true after 3", ok, calls)
	}
	var reported int
	ok = awaitPrimed(context.Background(), func() error { return errors.New("down") }, func() bool { return false },
		time.Millisecond, 20*time.Millisecond, func(error) { reported++ })
	if ok || reported == 0 {
		t.Fatalf("ok %v, %d reports: want false after the limit, each failure reported", ok, reported)
	}
	// A round of the gate that renewed meanwhile ends the wait.
	if !awaitPrimed(context.Background(), func() error { return errors.New("down") }, func() bool { return true }, time.Millisecond, time.Second, nil) {
		t.Fatal("a renewal by another path did not end the wait")
	}
}
