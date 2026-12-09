package integration

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// atWithin runs one tick and fails if it does not return within d.
func (h *s7rReporter) atWithin(t *testing.T, d time.Duration, now time.Time, state startgate.ConnState, wantPatches ...string) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.state.State = state
		h.r.tick(t.Context(), now)
	}()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("tick at %s blocked past %v", state, d)
	}
	if len(h.patches) != len(wantPatches) {
		t.Fatalf("after %s: patches %v, want %v", state, h.patches, wantPatches)
	}
	for i := range wantPatches {
		if h.patches[i] != wantPatches[i] {
			t.Fatalf("after %s: patches %v, want %v", state, h.patches, wantPatches)
		}
	}
}

// rev-d NA-1 LOW-4: a slow taint removal does not stall the tick (the
// label and the metrics go on), at most one removal is in flight, and the
// retry pause and the one-removal-per-process rule are unchanged.
func TestFU31TaintRemovalDoesNotStallTick(t *testing.T) {
	h := newS7RReporter()
	var calls atomic.Int32
	release := make(chan error)
	started := make(chan struct{}, 2)
	var taintReports []error
	h.r.taint = &startupTaint{key: testStartupTaint, report: func(err error) { taintReports = append(taintReports, err) },
		remove: func(ctx context.Context) error {
			calls.Add(1)
			started <- struct{}{}
			select {
			case err := <-release:
				return err
			case <-ctx.Done():
				return ctx.Err()
			}
		}}
	now := time.Unix(1000, 0)
	// The removal blocks; the tick still returns and patches the label.
	h.atWithin(t, 2*time.Second, now, startgate.ConnConnected, "ready")
	// The worker has run (CodeRabbit #1263 r4857504614: no race with it).
	waitStarted(t, started)
	inFlight := h.r.taintBusy
	// While it is in flight: no second removal, and the metrics move on.
	h.atWithin(t, 2*time.Second, now.Add(5*time.Second), startgate.ConnConnecting, "ready")
	if cur, ok := h.metrics.StartGateStateValue(string(startgate.ConnConnecting)); !ok || !cur {
		t.Fatal("state metric not updated while a removal was in flight")
	}
	h.atWithin(t, 2*time.Second, now.Add(6*time.Second), startgate.ConnConnected, "ready")
	if n := calls.Load(); n != 1 || h.r.taintBusy != inFlight {
		t.Fatalf("%d removals, a new one started %v; want the first one only", n, h.r.taintBusy != inFlight)
	}
	// It fails: reported once, retried only after the pause.
	release <- errors.New("apiserver timeout")
	waitTaint(h)
	if len(taintReports) != 1 || !strings.Contains(taintReports[0].Error(), "retried in "+startupTaintRetry.String()) {
		t.Fatalf("taint reports %v", taintReports)
	}
	retryAt := h.r.taint.retryAt
	h.atWithin(t, 2*time.Second, retryAt.Add(-time.Millisecond), startgate.ConnConnected, "ready")
	waitTaint(h)
	if n := calls.Load(); n != 1 {
		t.Fatalf("retried before the pause: %d removals", n)
	}
	h.atWithin(t, 2*time.Second, retryAt, startgate.ConnConnected, "ready")
	waitStarted(t, started)
	release <- nil
	waitTaint(h)
	if n := calls.Load(); n != 2 || !h.r.taint.done {
		t.Fatalf("after the retry: %d removals, done %v", n, h.r.taint.done)
	}
	// Removed: nothing more, and a later Unavailable reports no kept taint.
	h.atWithin(t, 2*time.Second, retryAt.Add(time.Minute), startgate.ConnConnected, "ready")
	h.atWithin(t, 2*time.Second, retryAt.Add(2*time.Minute), startgate.ConnUnavailable, "ready", "unavailable")
	if h.r.taintBusy != nil || calls.Load() != 2 || len(h.errs) != 0 {
		t.Fatalf("after the removal: busy %v, %d removals, reports %v", h.r.taintBusy != nil, calls.Load(), h.errs)
	}
}

// LOW-4: a removal in flight ends with the reporter's ctx, and a tick after
// shutdown starts none.
func TestFU31TaintRemovalEndsWithCtx(t *testing.T) {
	h := newS7RReporter()
	var calls atomic.Int32
	started := make(chan struct{})
	h.r.taint = &startupTaint{key: testStartupTaint, report: func(error) { t.Error("reported at shutdown") },
		remove: func(ctx context.Context) error { calls.Add(1); close(started); <-ctx.Done(); return ctx.Err() }}
	ctx, cancel := context.WithCancel(t.Context())
	h.state.State = startgate.ConnConnected
	h.r.tick(ctx, time.Unix(1000, 0))
	<-started
	cancel()
	done := make(chan struct{})
	go func() { defer close(done); <-h.r.taintBusy }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the removal did not end with ctx")
	}
	h.r.tick(ctx, time.Unix(2000, 0))
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d removals, want 1 (none after shutdown)", n)
	}
}

// s7r F4: a value this run set is patched again after
// startGateLabelReassert, so a label changed or removed by another writer
// is put back; inside that period, and while Connecting, nothing is
// patched.
func TestFU31LabelReasserted(t *testing.T) {
	h := newS7RReporter()
	now := time.Unix(1000, 0)
	h.at(t, now, startgate.ConnConnected, "ready")
	h.at(t, now.Add(startGateLabelReassert-time.Second), startgate.ConnConnected, "ready")
	h.at(t, now.Add(startGateLabelReassert), startgate.ConnConnected, "ready", "ready")
	h.at(t, now.Add(startGateLabelReassert+time.Second), startgate.ConnConnected, "ready", "ready")
	// Connecting never patches, however long ago the value was set.
	h.at(t, now.Add(3*startGateLabelReassert), startgate.ConnConnecting, "ready", "ready")
	// Unavailable is re-asserted the same way.
	later := now.Add(4 * startGateLabelReassert)
	h.at(t, later, startgate.ConnUnavailable, "ready", "ready", "unavailable")
	h.at(t, later.Add(startGateLabelReassert-time.Second), startgate.ConnUnavailable, "ready", "ready", "unavailable")
	h.at(t, later.Add(startGateLabelReassert), startgate.ConnUnavailable, "ready", "ready", "unavailable", "unavailable")
	// A failed re-assert is reported and retried like any failed patch.
	h.patchFn = func(string) error { return errors.New("timeout") }
	at := later.Add(2 * startGateLabelReassert)
	h.at(t, at, startgate.ConnUnavailable, "ready", "ready", "unavailable", "unavailable", "unavailable")
	if len(h.errs) != 1 {
		t.Fatalf("reports %v", h.errs)
	}
	h.patchFn = nil
	h.at(t, at.Add(startGateLabelRetry-time.Second), startgate.ConnUnavailable, "ready", "ready", "unavailable", "unavailable", "unavailable")
	h.at(t, at.Add(startGateLabelRetry), startgate.ConnUnavailable, "ready", "ready", "unavailable", "unavailable", "unavailable", "unavailable")
}

// s7r F5: the tracker records when the last error happened; the status
// message, the kept-taint report and the bound show it.
func TestFU31LastErrorAt(t *testing.T) {
	now := time.Date(2026, 12, 9, 13, 20, 0, 0, time.UTC)
	c := startgate.NewConnTracker(func() time.Time { return now })
	if st := c.Status(); !st.LastErrorAt.IsZero() {
		t.Fatalf("no error yet, at %v", st.LastErrorAt)
	}
	c.Closed(0, errors.New("dial unix /var/run/nri/nri.sock: no such file"))
	if st := c.Status(); !st.LastErrorAt.Equal(now) {
		t.Fatalf("Closed: at %v, want %v", st.LastErrorAt, now)
	}
	first := now
	now = now.Add(time.Hour)
	if st := c.Status(); !st.LastErrorAt.Equal(first) {
		t.Fatalf("the time moved without a new error: %v", st.LastErrorAt)
	}
	c.Refused(1, errors.New("refused"))
	if st := c.Status(); st.LastError != "refused" || !st.LastErrorAt.Equal(now) {
		t.Fatalf("Refused: %q at %v, want at %v", st.LastError, st.LastErrorAt, now)
	}

	conn := startgate.ConnStatus{State: startgate.ConnUnavailable, LastError: "no such file", LastErrorAt: first}
	got := s7rWrite(t, conn, true, t.Context(), s7rReport(metav1.ConditionTrue, "Reconciled"))
	cond, _ := s7rCondition(got.Status, StartGateUnavailableReason)
	if !strings.Contains(cond.Message, "last error (at 2026-12-09T13:20:00Z): no such file") {
		t.Fatalf("message %q", cond.Message)
	}
	// The time does not break the status bound with a long error.
	long := conn
	long.LastError = strings.Repeat("e", 4000)
	got = s7rWrite(t, long, true, t.Context(), s7rReport(metav1.ConditionTrue, "Reconciled"))
	cond, _ = s7rCondition(got.Status, StartGateUnavailableReason)
	if n := utf8.RuneCountInString(cond.Message); n > api.MaxStatusDiagnosticLength || got.Status.Truncated || !strings.HasSuffix(cond.Message, startGateGaps) {
		t.Fatalf("long error: %d runes, truncated %v, message %q", n, got.Status.Truncated, cond.Message)
	}
	// Unknown time: no note.
	conn.LastErrorAt = time.Time{}
	got = s7rWrite(t, conn, true, t.Context(), s7rReport(metav1.ConditionTrue, "Reconciled"))
	if cond, _ := s7rCondition(got.Status, StartGateUnavailableReason); !strings.Contains(cond.Message, "; last error: no such file") {
		t.Fatalf("message %q", cond.Message)
	}

	h := newS7RReporter()
	h.r.taint = &startupTaint{key: testStartupTaint, report: func(error) {}, remove: func(context.Context) error { return nil }}
	h.state = startgate.ConnStatus{LastError: "no such file", LastErrorAt: first}
	h.at(t, now, startgate.ConnUnavailable, "unavailable")
	if len(h.errs) != 1 || !strings.Contains(h.errs[0].Error(), "last error (at 2026-12-09T13:20:00Z): no such file") {
		t.Fatalf("kept-taint report %v", h.errs)
	}
}

// CodeRabbit #1263 r4857504637: a Connected registered inside the grace and
// lost before StableConnection goes straight to Unavailable (the grace is
// not restarted). A taint removal still in flight then must not hold back
// the unavailable label: the label is patched on that tick, and the kept-
// taint report follows once the removal ended, only if it did not remove
// the taint, and only while the gate is still Unavailable.
func TestFU31UnavailableLabelNotHeldByRemoval(t *testing.T) {
	// The tracker does go straight from Connected to Unavailable.
	at := time.Unix(1000, 0)
	c := startgate.NewConnTracker(func() time.Time { return at })
	c.Start()
	at = at.Add(startgate.ConnectGrace - time.Second)
	c.Registered(1)
	if st := c.Status(); st.State != startgate.ConnConnected {
		t.Fatalf("registered inside the grace: %s", st.State)
	}
	at = at.Add(time.Second)
	c.Lost(1)
	if st := c.Status(); st.State != startgate.ConnUnavailable {
		t.Fatalf("lost before StableConnection, past the grace: %s, want Unavailable", st.State)
	}

	for _, tc := range []struct {
		name       string
		removalErr error
		reconnect  bool
		wantReport bool
	}{
		{"removal failed", errors.New("apiserver timeout"), false, true},
		{"removal succeeded", nil, false, false},
		{"reconnected before it ended", errors.New("apiserver timeout"), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newS7RReporter()
			release := make(chan error)
			started := make(chan struct{}, 1)
			h.r.taint = &startupTaint{key: testStartupTaint, report: func(error) {},
				remove: func(ctx context.Context) error {
					started <- struct{}{}
					select {
					case err := <-release:
						return err
					case <-ctx.Done():
						return ctx.Err()
					}
				}}
			now := time.Unix(1000, 0)
			h.state.LastError = "connection lost"
			h.atWithin(t, 2*time.Second, now, startgate.ConnConnected, "ready")
			waitStarted(t, started)
			h.atWithin(t, 2*time.Second, now.Add(time.Second), startgate.ConnUnavailable, "ready", "unavailable")
			if len(h.errs) != 0 {
				t.Fatalf("kept-taint report before the removal ended: %v", h.errs)
			}
			patches := []string{"ready", "unavailable"}
			if tc.reconnect {
				h.atWithin(t, 2*time.Second, now.Add(2*time.Second), startgate.ConnConnected, "ready", "unavailable", "ready")
				patches = append(patches, "ready")
			}
			release <- tc.removalErr
			waitTaint(h)
			// A later removal (the reconnect case retries) ends at once, so
			// none is left running when the subtest ends.
			h.r.taint.remove = func(context.Context) error { return errors.New("apiserver timeout") }
			state := startgate.ConnUnavailable
			if tc.reconnect {
				state = startgate.ConnConnected
			}
			h.atWithin(t, 2*time.Second, now.Add(3*time.Second), state, patches...)
			h.atWithin(t, 2*time.Second, now.Add(4*time.Second), state, patches...)
			if got := len(h.errs); (got == 1) != tc.wantReport || got > 1 {
				t.Fatalf("kept-taint reports %v, want one: %v", h.errs, tc.wantReport)
			}
			if tc.wantReport && !strings.Contains(h.errs[0].Error(), "startup taint "+testStartupTaint) {
				t.Fatalf("report %v", h.errs[0])
			}
		})
	}
}

// waitStarted waits for a removal to have started.
func waitStarted(t *testing.T, started <-chan struct{}) {
	t.Helper()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the removal did not start")
	}
}

// waitTaint waits for the removal in flight, if any, to end.
func waitTaint(h *s7rReporter) {
	if h.r.taintBusy != nil {
		<-h.r.taintBusy
	}
}
