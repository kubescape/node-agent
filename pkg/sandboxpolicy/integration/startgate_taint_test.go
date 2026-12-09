package integration

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const testStartupTaint = "sandbox.kubescape.io/start-gate-not-ready"

// taintNode is a fake Node with the startup taint and two others: another
// key, and the same key with another effect (both must stay).
func taintNode() *corev1.Node {
	return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node"}, Spec: corev1.NodeSpec{Taints: []corev1.Taint{
		{Key: "other.example.com/keep", Value: "x", Effect: corev1.TaintEffectNoSchedule},
		{Key: testStartupTaint, Effect: corev1.TaintEffectNoSchedule},
		{Key: testStartupTaint, Effect: corev1.TaintEffectNoExecute},
	}}}
}

func nodeTaints(t *testing.T, client *fake.Clientset) []string {
	t.Helper()
	n, err := client.CoreV1().Nodes().Get(t.Context(), "node", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, taint := range n.Spec.Taints {
		out = append(out, taint.Key+":"+string(taint.Effect))
	}
	return out
}

var keptTaints = []string{"other.example.com/keep:NoSchedule", testStartupTaint + ":NoExecute"}

// The patch removes only the configured key with effect NoSchedule; an
// absent taint is success.
func TestN3RemoveNodeTaintOnlyTheKey(t *testing.T) {
	client := fake.NewClientset(taintNode())
	if err := removeNodeTaint(t.Context(), client, "node", testStartupTaint); err != nil {
		t.Fatal(err)
	}
	if got := nodeTaints(t, client); !slices.Equal(got, keptTaints) {
		t.Fatalf("taints %v, want %v", got, keptTaints)
	}
	if err := removeNodeTaint(t.Context(), client, "node", testStartupTaint); err != nil {
		t.Fatalf("an absent taint: %v", err)
	}
}

// A concurrent change of the taints between the read and the patch fails
// the patch's test op; the next try removes the taint and keeps the change.
func TestN3RemoveNodeTaintConflictRetried(t *testing.T) {
	client := fake.NewClientset(taintNode())
	raced := false
	client.PrependReactor("patch", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
		if !raced {
			raced = true
			n, _ := client.Tracker().Get(schema.GroupVersionResource{Version: "v1", Resource: "nodes"}, "", "node")
			node := n.(*corev1.Node).DeepCopy()
			node.Spec.Taints = append(node.Spec.Taints, corev1.Taint{Key: "late.example.com/added", Effect: corev1.TaintEffectNoSchedule})
			if err := client.Tracker().Update(schema.GroupVersionResource{Version: "v1", Resource: "nodes"}, node, ""); err != nil {
				t.Fatal(err)
			}
		}
		return false, nil, nil
	})
	var reports []error
	// A frozen clock: the removal takes no time, so the pause boundaries
	// below are exact.
	frozen := time.Unix(0, 0)
	tr := &startupTaint{key: testStartupTaint, report: func(err error) { reports = append(reports, err) },
		clock:  func() time.Time { return frozen },
		remove: func(ctx context.Context) error { return removeNodeTaint(ctx, client, "node", testStartupTaint) }}
	now := time.Unix(1000, 0)
	tr.try(t.Context(), now)
	if tr.done || len(reports) != 1 {
		t.Fatalf("a raced patch: done %v, reports %v", tr.done, reports)
	}
	tr.try(t.Context(), now.Add(startupTaintRetry-time.Millisecond))
	if tr.done {
		t.Fatal("retried before the backoff")
	}
	tr.try(t.Context(), now.Add(startupTaintRetry))
	want := append(slices.Clone(keptTaints), "late.example.com/added:NoSchedule")
	if got := nodeTaints(t, client); !tr.done || !slices.Equal(got, want) {
		t.Fatalf("after the retry: done %v, taints %v, want %v", tr.done, got, want)
	}
}

// try: Forbidden is reported with the backoff doubling to its cap; a
// success ends it; an ended ctx neither removes nor reports.
func TestN3StartupTaintTryBackoffAndShutdown(t *testing.T) {
	forbidden := apierrors.NewForbidden(schema.GroupResource{Resource: "nodes"}, "node", errors.New("cannot patch resource nodes"))
	calls := 0
	var reports []error
	fail := true
	tr := &startupTaint{key: testStartupTaint, report: func(err error) { reports = append(reports, err) },
		remove: func(context.Context) error {
			calls++
			if fail {
				return forbidden
			}
			return nil
		}}
	now := time.Unix(1000, 0)
	var pauses []time.Duration
	for range 8 {
		tr.try(t.Context(), now)
		pauses = append(pauses, tr.retry)
		now = tr.retryAt
	}
	s := time.Second
	if want := []time.Duration{s, 2 * s, 4 * s, 8 * s, 16 * s, 32 * s, time.Minute, time.Minute}; !slices.Equal(pauses, want) {
		t.Fatalf("pauses %v, want %v", pauses, want)
	}
	if len(reports) != 8 || !apierrors.IsForbidden(reports[0]) || !strings.Contains(reports[0].Error(), testStartupTaint) {
		t.Fatalf("reports %v", reports)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	tr.try(ctx, now)
	if calls != 8 || len(reports) != 8 {
		t.Fatalf("after shutdown: %d calls, %d reports", calls, len(reports))
	}
	// A removal cancelled by shutdown is not reported either.
	during, cancelDuring := context.WithCancel(t.Context())
	defer cancelDuring()
	tr.remove = func(context.Context) error { calls++; cancelDuring(); return context.Canceled }
	tr.try(during, now)
	if calls != 9 || len(reports) != 8 {
		t.Fatalf("cancelled during the removal: %d calls, %d reports", calls, len(reports))
	}
	fail = false
	tr.remove = func(context.Context) error { calls++; return nil }
	tr.try(t.Context(), now)
	tr.try(t.Context(), now.Add(time.Hour))
	if !tr.done || calls != 10 {
		t.Fatalf("after a success: done %v, %d calls (one more)", tr.done, calls)
	}
}

// D3: the reporter removes the taint on Connected only. Connecting never
// removes it; Unavailable keeps it and reports why, once per entry.
func TestN3ReporterRemovesTaintOnConnectedOnly(t *testing.T) {
	h := newS7RReporter()
	calls := 0
	var taintReports []error
	h.r.taint = &startupTaint{key: testStartupTaint, report: func(err error) { taintReports = append(taintReports, err) },
		remove: func(context.Context) error { calls++; return nil }}
	now := time.Unix(1000, 0)
	h.state.LastError = "dial unix /var/run/nri/nri.sock: no such file"
	h.at(t, now, startgate.ConnConnecting)
	h.at(t, now, startgate.ConnUnavailable, "unavailable")
	h.at(t, now, startgate.ConnUnavailable, "unavailable")
	if calls != 0 {
		t.Fatalf("removed %d times before Connected", calls)
	}
	if len(h.errs) != 1 || !strings.Contains(h.errs[0].Error(), "startup taint "+testStartupTaint) || !strings.Contains(h.errs[0].Error(), "no such file") {
		t.Fatalf("Unavailable reports %v, want one naming the kept taint and the last error", h.errs)
	}
	h.at(t, now, startgate.ConnConnecting, "unavailable")
	if calls != 0 {
		t.Fatal("removed on Connecting")
	}
	h.at(t, now, startgate.ConnConnected, "unavailable", "ready")
	h.r.taintIdle(t.Context(), true) // the removal runs on its own goroutine
	if calls != 1 || !h.r.taint.done {
		t.Fatalf("on Connected: %d removals, done %v", calls, h.r.taint.done)
	}
	// Removed once per process: a later Unavailable reports no kept taint
	// and a later Connected removes nothing.
	h.at(t, now, startgate.ConnUnavailable, "unavailable", "ready", "unavailable")
	h.at(t, now, startgate.ConnConnected, "unavailable", "ready", "unavailable", "ready")
	if calls != 1 || len(h.errs) != 1 {
		t.Fatalf("after the removal: %d removals, reports %v", calls, h.errs)
	}
}

// No key: no remover, the reporter and the gate-off path do nothing.
func TestN3EmptyKeyDoesNothing(t *testing.T) {
	s := &Service{}
	if s.newStartupTaint() != nil {
		t.Fatal("a remover without a key")
	}
	h := newS7RReporter()
	h.at(t, time.Unix(1000, 0), startgate.ConnConnected, "ready")
}

// Gate off: the stale taint is removed at start (and only the key), and the
// loop stops; a shutdown stops a loop that keeps failing.
func TestN3GateOffRemovesStaleTaint(t *testing.T) {
	client := fake.NewClientset(taintNode())
	s := &Service{options: ServiceOptions{Kubernetes: client, NodeName: "node", StartupTaint: testStartupTaint}}
	done := make(chan struct{})
	go func() { defer close(done); s.removeStaleStartupTaint(t.Context(), s.newStartupTaint()) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the gate-off removal did not finish")
	}
	if got := nodeTaints(t, client); !slices.Equal(got, keptTaints) {
		t.Fatalf("taints %v, want %v", got, keptTaints)
	}

	ctx, cancel := context.WithCancel(t.Context())
	failing := &startupTaint{key: testStartupTaint, report: func(error) {}, remove: func(context.Context) error { return errors.New("network down") }}
	done = make(chan struct{})
	go func() { defer close(done); s.removeStaleStartupTaint(ctx, failing) }()
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("shutdown did not stop the retries")
	}
}

// Through Service.Start with the gate off: the configured stale taint is
// removed, and only it.
func TestN3ServiceGateOffRemovesStaleTaint(t *testing.T) {
	s, _ := s7rService(t, "")
	client := fake.NewClientset(taintNode())
	s.options.Kubernetes, s.options.StartupTaint = client, testStartupTaint
	s7rStartClose(t, s)
	deadline := time.Now().Add(10 * time.Second)
	for !slices.Equal(nodeTaints(t, client), keptTaints) {
		if time.Now().After(deadline) {
			t.Fatalf("taints %v, want %v", nodeTaints(t, client), keptTaints)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// rev-d MEDIUM-1: with the gate on, failed (enable error: Unavailable) or
// not connected yet (a plugin, Connecting), the reporter keeps the taint:
// the gate-off removal never runs. The failed gate reports the kept taint.
func TestN3GateOnOrFailedKeepsTaint(t *testing.T) {
	for _, name := range []string{"enable failed", "plugin connecting"} {
		t.Run(name, func(t *testing.T) {
			var s *Service
			if name == "enable failed" {
				s, _ = s7rService(t, "")
				_ = s.recordStartGateEnable(errors.New("host /proc is not node-agent's PID namespace"))
			} else {
				requireStartGateBuildable(t)
				var inner *nriTestBackend
				s, inner = nriTestService(t)
				p, err := startgate.NewPlugin(readyNRIGate(t, s, inner), startgate.Options{})
				if err != nil {
					t.Fatal(err)
				}
				s.nriPlugin.Store(p)
			}
			client := fake.NewClientset(taintNode())
			var mu sync.Mutex
			var reports []string
			s.options.Kubernetes, s.options.NodeName, s.options.StartupTaint = client, "node", testStartupTaint
			s.options.OnError = func(err error) {
				mu.Lock()
				defer mu.Unlock()
				reports = append(reports, err.Error())
			}
			gateOff := false
			saved := logStartupTaintGateOff
			logStartupTaintGateOff = func(string) { gateOff = true }
			t.Cleanup(func() { logStartupTaintGateOff = saved })
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			s.startStartGateReporting(ctx)
			// The gate-off path logs synchronously, before its remover starts.
			if gateOff {
				t.Fatal("the gate-off taint remover started with the gate on")
			}
			hasKept := func() bool {
				mu.Lock()
				defer mu.Unlock()
				return slices.ContainsFunc(reports, func(r string) bool { return strings.Contains(r, "startup taint "+testStartupTaint+":NoSchedule kept") })
			}
			if name == "enable failed" {
				// The first tick (at once) reports the kept taint.
				waitFor(t, hasKept, "the Unavailable reason was not reported")
			}
			// Two reporter ticks (at once and after startGateWatchInterval):
			// a removal on a tick would have happened by now (rev-d LOW-5:
			// was a fixed 2.5 s sleep per case).
			time.Sleep(startGateWatchInterval + 200*time.Millisecond)
			want := append([]string{testStartupTaint + ":NoSchedule"}, keptTaints...)
			slices.Sort(want)
			got := nodeTaints(t, client)
			slices.Sort(got)
			if !slices.Equal(got, want) || gateOff {
				t.Fatalf("taints %v (want %v), gate-off path %v", got, want, gateOff)
			}
			kept := hasKept()
			if name == "enable failed" && !kept {
				t.Fatalf("the Unavailable reason was not reported: %q", reports)
			}
			if name == "plugin connecting" && kept {
				t.Fatalf("Connecting reported a kept taint: %q", reports)
			}
		})
	}
}

// rev-d LOW-1: the gate-off loop keeps trying after a failure until the
// taint is removed; LOW-3: it warns that the taint is configured with the
// gate off.
func TestN3GateOffRetriesUntilRemoved(t *testing.T) {
	s, _ := s7rService(t, "")
	client := fake.NewClientset(taintNode())
	var failures atomic.Int32
	client.PrependReactor("patch", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
		if failures.Load() < 2 {
			failures.Add(1)
			return true, nil, errors.New("connection refused")
		}
		return false, nil, nil
	})
	s.options.Kubernetes, s.options.StartupTaint = client, testStartupTaint
	var warned []string
	saved := logStartupTaintGateOff
	logStartupTaintGateOff = func(key string) { warned = append(warned, key) }
	t.Cleanup(func() { logStartupTaintGateOff = saved })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.startStartGateReporting(ctx)
	if !slices.Equal(warned, []string{testStartupTaint}) {
		t.Fatalf("gate-off warnings %v", warned)
	}
	deadline := time.Now().Add(15 * time.Second)
	for !slices.Equal(nodeTaints(t, client), keptTaints) {
		if time.Now().After(deadline) {
			t.Fatalf("after %d failures: taints %v", failures.Load(), nodeTaints(t, client))
		}
		time.Sleep(20 * time.Millisecond)
	}
	if failures.Load() != 2 {
		t.Fatalf("%d failed patches, want 2 before the removal", failures.Load())
	}
}

// CodeRabbit #1245: the retry pause runs from the removal's end, so a
// removal that takes longer than the pause (a 10 s timeout against a 1 s
// pause) is not retried at once on the next tick.
func TestN3RetryPauseFromRemovalEnd(t *testing.T) {
	wall := time.Unix(5000, 0)
	calls := 0
	tr := &startupTaint{key: testStartupTaint, report: func(error) {},
		clock: func() time.Time { return wall },
		remove: func(context.Context) error {
			calls++
			wall = wall.Add(startupTaintTimeout)
			return errors.New("context deadline exceeded")
		}}
	now := time.Unix(1000, 0)
	tr.try(t.Context(), now)
	end := now.Add(startupTaintTimeout)
	if want := end.Add(startupTaintRetry); !tr.retryAt.Equal(want) {
		t.Fatalf("retryAt %v, want the removal's end plus the pause %v", tr.retryAt, want)
	}
	// The next tick after the slow removal: still inside the pause.
	tr.try(t.Context(), end.Add(startupTaintRetry-time.Millisecond))
	if calls != 1 {
		t.Fatalf("retried %d times inside the pause", calls-1)
	}
	tr.try(t.Context(), end.Add(startupTaintRetry))
	if calls != 2 {
		t.Fatalf("not retried after the pause: %d calls", calls)
	}
}

// rev-d LOW-6 on #1245: a clock that goes backwards during the removal
// counts as no time taken: the pause runs from the tick, never shorter
// than the reported one.
func TestN3RetryPauseClampsBackwardClock(t *testing.T) {
	wall := time.Unix(5000, 0)
	tr := &startupTaint{key: testStartupTaint, report: func(error) {},
		clock: func() time.Time { return wall },
		remove: func(context.Context) error {
			wall = wall.Add(-time.Hour)
			return errors.New("patch failed")
		}}
	now := time.Unix(1000, 0)
	tr.try(t.Context(), now)
	if want := now.Add(startupTaintRetry); !tr.retryAt.Equal(want) {
		t.Fatalf("retryAt %v, want the tick plus the pause %v", tr.retryAt, want)
	}
}
