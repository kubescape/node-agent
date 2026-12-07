package integration

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/kubescape/node-agent/pkg/metricsmanager"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func s7rReport(ready metav1.ConditionStatus, reason string) *api.SandboxPolicyNodeStatus {
	return &api.SandboxPolicyNodeStatus{Spec: api.SandboxPolicyNodeStatusSpec{PolicyRef: api.SandboxPolicyReference{Kind: "SandboxPolicy", Name: "p1", UID: "p1"}},
		Status: &api.NodeStatus{Conditions: []metav1.Condition{{Type: "Ready", Status: ready, Reason: reason}, {Type: "Degraded", Status: metav1.ConditionFalse, Reason: "NoRecentFailures"}}}}
}

func s7rCondition(st *api.NodeStatus, typ string) (metav1.Condition, bool) {
	for _, c := range st.Conditions {
		if c.Type == typ {
			return c, true
		}
	}
	return metav1.Condition{}, false
}

// s7rWrite writes one report through a startGateStatusWriter whose gate is
// conn (ok false: gate off) and returns what reached the inner writer.
func s7rWrite(t *testing.T, conn startgate.ConnStatus, ok bool, ctx context.Context, in *api.SandboxPolicyNodeStatus) *api.SandboxPolicyNodeStatus {
	t.Helper()
	inner := &captureStatus{}
	w := startGateStatusWriter{inner: inner, conn: func() (startgate.ConnStatus, bool) { return conn, ok }, nodeRuntime: "containerd://1.7.27"}
	if err := w.WriteStatus(ctx, in); err != nil || len(inner.got) != 1 {
		t.Fatalf("write: %v (%d writes)", err, len(inner.got))
	}
	return inner.got[0]
}

// Design §12.2, owner NRI-Q1: with the gate off, and while it is connected,
// the report passes unchanged (the same object).
func TestS7RStatusGateOffOrConnectedUnchanged(t *testing.T) {
	strict := sandboxpolicy.WithPolicyGate(t.Context(), sandboxpolicy.PolicyGateStrict)
	in := s7rReport(metav1.ConditionTrue, "Reconciled")
	if got := s7rWrite(t, startgate.ConnStatus{State: startgate.ConnUnavailable, LastError: "x"}, false, strict, in); got != in {
		t.Fatal("gate off: report changed")
	}
	if got := s7rWrite(t, startgate.ConnStatus{State: startgate.ConnConnected, LastError: "old"}, true, strict, in); got != in {
		t.Fatal("connected: report changed")
	}
	// The service with no plugin reports the gate off.
	if _, ok := (&Service{}).startGateConn(); ok {
		t.Fatal("no plugin: gate reported on")
	}
	inner := &captureStatus{}
	w := startGateStatusWriter{inner: inner, states: (&Service{}).startGateStatus, evicted: (&Service{}).startGateEvicted, conn: (&Service{}).startGateConn}
	if err := w.WriteStatus(strict, in); err != nil || inner.got[0] != in {
		t.Fatalf("service with the gate off changed the report (%v)", err)
	}
}

// Connecting: StartGateUnavailable Unknown (StartGateConnecting); Ready and
// Degraded unchanged, Strict too.
func TestS7RStatusConnecting(t *testing.T) {
	for _, class := range []sandboxpolicy.PolicyGateClass{sandboxpolicy.PolicyGateStrict, sandboxpolicy.PolicyGateAudit} {
		in := s7rReport(metav1.ConditionTrue, "Reconciled")
		got := s7rWrite(t, startgate.ConnStatus{State: startgate.ConnConnecting, LastError: "dial unix /var/run/nri/nri.sock: connect: no such file or directory"}, true, sandboxpolicy.WithPolicyGate(t.Context(), class), in)
		c, ok := s7rCondition(got.Status, StartGateUnavailableReason)
		if !ok || c.Status != metav1.ConditionUnknown || c.Reason != StartGateConnectingReason || !strings.Contains(c.Message, "containerd://1.7.27") || !strings.Contains(c.Message, "no such file") {
			t.Fatalf("class %v: condition %+v (%v)", class, c, ok)
		}
		if r, _ := s7rCondition(got.Status, "Ready"); r.Status != metav1.ConditionTrue {
			t.Fatalf("class %v: Ready changed while connecting: %+v", class, r)
		}
		if d, _ := s7rCondition(got.Status, "Degraded"); d.Status != metav1.ConditionFalse {
			t.Fatalf("class %v: Degraded changed while connecting: %+v", class, d)
		}
		if len(in.Status.Conditions) != 2 {
			t.Fatal("the writer changed its input instead of a copy")
		}
	}
}

// Unavailable: the condition True naming the runtime, the last error and the
// §12.4 gaps; a Strict policy (and an undescribed write, fail-closed) is
// Degraded and never Ready; an Audit policy gets only the condition; an Off
// policy nothing.
func TestS7RStatusUnavailable(t *testing.T) {
	conn := startgate.ConnStatus{State: startgate.ConnUnavailable, LastError: "start gate: NRI connection: dial unix /var/run/nri/nri.sock: connect: no such file or directory"}
	for _, tc := range []struct {
		name       string
		ctx        context.Context
		wantStrict bool
		wantCond   bool
	}{
		{"strict", sandboxpolicy.WithPolicyGate(t.Context(), sandboxpolicy.PolicyGateStrict), true, true},
		{"undescribed", t.Context(), true, true},
		{"audit", sandboxpolicy.WithPolicyGate(t.Context(), sandboxpolicy.PolicyGateAudit), false, true},
		{"off", sandboxpolicy.WithPolicyGate(t.Context(), sandboxpolicy.PolicyGateOff), false, false},
	} {
		got := s7rWrite(t, conn, true, tc.ctx, s7rReport(metav1.ConditionTrue, "Reconciled"))
		c, ok := s7rCondition(got.Status, StartGateUnavailableReason)
		if ok != tc.wantCond {
			t.Fatalf("%s: condition present %v", tc.name, ok)
		}
		if ok {
			if c.Status != metav1.ConditionTrue || c.Reason != StartGateUnavailableReason {
				t.Fatalf("%s: condition %+v", tc.name, c)
			}
			for _, want := range []string{"containerd://1.7.27", "no such file or directory", "early fork", "node-agent is down", "required_plugins"} {
				if !strings.Contains(c.Message, want) {
					t.Fatalf("%s: message %q lacks %q", tc.name, c.Message, want)
				}
			}
			// IG #44's fix is pinned: slot loss is not named.
			if strings.Contains(c.Message, "slot") {
				t.Fatalf("%s: message names the fixed slot loss: %q", tc.name, c.Message)
			}
		}
		r, _ := s7rCondition(got.Status, "Ready")
		d, _ := s7rCondition(got.Status, "Degraded")
		if tc.wantStrict {
			if r.Status != metav1.ConditionFalse || r.Reason != StartGateUnavailableReason {
				t.Fatalf("%s: Strict Ready %+v", tc.name, r)
			}
			if d.Status != metav1.ConditionTrue || !slices.Contains(strings.Split(d.Reason, ","), StartGateUnavailableReason) {
				t.Fatalf("%s: Strict Degraded %+v", tc.name, d)
			}
		} else if r.Status != metav1.ConditionTrue || d.Status != metav1.ConditionFalse {
			t.Fatalf("%s: Ready %+v Degraded %+v changed", tc.name, r, d)
		}
	}
	// A Strict policy already NotReady keeps its more specific reason, and
	// an existing Degraded keeps its reasons; a stop report keeps its Ready.
	got := s7rWrite(t, conn, true, t.Context(), s7rReport(metav1.ConditionFalse, "BindingPending"))
	if r, _ := s7rCondition(got.Status, "Ready"); r.Status != metav1.ConditionFalse || r.Reason != "BindingPending" {
		t.Fatalf("NotReady reason replaced: %+v", r)
	}
	got = s7rWrite(t, conn, true, t.Context(), s7rReport(metav1.ConditionFalse, sandboxpolicy.AgentStoppingReason))
	if r, _ := s7rCondition(got.Status, "Ready"); r.Reason != sandboxpolicy.AgentStoppingReason {
		t.Fatalf("stop report Ready replaced: %+v", r)
	}
	unknown := s7rReport(metav1.ConditionUnknown, "Pending")
	got = s7rWrite(t, conn, true, t.Context(), unknown)
	if r, _ := s7rCondition(got.Status, "Ready"); r.Status != metav1.ConditionFalse {
		t.Fatalf("Strict Ready Unknown not demoted: %+v", r)
	}
}

// The condition message fits the status bound with a long last error, and
// keeps the gaps (the error is cut, not them).
func TestS7RStatusMessageBound(t *testing.T) {
	conn := startgate.ConnStatus{State: startgate.ConnUnavailable, LastError: strings.Repeat("e", 4000)}
	got := s7rWrite(t, conn, true, t.Context(), s7rReport(metav1.ConditionTrue, "Reconciled"))
	c, _ := s7rCondition(got.Status, StartGateUnavailableReason)
	if n := utf8.RuneCountInString(c.Message); n > api.MaxStatusDiagnosticLength || got.Status.Truncated {
		t.Fatalf("message %d runes, truncated %v", n, got.Status.Truncated)
	}
	if !strings.HasSuffix(c.Message, startGateGaps) {
		t.Fatalf("gaps cut: %q", c.Message)
	}
}

// The runtime: NRI Configure's name and version while connected, the Node's
// containerRuntimeVersion otherwise.
func TestS7RRuntimeName(t *testing.T) {
	for _, tc := range []struct {
		conn startgate.ConnStatus
		node string
		want string
	}{
		{startgate.ConnStatus{State: startgate.ConnConnected, Runtime: "containerd", Version: "v2.1.0"}, "containerd://1.7.27", "containerd v2.1.0"},
		{startgate.ConnStatus{State: startgate.ConnConnecting, Runtime: "containerd", Version: "v2.1.0"}, "containerd://1.7.27", "containerd://1.7.27"},
		{startgate.ConnStatus{State: startgate.ConnUnavailable}, "cri-o://1.29.1", "cri-o://1.29.1"},
		{startgate.ConnStatus{State: startgate.ConnUnavailable}, "", "unknown runtime"},
	} {
		if got := startGateRuntime(tc.conn, tc.node); got != tc.want {
			t.Fatalf("%+v %q: %q, want %q", tc.conn, tc.node, got, tc.want)
		}
	}
}

// s7rReporter is a reporter over a scripted state and a recorded patch.
type s7rReporter struct {
	r       *startGateReporter
	state   startgate.ConnStatus
	patches []string
	errs    []error
	patchFn func(string) error
	metrics *metricsmanager.MetricsMock
}

func newS7RReporter() *s7rReporter {
	h := &s7rReporter{metrics: metricsmanager.NewMetricsMock()}
	h.r = &startGateReporter{
		conn: func() startgate.ConnStatus { return h.state },
		patch: func(_ context.Context, v string) error {
			h.patches = append(h.patches, v)
			if h.patchFn != nil {
				return h.patchFn(v)
			}
			return nil
		},
		metrics: h.metrics,
		report:  func(err error) { h.errs = append(h.errs, err) },
	}
	return h
}

func (h *s7rReporter) at(t *testing.T, now time.Time, state startgate.ConnState, wantPatches ...string) {
	t.Helper()
	h.state.State = state
	h.r.tick(t.Context(), now)
	if !slices.Equal(h.patches, wantPatches) {
		t.Fatalf("after %s: patches %v, want %v", state, h.patches, wantPatches)
	}
}

// Design §12.3, owner NRI-Q2: the label is patched only when the state is
// Connected (ready) or Unavailable (unavailable) and differs from what this
// run set; Connecting (a restart or a brief disconnect inside the grace)
// never patches.
func TestS7RLabelTransitions(t *testing.T) {
	now := time.Unix(1000, 0)
	h := newS7RReporter()
	h.at(t, now, startgate.ConnConnecting)
	h.at(t, now, startgate.ConnConnecting)
	h.at(t, now, startgate.ConnConnected, "ready")
	h.at(t, now, startgate.ConnConnected, "ready")
	h.at(t, now, startgate.ConnConnecting, "ready")
	h.at(t, now, startgate.ConnConnected, "ready")
	h.at(t, now, startgate.ConnUnavailable, "ready", "unavailable")
	h.at(t, now, startgate.ConnUnavailable, "ready", "unavailable")
	h.at(t, now, startgate.ConnConnecting, "ready", "unavailable")
	h.at(t, now, startgate.ConnConnected, "ready", "unavailable", "ready")

	// A restart: the new run inside the grace patches nothing; the label
	// the previous run set stays.
	h = newS7RReporter()
	for range 30 {
		h.at(t, now, startgate.ConnConnecting)
		now = now.Add(time.Second)
	}
	h.at(t, now, startgate.ConnConnected, "ready")
	// A run that never connects sets unavailable past the grace.
	h = newS7RReporter()
	h.at(t, now, startgate.ConnConnecting)
	h.at(t, now, startgate.ConnUnavailable, "unavailable")
}

// A patch RBAC denies is reported, not fatal, and retried after
// startGateLabelRetry (doubling for ready while it keeps failing); a
// different wanted value is tried at once.
func TestS7RLabelPatchDenied(t *testing.T) {
	now := time.Unix(1000, 0)
	h := newS7RReporter()
	forbidden := apierrors.NewForbidden(schema.GroupResource{Resource: "nodes"}, "node-1", errors.New("cannot patch resource nodes"))
	h.patchFn = func(string) error { return forbidden }
	h.at(t, now, startgate.ConnConnected, "ready")
	if len(h.errs) != 1 || !apierrors.IsForbidden(h.errs[0]) || !strings.Contains(h.errs[0].Error(), StartGateNodeLabel) {
		t.Fatalf("reported %v", h.errs)
	}
	h.at(t, now.Add(time.Second), startgate.ConnConnected, "ready")
	h.at(t, now.Add(startGateLabelRetry-time.Second), startgate.ConnConnected, "ready")
	h.at(t, now.Add(startGateLabelRetry), startgate.ConnConnected, "ready", "ready")
	h.at(t, now.Add(startGateLabelRetry+time.Second), startgate.ConnUnavailable, "ready", "ready", "unavailable")
	if len(h.errs) != 3 {
		t.Fatalf("reports %v", h.errs)
	}
	h.patchFn = nil
	// The failed unavailable (a new value, at startGateLabelRetry+1s) waits
	// startGateLabelRetry, not the ready value's grown pause.
	h.at(t, now.Add(2*startGateLabelRetry), startgate.ConnUnavailable, "ready", "ready", "unavailable")
	h.at(t, now.Add(2*startGateLabelRetry+time.Second), startgate.ConnUnavailable, "ready", "ready", "unavailable", "unavailable")
	h.at(t, now.Add(4*startGateLabelRetry), startgate.ConnUnavailable, "ready", "ready", "unavailable", "unavailable")
}

// F1 (rev-e): the retry pause of ready doubles from startGateLabelRetry up
// to startGateLabelRetryMax while patches fail, the report names the pause;
// unavailable always waits startGateLabelRetry, and a new wanted value or a
// success starts the pause over.
func TestS9FollowupLabelRetryBackoff(t *testing.T) {
	now := time.Unix(1000, 0)
	h := newS7RReporter()
	fail := true
	h.patchFn = func(string) error {
		if fail {
			return errors.New("timeout")
		}
		return nil
	}
	var pauses []time.Duration
	for range 6 {
		before := len(h.patches)
		h.r.tick(t.Context(), now)
		h.state.State = startgate.ConnConnected
		h.r.tick(t.Context(), now)
		if len(h.patches) != before+1 {
			t.Fatalf("at %v: patches %v, want one more", now, h.patches)
		}
		pause := h.r.retryAt.Sub(now)
		if !strings.Contains(h.errs[len(h.errs)-1].Error(), "retried in "+pause.String()) {
			t.Fatalf("report %q does not name the pause %v", h.errs[len(h.errs)-1], pause)
		}
		pauses = append(pauses, pause)
		// Not retried a second before the pause ends.
		h.r.tick(t.Context(), now.Add(pause-time.Second))
		if len(h.patches) != before+1 {
			t.Fatalf("retried before the pause %v ended", pause)
		}
		now = now.Add(pause)
	}
	m := time.Minute
	if want := []time.Duration{m, 2 * m, 4 * m, 8 * m, 10 * m, 10 * m}; !slices.Equal(pauses, want) {
		t.Fatalf("pauses %v, want %v", pauses, want)
	}
	// rev-d MEDIUM-1: Unavailable after the backed-off ready failures is
	// patched at once, and a failed unavailable patch is retried after
	// startGateLabelRetry, every time.
	pause := func() time.Duration { return h.r.retryAt.Sub(now) }
	now = now.Add(time.Second)
	n := len(h.patches)
	h.state.State = startgate.ConnUnavailable
	for i := range 3 {
		h.r.tick(t.Context(), now)
		if len(h.patches) != n+i+1 || h.patches[len(h.patches)-1] != StartGateLabelUnavailable {
			t.Fatalf("unavailable try %d: patches %v", i, h.patches)
		}
		if pause() != startGateLabelRetry {
			t.Fatalf("unavailable try %d: pause %v, want %v", i, pause(), startGateLabelRetry)
		}
		now = now.Add(startGateLabelRetry)
	}
	// Back to ready: patched at once, and the pause starts over (it does
	// not inherit the earlier 10 min).
	h.state.State = startgate.ConnConnected
	h.r.tick(t.Context(), now)
	if h.patches[len(h.patches)-1] != StartGateLabelReady || pause() != startGateLabelRetry {
		t.Fatalf("ready after unavailable: patches %v, pause %v", h.patches, pause())
	}
	now = now.Add(startGateLabelRetry)
	h.r.tick(t.Context(), now)
	if pause() != 2*startGateLabelRetry {
		t.Fatalf("second ready failure: pause %v, want %v", pause(), 2*startGateLabelRetry)
	}
	// A success resets the pause: the next ready failure waits startGateLabelRetry.
	fail = false
	now = now.Add(2 * startGateLabelRetry)
	h.r.tick(t.Context(), now)
	if h.r.labeled != StartGateLabelReady || h.r.retry != 0 {
		t.Fatalf("after a success: labeled %q, retry %v", h.r.labeled, h.r.retry)
	}
	fail = true
	h.state.State = startgate.ConnUnavailable
	now = now.Add(time.Second)
	h.r.tick(t.Context(), now)
	h.state.State = startgate.ConnConnected
	now = now.Add(time.Second)
	h.r.tick(t.Context(), now)
	if h.patches[len(h.patches)-1] != StartGateLabelReady || pause() != startGateLabelRetry {
		t.Fatalf("ready after a success: patches %v, pause %v", h.patches, pause())
	}
}

// F2 (rev-e): with ctx ended (shutdown), tick neither patches nor reports.
func TestS9FollowupTickAfterShutdown(t *testing.T) {
	h := newS7RReporter()
	h.state.State = startgate.ConnUnavailable
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	h.r.tick(ctx, time.Unix(1000, 0))
	if len(h.patches) != 0 || len(h.errs) != 0 {
		t.Fatalf("after shutdown: patches %v, reports %v", h.patches, h.errs)
	}
	h.at(t, time.Unix(1000, 0), startgate.ConnUnavailable, "unavailable")
}

// The state gauge is 1 for the current state only; disconnects are
// exported as deltas of the plugin's total.
func TestS7RMetrics(t *testing.T) {
	h := newS7RReporter()
	h.state.Disconnects = 2
	h.at(t, time.Unix(0, 0), startgate.ConnUnavailable, "unavailable")
	want := map[string]bool{"Connected": false, "Connecting": false, "Unavailable": true}
	for k, v := range want {
		if got, ok := h.metrics.StartGateStateValue(k); !ok || got != v {
			t.Fatalf("gauge %s = %v (set %v), want %v", k, got, ok, v)
		}
	}
	h.state.Disconnects = 3
	h.at(t, time.Unix(0, 0), startgate.ConnConnected, "unavailable", "ready")
	if got := h.metrics.SandboxPolicyCounter.Get("start_gate_disconnects"); got != 3 {
		t.Fatalf("disconnects %d", got)
	}
	if connected, _ := h.metrics.StartGateStateValue("Connected"); !connected {
		t.Fatal("gauge Connected is not 1 after the connection")
	}
	if unavailable, _ := h.metrics.StartGateStateValue("Unavailable"); unavailable {
		t.Fatal("gauge Unavailable is still 1 after the connection")
	}
}

// The patch is a merge patch of the start-gate key only: the Node's other
// labels are kept, and nothing else is sent.
func TestS7RPatchNodeLabel(t *testing.T) {
	client := fake.NewClientset(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-1", Labels: map[string]string{"keep": "me"}}})
	var patch k8stesting.PatchAction
	client.PrependReactor("patch", "nodes", func(a k8stesting.Action) (bool, runtime.Object, error) {
		patch = a.(k8stesting.PatchAction)
		return false, nil, nil
	})
	if err := patchNodeLabel(t.Context(), client, "node-1", StartGateNodeLabel, ptrTo(StartGateLabelReady)); err != nil {
		t.Fatal(err)
	}
	if patch == nil || patch.GetPatchType() != types.MergePatchType || string(patch.GetPatch()) != `{"metadata":{"labels":{"sandbox.kubescape.io/start-gate":"ready"}}}` {
		t.Fatalf("patch %v", patch)
	}
	node, err := client.CoreV1().Nodes().Get(t.Context(), "node-1", metav1.GetOptions{})
	if err != nil || node.Labels["keep"] != "me" || node.Labels[StartGateNodeLabel] != "ready" {
		t.Fatalf("node labels %v (%v)", node.Labels, err)
	}
	if n := len(client.Actions()); n != 2 {
		t.Fatalf("actions %v", client.Actions())
	}
	client.PrependReactor("patch", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "nodes"}, "node-1", errors.New("denied"))
	})
	if err := patchNodeLabel(t.Context(), client, "node-1", StartGateNodeLabel, ptrTo(StartGateLabelUnavailable)); !apierrors.IsForbidden(err) {
		t.Fatalf("denied patch: %v", err)
	}
}

func ptrTo[T any](v T) *T { return &v }

// rev-e HIGH-1, end to end: a flapping connection on the real state machine
// (registered 100 ms, dropped, 5 s apart) reaches Unavailable; the status
// then demotes Strict and the label is set to unavailable.
func TestS7RFlappingEndToEnd(t *testing.T) {
	now := time.Unix(1000, 0)
	tracker := startgate.NewConnTracker(func() time.Time { return now })
	tracker.Start()
	h := newS7RReporter()
	h.r.conn = tracker.Status
	var epoch uint64
	start := now
	for now.Sub(start) < 2*startgate.ConnectGrace {
		epoch++
		tracker.Registered(epoch)
		h.r.tick(t.Context(), now)
		now = now.Add(100 * time.Millisecond)
		tracker.Lost(epoch)
		h.r.tick(t.Context(), now)
		now = now.Add(5 * time.Second)
	}
	// The first brief registration (inside the grace) set ready; the
	// flapping then set unavailable, and no brief registration after the
	// grace set ready again.
	if !slices.Equal(h.patches, []string{"ready", "unavailable"}) {
		t.Fatalf("label patches %v", h.patches)
	}
	inner := &captureStatus{}
	w := startGateStatusWriter{inner: inner, conn: func() (startgate.ConnStatus, bool) { return tracker.Status(), true }, nodeRuntime: "containerd://2.1.0"}
	epoch++
	tracker.Registered(epoch) // connected right now, but not stable
	if err := w.WriteStatus(sandboxpolicy.WithPolicyGate(t.Context(), sandboxpolicy.PolicyGateStrict), s7rReport(metav1.ConditionTrue, "Reconciled")); err != nil {
		t.Fatal(err)
	}
	got := inner.got[0]
	if c, _ := s7rCondition(got.Status, StartGateUnavailableReason); c.Status != metav1.ConditionTrue {
		t.Fatalf("condition %+v", c)
	}
	if r, _ := s7rCondition(got.Status, "Ready"); r.Status != metav1.ConditionFalse || r.Reason != StartGateUnavailableReason {
		t.Fatalf("Strict Ready %+v", r)
	}
}

// s7rService is a started-able test service whose Node carries label (""
// none) on a fake clientset.
func s7rService(t *testing.T, label string) (*Service, *fake.Clientset) {
	t.Helper()
	s, _ := testService(t)
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node", Labels: map[string]string{"keep": "me"}}}
	if label != "" {
		node.Labels[StartGateNodeLabel] = label
	}
	client := fake.NewClientset(node)
	s.options.Kubernetes, s.options.NodeName, s.nodeStartGateLabel, s.nodeRuntime = client, "node", label, "containerd://1.7.27"
	s.snapshot = func(context.Context) ([]sandboxpolicy.Binding, error) { return nil, nil }
	return s, client
}

func s7rWaitLabel(t *testing.T, client *fake.Clientset, want string, present bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		node, err := client.CoreV1().Nodes().Get(t.Context(), "node", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		v, ok := node.Labels[StartGateNodeLabel]
		if ok == present && v == want && node.Labels["keep"] == "me" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("node labels %v, want %s present=%v", node.Labels, want, present)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func s7rStartClose(t *testing.T, s *Service) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer closeCancel()
		_ = s.Close(closeCtx)
	})
}

// rev-e HIGH-2 and the wiring MEDIUM: an enable failure while the gate is
// meant to be on is a static Unavailable carrying the error, through the
// service's own writer (Strict demoted) and its Start (the reporter sets
// the label to unavailable, replacing an earlier run's ready).
func TestS7REnableFailureReportedUnavailable(t *testing.T) {
	s, client := s7rService(t, StartGateLabelReady)
	enableErr := errors.New("host /proc is not node-agent's PID namespace")
	if err := s.recordStartGateEnable(enableErr); err != enableErr {
		t.Fatalf("recordStartGateEnable changed the error: %v", err)
	}
	st, ok := s.startGateConn()
	if !ok || st.State != startgate.ConnUnavailable || !strings.Contains(st.LastError, "PID namespace") {
		t.Fatalf("connection %+v ok %v", st, ok)
	}
	inner := &captureStatus{}
	if err := s.startGateWriter(inner).WriteStatus(sandboxpolicy.WithPolicyGate(t.Context(), sandboxpolicy.PolicyGateStrict), s7rReport(metav1.ConditionTrue, "Reconciled")); err != nil {
		t.Fatal(err)
	}
	c, _ := s7rCondition(inner.got[0].Status, StartGateUnavailableReason)
	r, _ := s7rCondition(inner.got[0].Status, "Ready")
	if c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, "PID namespace") || !strings.Contains(c.Message, "containerd://1.7.27") || r.Status != metav1.ConditionFalse {
		t.Fatalf("condition %+v Ready %+v", c, r)
	}
	s7rStartClose(t, s)
	s7rWaitLabel(t, client, StartGateLabelUnavailable, true)
	// A successful enable records nothing.
	other, _ := s7rService(t, "")
	if other.recordStartGateEnable(nil) != nil {
		t.Fatal("nil error changed")
	}
	if _, ok := other.startGateConn(); ok {
		t.Fatal("no enable failure, no plugin: gate reported on")
	}
}

// rev-e HIGH-2 (stale label): with the gate off, Start removes a label an
// earlier run left (the Node's other labels kept); with no such label it
// patches nothing; a Forbidden removal is not fatal.
func TestS7RGateOffRemovesStaleLabel(t *testing.T) {
	s, client := s7rService(t, StartGateLabelReady)
	s7rStartClose(t, s)
	s7rWaitLabel(t, client, "", false)

	s, client = s7rService(t, "")
	s7rStartClose(t, s)
	time.Sleep(100 * time.Millisecond)
	for _, a := range client.Actions() {
		if a.GetVerb() == "patch" {
			t.Fatalf("gate off without a label patched: %v", a)
		}
	}

	s, client = s7rService(t, StartGateLabelUnavailable)
	client.PrependReactor("patch", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "nodes"}, "node", errors.New("denied"))
	})
	s7rStartClose(t, s)
	deadline := time.Now().Add(10 * time.Second)
	for !slices.ContainsFunc(client.Actions(), func(a k8stesting.Action) bool { return a.GetVerb() == "patch" }) {
		if time.Now().After(deadline) {
			t.Fatal("no removal attempted")
		}
		time.Sleep(10 * time.Millisecond)
	}
	s7rWaitLabel(t, client, StartGateLabelUnavailable, true)
}

// The removal patch sets the key to null (merge patch) and nothing else.
func TestS7RRemoveLabelPatch(t *testing.T) {
	client := fake.NewClientset(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-1", Labels: map[string]string{"keep": "me", StartGateNodeLabel: "ready"}}})
	var patch k8stesting.PatchAction
	client.PrependReactor("patch", "nodes", func(a k8stesting.Action) (bool, runtime.Object, error) {
		patch = a.(k8stesting.PatchAction)
		return false, nil, nil
	})
	if err := patchNodeLabel(t.Context(), client, "node-1", StartGateNodeLabel, nil); err != nil {
		t.Fatal(err)
	}
	if string(patch.GetPatch()) != `{"metadata":{"labels":{"sandbox.kubescape.io/start-gate":null}}}` {
		t.Fatalf("patch %s", patch.GetPatch())
	}
}

// CodeRabbit #1240 4819299171: a failed ready patch stays pending while the
// gate is Connecting and is retried after startGateLabelRetry; a success, or
// Unavailable replacing it, ends it.
func TestS7RLabelPendingAcrossConnecting(t *testing.T) {
	now := time.Unix(1000, 0)
	h := newS7RReporter()
	fail := true
	h.patchFn = func(string) error {
		if fail {
			return errors.New("timeout")
		}
		return nil
	}
	h.at(t, now, startgate.ConnConnected, "ready")
	h.at(t, now.Add(time.Second), startgate.ConnConnecting, "ready")
	h.at(t, now.Add(startGateLabelRetry-time.Second), startgate.ConnConnecting, "ready")
	fail = false
	h.at(t, now.Add(startGateLabelRetry), startgate.ConnConnecting, "ready", "ready")
	h.at(t, now.Add(3*startGateLabelRetry), startgate.ConnConnecting, "ready", "ready")

	// Unavailable replaces the pending ready; Connecting then retries
	// nothing (CodeRabbit #1240 4819360785: the new reporter needs the
	// failing patch again, or no ready is ever pending).
	h = newS7RReporter()
	h.patchFn = func(string) error {
		if fail {
			return errors.New("timeout")
		}
		return nil
	}
	fail = true
	h.at(t, now, startgate.ConnConnected, "ready")
	if len(h.errs) != 1 || h.r.failed != StartGateLabelReady {
		t.Fatalf("first ready patch did not fail: errors %v, pending %q", h.errs, h.r.failed)
	}
	fail = false
	h.at(t, now.Add(time.Second), startgate.ConnUnavailable, "ready", "unavailable")
	h.at(t, now.Add(3*startGateLabelRetry), startgate.ConnConnecting, "ready", "unavailable")
}

// CodeRabbit #1240 4819299177: a patch that commits but returns an error
// leaves the label's value unknown, so when the state reverts inside the
// retry window the previous value is patched again: the Node never keeps
// unavailable while the gate is Connected (nor ready while Unavailable).
func TestS7RLabelCommittedThenErrored(t *testing.T) {
	now := time.Unix(1000, 0)
	client := fake.NewClientset(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node"}})
	h := newS7RReporter()
	var commitThenFail string
	h.patchFn = func(v string) error {
		if err := patchNodeLabel(t.Context(), client, "node", StartGateNodeLabel, &v); err != nil {
			return err
		}
		if v == commitThenFail {
			return errors.New("context deadline exceeded")
		}
		return nil
	}
	label := func() string {
		n, err := client.CoreV1().Nodes().Get(t.Context(), "node", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return n.Labels[StartGateNodeLabel]
	}
	h.at(t, now, startgate.ConnConnected, "ready")
	commitThenFail = StartGateLabelUnavailable
	h.at(t, now.Add(time.Second), startgate.ConnUnavailable, "ready", "unavailable")
	if label() != StartGateLabelUnavailable {
		t.Fatalf("label %q after the committed patch", label())
	}
	h.at(t, now.Add(2*time.Second), startgate.ConnConnected, "ready", "unavailable", "ready")
	if label() != StartGateLabelReady {
		t.Fatalf("label %q while Connected", label())
	}
	// The other direction: ready commits, then errors, then Unavailable.
	commitThenFail = StartGateLabelReady
	h.at(t, now.Add(3*time.Second), startgate.ConnUnavailable, "ready", "unavailable", "ready", "unavailable")
	h.at(t, now.Add(4*time.Second), startgate.ConnConnected, "ready", "unavailable", "ready", "unavailable", "ready")
	commitThenFail = ""
	h.at(t, now.Add(5*time.Second), startgate.ConnUnavailable, "ready", "unavailable", "ready", "unavailable", "ready", "unavailable")
	if label() != StartGateLabelUnavailable {
		t.Fatalf("label %q while Unavailable", label())
	}
}

// CodeRabbit #1242: a patch that fails because the run ended during it
// (shutdown) is not reported; while ctx is live a failure still is.
func TestS9FollowupPatchFailedAtShutdownNotReported(t *testing.T) {
	h := newS7RReporter()
	ctx, cancel := context.WithCancel(t.Context())
	h.patchFn = func(string) error {
		cancel()
		return context.Canceled
	}
	h.state.State = startgate.ConnUnavailable
	h.r.tick(ctx, time.Unix(1000, 0))
	if len(h.patches) != 1 || len(h.errs) != 0 {
		t.Fatalf("patch failed at shutdown: patches %v, reports %v", h.patches, h.errs)
	}
	forbidden := apierrors.NewForbidden(schema.GroupResource{Resource: "nodes"}, "node-1", errors.New("cannot patch resource nodes"))
	h.patchFn = func(string) error { return forbidden }
	h.at(t, time.Unix(1000, 0).Add(startGateLabelRetry), startgate.ConnUnavailable, "unavailable", "unavailable")
	if len(h.errs) != 1 || !apierrors.IsForbidden(h.errs[0]) {
		t.Fatalf("a live failure was not reported: %v", h.errs)
	}
}
