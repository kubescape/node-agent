package integration

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic/fake"
)

// TestCopilot6PayloadFollowsASurvivingSandbox (Copilot #1176 4797638483):
// the pod has two live sandboxes and its payload names the one removed
// first. The payload moves to the surviving sandbox (with its cgroup), so
// the refresh still reclassifies the pod: its deleted policy's mark is
// removed instead of every write failing with ErrSandboxRemoved.
func TestCopilot6PayloadFollowsASurvivingSandbox(t *testing.T) {
	s, backend := nriTestService(t)
	n := readyNRIGate(t, s, backend)
	s.nriGate = n
	req := sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}}
	c := n.Classify(t.Context(), req)
	sb1, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	sb2 := startgate.Sandbox{UID: sb1.UID, Namespace: sb1.Namespace, Name: sb1.Name, ID: "sb2", CgroupID: sb1.CgroupID, CgroupPath: sb1.CgroupPath}
	if err := n.JoinUnselected(sb2); err != nil {
		t.Fatal(err)
	}
	if _, err := n.JoinAndMark(t.Context(), sb1, c, soon()); err != nil {
		t.Fatal(err)
	}
	if _, err := n.ReleaseSandbox(t.Context(), sb1, soon()); err != nil || backend.count("ReleasePod") != 0 {
		t.Fatalf("removing one of two sandboxes: %v, calls %v", err, backend.calls)
	}
	p, ok := c5Payload(n)
	if !ok || p.sb.ID != "sb2" || p.sb.CgroupID != sb1.CgroupID || p.sb.CgroupPath != sb1.CgroupPath {
		t.Errorf("the payload does not follow the surviving sandbox: %+v (present %v)", p.sb, ok)
	}
	useNoPolicy(t, s, backend)
	s.inputEpoch.Add(1)
	c2 := n.Classify(t.Context(), req)
	n.reclassifyUnbound(t.Context(), nil, c2.Seq)
	if backend.count("UnmarkPod") != 1 || backend.rec("pod-uid") != nil {
		t.Fatalf("the deleted policy's mark stayed: calls %v", backend.calls)
	}
}

// TestCopilot6ComposedChainCapsConditions (Copilot #1176 4796599305):
// through the service's real writer chain, in its order (readiness, the
// start gate's StartGatePods, the shared engine's health, the dynamic
// writer), a report the controller capped at api.MaxStatusConditions gains
// StartGatePods and the shared health's Degraded, and the stored status
// still has at most api.MaxStatusConditions, keeps Ready, Degraded and
// StartGatePods, and is marked truncated.
func TestCopilot6ComposedChainCapsConditions(t *testing.T) {
	ctx := sandboxpolicy.WithPolicyExec(context.Background(), true)
	client := fake.NewSimpleDynamicClientWithCustomListKinds(k8sruntime.NewScheme(), map[schema.GroupVersionResource]string{sandboxpolicy.NodeStatusGVR: "SandboxPolicyNodeStatusList"})
	states := []startgate.PodStatus{{UID: "a", Namespace: "ns", Name: "a", State: startgate.StatePending, Reason: "r", Policies: []types.UID{"p"}}}
	var observed, snapshot atomic.Uint64
	chain := readinessWriter{
		inner: startGateStatusWriter{
			inner:  engineStatusWriter(fakeSharedHealthEngine{health: igbackend.SharedNodeHealth{Started: true}}, sandboxpolicy.DynamicStatusWriter{Client: client}),
			states: func() []startgate.PodStatus { return states },
		},
		observed: &observed, snapshot: &snapshot,
	}
	var conds []metav1.Condition
	for _, typ := range []string{"Ready", "RestartSurvival", "NetworkNotEnforced", "FileNotEnforced", "IdentityNotEnforced", "ExecLoaderAllowed", "ExecRootMismatch", "ActiveRevision"} {
		conds = append(conds, metav1.Condition{Type: typ, Status: metav1.ConditionTrue, Reason: "R", Message: "m", LastTransitionTime: metav1.Now()})
	}
	if len(conds) != api.MaxStatusConditions {
		t.Fatalf("setup: %d conditions", len(conds))
	}
	report := &api.SandboxPolicyNodeStatus{
		TypeMeta:   metav1.TypeMeta{APIVersion: api.SchemeGroupVersion.String(), Kind: "SandboxPolicyNodeStatus"},
		ObjectMeta: metav1.ObjectMeta{Name: "status", Namespace: "ns"},
		Spec:       api.SandboxPolicyNodeStatusSpec{PolicyRef: api.SandboxPolicyReference{Kind: "SandboxPolicy", Name: "p", UID: "p"}, NodeRef: api.NodeReference{Name: "n", UID: "n"}},
		Status:     &api.NodeStatus{ObservedGeneration: 1, LastReported: metav1.Now(), Conditions: conds},
	}
	if err := chain.WriteStatus(ctx, report); err != nil {
		t.Fatal(err)
	}
	current, err := client.Resource(sandboxpolicy.NodeStatusGVR).Namespace("ns").Get(context.Background(), "status", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var stored api.SandboxPolicyNodeStatus
	if err := k8sruntime.DefaultUnstructuredConverter.FromUnstructured(current.Object, &stored); err != nil {
		t.Fatal(err)
	}
	kept := map[string]bool{}
	for _, c := range stored.Status.Conditions {
		kept[c.Type] = true
	}
	if len(stored.Status.Conditions) > api.MaxStatusConditions || !kept["Ready"] || !kept["Degraded"] || !kept["StartGatePods"] || !stored.Status.Truncated {
		t.Fatalf("stored %d conditions %v (truncated %v): want at most %d with Ready, Degraded and StartGatePods, truncated", len(stored.Status.Conditions), kept, stored.Status.Truncated, api.MaxStatusConditions)
	}
}

// c6Pod marks the test pod's sandbox sb1 (cgroup 77) after joining the
// other sandboxes given (marked ones through JoinAndMark, so the entry
// notes their cgroup path).
func c6Pod(t *testing.T, others []startgate.Sandbox, marked map[string]bool) (*nriGate, startgate.Sandbox) {
	t.Helper()
	s, backend := nriTestService(t)
	n := readyNRIGate(t, s, backend)
	c := n.Classify(t.Context(), sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}})
	sb1, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	for _, sb := range others {
		if marked[sb.ID] {
			if _, err := n.JoinAndMark(t.Context(), sb, c, soon()); err != nil {
				t.Fatal(err)
			}
		} else if err := n.JoinUnselected(sb); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := n.JoinAndMark(t.Context(), sb1, c, soon()); err != nil {
		t.Fatal(err)
	}
	if _, err := n.ReleaseSandbox(t.Context(), sb1, soon()); err != nil {
		t.Fatal(err)
	}
	return n, sb1
}

// TestCopilot6SurvivorCarriesAKnownPath (rev-a round 6 LOW 1): the payload
// moves only to a survivor whose cgroup path the gate knows, preferring one
// on the entry's own cgroup; with no such survivor it stays where it was
// (a survivor with an empty path would make every later mark fail).
func TestCopilot6SurvivorCarriesAKnownPath(t *testing.T) {
	other := func(id string, cgroup uint64, path string) startgate.Sandbox {
		return startgate.Sandbox{UID: "pod-uid", Namespace: "ns", Name: "pod", ID: id, CgroupID: cgroup, CgroupPath: path}
	}
	for _, tc := range []struct {
		name     string
		others   []startgate.Sandbox
		marked   map[string]bool
		wantID   string
		wantPath string
	}{
		{name: "another cgroup, path unknown: stays", others: []startgate.Sandbox{other("sb2", 78, "")}, wantID: "sb1", wantPath: nriTestPodPath},
		{name: "another cgroup, path noted by its mark", others: []startgate.Sandbox{other("sb2", 78, "/other")}, marked: map[string]bool{"sb2": true}, wantID: "sb2", wantPath: "/other"},
		{name: "the entry's own cgroup preferred", others: []startgate.Sandbox{other("sb2", 78, "/other"), other("sb3", 77, "")}, marked: map[string]bool{"sb2": true}, wantID: "sb3", wantPath: nriTestPodPath},
	} {
		n, _ := c6Pod(t, tc.others, tc.marked)
		p, ok := c5Payload(n)
		if !ok || p.sb.ID != tc.wantID || p.sb.CgroupPath != tc.wantPath {
			t.Errorf("%s: payload sandbox %+v (present %v), want %s with path %q", tc.name, p.sb, ok, tc.wantID, tc.wantPath)
		}
	}
}

// TestCopilot6RemovedSandboxMarkKeepsTheMovedPayload (rev-a round 6 LOW
// 2): a create still in flight for the removed sandbox gets
// ErrSandboxRemoved from the gate; it must not write the removed sandbox
// back into the payload the release moved to the survivor.
func TestCopilot6RemovedSandboxMarkKeepsTheMovedPayload(t *testing.T) {
	n, sb1 := c6Pod(t, []startgate.Sandbox{{UID: "pod-uid", Namespace: "ns", Name: "pod", ID: "sb2", CgroupID: 77, CgroupPath: nriTestPodPath}}, nil)
	if p, _ := c5Payload(n); p.sb.ID != "sb2" {
		t.Fatalf("setup: payload on %s", p.sb.ID)
	}
	c := n.Classify(t.Context(), sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}})
	if _, err := n.JoinAndMark(t.Context(), sb1, c, soon()); !errors.Is(err, errSandboxRemoved) {
		t.Fatalf("a mark of the removed sandbox: %v", err)
	}
	if p, _ := c5Payload(n); p.sb.ID != "sb2" {
		t.Fatalf("the removed sandbox's mark wrote its payload back: %+v", p.sb)
	}
}

// TestCopilot6TimedOutMarkOfARemovedSandboxStoresNoPayload (rev-a round 6b
// residual LOW): a create whose mark is still running when its wait ends
// (its work deadline, or here its handler's context) returns that, not
// ErrSandboxRemoved, even when the sandbox was removed (tombstoned)
// meanwhile. It must not store a payload
// for that sandbox: the refresh would reclassify a removed sandbox.
func TestCopilot6TimedOutMarkOfARemovedSandboxStoresNoPayload(t *testing.T) {
	s, backend := nriTestService(t)
	n := readyNRIGate(t, s, backend)
	c := n.Classify(t.Context(), sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}})
	sb1, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	hold, entered := make(chan struct{}), make(chan struct{}, 1)
	backend.mu.Lock()
	backend.markGate, backend.markEntered = hold, entered
	backend.mu.Unlock()
	done := make(chan error, 1)
	// The wait ends only once the tombstone is in (CodeRabbit #1176
	// 4810415582): the handler goes (its context ends), with the backend
	// still blocked, as a timeout would end it.
	ctx, giveUp := context.WithCancel(t.Context())
	defer giveUp()
	go func() {
		_, err := n.JoinAndMark(ctx, sb1, c, soon())
		done <- err
	}()
	<-entered
	// RemovePodSandbox tombstones the sandbox first.
	n.gate.podMu.Lock()
	n.gate.tombstoneLocked(sb1.ID, sb1.UID, sb1.CgroupID)
	n.gate.podMu.Unlock()
	giveUp()
	err = <-done
	close(hold)
	n.gate.wait()
	if err == nil || errors.Is(err, errSandboxRemoved) {
		t.Fatalf("setup: the mark should time out, got %v", err)
	}
	if p, ok := c5Payload(n); ok {
		t.Fatalf("a timed-out mark of a removed sandbox stored its payload: %+v", p.sb)
	}
}
