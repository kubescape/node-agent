package integration

import (
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Copilot #1165 4796605589: the last pod-bindable policy goes while an
// exec-only policy still selects the pods: the classification is Selected
// with no section plan, and the pod bindings are unmarked.
func TestDeselectExecOnlySelectionUnmarks(t *testing.T) {
	b, s, client := deselectService(t)
	exec := &unstructured.Unstructured{Object: map[string]any{"apiVersion": api.SchemeGroupVersion.String(), "kind": "SandboxPolicy", "metadata": map[string]any{"name": "exec-only", "namespace": "ns", "uid": "exec-uid", "generation": int64(1)},
		"spec": map[string]any{"selector": map[string]any{"podSelector": map[string]any{}}, "mode": "enforce", "containers": []any{"*"}, "exec": map[string]any{"default": "deny"}}}}
	if _, err := client.Resource(sandboxpolicy.PolicyGVR).Namespace("ns").Create(t.Context(), exec, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	deletePolicy(t, client, "priv")
	resync(t, s)
	if b.rec("pod-uid") != nil || b.rec("pod2-uid") != nil {
		t.Fatalf("the deleted privilege policy keeps enforcing under an exec-only selection: %v", b.callNames())
	}
}

// Copilot #1165 4796605626: before any refresh sends the pod, a mark on 77
// holds it; a newer join on 88 is refused (the record holds 77) but becomes
// the entry's sandbox. The deselection unmark still finds 77.
func TestDeselectFindsAnEarlierMarkedCgroup(t *testing.T) {
	b := newFakeGateBackend()
	s, client := gateTestServiceClient(t, b)
	s.inputEpoch.Store(1)
	if err := s.enableStartGate(t.Context(), startGateSyscalls()); err != nil {
		t.Fatal(err)
	}
	g := s.gate.Load()
	c := selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce))
	if _, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), c, soon()); err != nil {
		t.Fatal(err)
	}
	sb2 := testSandbox("sb2")
	sb2.CgroupID, sb2.CgroupPath = 88, "/kubepods/podpod_uid_b"
	res, err := g.JoinAndMark(t.Context(), sb2, selected(sandboxpolicy.Seq{Config: 1, Input: 2}, gatePolicy("p1", api.ModeEnforce)), soon())
	if err != nil || len(res) != 1 || res[0].Err == nil {
		t.Fatalf("setup: the mark on 88 must be refused: %+v %v", res, err)
	}
	if err := g.ReleaseSandbox(t.Context(), testSandbox("sb1"), soon()); err != nil {
		t.Fatal(err)
	}
	if r := b.rec("pod-uid"); r == nil || r.cgroup != 77 {
		t.Fatalf("setup: the record must stay on 77: %+v", r)
	}
	deletePolicy(t, client, "priv")
	s.inputEpoch.Store(10)
	resync(t, s)
	if r := b.rec("pod-uid"); r != nil {
		t.Fatalf("the deselection unmark missed the mark on 77: %+v (%v)", r, b.callNames())
	}
}
