package integration

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// FU-UG (Alon, #1270 4873474493): real-size entries through WriteStatus:
// an UngatedStart pod with several containers in the long form (64-hex
// IDs; the shortened form is bounded by startgate's own test), a Faulted
// and a Pending pod alongside. No entry may hide the others: the writer
// cuts an over-long entry instead of dropping it, and every pod is named.
func TestAlonStartGatePodsNamesEveryPod(t *testing.T) {
	var ctrs []string
	for i := range 3 {
		ctrs = append(ctrs, fmt.Sprintf("container-name-%02d (%064x)", i, i+1))
	}
	long := "created or started while the start gate was not connected, with no start-gate decision (it runs unconfirmed until re-created through the gate or the pod is deleted): container " + strings.Join(ctrs, ", container ")
	states := []startgate.PodStatus{
		{Namespace: "team-a", Name: "ungated-pod", State: startgate.StateUngatedStart, Reason: long + "; last decision: Pending (admitted on a pending mark)", Policies: []types.UID{"p1"}},
		{Namespace: "team-a", Name: "faulted-pod", State: startgate.StateFaulted, Reason: "Strict pod refused: " + strings.Repeat("the section read-back failed; ", 6), Policies: []types.UID{"p1"}},
		{Namespace: "team-b", Name: "pending-pod", State: startgate.StatePending, Reason: "admitted on a pending mark", Policies: []types.UID{"p1"}},
	}
	inner := &captureStatus{}
	w := startGateStatusWriter{inner: inner, states: func() []startgate.PodStatus { return states }}
	report := &api.SandboxPolicyNodeStatus{Spec: api.SandboxPolicyNodeStatusSpec{PolicyRef: api.SandboxPolicyReference{Kind: "SandboxPolicy", Name: "p1", UID: "p1"}},
		Status: &api.NodeStatus{Conditions: []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue}}}}
	if err := w.WriteStatus(t.Context(), report); err != nil {
		t.Fatal(err)
	}
	msg := inner.got[0].Status.Conditions[1].Message
	if n := utf8.RuneCountInString(msg); n > api.MaxStatusDiagnosticLength {
		t.Fatalf("message is %d runes, over the bound: %q", n, msg)
	}
	for _, want := range []string{"team-a/ungated-pod: UngatedStart", "team-a/faulted-pod: Faulted", "team-b/pending-pod: Pending"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message does not name %q: %q", want, msg)
		}
	}
}

// FU-UG (Alon, #1270): with long namespaces and names, a cut entry still
// keeps its whole "namespace/name: State": the cut takes the reason only.
// Pods whose names do not all fit whole are counted in "and N more", never
// named in part.
func TestAlonStartGatePodsCutKeepsTheName(t *testing.T) {
	var states []startgate.PodStatus
	for i := range 5 {
		states = append(states, startgate.PodStatus{Namespace: "namespace-" + strings.Repeat("n", 40), Name: fmt.Sprintf("pod-%d-%s", i, strings.Repeat("p", 60)),
			State: startgate.StateFaulted, Reason: strings.Repeat("reason ", 40), Policies: []types.UID{"p1"}})
	}
	inner := &captureStatus{}
	w := startGateStatusWriter{inner: inner, states: func() []startgate.PodStatus { return states }}
	report := &api.SandboxPolicyNodeStatus{Spec: api.SandboxPolicyNodeStatusSpec{PolicyRef: api.SandboxPolicyReference{Kind: "SandboxPolicy", Name: "p1", UID: "p1"}},
		Status: &api.NodeStatus{Conditions: []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue}}}}
	if err := w.WriteStatus(t.Context(), report); err != nil {
		t.Fatal(err)
	}
	msg := inner.got[0].Status.Conditions[1].Message
	if n := utf8.RuneCountInString(msg); n > api.MaxStatusDiagnosticLength {
		t.Fatalf("message is %d runes, over the bound: %q", n, msg)
	}
	named := 0
	for _, part := range strings.Split(strings.TrimPrefix(msg, "5 pods selected by this policy were not confirmed by the start gate at its last decision: "), "; ") {
		if strings.HasPrefix(part, "and ") && strings.HasSuffix(part, " more") {
			continue
		}
		whole := false
		for _, st := range states {
			whole = whole || strings.HasPrefix(part, st.Namespace+"/"+st.Name+": Faulted")
		}
		if !whole {
			t.Errorf("entry %q does not keep its namespace/name: State whole", part)
		}
		named++
	}
	if named == 0 {
		t.Fatalf("no pod named: %q", msg)
	}
}

// FU-UG (abfa2c8, CR6): with no pod of this policy left but entries
// evicted, the message carries the eviction notice alone, no "and 0 more".
func TestAlonStartGatePodsNoticeAlone(t *testing.T) {
	inner := &captureStatus{}
	w := startGateStatusWriter{inner: inner, states: func() []startgate.PodStatus { return nil }, evicted: func() uint64 { return 3 }}
	report := &api.SandboxPolicyNodeStatus{Spec: api.SandboxPolicyNodeStatusSpec{PolicyRef: api.SandboxPolicyReference{Kind: "SandboxPolicy", Name: "p1", UID: "p1"}},
		Status: &api.NodeStatus{Conditions: []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue}}}}
	if err := w.WriteStatus(t.Context(), report); err != nil {
		t.Fatal(err)
	}
	msg := inner.got[0].Status.Conditions[1].Message
	if strings.Contains(msg, "more") || !strings.Contains(msg, "3 older entries evicted") {
		t.Fatalf("message = %q, want the eviction notice alone", msg)
	}
}
