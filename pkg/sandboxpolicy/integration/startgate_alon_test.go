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

// FU-UG (Alon, #1270; CodeRabbit 4873994865): every named entry shows its
// pod's state, and cut entries are all one common length: an over-long
// "namespace/name" is cut in the middle, never the State.
func TestAlonStartGatePodsCutKeepsTheState(t *testing.T) {
	var states []startgate.PodStatus
	for i := range 5 {
		states = append(states, startgate.PodStatus{Namespace: "namespace-" + strings.Repeat("n", 40), Name: fmt.Sprintf("pod-%d-%s", i, strings.Repeat("p", 60)),
			State: startgate.StateFaulted, Reason: strings.Repeat("reason ", 40), Policies: []types.UID{"p1"}})
	}
	msg := cr7Message(t, states, 0)
	parts := cr7Parts(msg, len(states))
	cutLen := 0
	for _, part := range parts {
		if !strings.HasSuffix(part, " more") && (!strings.Contains(part, ": Faulted") || !strings.HasPrefix(part, "namespace-")) {
			t.Errorf("entry %q does not show its namespace start and its State", part)
		}
		if strings.Contains(part, "…") {
			if n := utf8.RuneCountInString(part); cutLen == 0 {
				cutLen = n
			} else if n != cutLen {
				t.Errorf("cut entry %q is %d runes, another %d: not one common length", part, n, cutLen)
			}
		}
	}
	if len(parts) < 2 {
		t.Fatalf("parts %q", parts)
	}
}

// FU-UG (CodeRabbit #1270 4873994865, its repro): a 63-rune namespace and
// a 243-rune name make a key longer than what the eviction notice leaves.
// It is cut in the middle, keeping its State, and the short second pod is
// named too.
func TestCR7LongKeyHidesNoPod(t *testing.T) {
	long := startgate.PodStatus{Namespace: strings.Repeat("a", 63), Name: strings.Repeat("b", 243), State: startgate.StateUngatedStart, Reason: "created or started while the gate was disconnected, no start-gate decision: app", Policies: []types.UID{"p1"}}
	short := startgate.PodStatus{Namespace: "ns", Name: "short", State: startgate.StateFaulted, Reason: "refused", Policies: []types.UID{"p1"}}
	msg := cr7Message(t, []startgate.PodStatus{long, short}, 3)
	if !strings.Contains(msg, "ns/short: Faulted") || !strings.Contains(msg, ": UngatedStart") || !strings.Contains(msg, "aaaa") || strings.Contains(msg, " more") {
		t.Fatalf("both pods are not named: %q", msg)
	}
}

// FU-UG (CodeRabbit #1270 4873994865): one pod is placed whenever any cut
// form of it fits, even below the common-length floor.
func TestCR7OnePodPlacedBelowTheFloor(t *testing.T) {
	st := startgate.PodStatus{Namespace: "ns", Name: "pod", State: startgate.StateFaulted, Reason: strings.Repeat("r", 100)}
	parts := startGateEntries([]startgate.PodStatus{st}, 30)
	if len(parts) != 1 || !strings.HasPrefix(parts[0], "ns/pod: Faulted") || utf8.RuneCountInString(parts[0]) > 30 {
		t.Fatalf("parts = %q, want the pod cut to 30 runes", parts)
	}
}

func cr7Message(t *testing.T, states []startgate.PodStatus, evicted uint64) string {
	t.Helper()
	inner := &captureStatus{}
	w := startGateStatusWriter{inner: inner, states: func() []startgate.PodStatus { return states }, evicted: func() uint64 { return evicted }}
	report := &api.SandboxPolicyNodeStatus{Spec: api.SandboxPolicyNodeStatusSpec{PolicyRef: api.SandboxPolicyReference{Kind: "SandboxPolicy", Name: "p1", UID: "p1"}},
		Status: &api.NodeStatus{Conditions: []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue}}}}
	if err := w.WriteStatus(t.Context(), report); err != nil {
		t.Fatal(err)
	}
	msg := inner.got[0].Status.Conditions[1].Message
	if n := utf8.RuneCountInString(msg); n > api.MaxStatusDiagnosticLength {
		t.Fatalf("message is %d runes, over the bound: %q", n, msg)
	}
	return msg
}

// cr7Parts are msg's pod entries and its "and N more" (not the notice).
func cr7Parts(msg string, n int) []string {
	body := strings.TrimPrefix(msg, fmt.Sprintf("%d pods selected by this policy were not confirmed by the start gate at its last decision: ", n))
	var parts []string
	for _, part := range strings.Split(body, "; ") {
		if !strings.HasPrefix(part, "the node's start-gate status overflowed") {
			parts = append(parts, part)
		}
	}
	return parts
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
