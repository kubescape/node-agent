package sandboxpolicy

import (
	"context"
	"testing"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// TestDynamicStatusWriterCapsComposedConditions (Copilot #1176 4796599305):
// a wrapper (the start gate's StartGatePods) may append a condition after
// the controller capped the list at api.MaxStatusConditions. The final
// writer caps the composed list again, keeps StartGatePods (the start
// gate's safety signal) over a detail, and marks the report truncated, so
// the CRD never rejects the whole status update.
func TestDynamicStatusWriterCapsComposedConditions(t *testing.T) {
	ctx := context.Background()
	c, _, _, client := setup(t)
	r := c.report(parseTypedPolicy(t, policy("policy", "ns")), nil)
	types := []string{"Ready", "Degraded", "RestartSurvival", "NetworkNotEnforced", "FileNotEnforced", "ExecRootMismatch", "RuntimeHelperExemption", "ActiveRevision"}
	r.Status.Conditions = nil
	for _, typ := range types {
		r.Status.Conditions = append(r.Status.Conditions, metav1.Condition{Type: typ, Status: metav1.ConditionFalse, Reason: "R", Message: "m", LastTransitionTime: r.Status.LastReported})
	}
	r.Status.Truncated = false
	// The start gate's wrapper appends its condition: nine.
	r.Status.Conditions = append(r.Status.Conditions, metav1.Condition{Type: "StartGatePods", Status: metav1.ConditionFalse, Reason: "StartGateStates", Message: "1 pod", LastTransitionTime: r.Status.LastReported})
	if err := (DynamicStatusWriter{Client: client}).WriteStatus(ctx, r); err != nil {
		t.Fatal(err)
	}
	current, err := client.Resource(NodeStatusGVR).Namespace("ns").Get(ctx, r.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	conds, _, _ := unstructured.NestedSlice(current.Object, "status", "conditions")
	truncated, _, _ := unstructured.NestedBool(current.Object, "status", "truncated")
	var got []string
	for _, c := range conds {
		got = append(got, c.(map[string]any)["type"].(string))
	}
	has := func(typ string) bool {
		for _, g := range got {
			if g == typ {
				return true
			}
		}
		return false
	}
	if len(got) != api.MaxStatusConditions || !has("StartGatePods") || !has("Ready") || has("ActiveRevision") || !truncated {
		t.Fatalf("stored conditions %v (truncated %v): want %d, with StartGatePods and Ready kept, ActiveRevision dropped, truncated", got, truncated, api.MaxStatusConditions)
	}
}

// TestCapConditionsKeepsExecGapsWithStartGatePods (rev-a round 5 LOW): with
// StartGatePods ranked third, a full report still keeps the conditions that
// report a protection gap now (ExecLoaderAllowed, ExecMappingsNotEnforceable)
// over the restart
// durability ones (AdoptedLastGood, RestartSurvival).
func TestCapConditionsKeepsExecGapsWithStartGatePods(t *testing.T) {
	var conds []metav1.Condition
	for _, typ := range []string{"Ready", "Degraded", "StartGatePods", "AdoptedLastGood", "RestartSurvival", "NetworkNotEnforced", "FileNotEnforced", "IdentityNotEnforced", "ExecLoaderAllowed", "ExecMappingsNotEnforceable"} {
		conds = append(conds, metav1.Condition{Type: typ})
	}
	got, cut := capConditions(conds)
	kept := map[string]bool{}
	for _, c := range got {
		kept[c.Type] = true
	}
	if !cut || len(got) != api.MaxStatusConditions || !kept["StartGatePods"] || !kept["ExecLoaderAllowed"] || !kept["ExecMappingsNotEnforceable"] || kept["RestartSurvival"] || kept["AdoptedLastGood"] {
		t.Fatalf("cap kept %v (cut %v): want StartGatePods and both exec gaps, the restart durability pair cut", got, cut)
	}
}
