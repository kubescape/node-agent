package sandboxpolicy

import (
	"errors"
	"strings"
	"testing"
	"time"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// Two exec policies on one container publish one route under one policy ID
// (the smallest UID). Removing the policy whose UID is that ID keeps the ID
// (a new ID would end the route, G019): the other policy is republished in
// place, with no withdrawal, and is Ready. A policy added later merges under
// the same ID, and removing every exec policy holds the merged route.
func TestMergedExecRouteKeepsIDAcrossRemoveAndAdd(t *testing.T) {
	c, routes, writer, client, _ := holdSetup(t, time.Minute, execPolicy("a", api.ModeEnforce), execPolicy("b", api.ModeEnforce))
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	if got := execPolicies(routes.plans[key]); len(got) != 2 || routes.identity[key] != "a/agent" {
		t.Fatalf("merged route %q: %+v", routes.identity[key], got)
	}
	for _, name := range []string{"a", "b"} {
		if r := writer.reports[name]; r == nil || r.Status.Conditions[0].Status != metav1.ConditionTrue {
			t.Fatalf("%s not Ready: %+v", name, r)
		}
	}
	deletePolicy(t, client, "a")
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatalf("removing a: %v", err)
	}
	if got := execPolicies(routes.plans[key]); routes.withdrawals != 0 || len(got) != 1 || got[0].Identity.UID != "b" || nativeOf(got[0]) != "a" {
		t.Fatalf("after removing a: withdrawals %d, %+v", routes.withdrawals, got)
	}
	if r := writer.reports["b"]; r == nil || r.Status.Conditions[0].Status != metav1.ConditionTrue {
		t.Fatalf("b not Ready after a is removed: %+v", r)
	}
	createPolicy(t, client, execPolicy("c", api.ModeEnforce), "c")
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatalf("adding c: %v", err)
	}
	if got := execPolicies(routes.plans[key]); len(got) != 2 || nativeOf(got[0]) != "a" || nativeOf(got[1]) != "a" {
		t.Fatalf("after adding c: %+v", got)
	}
	deletePolicy(t, client, "b")
	deletePolicy(t, client, "c")
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	if held := heldPlanOf(t, routes.plans[key]); routes.withdrawals != 0 || nativeOf(held) != "a" {
		t.Fatalf("merged route not held under its ID: withdrawals %d, %+v", routes.withdrawals, held)
	}
}

// An Audit policy next to a Strict policy with an enforce default deny: its
// audit rules are left out of the merged policy, and its status says which
// (Degraded ExecPolicyMerged, one entry naming policy/rule). The Strict
// policy is merged exactly and reports nothing.
func TestMergedExecStatusNamesDroppedAuditRules(t *testing.T) {
	trial := execPolicy("trial", api.ModeAudit)
	trial.Spec.Exec = &api.ExecSection{Default: api.ActionAllow, Rules: []api.ExecRule{{Rule: api.Rule{Name: "flag-curl", Action: api.ActionDeny}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/usr/bin/curl"}}}}}}
	c, _, writer, _, _ := holdSetup(t, 0, execPolicy("strict", api.ModeEnforce), trial)
	if err := c.Refresh(t.Context(), discover(binding())); err != nil {
		t.Fatal(err)
	}
	r := writer.reports["trial"]
	degraded := condition(r, "Degraded")
	if r.Status.Conditions[0].Status != metav1.ConditionTrue || degraded == nil || degraded.Reason != ExecPolicyMerged || !strings.Contains(degraded.Message, "flag-curl") || !strings.Contains(degraded.Message, "ns/trial") {
		t.Fatalf("trial: %+v", r.Status.Conditions)
	}
	if len(r.Status.Degraded) != 1 || r.Status.Degraded[0].Rule != "ns/trial/flag-curl,node-agent-loader-deny" || r.Status.Degraded[0].Reason != ExecPolicyMerged || r.Status.Degraded[0].Effective != "notReported" {
		t.Fatalf("trial degraded rules: %+v", r.Status.Degraded)
	}
	if s := writer.reports["strict"]; condition(s, "Degraded") != nil || len(s.Status.Degraded) != 0 {
		t.Fatalf("strict: %+v", s.Status)
	}
}

func TestExecMergeStatusOverBlockAndCap(t *testing.T) {
	strict := func(uid string, rules ...api.ExecRule) CompiledPolicy {
		return CompiledPolicy{Identity: PolicyIdentity{Namespace: "ns", Name: uid, UID: types.UID(uid)}, Revision: "r", Mode: api.ModeEnforce, RootRole: "agent", Exec: api.ExecSection{Default: api.ActionDeny, Rules: rules}}
	}
	rule := func(name string) api.ExecRule {
		return api.ExecRule{Rule: api.Rule{Name: name, Action: api.ActionAllow, Mode: api.RuleAudit}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/bin/" + name}}}}
	}
	var many []api.ExecRule
	for i := 0; i < execMergeRuleCap+3; i++ {
		many = append(many, rule(string(rune('a'+i))))
	}
	committed := []CompiledPolicy{strict("x", many...), strict("y", rule("tool"))}
	note, entries := execMergeStatus(committed, "x")
	if !strings.Contains(note, "blocks more than written") || !strings.Contains(note, "ns/x, ns/y") || len(entries) != 1 || !strings.HasSuffix(entries[0].Rule, ",and 3 more") {
		t.Fatalf("%s %+v", note, entries)
	}
}

func TestPlanExecMergeRefusals(t *testing.T) {
	base := func(uid string) CompiledPolicy {
		return CompiledPolicy{Identity: PolicyIdentity{Name: uid, UID: types.UID(uid)}, Mode: api.ModeEnforce, RootRole: "agent", Exec: api.ExecSection{Default: api.ActionDeny}}
	}
	other := base("b")
	other.RootRole = "other"
	roles := func(uid string) CompiledPolicy {
		p := base(uid)
		p.Exec.Rules = []api.ExecRule{{Rule: api.Rule{Name: "r", Action: api.ActionAllow, Actor: &api.Actor{Role: []string{"x"}}}}}
		return p
	}
	for name, policies := range map[string][]CompiledPolicy{
		"root role":  {base("a"), other},
		"role users": {roles("a"), roles("b")},
	} {
		var refused *BindingRefusedError
		if _, err := PlanExecMerge(policies); !errors.As(err, &refused) || refused.Reason != ExecPolicyMergeUnsupported {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := PlanExecMerge([]CompiledPolicy{roles("a"), base("b")}); err != nil {
		t.Fatalf("one role user: %v", err)
	}
}

// A Strict and an Audit policy merge into one Strict route. Removing the
// Strict one leaves an Audit plan: that is a Strict to Audit class change,
// which the merged route does not switch in place (the live switch takes
// one Strict policy to one Audit policy), so the route keeps the last-good
// merged Strict revision, both policies' rules, until the container
// restarts, and the Audit policy is not Ready.
func TestMergedStrictRouteKeepsLastGoodOnStrictRemoval(t *testing.T) {
	c, routes, writer, client, _ := holdSetup(t, time.Minute, execPolicy("a", api.ModeEnforce), execPolicy("b", api.ModeAudit))
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	if routes.class[key] != probeExecClass(Plan{Policies: execPolicies(routes.plans[key])}) || len(execPolicies(routes.plans[key])) != 2 {
		t.Fatalf("merged route: %q %+v", routes.class[key], routes.plans[key])
	}
	strictClass := routes.class[key]
	deletePolicy(t, client, "a")
	if err := c.Refresh(t.Context(), discover(b)); !errors.Is(err, errRouteClassChange) {
		t.Fatalf("Strict to Audit on a merged route: %v", err)
	}
	if got := execPolicies(routes.plans[key]); routes.class[key] != strictClass || len(got) != 2 || routes.withdrawals != 0 {
		t.Fatalf("last-good merged Strict route not kept: %q %+v", routes.class[key], got)
	}
	if r := writer.reports["b"]; r == nil || r.Status.Conditions[0].Status == metav1.ConditionTrue {
		t.Fatalf("b Ready over a kept Strict route: %+v", r)
	}
}

func TestExecMergeStatusMappingGate(t *testing.T) {
	yes := true
	image := CompiledPolicy{Identity: PolicyIdentity{Namespace: "ns", Name: "image", UID: "a"}, Mode: api.ModeEnforce, RootRole: "agent", Exec: api.ExecSection{Default: api.ActionDeny, Rules: []api.ExecRule{{Rule: api.Rule{Name: "image", Action: api.ActionAllow}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/**"}, FromImage: &yes}}}}}}
	tool := CompiledPolicy{Identity: PolicyIdentity{Namespace: "ns", Name: "tool", UID: "b"}, Mode: api.ModeEnforce, RootRole: "agent", Exec: api.ExecSection{Default: api.ActionDeny, Rules: []api.ExecRule{{Rule: api.Rule{Name: "tool", Action: api.ActionAllow}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/bin/tool"}}}}}}}
	if note, _ := execMergeStatus([]CompiledPolicy{image, tool}, "a"); !strings.Contains(note, "no executable-mapping gate") {
		t.Fatalf("image-only policy: %q", note)
	}
	if note, _ := execMergeStatus([]CompiledPolicy{image, tool}, "b"); note != "" {
		t.Fatalf("tool policy: %q", note)
	}
	if note, _ := execMergeStatus([]CompiledPolicy{image, image}, "a"); note != "" {
		t.Fatalf("two image-only policies: %q", note)
	}
}

// Adding a Strict policy next to a running Audit route is an Audit to
// Strict change to two policies, which the live switch does not take: it
// is refused, and the Audit route stays (restart required).
func TestMergedAuditRouteRefusesStrictAddition(t *testing.T) {
	c, routes, _, client, _ := holdSetup(t, time.Minute, execPolicy("b", api.ModeAudit))
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	auditClass := routes.class[key]
	createPolicy(t, client, execPolicy("a", api.ModeEnforce), "a")
	if err := c.Refresh(t.Context(), discover(b)); !errors.Is(err, errRouteClassChange) {
		t.Fatalf("Audit to Strict on a running route: %v", err)
	}
	if got := execPolicies(routes.plans[key]); routes.class[key] != auditClass || len(got) != 1 || got[0].Identity.UID != "b" {
		t.Fatalf("Audit route not kept: %q %+v", routes.class[key], got)
	}
}
