package sandboxpolicy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic/fake"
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
	if len(r.Status.Degraded) != 1 || r.Status.Degraded[0].Rule != "ns/trial/flag-curl,node-agent-loader-deny" || r.Status.Degraded[0].Reason != ExecPolicyMerged || r.Status.Degraded[0].Effective != "enforce" {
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

// mergedStrictSetup runs the Audit exec policy "exec" on one container, on a
// node that can switch it live (strictAuditRunning), then adds the Strict exec
// policy "add": the next refresh plans the two merged, a Strict plan over
// the running Audit route.
func mergedStrictSetup(t *testing.T) *strictCase {
	t.Helper()
	s := strictAuditRunning(t)
	createPolicy(t, s.client, execPolicy("add", api.ModeEnforce), "add")
	return s
}

func reportReady(t *testing.T, s *strictCase, name string) metav1.Condition {
	t.Helper()
	r := s.writer.reports[name]
	if r == nil || len(r.Status.Conditions) == 0 {
		t.Fatalf("no status for %s", name)
	}
	return r.Status.Conditions[0]
}

// A Strict policy that joins a running Audit route takes the live Audit to
// Strict switch: the merged plan carries the intent, the route commits
// Strict in place (no withdrawal), and both policies are Ready. Before the
// change the merged plan was refused (errRouteClassChange) and the Strict
// policy was never enforced.
func TestMergedAuditRouteSwitchesOnStrictAddition(t *testing.T) {
	s := mergedStrictSetup(t)
	key := bindingKey(s.b)
	if err := s.c.Refresh(t.Context(), discover(s.b)); err != nil {
		t.Fatal(err)
	}
	if s.routes.class[key] != "strict" || s.routes.toStrict != 1 || s.fence.rollbacks != 0 || s.routes.withdrawals != 0 {
		t.Fatalf("class %q switches %d rollbacks %d withdrawals %d", s.routes.class[key], s.routes.toStrict, s.fence.rollbacks, s.routes.withdrawals)
	}
	if got := execPolicies(s.routes.plans[key]); len(got) != 2 {
		t.Fatalf("merged plan not published: %+v", got)
	}
	for _, name := range []string{"exec", "add"} {
		if got := reportReady(t, s, name); got.Status != metav1.ConditionTrue {
			t.Fatalf("%s Ready %+v", name, got)
		}
	}
	if _, kept := s.c.execSwitches[key]; kept {
		t.Fatal("switch state kept after the commit")
	}
}

// A tainted census refuses the merged switch before the publication: the
// Audit route stays, the Strict policy is not Ready with the restart
// reason and the counts, the Audit policy keeps its own Ready status (its
// route still runs). Once the taint clears the next refresh switches.
func TestMergedAuditRouteStrictAdditionTainted(t *testing.T) {
	s := mergedStrictSetup(t)
	key := bindingKey(s.b)
	s.routes.census = ExecStrictCensus{Untracked: 1, Tainted: 2}
	_ = s.c.Refresh(t.Context(), discover(s.b))
	if s.routes.toStrict != 0 || s.routes.class[key] != "audit" {
		t.Fatalf("switches %d class %q", s.routes.toStrict, s.routes.class[key])
	}
	if got := reportReady(t, s, "add"); got.Status != metav1.ConditionFalse || got.Reason != ExecModeSwitchRestartRequired || !strings.Contains(got.Message, "2 live processes") {
		t.Fatalf("Strict policy Ready %+v", got)
	}
	if got := reportReady(t, s, "exec"); got.Status != metav1.ConditionTrue {
		t.Fatalf("Audit policy Ready %+v", got)
	}
	s.routes.census = ExecStrictCensus{}
	if err := s.c.Refresh(t.Context(), discover(s.b)); err != nil {
		t.Fatal(err)
	}
	if s.routes.class[key] != "strict" || reportReady(t, s, "add").Status != metav1.ConditionTrue {
		t.Fatalf("after the taint cleared: class %q Ready %+v", s.routes.class[key], reportReady(t, s, "add"))
	}
}

// IG's census refuses at the publication: the fence's strengthened child
// is rolled back, the Audit route stays, and the Strict policy says restart
// required; the Audit policy keeps its own status.
func TestMergedAuditRouteStrictAdditionRestartRequired(t *testing.T) {
	s := mergedStrictSetup(t)
	key := bindingKey(s.b)
	s.routes.tainted = &ExecStrictCensus{Sticky: true}
	_ = s.c.Refresh(t.Context(), discover(s.b))
	if s.fence.rollbacks != 1 || s.routes.class[key] != "audit" {
		t.Fatalf("rollbacks %d class %q", s.fence.rollbacks, s.routes.class[key])
	}
	if got := reportReady(t, s, "add"); got.Status != metav1.ConditionFalse || got.Reason != ExecModeSwitchRestartRequired {
		t.Fatalf("Strict policy Ready %+v", got)
	}
	if got := reportReady(t, s, "exec"); got.Status != metav1.ConditionTrue {
		t.Fatalf("Audit policy Ready %+v", got)
	}
}

// Strict to Audit stays one policy to one policy: a merged Strict route
// whose Strict policy goes away keeps the last-good Strict route under the
// fence (TestMergedStrictRouteKeepsLastGoodOnStrictRemoval), never a live
// weaken of the merged plan.
func TestStrictToAuditStaysSingle(t *testing.T) {
	two := Plan{Policies: []CompiledPolicy{
		{Identity: PolicyIdentity{UID: "a"}, Mode: api.ModeAudit, Exec: api.ExecSection{Default: api.ActionDeny}},
		{Identity: PolicyIdentity{UID: "b"}, Mode: api.ModeAudit, Exec: api.ExecSection{Default: api.ActionDeny}},
	}}
	if strictToAudit(true, "", two) {
		t.Fatal("a merged Audit plan takes the live weaken")
	}
	if !auditToStrict(true, "", Plan{Policies: []CompiledPolicy{two.Policies[0], {Identity: PolicyIdentity{UID: "c"}, Mode: api.ModeEnforce, Exec: api.ExecSection{Default: api.ActionDeny}}}}) {
		t.Fatal("a merged Strict plan does not take the live raise")
	}
}

// A kept Audit route spares only a policy the desired plan has at the
// committed revision: a policy whose compiled revision changed under the
// same generation (a profile regeneration) is not enforced as written and
// carries the refusal. Before the fix the match was on identity only.
func TestKeptAuditPoliciesComparesRevision(t *testing.T) {
	audit := CompiledPolicy{Identity: PolicyIdentity{UID: "exec", Generation: 1}, Revision: "r1", Mode: api.ModeAudit, Exec: api.ExecSection{Default: api.ActionDeny}}
	strict := CompiledPolicy{Identity: PolicyIdentity{UID: "add", Generation: 1}, Revision: "s1", Mode: api.ModeEnforce, Exec: api.ExecSection{Default: api.ActionDeny}}
	old := installed{plan: Plan{Policies: []CompiledPolicy{audit}}}
	refusal := errors.Join(&ExecKeepsAuditError{Err: errors.New("class change on a live route refused")})
	if kept := keptAuditPolicies(old, true, Plan{Policies: []CompiledPolicy{audit, strict}}, refusal); !kept[audit.Identity] || kept[strict.Identity] {
		t.Fatalf("unchanged Audit policy: kept %v", kept)
	}
	regenerated := audit
	regenerated.Revision = "r2"
	if kept := keptAuditPolicies(old, true, Plan{Policies: []CompiledPolicy{regenerated, strict}}, refusal); kept[audit.Identity] {
		t.Fatalf("a policy at a new revision is reported as enforced by the old one: kept %v", kept)
	}
}

// The section backend wraps the exec refusal ("exec section: %w"): it is
// still only the switch's refusal, so the unchanged Audit policy keeps its
// status. A wrapped error of anything else still fails it. Before the fix a
// single wrapper made keptAuditOnly false and the Audit policy NotReady.
func TestKeptAuditPoliciesThroughSectionWrapper(t *testing.T) {
	audit := CompiledPolicy{Identity: PolicyIdentity{UID: "exec", Generation: 1}, Revision: "r1", Mode: api.ModeAudit, Exec: api.ExecSection{Default: api.ActionDeny}}
	old := installed{plan: Plan{Policies: []CompiledPolicy{audit}}}
	plan := Plan{Policies: []CompiledPolicy{audit}}
	wrapped := errors.Join(fmt.Errorf("exec section: %w", errors.Join(&ExecKeepsAuditError{Err: errors.New("refused")})), &execModeSwitchState{reason: ExecModeSwitchRestartRequired, toStrict: true})
	if kept := keptAuditPolicies(old, true, plan, wrapped); !kept[audit.Identity] {
		t.Fatalf("wrapped switch refusal: kept %v", kept)
	}
	other := errors.Join(wrapped, fmt.Errorf("network section: %w", errors.New("map full")))
	if kept := keptAuditPolicies(old, true, plan, other); len(kept) != 0 {
		t.Fatalf("another section's failure spared the policy: kept %v", kept)
	}
}

// A held Audit route whose policies come back as a merged plan (an Audit
// policy that sorts first, and a Strict one) reads IG's census for the
// Strict policy, the one the binding moves to, as markStrictward does.
// Before the fix the hold read it for the first exec policy (the Audit one).
func TestHeldAuditMergedStrictBackCensusNamesStrictPolicy(t *testing.T) {
	c, _, _, _, _, b := heldAuditSetup(t)
	key := bindingKey(b)
	createPolicy(t, c.client.(*fake.FakeDynamicClient), execPolicy("audit-back", api.ModeAudit), "a-back")
	_ = c.Refresh(t.Context(), discover(b))
	_ = c.Refresh(t.Context(), discover(b))
	entry, ok := c.censusCache[key]
	if !ok || entry.want.policy != "exec-2" {
		t.Fatalf("census read for %q (cached %v), want the Strict policy exec-2", entry.want.policy, ok)
	}
}

// A merged policy's Degraded entries fit the status CRD: the rule key at
// most api.MaxRuleNameLength runes, the effective value a CRD enum value.
// Before the fix 16 long rule names made a key past the bound and the
// effective value was "notReported", so every status write was refused.
func TestExecMergeStatusFitsStatusCRD(t *testing.T) {
	strict := func(uid string, rules ...api.ExecRule) CompiledPolicy {
		return CompiledPolicy{Identity: PolicyIdentity{Namespace: "ns", Name: uid, UID: types.UID(uid)}, Revision: "r", Mode: api.ModeEnforce, RootRole: "agent", Exec: api.ExecSection{Default: api.ActionDeny, Rules: rules}}
	}
	var many []api.ExecRule
	for i := 0; i < execMergeRuleCap+2; i++ {
		name := fmt.Sprintf("%02d-%s", i, strings.Repeat("n", 40))
		many = append(many, api.ExecRule{Rule: api.Rule{Name: name, Action: api.ActionDeny, Mode: api.RuleAudit}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/bin/x"}}}})
	}
	_, entries := execMergeStatus([]CompiledPolicy{strict("x", many...), strict("y")}, "x")
	if len(entries) != 1 {
		t.Fatalf("entries %+v", entries)
	}
	e := entries[0]
	if n := len([]rune(e.Rule)); n > api.MaxRuleNameLength || !strings.HasPrefix(e.Rule, "ns/x/00-") || !strings.Contains(e.Rule, "more") {
		t.Fatalf("rule key (%d runes) %q", n, e.Rule)
	}
	if !slices.Contains([]string{"audit", "enforce", "tripwire"}, e.Effective) {
		t.Fatalf("effective %q is not a status CRD value", e.Effective)
	}
}

// P merged with Q on one container and with R on another names the same
// left-out rules on both routes: one Degraded entry, since the status CRD
// keys the list by rule and refuses a duplicate. The two routes' notes
// differ (only P+R over-blocks), so the note dedup does not catch it. Before the
// fix the entry was written twice.
func TestMergedExecDegradedOneEntryPerRule(t *testing.T) {
	p := execPolicy("p", api.ModeEnforce)
	p.Spec.Exec = &api.ExecSection{Default: api.ActionDeny, Rules: []api.ExecRule{{Rule: api.Rule{Name: "trial", Action: api.ActionAllow, Mode: api.RuleAudit}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/bin/trial"}}}}}}
	q := execPolicy("q", api.ModeEnforce)
	q.Spec.Containers = []string{"app"}
	r := execPolicy("r", api.ModeEnforce)
	r.Spec.Containers = []string{"other"}
	// R also has an audit rule next to its enforce default deny: P+R
	// over-blocks, so its note differs from P+Q's.
	r.Spec.Exec = &api.ExecSection{Default: api.ActionDeny, Rules: []api.ExecRule{{Rule: api.Rule{Name: "probe", Action: api.ActionAllow, Mode: api.RuleAudit}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/bin/probe"}}}}}}
	c, _, writer, _, _ := holdSetup(t, 0, p, q, r)
	one, two := binding(), binding()
	two.ContainerID, two.ContainerName, two.CgroupID = "c2", "other", 13
	if err := c.Refresh(t.Context(), discover(one, two)); err != nil {
		t.Fatal(err)
	}
	report := writer.reports["p"]
	if d := condition(report, "Degraded"); d == nil || !strings.Contains(d.Message, "blocks more than written") {
		t.Fatalf("P+R note missing: %+v", report.Status.Conditions)
	}
	rules := map[string]int{}
	for _, d := range report.Status.Degraded {
		rules[d.Rule]++
	}
	if len(rules) == 0 {
		t.Fatalf("no degraded entry: %+v", report.Status)
	}
	for rule, n := range rules {
		if n != 1 {
			t.Fatalf("degraded rule %q written %d times: %+v", rule, n, report.Status.Degraded)
		}
	}
}

// The mapping-gate warning follows the rules the merged policy keeps. The
// owner's pair: an enforce deny-all policy and an audit default-allow policy
// whose allow of /bin/tool has no fromImage. The merge leaves that audit
// rule out (the enforce default deny decides), so the merged policy is
// image-only and gets the gate: no "mappings are not judged" note. Before
// the fix the note read the left-out rule and said the gate was off.
func TestMergedExecGateNoteFollowsKeptRules(t *testing.T) {
	strict := execPolicy("strict", api.ModeEnforce)
	// A deny rule only: the section stays image-only (no allow), and the
	// fake engine refuses a policy with no rule.
	strict.Spec.Exec = &api.ExecSection{Default: api.ActionDeny, Rules: []api.ExecRule{{Rule: api.Rule{Name: "no-sh", Action: api.ActionDeny}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/bin/sh"}}}}}}
	trial := execPolicy("trial", api.ModeAudit)
	trial.Spec.Exec = &api.ExecSection{Default: api.ActionAllow, Rules: []api.ExecRule{{Rule: api.Rule{Name: "tool", Action: api.ActionAllow}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/bin/tool"}}}}}}
	c, _, writer, _, _ := holdSetup(t, 0, strict, trial)
	if err := c.Refresh(t.Context(), discover(binding())); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"strict", "trial"} {
		r := writer.reports[name]
		if r == nil {
			t.Fatalf("no report for %s", name)
		}
		for _, cond := range r.Status.Conditions {
			if strings.Contains(cond.Message, "mappings are not judged") {
				t.Fatalf("%s: gate reported off although the merged policy is image-only: %+v", name, cond)
			}
		}
	}
	// The trial rule is left out: its policy says so.
	if d := condition(writer.reports["trial"], "Degraded"); d == nil || !strings.Contains(d.Message, "tool") {
		t.Fatalf("trial: %+v", writer.reports["trial"].Status.Conditions)
	}
	// A kept non-image allow (enforce, so never left out) still turns the
	// gate off, and the note says so.
	deny := CompiledPolicy{Identity: PolicyIdentity{Namespace: "ns", Name: "strict", UID: "strict"}, Revision: "r", Mode: api.ModeEnforce, RootRole: "agent", Exec: api.ExecSection{Default: api.ActionDeny}}
	tool := deny
	tool.Identity = PolicyIdentity{Namespace: "ns", Name: "tool", UID: "tool"}
	tool.Exec.Rules = []api.ExecRule{{Rule: api.Rule{Name: "tool", Action: api.ActionAllow}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/bin/tool"}}}}}
	note, _ := execMergeStatus([]CompiledPolicy{deny, tool}, "strict")
	if !strings.Contains(note, "mappings are not judged") {
		t.Fatalf("kept non-image allow: note %q", note)
	}
}

// An Audit policy whose profiles resolve no exec rule carries Compile's
// placeholder allow, which the merge leaves out. Its status must not name
// the placeholder: no left-out audit rule (next to an enforce default deny)
// and no masking allow (next to an audit default deny).
func TestMergedExecStatusSkipsSourcePlaceholder(t *testing.T) {
	spec := api.PolicySpec{Containers: []string{"*"}, Mode: api.ModeAudit, Sources: []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}}
	none := resolverFunc(func(context.Context, string, string, string) ([]api.ExecRule, error) { return nil, nil })
	empty, err := Compile(t.Context(), PolicyIdentity{Namespace: "ns", Name: "empty", UID: "empty", Generation: 1}, spec, api.PolicyClasses{}, Binding{Namespace: "ns", ContainerName: "app"}, none)
	if err != nil || len(empty.Exec.Rules) != 1 || !empty.ExecPlaceholder(empty.Exec.Rules[0].Name) {
		t.Fatalf("placeholder policy: %+v %v", empty.Exec, err)
	}
	empty.Revision, empty.RootRole = "r", "agent"
	for _, mode := range []api.PolicyMode{api.ModeAudit, api.ModeEnforce} {
		t.Run(string(mode), func(t *testing.T) {
			tool := CompiledPolicy{Identity: PolicyIdentity{Namespace: "ns", Name: "tool", UID: "tool"}, Revision: "r", Mode: mode, RootRole: "agent", Exec: api.ExecSection{Default: api.ActionDeny, Rules: []api.ExecRule{{Rule: api.Rule{Name: "tool", Action: api.ActionAllow}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/bin/tool"}}}}}}}
			m, err := PlanExecMerge([]CompiledPolicy{empty, tool})
			if err != nil {
				t.Fatal(err)
			}
			// DropAudit may be set (another policy has an enforce default deny);
			// with no real audit rule it leaves nothing out.
			if i := m.Index("empty"); m.Shadows[i] || m.OverBlock[i] {
				t.Fatalf("placeholder counted as a rule: %+v", m)
			}
			if note, degraded := execMergeStatus([]CompiledPolicy{empty, tool}, "empty"); note != "" || len(degraded) != 0 {
				t.Fatalf("note %q, degraded %+v", note, degraded)
			}
		})
	}
}
