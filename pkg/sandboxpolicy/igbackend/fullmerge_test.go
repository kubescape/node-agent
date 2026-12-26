package igbackend

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"slices"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"k8s.io/apimachinery/pkg/types"
)

// TestMergeFullMatchesMultiPolicyEvaluator is the merge's proof: for random
// sets of 2-4 exec policies (random modes, defaults and up to three rules over
// three paths, plus the generated loader denies; about one in six a sources
// policy with only Compile's placeholder rule, judged by the reference as no
// rule, also for a file written at its path; also a file at the merge's
// class rule path and an exec with an unknown target path; about one rule in
// three with an argv predicate, judged on execs with matching, non-matching,
// incomplete and over-bound argv and known or unknown stdin), IG's reference
// evaluator
// judges every path both with the policies as IG's multi-policy merge
// (fullpolicy.Compile of every policy: merge contract rules 1-5) and with the
// one merged policy the shared engine binds (mergeFull). The merged policy
//   - never blocks an exec that the multi-policy merge blocks;
//   - blocks one the multi-policy merge allows only when ExecMerge.OverBlock
//     names a policy, and every such report is reached by some exec;
//   - decides every exec exactly as the multi-policy merge (action, mode,
//     block) unless the merge reports DropAudit, OverBlock or Shadows;
//   - has the route class of the plan (ExecPlanAuditOnly).
//
// The seed is fixed, so the case set is deterministic.
func TestMergeFullMatchesMultiPolicyEvaluator(t *testing.T) {
	rng := rand.New(rand.NewSource(10872))
	paths := []string{"/bin/sh", "/bin/tool", "/app/run"}
	facts := append(slices.Clone(paths), "/bin/other", "/lib/ld-linux-x86-64.so.2")
	modes := []api.PolicyMode{api.ModeAudit, api.ModeEnforce}
	defaults := []api.Action{"", api.ActionAllow, api.ActionDeny}
	ruleModes := []api.RuleMode{"", api.RuleAudit, api.RuleEnforce}
	actions := []api.Action{api.ActionAllow, api.ActionDeny}
	yes := true
	// Sources policies whose profiles resolve no exec rule: Compile gives
	// them the placeholder allow, which on its own changes no decision.
	placeholder := map[api.PolicyMode]sandboxpolicy.CompiledPolicy{}
	for _, m := range modes {
		spec := api.PolicySpec{Containers: []string{"*"}, Mode: m, Sources: []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}}
		p, err := sandboxpolicy.Compile(context.Background(), sandboxpolicy.PolicyIdentity{UID: "placeholder"}, spec, api.PolicyClasses{}, sandboxpolicy.Binding{Namespace: "ns", ContainerName: "app"}, noExecs{})
		if err != nil || len(p.Exec.Rules) != 1 || !p.ExecPlaceholder(p.Exec.Rules[0].Name) {
			t.Fatalf("placeholder policy: %+v %v", p.Exec, err)
		}
		p.RootRole = "root"
		placeholder[m] = p
	}
	placeholderPath := placeholder[api.ModeAudit].Exec.Rules[0].Target.Path[0]
	facts = append(facts, placeholderPath)
	// A separate source, so the path-only cases are those of the seed alone.
	argvRng := rand.New(rand.NewSource(10871))
	no := false
	argvPredicates := []*api.ArgvPredicate{
		{Contains: []string{"-c"}}, {Contains: []string{"-c", "x"}}, {Prefix: []string{"sh"}}, {Prefix: []string{"--", "x"}},
		{Contains: []string{"-c"}, Prefix: []string{"sh"}}, {StdinIsPipe: &yes}, {Contains: []string{"x"}, StdinIsPipe: &no},
	}
	overBound := make([]string, fullpolicy.MaxArgc+1)
	for i := range overBound {
		overBound[i] = "a"
	}
	type argvFact struct {
		argv     []string
		complete bool
		stdin    *bool
	}
	argvFacts := []argvFact{
		{argv: []string{"sh", "-c", "x"}, complete: true, stdin: &yes},
		{argv: []string{"tool", "--v"}, complete: true, stdin: &no},
		{argv: []string{"run"}, complete: true, stdin: &yes},
		{argv: nil, complete: false, stdin: &no},       // incomplete
		{argv: overBound, complete: true, stdin: &yes}, // over the count bound
		{argv: []string{"sh", "-c"}, complete: true},   // stdin unknown
	}
	var checked, inexact, underBlocks, overBlocks, flaggedOver, reachedOver, placeholders, argvRules, argvChecked, argvUnknown int
	for iter := 0; iter < 20000; iter++ {
		var policies []sandboxpolicy.CompiledPolicy
		for i, n := 0, 2+rng.Intn(3); i < n; i++ {
			if rng.Intn(6) == 0 {
				p := placeholder[modes[rng.Intn(2)]]
				p.Identity.UID, p.Revision = types.UID(fmt.Sprintf("uid-%d", i)), fmt.Sprintf("r-uid-%d", i)
				policies = append(policies, p)
				placeholders++
				continue
			}
			var rules []api.ExecRule
			for j := rng.Intn(4); j > 0; j-- {
				r := rule5Rule(fmt.Sprintf("r%d", j), actions[rng.Intn(2)], ruleModes[rng.Intn(3)], paths[rng.Intn(3)])
				if argvRng.Intn(3) == 0 {
					r.Target.Argv = argvPredicates[argvRng.Intn(len(argvPredicates))]
					argvRules++
				}
				rules = append(rules, r)
			}
			policies = append(policies, rule5Policy(fmt.Sprintf("uid-%d", i), modes[rng.Intn(2)], defaults[rng.Intn(3)], nil, rules...))
		}
		plan := sandboxpolicy.Plan{Revision: "combined", Policies: policies}
		merged, report, err := mergeFull(plan)
		if err != nil {
			t.Fatalf("iter %d: %v", iter, err)
		}
		multi := make([]fullpolicy.Policy, 0, len(report.merge.Policies))
		for _, p := range report.merge.Policies {
			fp, err := fullPolicy(p)
			if err != nil {
				t.Fatal(err)
			}
			// The reference judges the placeholder as what it means: no
			// rule (the policy has no default either, so no decision). As
			// an allow of the union it would lift another policy's default
			// deny for that path, the fail-open the merge must not have.
			fp.Rules = slices.DeleteFunc(fp.Rules, func(r fullpolicy.Rule) bool { return p.ExecPlaceholder(r.Name) })
			multi = append(multi, fp)
		}
		multiProg, err := fullpolicy.Compile(multi)
		if err != nil {
			t.Fatalf("iter %d: multi: %v", iter, err)
		}
		mergedProg, err := fullpolicy.Compile([]fullpolicy.Policy{merged})
		if err != nil {
			t.Fatalf("iter %d: merged: %v; %+v", iter, err, merged)
		}
		// The route class: Strict exactly when the plan is not audit only.
		object, err := fullpolicy.CompileSharedPolicy(merged)
		if err != nil {
			t.Fatalf("iter %d: shared: %v", iter, err)
		}
		if class, err := object.ExecutionClass(); err != nil || (class == 2) == sandboxpolicy.ExecPlanAuditOnly(plan) {
			t.Fatalf("iter %d: class %d, audit only %v: %+v", iter, class, sandboxpolicy.ExecPlanAuditOnly(plan), policies)
		}
		flagged := slices.Contains(report.merge.OverBlock, true)
		exact := !flagged && !slices.Contains(report.merge.DropAudit, true) && !slices.Contains(report.merge.Shadows, true)
		if flagged {
			flaggedOver++
		}
		if !exact {
			inexact++
		}
		over := false
		cases := make([]fullpolicy.Facts, 0, len(facts)*(1+len(argvFacts))+3)
		for _, path := range facts {
			cases = append(cases, fullpolicy.Facts{TargetPath: path, TargetFromImage: &yes, ActorPath: "/bin/x", ActorFromImage: &yes, RoleBootstrap: true, Container: "app"})
			for _, a := range argvFacts {
				cases = append(cases, fullpolicy.Facts{TargetPath: path, TargetFromImage: &yes, ActorPath: "/bin/x", ActorFromImage: &yes, RoleBootstrap: true, Container: "app", Argv: a.argv, ArgvComplete: a.complete, StdinIsPipe: a.stdin})
			}
		}
		// Files written at the placeholder path and at the merge's class
		// rule path (not from the image), and an exec whose target path is
		// unknown (a deleted file, past 255 bytes): an enforced rule that
		// cannot decide fails closed (an evaluation error that blocks a
		// Strict route), so the merge must not add one the policies lack.
		cases = append(cases,
			fullpolicy.Facts{TargetPath: placeholderPath, TargetFromImage: &no, ActorPath: "/bin/x", ActorFromImage: &yes, RoleBootstrap: true, Container: "app"},
			fullpolicy.Facts{TargetPath: "/.kubescape-no-merge-exec", TargetFromImage: &no, ActorPath: "/bin/x", ActorFromImage: &yes, RoleBootstrap: true, Container: "app"},
			fullpolicy.Facts{TargetPath: "", TargetFromImage: &no, ActorPath: "/bin/x", ActorFromImage: &yes, RoleBootstrap: true, Container: "app"})
		for _, f := range cases {
			path := f.TargetPath
			want, wantErr := multiProg.Evaluate(f)
			got, gotErr := mergedProg.Evaluate(f)
			// Facts an enforced rule may fail to decide on: an unknown
			// target, argv incomplete or over the bound, unknown stdin.
			// The path-only facts carry no argv: unknown to an argv rule.
			unknownFact := path == "" || !f.ArgvComplete || len(f.Argv) > fullpolicy.MaxArgc || f.StdinIsPipe == nil
			if !unknownFact && (wantErr != nil || gotErr != nil) {
				t.Fatalf("iter %d %s: %v / %v", iter, path, wantErr, gotErr)
			}
			if path == "" {
				path = "<unknown target>"
			}
			if f.Argv != nil || f.StdinIsPipe != nil {
				path = fmt.Sprintf("%s argv=%q complete=%v stdin=%v", path, f.Argv, f.ArgvComplete, f.StdinIsPipe)
				argvChecked++
				if unknownFact {
					argvUnknown++
				}
			}
			if wantErr != nil || gotErr != nil {
				// Only Block is defined on an evaluation error.
				want.Action, want.Mode, got.Action, got.Mode = "", "", "", ""
			}
			checked++
			switch {
			case want.Block && !got.Block:
				underBlocks++
				t.Errorf("iter %d %s: the merged policy allows an exec the multi-policy merge blocks: %+v", iter, path, policies)
			case got.Block && !want.Block:
				overBlocks++
				over = true
				if !flagged {
					t.Errorf("iter %d %s: the merged policy blocks more, unreported: %+v", iter, path, policies)
				}
			}
			if exact && (want.Action != got.Action || want.Mode != got.Mode || want.Block != got.Block) {
				t.Errorf("iter %d %s: exact merge decided %s/%s/%v, multi-policy %s/%s/%v: %+v", iter, path, got.Action, got.Mode, got.Block, want.Action, want.Mode, want.Block, policies)
			}
		}
		if flagged && over {
			reachedOver++
		}
	}
	if underBlocks != 0 || checked == 0 || inexact == 0 || overBlocks == 0 || flaggedOver == 0 || reachedOver == 0 {
		t.Fatalf("checked %d, inexact plans %d, under-blocks %d, over-blocks %d (%d flagged plans, %d reached)", checked, inexact, underBlocks, overBlocks, flaggedOver, reachedOver)
	}
	if placeholders == 0 || argvRules == 0 || argvUnknown == 0 {
		t.Fatalf("placeholder policies %d, argv rules %d, argv decisions with an unknown fact %d", placeholders, argvRules, argvUnknown)
	}
	t.Logf("checked %d decisions (%d with argv facts, %d of them unknown), %d inexact plans, %d under-blocks, %d over-blocks in %d of %d flagged plans, %d placeholder policies, %d argv rules", checked, argvChecked, argvUnknown, inexact, underBlocks, overBlocks, reachedOver, flaggedOver, placeholders, argvRules)
}

// An over-block report needs every enforce default-deny policy (two or more)
// to have audit rules: the exact case, with the exec it blocks.
func TestMergeFullOverBlockCase(t *testing.T) {
	a := rule5Policy("uid-a", api.ModeEnforce, api.ActionDeny, nil, rule5Rule("trial", "allow", "audit", "/bin/tool"))
	b := rule5Policy("uid-b", api.ModeEnforce, api.ActionDeny, nil, rule5Rule("trial", "allow", "audit", "/bin/tool"))
	m, err := sandboxpolicy.PlanExecMerge([]sandboxpolicy.CompiledPolicy{a, b})
	if err != nil || !m.OverBlock[0] || !m.OverBlock[1] {
		t.Fatalf("%+v %v", m, err)
	}
	// One of them without audit rules: the other's audit rules are left out
	// (reports only), and nothing blocks more.
	b.Exec.Rules = nil
	m, err = sandboxpolicy.PlanExecMerge([]sandboxpolicy.CompiledPolicy{a, b})
	if err != nil || m.OverBlock[0] || m.OverBlock[1] || !m.DropAudit[0] {
		t.Fatalf("%+v %v", m, err)
	}
}

// DW1 and DW3 on the shared engine: two exec policies on one container bind
// as one merged policy, both enforced as written; removing one republishes the
// other on the same route (same session, same policy ID), and its verdicts
// never name the removed policy; a policy added later is attributed.
func TestSharedEngineBindsMergedExecPolicies(t *testing.T) {
	f := newSharedFixture(t)
	a := rule5Policy("uid-a", api.ModeEnforce, api.ActionDeny, nil, rule5Rule("allow-a", "allow", "", "/bin/a"))
	b := rule5Policy("uid-b", api.ModeEnforce, api.ActionDeny, nil, rule5Rule("allow-b", "allow", "", "/bin/b"), rule5Rule("no-shell", "deny", "", "/bin/sh"))
	c := rule5Policy("uid-c", api.ModeEnforce, api.ActionAllow, nil, rule5Rule("no-tool", "deny", "", "/bin/tool"))
	both := sandboxpolicy.Plan{Revision: "ab", Policies: []sandboxpolicy.CompiledPolicy{b, a}}
	if result, err := f.backend.Replace(context.Background(), f.binding, both); err != nil || !result.Committed {
		t.Fatalf("two exec policies: %+v %v", result, err)
	}
	if len(f.node.sessions) != 1 {
		t.Fatalf("sessions %d", len(f.node.sessions))
	}
	session := f.node.sessions[0]
	source := session.inputs[len(session.inputs)-1].Source
	if source.ID != "uid-a" {
		t.Fatalf("route policy ID %q, want the smallest UID", source.ID)
	}
	blocks := func(source *fullpolicy.Policy, path string) bool {
		t.Helper()
		prog, err := fullpolicy.Compile([]fullpolicy.Policy{*source})
		if err != nil {
			t.Fatal(err)
		}
		yes := true
		d, err := prog.Evaluate(fullpolicy.Facts{TargetPath: path, TargetFromImage: &yes, ActorPath: "/bin/x", ActorFromImage: &yes, RoleBootstrap: true, Container: "app"})
		if err != nil {
			t.Fatal(err)
		}
		return d.Block
	}
	for path, want := range map[string]bool{"/bin/a": false, "/bin/b": false, "/bin/sh": true, "/bin/other": true} {
		if blocks(source, path) != want {
			t.Fatalf("merged %s: block %v", path, !want)
		}
	}
	decode := func(plan sandboxpolicy.Plan, rule string) sandboxpolicy.Verdict {
		t.Helper()
		d := verdictDecoder(t, plan)
		k, err := CompileFull(sandboxpolicy.Binding{CgroupID: 19, ContainerName: "app"}, plan, 7, nil)
		if err != nil {
			t.Fatal(err)
		}
		var bits [4]uint64
		deny, mode := uint32(0), uint32(2)
		for i, r := range k.Rules {
			if r.Name == rule {
				bits[i/64] |= 1 << uint(i%64)
				if d.rules[i].Action == api.ActionDeny {
					deny = 1
				}
			}
		}
		v, err := d.Decode(RawFullVerdict{RawVerdict: RawVerdict{Generation: 7, Cgroup: 19, Deny: deny, Mode: mode}, MatchedRules: bits})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := decode(both, "no-shell"); v.Policy.UID != "uid-b" || v.Rule != "no-shell" || len(v.Matches) != 1 || v.Matches[0].Revision != "r-uid-b" {
		t.Fatalf("DW2: %+v", v)
	}
	// Remove uid-a, whose UID is the route ID: the controller keeps the ID
	// (applyNativeID); the route republishes in place.
	b.NativeID = "uid-a"
	only := sandboxpolicy.Plan{Revision: "b", Policies: []sandboxpolicy.CompiledPolicy{b}}
	if result, err := f.backend.Replace(context.Background(), f.binding, only); err != nil || !result.Committed {
		t.Fatalf("remove uid-a: %+v %v", result, err)
	}
	if len(f.node.sessions) != 1 {
		t.Fatalf("removal re-bound: %d sessions", len(f.node.sessions))
	}
	source = session.inputs[len(session.inputs)-1].Source
	if source.ID != "uid-a" || !blocks(source, "/bin/a") || blocks(source, "/bin/b") || !blocks(source, "/bin/sh") {
		t.Fatalf("after removal: %+v", source)
	}
	if v := decode(only, "no-shell"); v.Policy.UID != "uid-b" || v.Rule != "no-shell" {
		t.Fatalf("after removal the verdict names %+v", v)
	}
	if v := decode(only, "allow-b"); v.Policy.UID != "uid-b" || slices.ContainsFunc(v.PolicySet, func(r sandboxpolicy.PolicyRevision) bool { return r.Policy.UID == "uid-a" }) {
		t.Fatalf("after removal the verdict names %+v", v)
	}
	// Add uid-c later: merged again under the kept route ID.
	c.NativeID = "uid-a"
	later := sandboxpolicy.Plan{Revision: "bc", Policies: []sandboxpolicy.CompiledPolicy{b, c}}
	if result, err := f.backend.Replace(context.Background(), f.binding, later); err != nil || !result.Committed || len(f.node.sessions) != 1 {
		t.Fatalf("add uid-c: %+v %v", result, err)
	}
	source = session.inputs[len(session.inputs)-1].Source
	if source.ID != "uid-a" || !blocks(source, "/bin/tool") || blocks(source, "/bin/b") {
		t.Fatalf("after adding uid-c: %+v", source)
	}
	if v := decode(later, "no-tool"); v.Policy.UID != "uid-c" || v.Rule != "no-tool" {
		t.Fatalf("added policy attribution %+v", v)
	}
	for _, r := range verdictDecoder(t, later).rules {
		if r.Policy.UID == "uid-a" {
			t.Fatalf("a rule names the removed policy: %+v", r)
		}
	}
}

// A merge that would judge roles differently is refused before Bind with
// ExecPolicyMergeUnsupported, before Bind (no route slot taken).
func TestSharedEngineRefusesRoleMerges(t *testing.T) {
	roleRule := rule5Rule("worker", "allow", "", "/bin/a")
	roleRule.Target.SetRole = "worker"
	for name, plan := range map[string][]sandboxpolicy.CompiledPolicy{
		"root roles": {rule5Policy("uid-a", api.ModeEnforce, api.ActionDeny, nil), func() sandboxpolicy.CompiledPolicy {
			p := rule5Policy("uid-b", api.ModeEnforce, api.ActionDeny, nil)
			p.RootRole = "other"
			return p
		}()},
		"two role users":   {rule5Policy("uid-a", api.ModeEnforce, api.ActionDeny, nil, roleRule), rule5Policy("uid-b", api.ModeEnforce, api.ActionDeny, nil, roleRule)},
		"dropped set-role": {rule5Policy("uid-a", api.ModeEnforce, api.ActionDeny, nil), rule5Policy("uid-b", api.ModeAudit, api.ActionDeny, nil, roleRule)},
	} {
		f := newSharedFixture(t)
		_, err := f.backend.Replace(context.Background(), f.binding, sandboxpolicy.Plan{Revision: "x", Policies: plan})
		var refused *sandboxpolicy.BindingRefusedError
		if !errors.As(err, &refused) || refused.Reason != sandboxpolicy.ExecPolicyMergeUnsupported {
			t.Fatalf("%s: %v", name, err)
		}
		// Refused at compile, before the lease is taken.
		if len(f.node.sessions) != 0 || len(f.backend.records) != 0 {
			t.Fatalf("%s bound %d sessions, records %d", name, len(f.node.sessions), len(f.backend.records))
		}
	}
}

// A plan of one policy compiles exactly as before the merge existed, so an
// upgrade republishes no single-policy route. The digests are of CompileFull
// at the merge's parent commit (origin/main aa346237).
func TestCompileFullSinglePolicyUnchanged(t *testing.T) {
	for name, want := range singlePolicyGolden {
		plan := singlePolicyFixtures()[name]
		k, err := CompileFull(sandboxpolicy.Binding{ContainerName: "app"}, plan, 7, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := programDigest(t, k); got != want {
			t.Errorf("%s: program digest %s, want %s", name, got, want)
		}
	}
	if len(singlePolicyGolden) != len(singlePolicyFixtures()) {
		t.Fatalf("%d golden digests for %d fixtures", len(singlePolicyGolden), len(singlePolicyFixtures()))
	}
}

func programDigest(t *testing.T, k *fullpolicy.KernelProgram) string {
	t.Helper()
	data, err := json.Marshal(k)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// singlePolicyFixtures are the single-policy plans of this package's tests,
// and every single-policy shape of the merge's differential generator.
func singlePolicyFixtures() map[string]sandboxpolicy.Plan {
	out := map[string]sandboxpolicy.Plan{"singlePlan": singlePlan()}
	first := fullPlan()
	first.Policies = first.Policies[:1]
	out["fullPlan[0]"] = first
	second := fullPlan()
	second.Policies = second.Policies[1:]
	second.Policies[0].RootRole = "other-root"
	out["fullPlan[1]"] = second
	native := singlePlan()
	native.Policies[0].NativeID = types.UID("route-id")
	out["native"] = native
	for _, mode := range []api.PolicyMode{api.ModeAudit, api.ModeEnforce} {
		for _, def := range []api.Action{"", api.ActionAllow, api.ActionDeny} {
			for _, ruleMode := range []api.RuleMode{"", api.RuleAudit, api.RuleEnforce} {
				for _, action := range []api.Action{api.ActionAllow, api.ActionDeny} {
					p := rule5Policy("uid-x", mode, def, nil, rule5Rule("r", action, ruleMode, "/bin/tool"))
					out[fmt.Sprintf("%s/%s/%s/%s", mode, def, ruleMode, action)] = sandboxpolicy.Plan{Revision: "single", Policies: []sandboxpolicy.CompiledPolicy{p}}
				}
			}
		}
	}
	return out
}

// singlePolicyGolden: CompileFull digests of singlePolicyFixtures at origin/main
// aa346237, before the merge (TestCompileFullSinglePolicyUnchanged).
var singlePolicyGolden = map[string]string{
	"audit///allow":               "3c2b512c0b8b9f5466d9fdd20691d4c6d2b541cf9e876289af789c9ba88679bf",
	"audit///deny":                "d3dac1e170037ae0d5896903c53272cbaa61567be55bd706abe78aef666ca527",
	"audit//audit/allow":          "3c2b512c0b8b9f5466d9fdd20691d4c6d2b541cf9e876289af789c9ba88679bf",
	"audit//audit/deny":           "d3dac1e170037ae0d5896903c53272cbaa61567be55bd706abe78aef666ca527",
	"audit//enforce/allow":        "33ac0002e67e627806cccb1ee731f3774a88d5539c7ebf10b071777b371f305d",
	"audit//enforce/deny":         "ce1c9243cedf1b71a13b5a19df955cbdf007cafcfb4ef29311874c499d35be30",
	"audit/allow//allow":          "77b03ef802fd0abcbec53d09c8b755588d160b6eeb06506bc4d18d5edd552716",
	"audit/allow//deny":           "cc8527eaed0318c7677d05da08bcb6529f5b989713ccfb82764e64cae2598ca6",
	"audit/allow/audit/allow":     "77b03ef802fd0abcbec53d09c8b755588d160b6eeb06506bc4d18d5edd552716",
	"audit/allow/audit/deny":      "cc8527eaed0318c7677d05da08bcb6529f5b989713ccfb82764e64cae2598ca6",
	"audit/allow/enforce/allow":   "5a5e2cf8f06fbdd45fdcf87434d7bd3116527533e433518c524171ca9b5ef9b3",
	"audit/allow/enforce/deny":    "112f6a04ae7115dc652017a97c9b965df39af662aee4eec97466870b36bed863",
	"audit/deny//allow":           "ec3764347843330d6dd0f7745be607e6b346783f4d2f14e43dfbf083d7df1578",
	"audit/deny//deny":            "fa1fae6bb855f48fc61ffd157a112ae87190e09a1ef771e2da49eb58d6b89f1f",
	"audit/deny/audit/allow":      "ec3764347843330d6dd0f7745be607e6b346783f4d2f14e43dfbf083d7df1578",
	"audit/deny/audit/deny":       "fa1fae6bb855f48fc61ffd157a112ae87190e09a1ef771e2da49eb58d6b89f1f",
	"audit/deny/enforce/allow":    "49980b85ca29f41531b8cce702e07652aa3b2738cd671a5d6024ea7c87aa1aab",
	"audit/deny/enforce/deny":     "60b5f7d982c3b2042448cc25072a5dbdc5347a9d67205c08cd1df6bb2f8747bb",
	"enforce///allow":             "4d56dd4a45a7e5199b77658fe41fda0d18325566cb33023b53fd7375f48c9614",
	"enforce///deny":              "f9ad5c6c3accd9ab4fc6321ddb8bdd1911837579f9a4dff966edea19f7433d83",
	"enforce//audit/allow":        "e605e78222f6748afd793e5d81b7a2d6789560546f287c3342f0927aea9eafdb",
	"enforce//audit/deny":         "aa781f439b9e91556dbe3cd598c015e64f92f61708c39420e35847512d70f7fa",
	"enforce//enforce/allow":      "4d56dd4a45a7e5199b77658fe41fda0d18325566cb33023b53fd7375f48c9614",
	"enforce//enforce/deny":       "f9ad5c6c3accd9ab4fc6321ddb8bdd1911837579f9a4dff966edea19f7433d83",
	"enforce/allow//allow":        "bdf8dea09d03bf700ff9fca330f5c81eadb70e3bc5ec28e8d4d7ad2d5d729080",
	"enforce/allow//deny":         "8b3a2af155801b34de46daa2c60e34a03682d8314d964f0f6291d4a53933d602",
	"enforce/allow/audit/allow":   "ce6d255c3eea9fd2afe89d74a2a7e5fa45905814ff500d562e2d84a9a20e8a00",
	"enforce/allow/audit/deny":    "406932635a961bb36f6fa286709de375db167100bb3cd34d875d93cc2c5a916f",
	"enforce/allow/enforce/allow": "bdf8dea09d03bf700ff9fca330f5c81eadb70e3bc5ec28e8d4d7ad2d5d729080",
	"enforce/allow/enforce/deny":  "8b3a2af155801b34de46daa2c60e34a03682d8314d964f0f6291d4a53933d602",
	"enforce/deny//allow":         "d729685e0ee83b7b10b593e9fed70807b2b7d86209dc9431977ad6fa35f292e1",
	"enforce/deny//deny":          "40c758802e7380e89cf2e7f22c32ffda459635c5ecef0dfc5f57bd8dcfcdf271",
	"enforce/deny/audit/allow":    "5933e8dfcaf6f533de81914e90ef5729f999d5ae48146f997fce596a4cb0f1ca",
	"enforce/deny/audit/deny":     "ead504eb01783665aa5f6cac519d94d86fa3bbf0961fd3a99e2658375406a22c",
	"enforce/deny/enforce/allow":  "d729685e0ee83b7b10b593e9fed70807b2b7d86209dc9431977ad6fa35f292e1",
	"enforce/deny/enforce/deny":   "40c758802e7380e89cf2e7f22c32ffda459635c5ecef0dfc5f57bd8dcfcdf271",
	"fullPlan[0]":                 "6e6c9fbaaed7a0fa5b36e5638a4b647b0e0087f41f46d641300378f07f9d0a18",
	"fullPlan[1]":                 "1a0253509481361f8ca84fb093634574d3c09023f217af7bfd19415ded0a74da",
	"native":                      "5a3c6b6862454532f574c499168c3c226d38be4e964be285a589d3d1f65e9adc",
	"singlePlan":                  "a2c7af4a7cf3019365270f3f85c8688ce3d72ff8f7cce0d2e56f83b234bd2aa1",
}

// The mapping gate follows the merged policy: on when every policy is
// image-only (the merge's class rule does not turn it off), off when one
// allows a file not from the image, and the status then says so.
func TestMergeFullMappingGate(t *testing.T) {
	yes := true
	imageRule := rule5Rule("image", "allow", "", "/**")
	imageRule.Target.FromImage = &yes
	image := rule5Policy("uid-a", api.ModeEnforce, api.ActionDeny, nil, imageRule)
	// An enforce policy with only an audit rule and no default: the merged
	// default is uid-b's audit deny, so the merge adds its class rule.
	auditImage := rule5Policy("uid-b", api.ModeAudit, api.ActionDeny, nil, imageRule)
	trial := rule5Policy("uid-c", api.ModeEnforce, "", nil, rule5Rule("trial", "deny", "audit", "/bin/sh"))
	merged, report, err := mergeFull(sandboxpolicy.Plan{Revision: "x", Policies: []sandboxpolicy.CompiledPolicy{auditImage, trial}})
	if err != nil || !slices.ContainsFunc(merged.Rules, func(r fullpolicy.Rule) bool { return r.Origin == mergeOrigin }) || report == nil {
		t.Fatalf("class rule: %+v %v", merged, err)
	}
	if !imageOnlyExec(&merged) {
		t.Fatalf("the class rule turned the mapping gate off: %+v", merged.Rules)
	}
	merged, _, err = mergeFull(sandboxpolicy.Plan{Revision: "x", Policies: []sandboxpolicy.CompiledPolicy{image, rule5Policy("uid-d", api.ModeEnforce, api.ActionDeny, nil, rule5Rule("tool", "allow", "", "/bin/tool"))}})
	if err != nil || imageOnlyExec(&merged) {
		t.Fatalf("gate on with a non-image allow: %v", err)
	}
}

type noExecs struct{}

func (noExecs) ResolveExecs(context.Context, string, string, string) ([]api.ExecRule, error) {
	return nil, nil
}

// A sources policy whose profiles resolve no exec rule carries Compile's
// placeholder allow (no fromImage). Merged next to an image-only enforce
// default deny it must not become an enforced allow of the union: a file
// written at the placeholder path stays denied, and the mapping gate stays
// on. Before the fix the placeholder was kept in enforce mode, the path ran
// and imageOnlyExec was false.
func TestMergeFullLeavesOutSourcePlaceholder(t *testing.T) {
	spec := api.PolicySpec{Containers: []string{"*"}, Mode: api.ModeEnforce, Sources: []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}}
	sources, err := sandboxpolicy.Compile(context.Background(), sandboxpolicy.PolicyIdentity{UID: "uid-s", Generation: 1}, spec, api.PolicyClasses{}, sandboxpolicy.Binding{Namespace: "ns", ContainerName: "app"}, noExecs{})
	if err != nil || len(sources.Exec.Rules) != 1 || !sources.ExecPlaceholder(sources.Exec.Rules[0].Name) {
		t.Fatalf("placeholder policy: %+v %v", sources.Exec, err)
	}
	sources.RootRole = "root"
	yes := true
	imageRule := rule5Rule("image", "allow", "", "/**")
	imageRule.Target.FromImage = &yes
	image := rule5Policy("uid-a", api.ModeEnforce, api.ActionDeny, nil, imageRule)
	merged, _, err := mergeFull(sandboxpolicy.Plan{Revision: "x", Policies: []sandboxpolicy.CompiledPolicy{image, sources}})
	if err != nil {
		t.Fatal(err)
	}
	if !imageOnlyExec(&merged) {
		t.Fatalf("the placeholder turned the mapping gate off: %+v", merged.Rules)
	}
	prog, err := fullpolicy.Compile([]fullpolicy.Policy{merged})
	if err != nil {
		t.Fatal(err)
	}
	no := false
	d, err := prog.Evaluate(fullpolicy.Facts{TargetPath: sources.Exec.Rules[0].Target.Path[0], TargetFromImage: &no, ActorPath: "/bin/x", ActorFromImage: &yes, RoleBootstrap: true, Container: "app"})
	if err != nil || !d.Block {
		t.Fatalf("a written file at the placeholder path is not denied: %+v %v", d, err)
	}
	// Two placeholder policies alone still publish a rule (the engine
	// refuses an empty policy), in the route's class, changing no decision.
	other := sources
	other.Identity.UID, other.Revision = "uid-t", "r-t"
	merged, _, err = mergeFull(sandboxpolicy.Plan{Revision: "y", Policies: []sandboxpolicy.CompiledPolicy{sources, other}})
	if err != nil || len(merged.Rules) != 1 || merged.Rules[0].Origin != mergeOrigin || merged.Rules[0].Mode != fullpolicy.Enforce {
		t.Fatalf("two placeholder policies: %+v %v", merged, err)
	}
	if _, err := fullpolicy.CompileSharedPolicy(merged); err != nil {
		t.Fatalf("two placeholder policies not publishable: %v", err)
	}
}

type oneExec struct{ path string }

func (o oneExec) ResolveExecs(context.Context, string, string, string) ([]api.ExecRule, error) {
	return []api.ExecRule{{Rule: api.Rule{Action: api.ActionAllow}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{o.path}}}}}, nil
}

// A profile that resolves one allow at the placeholder path imports a real
// rule, not the placeholder: the merge keeps it, and the path runs as under
// IG's multi-policy merge. Before the fix ExecPlaceholder matched the
// imported rule by shape and the merge dropped it, so the merged policy
// blocked the path with no OverBlock report.
func TestMergeFullKeepsImportedAllowAtPlaceholderPath(t *testing.T) {
	empty, err := sandboxpolicy.Compile(context.Background(), sandboxpolicy.PolicyIdentity{UID: "uid-s", Generation: 1}, api.PolicySpec{Containers: []string{"*"}, Mode: api.ModeEnforce, Sources: []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}}, api.PolicyClasses{}, sandboxpolicy.Binding{Namespace: "ns", ContainerName: "app"}, noExecs{})
	if err != nil {
		t.Fatal(err)
	}
	path := empty.Exec.Rules[0].Target.Path[0]
	spec := api.PolicySpec{Containers: []string{"*"}, Mode: api.ModeEnforce, Sources: []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}}
	imported, err := sandboxpolicy.Compile(context.Background(), sandboxpolicy.PolicyIdentity{UID: "uid-s", Generation: 1}, spec, api.PolicyClasses{}, sandboxpolicy.Binding{Namespace: "ns", ContainerName: "app"}, oneExec{path})
	if err != nil || len(imported.Exec.Rules) != 1 {
		t.Fatalf("imported policy: %+v %v", imported.Exec, err)
	}
	if imported.ExecPlaceholder(imported.Exec.Rules[0].Name) {
		t.Errorf("imported allow %s taken for the placeholder", imported.Exec.Rules[0].Name)
	}
	imported.RootRole, imported.Revision = "root", "r-s"
	tool := rule5Policy("uid-a", api.ModeEnforce, api.ActionDeny, nil, rule5Rule("tool", "allow", "", "/bin/tool"))
	plan := sandboxpolicy.Plan{Revision: "x", Policies: []sandboxpolicy.CompiledPolicy{tool, imported}}
	merged, _, err := mergeFull(plan)
	if err != nil {
		t.Fatal(err)
	}
	m, err := sandboxpolicy.PlanExecMerge(plan.Policies)
	if err != nil || slices.Contains(m.OverBlock, true) {
		t.Fatalf("merge plan: %+v %v", m, err)
	}
	var refs []fullpolicy.Policy
	for _, p := range plan.Policies {
		fp, err := fullPolicy(p)
		if err != nil {
			t.Fatal(err)
		}
		refs = append(refs, fp)
	}
	multi, err := fullpolicy.Compile(refs)
	if err != nil {
		t.Fatal(err)
	}
	one, err := fullpolicy.Compile([]fullpolicy.Policy{merged})
	if err != nil {
		t.Fatal(err)
	}
	yes := true
	f := fullpolicy.Facts{TargetPath: path, TargetFromImage: &yes, ActorPath: "/bin/x", ActorFromImage: &yes, RoleBootstrap: true, Container: "app"}
	want, wantErr := multi.Evaluate(f)
	got, gotErr := one.Evaluate(f)
	if wantErr != nil || gotErr != nil || want.Block || got.Block || got.Action != want.Action || got.Mode != want.Mode {
		t.Fatalf("imported allow at %s: multi-policy %+v %v, merged %+v %v", path, want, wantErr, got, gotErr)
	}
}

// usesImage is IG's FromImage-policy test (sharedPolicyUsesImage): a rule
// with an image predicate makes IG refuse the policy on a binding with no
// sealed image set.
func usesImage(p fullpolicy.Policy) bool {
	return slices.ContainsFunc(p.Rules, func(r fullpolicy.Rule) bool { return r.Target.FromImage != nil || r.Actor.FromImage != nil })
}

// The merge's class rule never adds an image predicate: a merged policy whose
// own rules need no image provenance stays publishable on a binding with no
// sealed image set. Before the fix the class rule was an allow with
// fromImage, so the merge below needed the image index.
func TestMergeFullClassRuleNeedsNoImage(t *testing.T) {
	audit := rule5Policy("uid-b", api.ModeAudit, api.ActionDeny, nil, rule5Rule("tool", "allow", "", "/bin/tool"))
	trial := rule5Policy("uid-c", api.ModeEnforce, "", nil, rule5Rule("trial", "deny", "audit", "/bin/sh"))
	merged, _, err := mergeFull(sandboxpolicy.Plan{Revision: "x", Policies: []sandboxpolicy.CompiledPolicy{audit, trial}})
	if err != nil || !slices.ContainsFunc(merged.Rules, func(r fullpolicy.Rule) bool { return r.Origin == mergeOrigin }) {
		t.Fatalf("class rule: %+v %v", merged, err)
	}
	if usesImage(merged) {
		t.Fatalf("the class rule made the merged policy need a sealed image set: %+v", merged.Rules)
	}
	object, err := fullpolicy.CompileSharedPolicy(merged)
	if err != nil {
		t.Fatal(err)
	}
	if class, err := object.ExecutionClass(); err != nil || class != 2 {
		t.Fatalf("class %d %v, want Strict", class, err)
	}
}

// A refused merge on an update (a role-using policy added next to a running
// route) publishes nothing: the last-good route of the first policy stays
// bound, unchanged and not withdrawn (docs: refused merges).
func TestSharedEngineRefusedMergeKeepsLastGood(t *testing.T) {
	roleRule := rule5Rule("worker", "allow", "", "/bin/a")
	roleRule.Target.SetRole = "worker"
	a := rule5Policy("uid-a", api.ModeEnforce, api.ActionDeny, nil, roleRule)
	f := newSharedFixture(t)
	if result, err := f.backend.Replace(context.Background(), f.binding, sandboxpolicy.Plan{Revision: "a", Policies: []sandboxpolicy.CompiledPolicy{a}}); err != nil || !result.Committed {
		t.Fatalf("bind a: %+v %v", result, err)
	}
	session := f.node.sessions[0]
	inputs, route := len(session.inputs), session.route
	b := rule5Policy("uid-b", api.ModeEnforce, api.ActionDeny, nil, roleRule)
	_, err := f.backend.Replace(context.Background(), f.binding, sandboxpolicy.Plan{Revision: "ab", Policies: []sandboxpolicy.CompiledPolicy{a, b}})
	var refused *sandboxpolicy.BindingRefusedError
	if !errors.As(err, &refused) || refused.Reason != sandboxpolicy.ExecPolicyMergeUnsupported {
		t.Fatalf("add b: %v", err)
	}
	if len(f.node.sessions) != 1 || session.withdrawn || len(session.inputs) != inputs || session.route != route || session.inputs[inputs-1].Source.ID != "uid-a" {
		t.Fatalf("last-good route not kept: sessions %d withdrawn %v inputs %d/%d route %d/%d", len(f.node.sessions), session.withdrawn, len(session.inputs), inputs, session.route, route)
	}
}

// A file written at the placeholder path in a container whose merged route
// has a sources placeholder policy and a default-deny policy: on a Strict
// route its exec is denied (blocked); on an Audit route it gets a would-deny
// verdict and runs. Before the fix both ran with an allow of the
// placeholder rule.
func TestMergedPlaceholderPathDecision(t *testing.T) {
	yes, no := true, false
	for _, mode := range []api.PolicyMode{api.ModeEnforce, api.ModeAudit} {
		spec := api.PolicySpec{Containers: []string{"*"}, Mode: mode, Sources: []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}}
		sources, err := sandboxpolicy.Compile(context.Background(), sandboxpolicy.PolicyIdentity{UID: "uid-s"}, spec, api.PolicyClasses{}, sandboxpolicy.Binding{Namespace: "ns", ContainerName: "app"}, noExecs{})
		if err != nil {
			t.Fatal(err)
		}
		sources.RootRole = "root"
		deny := rule5Policy("uid-a", mode, api.ActionDeny, nil, rule5Rule("tool", "allow", "", "/bin/tool"))
		plan := sandboxpolicy.Plan{Revision: "x", Policies: []sandboxpolicy.CompiledPolicy{deny, sources}}
		merged, _, err := mergeFull(plan)
		if err != nil {
			t.Fatal(err)
		}
		object, err := fullpolicy.CompileSharedPolicy(merged)
		if err != nil {
			t.Fatal(err)
		}
		if class, err := object.ExecutionClass(); err != nil || (class == 2) != (mode == api.ModeEnforce) {
			t.Fatalf("%s: class %d %v", mode, class, err)
		}
		prog, err := fullpolicy.Compile([]fullpolicy.Policy{merged})
		if err != nil {
			t.Fatal(err)
		}
		d, err := prog.Evaluate(fullpolicy.Facts{TargetPath: sources.Exec.Rules[0].Target.Path[0], TargetFromImage: &no, ActorPath: "/bin/x", ActorFromImage: &yes, RoleBootstrap: true, Container: "app"})
		if err != nil {
			t.Fatal(err)
		}
		switch mode {
		case api.ModeEnforce:
			if d.Action != fullpolicy.Deny || !d.Block {
				t.Fatalf("Strict route: %+v, want a blocking deny", d)
			}
		case api.ModeAudit:
			if d.Action != fullpolicy.Deny || d.Mode != fullpolicy.Audit || d.Block {
				t.Fatalf("Audit route: %+v, want a would-deny that runs", d)
			}
		}
	}
}

// The merge's class rule never decides an exec. The owner's case: an enforce
// default-allow policy whose only rule is an audit allow, and an audit
// default-deny policy, merge into a Strict route that needs the class rule.
// A file at the class rule's path, and an exec whose target path is unknown
// (a deleted file, a path past 255 bytes), are decided as the multi-policy
// merge decides them: an audit deny that runs, not a block. Before the fix
// the class rule was an enforce deny of a real path: the file there was
// blocked, and an unknown path failed closed, with no OverBlock report.
func TestMergeFullClassRuleNeverDecides(t *testing.T) {
	const mergeClassFile = "/.kubescape-no-merge-exec" // a real file there
	if fullruntime.SharedProductFactSupport()[fullruntime.SharedPredicateActorContainer] != fullruntime.SharedFactSupported {
		t.Fatal("the shared product does not support the class rule's actor.container predicate")
	}
	a := rule5Policy("uid-a", api.ModeEnforce, api.ActionAllow, nil, rule5Rule("trial", "allow", "audit", "/bin/tool"))
	b := rule5Policy("uid-b", api.ModeAudit, api.ActionDeny, nil, rule5Rule("other", "allow", "", "/bin/other"))
	plan := sandboxpolicy.Plan{Revision: "x", Policies: []sandboxpolicy.CompiledPolicy{a, b}}
	merged, report, err := mergeFull(plan)
	if err != nil || !slices.ContainsFunc(merged.Rules, func(r fullpolicy.Rule) bool { return r.Origin == mergeOrigin }) {
		t.Fatalf("class rule: %+v %v", merged, err)
	}
	if slices.Contains(report.merge.OverBlock, true) {
		t.Fatalf("over-block reported: %+v", report.merge)
	}
	object, err := fullpolicy.CompileSharedPolicy(merged)
	if err != nil {
		t.Fatal(err)
	}
	if class, err := object.ExecutionClass(); err != nil || class != 2 {
		t.Fatalf("class %d %v, want Strict", class, err)
	}
	var multi []fullpolicy.Policy
	for _, p := range report.merge.Policies {
		fp, err := fullPolicy(p)
		if err != nil {
			t.Fatal(err)
		}
		multi = append(multi, fp)
	}
	multiProg, err := fullpolicy.Compile(multi)
	if err != nil {
		t.Fatal(err)
	}
	mergedProg, err := fullpolicy.Compile([]fullpolicy.Policy{merged})
	if err != nil {
		t.Fatal(err)
	}
	yes, no := true, false
	for _, f := range []fullpolicy.Facts{
		{TargetPath: mergeClassFile, TargetFromImage: &no, ActorPath: "/bin/x", ActorFromImage: &yes, RoleBootstrap: true, Container: "app"},
		{TargetPath: mergeClassFile + "/", TargetFromImage: &no, ActorPath: "/bin/x", ActorFromImage: &yes, RoleBootstrap: true, Container: "app"},
		{TargetPath: "", TargetFromImage: &no, ActorPath: "/bin/x", ActorFromImage: &yes, RoleBootstrap: true, Container: "app"},
	} {
		want, wantErr := multiProg.Evaluate(f)
		got, gotErr := mergedProg.Evaluate(f)
		if want.Block != got.Block || want.Action != got.Action || want.Mode != got.Mode || (wantErr == nil) != (gotErr == nil) {
			t.Errorf("target %q: merged %s/%s block %v (%v), multi-policy %s/%s block %v (%v)", f.TargetPath, got.Action, got.Mode, got.Block, gotErr, want.Action, want.Mode, want.Block, wantErr)
		}
		if slices.ContainsFunc(got.Matches, func(m fullpolicy.Match) bool { return m.Origin == mergeOrigin }) {
			t.Errorf("target %q: the class rule matched: %+v", f.TargetPath, got.Matches)
		}
	}
}

// Two Enforce exec policies with argv rules on one path merge exactly: for
// matching, non-matching, incomplete and over-bound argv, the merged policy
// decides as IG's multi-policy merge (Block on an evaluation error).
func TestMergeFullArgvMatchesMultiPolicy(t *testing.T) {
	a := rule5Policy("uid-a", api.ModeEnforce, api.ActionDeny, nil, rule5Rule("dash-c", api.ActionAllow, "", "/bin/sh"))
	a.Exec.Rules[0].Target.Argv = &api.ArgvPredicate{Contains: []string{"-c"}}
	b := rule5Policy("uid-b", api.ModeEnforce, api.ActionDeny, nil, rule5Rule("sh-or-x", api.ActionAllow, "", "/bin/sh"))
	b.Exec.Rules[0].Target.Argv = &api.ArgvPredicate{Prefix: []string{"sh", "x"}}
	plan := sandboxpolicy.Plan{Revision: "combined", Policies: []sandboxpolicy.CompiledPolicy{a, b}}
	merged, report, err := mergeFull(plan)
	// DropAudit is set (each has the other's enforce default deny) but
	// neither has an audit rule, so nothing is left out.
	if err != nil || slices.Contains(report.merge.OverBlock, true) || slices.Contains(report.merge.Shadows, true) {
		t.Fatalf("merge %+v: %v", report, err)
	}
	var multi []fullpolicy.Policy
	for _, p := range report.merge.Policies {
		fp, err := fullPolicy(p)
		if err != nil {
			t.Fatal(err)
		}
		multi = append(multi, fp)
	}
	multiProg, err := fullpolicy.Compile(multi)
	if err != nil {
		t.Fatal(err)
	}
	mergedProg, err := fullpolicy.Compile([]fullpolicy.Policy{merged})
	if err != nil {
		t.Fatal(err)
	}
	yes := true
	overBound := make([]string, fullpolicy.MaxArgc+1)
	for _, tc := range []struct {
		name     string
		path     string
		argv     []string
		complete bool
		block    bool
	}{
		{"both match", "/bin/sh", []string{"sh", "-c", "id"}, true, false},
		{"only a matches", "/bin/sh", []string{"bash", "-c"}, true, false},
		{"only b matches", "/bin/sh", []string{"xterm"}, true, false},
		{"neither matches", "/bin/sh", []string{"bash", "-l"}, true, true},
		{"argv incomplete", "/bin/sh", nil, false, true},
		{"argv over bound", "/bin/sh", overBound, true, true},
		{"other path", "/bin/ls", []string{"sh", "-c"}, true, true},
	} {
		f := fullpolicy.Facts{TargetPath: tc.path, TargetFromImage: &yes, ActorPath: "/bin/x", ActorFromImage: &yes, RoleBootstrap: true, Container: "app", Argv: tc.argv, ArgvComplete: tc.complete, StdinIsPipe: &yes}
		want, wantErr := multiProg.Evaluate(f)
		got, gotErr := mergedProg.Evaluate(f)
		if (wantErr != nil) != (gotErr != nil) || want.Block != got.Block || want.Block != tc.block {
			t.Fatalf("%s: merged block %v (%v), multi-policy block %v (%v), want %v", tc.name, got.Block, gotErr, want.Block, wantErr, tc.block)
		}
		if wantErr == nil && (want.Action != got.Action || want.Mode != got.Mode) {
			t.Fatalf("%s: merged %s/%s, multi-policy %s/%s", tc.name, got.Action, got.Mode, want.Action, want.Mode)
		}
	}
}
