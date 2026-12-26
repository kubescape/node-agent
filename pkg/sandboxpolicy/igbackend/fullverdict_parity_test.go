package igbackend

import (
	"fmt"
	"math/rand"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// TestFullVerdictMatchesIGEvaluator checks the decoder against IG's Go
// reference evaluator (which the kernel evaluator matches by IG's Go/C parity
// tests): for random plans of 1-4 policies with random modes, defaults and up
// to two rules over three paths, every IG decision {deny, mode, matched rules}
// is accepted with the same verdict and mode, and the flipped mode is refused.
// A plan of several policies is the one merged policy the kernel binds.
// The seed is fixed, so the case set is deterministic.
func TestFullVerdictMatchesIGEvaluator(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	paths := []string{"/bin/sh", "/bin/tool", "/app/run"}
	modes := []api.PolicyMode{api.ModeAudit, api.ModeEnforce}
	defaults := []api.Action{"", api.ActionAllow, api.ActionDeny}
	ruleModes := []api.RuleMode{"", api.RuleAudit, api.RuleEnforce}
	actions := []api.Action{api.ActionAllow, api.ActionDeny}
	yes := true
	checked, foreignDefaults, uncertain, mayDeny, merged := 0, 0, 0, 0, 0
	// rule4Kept counts foreign defaults kept under an audit allow (rule 4,
	// kubescape/inspektor-gadget#57); rule4Lifted counts the same case with
	// the default lifted, which the pinned evaluator must never do.
	rule4Kept, rule4Lifted := 0, 0
	for iter := 0; iter < 2000; iter++ {
		var policies []sandboxpolicy.CompiledPolicy
		for i, n := 0, 1+rng.Intn(4); i < n; i++ {
			var rules []api.ExecRule
			for j := rng.Intn(3); j > 0; j-- {
				rules = append(rules, rule5Rule(fmt.Sprintf("r%d", j), actions[rng.Intn(2)], ruleModes[rng.Intn(3)], paths[rng.Intn(3)]))
			}
			var origin *string
			if rng.Intn(2) == 0 {
				origin = testOrigin(fmt.Sprintf("o%d", i))
			}
			policies = append(policies, rule5Policy(fmt.Sprintf("uid-%d", i), modes[rng.Intn(2)], defaults[rng.Intn(3)], origin, rules...))
		}
		plan := sandboxpolicy.Plan{Revision: "combined", Policies: policies}
		b := sandboxpolicy.Binding{CgroupID: 19, ContainerName: "app"}
		k, err := CompileFull(b, plan, 7, nil)
		if err != nil {
			continue
		}
		if len(policies) > 1 {
			merged++
		}
		d, err := NewFullVerdictDecoder(b, plan, k)
		if err != nil {
			t.Fatal(err)
		}
		fp, err := fullPolicies(b, plan)
		if err != nil {
			t.Fatal(err)
		}
		prog, err := fullpolicy.Compile(fp)
		if err != nil {
			continue
		}
		for _, path := range paths {
			dec, err := prog.Evaluate(fullpolicy.Facts{TargetPath: path, TargetFromImage: &yes, ActorPath: "/bin/x", ActorFromImage: &yes, RoleBootstrap: true, Container: "app"})
			if err != nil {
				t.Fatal(err)
			}
			var bits [4]uint64
			ruleMatched, defaultDecides, ruleDecides, defaultApplied := false, false, false, false
			allowMatched, enforcedRule := false, false
			matchedPolicy := make([]bool, len(d.defaults))
			for _, m := range dec.Matches {
				if m.Rule == "" {
					// An applied default, not a rule bit. Under rules 4 and 5
					// a foreign default deny with the outcome's mode decides it,
					// unless a matching deny rule has that mode.
					defaultApplied = true
					defaultDecides = defaultDecides || (m.Action == fullpolicy.Deny && m.Mode == dec.Mode)
					continue
				}
				ruleMatched = true
				ruleDecides = ruleDecides || (m.Action == fullpolicy.Deny && m.Mode == dec.Mode)
				allowMatched = allowMatched || m.Action == fullpolicy.Allow
				enforcedRule = enforcedRule || m.Mode == fullpolicy.Enforce
				// The kernel rule IG matched (a merged plan's rules are
				// one policy's, under merged names).
				for i, r := range k.Rules {
					if r.PolicyID == m.PolicyID && r.Name == m.Rule {
						bits[i/64] |= 1 << uint(i%64)
						matchedPolicy[d.rulePolicy[i]] = true
					}
				}
			}
			// Rule 4 changes the outcome only here: an allow matched, no
			// enforced rule matched, and a policy without a matching rule has
			// a default deny.
			foreignDefault := false
			for i, p := range d.defaults {
				foreignDefault = foreignDefault || (p.Default == 2 && !matchedPolicy[i])
			}
			rule4Case := ruleMatched && allowMatched && !enforcedRule && foreignDefault
			deny, mode := uint32(0), uint32(1)
			if dec.Action == fullpolicy.Deny {
				deny = 1
			}
			if dec.Mode == fullpolicy.Enforce {
				mode = 2
			}
			raw := RawFullVerdict{RawVerdict: RawVerdict{Generation: 7, Cgroup: 19, Deny: deny, Mode: mode, Path: path, PathResult: int32(len(path) + 1)}, MatchedRules: bits}
			v, err := d.Decode(raw)
			if err != nil {
				t.Fatalf("iter %d path %s: IG decision deny=%d mode=%d refused: %v; plan %+v; matches %+v", iter, path, deny, mode, err, policies, dec.Matches)
			}
			if (v.Verdict == api.ActionDeny) != (deny == 1) || (v.Mode == api.RuleEnforce) != (mode == 2) {
				t.Fatalf("iter %d path %s: verdict %+v, IG deny=%d mode=%d", iter, path, v, deny, mode)
			}
			// The reason follows the reference's applied defaults exactly: no rule
			// matched, or a foreign default decided the outcome (rules 4 and 5),
			// is section_default. A foreign default with the same mode as a
			// matching deny rule stays attributed to that rule.
			wantReason := "matching_rule"
			if !ruleMatched || (dec.Action == fullpolicy.Deny && defaultDecides && !ruleDecides) {
				wantReason = "section_default"
			}
			if v.Reason != wantReason {
				t.Fatalf("iter %d path %s: reason %q, want %q; plan %+v; matches %+v", iter, path, v.Reason, wantReason, policies, dec.Matches)
			}
			if rule4Case {
				if defaultApplied {
					rule4Kept++
				} else {
					rule4Lifted++
				}
			}
			raw.Mode = 3 - mode
			if _, err := d.Decode(raw); err == nil {
				t.Fatalf("iter %d path %s: flipped mode %d accepted", iter, path, raw.Mode)
			}
			// The other action is refused too: the decoder accepts exactly one
			// rule 4 outcome.
			raw.Mode, raw.Deny = mode, 1-deny
			if _, err := d.Decode(raw); err == nil {
				t.Fatalf("iter %d path %s: flipped deny %d accepted", iter, path, raw.Deny)
			}
			if v.Reason == "section_default" && len(v.Matches) > 0 {
				foreignDefaults++
			}
			checked++
		}
		// An UNKNOWN target path: Audit rules on it are UNKNOWN (IG Audit
		// isolation), an Enforce one is an evaluation error (a fault, not
		// covered here). IG's Decision.UncertainDeny is the kernel's
		// uncertain_deny: the decoder reports WouldDeny from it when no deny
		// was taken.
		dec, err := prog.Evaluate(fullpolicy.Facts{ActorPath: "/bin/x", ActorFromImage: &yes, RoleBootstrap: true, Container: "app"})
		if err != nil || len(dec.AuditUnknown) == 0 {
			continue
		}
		var bits [4]uint64
		for _, m := range dec.Matches {
			for i, r := range k.Rules {
				if m.Rule != "" && r.PolicyID == m.PolicyID && r.Name == m.Rule {
					bits[i/64] |= 1 << uint(i%64)
				}
			}
		}
		deny, mode, uncertainDeny := uint32(0), uint32(1), uint32(0)
		if dec.Action == fullpolicy.Deny {
			deny = 1
		}
		if dec.Mode == fullpolicy.Enforce {
			mode = 2
		}
		if dec.UncertainDeny {
			uncertainDeny = 1
			mayDeny++
		}
		raw := RawFullVerdict{RawVerdict: RawVerdict{Generation: 7, Cgroup: 19, Deny: deny, Mode: mode, PathResult: -1}, MatchedRules: bits,
			Shared: true, ExecClass: mode, ExecID: 3, LoadEpoch: 11, Uncertain: 1, UncertainDeny: uncertainDeny}
		v, err := d.Decode(raw)
		if err != nil {
			t.Fatalf("iter %d unknown path: IG decision %+v refused: %v; plan %+v", iter, dec, err, policies)
		}
		wantWouldDeny := (deny == 1 && mode == 1) || (deny == 0 && dec.UncertainDeny)
		if v.Reason != "uncertain_facts" || v.MatchesComplete || (v.Verdict == api.ActionDeny) != (deny == 1) || v.WouldDeny != wantWouldDeny {
			t.Fatalf("iter %d unknown path: verdict %+v, IG decision %+v", iter, v, dec)
		}
		uncertain++
	}
	// A plan of several policies compiles to one merged policy (mergeFull),
	// so no foreign default applies in the kernel: rules 4 and 5 across
	// policies are the merge's (TestMergeFullMatchesMultiPolicyEvaluator).
	if checked == 0 || foreignDefaults != 0 || merged == 0 {
		t.Fatalf("checked %d decisions (%d merged plans), %d foreign default attributions", checked, merged, foreignDefaults)
	}
	if uncertain == 0 || mayDeny == 0 || mayDeny == uncertain {
		t.Fatalf("%d uncertain decisions, %d may deny: the generator does not cover uncertain_deny", uncertain, mayDeny)
	}
	if rule4Kept+rule4Lifted != 0 {
		t.Fatalf("%d rule 4 decisions in merged plans", rule4Kept+rule4Lifted)
	}
	t.Logf("checked %d decisions, %d foreign default attributions, %d uncertain (%d may deny), %d rule 4 decisions", checked, foreignDefaults, uncertain, mayDeny, rule4Kept)
}
