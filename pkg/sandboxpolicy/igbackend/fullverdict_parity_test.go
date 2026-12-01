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
// The seed is fixed, so the case set is deterministic.
func TestFullVerdictMatchesIGEvaluator(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	paths := []string{"/bin/sh", "/bin/tool", "/app/run"}
	modes := []api.PolicyMode{api.ModeAudit, api.ModeEnforce}
	defaults := []api.Action{"", api.ActionAllow, api.ActionDeny}
	ruleModes := []api.RuleMode{"", api.RuleAudit, api.RuleEnforce}
	actions := []api.Action{api.ActionAllow, api.ActionDeny}
	yes := true
	checked, foreignDefaults, uncertain, mayDeny := 0, 0, 0, 0
	// rule4Kept counts foreign defaults kept under an audit allow (an IG pin
	// with rule 4, kubescape/inspektor-gadget#57); legacyLifted counts the
	// same situation with the default lifted (an older pin).
	rule4Kept, legacyLifted := 0, 0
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
				for i, r := range d.rules {
					if string(r.Policy.UID) == m.PolicyID && r.Name == m.Rule {
						bits[i/64] |= 1 << uint(i%64)
						matchedPolicy[d.rulePolicy[i]] = true
					}
				}
			}
			// Rule 4 changes the outcome only here: an allow matched, no
			// enforced rule matched, and a policy without a matching rule has
			// a default deny. The decoder accepts both outcomes there.
			foreignDefault := false
			for i, p := range d.defaults {
				foreignDefault = foreignDefault || (p.Default == 2 && !matchedPolicy[i])
			}
			transitional := ruleMatched && allowMatched && !enforcedRule && foreignDefault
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
			if transitional {
				if defaultApplied {
					rule4Kept++
				} else {
					legacyLifted++
				}
			}
			// In the transitional case the flipped mode can be the other
			// outcome, which the decoder accepts: TestFullVerdictRule4Cases
			// checks those cases exactly.
			raw.Mode = 3 - mode
			if _, err := d.Decode(raw); err == nil && !transitional {
				t.Fatalf("iter %d path %s: flipped mode %d accepted", iter, path, raw.Mode)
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
			for i, r := range d.rules {
				if m.Rule != "" && string(r.Policy.UID) == m.PolicyID && r.Name == m.Rule {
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
	// The generator must reach rule 5 (an enforced foreign default under
	// audit denies) and uncertain passes that may deny.
	if checked == 0 || foreignDefaults == 0 {
		t.Fatalf("checked %d decisions, %d rule 5 attributions: the generator does not cover rule 5", checked, foreignDefaults)
	}
	if uncertain == 0 || mayDeny == 0 || mayDeny == uncertain {
		t.Fatalf("%d uncertain decisions, %d may deny: the generator does not cover uncertain_deny", uncertain, mayDeny)
	}
	// The pinned evaluator must reach the rule 4 case, and either keep the
	// foreign default there every time (rule 4) or lift it every time (older
	// pin): never a mix.
	if (rule4Kept > 0) == (legacyLifted > 0) {
		t.Fatalf("%d rule 4 decisions kept the foreign default, %d lifted it: want exactly one kind", rule4Kept, legacyLifted)
	}
	t.Logf("checked %d decisions, %d foreign default attributions, %d uncertain (%d may deny), rule 4 case: %d kept, %d lifted", checked, foreignDefaults, uncertain, mayDeny, rule4Kept, legacyLifted)
}
