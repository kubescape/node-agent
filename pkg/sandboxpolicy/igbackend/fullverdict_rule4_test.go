package igbackend

import (
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// Merge contract rule 4: only an enforced allow lifts another policy's default
// deny. An audit allow only reports (it stays in the matches), so an
// audit default deny stays a would-deny. The decoder accepts the IG evaluator's
// {deny, mode}. Until the IG pin includes rule 4 (kubescape/inspektor-gadget#57)
// it also accepts the older outcome, where the audit allow lifted the default
// deny (legacy: the matching rules' own outcome). It refuses every other
// {deny, mode}.
func TestFullVerdictRule4Cases(t *testing.T) {
	type outcome struct {
		deny, mode     uint32
		reason, policy string
		rule           string // checked when set
	}
	for _, tc := range []struct {
		name     string
		policies []sandboxpolicy.CompiledPolicy
		matched  [][2]string
		want     outcome
		legacy   *outcome
	}{
		{"audit allow keeps foreign enforced default", []sandboxpolicy.CompiledPolicy{
			rule5Policy("uid-a", api.ModeEnforce, api.ActionDeny, nil),
			rule5Policy("uid-b", api.ModeAudit, "", nil, rule5Rule("grant", "allow", "", "/bin/tool")),
		}, [][2]string{{"uid-b", "grant"}}, outcome{1, 2, "section_default", "uid-a", ""},
			&outcome{0, 1, "matching_rule", "uid-b", "grant"}},
		{"enforced allow lifts foreign default", []sandboxpolicy.CompiledPolicy{
			rule5Policy("uid-a", api.ModeEnforce, api.ActionDeny, nil),
			rule5Policy("uid-b", api.ModeEnforce, "", nil, rule5Rule("grant", "allow", "", "/bin/tool")),
		}, [][2]string{{"uid-b", "grant"}}, outcome{0, 2, "matching_rule", "uid-b", "grant"}, nil},
		{"enforced rule in audit policy lifts foreign default", []sandboxpolicy.CompiledPolicy{
			rule5Policy("uid-a", api.ModeEnforce, api.ActionDeny, nil),
			rule5Policy("uid-b", api.ModeAudit, "", nil, rule5Rule("grant", "allow", "enforce", "/bin/tool")),
		}, [][2]string{{"uid-b", "grant"}}, outcome{0, 2, "matching_rule", "uid-b", "grant"}, nil},
		{"audit allow keeps foreign audit default as would-deny", []sandboxpolicy.CompiledPolicy{
			rule5Policy("uid-a", api.ModeAudit, api.ActionDeny, nil),
			rule5Policy("uid-b", api.ModeAudit, "", nil, rule5Rule("grant", "allow", "", "/bin/tool")),
		}, [][2]string{{"uid-b", "grant"}}, outcome{1, 1, "section_default", "uid-a", ""},
			&outcome{0, 1, "matching_rule", "uid-b", "grant"}},
		{"audit allow keeps two foreign audit defaults", []sandboxpolicy.CompiledPolicy{
			rule5Policy("uid-a", api.ModeAudit, api.ActionDeny, nil),
			rule5Policy("uid-b", api.ModeAudit, "", nil, rule5Rule("grant", "allow", "", "/bin/tool")),
			rule5Policy("uid-c", api.ModeAudit, api.ActionDeny, nil),
		}, [][2]string{{"uid-b", "grant"}}, outcome{1, 1, "section_default", "", ""},
			&outcome{0, 1, "matching_rule", "uid-b", "grant"}},
		{"audit allow keeps every foreign default", []sandboxpolicy.CompiledPolicy{
			rule5Policy("uid-a", api.ModeAudit, api.ActionDeny, nil),
			rule5Policy("uid-b", api.ModeAudit, "", nil, rule5Rule("grant", "allow", "", "/bin/tool")),
			rule5Policy("uid-c", api.ModeEnforce, api.ActionDeny, nil),
		}, [][2]string{{"uid-b", "grant"}}, outcome{1, 2, "section_default", "uid-c", ""},
			&outcome{0, 1, "matching_rule", "uid-b", "grant"}},
		{"audit deny and audit allow keep foreign enforced default", []sandboxpolicy.CompiledPolicy{
			rule5Policy("uid-a", api.ModeEnforce, api.ActionDeny, nil),
			rule5Policy("uid-b", api.ModeAudit, "", nil, rule5Rule("flag", "deny", "", "/bin/tool")),
			rule5Policy("uid-c", api.ModeAudit, "", nil, rule5Rule("grant", "allow", "", "/bin/tool")),
		}, [][2]string{{"uid-b", "flag"}, {"uid-c", "grant"}}, outcome{1, 2, "section_default", "uid-a", ""},
			&outcome{1, 1, "matching_rule", "uid-b", "flag"}},
		{"own audit allow replaces own enforced default", []sandboxpolicy.CompiledPolicy{
			rule5Policy("uid-a", api.ModeEnforce, api.ActionDeny, nil, rule5Rule("grant", "allow", "audit", "/bin/tool")),
			rule5Policy("uid-b", api.ModeAudit, api.ActionAllow, nil),
		}, [][2]string{{"uid-a", "grant"}}, outcome{0, 1, "matching_rule", "uid-a", "grant"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := verdictDecoder(t, sandboxpolicy.Plan{Revision: "combined", Policies: tc.policies})
			accepted := []outcome{tc.want}
			if tc.legacy != nil {
				accepted = append(accepted, *tc.legacy)
			}
			for _, w := range accepted {
				r := RawFullVerdict{RawVerdict: RawVerdict{Generation: 7, Cgroup: 19, Deny: w.deny, Mode: w.mode, Path: "/bin/tool", PathResult: 10}, MatchedRules: rule5Bits(t, d, tc.matched...)}
				v, err := d.Decode(r)
				if err != nil || v.Reason != w.reason || string(v.Policy.UID) != w.policy || (w.rule != "" && v.Rule != w.rule) || len(v.Matches) != len(tc.matched) {
					t.Fatalf("deny %d mode %d: %+v %v", w.deny, w.mode, v, err)
				}
			}
			for deny := uint32(0); deny <= 1; deny++ {
				for mode := uint32(1); mode <= 2; mode++ {
					ok := false
					for _, w := range accepted {
						ok = ok || (w.deny == deny && w.mode == mode)
					}
					r := RawFullVerdict{RawVerdict: RawVerdict{Generation: 7, Cgroup: 19, Deny: deny, Mode: mode, Path: "/bin/tool", PathResult: 10}, MatchedRules: rule5Bits(t, d, tc.matched...)}
					if _, err := d.Decode(r); !ok && err == nil {
						t.Fatalf("deny %d mode %d accepted, want only %+v", deny, mode, accepted)
					}
				}
			}
		})
	}
}
