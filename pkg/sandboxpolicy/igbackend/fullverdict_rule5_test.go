package igbackend

import (
	"reflect"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"k8s.io/apimachinery/pkg/types"
)

// rule5Policy is one exec policy for the merge contract rule 5 cases.
func rule5Policy(uid string, mode api.PolicyMode, def api.Action, origin *string, rules ...api.ExecRule) sandboxpolicy.CompiledPolicy {
	return sandboxpolicy.CompiledPolicy{Identity: sandboxpolicy.PolicyIdentity{UID: types.UID(uid)}, Revision: "r-" + uid, Mode: mode, RootRole: "root", Exec: api.ExecSection{Default: def, DefaultOrigin: origin, Rules: rules}}
}

func rule5Rule(name string, action api.Action, mode api.RuleMode, path string) api.ExecRule {
	return api.ExecRule{Rule: api.Rule{Name: name, Action: action, Mode: mode}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{path}}}}
}

// rule5Bits sets the matched-rule bit of each named rule (uid/name).
func rule5Bits(t *testing.T, d *FullVerdictDecoder, matched ...[2]string) [4]uint64 {
	t.Helper()
	var bits [4]uint64
	for _, want := range matched {
		found := false
		for i, r := range d.rules {
			if string(r.Policy.UID) == want[0] && r.Name == want[1] {
				bits[i/64] |= uint64(1) << uint(i%64)
				found = true
			}
		}
		if !found {
			t.Fatalf("no rule %s/%s in %+v", want[0], want[1], d.rules)
		}
	}
	return bits
}

// The kubescape/inspektor-gadget#45 case: policy a enforces a default deny and
// allows only /app/**; policy b audits exec of /bin/sh with an audit deny rule.
// Before merge contract rule 5 the audit deny hid a's enforced default deny and
// /bin/sh ran; the IG evaluator now denies it (IG #48), and the decoder must
// accept that enforced denial and attribute it to a's default.
func TestFullVerdictRule5AuditDenyKeepsForeignEnforcedDefault(t *testing.T) {
	p := sandboxpolicy.Plan{Revision: "combined", Policies: []sandboxpolicy.CompiledPolicy{
		rule5Policy("uid-a", api.ModeEnforce, api.ActionDeny, testOrigin("a/default"), rule5Rule("allow-app", "allow", "", "/app/**")),
		rule5Policy("uid-b", api.ModeAudit, api.ActionAllow, nil, rule5Rule("flag-shell", "deny", "", "/bin/sh")),
	}}
	d := verdictDecoder(t, p)
	shell := RawFullVerdict{RawVerdict: RawVerdict{Generation: 7, Cgroup: 19, Deny: 1, Mode: 2, Path: "/bin/sh", PathResult: 8}, MatchedRules: rule5Bits(t, d, [2]string{"uid-b", "flag-shell"})}
	v, err := d.Decode(shell)
	if err != nil {
		t.Fatalf("exec /bin/sh: enforced denial refused: %v", err)
	}
	if v.Verdict != api.ActionDeny || v.Mode != api.RuleEnforce || v.WouldDeny || v.Reason != "section_default" || v.Policy.UID != "uid-a" || v.Rule != "" || !reflect.DeepEqual(v.Origins, []string{"a/default"}) || len(v.Matches) != 1 || v.Matches[0].Name != "flag-shell" || v.TargetPath != "/bin/sh" {
		t.Fatalf("exec /bin/sh: %+v", v)
	}
	// The pre-rule-5 outcome (audit only, exec runs) is no longer a valid event.
	stale := shell
	stale.Mode = 1
	if _, err := d.Decode(stale); err == nil {
		t.Fatal("exec /bin/sh: audit-only outcome accepted; the audit deny hid the enforced default deny")
	}
	// No rule matches: the merged default (enforced deny) as before.
	v, err = d.Decode(RawFullVerdict{RawVerdict: RawVerdict{Generation: 7, Cgroup: 19, Deny: 1, Mode: 2, Path: "/bin/bash", PathResult: 10}})
	if err != nil || v.Reason != "section_default" || v.Mode != api.RuleEnforce {
		t.Fatalf("exec /bin/bash: %+v %v", v, err)
	}
	// a's own allow still decides /app/run.
	v, err = d.Decode(RawFullVerdict{RawVerdict: RawVerdict{Generation: 7, Cgroup: 19, Deny: 0, Mode: 2, Path: "/app/run", PathResult: 9}, MatchedRules: rule5Bits(t, d, [2]string{"uid-a", "allow-app"})})
	if err != nil || v.Verdict != api.ActionAllow || v.Rule != "allow-app" || v.Reason != "matching_rule" {
		t.Fatalf("exec /app/run: %+v %v", v, err)
	}
}

// The other rule 5 cases of IG #48's evaluator parity table, with the expected
// {deny, mode}: the decoder accepts exactly that outcome and refuses the other mode.
func TestFullVerdictRule5Cases(t *testing.T) {
	for _, tc := range []struct {
		name       string
		policies   []sandboxpolicy.CompiledPolicy
		matched    [][2]string
		deny, mode uint32
		reason     string
		policy     string
		rule       string // checked when set
	}{
		{"foreign allow beats default", []sandboxpolicy.CompiledPolicy{
			rule5Policy("uid-a", api.ModeEnforce, api.ActionDeny, nil),
			rule5Policy("uid-b", api.ModeAudit, "", nil, rule5Rule("flag", "deny", "", "/bin/tool")),
			rule5Policy("uid-c", api.ModeAudit, "", nil, rule5Rule("grant", "allow", "", "/bin/tool")),
		}, [][2]string{{"uid-b", "flag"}, {"uid-c", "grant"}}, 1, 1, "matching_rule", "uid-b", ""},
		{"own default replaced", []sandboxpolicy.CompiledPolicy{
			rule5Policy("uid-a", api.ModeEnforce, api.ActionDeny, nil, rule5Rule("flag", "deny", "audit", "/bin/tool")),
			rule5Policy("uid-b", api.ModeAudit, api.ActionDeny, nil),
		}, [][2]string{{"uid-a", "flag"}}, 1, 1, "matching_rule", "uid-a", ""},
		{"foreign allow default", []sandboxpolicy.CompiledPolicy{
			rule5Policy("uid-a", api.ModeEnforce, api.ActionAllow, nil),
			rule5Policy("uid-b", api.ModeAudit, "", nil, rule5Rule("flag", "deny", "", "/bin/tool")),
		}, [][2]string{{"uid-b", "flag"}}, 1, 1, "matching_rule", "uid-b", ""},
		{"foreign no default", []sandboxpolicy.CompiledPolicy{
			rule5Policy("uid-a", api.ModeEnforce, "", nil),
			rule5Policy("uid-b", api.ModeAudit, "", nil, rule5Rule("flag", "deny", "", "/bin/tool")),
		}, [][2]string{{"uid-b", "flag"}}, 1, 1, "matching_rule", "uid-b", ""},
		{"enforced deny with foreign audit default", []sandboxpolicy.CompiledPolicy{
			rule5Policy("uid-a", api.ModeEnforce, "", nil, rule5Rule("block", "deny", "", "/bin/tool")),
			rule5Policy("uid-b", api.ModeAudit, api.ActionDeny, nil),
		}, [][2]string{{"uid-a", "block"}}, 1, 2, "matching_rule", "uid-a", ""},
		// Pins the rule 5 guard (only audit denies matched): an enforced deny
		// rule decides on its own, never a foreign enforced default.
		{"enforced deny rule with foreign enforced default", []sandboxpolicy.CompiledPolicy{
			rule5Policy("uid-a", api.ModeEnforce, api.ActionDeny, nil),
			rule5Policy("uid-b", api.ModeEnforce, "", nil, rule5Rule("block", "deny", "", "/bin/tool")),
		}, [][2]string{{"uid-b", "block"}}, 1, 2, "matching_rule", "uid-b", "block"},
		{"two enforced foreign defaults", []sandboxpolicy.CompiledPolicy{
			rule5Policy("uid-a", api.ModeEnforce, api.ActionDeny, testOrigin("a/default")),
			rule5Policy("uid-b", api.ModeAudit, "", nil, rule5Rule("flag", "deny", "", "/bin/tool")),
			rule5Policy("uid-c", api.ModeEnforce, api.ActionDeny, testOrigin("c/default")),
		}, [][2]string{{"uid-b", "flag"}}, 1, 2, "section_default", "", ""},
		{"highest policy default kept", []sandboxpolicy.CompiledPolicy{
			rule5Policy("uid-a", api.ModeAudit, "", nil, rule5Rule("flag", "deny", "", "/bin/tool")),
			rule5Policy("uid-b", api.ModeAudit, "", nil, rule5Rule("flag", "deny", "", "/bin/tool")),
			rule5Policy("uid-c", api.ModeEnforce, api.ActionDeny, nil),
		}, [][2]string{{"uid-a", "flag"}, {"uid-b", "flag"}}, 1, 2, "section_default", "uid-c", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := verdictDecoder(t, sandboxpolicy.Plan{Revision: "combined", Policies: tc.policies})
			r := RawFullVerdict{RawVerdict: RawVerdict{Generation: 7, Cgroup: 19, Deny: tc.deny, Mode: tc.mode, Path: "/bin/tool", PathResult: 10}, MatchedRules: rule5Bits(t, d, tc.matched...)}
			v, err := d.Decode(r)
			if err != nil || v.Reason != tc.reason || string(v.Policy.UID) != tc.policy || (tc.rule != "" && v.Rule != tc.rule) {
				t.Fatalf("%+v %v", v, err)
			}
			r.Mode = 3 - tc.mode
			if _, err := d.Decode(r); err == nil {
				t.Fatalf("mode %d accepted, want only %d", r.Mode, tc.mode)
			}
		})
	}
}

// Rule 5 applies to shared-engine events too: a shared event with the #45
// outcome is accepted, keeps its shared fields, and is attributed to the default;
// the two enforced foreign defaults case merges both default origins.
func TestFullVerdictRule5SharedEventAndMergedOrigins(t *testing.T) {
	p := sandboxpolicy.Plan{Revision: "combined", Policies: []sandboxpolicy.CompiledPolicy{
		rule5Policy("uid-a", api.ModeEnforce, api.ActionDeny, testOrigin("a/default"), rule5Rule("allow-app", "allow", "", "/app/**")),
		rule5Policy("uid-b", api.ModeAudit, api.ActionAllow, nil, rule5Rule("flag-shell", "deny", "", "/bin/sh")),
	}}
	d := verdictDecoder(t, p)
	shared := RawFullVerdict{RawVerdict: RawVerdict{Generation: 7, Cgroup: 19, Deny: 1, Mode: 2, Path: "/bin/sh", PathResult: 8}, MatchedRules: rule5Bits(t, d, [2]string{"uid-b", "flag-shell"}), Shared: true, ExecClass: 2, Pass: 5, ExecID: 3, LoadEpoch: 11}
	v, err := d.Decode(shared)
	if err != nil || v.Reason != "section_default" || string(v.Policy.UID) != "uid-a" || v.Mode != api.RuleEnforce || v.ExecID == nil || *v.ExecID != 3 || v.LoadEpoch == nil || *v.LoadEpoch != 11 {
		t.Fatalf("shared exec /bin/sh: %+v %v", v, err)
	}
	shared.Mode = 1
	if _, err := d.Decode(shared); err == nil {
		t.Fatal("shared exec /bin/sh: audit-only outcome accepted")
	}

	p = sandboxpolicy.Plan{Revision: "combined", Policies: []sandboxpolicy.CompiledPolicy{
		rule5Policy("uid-a", api.ModeEnforce, api.ActionDeny, testOrigin("a/default")),
		rule5Policy("uid-b", api.ModeAudit, "", nil, rule5Rule("flag", "deny", "", "/bin/tool")),
		rule5Policy("uid-c", api.ModeEnforce, api.ActionDeny, testOrigin("c/default")),
	}}
	d = verdictDecoder(t, p)
	v, err = d.Decode(RawFullVerdict{RawVerdict: RawVerdict{Generation: 7, Cgroup: 19, Deny: 1, Mode: 2, Path: "/bin/tool", PathResult: 10}, MatchedRules: rule5Bits(t, d, [2]string{"uid-b", "flag"})})
	if err != nil || v.Reason != "section_default" || v.Policy.UID != "" || !reflect.DeepEqual(v.Origins, []string{"a/default", "c/default"}) {
		t.Fatalf("two enforced foreign defaults: %+v %v", v, err)
	}
}
