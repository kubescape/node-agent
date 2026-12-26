package sandboxpolicy

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"k8s.io/apimachinery/pkg/types"
)

// ExecPolicyMergeUnsupported is the Ready reason of a binding whose exec
// policies cannot be merged into the one policy the shared engine binds:
// their root roles differ, more than one of them uses roles, or a rule the
// merge leaves out sets a role. Role state is per policy in the engine, so
// the merged policy would judge roles differently. The container runs
// without exec enforcement from these policies until they change.
const ExecPolicyMergeUnsupported = "ExecPolicyMergeUnsupported"

// ExecPolicyMerged is the Degraded reason of a policy whose exec section is
// merged with another policy's on one container and is not enforced or
// reported exactly as written (ExecMerge).
const ExecPolicyMerged = "ExecPolicyMerged"

// ExecMerge is how the exec policies of one binding merge into the one
// policy that the shared engine binds (one policy per route). The merged
// policy has the union of the rules, each in its effective mode; deny beats
// allow on a key; its default is deny if any policy's is, else allow if any
// policy's is, in the strictest mode of the policies with that default.
// That is the multi-policy merge (pkg/ebpf/gadgets/common/merge/CONTRACT.md)
// except for rules 4 and 5 across policies (an audit rule never lifts
// another policy's default deny), which one policy cannot express. To keep
// those enforced, the audit rules of a policy are left out when another
// policy has an enforce default deny (DropAudit): such a rule then never
// lifts that default deny, and its own matches are not reported. The merged
// policy never blocks less than the multi-policy merge. It blocks more only
// where OverBlock says so, and reports differently only where DropAudit or
// Shadows says so.
type ExecMerge struct {
	// Policies are the exec policies, by UID: the merged rule order.
	Policies []CompiledPolicy
	// DropAudit: the policy's audit rules (authored, imported and the
	// generated loader deny) are left out of the merged policy.
	DropAudit []bool
	// OverBlock: the policy has an enforce default deny and audit rules, and
	// so has every other policy with an enforce default deny (at least two).
	// An exec that only those audit rules match, in every such policy, is
	// allowed by the multi-policy merge and denied here (fail closed).
	OverBlock []bool
	// Shadows: the policy's audit allow rules are kept while another policy
	// has an audit default deny. An exec that only audit rules match is
	// reported allowed, where the multi-policy merge reports that default's
	// would-deny. Reports only: nothing is enforced differently.
	Shadows []bool
}

// PlanExecMerge returns the merge of a binding's exec policies (two or
// more), or a BindingRefusedError (ExecPolicyMergeUnsupported) when the
// merged policy would judge roles differently.
func PlanExecMerge(policies []CompiledPolicy) (ExecMerge, error) {
	m := ExecMerge{Policies: slices.Clone(policies)}
	slices.SortFunc(m.Policies, func(a, b CompiledPolicy) int { return strings.Compare(string(a.Identity.UID), string(b.Identity.UID)) })
	n := len(m.Policies)
	m.DropAudit, m.OverBlock, m.Shadows = make([]bool, n), make([]bool, n), make([]bool, n)
	enforceDeny, auditDeny := 0, 0
	for _, p := range m.Policies {
		if p.Exec.Default == api.ActionDeny {
			if p.Mode == api.ModeEnforce {
				enforceDeny++
			} else {
				auditDeny++
			}
		}
	}
	refuse := func(detail string) (ExecMerge, error) {
		return ExecMerge{}, &BindingRefusedError{Section: "exec", Reason: ExecPolicyMergeUnsupported, Detail: detail +
			"; the container runs without exec enforcement from these policies until they change"}
	}
	roleUsers := []string{}
	for i, p := range m.Policies {
		if p.RootRole != m.Policies[0].RootRole {
			return refuse(fmt.Sprintf("exec policies %s and %s on one container have different root roles (%q, %q)", policyName(m.Policies[0]), policyName(p), m.Policies[0].RootRole, p.RootRole))
		}
		ownEnforceDeny := p.Exec.Default == api.ActionDeny && p.Mode == api.ModeEnforce
		ownDeny := p.Exec.Default == api.ActionDeny
		// The audit rules of p are left out when another policy has an
		// enforce default deny.
		m.DropAudit[i] = enforceDeny > btoi(ownEnforceDeny)
		usesRoles := false
		auditRules, auditAllow := false, false
		for _, r := range p.Exec.Rules {
			if p.ExecPlaceholder(r.Name) {
				continue // mergeFull leaves it out: no rule of the merged policy
			}
			if r.Target.SetRole != "" || (r.Actor != nil && len(r.Actor.Role) != 0) {
				usesRoles = true
			}
			if execRuleEnforced(p.Mode, r) {
				continue
			}
			auditRules = true
			auditAllow = auditAllow || r.Action == api.ActionAllow
			if m.DropAudit[i] && r.Target.SetRole != "" {
				return refuse(fmt.Sprintf("audit rule %s/%s sets a role, and the merge with another exec policy's enforce default deny would leave it out", policyName(p), r.Name))
			}
		}
		if NeedsLoaderDeny(p.Exec) && !LoaderDenyEnforced(p.Mode, p.Exec) {
			auditRules = true
		}
		if usesRoles {
			roleUsers = append(roleUsers, policyName(p))
		}
		m.OverBlock[i] = ownEnforceDeny && auditRules
		m.Shadows[i] = !m.DropAudit[i] && auditAllow && auditDeny > btoi(ownDeny && !ownEnforceDeny)
	}
	if len(roleUsers) > 1 {
		return refuse(fmt.Sprintf("exec policies %s on one container use roles; the engine keeps one role state per binding", strings.Join(roleUsers, ", ")))
	}
	// Over-blocking needs every enforce default-deny policy to have audit
	// rules, and at least two of them (one alone keeps its audit rules).
	over := 0
	for i := range m.Policies {
		if m.OverBlock[i] {
			over++
		}
	}
	if over < 2 || over != enforceDeny {
		clear(m.OverBlock)
	}
	return m, nil
}

// Index is the position of the policy with uid in m.Policies, or -1.
func (m ExecMerge) Index(uid types.UID) int {
	return slices.IndexFunc(m.Policies, func(p CompiledPolicy) bool { return p.Identity.UID == uid })
}

// execRuleEnforced reports whether an exec rule's effective mode is enforce.
func execRuleEnforced(mode api.PolicyMode, r api.ExecRule) bool {
	return r.Mode == api.RuleEnforce || (r.Mode == "" && mode == api.ModeEnforce)
}

// ExecRouteID is the policy ID a binding's exec route publishes under for
// these exec policies: the native ID the controller gave them
// (CompiledPolicy.NativeID), else the smallest UID. A merged route keeps it
// for the binding's life, also after the policy that gave it is removed.
func ExecRouteID(policies []CompiledPolicy) types.UID {
	var id types.UID
	for _, p := range policies {
		if p.NativeID != "" {
			return p.NativeID
		}
		if id == "" || p.Identity.UID < id {
			id = p.Identity.UID
		}
	}
	return id
}

func policyName(p CompiledPolicy) string {
	if p.Identity.Namespace != "" {
		return p.Identity.Namespace + "/" + p.Identity.Name
	}
	return p.Identity.Name
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// execMergeStatus is the status part of policy uid on a binding whose
// committed exec policies are merged: the Degraded note and one Degraded
// entry per affected policy (its dropped audit rules, capped). Empty when
// the policy is merged exactly or is not on a merged route.
func execMergeStatus(committed []CompiledPolicy, uid types.UID) (string, []api.DegradedRule) {
	if len(committed) < 2 {
		return "", nil
	}
	m, err := PlanExecMerge(committed)
	if err != nil {
		return "", nil // refused: the exec section did not commit
	}
	i := m.Index(uid)
	if i < 0 {
		return "", nil
	}
	p := m.Policies[i]
	var notes []string
	var entries []api.DegradedRule
	if m.DropAudit[i] {
		var names []string
		for _, r := range p.Exec.Rules {
			if !execRuleEnforced(p.Mode, r) && !p.ExecPlaceholder(r.Name) {
				names = append(names, r.Name)
			}
		}
		if NeedsLoaderDeny(p.Exec) && !LoaderDenyEnforced(p.Mode, p.Exec) {
			names = append(names, "node-agent-loader-deny")
		}
		if len(names) > 0 {
			list := names
			if len(list) > execMergeRuleCap {
				list = append(slices.Clone(list[:execMergeRuleCap]), fmt.Sprintf("and %d more", len(names)-execMergeRuleCap))
			}
			// Effective enforce: the other policy's enforce default deny
			// decides those execs (a status CRD value; any other makes every
			// status write of the policy fail).
			entries = append(entries, api.DegradedRule{Rule: mergeDegradedKey(policyName(p), names), Requested: api.RuleAudit, Effective: string(api.RuleEnforce), Reason: ExecPolicyMerged})
			notes = append(notes, fmt.Sprintf("exec merged with another policy's enforce default deny on one container: audit rules %s of %s are left out, so their matches are not reported (the default deny still decides those execs)", strings.Join(list, ", "), policyName(p)))
		}
	}
	if m.OverBlock[i] {
		var keys []string
		for _, r := range p.Exec.Rules {
			if !execRuleEnforced(p.Mode, r) {
				keys = append(keys, r.Name+"="+strings.Join(r.Target.Path, "|"))
			}
		}
		var others []string
		for j, o := range m.Policies {
			if m.OverBlock[j] {
				others = append(others, policyName(o))
			}
		}
		notes = append(notes, fmt.Sprintf("blocks more than written: exec policies %s each have an enforce default deny and audit rules on one container; an exec that only audit rules of every one of them match (%s rules %s) is denied, not allowed", strings.Join(others, ", "), policyName(p), strings.Join(keys, ", ")))
	}
	if imageOnly(p.Exec) && !m.keptAllowsFromImage() {
		notes = append(notes, fmt.Sprintf("exec merged on one container with a policy that allows files not from the image: %s's image-only section gets no executable-mapping gate, so mappings are not judged", policyName(p)))
	}
	if m.Shadows[i] {
		notes = append(notes, fmt.Sprintf("exec merged with another policy's audit default deny on one container: an exec that only audit allow rules of %s match is reported allowed, not as that default's would-deny", policyName(p)))
	}
	return strings.Join(notes, "; "), entries
}

// execMergeRuleCap bounds the rule names one Degraded entry lists.
const execMergeRuleCap = 16

// mergeDegradedKey is the rule key of a policy's Degraded entry,
// "<policy>/<rule>,<rule>,...": at most execMergeRuleCap names and at most
// api.MaxRuleNameLength runes (the status CRD's bound on the key), the rest
// counted as "and N more". A policy name too long for any rule name is cut.
func mergeDegradedKey(policy string, names []string) string {
	fits := func(n int) string {
		list := slices.Clone(names[:n])
		if n < len(names) {
			list = append(list, fmt.Sprintf("and %d more", len(names)-n))
		}
		return policy + "/" + strings.Join(list, ",")
	}
	for n := min(len(names), execMergeRuleCap); n > 0; n-- {
		if key := fits(n); utf8.RuneCountInString(key) <= api.MaxRuleNameLength {
			return key
		}
	}
	key, _ := boundedText(fits(0), api.MaxRuleNameLength)
	return key
}

// keptAllowsFromImage reports whether every allow rule the merged policy
// keeps is fromImage, as igbackend's imageOnlyExec judges the merged policy
// (with a default deny, which an image-only member gives it): the audit
// rules a merge leaves out (DropAudit) and source placeholders are not in
// it, and the merge's own class rule is a deny.
func (m ExecMerge) keptAllowsFromImage() bool {
	for i, o := range m.Policies {
		for _, r := range o.Exec.Rules {
			if r.Action != api.ActionAllow || o.ExecPlaceholder(r.Name) || m.DropAudit[i] && !execRuleEnforced(o.Mode, r) {
				continue
			}
			if r.Target.FromImage == nil || !*r.Target.FromImage {
				return false
			}
		}
	}
	return true
}

// imageOnly is the agent's image-only test of one section (igbackend
// imageOnlyExec): default deny and every allow rule fromImage.
func imageOnly(exec api.ExecSection) bool {
	return exec.Default == api.ActionDeny && imageOnlyAllows(exec)
}

// imageOnlyAllows: every allow rule of the section is fromImage.
func imageOnlyAllows(exec api.ExecSection) bool {
	for _, r := range exec.Rules {
		if r.Action == api.ActionAllow && (r.Target.FromImage == nil || !*r.Target.FromImage) {
			return false
		}
	}
	return true
}

// keptAuditPolicies names the policies a refused Audit to Strict switch of a
// merged plan leaves enforced as written: a Strict policy joined a running
// Audit route, the switch waits or was refused, and the last-good Audit
// route still runs. Each exec policy of that route that plan (the desired
// plan) has at the same identity (generation) and compiled revision keeps
// its own status; the Strict policy (not on the route) and a policy whose
// revision changed (a profile regeneration, a class edit) carry the
// refusal. Only when backendErr is nothing but the switch's refusal with
// the Audit route kept (keptAuditOnly): any other failure, a pending
// rollback (the child Strict) or an unknown outcome fails every policy as
// before.
func keptAuditPolicies(old installed, hasOld bool, plan Plan, backendErr error) map[PolicyIdentity]bool {
	exec := old.committedExec()
	if !hasOld || len(exec) == 0 || !ExecPlanAuditOnly(Plan{Policies: exec}) || !keptAuditOnly(backendErr) {
		return nil
	}
	committed := make(map[PolicyIdentity]string, len(exec))
	for _, p := range exec {
		committed[p.Identity] = p.Revision
	}
	kept := map[PolicyIdentity]bool{}
	for _, p := range execPolicies(plan) {
		if revision, ok := committed[p.Identity]; ok && revision == p.Revision {
			kept[p.Identity] = true
		}
	}
	return kept
}

// keptAuditOnly reports whether err is only an Audit to Strict refusal that
// keeps the last-good Audit route, through joins and context wrappers: keeps-Audit refusals that claim it, IG's
// census or drain refusals, and switch states that keep a last-good route.
func keptAuditOnly(err error) bool {
	found := false
	var walk func(error) bool
	walk = func(e error) bool {
		switch u := e.(type) {
		case nil:
			return true
		case *ExecKeepsAuditError:
			found = true
			return !u.Denied && !u.Unknown && !u.unconfirmed && !u.rollback
		case *ExecModeSwitchTaintedError, *ExecModeSwitchDrainingError:
			return true
		case *execModeSwitchState:
			found = true
			return u.toStrict && !u.keepsNoLastGood()
		case interface{ Unwrap() []error }:
			for _, inner := range u.Unwrap() {
				if !walk(inner) {
					return false
				}
			}
			return true
		case interface{ Unwrap() error }:
			// A context wrapper ("exec section: %w", SectionBackend).
			return walk(u.Unwrap())
		}
		return false
	}
	return walk(err) && found
}
