package igbackend

import (
	"fmt"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// CompileFull preserves the complete resolved exec vocabulary and policy-local
// identities. It prepares immutable data only: it neither attests kernel facts
// nor authorizes role bootstrap, image evidence or native publication.
// activatedRoleEpochs is the binding's SUCCESSFUL UID activation catalogue; nil
// is appropriate only for a fresh binding, not reload.
// The matching expanded IG module is required to build this bridge.
func CompileFull(binding sandboxpolicy.Binding, plan sandboxpolicy.Plan, generation uint64, activatedRoleEpochs map[string]uint64) (*fullpolicy.KernelProgram, error) {
	policies, err := fullPolicies(binding, plan)
	if err != nil {
		return nil, err
	}
	// CompileKernel validates and deep-copies all caller-owned slices and pointers;
	// no API object survives as mutable kernel matching input.
	return fullpolicy.CompileKernelWithRoleEpochs(policies, generation, binding.ContainerName, activatedRoleEpochs)
}

// fullPolicies converts a resolved plan into the IG policy vocabulary that
// CompileFull compiles, refusing inputs the native ABI cannot express. A
// plan with several exec policies becomes one merged policy (mergeFull):
// the shared engine binds one policy per route.
func fullPolicies(binding sandboxpolicy.Binding, plan sandboxpolicy.Plan) ([]fullpolicy.Policy, error) {
	policies, _, err := fullPoliciesMerged(binding, plan)
	return policies, err
}

// fullMerge is the attribution of a merged exec policy: the source of each
// of its rules, by merged rule name, and the policy whose default decides
// when no rule matches (-1 when none or several do).
type fullMerge struct {
	merge        sandboxpolicy.ExecMerge
	rules        map[string]mergedRuleSource
	defaultOwner int
	// defaultOwners are the policies whose default the merged default is
	// (same action, the merged default's mode).
	defaultOwners []int
}

// mergedRuleSource is the policy (index into ExecMerge.Policies) and the
// rule name of one merged rule.
type mergedRuleSource struct {
	policy int
	name   string
}

// fullPoliciesMerged is fullPolicies with the merge's attribution (nil for
// a plan with one policy, which converts unchanged).
func fullPoliciesMerged(binding sandboxpolicy.Binding, plan sandboxpolicy.Plan) ([]fullpolicy.Policy, *fullMerge, error) {
	if plan.Revision == "" || binding.ContainerName == "" {
		return nil, nil, fmt.Errorf("full exec requires plan revision and exact container name")
	}
	if len(plan.Policies) < 2 {
		policies := make([]fullpolicy.Policy, 0, len(plan.Policies))
		for _, p := range plan.Policies {
			policy, err := fullPolicy(p)
			if err != nil {
				return nil, nil, err
			}
			policies = append(policies, policy)
		}
		return policies, nil, nil
	}
	policy, merge, err := mergeFull(plan)
	if err != nil {
		return nil, nil, err
	}
	return []fullpolicy.Policy{policy}, merge, nil
}

// mergeClassPath and mergeClassContainer are the predicates of the rule a
// merge adds to keep the route Strict (mergeFull). The rule never matches:
//   - mergeClassPath ends in '/': the target path fact is the exec file's
//     path built from its dentry names, which never ends in '/', so the
//     target conjunct is false whenever the path is known. This is what
//     keeps a known path from matching on both evaluators.
//   - mergeClassContainer is not a Kubernetes container name (a DNS-1123
//     label has no '/' or '.'). In IG's reference evaluator the
//     actor.container conjunct is then known false for every exec, so the
//     rule is known false also when the target path is UNKNOWN (Kleene AND).
//     On the shared product (IG at the current pin) container predicates
//     do not decide yet (an IG bug under investigation; a rule that also
//     has a uid predicate fails the same way, since the container conjunct
//     is checked first): there an
//     exec whose target path is unknown is an UNKNOWN decision, which the
//     Strict route blocks as an operational error, as it blocks every
//     UNKNOWN decision.
const (
	mergeClassPath      = "/.kubescape-no-merge-exec/"
	mergeClassContainer = "kubescape.io/no-merge-class"
)

// mergeOrigin is the origin of the rule a merge adds.
const mergeOrigin = "node-agent/merge"

// mergeFull merges the exec policies of one binding into one policy
// (sandboxpolicy.ExecMerge has the semantics). Each rule is written in its
// effective mode, under a name unique in the merged policy; the merged
// policy has the route's ID (sandboxpolicy.ExecRouteID), so adding or
// removing a policy republishes the same route.
func mergeFull(plan sandboxpolicy.Plan) (fullpolicy.Policy, *fullMerge, error) {
	merge, err := sandboxpolicy.PlanExecMerge(plan.Policies)
	if err != nil {
		return fullpolicy.Policy{}, nil, err
	}
	out := &fullMerge{merge: merge, rules: map[string]mergedRuleSource{}, defaultOwner: -1}
	revisions := make([]sandboxpolicy.PolicyRevision, 0, len(merge.Policies))
	merged := fullpolicy.Policy{ID: string(sandboxpolicy.ExecRouteID(merge.Policies)), RootRole: merge.Policies[0].RootRole}
	sources := make([]fullpolicy.Policy, len(merge.Policies))
	enforceClass, strictPolicy := false, -1
	for i, p := range merge.Policies {
		revisions = append(revisions, sandboxpolicy.PolicyRevision{Policy: p.Identity, Revision: p.Revision})
		source, err := fullPolicy(p)
		if err != nil {
			return fullpolicy.Policy{}, nil, err
		}
		if source.Mode != fullpolicy.Enforce && source.Mode != fullpolicy.Audit {
			return fullpolicy.Policy{}, nil, fmt.Errorf("policy %s: invalid exec mode %q", p.Identity.UID, p.Mode)
		}
		if i > 0 && p.Identity.UID == merge.Policies[i-1].Identity.UID {
			return fullpolicy.Policy{}, nil, fmt.Errorf("exec policy UID %s is not unique", p.Identity.UID)
		}
		sources[i] = source
		if source.Mode == fullpolicy.Enforce && strictPolicy < 0 {
			strictPolicy = i
		}
		for _, r := range source.Rules {
			if p.ExecPlaceholder(r.Name) {
				// Left out: in the union it would be an enforced allow next
				// to another policy's default deny, and an allow without
				// fromImage that turns the mapping gate off.
				continue
			}
			if r.Mode == "" {
				r.Mode = source.Mode
			}
			if merge.DropAudit[i] && r.Mode == fullpolicy.Audit {
				continue
			}
			enforceClass = enforceClass || r.Mode == fullpolicy.Enforce
			name := uniqueRuleName(out.rules, r.Name)
			out.rules[name] = mergedRuleSource{policy: i, name: r.Name}
			r.Name = name
			merged.Rules = append(merged.Rules, r)
		}
	}
	merged.Revision = sandboxpolicy.RevisionDigest(revisions)
	for _, action := range []fullpolicy.Action{fullpolicy.Deny, fullpolicy.Allow} {
		for _, s := range sources {
			if s.Default == action {
				merged.Default = action
			}
		}
		if merged.Default != "" {
			break
		}
	}
	// The merged default's mode is the strictest of the policies with that
	// default; with no default, the route is Strict if any policy is.
	merged.Mode = fullpolicy.Audit
	for _, s := range sources {
		if s.Mode == fullpolicy.Enforce && (merged.Default == "" || s.Default == merged.Default) {
			merged.Mode = fullpolicy.Enforce
		}
	}
	for i, s := range sources {
		if merged.Default != "" && s.Default == merged.Default && s.Mode == merged.Mode {
			out.defaultOwners = append(out.defaultOwners, i)
		}
	}
	if len(out.defaultOwners) == 1 {
		out.defaultOwner = out.defaultOwners[0]
	}
	// The engine's class is the strongest mode of the policy and its rules.
	// An enforce policy whose rules are all audit (or left out) and whose
	// default is not the merged one would leave the route Audit: one
	// enforce rule that never matches (mergeClassPath) keeps it Strict, so
	// the route still denies when it cannot decide. It decides no exec.
	// The engine also refuses a policy with no rule (every rule left out:
	// placeholders, dropped audit rules): the same rule, in the route's
	// class, keeps it publishable.
	if strictPolicy >= 0 && merged.Mode != fullpolicy.Enforce && !enforceClass || len(merged.Rules) == 0 {
		name := uniqueRuleName(out.rules, "node-agent-merge-class")
		owner, mode := strictPolicy, fullpolicy.Enforce
		if owner < 0 {
			owner, mode = 0, fullpolicy.Audit
		}
		out.rules[name] = mergedRuleSource{policy: owner, name: name}
		// A deny with no image predicate: it never turns the mapping gate
		// off (imageOnlyExec judges allows only) and never makes the policy
		// need a sealed image set (IG refuses a FromImage policy without one).
		merged.Rules = append(merged.Rules, fullpolicy.Rule{Name: name, Origin: mergeOrigin, OriginPresent: true, Action: fullpolicy.Deny, Mode: mode,
			Actor: fullpolicy.Actor{Container: []string{mergeClassContainer}}, Target: fullpolicy.Target{Path: []string{mergeClassPath}}})
	}
	return merged, out, nil
}

// uniqueRuleName is name, or name~N when the merged policy already has it.
func uniqueRuleName(used map[string]mergedRuleSource, name string) string {
	candidate := name
	for i := 1; ; i++ {
		if _, ok := used[candidate]; !ok {
			return candidate
		}
		candidate = fmt.Sprintf("%s~%d", name, i)
	}
}

// fullPolicy converts one compiled policy, with its generated loader deny.
func fullPolicy(p sandboxpolicy.CompiledPolicy) (fullpolicy.Policy, error) {
	if p.Identity.UID == "" || p.Revision == "" {
		return fullpolicy.Policy{}, fmt.Errorf("full exec requires immutable policy UID and revision")
	}
	if p.Exec.DefaultMode != "" {
		return fullpolicy.Policy{}, fmt.Errorf("exec defaultMode requires native IG ABI support")
	}
	id := p.Identity.UID
	if p.NativeID != "" {
		id = p.NativeID // the route's fixed policy ID (CompiledPolicy.NativeID)
	}
	policy := fullpolicy.Policy{ID: string(id), Revision: p.Revision, Mode: fullpolicy.Mode(p.Mode), RootRole: p.RootRole, Default: fullpolicy.Action(p.Exec.Default)}
	for _, r := range p.Exec.Rules {
		if r.Except != nil {
			return fullpolicy.Policy{}, fmt.Errorf("rule %q exceptions require native IG ABI support", r.Name)
		}
		if len(r.Target.PathClass) != 0 {
			return fullpolicy.Policy{}, fmt.Errorf("rule %q has unresolved path classes", r.Name)
		}
		rule := fullpolicy.Rule{Name: r.Name, Origin: originValue(r.Origin), Action: fullpolicy.Action(r.Action), Mode: fullpolicy.Mode(r.Mode), Target: fullpolicy.Target{Path: r.Target.Path, FromImage: r.Target.FromImage, FSType: r.Target.FSType, SetRole: r.Target.SetRole}}
		if a := r.Actor; a != nil {
			rule.Actor = fullpolicy.Actor{Path: a.Path, FromImage: a.FromImage, Role: a.Role, UID: a.UID, Container: a.Container}
			if a.Ancestor != nil {
				rule.Actor.Ancestor = &fullpolicy.Ancestor{Path: a.Ancestor.Path, Depth: a.Ancestor.Depth}
			}
		}
		if a := r.Target.Argv; a != nil {
			rule.Target.Argv = &fullpolicy.Argv{Contains: a.Contains, Prefix: a.Prefix, StdinIsPipe: a.StdinIsPipe}
		}
		policy.Rules = append(policy.Rules, rule)
	}
	if mode, ok := loaderDenyMode(p.Mode, p.Exec); ok {
		policy.Rules = append(policy.Rules, loaderDenyRule(policy.Rules, mode))
	}
	return policy, nil
}

// loaderOrigin is the origin of the exec deny rule that node-agent adds for the
// dynamic loaders (see needsLoaderDeny).
const loaderOrigin = "node-agent/loader"

// loaderRuleName is the base name of the added loader rule; a free "~N" suffix
// is appended when an authored exec rule already uses it.
const loaderRuleName = "node-agent-loader-deny"

// loaderPath matches the glibc and musl dynamic loaders by file name:
// ld-linux-x86-64.so.2, ld-linux-aarch64.so.1, the ld-musl-<arch>.so.1 files,
// and ld-2.NN.so, the real file behind the ld-linux symlink before glibc 2.34
// (the exec hook judges the resolved path). It does not match ld64.so.1
// (s390x) or ld64.so.2 (ppc64le); that is fine for amd64 and arm64, and must
// change when those architectures are supported. It is a glob over every
// directory because the loader's directory differs per distribution. It costs
// about 20 of the 256 cells of a shared-engine policy object; the four exact
// loader names cost 117.
const loaderPath = "/**/ld-*.so*"

// loaderDenyMode reports whether a node-agent loader deny rule is added to an
// exec section, and its mode. It is added when the section denies by path
// (sandboxpolicy.ExecDeniesByPath) and no authored allow rule names a loader
// on purpose (sandboxpolicy.LoaderAllowRule): "ld.so <program>" execs only the
// loader, so without it a path deny is bypassed through a loader that an image
// allow admits. The mode is the strongest mode of those denies, so the loader
// is never denied more or less strongly than the denies it protects.
func loaderDenyMode(policyMode api.PolicyMode, exec api.ExecSection) (fullpolicy.Mode, bool) {
	if !sandboxpolicy.NeedsLoaderDeny(exec) {
		return "", false
	}
	if sandboxpolicy.LoaderDenyEnforced(policyMode, exec) {
		return fullpolicy.Enforce, true
	}
	return fullpolicy.Audit, true
}

// loaderDenyRule is the loader deny rule, named with a name no authored rule
// of the policy uses.
func loaderDenyRule(rules []fullpolicy.Rule, mode fullpolicy.Mode) fullpolicy.Rule {
	used := make(map[string]bool, len(rules))
	for _, r := range rules {
		used[r.Name] = true
	}
	name := loaderRuleName
	for i := 1; used[name]; i++ {
		name = fmt.Sprintf("%s~%d", loaderRuleName, i)
	}
	return fullpolicy.Rule{Name: name, Origin: loaderOrigin, OriginPresent: true, Action: fullpolicy.Deny, Mode: mode, Target: fullpolicy.Target{Path: []string{loaderPath}}}
}

func originValue(origin *string) string {
	if origin == nil {
		return ""
	}
	return *origin
}
