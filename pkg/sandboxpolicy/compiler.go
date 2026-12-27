package sandboxpolicy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// Limits are deliberately bounded before handing work to the kernel backend,
// which may impose stricter supported-environment limits.
const MaxPoliciesPerBinding = 64
const MaxRulesPerPolicy = 256
const MaxPathsPerRule = 256

// Compile resolves a single policy without mutating its source objects. A missing
// class/profile is an error, never a wildcard or a silently omitted rule.
func Compile(ctx context.Context, identity PolicyIdentity, spec api.PolicySpec, classes api.PolicyClasses, binding Binding, resolver SourceResolver) (CompiledPolicy, error) {
	var result CompiledPolicy
	if err := validateShape(spec); err != nil {
		return result, err
	}
	if err := api.ValidatePolicySpec(spec); err != nil {
		return result, err
	}
	if spec.Mode != api.ModeAudit && spec.Mode != api.ModeEnforce {
		return result, fmt.Errorf("policy is not active: %q", spec.Mode)
	}
	if spec.Identity != nil {
		return result, fmt.Errorf("the identity section must be expanded into file and network before compiling")
	}
	// JSON cloning preserves all pointers and slice fields of the API vocabulary.
	data, err := json.Marshal(spec)
	if err != nil {
		return result, err
	}
	var copy api.PolicySpec
	if err = json.Unmarshal(data, &copy); err != nil {
		return result, err
	}
	result = CompiledPolicy{Identity: identity, Mode: copy.Mode, RootRole: copy.RootRole, importsExec: len(copy.Sources) != 0}
	if result.RootRole == "" {
		result.RootRole = "agent"
	}
	if copy.Exec != nil {
		result.Exec = *copy.Exec
		if result.Exec.DefaultMode != "" {
			return result, fmt.Errorf("exec defaultMode requires native IG ABI support")
		}
	}
	result.Privilege = copy.Privilege
	names := make(map[string]bool)
	for _, r := range result.Exec.Rules {
		names[r.Name] = true
	}
	for i, source := range copy.Sources {
		if len(source.Include) == 0 {
			return result, fmt.Errorf("source %q has no include sections", source.ContainerProfile.Name)
		}
		for _, section := range source.Include {
			if section != "execs" {
				return result, fmt.Errorf("source section %q is unsupported", section)
			}
		}
		if resolver == nil {
			return result, fmt.Errorf("ContainerProfile resolver unavailable")
		}
		rules, err := resolver.ResolveExecs(ctx, binding.Namespace, source.ContainerProfile.Name, binding.ContainerName)
		if err != nil {
			return result, fmt.Errorf("ContainerProfile %s: %w", source.ContainerProfile.Name, err)
		}
		for j, rule := range rules {
			rule.Name = fmt.Sprintf("source-%d-exec-%d", i, j)
			if names[rule.Name] {
				return result, fmt.Errorf("source rule name collision: %s", rule.Name)
			}
			names[rule.Name] = true
			if rule.Origin == nil {
				origin := "ContainerProfile/" + binding.Namespace + "/" + source.ContainerProfile.Name
				rule.Origin = &origin
			}
			// Copy resolver-owned pointers before expanding path classes below.
			data, err := json.Marshal(rule)
			if err != nil {
				return result, err
			}
			var cloned api.ExecRule
			if err := json.Unmarshal(data, &cloned); err != nil {
				return result, err
			}
			result.Exec.Rules = append(result.Exec.Rules, cloned)
		}
	}
	if result.importsExec && copy.Exec == nil && len(result.Exec.Rules) == 0 {
		// Its profiles resolve no exec rule (yet): the shared engine
		// refuses a policy with no rule, so the policy publishes one rule
		// that changes no decision. It keeps its exec route in its own
		// class while its rule count changes (a profile regeneration is an
		// in-place edit, never a hold or a withdrawal).
		result.Exec.Rules = append(result.Exec.Rules, sourcePlaceholderRule(copy))
		result.execPlaceholder = true
	}
	if len(result.Exec.Rules) > MaxRulesPerPolicy {
		return result, fmt.Errorf("policy exceeds %d exec rules", MaxRulesPerPolicy)
	}
	for i := range result.Exec.Rules {
		r := &result.Exec.Rules[i]
		if r.Except != nil {
			return result, fmt.Errorf("rule %q exceptions require native IG ABI support", r.Name)
		}
		if r.Action != api.ActionAllow && r.Action != api.ActionDeny {
			return result, fmt.Errorf("rule %q has invalid action", r.Name)
		}
		if r.Mode != "" && r.Mode != api.RuleAudit && r.Mode != api.RuleEnforce {
			return result, fmt.Errorf("rule %q has invalid mode", r.Name)
		}
		for _, name := range r.Target.PathClass {
			paths, found := classes.PathClasses[name]
			if copy.Classes != nil {
				if local, ok := copy.Classes.PathClasses[name]; ok {
					paths, found = append(append([]string(nil), paths...), local...), true
				}
			}
			if !found || len(paths) == 0 {
				return result, fmt.Errorf("unresolved path class %q", name)
			}
			r.Target.Path = append(r.Target.Path, paths...)
		}
		r.Target.Path = sortedUnique(r.Target.Path)
		r.Target.PathClass = nil
		if len(r.Target.Path) > MaxPathsPerRule {
			return result, fmt.Errorf("rule %q exceeds %d paths", r.Name, MaxPathsPerRule)
		}
	}
	if len(result.Exec.Rules) == MaxRulesPerPolicy && NeedsLoaderDeny(result.Exec) {
		return result, fmt.Errorf("%d resolved exec rules plus the generated loader deny exceed the %d-rule limit", len(result.Exec.Rules), MaxRulesPerPolicy)
	}
	// Validate imported rules as well as authored rules after class expansion.
	validated := api.PolicySpec{Containers: copy.Containers, Mode: copy.Mode, RootRole: result.RootRole, Exec: &result.Exec, Privilege: result.Privilege, Network: copy.Network, File: copy.File}
	if err := api.ValidatePolicySpec(validated); err != nil {
		return result, err
	}
	result.Revision = digest(result)
	return result, nil
}

func sortedUnique(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	sort.Strings(values)
	result := values[:0]
	for _, value := range values {
		if len(result) == 0 || result[len(result)-1] != value {
			result = append(result, value)
		}
	}
	return result
}

// RevisionDigest is the digest of a policy set (each policy's identity and
// revision), as SectionVerdict.Revision.
func RevisionDigest(revisions []PolicyRevision) string { return digest(revisions) }

func digest(value any) string {
	data, _ := json.Marshal(value) // callers use only concrete JSON-serializable API structs
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ValidatePolicySpec supplies semantic checks, not full CRD admission. These
// structural checks also protect direct/fake clients and prevent malformed
// container selectors from authorizing withdrawal of a previous good revision.
func validateShape(spec api.PolicySpec) error {
	if len(spec.Containers) == 0 {
		return fmt.Errorf("containers must not be empty")
	}
	for _, name := range spec.Containers {
		if name == "" {
			return fmt.Errorf("container name must not be empty")
		}
	}
	if spec.Mode != api.ModeOff && spec.Mode != api.ModeAudit && spec.Mode != api.ModeEnforce {
		return fmt.Errorf("invalid policy mode %q", spec.Mode)
	}
	if spec.Mode == api.ModeOff {
		return nil
	}
	if spec.Privilege != nil {
		if _, err := PrivilegeDocument("", spec.Mode, *spec.Privilege); err != nil {
			return fmt.Errorf("privilege: %w", err)
		}
	}
	if spec.Exec != nil {
		if spec.Exec.Default != api.ActionAllow && spec.Exec.Default != api.ActionDeny {
			return fmt.Errorf("exec requires an allow/deny default")
		}
		for _, rule := range spec.Exec.Rules {
			if rule.Action != api.ActionAllow && rule.Action != api.ActionDeny {
				return fmt.Errorf("rule %q has invalid action", rule.Name)
			}
			if rule.Mode != "" && rule.Mode != api.RuleAudit && rule.Mode != api.RuleEnforce {
				return fmt.Errorf("rule %q has invalid mode", rule.Name)
			}
		}
	}
	return nil
}

// sourcePlaceholderRule is the one rule of a sources policy without an exec
// section whose profiles resolve no exec rule. Such a policy has no default
// action (no decision for an exec no rule matches), and the rule never
// matches, so it changes no decision:
//   - sourcePlaceholderPath ends in '/': the target path fact is built from
//     the exec file's dentry names and never ends in '/', so the target
//     conjunct is false whenever the path is known. This is what keeps a known
//     path from matching on both evaluators.
//   - sourcePlaceholderContainer is not a Kubernetes container name (a
//     DNS-1123 label has no '/' or '.'). In IG's reference evaluator the
//     actor.container conjunct is then known false for every exec, so the
//     rule is known false also when the target path is UNKNOWN (Kleene AND).
//     On the shared product (IG at the current pin) container predicates
//     do not decide yet (an IG bug under investigation; a rule that also
//     has a uid predicate fails the same way, since the container conjunct
//     is checked first): there an
//     exec whose target path is unknown (a deleted file, past 255 bytes,
//     outside the container root) is an UNKNOWN decision, which a Strict
//     route blocks as an operational error, as it blocks every UNKNOWN
//     decision.
//
// Each call builds new slices: the compiled policy owns them, and later
// steps write them in place.
// Rule names are unique across the policy and any name can be authored, so
// it takes the first of source-none, source-none-1, ... that no authored
// rule of spec's other sections has.
func sourcePlaceholderRule(spec api.PolicySpec) api.ExecRule {
	taken := map[string]bool{}
	if spec.File != nil {
		for _, r := range spec.File.Rules {
			taken[r.Name] = true
		}
	}
	if spec.Network != nil {
		for _, r := range spec.Network.Rules {
			taken[r.Name] = true
		}
	}
	if spec.Privilege != nil {
		for _, r := range spec.Privilege.Rules {
			taken[r.Name] = true
		}
	}
	if spec.Identity != nil {
		for _, r := range spec.Identity.Rules {
			taken[r.Name] = true
		}
	}
	if spec.HTTP != nil {
		for _, r := range spec.HTTP.Rules {
			taken[r.Name] = true
		}
	}
	name := sourcePlaceholderName
	for i := 1; taken[name]; i++ {
		name = fmt.Sprintf("%s-%d", sourcePlaceholderName, i)
	}
	return api.ExecRule{
		Rule:   api.Rule{Name: name, Action: api.ActionAllow, Actor: &api.Actor{Container: []string{sourcePlaceholderContainer}}},
		Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{sourcePlaceholderPath}}},
	}
}

const (
	sourcePlaceholderName      = "source-none"
	sourcePlaceholderPath      = "/.kubescape-no-source-exec/"
	sourcePlaceholderContainer = "kubescape.io/no-source-exec"
)

// ExecPlaceholder reports whether rule name is Compile's placeholder rule of
// p (sourcePlaceholderRule): Compile generated it (an imported rule of the
// same path is a real rule), p has no exec default, and the placeholder is
// its only exec rule. On its own it changes no decision (p
// has no default); next to another policy's default deny it would be an
// allow that policy does not have, so a merge leaves it out.
func (p CompiledPolicy) ExecPlaceholder(name string) bool {
	if !p.execPlaceholder || p.Exec.Default != "" || len(p.Exec.Rules) != 1 {
		return false
	}
	r := p.Exec.Rules[0]
	return r.Name == name && r.Action == api.ActionAllow && slices.Equal(r.Target.Path, []string{sourcePlaceholderPath})
}
