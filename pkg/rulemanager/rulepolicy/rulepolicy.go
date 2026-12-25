// Package rulepolicy holds the rule policy validator and the rule context
// filter, so a rule engine can use them without importing package rulemanager.
// Package rulemanager re-exports each name.
package rulepolicy

import (
	"slices"

	"github.com/kubescape/node-agent/pkg/contextdetection"
	"github.com/kubescape/node-agent/pkg/objectcache"
	"github.com/kubescape/node-agent/pkg/rulemanager/rulecreator"
	typesv1 "github.com/kubescape/node-agent/pkg/rulemanager/types/v1"
)

// RulePolicyValidator checks an event against the rule policies in a
// container profile.
type RulePolicyValidator struct {
	objectCache objectcache.ObjectCache
}

// NewRulePolicyValidator returns a validator over objectCache.
func NewRulePolicyValidator(objectCache objectcache.ObjectCache) *RulePolicyValidator {
	return &RulePolicyValidator{
		objectCache: objectCache,
	}
}

// Validate reports whether the profile's policy for ruleId allows the
// container or process. A nil profile or a rule with no policy is not allowed.
func (v *RulePolicyValidator) Validate(ruleId string, process string, pcp *objectcache.ProjectedContainerProfile) (bool, error) {
	if pcp == nil {
		return false, nil
	}
	policy, ok := pcp.PolicyByRuleId[ruleId]
	if !ok {
		return false, nil
	}
	if policy.AllowedContainer || slices.Contains(policy.AllowedProcesses, process) {
		return true, nil
	}
	return false, nil
}

// RuleAppliesToContext reports whether rule applies to the event's source
// context; a nil contextInfo counts as Kubernetes.
func RuleAppliesToContext(rule *typesv1.Rule, contextInfo contextdetection.ContextInfo) bool {
	var currentContext contextdetection.EventSourceContext
	if contextInfo == nil {
		currentContext = contextdetection.Kubernetes
	} else {
		currentContext = contextInfo.Context()
	}
	return rulecreator.RuleMatchesContext(rule, currentContext)
}
