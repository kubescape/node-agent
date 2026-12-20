package rulemanager

import (
	"github.com/kubescape/node-agent/pkg/contextdetection"
	"github.com/kubescape/node-agent/pkg/objectcache"
	"github.com/kubescape/node-agent/pkg/rulemanager/rulepolicy"
	typesv1 "github.com/kubescape/node-agent/pkg/rulemanager/types/v1"
)

// RulePolicyValidator is rulepolicy.RulePolicyValidator.
type RulePolicyValidator = rulepolicy.RulePolicyValidator

// NewRulePolicyValidator forwards to rulepolicy.NewRulePolicyValidator.
func NewRulePolicyValidator(objectCache objectcache.ObjectCache) *RulePolicyValidator {
	return rulepolicy.NewRulePolicyValidator(objectCache)
}

// RuleAppliesToContext forwards to rulepolicy.RuleAppliesToContext.
func RuleAppliesToContext(rule *typesv1.Rule, contextInfo contextdetection.ContextInfo) bool {
	return rulepolicy.RuleAppliesToContext(rule, contextInfo)
}
