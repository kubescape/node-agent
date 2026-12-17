package rulecreator

import (
	"slices"
	"sync"

	"github.com/kubescape/node-agent/pkg/contextdetection"
	"github.com/kubescape/node-agent/pkg/rulemanager/prefilter"
	typesv1 "github.com/kubescape/node-agent/pkg/rulemanager/types/v1"
	"github.com/kubescape/node-agent/pkg/utils"
)

var _ RuleCreator = (*RuleCreatorImpl)(nil)

type RuleCreatorImpl struct {
	// Serialize writers separately so compilation never blocks event readers.
	writeMu sync.Mutex
	compile func([]typesv1.Rule)
	mutex   sync.RWMutex
	Rules   []typesv1.Rule
}

func NewRuleCreator() *RuleCreatorImpl {
	return &RuleCreatorImpl{}
}

func (r *RuleCreatorImpl) CreateRulesByTags(tags []string) []typesv1.Rule {
	r.mutex.RLock()
	defer r.mutex.RUnlock()
	var rules []typesv1.Rule
	for _, rule := range r.Rules {
		for _, tag := range tags {
			if slices.Contains(rule.Tags, tag) {
				rules = append(rules, rule)
				break
			}
		}
	}
	return rules
}

func (r *RuleCreatorImpl) CreateRuleByID(id string) typesv1.Rule {
	r.mutex.RLock()
	defer r.mutex.RUnlock()
	for _, rule := range r.Rules {
		if rule.ID == id {
			return rule
		}
	}
	return typesv1.Rule{}
}

func (r *RuleCreatorImpl) CreateRuleByName(name string) typesv1.Rule {
	r.mutex.RLock()
	defer r.mutex.RUnlock()
	for _, rule := range r.Rules {
		if rule.Name == name {
			return rule
		}
	}
	return typesv1.Rule{}
}

func (r *RuleCreatorImpl) RegisterRule(rule typesv1.Rule) {
	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	r.publish(append(r.snapshot(), rule))
}

func (r *RuleCreatorImpl) CreateRulesByEventType(eventType utils.EventType) []typesv1.Rule {
	r.mutex.RLock()
	defer r.mutex.RUnlock()
	var rules []typesv1.Rule
	for _, rule := range r.Rules {
		for _, expression := range rule.Expressions.RuleExpression {
			if expression.EventType == eventType {
				rules = append(rules, rule)
				break
			}
		}
	}
	return rules
}

func (r *RuleCreatorImpl) CreateRulePolicyRulesByEventType(eventType utils.EventType) []typesv1.Rule {
	rules := r.CreateRulesByEventType(eventType)
	for _, rule := range rules {
		if rule.SupportPolicy {
			rules = append(rules, rule)
		}
	}

	return rules
}

func (r *RuleCreatorImpl) GetAllRuleIDs() []string {
	r.mutex.RLock()
	defer r.mutex.RUnlock()

	var ruleIDs []string
	for _, rule := range r.Rules {
		ruleIDs = append(ruleIDs, rule.ID)
	}
	return ruleIDs
}

func (r *RuleCreatorImpl) CreateAllRules() []typesv1.Rule {
	r.mutex.Lock()
	defer r.mutex.Unlock()

	if len(r.Rules) == 0 {
		return nil
	}
	rules := make([]typesv1.Rule, len(r.Rules))
	for i := range r.Rules {
		if r.Rules[i].Prefilter == nil {
			r.Rules[i].Prefilter = prefilter.ParseWithDefaults(r.Rules[i].State, nil)
		}
		rules[i] = r.Rules[i]
	}
	return rules
}

func (r *RuleCreatorImpl) CreateRulesForContext(ctx contextdetection.EventSourceContext) []typesv1.Rule {
	r.mutex.Lock()
	defer r.mutex.Unlock()

	var rules []typesv1.Rule
	for i := range r.Rules {
		if !RuleMatchesContext(&r.Rules[i], ctx) {
			continue
		}
		if r.Rules[i].Prefilter == nil {
			r.Rules[i].Prefilter = prefilter.ParseWithDefaults(r.Rules[i].State, nil)
		}
		rules = append(rules, r.Rules[i])
	}
	return rules
}

// SetDetectionCompiler stamps the initial snapshot and future rule sets
// before any binding can copy them. Binding notifications can be dropped.
func (r *RuleCreatorImpl) SetDetectionCompiler(compile func([]typesv1.Rule)) {
	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	r.compile = compile
	r.publish(r.snapshot())
}

func (r *RuleCreatorImpl) snapshot() []typesv1.Rule {
	r.mutex.RLock()
	defer r.mutex.RUnlock()
	return slices.Clone(r.Rules)
}

// The caller holds writeMu and owns the outer slice.
func (r *RuleCreatorImpl) publish(rules []typesv1.Rule) {
	if r.compile != nil {
		r.compile(rules)
	}
	r.mutex.Lock()
	r.Rules = rules
	r.mutex.Unlock()
}

// SyncRules replaces the current rules with the new set of rules
// It removes rules that are no longer present and adds/updates existing ones
func (r *RuleCreatorImpl) SyncRules(newRules []typesv1.Rule) {
	r.writeMu.Lock()
	defer r.writeMu.Unlock()

	// Create a map of new rules by ID for quick lookup
	newRuleMap := make(map[string]typesv1.Rule)
	for _, rule := range newRules {
		newRuleMap[rule.ID] = rule
	}

	// Remove rules that are no longer present
	var updatedRules []typesv1.Rule
	for _, existingRule := range r.snapshot() {
		if newRule, exists := newRuleMap[existingRule.ID]; exists {
			// Rule still exists, use the new version
			updatedRules = append(updatedRules, newRule)
			delete(newRuleMap, existingRule.ID) // Mark as processed
		}
		// If rule doesn't exist in newRuleMap, it's removed (not added to updatedRules)
	}

	// Add any completely new rules
	for _, newRule := range newRuleMap {
		updatedRules = append(updatedRules, newRule)
	}

	r.publish(updatedRules)
}

// RemoveRuleByID removes a rule with the given ID and returns true if found
func (r *RuleCreatorImpl) RemoveRuleByID(id string) bool {
	r.writeMu.Lock()
	defer r.writeMu.Unlock()

	rules := r.snapshot()
	for i, rule := range rules {
		if rule.ID == id {
			r.publish(slices.Delete(rules, i, i+1))
			return true
		}
	}
	return false
}

// UpdateRule updates an existing rule or adds it if it doesn't exist
func (r *RuleCreatorImpl) UpdateRule(rule typesv1.Rule) bool {
	r.writeMu.Lock()
	defer r.writeMu.Unlock()

	rules := r.snapshot()
	for i, existingRule := range rules {
		if existingRule.ID == rule.ID {
			rules[i] = rule
			r.publish(rules)
			return true
		}
	}

	// Rule not found, add it
	r.publish(append(rules, rule))
	return false
}

// HasRule checks if a rule with the given ID exists
func (r *RuleCreatorImpl) HasRule(id string) bool {
	r.mutex.RLock()
	defer r.mutex.RUnlock()

	for _, rule := range r.Rules {
		if rule.ID == id {
			return true
		}
	}
	return false
}
