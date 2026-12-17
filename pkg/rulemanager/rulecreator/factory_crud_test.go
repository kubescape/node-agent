package rulecreator

import (
	"testing"

	typesv1 "github.com/kubescape/node-agent/pkg/rulemanager/types/v1"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRuleCreatorImpl_CRUDAndLookups(t *testing.T) {
	creator := NewRuleCreator()
	require.NotNil(t, creator)

	r1 := typesv1.Rule{
		ID:   "R0001",
		Name: "Unexpected process launched",
		Tags: []string{"exec", "process"},
		Expressions: typesv1.RuleExpressions{
			RuleExpression: []typesv1.RuleExpression{
				{EventType: utils.ExecveEventType, Expression: "true"},
			},
		},
	}
	r2 := typesv1.Rule{
		ID:   "R0002",
		Name: "Unexpected file access",
		Tags: []string{"open", "fs"},
		Expressions: typesv1.RuleExpressions{
			RuleExpression: []typesv1.RuleExpression{
				{EventType: utils.OpenEventType, Expression: "true"},
			},
		},
	}

	creator.RegisterRule(r1)
	creator.RegisterRule(r2)

	t.Run("HasRule and GetAllRuleIDs", func(t *testing.T) {
		assert.True(t, creator.HasRule("R0001"))
		assert.True(t, creator.HasRule("R0002"))
		assert.False(t, creator.HasRule("R9999"))
		assert.Equal(t, []string{"R0001", "R0002"}, creator.GetAllRuleIDs())
	})

	t.Run("CreateRuleByID and CreateRuleByName", func(t *testing.T) {
		assert.Equal(t, r1, creator.CreateRuleByID("R0001"))
		assert.Equal(t, typesv1.Rule{}, creator.CreateRuleByID("R9999"))

		assert.Equal(t, r2, creator.CreateRuleByName("Unexpected file access"))
		assert.Equal(t, typesv1.Rule{}, creator.CreateRuleByName("Does not exist"))
	})

	t.Run("CreateRulesByTags", func(t *testing.T) {
		// Multiple matching tags on the same rule should only return the rule once
		matched := creator.CreateRulesByTags([]string{"exec", "process"})
		require.Len(t, matched, 1)
		assert.Equal(t, "R0001", matched[0].ID)

		matchedBoth := creator.CreateRulesByTags([]string{"exec", "fs"})
		require.Len(t, matchedBoth, 2)

		assert.Empty(t, creator.CreateRulesByTags([]string{"nonexistent"}))
	})

	t.Run("CreateRulesByEventType", func(t *testing.T) {
		execRules := creator.CreateRulesByEventType(utils.ExecveEventType)
		require.Len(t, execRules, 1)
		assert.Equal(t, "R0001", execRules[0].ID)

		assert.Empty(t, creator.CreateRulesByEventType(utils.DnsEventType))
	})

	t.Run("UpdateRule updates existing and appends new", func(t *testing.T) {
		updatedR1 := r1
		updatedR1.Name = "Updated process rule"
		assert.True(t, creator.UpdateRule(updatedR1))
		assert.Equal(t, "Updated process rule", creator.CreateRuleByID("R0001").Name)

		r3 := typesv1.Rule{ID: "R0003", Name: "New rule"}
		assert.False(t, creator.UpdateRule(r3))
		assert.True(t, creator.HasRule("R0003"))
	})

	t.Run("RemoveRuleByID", func(t *testing.T) {
		assert.True(t, creator.RemoveRuleByID("R0002"))
		assert.False(t, creator.HasRule("R0002"))
		assert.False(t, creator.RemoveRuleByID("R0002"))
	})
}
