package rulecreator

import (
	"testing"

	"github.com/kubescape/node-agent/pkg/contextdetection"
	typesv1 "github.com/kubescape/node-agent/pkg/rulemanager/types/v1"
)

func TestRuleMatchesContext(t *testing.T) {
	tests := []struct {
		name     string
		rule     typesv1.Rule
		context  contextdetection.EventSourceContext
		expected bool
	}{
		{
			name:     "host tag matches host context",
			rule:     typesv1.Rule{Tags: []string{"context:host"}},
			context:  contextdetection.Host,
			expected: true,
		},
		{
			name:     "host tag does not match kubernetes context",
			rule:     typesv1.Rule{Tags: []string{"context:host"}},
			context:  contextdetection.Kubernetes,
			expected: false,
		},
		{
			name:     "kubernetes tag matches kubernetes context",
			rule:     typesv1.Rule{Tags: []string{"context:kubernetes"}},
			context:  contextdetection.Kubernetes,
			expected: true,
		},
		{
			name:     "kubernetes tag does not match host context",
			rule:     typesv1.Rule{Tags: []string{"context:kubernetes"}},
			context:  contextdetection.Host,
			expected: false,
		},
		{
			name:     "standalone tag matches standalone context",
			rule:     typesv1.Rule{Tags: []string{"context:standalone"}},
			context:  contextdetection.Standalone,
			expected: true,
		},
		{
			name:     "ecs tag matches ecs context",
			rule:     typesv1.Rule{Tags: []string{"context:ecs"}},
			context:  contextdetection.ECS,
			expected: true,
		},
		{
			name:     "container tag matches kubernetes context",
			rule:     typesv1.Rule{Tags: []string{"context:container"}},
			context:  contextdetection.Kubernetes,
			expected: true,
		},
		{
			name:     "container tag matches standalone context",
			rule:     typesv1.Rule{Tags: []string{"context:container"}},
			context:  contextdetection.Standalone,
			expected: true,
		},
		{
			name:     "container tag matches ecs context",
			rule:     typesv1.Rule{Tags: []string{"context:container"}},
			context:  contextdetection.ECS,
			expected: true,
		},
		{
			name:     "container tag matches container context",
			rule:     typesv1.Rule{Tags: []string{"context:container"}},
			context:  contextdetection.Container,
			expected: true,
		},
		{
			name:     "container tag does not match host context",
			rule:     typesv1.Rule{Tags: []string{"context:container"}},
			context:  contextdetection.Host,
			expected: false,
		},

		{
			name:     "no context tags defaults to kubernetes",
			rule:     typesv1.Rule{Tags: []string{"some-other-tag"}},
			context:  contextdetection.Kubernetes,
			expected: true,
		},
		{
			name:     "no context tags rejects host",
			rule:     typesv1.Rule{Tags: []string{"some-other-tag"}},
			context:  contextdetection.Host,
			expected: false,
		},
		{
			name:     "no context tags rejects standalone",
			rule:     typesv1.Rule{Tags: []string{}},
			context:  contextdetection.Standalone,
			expected: false,
		},
		{
			name:     "nil tags defaults to kubernetes",
			rule:     typesv1.Rule{},
			context:  contextdetection.Kubernetes,
			expected: true,
		},
		{
			name:     "nil tags rejects host",
			rule:     typesv1.Rule{},
			context:  contextdetection.Host,
			expected: false,
		},

		{
			name:     "multiple context tags: host+kubernetes matches host",
			rule:     typesv1.Rule{Tags: []string{"context:host", "context:kubernetes"}},
			context:  contextdetection.Host,
			expected: true,
		},
		{
			name:     "multiple context tags: host+kubernetes matches kubernetes",
			rule:     typesv1.Rule{Tags: []string{"context:host", "context:kubernetes"}},
			context:  contextdetection.Kubernetes,
			expected: true,
		},
		{
			name:     "multiple context tags: host+kubernetes rejects standalone",
			rule:     typesv1.Rule{Tags: []string{"context:host", "context:kubernetes"}},
			context:  contextdetection.Standalone,
			expected: false,
		},

		// The ci context: a one-job CI runner, such as a GitHub-hosted runner.
		// Only context:ci matches it: a host or container rule runs there
		// only when it also carries context:ci.
		{
			name:     "ci tag matches ci context",
			rule:     typesv1.Rule{Tags: []string{"context:ci"}},
			context:  contextdetection.CI,
			expected: true,
		},
		{
			name:     "host tag does not match ci context",
			rule:     typesv1.Rule{Tags: []string{"context:host"}},
			context:  contextdetection.CI,
			expected: false,
		},
		{
			name:     "container tag does not match ci context",
			rule:     typesv1.Rule{Tags: []string{"context:container"}},
			context:  contextdetection.CI,
			expected: false,
		},
		{
			name:     "ci+host tags match ci context",
			rule:     typesv1.Rule{Tags: []string{"context:ci", "context:host"}},
			context:  contextdetection.CI,
			expected: true,
		},
		{
			name:     "ci+host tags match host context",
			rule:     typesv1.Rule{Tags: []string{"context:ci", "context:host"}},
			context:  contextdetection.Host,
			expected: true,
		},
		{
			name:     "ci+container tags match ci context",
			rule:     typesv1.Rule{Tags: []string{"context:ci", "context:container"}},
			context:  contextdetection.CI,
			expected: true,
		},
		{
			name:     "kubernetes tag does not match ci context",
			rule:     typesv1.Rule{Tags: []string{"context:kubernetes"}},
			context:  contextdetection.CI,
			expected: false,
		},
		{
			name:     "standalone tag does not match ci context",
			rule:     typesv1.Rule{Tags: []string{"context:standalone"}},
			context:  contextdetection.CI,
			expected: false,
		},
		{
			name:     "ecs tag does not match ci context",
			rule:     typesv1.Rule{Tags: []string{"context:ecs"}},
			context:  contextdetection.CI,
			expected: false,
		},
		{
			name:     "no context tags rejects ci",
			rule:     typesv1.Rule{Tags: []string{"some-other-tag"}},
			context:  contextdetection.CI,
			expected: false,
		},
		{
			name:     "nil tags rejects ci",
			rule:     typesv1.Rule{},
			context:  contextdetection.CI,
			expected: false,
		},
		{
			name:     "ci tag does not match host context",
			rule:     typesv1.Rule{Tags: []string{"context:ci"}},
			context:  contextdetection.Host,
			expected: false,
		},
		{
			name:     "ci tag does not match kubernetes context",
			rule:     typesv1.Rule{Tags: []string{"context:ci"}},
			context:  contextdetection.Kubernetes,
			expected: false,
		},
		{
			name:     "ci tag does not match standalone context",
			rule:     typesv1.Rule{Tags: []string{"context:ci"}},
			context:  contextdetection.Standalone,
			expected: false,
		},
		{
			name:     "ci tag does not match ecs context",
			rule:     typesv1.Rule{Tags: []string{"context:ci"}},
			context:  contextdetection.ECS,
			expected: false,
		},
		{
			name:     "ci+kubernetes tags match ci context",
			rule:     typesv1.Rule{Tags: []string{"context:ci", "context:kubernetes"}},
			context:  contextdetection.CI,
			expected: true,
		},
		{
			name:     "ci+kubernetes tags match kubernetes context",
			rule:     typesv1.Rule{Tags: []string{"context:ci", "context:kubernetes"}},
			context:  contextdetection.Kubernetes,
			expected: true,
		},
		{
			name:     "ci+kubernetes tags reject host context",
			rule:     typesv1.Rule{Tags: []string{"context:ci", "context:kubernetes"}},
			context:  contextdetection.Host,
			expected: false,
		},
		{
			name:     "ci tag does not match container context",
			rule:     typesv1.Rule{Tags: []string{"context:ci"}},
			context:  contextdetection.Container,
			expected: false,
		},

		{
			name:     "mixed tags with context:host matches host",
			rule:     typesv1.Rule{Tags: []string{"severity:high", "context:host", "category:network"}},
			context:  contextdetection.Host,
			expected: true,
		},
		{
			name:     "mixed tags with context:host rejects kubernetes",
			rule:     typesv1.Rule{Tags: []string{"severity:high", "context:host", "category:network"}},
			context:  contextdetection.Kubernetes,
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := RuleMatchesContext(&tt.rule, tt.context)
			if result != tt.expected {
				t.Errorf("RuleMatchesContext() = %v, want %v (rule tags: %v, context: %s)",
					result, tt.expected, tt.rule.Tags, tt.context)
			}
		})
	}
}
