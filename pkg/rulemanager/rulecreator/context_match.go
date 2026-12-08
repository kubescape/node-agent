package rulecreator

import (
	"strings"

	"github.com/kubescape/node-agent/pkg/contextdetection"
	typesv1 "github.com/kubescape/node-agent/pkg/rulemanager/types/v1"
)

// RuleMatchesContext is the single source of truth for context-based rule matching.
func RuleMatchesContext(rule *typesv1.Rule, currentContext contextdetection.EventSourceContext) bool {
	isContainerContext := currentContext == contextdetection.Kubernetes ||
		currentContext == contextdetection.Standalone ||
		currentContext == contextdetection.Container ||
		currentContext == contextdetection.ECS

	var hasContextTags bool
	for _, tag := range rule.Tags {
		if ctx, found := strings.CutPrefix(tag, "context:"); found {
			if ctx == string(currentContext) {
				return true
			}
			if ctx == string(contextdetection.Container) && isContainerContext {
				return true
			}
			// A CI runner is a host whose steps also start containers, so the
			// host and container rules run there too. The match is additive:
			// the other contexts never match context:ci.
			if currentContext == contextdetection.CI &&
				(ctx == string(contextdetection.Host) || ctx == string(contextdetection.Container)) {
				return true
			}
			hasContextTags = true
		}
	}

	if !hasContextTags {
		return currentContext == contextdetection.Kubernetes
	}

	return false
}
