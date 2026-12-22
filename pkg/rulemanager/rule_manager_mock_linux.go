package rulemanager

import (
	"github.com/kubescape/node-agent/pkg/containerwatcher"
)

var _ containerwatcher.EnrichedEventReceiver = (*RuleManagerMock)(nil)
