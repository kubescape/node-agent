package adapters

import (
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"
)

type HardlinkAdapter struct {
}

func NewHardlinkAdapter() *HardlinkAdapter {
	return &HardlinkAdapter{}
}

func (c *HardlinkAdapter) SetFailureMetadata(failure types.RuleFailure, enrichedEvent *events.EnrichedEvent, _ map[string]any) {
	setLinkFailureMetadata(failure, enrichedEvent)
}
