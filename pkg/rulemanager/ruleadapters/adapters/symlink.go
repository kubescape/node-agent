package adapters

import (
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"
)

type SymlinkAdapter struct {
}

func NewSymlinkAdapter() *SymlinkAdapter {
	return &SymlinkAdapter{}
}

func (c *SymlinkAdapter) SetFailureMetadata(failure types.RuleFailure, enrichedEvent *events.EnrichedEvent, _ map[string]any) {
	setLinkFailureMetadata(failure, enrichedEvent)
}
