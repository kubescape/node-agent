//go:build !linux

package adapters

import (
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"
)

// IoUringAdapter has no events outside Linux (Windows build support).
type IoUringAdapter struct{}

func NewIoUringAdapter() *IoUringAdapter { return &IoUringAdapter{} }

func (c *IoUringAdapter) SetFailureMetadata(types.RuleFailure, *events.EnrichedEvent, map[string]any) {
}

func GetOpcodeName(opcode uint8) (bool, string) { return false, "" }
