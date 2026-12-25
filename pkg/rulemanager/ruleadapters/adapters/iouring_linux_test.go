//go:build linux

package adapters

import (
	"testing"

	iouringsyscall "github.com/iceber/iouring-go/syscall"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
)

func TestIoUringAdapter_SetFailureMetadata(t *testing.T) {
	ok, opName := GetOpcodeName(uint8(iouringsyscall.IORING_OP_OPENAT))
	assert.True(t, ok)
	assert.Equal(t, "Open file (relative)", opName)

	okUnknown, unknownName := GetOpcodeName(255)
	assert.False(t, okUnknown)
	assert.Equal(t, "Unknown operation", unknownName)

	ioEv := &utils.StructEvent{
		Pid:         707,
		Comm:        "uring-worker",
		Opcode:      int(iouringsyscall.IORING_OP_OPENAT),
		Flags:       []string{"IOSQE_ASYNC"},
		ContainerID: "cid-uring",
		Pod:         "pod-uring",
	}
	ioFailure := &types.GenericRuleFailure{}
	NewIoUringAdapter().SetFailureMetadata(ioFailure, &events.EnrichedEvent{Event: ioEv}, nil)
	ioAlert := ioFailure.GetBaseRuntimeAlert()
	assert.Equal(t, int(iouringsyscall.IORING_OP_OPENAT), ioAlert.Arguments["opcode"])
	assert.Equal(t, "Open file (relative)", ioAlert.Arguments["operation"])
}
