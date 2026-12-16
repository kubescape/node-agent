package adapters

import (
	"path/filepath"
	"testing"

	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProcfsFailureSetter_SetFailureMetadata(t *testing.T) {
	setter := NewProcfsCreator()
	require.NotNil(t, setter)

	t.Run("ignores non-procfs event", func(t *testing.T) {
		failure := &types.GenericRuleFailure{}
		setter.SetFailureMetadata(failure, &events.EnrichedEvent{Event: &utils.StructEvent{Pid: 10}}, nil)
		assert.Equal(t, uint32(0), failure.GetBaseRuntimeAlert().InfectedPID)
	})

	t.Run("populates failure metadata for procfs event", func(t *testing.T) {
		uid := uint32(1000)
		gid := uint32(2000)
		ev := &events.ProcfsEvent{
			PID:         42,
			PPID:        1,
			Comm:        "sh",
			Path:        "/bin/sh",
			ContainerID: "cid-proc",
			StartTimeNs: 987654,
			Uid:         &uid,
			Gid:         &gid,
		}
		failure := &types.GenericRuleFailure{}
		setter.SetFailureMetadata(failure, &events.EnrichedEvent{Event: ev}, nil)

		alert := failure.GetBaseRuntimeAlert()
		assert.Equal(t, uint32(42), alert.InfectedPID)
		assert.Equal(t, uint32(1), alert.Arguments["ppid"])
		assert.Equal(t, uint64(987654), alert.Arguments["start_time_ns"])
		require.NotNil(t, alert.Identifiers)
		assert.Equal(t, "sh", alert.Identifiers.Process.Name)

		proc := failure.GetRuntimeProcessDetails()
		assert.Equal(t, "cid-proc", proc.ContainerID)
		assert.Equal(t, "sh", proc.ProcessTree.Comm)
		assert.Equal(t, uint32(42), proc.ProcessTree.PID)
		assert.Equal(t, uint32(1), proc.ProcessTree.PPID)
		assert.Equal(t, "/bin/sh", proc.ProcessTree.Path)
		assert.Equal(t, &uid, proc.ProcessTree.Uid)
		assert.Equal(t, &gid, proc.ProcessTree.Gid)

		assert.Equal(t, "Procfs event detected for process sh (PID: 42)", failure.GetRuleAlert().RuleDescription)
		assert.Equal(t, "", failure.GetRuntimeAlertK8sDetails().PodName)
	})
}

func TestPtraceAdapter_SetFailureMetadata(t *testing.T) {
	adapter := NewPtraceAdapter()
	require.NotNil(t, adapter)

	t.Run("ignores non-ptrace event", func(t *testing.T) {
		failure := &types.GenericRuleFailure{}
		adapter.SetFailureMetadata(failure, &events.EnrichedEvent{Event: &events.ProcfsEvent{PID: 10}}, nil)
		assert.Equal(t, uint32(0), failure.GetBaseRuntimeAlert().InfectedPID)
	})

	t.Run("populates failure metadata for ptrace event", func(t *testing.T) {
		ev := &utils.StructEvent{
			Pid:         55,
			Ppid:        12,
			Comm:        "gdb",
			ExePath:     "/usr/bin/gdb",
			Uid:         1000,
			Gid:         1000,
			ContainerID: "cid-ptrace",
			Pod:         "debug-pod",
			PodLabels:   map[string]string{"env": "dev"},
		}
		failure := &types.GenericRuleFailure{}
		adapter.SetFailureMetadata(failure, &events.EnrichedEvent{Event: ev}, nil)

		alert := failure.GetBaseRuntimeAlert()
		assert.Equal(t, uint32(55), alert.InfectedPID)
		require.NotNil(t, alert.Identifiers)
		assert.Equal(t, "gdb", alert.Identifiers.Process.Name)
		assert.Equal(t, filepath.Base("/usr/bin/gdb"), alert.Identifiers.File.Name)
		assert.Equal(t, filepath.Dir("/usr/bin/gdb"), alert.Identifiers.File.Directory)

		proc := failure.GetRuntimeProcessDetails()
		assert.Equal(t, "cid-ptrace", proc.ContainerID)
		assert.Equal(t, "gdb", proc.ProcessTree.Comm)
		assert.Equal(t, uint32(55), proc.ProcessTree.PID)
		assert.Equal(t, uint32(12), proc.ProcessTree.PPID)
		assert.Equal(t, "/usr/bin/gdb", proc.ProcessTree.Path)

		assert.Equal(t, ev, failure.GetTriggerEvent())
		k8s := failure.GetRuntimeAlertK8sDetails()
		assert.Equal(t, "debug-pod", k8s.PodName)
		assert.Equal(t, map[string]string{"env": "dev"}, k8s.PodLabels)
	})
}

func TestRandomXAdapter_SetFailureMetadata(t *testing.T) {
	adapter := NewRandomXAdapter()
	require.NotNil(t, adapter)

	t.Run("ignores non-enrich event", func(t *testing.T) {
		failure := &types.GenericRuleFailure{}
		adapter.SetFailureMetadata(failure, &events.EnrichedEvent{Event: &events.ProcfsEvent{PID: 10}}, nil)
		assert.Equal(t, uint32(0), failure.GetBaseRuntimeAlert().InfectedPID)
	})

	t.Run("populates failure metadata for randomx event", func(t *testing.T) {
		ev := &utils.StructEvent{
			Pid:         77,
			Ppid:        1,
			Comm:        "xmrig",
			Uid:         0,
			Gid:         0,
			ContainerID: "cid-rx",
			Pod:         "miner-pod",
			PodLabels:   map[string]string{"app": "worker"},
		}
		failure := &types.GenericRuleFailure{}
		adapter.SetFailureMetadata(failure, &events.EnrichedEvent{Event: ev}, nil)

		alert := failure.GetBaseRuntimeAlert()
		assert.Equal(t, uint32(77), alert.InfectedPID)
		assert.Equal(t, uint32(1), alert.Arguments["ppid"])
		require.NotNil(t, alert.Identifiers)
		assert.Equal(t, "xmrig", alert.Identifiers.Process.Name)

		proc := failure.GetRuntimeProcessDetails()
		assert.Equal(t, "cid-rx", proc.ContainerID)
		assert.Equal(t, "xmrig", proc.ProcessTree.Comm)
		assert.Equal(t, uint32(77), proc.ProcessTree.PID)

		assert.Equal(t, ev, failure.GetTriggerEvent())
		k8s := failure.GetRuntimeAlertK8sDetails()
		assert.Equal(t, "miner-pod", k8s.PodName)
		assert.Equal(t, map[string]string{"app": "worker"}, k8s.PodLabels)
	})
}
