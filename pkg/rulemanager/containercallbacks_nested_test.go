package rulemanager

import (
	"context"
	"fmt"
	"os"
	"testing"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/node-agent/pkg/contextdetection"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A nested container carries its parent pod's identity and may have the same
// container name as a container of the pod: its registration must not merge
// with the pod container's, and its removal must not stop the pod container's.
func TestContainerCallback_NestedContainerIsIndependentOfPodContainer(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	rm := newTestRuleManager(ctx)
	rm.objectCache = &sharedDataProbe{}
	rm.mntnsRegistry = contextdetection.NewMntnsRegistry()
	// Bound up front: the monitors of both containers bind the pod at once.
	rm.podToWorkload.Set("ns/pod", &podWorkloadBinding{wlid: "wlid://cluster-test/namespace-ns/pod-pod"})

	pod := &containercollection.Container{Mntns: 201}
	pod.Runtime.ContainerID = "pod-container"
	nested := &containercollection.Container{Mntns: 202}
	nested.Runtime.ContainerID = "nested-container"
	for _, c := range []*containercollection.Container{pod, nested} {
		c.Runtime.ContainerPID = uint32(os.Getpid())
		c.K8s.Namespace = "ns"
		c.K8s.PodName = "pod"
		c.K8s.ContainerName = "daemon"
	}
	utils.MarkNestedContainer(nested, pod.Runtime.ContainerID)
	t.Cleanup(func() { utils.UnmarkNestedContainer(nested) })

	rm.ContainerCallback(containercollection.PubSubEvent{Type: containercollection.EventTypeAddContainer, Container: pod})
	rm.ContainerCallback(containercollection.PubSubEvent{Type: containercollection.EventTypeAddContainer, Container: nested})
	require.Equal(t, 2, rm.trackedContainers.Cardinality())
	_, ok := rm.mntnsRegistry.Lookup(nested.Mntns)
	require.True(t, ok, "the nested container's mount namespace is registered")

	podDone, ok := rm.trackedContainerDone.Load("ns/pod/daemon")
	require.True(t, ok)
	nestedDone, ok := rm.trackedContainerDone.Load(fmt.Sprintf("nested:nested-container:%d", os.Getpid()))
	require.True(t, ok)

	// The marker may be gone by the time the rule manager handles the removal.
	utils.UnmarkNestedContainer(nested)
	rm.ContainerCallback(containercollection.PubSubEvent{Type: containercollection.EventTypeRemoveContainer, Container: nested})
	select {
	case <-nestedDone:
	default:
		t.Fatal("removed nested registration still running")
	}
	select {
	case <-podDone:
		t.Fatal("the pod container's registration was stopped")
	default:
	}
	assert.True(t, rm.trackedContainers.Contains("ns/pod/daemon"))
	_, ok = rm.mntnsRegistry.Lookup(pod.Mntns)
	assert.True(t, ok)
}

// A restarted nested container keeps its ID: the old instance's removal must
// not stop the new instance's monitor, nor drop its PIDs.
func TestContainerCallback_RestartedNestedContainer(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	rm := newTestRuleManager(ctx)
	rm.objectCache = &sharedDataProbe{}
	rm.mntnsRegistry = contextdetection.NewMntnsRegistry()
	// Bound up front: the monitors of both containers bind the pod at once.
	rm.podToWorkload.Set("ns/pod", &podWorkloadBinding{wlid: "wlid://cluster-test/namespace-ns/pod-pod"})

	old := &containercollection.Container{Mntns: 301}
	restarted := &containercollection.Container{Mntns: 302}
	for i, c := range []*containercollection.Container{old, restarted} {
		c.Runtime.ContainerID = "nested-container"
		c.Runtime.ContainerPID = uint32([]int{os.Getpid(), os.Getppid()}[i])
		c.K8s.Namespace, c.K8s.PodName, c.K8s.ContainerName = "ns", "pod", "job"
		utils.MarkNestedContainer(c, "pod-container")
	}
	t.Cleanup(func() { utils.UnmarkNestedContainer(old); utils.UnmarkNestedContainer(restarted) })

	rm.ContainerCallback(containercollection.PubSubEvent{Type: containercollection.EventTypeAddContainer, Container: old})
	rm.ContainerCallback(containercollection.PubSubEvent{Type: containercollection.EventTypeAddContainer, Container: restarted})
	require.Equal(t, 2, rm.trackedContainers.Cardinality())
	newDone, ok := rm.trackedContainerDone.Load(fmt.Sprintf("nested:nested-container:%d", os.Getppid()))
	require.True(t, ok)

	rm.ContainerCallback(containercollection.PubSubEvent{Type: containercollection.EventTypeRemoveContainer, Container: old})
	select {
	case <-newDone:
		t.Fatal("the new instance's monitor was stopped")
	default:
	}
	pid, ok := rm.containerIdToPid.Load("nested-container")
	require.True(t, ok)
	assert.Equal(t, uint32(os.Getppid()), pid)
}
