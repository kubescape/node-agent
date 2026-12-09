package rulemanager

import (
	"context"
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

	for _, c := range []*containercollection.Container{pod, nested} {
		rm.ContainerCallback(containercollection.PubSubEvent{Type: containercollection.EventTypeAddContainer, Container: c})
	}
	require.Equal(t, 2, rm.trackedContainers.Cardinality())
	_, ok := rm.mntnsRegistry.Lookup(nested.Mntns)
	require.True(t, ok, "the nested container's mount namespace is registered")

	podDone, ok := rm.trackedContainerDone.Load("ns/pod/daemon")
	require.True(t, ok)
	nestedDone, ok := rm.trackedContainerDone.Load("nested:nested-container")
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
