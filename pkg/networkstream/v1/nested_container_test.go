package networkstream

import (
	"testing"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
)

// A nested container (ContainerWatcher.RegisterNestedContainer) is not given a network stream entity:
// its events are dropped without the missing-entity error, and a restart's
// old instance does not untrack the new one.
func TestContainerCallback_SkipsNestedContainer(t *testing.T) {
	c := &containercollection.Container{}
	c.Runtime.ContainerID = "nested-receiver-test"
	c.Runtime.ContainerPID = 4242
	c.K8s.Namespace = "ns"
	c.K8s.PodName = "pod"
	c.K8s.ContainerName = "step"
	utils.MarkNestedContainer(c, "parent")
	t.Cleanup(func() { utils.UnmarkNestedContainer(c) })

	r := &NetworkStream{}
	r.cfg.KubernetesMode = true
	assert.NotPanics(t, func() {
		r.ContainerCallback(containercollection.PubSubEvent{Type: containercollection.EventTypeAddContainer, Container: c})
	})
	assert.Empty(t, r.networkEventsStorage.Entities)
	_, _, ok := r.entityForEventLocked(c.Runtime.ContainerID)
	assert.False(t, ok, "a nested container's events get no entity")
	assert.Contains(t, r.nestedContainers, c.Runtime.ContainerID)

	// A restart: the new instance is added before the old one's remove.
	restarted := &containercollection.Container{}
	restarted.Runtime.ContainerID = c.Runtime.ContainerID
	restarted.Runtime.ContainerPID = 4343
	utils.MarkNestedContainer(restarted, "parent")
	t.Cleanup(func() { utils.UnmarkNestedContainer(restarted) })
	r.ContainerCallback(containercollection.PubSubEvent{Type: containercollection.EventTypeAddContainer, Container: restarted})
	r.ContainerCallback(containercollection.PubSubEvent{Type: containercollection.EventTypeRemoveContainer, Container: c})
	assert.Same(t, restarted, r.nestedContainers[c.Runtime.ContainerID], "the old instance's remove keeps the new one")

	r.ContainerCallback(containercollection.PubSubEvent{Type: containercollection.EventTypeRemoveContainer, Container: restarted})
	assert.Empty(t, r.nestedContainers)
	assert.Empty(t, r.networkEventsStorage.Entities)
}
