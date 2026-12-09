package networkstream

import (
	"testing"

	"github.com/armosec/armoapi-go/armotypes"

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

// The remove of a short-lived nested container may be handled before its add:
// the entry the late add leaves is dropped at the next snapshot once the
// container watcher handled the remove.
func TestNestedContainerAddAfterRemoveIsPruned(t *testing.T) {
	c := &containercollection.Container{}
	c.Runtime.ContainerID = "nested-late-add"
	c.Runtime.ContainerPID = 4444
	utils.MarkNestedContainer(c, "parent")

	r := &NetworkStream{}
	r.networkEventsStorage.Entities = map[string]armotypes.NetworkStreamEntity{}
	r.ContainerCallback(containercollection.PubSubEvent{Type: containercollection.EventTypeRemoveContainer, Container: c})
	r.ContainerCallback(containercollection.PubSubEvent{Type: containercollection.EventTypeAddContainer, Container: c})
	r.snapshotAndClear()
	assert.Contains(t, r.nestedContainers, c.Runtime.ContainerID, "kept while the container is monitored")

	utils.UnmarkNestedContainer(c) // the container watcher's remove
	r.snapshotAndClear()
	assert.NotContains(t, r.nestedContainers, c.Runtime.ContainerID)
}
