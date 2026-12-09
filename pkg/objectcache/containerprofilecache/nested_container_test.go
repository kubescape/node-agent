package containerprofilecache

import (
	"testing"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
)

// A nested container (ContainerWatcher.RegisterNestedContainer) is not given a profile:
// its events return before any state of the receiver is touched (a zero-value
// receiver would panic otherwise).
func TestContainerCallback_SkipsNestedContainer(t *testing.T) {
	c := &containercollection.Container{}
	c.Runtime.ContainerID = "nested-receiver-test"
	c.Runtime.ContainerPID = 4242
	c.K8s.Namespace = "ns"
	c.K8s.PodName = "pod"
	c.K8s.ContainerName = "step"
	utils.MarkNestedContainer(c, "parent")
	t.Cleanup(func() { utils.UnmarkNestedContainer(c) })

	r := &ContainerProfileCacheImpl{}
	for _, typ := range []containercollection.EventType{containercollection.EventTypeAddContainer, containercollection.EventTypeRemoveContainer} {
		assert.NotPanics(t, func() { r.ContainerCallback(containercollection.PubSubEvent{Type: typ, Container: c}) })
	}
}
