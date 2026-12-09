package utils

import (
	"testing"
	"time"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/stretchr/testify/assert"
)

func nestedTestContainer(id string) *containercollection.Container {
	c := &containercollection.Container{}
	c.Runtime.ContainerID = id
	return c
}

func TestNestedContainerMarker(t *testing.T) {
	t.Cleanup(resetNestedContainers)

	nested := nestedTestContainer("nested-1")
	assert.False(t, IsNestedContainer(nested))
	assert.False(t, IsNestedContainer(nil))

	MarkNestedContainer(nested, "parent-1")
	assert.True(t, IsNestedContainer(nested))
	parent, ok := NestedContainerParent(nested)
	assert.True(t, ok)
	assert.Equal(t, "parent-1", parent)

	// Another container object with the same ID is not the registered one.
	assert.False(t, IsNestedContainer(nestedTestContainer("nested-1")))
	_, ok = NestedContainerParent(nestedTestContainer("nested-1"))
	assert.False(t, ok)
}

func TestNestedContainerMarkerSurvivesRemovalForGracePeriod(t *testing.T) {
	t.Cleanup(resetNestedContainers)
	now := time.Unix(1000, 0)
	nestedContainersNow = func() time.Time { return now }

	nested := nestedTestContainer("nested-1")
	MarkNestedContainer(nested, "parent-1")
	UnmarkNestedContainer(nested)
	// Receivers that handle the remove event after the watcher still see it.
	assert.True(t, IsNestedContainer(nested))

	now = now.Add(nestedContainerRemovalGrace + time.Second)
	PruneNestedContainers()
	assert.False(t, IsNestedContainer(nested))
}

func TestNestedContainerUnmarkIgnoresOtherObject(t *testing.T) {
	t.Cleanup(resetNestedContainers)
	now := time.Unix(1000, 0)
	nestedContainersNow = func() time.Time { return now }

	nested := nestedTestContainer("nested-1")
	MarkNestedContainer(nested, "parent-1")
	UnmarkNestedContainer(nestedTestContainer("nested-1"))
	now = now.Add(nestedContainerRemovalGrace + time.Second)
	PruneNestedContainers()
	assert.True(t, IsNestedContainer(nested))
}

// resetNestedContainers is for tests.
func resetNestedContainers() {
	nestedContainersMu.Lock()
	defer nestedContainersMu.Unlock()
	nestedContainers = map[*containercollection.Container]*nestedContainerEntry{}
	nestedContainersNow = time.Now
}

func TestNestedContainerRestartKeepsBothInstances(t *testing.T) {
	t.Cleanup(resetNestedContainers)
	old := nestedTestContainer("nested-1")
	MarkNestedContainer(old, "parent-1")
	UnmarkNestedContainer(old)
	restarted := nestedTestContainer("nested-1")
	MarkNestedContainer(restarted, "parent-1")
	// The old instance's remove event may still be in flight.
	assert.True(t, IsNestedContainer(old))
	assert.True(t, IsNestedContainer(restarted))
}
