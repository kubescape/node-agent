package utils

import (
	"sync"
	"time"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
)

// A nested container is a container that a container runtime running inside a
// monitored container started (for example a Docker daemon in a pod's
// container). It is not known to the node's container runtime or to the
// Kubernetes API: it is registered with ContainerWatcher.RegisterNestedContainer,
// carries the Kubernetes identity of the pod container it runs in, and
// receivers that learn or scan per container (profiles, SBOM, malware, network
// streams) skip it.
//
// The marker is kept per container object, so a container that is registered
// again with the same ID is a new entry. It stays for a grace period after the
// container is removed, so receivers that handle the remove event after the
// container watcher still see the container as nested.

const nestedContainerRemovalGrace = 10 * time.Minute

type nestedContainerEntry struct {
	container *containercollection.Container
	parentID  string
	removedAt time.Time
}

var (
	nestedContainersMu  sync.RWMutex
	nestedContainers    = map[string]*nestedContainerEntry{}
	nestedContainersNow = time.Now
)

// MarkNestedContainer records container as a nested container running in the
// container parentID.
func MarkNestedContainer(container *containercollection.Container, parentID string) {
	if container == nil {
		return
	}
	nestedContainersMu.Lock()
	defer nestedContainersMu.Unlock()
	nestedContainers[container.Runtime.ContainerID] = &nestedContainerEntry{container: container, parentID: parentID}
}

// UnmarkNestedContainer starts the removal grace period of a nested container.
func UnmarkNestedContainer(container *containercollection.Container) {
	if container == nil {
		return
	}
	nestedContainersMu.Lock()
	defer nestedContainersMu.Unlock()
	if e := nestedContainers[container.Runtime.ContainerID]; e != nil && e.container == container && e.removedAt.IsZero() {
		e.removedAt = nestedContainersNow()
	}
}

// PruneNestedContainers forgets nested containers removed longer than the
// grace period ago.
func PruneNestedContainers() {
	nestedContainersMu.Lock()
	defer nestedContainersMu.Unlock()
	now := nestedContainersNow()
	for id, e := range nestedContainers {
		if !e.removedAt.IsZero() && now.Sub(e.removedAt) > nestedContainerRemovalGrace {
			delete(nestedContainers, id)
		}
	}
}

// IsNestedContainer reports whether container was registered as a nested
// container.
func IsNestedContainer(container *containercollection.Container) bool {
	_, ok := NestedContainerParent(container)
	return ok
}

// NestedContainerParent returns the ID of the container a nested container
// runs in.
func NestedContainerParent(container *containercollection.Container) (string, bool) {
	if container == nil {
		return "", false
	}
	nestedContainersMu.RLock()
	defer nestedContainersMu.RUnlock()
	e := nestedContainers[container.Runtime.ContainerID]
	if e == nil || e.container != container {
		return "", false
	}
	return e.parentID, true
}
