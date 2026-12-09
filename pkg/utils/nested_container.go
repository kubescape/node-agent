package utils

import (
	"os"
	"path/filepath"
	"strconv"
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
// The marker is kept per container object, so an instance of a container that
// is registered again with the same ID (a restart) is a new entry, and both
// instances are known until the old one's grace period ends. It stays for a
// grace period after the container is removed, so receivers that handle the
// remove event after the container watcher still see the container as nested.

const nestedContainerRemovalGrace = 10 * time.Minute

// nestedTerminationWatchDrain is how long the container collection's
// termination watch may take to see a PID exit and drop the watch of its ID
// (it polls once a second).
const nestedTerminationWatchDrain = 2 * time.Second

type nestedContainerEntry struct {
	parentID  string
	removedAt time.Time
	// aliveAtRemoval: the instance left the collection while its process
	// ran, so the termination watch of its ID may still hold its PID.
	aliveAtRemoval bool
	// deadSince is when its process was first seen gone after that.
	deadSince time.Time
}

var (
	nestedContainersMu  sync.RWMutex
	nestedContainers    = map[*containercollection.Container]*nestedContainerEntry{}
	nestedContainersNow = time.Now
	nestedPIDAlive      = func(pid uint32) bool {
		_, err := os.Stat(filepath.Join("/proc", strconv.FormatUint(uint64(pid), 10)))
		return err == nil
	}
)

// MarkNestedContainer records container as a nested container running in the
// container parentID.
func MarkNestedContainer(container *containercollection.Container, parentID string) {
	if container == nil {
		return
	}
	nestedContainersMu.Lock()
	defer nestedContainersMu.Unlock()
	nestedContainers[container] = &nestedContainerEntry{parentID: parentID}
}

// UnmarkNestedContainer starts the removal grace period of a nested container.
func UnmarkNestedContainer(container *containercollection.Container) {
	if container == nil {
		return
	}
	nestedContainersMu.Lock()
	defer nestedContainersMu.Unlock()
	if e := nestedContainers[container]; e != nil && e.removedAt.IsZero() {
		e.removedAt = nestedContainersNow()
		e.aliveAtRemoval = container.Runtime.ContainerPID > 1 && nestedPIDAlive(container.Runtime.ContainerPID)
	}
}

// NestedContainerRemoved reports whether a nested container's remove event was
// handled by the container watcher (or the container is not known as nested):
// a receiver can drop state it kept for it.
func NestedContainerRemoved(container *containercollection.Container) bool {
	if container == nil {
		return true
	}
	nestedContainersMu.RLock()
	defer nestedContainersMu.RUnlock()
	e := nestedContainers[container]
	return e == nil || !e.removedAt.IsZero()
}

// NestedPreviousInstanceWatched reports whether a removed instance of the
// nested container containerID, with a PID other than pid, may still be held
// by the collection's termination watch: it left the collection while its
// process ran, and its process runs or exited less than the watch's drain
// time ago. A new instance added before then would be removed with it.
func NestedPreviousInstanceWatched(containerID string, pid uint32) bool {
	nestedContainersMu.Lock()
	defer nestedContainersMu.Unlock()
	now := nestedContainersNow()
	watched := false
	for c, e := range nestedContainers {
		old := c.Runtime.ContainerPID
		if e.removedAt.IsZero() || !e.aliveAtRemoval || c.Runtime.ContainerID != containerID || old == pid {
			continue
		}
		switch {
		case nestedPIDAlive(old):
			e.deadSince = time.Time{}
			watched = true
		case e.deadSince.IsZero():
			e.deadSince = now
			watched = true
		case now.Sub(e.deadSince) < nestedTerminationWatchDrain:
			watched = true
		}
	}
	return watched
}

// PruneNestedContainers forgets nested containers removed longer than the
// grace period ago.
func PruneNestedContainers() {
	nestedContainersMu.Lock()
	defer nestedContainersMu.Unlock()
	now := nestedContainersNow()
	for c, e := range nestedContainers {
		if !e.removedAt.IsZero() && now.Sub(e.removedAt) > nestedContainerRemovalGrace {
			delete(nestedContainers, c)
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
	e := nestedContainers[container]
	if e == nil {
		return "", false
	}
	return e.parentID, true
}
