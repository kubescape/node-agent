package containerwatcher

import (
	"fmt"
	"maps"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	eventtypes "github.com/inspektor-gadget/inspektor-gadget/pkg/types"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/containerwatcher"
	"github.com/kubescape/node-agent/pkg/objectcache"
	"github.com/kubescape/node-agent/pkg/utils"
)

const nestedShortIDLength = 12

// RegisterNestedContainer implements containerwatcher.ContainerWatcher.
func (cw *ContainerWatcher) RegisterNestedContainer(nested containerwatcher.NestedContainer) error {
	if err := eventtypes.ValidateContainerID(nested.ContainerID); err != nil {
		return fmt.Errorf("nested container: %w", err)
	}
	if nested.ContainerID == nested.ParentContainerID {
		return fmt.Errorf("nested container %s: same ID as its parent", nested.ContainerID)
	}
	if nested.PID <= 1 {
		return fmt.Errorf("nested container %s: invalid PID %d", nested.ContainerID, nested.PID)
	}
	cw.nestedMu.Lock()
	defer cw.nestedMu.Unlock()
	parent := cw.containerCollection.GetContainer(nested.ParentContainerID)
	if parent == nil {
		return fmt.Errorf("nested container %s: parent container %s is not monitored", nested.ContainerID, nested.ParentContainerID)
	}
	if utils.IsHostContainer(parent) || utils.IsNestedContainer(parent) || !utils.HasKubernetesPodIdentity(parent) {
		return fmt.Errorf("nested container %s: parent container %s is not a pod container", nested.ContainerID, nested.ParentContainerID)
	}
	if existing := cw.containerCollection.GetContainer(nested.ContainerID); existing != nil {
		parentID, ok := utils.NestedContainerParent(existing)
		if !ok || parentID != nested.ParentContainerID {
			return fmt.Errorf("nested container %s: already monitored", nested.ContainerID)
		}
		if existing.Runtime.ContainerPID == nested.PID {
			// The same registration again. Restore the shared data if a
			// remove callback of a previous instance deleted it.
			if cw.objectCache.K8sObjectCache().GetSharedContainerData(nested.ContainerID) == nil {
				parentData := cw.objectCache.K8sObjectCache().GetSharedContainerData(nested.ParentContainerID)
				if parentData == nil {
					return fmt.Errorf("nested container %s: %w", nested.ContainerID, containerwatcher.ErrNestedParentNotReady)
				}
				cw.setNestedSharedData(existing, parentData)
			}
			return nil
		}
		// A restart keeps the ID. The termination watch of the collection is
		// keyed by ID and holds the old PID until it sees it exit; a new
		// instance added before that would be removed with the old one.
		return fmt.Errorf("nested container %s: %w", nested.ContainerID, containerwatcher.ErrNestedPreviousInstance)
	}
	if utils.NestedPreviousInstanceWatched(nested.ContainerID, nested.PID) {
		// A previous instance left the collection another way (a namespace
		// filter change) while its process ran: the termination watch may
		// still hold its PID and would remove the new instance with it.
		return fmt.Errorf("nested container %s: %w", nested.ContainerID, containerwatcher.ErrNestedPreviousInstance)
	}
	parentData := cw.objectCache.K8sObjectCache().GetSharedContainerData(nested.ParentContainerID)
	if parentData == nil {
		return fmt.Errorf("nested container %s: %w", nested.ContainerID, containerwatcher.ErrNestedParentNotReady)
	}

	name := nested.Name
	if name == "" {
		name = nested.ContainerID[:min(nestedShortIDLength, len(nested.ContainerID))]
	}
	container := &containercollection.Container{}
	container.Runtime.RuntimeName = parent.Runtime.RuntimeName
	container.Runtime.ContainerID = nested.ContainerID
	container.Runtime.ContainerName = name
	container.Runtime.ContainerPID = nested.PID
	container.Runtime.ContainerImageName = nested.ImageName
	container.K8s = parent.K8s
	container.K8s.PodLabels = maps.Clone(parent.K8s.PodLabels)
	// The tracers skip a pod container without a container name, and the
	// rule manager keys pod containers by it.
	container.K8s.ContainerName = name

	utils.PruneNestedContainers()
	// The marker comes first: receivers of the add event check it.
	utils.MarkNestedContainer(container, nested.ParentContainerID)
	cw.containerCollection.AddContainer(container)
	if cw.containerCollection.GetContainer(nested.ContainerID) != container {
		// An enricher dropped it (its process is gone).
		utils.UnmarkNestedContainer(container)
		return fmt.Errorf("nested container %s: not added to the container collection", nested.ContainerID)
	}
	// Shared data comes after the add: the remove callbacks of a previous
	// instance of the ID may still run, and they keep the data only once the
	// new instance is in the collection. Receivers of the add event wait for it.
	cw.setNestedSharedData(container, parentData)
	logger.L().Debug("ContainerWatcher - nested container registered",
		helpers.String("container ID", nested.ContainerID),
		helpers.String("parent container ID", nested.ParentContainerID),
		helpers.String("namespace", container.K8s.Namespace),
		helpers.String("podName", container.K8s.PodName),
		helpers.String("containerName", name))
	return nil
}

// setNestedSharedData sets the shared data of a nested container while it is
// the collection's instance of its ID.
func (cw *ContainerWatcher) setNestedSharedData(container *containercollection.Container, parentData *objectcache.WatchedContainerData) {
	cw.nestedDataMu.Lock()
	defer cw.nestedDataMu.Unlock()
	if cw.containerCollection.GetContainer(container.Runtime.ContainerID) != container {
		return
	}
	cw.objectCache.K8sObjectCache().SetSharedContainerData(container.Runtime.ContainerID, nestedWatchedContainerData(container.Runtime.ContainerID, parentData))
}

// nestedWatchedContainerData is the shared data of a nested container: the
// Kubernetes identity of its parent's, without the parent's image.
func nestedWatchedContainerData(containerID string, parent *objectcache.WatchedContainerData) *objectcache.WatchedContainerData {
	return &objectcache.WatchedContainerData{
		InstanceID:             parent.InstanceID,
		ParentResourceVersion:  parent.ParentResourceVersion,
		ContainerID:            containerID,
		PodName:                parent.PodName,
		PodUID:                 parent.PodUID,
		Namespace:              parent.Namespace,
		Wlid:                   parent.Wlid,
		WorkloadUID:            parent.WorkloadUID,
		WorkloadLabels:         maps.Clone(parent.WorkloadLabels),
		ContainerType:          parent.ContainerType,
		ContainerIndex:         parent.ContainerIndex,
		ContainerInfos:         parent.ContainerInfos,
		ParentWorkloadSelector: parent.ParentWorkloadSelector,
		LabelOverrides:         maps.Clone(parent.LabelOverrides),
	}
}
