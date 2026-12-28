package processtree

import (
	"fmt"
	"sync"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/kubescape/node-agent/pkg/config"
	containerprocesstree "github.com/kubescape/node-agent/pkg/processtree/container"
	"github.com/kubescape/node-agent/pkg/processtree/conversion"
	processtreecreator "github.com/kubescape/node-agent/pkg/processtree/creator"
	"github.com/kubescape/node-agent/pkg/utils"
)

type treeCacheKey struct {
	containerID string
	pid         uint32
	startTimeNs uint64
}

// ProcessTreeManagerImpl implements the ProcessTreeManager interface
type ProcessTreeManagerImpl struct {
	creator                   processtreecreator.ProcessTreeCreator
	containerTree             containerprocesstree.ContainerProcessTree
	containerProcessTreeCache *expirable.LRU[treeCacheKey, armotypes.Process] // (containerID, pid, startTimeNs) -> cached result
	mutex                     sync.RWMutex
	config                    config.Config
}

// NewProcessTreeManager creates a new process tree manager
func NewProcessTreeManager(
	creator processtreecreator.ProcessTreeCreator,
	containerTree containerprocesstree.ContainerProcessTree,
	config config.Config,
) ProcessTreeManager {

	containerProcessTreeCache := expirable.NewLRU[treeCacheKey, armotypes.Process](10000, nil, 1*time.Minute)

	ptm := &ProcessTreeManagerImpl{
		creator:                   creator,
		containerTree:             containerTree,
		containerProcessTreeCache: containerProcessTreeCache,
		config:                    config,
	}

	return ptm
}

// Start initializes the process tree manager and starts background tasks
func (ptm *ProcessTreeManagerImpl) Start() {
	ptm.creator.Start()
}

// Stop shuts down the process tree manager and stops background tasks
func (ptm *ProcessTreeManagerImpl) Stop() {
	ptm.creator.Stop()
}

func (ptm *ProcessTreeManagerImpl) ReportEvent(eventType utils.EventType, event utils.K8sEvent) error {
	// A thread starting or ending is not a process event: see IsThreadEvent.
	if conversion.IsThreadEvent(eventType, event) {
		return nil
	}

	var processEvent conversion.ProcessEvent
	processEvent, err := conversion.ConvertEvent(eventType, event)
	if err != nil {
		return fmt.Errorf("failed to convert event: %v", err)
	}

	ptm.mutex.Lock()
	defer ptm.mutex.Unlock()
	ptm.creator.FeedEvent(processEvent)

	return nil
}

func (ptm *ProcessTreeManagerImpl) GetContainerProcessTree(containerID string, pid uint32, useCache bool) (armotypes.Process, error) {
	if containerID == "" {
		return armotypes.Process{}, nil
	}

	var cacheKey treeCacheKey
	var cacheable, cacheHit bool
	var containerSubtree armotypes.Process
	var subtreeErr error
	func() {
		ptm.mutex.RLock()
		defer ptm.mutex.RUnlock()

		// The PID alone is reused. Include the process start time learned while
		// the process was alive, and bypass the cache when it is unknown: an
		// unknown value must never match a previous incarnation.
		if startTimeNs := ptm.creator.GetProcessBootTimeNs(pid); startTimeNs != 0 {
			cacheKey = treeCacheKey{containerID: containerID, pid: pid, startTimeNs: startTimeNs}
			cacheable = true
			if useCache {
				if cached, exists := ptm.containerProcessTreeCache.Get(cacheKey); exists {
					containerSubtree = cached
					cacheHit = true
					return
				}
			}
		}

		containerSubtree, subtreeErr = ptm.creator.GetPidBranch(ptm.containerTree, containerID, pid)
	}()

	if subtreeErr != nil {
		if cacheable {
			ptm.containerProcessTreeCache.Remove(cacheKey)
		}
		return armotypes.Process{}, &GetContainerSubtreeError{Err: subtreeErr}
	}

	if cacheable && !cacheHit {
		ptm.containerProcessTreeCache.Add(cacheKey, containerSubtree)
	}

	return containerSubtree, nil
}

func (ptm *ProcessTreeManagerImpl) GetProcessBootTimeNs(pid uint32) uint64 {
	ptm.mutex.RLock()
	defer ptm.mutex.RUnlock()
	return ptm.creator.GetProcessBootTimeNs(pid)
}

func (ptm *ProcessTreeManagerImpl) GetPidList() []uint32 {
	ptm.mutex.RLock()
	defer ptm.mutex.RUnlock()
	return ptm.creator.GetProcessMap().Keys()
}

func (ptm *ProcessTreeManagerImpl) GetContainerIDForPid(pid uint32) string {
	ptm.mutex.RLock()
	defer ptm.mutex.RUnlock()
	return ptm.containerTree.GetContainerIDForPid(pid, ptm.creator.GetProcessMap())
}
