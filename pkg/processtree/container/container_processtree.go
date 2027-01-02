package containerprocesstree

import (
	"fmt"
	"sort"
	"sync"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/goradd/maps"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection/containertypes"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/prometheus/procfs"
)

// nsPerTick converts /proc/<pid>/stat field 22 (clock ticks since boot) to
// boot-relative nanoseconds. USER_HZ is 100, so this is exact: 1e9 / 100.
// The procfs feeder and creator define the same constant for their procfs
// reads; each is unexported in its package and all three must stay in agreement.
const nsPerTick = uint64(10_000_000)

type containerProcessTreeImpl struct {
	containerIdToShimPid         map[string]uint32
	containerIdToShimStartTimeNs map[string]uint64
	containerIdToInitPid         map[string]uint32
	containerIdToInitStartTimeNs map[string]uint64
	mutex                        sync.RWMutex
}

func NewContainerProcessTree() ContainerProcessTree {
	return &containerProcessTreeImpl{
		containerIdToShimPid:         make(map[string]uint32),
		containerIdToShimStartTimeNs: make(map[string]uint64),
		containerIdToInitPid:         make(map[string]uint32),
		containerIdToInitStartTimeNs: make(map[string]uint64),
	}
}

func (c *containerProcessTreeImpl) ContainerCallback(notif containercollection.PubSubEvent) {
	containerID := notif.Container.Runtime.BasicRuntimeMetadata.ContainerID

	switch notif.Type {
	case containercollection.EventTypeAddContainer:
		// Check if container already exists before adding
		c.mutex.RLock()
		_, exists := c.containerIdToShimPid[containerID]
		c.mutex.RUnlock()

		if exists {
			logger.L().Debug("Container already exists in process tree", helpers.String("containerID", containerID))
			return
		}

		containerPID := notif.Container.ContainerPid()
		if process, initStartTimeNs, err := c.getProcessFromProc(int(containerPID)); err == nil {
			shimPID := process.PPID
			shimStartTimeNs := uint64(0)
			if _, startTimeNs, shimErr := c.getProcessFromProc(int(shimPID)); shimErr == nil {
				shimStartTimeNs = startTimeNs
			}
			c.mutex.Lock()
			c.containerIdToShimPid[containerID] = shimPID
			c.containerIdToShimStartTimeNs[containerID] = shimStartTimeNs
			c.containerIdToInitPid[containerID] = containerPID
			c.containerIdToInitStartTimeNs[containerID] = initStartTimeNs
			c.mutex.Unlock()
			logger.L().Info("ContainerProcessTree.ContainerCallback - added container", helpers.String("containerID", containerID), helpers.Interface("shimPID", shimPID), helpers.Interface("initPID", containerPID))
		} else {
			logger.L().Warning("ContainerProcessTree.ContainerCallback - failed to get container process info",
				helpers.String("containerID", containerID),
				helpers.Error(err))
		}
	case containercollection.EventTypeRemoveContainer:
		c.mutex.Lock()
		delete(c.containerIdToShimPid, containerID)
		delete(c.containerIdToShimStartTimeNs, containerID)
		delete(c.containerIdToInitPid, containerID)
		delete(c.containerIdToInitStartTimeNs, containerID)
		c.mutex.Unlock()
		logger.L().Info("ContainerProcessTree.ContainerCallback - removed container", helpers.String("containerID", containerID))
	}
}

func (c *containerProcessTreeImpl) GetPidBranch(containerID string, targetPID uint32, fullTree *maps.SafeMap[uint32, *armotypes.Process]) (armotypes.Process, error) {
	c.mutex.RLock()
	shimPID, ok := c.containerIdToShimPid[containerID]
	c.mutex.RUnlock()

	if !ok {
		return armotypes.Process{}, fmt.Errorf("container %s not found", containerID)
	}

	// The host pseudo-container has no shim: PID 1's parent is PID 0,
	// which is not a process-tree node. Validate ancestry against PID 1,
	// but keep PID 0 as the exclusive boundary so the branch includes init.
	rootPID, rootKind := shimPID, "shim"
	if utils.IsHost(containerID) {
		rootPID, rootKind = 1, "host init"
		shimPID = 0
	}
	rootNode, ok := fullTree.Load(rootPID)
	if !ok {
		return armotypes.Process{}, fmt.Errorf("%s process %d not found in process tree", rootKind, rootPID)
	}

	// Find the target process node
	targetNode, ok := fullTree.Load(targetPID)
	if !ok {
		return armotypes.Process{}, fmt.Errorf("target process %d not found in process tree", targetPID)
	}

	// Check if the target PID is within the container or host root's subtree.
	if !c.isProcessInSubtree(targetNode, rootNode, fullTree) {
		return armotypes.Process{}, fmt.Errorf("target process %d is not within container %s subtree", targetPID, containerID)
	}

	// Build the branch from target PID up to (but not including) shim
	branch := c.buildBranchToShim(targetNode, shimPID, fullTree)
	if branch == nil {
		return armotypes.Process{}, fmt.Errorf("failed to build branch for target %d", targetPID)
	}

	return *branch, nil
}

func (c *containerProcessTreeImpl) GetShimPIDForProcess(pid uint32, fullTree *maps.SafeMap[uint32, *armotypes.Process]) (uint32, bool) {
	c.mutex.RLock()
	shimPIDs := make([]uint32, 0, len(c.containerIdToShimPid))
	for _, shimPID := range c.containerIdToShimPid {
		shimPIDs = append(shimPIDs, shimPID)
	}
	c.mutex.RUnlock()

	for _, shimPID := range shimPIDs {
		shimNode, ok := fullTree.Load(shimPID)
		if !ok {
			continue
		}

		targetNode, ok := fullTree.Load(pid)
		if !ok {
			continue
		}

		if c.isProcessInSubtree(targetNode, shimNode, fullTree) {
			return shimPID, true
		}
	}
	return 0, false
}

func (c *containerProcessTreeImpl) GetContainerIDForPid(pid uint32, fullTree *maps.SafeMap[uint32, *armotypes.Process], processStartTimeNs func(uint32) uint64) string {
	targetNode, ok := fullTree.Load(pid)
	if !ok {
		return ""
	}

	type containerOwner struct {
		id              string
		shimPID         uint32
		shimStartTimeNs uint64
		initPID         uint32
		initStartTimeNs uint64
	}

	c.mutex.RLock()
	owners := make([]containerOwner, 0, len(c.containerIdToShimPid))
	for containerID, shimPID := range c.containerIdToShimPid {
		owners = append(owners, containerOwner{
			id:              containerID,
			shimPID:         shimPID,
			shimStartTimeNs: c.containerIdToShimStartTimeNs[containerID],
			initPID:         c.containerIdToInitPid[containerID],
			initStartTimeNs: c.containerIdToInitStartTimeNs[containerID],
		})
	}
	c.mutex.RUnlock()

	// A shim can host more than one container. Resolve against each container's
	// init subtree first, in a stable order, and use the shared shim only as a
	// fallback for processes not below any known init.
	sort.Slice(owners, func(i, j int) bool { return owners[i].id < owners[j].id })

	var hostID string
	for _, owner := range owners {
		if utils.IsHost(owner.id) {
			hostID = owner.id
			continue
		}
		if owner.initPID == 0 || owner.initStartTimeNs == 0 || processStartTimeNs == nil {
			continue
		}
		if processStartTimeNs(owner.initPID) != owner.initStartTimeNs {
			continue
		}
		initNode, ok := fullTree.Load(owner.initPID)
		if !ok {
			continue
		}
		if c.isProcessInSubtree(targetNode, initNode, fullTree) {
			return owner.id
		}
	}

	var shimOwner string
	matchingShimOwners := 0
	for _, owner := range owners {
		if utils.IsHost(owner.id) {
			continue
		}
		if owner.shimStartTimeNs != 0 && processStartTimeNs != nil {
			if known := processStartTimeNs(owner.shimPID); known != 0 && known != owner.shimStartTimeNs {
				continue
			}
		}
		shimNode, ok := fullTree.Load(owner.shimPID)
		if !ok {
			continue
		}
		if c.isProcessInSubtree(targetNode, shimNode, fullTree) {
			shimOwner = owner.id
			matchingShimOwners++
		}
	}
	if matchingShimOwners == 1 {
		return shimOwner
	}
	if matchingShimOwners > 1 {
		return ""
	}

	if hostID != "" {
		if hostRoot, ok := fullTree.Load(1); ok && c.isProcessInSubtree(targetNode, hostRoot, fullTree) {
			return hostID
		}
	}
	return ""
}

func (c *containerProcessTreeImpl) GetPidByContainerID(containerID string) (uint32, error) {
	c.mutex.RLock()
	shimPID, ok := c.containerIdToShimPid[containerID]
	c.mutex.RUnlock()

	if !ok {
		return 0, fmt.Errorf("container %s not found", containerID)
	}

	return shimPID, nil
}

func (c *containerProcessTreeImpl) IsProcessUnderAnyContainerSubtree(pid uint32, fullTree *maps.SafeMap[uint32, *armotypes.Process]) bool {
	c.mutex.RLock()
	containerIDs := make([]string, 0, len(c.containerIdToShimPid))
	for containerID := range c.containerIdToShimPid {
		containerIDs = append(containerIDs, containerID)
	}
	c.mutex.RUnlock()

	for _, containerID := range containerIDs {
		if c.IsProcessUnderContainer(pid, containerID, fullTree) {
			return true
		}
	}
	return false
}

func (c *containerProcessTreeImpl) IsProcessUnderContainer(pid uint32, containerID string, fullTree *maps.SafeMap[uint32, *armotypes.Process]) bool {
	c.mutex.RLock()
	shimPID, ok := c.containerIdToShimPid[containerID]
	c.mutex.RUnlock()

	if !ok {
		return false
	}

	shimNode, ok := fullTree.Load(shimPID)
	if !ok {
		return false
	}

	targetNode, ok := fullTree.Load(pid)
	if !ok {
		return false
	}

	if c.isProcessInSubtree(targetNode, shimNode, fullTree) {
		return true
	}

	return false
}

func (c *containerProcessTreeImpl) isProcessInSubtree(targetNode, rootNode *armotypes.Process, fullTree *maps.SafeMap[uint32, *armotypes.Process]) bool {
	if targetNode == nil || rootNode == nil {
		return false
	}

	if targetNode.PID == rootNode.PID {
		return true
	}

	current := targetNode
	for current.PPID != 0 {
		if current.PPID == rootNode.PID {
			return true
		}
		parent, ok := fullTree.Load(current.PPID)
		if !ok {
			break
		}
		current = parent
	}

	return false
}

// buildBranchToShim builds a process tree branch from targetNode up to (but not including) shimPID
// This creates a new process tree containing only the nodes along the path from target to shim
// A zero shimPID includes the host init node, whose PPID is zero.
func (c *containerProcessTreeImpl) buildBranchToShim(targetNode *armotypes.Process, shimPID uint32, fullTree *maps.SafeMap[uint32, *armotypes.Process]) *armotypes.Process {
	if targetNode == nil {
		return nil
	}

	pathNodes := make([]*armotypes.Process, 0, 8)
	current := targetNode
	for {
		pathNodes = append(pathNodes, current)
		if current.PPID == 0 {
			break
		}

		parent, ok := fullTree.Load(current.PPID)
		if !ok {
			break
		}

		if parent.PID == shimPID {
			break
		}

		current = parent
	}

	if len(pathNodes) == 0 {
		return nil
	}

	// Create a map to store the branch nodes
	branchNodes := make(map[uint32]*armotypes.Process, len(pathNodes))

	for _, node := range pathNodes {
		branchNodes[node.PID] = &armotypes.Process{
			PID:         node.PID,
			PPID:        node.PPID,
			Comm:        node.Comm,
			Pcomm:       node.Pcomm,
			Cmdline:     node.Cmdline,
			Uid:         node.Uid,
			Gid:         node.Gid,
			Cwd:         node.Cwd,
			Path:        node.Path,
			StartTime:   node.StartTime,
			ChildrenMap: make(map[armotypes.CommPID]*armotypes.Process),
		}
	}

	for _, node := range pathNodes {
		branchNode := branchNodes[node.PID]
		if branchNode.PPID != 0 && branchNode.PPID != shimPID {
			if parentBranch, exists := branchNodes[branchNode.PPID]; exists {
				key := armotypes.CommPID{Comm: branchNode.Comm, PID: branchNode.PID}
				parentBranch.ChildrenMap[key] = branchNode
			}
		}
	}

	for _, node := range pathNodes {
		if node.PPID == shimPID {
			return branchNodes[node.PID]
		}
	}

	return branchNodes[shimPID]
}

// getProcessFromProc retrieves process information from the /proc filesystem
// for a given PID. This is a simplified version of the process manager's implementation.
func (c *containerProcessTreeImpl) getProcessFromProc(pid int) (*armotypes.Process, uint64, error) {
	proc, err := procfs.NewProc(pid)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to get process info: %v", err)
	}

	stat, err := proc.Stat()
	if err != nil {
		return nil, 0, fmt.Errorf("failed to get process stat: %v", err)
	}

	return &armotypes.Process{
		PID:  uint32(pid),
		PPID: uint32(stat.PPID),
		Comm: stat.Comm,
	}, stat.Starttime * nsPerTick, nil
}
