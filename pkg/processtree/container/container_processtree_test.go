package containerprocesstree

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/goradd/maps"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	eventtypes "github.com/inspektor-gadget/inspektor-gadget/pkg/types"
	"github.com/prometheus/procfs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Helper function to create a SafeMap from regular map data
func createSafeMapFromData(data map[uint32]*armotypes.Process) *maps.SafeMap[uint32, *armotypes.Process] {
	safeMap := &maps.SafeMap[uint32, *armotypes.Process]{}
	for pid, proc := range data {
		safeMap.Set(pid, proc)
	}
	return safeMap
}

func TestNewContainerProcessTree(t *testing.T) {
	cpt := NewContainerProcessTree()
	assert.NotNil(t, cpt)

	// Test that it implements the interface
	var _ ContainerProcessTree = cpt
}

func TestContainerProcessTreeImpl_GetPidBranch_Host(t *testing.T) {
	for _, targetPID := range []uint32{1, 100, 101} {
		t.Run(fmt.Sprint(targetPID), func(t *testing.T) {
			cpt := NewContainerProcessTree().(*containerProcessTreeImpl)
			cpt.containerIdToShimPid[armotypes.HostContainerID] = 0
			fullTree := createSafeMapFromData(map[uint32]*armotypes.Process{
				1:   {PID: 1, Comm: "systemd", Path: "/usr/lib/systemd/systemd"},
				100: {PID: 100, PPID: 1, Comm: "sh", Path: "/usr/bin/sh"},
				101: {PID: 101, PPID: 100, Comm: "ps", Path: "/usr/bin/ps", Cmdline: "ps aux"},
				102: {PID: 102, PPID: 100, Comm: "sibling"},
			})

			branch, err := cpt.GetPidBranch(armotypes.HostContainerID, targetPID, fullTree)
			require.NoError(t, err)
			require.Equal(t, uint32(1), branch.PID)
			current := &branch
			for current.PID != targetPID {
				require.Len(t, current.ChildrenMap, 1, "only target ancestry belongs in the branch")
				for _, child := range current.ChildrenMap {
					current = child
				}
			}
			require.Empty(t, current.ChildrenMap)
			cached, ok := fullTree.Load(targetPID)
			require.True(t, ok)
			assert.Equal(t, cached.Path, current.Path)
			assert.Equal(t, cached.Cmdline, current.Cmdline)
			current.Path = "changed-copy"
			assert.NotEqual(t, current.Path, cached.Path, "branch must not mutate cached nodes")
		})
	}
}

func TestContainerProcessTreeImpl_GetPidBranch_HostMissingAncestry(t *testing.T) {
	for _, tc := range []struct {
		name  string
		nodes map[uint32]*armotypes.Process
	}{
		{"missing init", map[uint32]*armotypes.Process{100: {PID: 100, PPID: 1}}},
		{"missing target", map[uint32]*armotypes.Process{1: {PID: 1}}},
		{"missing parent", map[uint32]*armotypes.Process{1: {PID: 1}, 100: {PID: 100, PPID: 99}}},
		{"outside init subtree", map[uint32]*armotypes.Process{1: {PID: 1}, 2: {PID: 2}, 100: {PID: 100, PPID: 2}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cpt := NewContainerProcessTree().(*containerProcessTreeImpl)
			cpt.containerIdToShimPid[armotypes.HostContainerID] = 0
			branch, err := cpt.GetPidBranch(armotypes.HostContainerID, 100, createSafeMapFromData(tc.nodes))
			require.Error(t, err, "missing ancestry must remain eligible for caller fallback")
			assert.Zero(t, branch.PID)
		})
	}
}

func TestContainerProcessTreeImpl_ContainerCallback_AddContainer(t *testing.T) {
	cpt := NewContainerProcessTree().(*containerProcessTreeImpl)

	// Create a mock container event
	containerID := "test-container-123"
	containerPID := uint32(100)

	cpt.containerIdToShimPid[containerID] = containerPID

	// Verify the container PID was stored
	storedPID, exists := cpt.containerIdToShimPid[containerID]
	assert.True(t, exists)
	assert.Equal(t, containerPID, storedPID)
}

func TestContainerProcessTreeImpl_ContainerCallback_StoresInitPID(t *testing.T) {
	cpt := NewContainerProcessTree().(*containerProcessTreeImpl)
	self := uint32(os.Getpid())
	parent := uint32(os.Getppid())
	require.NotEqual(t, self, parent)
	const containerID = "callback-init-pid-container"

	cpt.ContainerCallback(containercollection.PubSubEvent{
		Type: containercollection.EventTypeAddContainer,
		Container: &containercollection.Container{
			Runtime: containercollection.RuntimeMetadata{
				BasicRuntimeMetadata: eventtypes.BasicRuntimeMetadata{
					ContainerID:  containerID,
					ContainerPID: self,
				},
			},
		},
	})

	cpt.mutex.RLock()
	shimPID, hasShim := cpt.containerIdToShimPid[containerID]
	shimStartTimeNs, hasShimStartTime := cpt.containerIdToShimStartTimeNs[containerID]
	initPID, hasInit := cpt.containerIdToInitPid[containerID]
	initStartTimeNs, hasInitStartTime := cpt.containerIdToInitStartTimeNs[containerID]
	cpt.mutex.RUnlock()
	require.True(t, hasShim, "callback must record the shim pid")
	require.True(t, hasShimStartTime, "callback must record the shim process identity")
	require.True(t, hasInit, "callback must record the container init pid")
	require.True(t, hasInitStartTime, "callback must record the init process identity")
	assert.Equal(t, parent, shimPID)
	assert.Equal(t, self, initPID)

	proc, err := procfs.NewProc(os.Getpid())
	require.NoError(t, err)
	stat, err := proc.Stat()
	require.NoError(t, err)
	require.NotZero(t, stat.Starttime)
	assert.Equal(t, stat.Starttime*10_000_000, initStartTimeNs,
		"init identity must be /proc field 22 ticks converted to boot-relative nanoseconds")

	shimProc, err := procfs.NewProc(int(parent))
	require.NoError(t, err)
	shimStat, err := shimProc.Stat()
	require.NoError(t, err)
	require.NotZero(t, shimStat.Starttime)
	assert.Equal(t, shimStat.Starttime*10_000_000, shimStartTimeNs,
		"shim identity must be /proc field 22 ticks converted to boot-relative nanoseconds")
}

func TestContainerProcessTreeImpl_ContainerCallback_RemoveContainer(t *testing.T) {
	cpt := NewContainerProcessTree().(*containerProcessTreeImpl)

	// Pre-populate with a container
	containerID := "test-container-123"
	containerPID := uint32(100)
	cpt.containerIdToShimPid[containerID] = containerPID
	cpt.containerIdToShimStartTimeNs[containerID] = 1_000_000_000
	cpt.containerIdToInitPid[containerID] = 200
	cpt.containerIdToInitStartTimeNs[containerID] = 2_000_000_000

	// Create container remove event
	event := containercollection.PubSubEvent{
		Type: containercollection.EventTypeRemoveContainer,
		Container: &containercollection.Container{
			Runtime: containercollection.RuntimeMetadata{
				BasicRuntimeMetadata: eventtypes.BasicRuntimeMetadata{
					ContainerID: containerID,
				},
			},
		},
	}

	// Call the callback
	cpt.ContainerCallback(event)

	// Verify the container was removed
	_, exists := cpt.containerIdToShimPid[containerID]
	assert.False(t, exists)
	_, exists = cpt.containerIdToShimStartTimeNs[containerID]
	assert.False(t, exists)
	_, exists = cpt.containerIdToInitPid[containerID]
	assert.False(t, exists)
	_, exists = cpt.containerIdToInitStartTimeNs[containerID]
	assert.False(t, exists)
}

func TestContainerProcessTreeImpl_GetPidBranch_Success(t *testing.T) {
	cpt := NewContainerProcessTree().(*containerProcessTreeImpl)

	// Pre-populate with a container
	containerID := "test-container-123"
	shimPID := uint32(50)
	cpt.containerIdToShimPid[containerID] = shimPID

	// Create a tree structure: shim (50) -> nginx (100) -> nginx-worker (101)
	nginxWorker := &armotypes.Process{
		PID:         101,
		PPID:        100,
		Comm:        "nginx-worker",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{},
	}

	nginxProcess := &armotypes.Process{
		PID:  100,
		PPID: 50, // parent is shim
		Comm: "nginx",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
			{Comm: "nginx-worker", PID: 101}: nginxWorker,
		},
	}

	shimProcess := &armotypes.Process{
		PID:  50, // shim
		PPID: 1,
		Comm: "containerd-shim",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
			{Comm: "nginx", PID: 100}: nginxProcess,
		},
	}

	fullTree := map[uint32]*armotypes.Process{
		1: {
			PID:  1,
			PPID: 0,
			Comm: "init",
		},
		50:  shimProcess,
		100: nginxProcess,
		101: nginxWorker,
	}

	// Test getting branch for nginx-worker (PID 101)
	// Should return nginx (PID 100) as the root, but with only worker (101) as child
	result, err := cpt.GetPidBranch(containerID, 101, createSafeMapFromData(fullTree))
	assert.NoError(t, err)
	assert.Equal(t, uint32(100), result.PID)
	assert.Equal(t, "nginx", result.Comm)
	assert.Len(t, result.ChildrenMap, 1)
	assert.Contains(t, result.ChildrenMap, armotypes.CommPID{Comm: "nginx-worker", PID: 101})

	// Test getting branch for nginx (PID 100)
	// Should return nginx (PID 100) as the root with no children (since nginx itself is the target)
	result, err = cpt.GetPidBranch(containerID, 100, createSafeMapFromData(fullTree))
	assert.NoError(t, err)
	assert.Equal(t, uint32(100), result.PID)
	assert.Equal(t, "nginx", result.Comm)
	assert.Len(t, result.ChildrenMap, 0) // No children since nginx is the target
}

func TestContainerProcessTreeImpl_GetPidBranch_ContainerNotFound(t *testing.T) {
	cpt := NewContainerProcessTree().(*containerProcessTreeImpl)

	fullTree := map[uint32]*armotypes.Process{
		1: {
			PID:  1,
			PPID: 0,
			Comm: "init",
		},
	}

	// Test with non-existent container
	result, err := cpt.GetPidBranch("non-existent", 100, createSafeMapFromData(fullTree))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "container non-existent not found")
	assert.Equal(t, armotypes.Process{}, result)
}

func TestContainerProcessTreeImpl_GetPidBranch_ShimNotFound(t *testing.T) {
	cpt := NewContainerProcessTree().(*containerProcessTreeImpl)

	// Pre-populate with a container but shim PID doesn't exist in tree
	containerID := "test-container-123"
	shimPID := uint32(999) // Non-existent PID
	cpt.containerIdToShimPid[containerID] = shimPID

	fullTree := map[uint32]*armotypes.Process{
		1: {
			PID:  1,
			PPID: 0,
			Comm: "init",
		},
	}

	// Test with non-existent shim PID
	result, err := cpt.GetPidBranch(containerID, 100, createSafeMapFromData(fullTree))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "shim process 999 not found in process tree")
	assert.Equal(t, armotypes.Process{}, result)
}

func TestContainerProcessTreeImpl_GetPidBranch_TargetNotFound(t *testing.T) {
	cpt := NewContainerProcessTree().(*containerProcessTreeImpl)

	// Pre-populate with a container
	containerID := "test-container-123"
	shimPID := uint32(50)
	cpt.containerIdToShimPid[containerID] = shimPID

	shimProcess := &armotypes.Process{
		PID:         50, // shim
		PPID:        1,
		Comm:        "containerd-shim",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{},
	}

	fullTree := map[uint32]*armotypes.Process{
		1: {
			PID:  1,
			PPID: 0,
			Comm: "init",
		},
		50: shimProcess,
	}

	// Test with non-existent target PID
	result, err := cpt.GetPidBranch(containerID, 999, createSafeMapFromData(fullTree))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "target process 999 not found in process tree")
	assert.Equal(t, armotypes.Process{}, result)
}

func TestContainerProcessTreeImpl_GetPidBranch_TargetNotInContainer(t *testing.T) {
	cpt := NewContainerProcessTree().(*containerProcessTreeImpl)

	// Pre-populate with a container
	containerID := "test-container-123"
	shimPID := uint32(50)
	cpt.containerIdToShimPid[containerID] = shimPID

	// Create a process that's not in the container's subtree
	outsideProcess := &armotypes.Process{
		PID:         200,
		PPID:        1, // Direct child of init, not of shim
		Comm:        "outside-process",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{},
	}

	shimProcess := &armotypes.Process{
		PID:         50, // shim
		PPID:        1,
		Comm:        "containerd-shim",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{},
	}

	fullTree := map[uint32]*armotypes.Process{
		1: {
			PID:  1,
			PPID: 0,
			Comm: "init",
		},
		50:  shimProcess,
		200: outsideProcess,
	}

	// Test with target PID that's not in the container's subtree
	result, err := cpt.GetPidBranch(containerID, 200, createSafeMapFromData(fullTree))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "target process 200 is not within container test-container-123 subtree")
	assert.Equal(t, armotypes.Process{}, result)
}

func TestContainerProcessTreeImpl_GetPidBranch_DeepTree(t *testing.T) {
	cpt := NewContainerProcessTree().(*containerProcessTreeImpl)

	// Pre-populate with a container
	containerID := "test-container-123"
	shimPID := uint32(50)
	cpt.containerIdToShimPid[containerID] = shimPID

	// Create a deep tree: shim (50) -> nginx (100) -> worker (101) -> child (102) -> grandchild (103)
	grandchild := &armotypes.Process{
		PID:         103,
		PPID:        102,
		Comm:        "grandchild",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{},
	}

	child := &armotypes.Process{
		PID:  102,
		PPID: 101,
		Comm: "child",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
			{Comm: "grandchild", PID: 103}: grandchild,
		},
	}

	worker := &armotypes.Process{
		PID:  101,
		PPID: 100,
		Comm: "worker",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
			{Comm: "child", PID: 102}: child,
		},
	}

	nginx := &armotypes.Process{
		PID:  100,
		PPID: 50, // parent is shim
		Comm: "nginx",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
			{Comm: "worker", PID: 101}: worker,
		},
	}

	shim := &armotypes.Process{
		PID:  50, // shim
		PPID: 1,
		Comm: "containerd-shim",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
			{Comm: "nginx", PID: 100}: nginx,
		},
	}

	fullTree := map[uint32]*armotypes.Process{
		1: {
			PID:  1,
			PPID: 0,
			Comm: "init",
		},
		50:  shim,
		100: nginx,
		101: worker,
		102: child,
		103: grandchild,
	}

	// Test getting branch for grandchild (PID 103)
	// Should return nginx (PID 100) as the root, but only with the path to grandchild
	result, err := cpt.GetPidBranch(containerID, 103, createSafeMapFromData(fullTree))
	assert.NoError(t, err)
	assert.Equal(t, uint32(100), result.PID)
	assert.Equal(t, "nginx", result.Comm)

	// Verify the branch structure: nginx -> worker -> child -> grandchild (path only)
	assert.Len(t, result.ChildrenMap, 1)
	workerNode := result.ChildrenMap[armotypes.CommPID{Comm: "worker", PID: 101}]
	assert.NotNil(t, workerNode)
	assert.Equal(t, uint32(101), workerNode.PID)
	assert.Len(t, workerNode.ChildrenMap, 1) // Only the path child, not all children

	childNode := workerNode.ChildrenMap[armotypes.CommPID{Comm: "child", PID: 102}]
	assert.NotNil(t, childNode)
	assert.Equal(t, uint32(102), childNode.PID)
	assert.Len(t, childNode.ChildrenMap, 1) // Only the path child, not all children

	grandchildNode := childNode.ChildrenMap[armotypes.CommPID{Comm: "grandchild", PID: 103}]
	assert.NotNil(t, grandchildNode)
	assert.Equal(t, uint32(103), grandchildNode.PID)
	assert.Len(t, grandchildNode.ChildrenMap, 0) // Leaf node
}

func TestContainerProcessTreeImpl_GetPidBranch_TargetIsShimChild(t *testing.T) {
	cpt := NewContainerProcessTree().(*containerProcessTreeImpl)

	// Pre-populate with a container
	containerID := "test-container-123"
	shimPID := uint32(50)
	cpt.containerIdToShimPid[containerID] = shimPID

	// Create a simple tree: shim (50) -> nginx (100)
	nginx := &armotypes.Process{
		PID:         100,
		PPID:        50, // direct child of shim
		Comm:        "nginx",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{},
	}

	shim := &armotypes.Process{
		PID:  50, // shim
		PPID: 1,
		Comm: "containerd-shim",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
			{Comm: "nginx", PID: 100}: nginx,
		},
	}

	fullTree := map[uint32]*armotypes.Process{
		1: {
			PID:  1,
			PPID: 0,
			Comm: "init",
		},
		50:  shim,
		100: nginx,
	}

	// Test getting branch for nginx (PID 100) which is a direct child of shim
	// Should return nginx (PID 100) as the root with no children (since nginx is the target)
	result, err := cpt.GetPidBranch(containerID, 100, createSafeMapFromData(fullTree))
	assert.NoError(t, err)
	assert.Equal(t, uint32(100), result.PID)
	assert.Equal(t, "nginx", result.Comm)
	assert.Equal(t, uint32(50), result.PPID) // PPID should still be 50 (shim)
	assert.Len(t, result.ChildrenMap, 0)     // No children since nginx is the target
}

func TestContainerProcessTreeImpl_GetPidByContainerID_Success(t *testing.T) {
	cpt := NewContainerProcessTree().(*containerProcessTreeImpl)

	// Pre-populate with containers
	containerID1 := "test-container-123"
	containerID2 := "test-container-456"
	shimPID1 := uint32(50)
	shimPID2 := uint32(60)

	cpt.containerIdToShimPid[containerID1] = shimPID1
	cpt.containerIdToShimPid[containerID2] = shimPID2

	// Test getting PID for existing containers
	pid1, err := cpt.GetPidByContainerID(containerID1)
	assert.NoError(t, err)
	assert.Equal(t, shimPID1, pid1)

	pid2, err := cpt.GetPidByContainerID(containerID2)
	assert.NoError(t, err)
	assert.Equal(t, shimPID2, pid2)
}

func TestContainerProcessTreeImpl_GetPidByContainerID_NotFound(t *testing.T) {
	cpt := NewContainerProcessTree().(*containerProcessTreeImpl)

	// Test getting PID for non-existent container
	pid, err := cpt.GetPidByContainerID("non-existent-container")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "container non-existent-container not found")
	assert.Equal(t, uint32(0), pid)
}

func TestContainerProcessTreeImpl_GetShimPIDForProcess_Success(t *testing.T) {
	cpt := NewContainerProcessTree().(*containerProcessTreeImpl)

	// Pre-populate with containers
	containerID1 := "test-container-123"
	containerID2 := "test-container-456"
	shimPID1 := uint32(50)
	shimPID2 := uint32(60)

	cpt.containerIdToShimPid[containerID1] = shimPID1
	cpt.containerIdToShimPid[containerID2] = shimPID2

	// Create process tree with processes under different containers
	// Container 1: shim1 (50) -> nginx (100) -> worker (101)
	// Container 2: shim2 (60) -> redis (200) -> child (201)

	worker := &armotypes.Process{
		PID:         101,
		PPID:        100,
		Comm:        "nginx-worker",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{},
	}

	nginx := &armotypes.Process{
		PID:  100,
		PPID: 50, // parent is shim1
		Comm: "nginx",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
			{Comm: "nginx-worker", PID: 101}: worker,
		},
	}

	shim1 := &armotypes.Process{
		PID:  50, // shim1
		PPID: 1,
		Comm: "containerd-shim",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
			{Comm: "nginx", PID: 100}: nginx,
		},
	}

	child := &armotypes.Process{
		PID:         201,
		PPID:        200,
		Comm:        "redis-child",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{},
	}

	redis := &armotypes.Process{
		PID:  200,
		PPID: 60, // parent is shim2
		Comm: "redis",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
			{Comm: "redis-child", PID: 201}: child,
		},
	}

	shim2 := &armotypes.Process{
		PID:  60, // shim2
		PPID: 1,
		Comm: "containerd-shim",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
			{Comm: "redis", PID: 200}: redis,
		},
	}

	fullTree := map[uint32]*armotypes.Process{
		1: {
			PID:  1,
			PPID: 0,
			Comm: "init",
		},
		50:  shim1,
		60:  shim2,
		100: nginx,
		101: worker,
		200: redis,
		201: child,
	}

	// Test finding shim PID for processes in container 1
	shimPID, found := cpt.GetShimPIDForProcess(100, createSafeMapFromData(fullTree)) // nginx
	assert.True(t, found)
	assert.Equal(t, shimPID1, shimPID)

	shimPID, found = cpt.GetShimPIDForProcess(101, createSafeMapFromData(fullTree)) // worker
	assert.True(t, found)
	assert.Equal(t, shimPID1, shimPID)

	// Test finding shim PID for processes in container 2
	shimPID, found = cpt.GetShimPIDForProcess(200, createSafeMapFromData(fullTree)) // redis
	assert.True(t, found)
	assert.Equal(t, shimPID2, shimPID)

	shimPID, found = cpt.GetShimPIDForProcess(201, createSafeMapFromData(fullTree)) // child
	assert.True(t, found)
	assert.Equal(t, shimPID2, shimPID)
}

func TestContainerProcessTreeImpl_GetShimPIDForProcess_NotFound(t *testing.T) {
	cpt := NewContainerProcessTree().(*containerProcessTreeImpl)

	// Pre-populate with a container
	containerID := "test-container-123"
	shimPID := uint32(50)
	cpt.containerIdToShimPid[containerID] = shimPID

	// Create process tree
	shim := &armotypes.Process{
		PID:         50, // shim
		PPID:        1,
		Comm:        "containerd-shim",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{},
	}

	fullTree := map[uint32]*armotypes.Process{
		1: {
			PID:  1,
			PPID: 0,
			Comm: "init",
		},
		50: shim,
	}

	// Test with process not in any container subtree
	shimPIDResult, found := cpt.GetShimPIDForProcess(999, createSafeMapFromData(fullTree)) // Non-existent process
	assert.False(t, found)
	assert.Equal(t, uint32(0), shimPIDResult)

	// Test with process that exists but is not under any container
	outsideProcess := &armotypes.Process{
		PID:         200,
		PPID:        1, // Direct child of init, not of shim
		Comm:        "outside-process",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{},
	}
	fullTree[200] = outsideProcess

	shimPIDResult, found = cpt.GetShimPIDForProcess(200, createSafeMapFromData(fullTree)) // Outside process
	assert.False(t, found)
	assert.Equal(t, uint32(0), shimPIDResult)
}

func TestContainerProcessTreeImpl_IsProcessUnderContainer_Success(t *testing.T) {
	cpt := NewContainerProcessTree().(*containerProcessTreeImpl)

	// Pre-populate with a container
	containerID := "test-container-123"
	shimPID := uint32(50)
	cpt.containerIdToShimPid[containerID] = shimPID

	// Create process tree: shim (50) -> nginx (100) -> worker (101)
	worker := &armotypes.Process{
		PID:         101,
		PPID:        100,
		Comm:        "nginx-worker",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{},
	}

	nginx := &armotypes.Process{
		PID:  100,
		PPID: 50, // parent is shim
		Comm: "nginx",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
			{Comm: "nginx-worker", PID: 101}: worker,
		},
	}

	shim := &armotypes.Process{
		PID:  50, // shim
		PPID: 1,
		Comm: "containerd-shim",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
			{Comm: "nginx", PID: 100}: nginx,
		},
	}

	fullTree := map[uint32]*armotypes.Process{
		1: {
			PID:  1,
			PPID: 0,
			Comm: "init",
		},
		50:  shim,
		100: nginx,
		101: worker,
	}

	// Test processes under the container
	assert.True(t, cpt.IsProcessUnderContainer(50, containerID, createSafeMapFromData(fullTree)))  // shim itself
	assert.True(t, cpt.IsProcessUnderContainer(100, containerID, createSafeMapFromData(fullTree))) // nginx
	assert.True(t, cpt.IsProcessUnderContainer(101, containerID, createSafeMapFromData(fullTree))) // worker

	// Test processes not under the container
	assert.False(t, cpt.IsProcessUnderContainer(1, containerID, createSafeMapFromData(fullTree)))   // init
	assert.False(t, cpt.IsProcessUnderContainer(999, containerID, createSafeMapFromData(fullTree))) // non-existent
}

func TestContainerProcessTreeImpl_IsProcessUnderContainer_ContainerNotFound(t *testing.T) {
	cpt := NewContainerProcessTree().(*containerProcessTreeImpl)

	fullTree := map[uint32]*armotypes.Process{
		1: {
			PID:  1,
			PPID: 0,
			Comm: "init",
		},
	}

	// Test with non-existent container
	assert.False(t, cpt.IsProcessUnderContainer(100, "non-existent-container", createSafeMapFromData(fullTree)))
}

func TestContainerProcessTreeImpl_IsProcessUnderContainer_ShimNotFound(t *testing.T) {
	cpt := NewContainerProcessTree().(*containerProcessTreeImpl)

	// Pre-populate with a container but shim PID doesn't exist in tree
	containerID := "test-container-123"
	shimPID := uint32(999) // Non-existent PID
	cpt.containerIdToShimPid[containerID] = shimPID

	fullTree := map[uint32]*armotypes.Process{
		1: {
			PID:  1,
			PPID: 0,
			Comm: "init",
		},
	}

	// Test with shim PID that doesn't exist in tree
	assert.False(t, cpt.IsProcessUnderContainer(100, containerID, createSafeMapFromData(fullTree)))
}

func TestContainerProcessTreeImpl_IsProcessUnderContainer_ProcessNotFound(t *testing.T) {
	cpt := NewContainerProcessTree().(*containerProcessTreeImpl)

	// Pre-populate with a container
	containerID := "test-container-123"
	shimPID := uint32(50)
	cpt.containerIdToShimPid[containerID] = shimPID

	shim := &armotypes.Process{
		PID:         50, // shim
		PPID:        1,
		Comm:        "containerd-shim",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{},
	}

	fullTree := map[uint32]*armotypes.Process{
		1: {
			PID:  1,
			PPID: 0,
			Comm: "init",
		},
		50: shim,
	}

	// Test with process that doesn't exist in tree
	assert.False(t, cpt.IsProcessUnderContainer(999, containerID, createSafeMapFromData(fullTree)))
}

func TestContainerProcessTreeImpl_IsProcessUnderAnyContainerSubtree_Success(t *testing.T) {
	cpt := NewContainerProcessTree().(*containerProcessTreeImpl)

	// Pre-populate with multiple containers
	containerID1 := "test-container-123"
	containerID2 := "test-container-456"
	shimPID1 := uint32(50)
	shimPID2 := uint32(60)

	cpt.containerIdToShimPid[containerID1] = shimPID1
	cpt.containerIdToShimPid[containerID2] = shimPID2

	// Create process tree with processes under different containers
	// Container 1: shim1 (50) -> nginx (100) -> worker (101)
	// Container 2: shim2 (60) -> redis (200) -> child (201)

	worker := &armotypes.Process{
		PID:         101,
		PPID:        100,
		Comm:        "nginx-worker",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{},
	}

	nginx := &armotypes.Process{
		PID:  100,
		PPID: 50, // parent is shim1
		Comm: "nginx",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
			{Comm: "nginx-worker", PID: 101}: worker,
		},
	}

	shim1 := &armotypes.Process{
		PID:  50, // shim1
		PPID: 1,
		Comm: "containerd-shim",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
			{Comm: "nginx", PID: 100}: nginx,
		},
	}

	child := &armotypes.Process{
		PID:         201,
		PPID:        200,
		Comm:        "redis-child",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{},
	}

	redis := &armotypes.Process{
		PID:  200,
		PPID: 60, // parent is shim2
		Comm: "redis",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
			{Comm: "redis-child", PID: 201}: child,
		},
	}

	shim2 := &armotypes.Process{
		PID:  60, // shim2
		PPID: 1,
		Comm: "containerd-shim",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
			{Comm: "redis", PID: 200}: redis,
		},
	}

	fullTree := map[uint32]*armotypes.Process{
		1: {
			PID:  1,
			PPID: 0,
			Comm: "init",
		},
		50:  shim1,
		60:  shim2,
		100: nginx,
		101: worker,
		200: redis,
		201: child,
	}

	// Test processes under any container
	assert.True(t, cpt.IsProcessUnderAnyContainerSubtree(50, createSafeMapFromData(fullTree)))  // shim1
	assert.True(t, cpt.IsProcessUnderAnyContainerSubtree(60, createSafeMapFromData(fullTree)))  // shim2
	assert.True(t, cpt.IsProcessUnderAnyContainerSubtree(100, createSafeMapFromData(fullTree))) // nginx (container 1)
	assert.True(t, cpt.IsProcessUnderAnyContainerSubtree(101, createSafeMapFromData(fullTree))) // worker (container 1)
	assert.True(t, cpt.IsProcessUnderAnyContainerSubtree(200, createSafeMapFromData(fullTree))) // redis (container 2)
	assert.True(t, cpt.IsProcessUnderAnyContainerSubtree(201, createSafeMapFromData(fullTree))) // child (container 2)

	// Test processes not under any container
	assert.False(t, cpt.IsProcessUnderAnyContainerSubtree(1, createSafeMapFromData(fullTree)))   // init
	assert.False(t, cpt.IsProcessUnderAnyContainerSubtree(999, createSafeMapFromData(fullTree))) // non-existent
}

func TestContainerProcessTreeImpl_IsProcessUnderAnyContainerSubtree_NoContainers(t *testing.T) {
	cpt := NewContainerProcessTree().(*containerProcessTreeImpl)

	// No containers registered
	fullTree := map[uint32]*armotypes.Process{
		1: {
			PID:  1,
			PPID: 0,
			Comm: "init",
		},
	}

	// Test with no containers registered
	assert.False(t, cpt.IsProcessUnderAnyContainerSubtree(1, createSafeMapFromData(fullTree)))
	assert.False(t, cpt.IsProcessUnderAnyContainerSubtree(999, createSafeMapFromData(fullTree)))
}

func TestContainerProcessTreeImpl_IsProcessUnderAnyContainerSubtree_OutsideProcess(t *testing.T) {
	cpt := NewContainerProcessTree().(*containerProcessTreeImpl)

	// Pre-populate with a container
	containerID := "test-container-123"
	shimPID := uint32(50)
	cpt.containerIdToShimPid[containerID] = shimPID

	// Create process tree with a process outside the container
	shim := &armotypes.Process{
		PID:         50, // shim
		PPID:        1,
		Comm:        "containerd-shim",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{},
	}

	outsideProcess := &armotypes.Process{
		PID:         200,
		PPID:        1, // Direct child of init, not of shim
		Comm:        "outside-process",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{},
	}

	fullTree := map[uint32]*armotypes.Process{
		1: {
			PID:  1,
			PPID: 0,
			Comm: "init",
		},
		50:  shim,
		200: outsideProcess,
	}

	// Test processes
	assert.True(t, cpt.IsProcessUnderAnyContainerSubtree(50, createSafeMapFromData(fullTree)))   // shim
	assert.False(t, cpt.IsProcessUnderAnyContainerSubtree(200, createSafeMapFromData(fullTree))) // outside process
	assert.False(t, cpt.IsProcessUnderAnyContainerSubtree(1, createSafeMapFromData(fullTree)))   // init
}

// TestContainerProcessTreeImpl_GetPidBranch_CarriesStartTime pins the third of
// the three copy sites that strip any field they do not explicitly list.
// buildBranchToShim feeds GetContainerProcessTree, so every alert branch and
// every network-stream tree goes through it: if the node literal drops
// StartTime, the value is populated on the tree and still never reaches a
// consumer.
func TestContainerProcessTreeImpl_GetPidBranch_CarriesStartTime(t *testing.T) {
	cpt := NewContainerProcessTree().(*containerProcessTreeImpl)

	containerID := "test-container-123"
	shimPID := uint32(50)
	cpt.containerIdToShimPid[containerID] = shimPID

	nginxStart := time.Date(2026, 7, 29, 10, 0, 0, 0, time.UTC)
	workerStart := time.Date(2026, 7, 29, 10, 5, 0, 0, time.UTC)

	nginxWorker := &armotypes.Process{
		PID:         101,
		PPID:        100,
		Comm:        "nginx-worker",
		StartTime:   workerStart,
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{},
	}
	nginxProcess := &armotypes.Process{
		PID:       100,
		PPID:      50, // parent is shim
		Comm:      "nginx",
		StartTime: nginxStart,
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
			{Comm: "nginx-worker", PID: 101}: nginxWorker,
		},
	}
	fullTree := map[uint32]*armotypes.Process{
		1:   {PID: 1, PPID: 0, Comm: "init"},
		50:  {PID: 50, PPID: 1, Comm: "containerd-shim", ChildrenMap: map[armotypes.CommPID]*armotypes.Process{{Comm: "nginx", PID: 100}: nginxProcess}},
		100: nginxProcess,
		101: nginxWorker,
	}

	result, err := cpt.GetPidBranch(containerID, 101, createSafeMapFromData(fullTree))
	assert.NoError(t, err)
	assert.Equal(t, nginxStart, result.StartTime, "branch root must carry the source node's StartTime")

	child, ok := result.ChildrenMap[armotypes.CommPID{Comm: "nginx-worker", PID: 101}]
	assert.True(t, ok)
	assert.Equal(t, workerStart, child.StartTime, "branch leaf must carry the source node's StartTime")
}

func TestContainerProcessTreeImpl_GetContainerIDForPid(t *testing.T) {
	cpt := &containerProcessTreeImpl{containerIdToShimPid: map[string]uint32{
		"container-1": 50,
		"container-2": 60,
	}}

	fullTree := createSafeMapFromData(map[uint32]*armotypes.Process{
		1:   {PID: 1, PPID: 0, Comm: "init"},
		50:  {PID: 50, PPID: 1, Comm: "shim-1"},
		100: {PID: 100, PPID: 50, Comm: "nginx"},
		101: {PID: 101, PPID: 100, Comm: "worker"},
		60:  {PID: 60, PPID: 1, Comm: "shim-2"},
		200: {PID: 200, PPID: 60, Comm: "redis"},
		201: {PID: 201, PPID: 200, Comm: "redis-child"},
		300: {PID: 300, PPID: 1, Comm: "unrelated"},
	})

	assert.Equal(t, "container-1", cpt.GetContainerIDForPid(50, fullTree, nil))
	assert.Equal(t, "container-1", cpt.GetContainerIDForPid(100, fullTree, nil))
	assert.Equal(t, "container-1", cpt.GetContainerIDForPid(101, fullTree, nil))
	assert.Equal(t, "container-2", cpt.GetContainerIDForPid(200, fullTree, nil))
	assert.Equal(t, "container-2", cpt.GetContainerIDForPid(201, fullTree, nil))
	assert.Empty(t, cpt.GetContainerIDForPid(300, fullTree, nil))
	assert.Empty(t, cpt.GetContainerIDForPid(999, fullTree, nil))
}

func TestContainerProcessTreeImpl_GetContainerIDForPid_SharedShim(t *testing.T) {
	cpt := &containerProcessTreeImpl{
		containerIdToShimPid: map[string]uint32{
			armotypes.HostContainerID: 0,
			"container-a":             50,
			"container-b":             50,
		},
		containerIdToShimStartTimeNs: map[string]uint64{
			"container-a": 700_000_000,
			"container-b": 700_000_000,
		},
		containerIdToInitPid: map[string]uint32{
			"container-a": 100,
			"container-b": 200,
		},
		containerIdToInitStartTimeNs: map[string]uint64{
			"container-a": 1_000_000_000,
			"container-b": 2_000_000_000,
		},
	}
	startTimeNs := func(pid uint32) uint64 {
		switch pid {
		case 50:
			return 700_000_000
		case 100:
			return 1_000_000_000
		case 200:
			return 2_000_000_000
		default:
			return 0
		}
	}

	fullTree := createSafeMapFromData(map[uint32]*armotypes.Process{
		1:   {PID: 1, PPID: 0, Comm: "init"},
		50:  {PID: 50, PPID: 1, Comm: "shared-shim"},
		100: {PID: 100, PPID: 50, Comm: "init-a"},
		101: {PID: 101, PPID: 100, Comm: "child-a"},
		200: {PID: 200, PPID: 50, Comm: "init-b"},
		201: {PID: 201, PPID: 200, Comm: "child-b"},
		300: {PID: 300, PPID: 50, Comm: "shim-direct"},
	})

	for range 20 {
		assert.Equal(t, "container-a", cpt.GetContainerIDForPid(100, fullTree, startTimeNs))
		assert.Equal(t, "container-a", cpt.GetContainerIDForPid(101, fullTree, startTimeNs))
		assert.Equal(t, "container-b", cpt.GetContainerIDForPid(200, fullTree, startTimeNs))
		assert.Equal(t, "container-b", cpt.GetContainerIDForPid(201, fullTree, startTimeNs))
		assert.Empty(t, cpt.GetContainerIDForPid(300, fullTree, startTimeNs),
			"a shim-direct process under a shared shim has no unique owner and must not fall back to the host")
	}
}

func TestContainerProcessTreeImpl_GetContainerIDForPid_RejectsReusedInitPID(t *testing.T) {
	cpt := &containerProcessTreeImpl{
		containerIdToShimPid: map[string]uint32{
			"container-a": 50,
			"container-b": 60,
		},
		containerIdToInitPid: map[string]uint32{
			"container-a": 100,
			"container-b": 200,
		},
		containerIdToInitStartTimeNs: map[string]uint64{
			"container-a": 1_000_000_000,
			"container-b": 2_000_000_000,
		},
	}
	startTimeNs := func(pid uint32) uint64 {
		switch pid {
		case 100:
			return 3_000_000_000
		case 200:
			return 2_000_000_000
		default:
			return 0
		}
	}

	fullTree := createSafeMapFromData(map[uint32]*armotypes.Process{
		1:   {PID: 1, PPID: 0, Comm: "init"},
		50:  {PID: 50, PPID: 1, Comm: "old-shim"},
		60:  {PID: 60, PPID: 1, Comm: "shim-b"},
		200: {PID: 200, PPID: 60, Comm: "init-b"},
		100: {PID: 100, PPID: 200, Comm: "reused-init"},
	})

	assert.Equal(t, "container-b", cpt.GetContainerIDForPid(100, fullTree, startTimeNs),
		"a reused init PID must not be accepted as container-a's init")
	assert.Equal(t, "container-b", cpt.GetContainerIDForPid(200, fullTree, startTimeNs))
}

func TestContainerProcessTreeImpl_GetContainerIDForPid_RejectsReusedShimPID(t *testing.T) {
	cpt := &containerProcessTreeImpl{
		containerIdToShimPid: map[string]uint32{
			armotypes.HostContainerID: 0,
			"container-a":             50,
		},
		containerIdToShimStartTimeNs: map[string]uint64{
			"container-a": 1_000_000_000,
		},
		containerIdToInitPid: map[string]uint32{
			"container-a": 100,
		},
		containerIdToInitStartTimeNs: map[string]uint64{
			"container-a": 1_000_000_000,
		},
	}
	startTimeNs := func(pid uint32) uint64 {
		if pid == 50 {
			return 2_000_000_000
		}
		return 0
	}

	fullTree := createSafeMapFromData(map[uint32]*armotypes.Process{
		1:  {PID: 1, PPID: 0, Comm: "init"},
		50: {PID: 50, PPID: 1, Comm: "reused-shim"},
		51: {PID: 51, PPID: 50, Comm: "replacement-child"},
	})

	assert.Equal(t, armotypes.HostContainerID, cpt.GetContainerIDForPid(51, fullTree, startTimeNs),
		"a reused shim PID must not be accepted as container-a's shim")
	assert.Equal(t, armotypes.HostContainerID, cpt.GetContainerIDForPid(50, fullTree, startTimeNs))
}

func TestContainerProcessTreeImpl_GetContainerIDForPid_AllowsUnknownShimStartTime(t *testing.T) {
	cpt := &containerProcessTreeImpl{
		containerIdToShimPid: map[string]uint32{
			armotypes.HostContainerID: 0,
			"container-a":             50,
		},
		containerIdToShimStartTimeNs: map[string]uint64{
			"container-a": 1_000_000_000,
		},
	}
	unknownStartTimeNs := func(uint32) uint64 { return 0 }

	fullTree := createSafeMapFromData(map[uint32]*armotypes.Process{
		1:  {PID: 1, PPID: 0, Comm: "init"},
		50: {PID: 50, PPID: 1, Comm: "shim"},
		51: {PID: 51, PPID: 50, Comm: "container-child"},
	})

	assert.Equal(t, "container-a", cpt.GetContainerIDForPid(51, fullTree, unknownStartTimeNs),
		"an unknown shim start time must preserve the unique-owner fallback")
}

func TestContainerProcessTreeImpl_GetContainerIDForPid_PrefersContainerOverHost(t *testing.T) {
	cpt := &containerProcessTreeImpl{containerIdToShimPid: map[string]uint32{
		armotypes.HostContainerID: 0,
		"container-1":             50,
	}}

	fullTree := createSafeMapFromData(map[uint32]*armotypes.Process{
		1:   {PID: 1, PPID: 0, Comm: "systemd"},
		2:   {PID: 2, PPID: 1, Comm: "sshd"},
		50:  {PID: 50, PPID: 1, Comm: "shim-1"},
		100: {PID: 100, PPID: 50, Comm: "nginx"},
	})

	assert.Equal(t, "container-1", cpt.GetContainerIDForPid(50, fullTree, nil))
	assert.Equal(t, "container-1", cpt.GetContainerIDForPid(100, fullTree, nil))
	assert.Equal(t, armotypes.HostContainerID, cpt.GetContainerIDForPid(2, fullTree, nil))
	assert.Equal(t, armotypes.HostContainerID, cpt.GetContainerIDForPid(1, fullTree, nil))
}
