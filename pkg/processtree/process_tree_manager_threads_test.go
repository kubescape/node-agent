package processtree

import (
	"os"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	eventtypes "github.com/inspektor-gadget/inspektor-gadget/pkg/types"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	treeconfig "github.com/kubescape/node-agent/pkg/processtree/config"
	containerprocesstree "github.com/kubescape/node-agent/pkg/processtree/container"
	processtreecreator "github.com/kubescape/node-agent/pkg/processtree/creator"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/require"
)

const threadsContainerID = "threads-container"

// Synthetic pids above the kernel's pid limit, so /proc never answers for them.
const (
	threadsListener uint32 = 1<<30 + iota
	threadsWorker
	threadsStep
	threadsLaterStep
	threadsTid
)

// pid64 packs a process id and a thread id the way the fork and exit events do.
func pid64(pid, tid uint32) uint64 { return uint64(pid)<<32 | uint64(tid) }

// newThreadsManager builds init -> listener -> worker -> step in one container.
func newThreadsManager(t *testing.T) (ProcessTreeManager, uint32) {
	t.Helper()
	cfg := config.Config{KubernetesMode: true, ExitCleanup: treeconfig.ExitCleanupConfig{
		MaxPendingExits: 100, CleanupInterval: time.Hour, CleanupDelay: 5 * time.Minute,
	}}
	containerTree := containerprocesstree.NewContainerProcessTree()
	creator := processtreecreator.NewProcessTreeCreator(containerTree, cfg)
	mgr := NewProcessTreeManager(creator, containerTree, cfg)

	self, shim := uint32(os.Getpid()), uint32(os.Getppid())
	containerTree.ContainerCallback(containercollection.PubSubEvent{
		Type: containercollection.EventTypeAddContainer,
		Container: &containercollection.Container{
			Runtime: containercollection.RuntimeMetadata{
				BasicRuntimeMetadata: eventtypes.BasicRuntimeMetadata{ContainerID: threadsContainerID, ContainerPID: self},
			},
		},
	})
	require.NoError(t, mgr.ReportEvent(utils.ProcfsEventType, &events.ProcfsEvent{PID: shim, PPID: 1, Comm: "containerd-shim", ContainerID: threadsContainerID}))
	require.NoError(t, mgr.ReportEvent(utils.ProcfsEventType, &events.ProcfsEvent{PID: self, PPID: shim, Comm: "init", ContainerID: threadsContainerID}))
	startProcess(t, mgr, threadsListener, self, "listener", "init")
	startProcess(t, mgr, threadsWorker, threadsListener, "worker", "listener")
	startProcess(t, mgr, threadsStep, threadsWorker, "bash", "worker")
	return mgr, self
}

func startProcess(t *testing.T, mgr ProcessTreeManager, pid, ppid uint32, comm, pcomm string) {
	t.Helper()
	now := time.Now().UnixNano()
	require.NoError(t, mgr.ReportEvent(utils.ForkEventType, &utils.StructEvent{
		ContainerID: threadsContainerID, Pid: pid, Ppid: ppid, PID64: pid64(pid, pid), Comm: pcomm, Pcomm: pcomm, Timestamp: now,
	}))
	require.NoError(t, mgr.ReportEvent(utils.ExecveEventType, &utils.StructEvent{
		ContainerID: threadsContainerID, Pid: pid, Ppid: ppid, Comm: comm, Pcomm: pcomm, Timestamp: now,
	}))
}

// endThread reports the exit of one thread of pid that is not its main thread.
func endThread(t *testing.T, mgr ProcessTreeManager, pid, ppid uint32) {
	t.Helper()
	require.NoError(t, mgr.ReportEvent(utils.ExitEventType, &utils.StructEvent{
		ContainerID: threadsContainerID, Pid: pid, Ppid: ppid, PID64: pid64(pid, threadsTid), Timestamp: time.Now().UnixNano(),
	}))
}

// startThread reports a new thread of pid: the "child" has the parent's process id.
func startThread(t *testing.T, mgr ProcessTreeManager, pid uint32, comm string) {
	t.Helper()
	require.NoError(t, mgr.ReportEvent(utils.ForkEventType, &utils.StructEvent{
		ContainerID: threadsContainerID, Pid: pid, Ppid: pid, PID64: pid64(pid, threadsTid), Comm: comm, Pcomm: comm, Timestamp: time.Now().UnixNano(),
	}))
}

// chain returns the comms from the branch root down to the only leaf.
func chain(t *testing.T, branch armotypes.Process) []string {
	t.Helper()
	comms := []string{branch.Comm}
	for node := &branch; len(node.ChildrenMap) > 0; {
		require.Len(t, node.ChildrenMap, 1)
		for _, child := range node.ChildrenMap {
			node = child
		}
		comms = append(comms, node.Comm)
	}
	return comms
}

func TestManager_ThreadExitAndStartKeepTheProcessNode(t *testing.T) {
	mgr, self := newThreadsManager(t)

	// Both multi-threaded ancestors end a thread, then start a new one.
	endThread(t, mgr, threadsWorker, threadsListener)
	endThread(t, mgr, threadsListener, self)
	startThread(t, mgr, threadsWorker, "worker")
	startThread(t, mgr, threadsListener, "listener")

	branch, err := mgr.GetContainerProcessTree(threadsContainerID, threadsStep, false)
	require.NoError(t, err)
	require.Equal(t, []string{"init", "listener", "worker", "bash"}, chain(t, branch))

	// A step started afterwards still resolves through the full chain.
	startProcess(t, mgr, threadsLaterStep, threadsWorker, "go", "worker")
	branch, err = mgr.GetContainerProcessTree(threadsContainerID, threadsLaterStep, false)
	require.NoError(t, err)
	require.Equal(t, []string{"init", "listener", "worker", "go"}, chain(t, branch))
}

func TestManager_MainThreadExitStillRemovesTheProcess(t *testing.T) {
	cfg := config.Config{KubernetesMode: true, ExitCleanup: treeconfig.ExitCleanupConfig{
		MaxPendingExits: 100, CleanupInterval: time.Millisecond, CleanupDelay: 0,
	}}
	containerTree := containerprocesstree.NewContainerProcessTree()
	creator := processtreecreator.NewProcessTreeCreator(containerTree, cfg)
	mgr := NewProcessTreeManager(creator, containerTree, cfg)
	mgr.Start()
	defer mgr.Stop()

	require.NoError(t, mgr.ReportEvent(utils.ExecveEventType, &utils.StructEvent{
		ContainerID: threadsContainerID, Pid: threadsStep, Ppid: threadsWorker, Comm: "bash", Timestamp: time.Now().UnixNano(),
	}))
	require.Contains(t, mgr.GetPidList(), threadsStep)

	// The exit of the main thread (thread id equals process id) is a process exit.
	require.NoError(t, mgr.ReportEvent(utils.ExitEventType, &utils.StructEvent{
		ContainerID: threadsContainerID, Pid: threadsStep, Ppid: threadsWorker, PID64: pid64(threadsStep, threadsStep), Timestamp: time.Now().UnixNano(),
	}))
	require.Eventually(t, func() bool {
		for _, pid := range mgr.GetPidList() {
			if pid == threadsStep {
				return false
			}
		}
		return true
	}, 2*time.Second, 5*time.Millisecond)
}
