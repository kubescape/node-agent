package exporters

import (
	"sync"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/node-agent/pkg/processtree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testProcessIdentity(pid uint32) processIdentityKey {
	return processIdentityKey{pid: pid, startTimeNs: uint64(pid) * 1_000_000_000}
}

func testProcessTreeManager(pids ...uint32) *processtree.ProcessTreeManagerMock {
	ptm := processtree.NewProcessTreeManagerMock()
	for _, pid := range pids {
		ptm.SetProcessBootTimeNs(pid, testProcessIdentity(pid).startTimeNs)
	}
	return ptm
}

type switchingStartTimeManager struct {
	*processtree.ProcessTreeManagerMock
	mu     sync.Mutex
	calls  int
	before uint64
	after  uint64
}

func (m *switchingStartTimeManager) GetProcessBootTimeNs(pid uint32) uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	if m.calls == 1 {
		return m.before
	}
	return m.after
}

func createTestAlert(containerID string, alertName string) armotypes.RuntimeAlert {
	return armotypes.RuntimeAlert{
		Message:       alertName,
		ContainerID:   containerID,
		ContainerName: "test-container",
		PodName:       "test-pod",
		Namespace:     "test-ns",
		AlertName:     alertName,
		Timestamp:     time.Now(),
	}
}

func createTestProcessTree(pid uint32) armotypes.ProcessTree {
	return armotypes.ProcessTree{
		ProcessTree: armotypes.Process{
			PID:     pid,
			PPID:    1,
			Comm:    "test-process",
			Cmdline: "test-process --arg",
		},
	}
}

func TestContainerBulk_AddAlert(t *testing.T) {
	bulk := &containerBulk{
		containerID:        "container-123",
		alerts:             make([]armotypes.RuntimeAlert, 0),
		cloudServices:      make([]string, 0),
		maxSize:            50,
		timeoutDuration:    10 * time.Second,
		processTreeManager: testProcessTreeManager(100),
	}

	alert := createTestAlert("container-123", "test-alert-1")
	processTree := createTestProcessTree(100)

	bulk.addAlert(alert, processTree, []string{"aws-s3"})

	assert.Equal(t, 1, len(bulk.alerts))
	assert.NotNil(t, bulk.rootProcess, "Root process should be set")
	assert.Equal(t, uint32(100), bulk.rootProcess.PID)
	assert.NotNil(t, bulk.processMap, "Process map should be initialized")
	assert.Equal(t, 1, len(bulk.processMap), "Should have 1 process in map")
	assert.Equal(t, []string{"aws-s3"}, bulk.cloudServices)
	assert.False(t, bulk.firstAlertTime.IsZero())
}

func TestContainerBulk_AddMultipleAlerts(t *testing.T) {
	bulk := &containerBulk{
		containerID:        "container-123",
		alerts:             make([]armotypes.RuntimeAlert, 0),
		cloudServices:      make([]string, 0),
		maxSize:            50,
		timeoutDuration:    10 * time.Second,
		processTreeManager: testProcessTreeManager(100, 200),
	}

	// Add first alert
	alert1 := createTestAlert("container-123", "test-alert-1")
	processTree1 := createTestProcessTree(100)
	bulk.addAlert(alert1, processTree1, []string{"aws-s3"})

	// Add second alert with different process
	alert2 := createTestAlert("container-123", "test-alert-2")
	processTree2 := createTestProcessTree(200)
	bulk.addAlert(alert2, processTree2, []string{"azure-blob", "aws-s3"})

	assert.Equal(t, 2, len(bulk.alerts))
	// Cloud services should be merged and deduplicated
	assert.Contains(t, bulk.cloudServices, "aws-s3")
	assert.Contains(t, bulk.cloudServices, "azure-blob")
	// Process map should contain both processes plus synthetic root (PID 1)
	// since both test processes have PPID 1 and parent doesn't exist
	assert.Equal(t, 3, len(bulk.processMap), "Should have 3 processes in map (2 processes + synthetic root)")
	// Verify synthetic root exists
	syntheticRoot, hasSynthetic := bulk.processMap[syntheticRootKey]
	assert.True(t, hasSynthetic, "Should have synthetic root with PID 1")
	assert.Equal(t, "container-root", syntheticRoot.Comm, "Synthetic root should be named container-root")
	// Verify both processes are children of synthetic root
	assert.Equal(t, 2, len(syntheticRoot.ChildrenMap), "Synthetic root should have 2 children")
}

func TestContainerBulk_ChainMerging(t *testing.T) {
	bulk := &containerBulk{
		containerID:        "container-123",
		alerts:             make([]armotypes.RuntimeAlert, 0),
		cloudServices:      make([]string, 0),
		maxSize:            50,
		timeoutDuration:    10 * time.Second,
		processTreeManager: testProcessTreeManager(1, 10, 100, 101),
	}

	// Create a chain: PID 1 (init) -> PID 10 (bash) -> PID 100 (curl)
	chain1 := armotypes.ProcessTree{
		ProcessTree: armotypes.Process{
			PID:  1,
			PPID: 0,
			Comm: "init",
			ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
				{PID: 10}: {
					PID:  10,
					PPID: 1,
					Comm: "bash",
					ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
						{PID: 100}: {
							PID:         100,
							PPID:        10,
							Comm:        "curl",
							ChildrenMap: map[armotypes.CommPID]*armotypes.Process{},
						},
					},
				},
			},
		},
	}

	alert1 := createTestAlert("container-123", "test-alert-1")
	bulk.addAlert(alert1, chain1, nil)

	// Verify first chain is added correctly
	assert.Equal(t, 3, len(bulk.processMap), "Should have 3 processes after first chain")
	assert.Equal(t, uint32(1), bulk.rootProcess.PID, "Root should be PID 1")

	// Create a second chain with a branch: PID 1 -> PID 10 -> PID 101 (wget)
	chain2 := armotypes.ProcessTree{
		ProcessTree: armotypes.Process{
			PID:  1,
			PPID: 0,
			Comm: "init",
			ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
				{PID: 10}: {
					PID:  10,
					PPID: 1,
					Comm: "bash",
					ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
						{PID: 101}: {
							PID:         101,
							PPID:        10,
							Comm:        "wget",
							ChildrenMap: map[armotypes.CommPID]*armotypes.Process{},
						},
					},
				},
			},
		},
	}

	alert2 := createTestAlert("container-123", "test-alert-2")
	bulk.addAlert(alert2, chain2, nil)

	// Verify branch is created correctly
	assert.Equal(t, 4, len(bulk.processMap), "Should have 4 processes after second chain (branch created)")
	assert.Equal(t, uint32(1), bulk.rootProcess.PID, "Root should still be PID 1")

	// Verify bash (PID 10) has two children (PID 100 and PID 101)
	bash := bulk.processMap[testProcessIdentity(10)]
	assert.NotNil(t, bash, "Bash process should exist")
	assert.Equal(t, 2, len(bash.ChildrenMap), "Bash should have 2 children")
	assert.NotNil(t, bash.ChildrenMap[armotypes.CommPID{PID: 100}], "Should have curl child")
	assert.NotNil(t, bash.ChildrenMap[armotypes.CommPID{PID: 101}], "Should have wget child")
}

func TestContainerBulk_ProcessEnrichment(t *testing.T) {
	bulk := &containerBulk{
		containerID:        "container-123",
		alerts:             make([]armotypes.RuntimeAlert, 0),
		cloudServices:      make([]string, 0),
		maxSize:            50,
		timeoutDuration:    10 * time.Second,
		processTreeManager: testProcessTreeManager(100),
	}

	// First chain with minimal info
	chain1 := armotypes.ProcessTree{
		ProcessTree: armotypes.Process{
			PID:         100,
			PPID:        1,
			Comm:        "bash",
			ChildrenMap: map[armotypes.CommPID]*armotypes.Process{},
		},
	}

	alert1 := createTestAlert("container-123", "test-alert-1")
	bulk.addAlert(alert1, chain1, nil)

	// Second chain with additional info for same process
	chain2 := armotypes.ProcessTree{
		ProcessTree: armotypes.Process{
			PID:         100,
			PPID:        1,
			Comm:        "bash",
			Path:        "/bin/bash",
			Cmdline:     "bash -c 'echo test'",
			ChildrenMap: map[armotypes.CommPID]*armotypes.Process{},
		},
	}

	alert2 := createTestAlert("container-123", "test-alert-2")
	bulk.addAlert(alert2, chain2, nil)

	// Verify process was enriched, not duplicated
	assert.Equal(t, 1, len(bulk.processMap), "Should still have 1 process (enriched, not duplicated)")

	process := bulk.processMap[testProcessIdentity(100)]
	assert.Equal(t, "bash", process.Comm)
	assert.Equal(t, "/bin/bash", process.Path, "Path should be enriched")
	assert.Equal(t, "bash -c 'echo test'", process.Cmdline, "Cmdline should be enriched")
}

func TestContainerBulk_PIDReuseDetectedAsConflict(t *testing.T) {
	ptm := processtree.NewProcessTreeManagerMock()
	ptm.SetProcessBootTimeNs(100, 1_000_000_000)
	bulk := &containerBulk{
		containerID:        "container-123",
		processTreeManager: ptm,
		maxSize:            50,
		timeoutDuration:    10 * time.Second,
	}

	bulk.addAlert(createTestAlert("container-123", "alert-1"), armotypes.ProcessTree{ProcessTree: armotypes.Process{
		PID: 100, PPID: 0, Comm: "old", Path: "/old",
	}}, nil)

	assert.False(t, bulk.wouldConflict(armotypes.ProcessTree{ProcessTree: armotypes.Process{
		PID: 100, PPID: 0, Comm: "same", Path: "/same",
	}}), "the same incarnation can share a bulk")

	ptm.SetProcessBootTimeNs(100, 2_000_000_000)
	assert.True(t, bulk.wouldConflict(armotypes.ProcessTree{ProcessTree: armotypes.Process{
		PID: 100, PPID: 0, Comm: "new", Path: "/new",
	}}), "a reused pid with a new start time must move to a new bulk")
}

func TestContainerBulk_UnknownStartTimeDetectedAsConflict(t *testing.T) {
	bulk := &containerBulk{
		containerID:        "container-123",
		processTreeManager: processtree.NewProcessTreeManagerMock(),
		maxSize:            50,
		timeoutDuration:    10 * time.Second,
	}

	bulk.addAlert(createTestAlert("container-123", "alert-1"), armotypes.ProcessTree{ProcessTree: armotypes.Process{
		PID: 200, PPID: 0, Comm: "old", Path: "/old",
	}}, nil)
	assert.True(t, bulk.wouldConflict(armotypes.ProcessTree{ProcessTree: armotypes.Process{
		PID: 200, PPID: 0, Comm: "new", Path: "/new",
	}}), "unknown start times must never share a PID-keyed output tree")
}

func TestContainerBulk_UnknownStartTimeLinksWithinChain(t *testing.T) {
	bulk := &containerBulk{
		containerID:        "container-123",
		processTreeManager: processtree.NewProcessTreeManagerMock(),
		maxSize:            50,
		timeoutDuration:    10 * time.Second,
	}

	bulk.addAlert(createTestAlert("container-123", "alert-1"), armotypes.ProcessTree{ProcessTree: armotypes.Process{
		PID:  10,
		PPID: 0,
		Comm: "bash",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
			{PID: 100}: {PID: 100, PPID: 10, Comm: "curl"},
		},
	}}, nil)

	if assert.NotNil(t, bulk.rootProcess) {
		assert.Equal(t, uint32(10), bulk.rootProcess.PID)
		assert.Contains(t, bulk.rootProcess.ChildrenMap, armotypes.CommPID{PID: 100})
	}
	assert.Len(t, bulk.processMap, 2, "nodes in one chain still link when their start times are unknown")
}

func nextQueuedBulk(t *testing.T, queue chan *bulkQueueItem) *bulkQueueItem {
	t.Helper()
	select {
	case item := <-queue:
		return item
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for queued bulk")
		return nil
	}
}

func TestAlertBulkManager_AddAlertSeparatesPIDReuse(t *testing.T) {
	ptm := processtree.NewProcessTreeManagerMock()
	ptm.SetProcessBootTimeNs(100, 1_000_000_000)
	manager := NewAlertBulkManager(50, 10, 0, 0, 0, 0, func(string, []armotypes.RuntimeAlert, armotypes.ProcessTree, []string) error {
		return nil
	}, ptm)
	defer manager.Stop()

	manager.AddAlert(createTestAlert("container-123", "alert-1"), armotypes.ProcessTree{ProcessTree: armotypes.Process{
		PID: 100, PPID: 0, Comm: "old", Path: "/old",
	}}, nil)
	ptm.SetProcessBootTimeNs(100, 2_000_000_000)
	manager.AddAlert(createTestAlert("container-123", "alert-2"), armotypes.ProcessTree{ProcessTree: armotypes.Process{
		PID: 100, PPID: 0, Comm: "new", Path: "/new",
	}}, nil)
	manager.FlushAll()

	first := nextQueuedBulk(t, manager.sendQueue)
	second := nextQueuedBulk(t, manager.sendQueue)
	assert.Equal(t, "alert-1", first.alerts[0].AlertName)
	assert.Equal(t, "old", first.processTree.ProcessTree.Comm, "previous incarnation keeps its flushed process tree")
	assert.Equal(t, "alert-2", second.alerts[0].AlertName)
	assert.Equal(t, "new", second.processTree.ProcessTree.Comm, "reused pid is delivered in a separate bulk")
}

func TestAlertBulkManager_UsesSameIdentitySnapshotForConflictAndMerge(t *testing.T) {
	base := processtree.NewProcessTreeManagerMock()
	for _, pid := range []uint32{100, 101, 102} {
		base.SetProcessBootTimeNs(pid, 1_000_000_000)
	}
	manager := NewAlertBulkManager(50, 10, 0, 0, 0, 0, func(string, []armotypes.RuntimeAlert, armotypes.ProcessTree, []string) error {
		return nil
	}, base)
	defer manager.Stop()

	firstTree := armotypes.ProcessTree{ProcessTree: armotypes.Process{
		PID: 100, PPID: 0, Comm: "root",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
			{PID: 101}: {PID: 101, PPID: 100, Comm: "old-child"},
		},
	}}
	secondTree := armotypes.ProcessTree{ProcessTree: armotypes.Process{
		PID: 100, PPID: 0, Comm: "root",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
			{PID: 102}: {PID: 102, PPID: 100, Comm: "new-child"},
		},
	}}
	manager.AddAlert(createTestAlert("container-123", "alert-1"), firstTree, nil)

	switcher := &switchingStartTimeManager{
		ProcessTreeManagerMock: base,
		before:                 1_000_000_000,
		after:                  2_000_000_000,
	}
	manager.Lock()
	manager.processTreeManager = switcher
	manager.bulks["container-123"].processTreeManager = switcher
	manager.Unlock()

	manager.AddAlert(createTestAlert("container-123", "alert-2"), secondTree, nil)
	manager.FlushAll()

	bulk := nextQueuedBulk(t, manager.sendQueue)
	require.Len(t, bulk.alerts, 2)
	require.Equal(t, uint32(100), bulk.processTree.ProcessTree.PID, "the merge must use the identity resolved for the conflict check")
	assert.Contains(t, bulk.processTree.ProcessTree.ChildrenMap, armotypes.CommPID{PID: 101})
	assert.Contains(t, bulk.processTree.ProcessTree.ChildrenMap, armotypes.CommPID{PID: 102})
}

func TestAlertBulkManager_UnknownStartTimeFlushesConflictingTrees(t *testing.T) {
	manager := NewAlertBulkManager(50, 10, 0, 0, 0, 0, func(string, []armotypes.RuntimeAlert, armotypes.ProcessTree, []string) error {
		return nil
	}, processtree.NewProcessTreeManagerMock())
	defer manager.Stop()

	firstTree := armotypes.ProcessTree{ProcessTree: armotypes.Process{
		PID: 10, PPID: 0, Comm: "root",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
			{PID: 100}: {PID: 100, PPID: 10, Comm: "old-child"},
		},
	}}
	secondTree := armotypes.ProcessTree{ProcessTree: armotypes.Process{
		PID: 10, PPID: 0, Comm: "root",
		ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
			{PID: 101}: {PID: 101, PPID: 10, Comm: "new-child"},
		},
	}}

	manager.AddAlert(createTestAlert("container-123", "alert-1"), firstTree, nil)
	manager.AddAlert(createTestAlert("container-123", "alert-2"), secondTree, nil)
	manager.FlushAll()

	first := nextQueuedBulk(t, manager.sendQueue)
	second := nextQueuedBulk(t, manager.sendQueue)
	assert.Equal(t, "alert-1", first.alerts[0].AlertName)
	assert.Equal(t, uint32(10), first.processTree.ProcessTree.PID)
	assert.Contains(t, first.processTree.ProcessTree.ChildrenMap, armotypes.CommPID{PID: 100})
	assert.NotContains(t, first.processTree.ProcessTree.ChildrenMap, armotypes.CommPID{PID: 101})
	assert.Equal(t, "alert-2", second.alerts[0].AlertName)
	assert.Equal(t, uint32(10), second.processTree.ProcessTree.PID)
	assert.Contains(t, second.processTree.ProcessTree.ChildrenMap, armotypes.CommPID{PID: 101})
	assert.NotContains(t, second.processTree.ProcessTree.ChildrenMap, armotypes.CommPID{PID: 100})
}

func TestContainerBulk_ShouldFlushSize(t *testing.T) {
	bulk := &containerBulk{
		containerID:     "container-123",
		alerts:          make([]armotypes.RuntimeAlert, 0, 5),
		cloudServices:   make([]string, 0),
		maxSize:         5,
		timeoutDuration: 10 * time.Second,
	}

	// Add 4 alerts - should not flush
	for i := range 4 {
		alert := createTestAlert("container-123", "test-alert")
		processTree := createTestProcessTree(uint32(100 + i))
		bulk.addAlert(alert, processTree, nil)
	}
	assert.False(t, bulk.shouldFlush(), "Should not flush with 4 alerts when max is 5")

	// Add 5th alert - should flush
	alert := createTestAlert("container-123", "test-alert")
	processTree := createTestProcessTree(105)
	bulk.addAlert(alert, processTree, nil)
	assert.True(t, bulk.shouldFlush(), "Should flush with 5 alerts when max is 5")
}

func TestContainerBulk_ShouldFlushTimeout(t *testing.T) {
	bulk := &containerBulk{
		containerID:     "container-123",
		alerts:          make([]armotypes.RuntimeAlert, 0),
		cloudServices:   make([]string, 0),
		maxSize:         50,
		timeoutDuration: 100 * time.Millisecond,
		firstAlertTime:  time.Now().Add(-200 * time.Millisecond), // Set to past
	}

	// Add one alert
	alert := createTestAlert("container-123", "test-alert")
	processTree := createTestProcessTree(100)
	bulk.addAlert(alert, processTree, nil)

	// Should flush due to timeout
	assert.True(t, bulk.shouldFlush(), "Should flush due to timeout")
}

func TestContainerBulk_Flush(t *testing.T) {
	bulk := &containerBulk{
		containerID:     "container-123",
		alerts:          make([]armotypes.RuntimeAlert, 0),
		cloudServices:   make([]string, 0),
		maxSize:         50,
		timeoutDuration: 10 * time.Second,
	}

	// Add alerts
	for i := range 3 {
		alert := createTestAlert("container-123", "test-alert")
		processTree := createTestProcessTree(uint32(100 + i))
		bulk.addAlert(alert, processTree, []string{"service-" + string(rune(i))})
	}

	alerts, processTree, cloudServices := bulk.flush()

	assert.Equal(t, 3, len(alerts))
	assert.NotNil(t, processTree)
	assert.Greater(t, len(cloudServices), 0)

	// Bulk should be reset
	assert.Equal(t, 0, len(bulk.alerts))
	assert.Nil(t, bulk.rootProcess, "Root process should be cleared")
	assert.Nil(t, bulk.processMap, "Process map should be cleared")
	assert.Equal(t, 0, len(bulk.cloudServices))
	assert.True(t, bulk.firstAlertTime.IsZero())
}

func TestAlertBulkManager_AddAlert(t *testing.T) {
	sendCount := 0
	var sendMutex sync.Mutex
	sendFunc := func(containerID string, alerts []armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string) error {
		sendMutex.Lock()
		defer sendMutex.Unlock()
		sendCount++
		return nil
	}

	manager := NewAlertBulkManager(50, 10, 0, 0, 0, 0, sendFunc) // Use defaults for queue params
	manager.Start()
	defer manager.Stop()

	alert := createTestAlert("container-123", "test-alert")
	processTree := createTestProcessTree(100)

	manager.AddAlert(alert, processTree, []string{"aws-s3"})

	assert.Equal(t, 1, manager.GetBulkCount())
}

func TestAlertBulkManager_FlushOnSizeLimit(t *testing.T) {
	sendCount := 0
	var sendMutex sync.Mutex
	var sentAlerts []armotypes.RuntimeAlert
	sendFunc := func(containerID string, alerts []armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string) error {
		sendMutex.Lock()
		defer sendMutex.Unlock()
		sendCount++
		sentAlerts = alerts
		return nil
	}

	manager := NewAlertBulkManager(5, 10, 0, 0, 0, 0, sendFunc) // Use defaults for queue params
	manager.Start()
	defer manager.Stop()

	containerID := "container-123"

	// Add 5 alerts - should trigger immediate flush
	for i := range 5 {
		alert := createTestAlert(containerID, "test-alert")
		processTree := createTestProcessTree(uint32(100 + i))
		manager.AddAlert(alert, processTree, nil)
	}

	// Give some time for flush to complete
	time.Sleep(100 * time.Millisecond)

	sendMutex.Lock()
	assert.Equal(t, 1, sendCount, "Should have sent one bulk")
	assert.Equal(t, 5, len(sentAlerts), "Should have sent 5 alerts")
	sendMutex.Unlock()

	// Bulk should be removed after flush
	assert.Equal(t, 0, manager.GetBulkCount())
}

func TestAlertBulkManager_FlushOnTimeout(t *testing.T) {
	sendCount := 0
	var sendMutex sync.Mutex
	sendFunc := func(containerID string, alerts []armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string) error {
		sendMutex.Lock()
		defer sendMutex.Unlock()
		sendCount++
		return nil
	}

	manager := NewAlertBulkManager(50, 2, 0, 0, 0, 0, sendFunc) // 2 second timeout, use defaults for queue params
	manager.Start()
	defer manager.Stop()

	containerID := "container-123"

	// Add 1 alert
	alert := createTestAlert(containerID, "test-alert")
	processTree := createTestProcessTree(100)
	manager.AddAlert(alert, processTree, nil)

	assert.Equal(t, 1, manager.GetBulkCount())

	// Wait for timeout (2 seconds + 1 second check interval)
	time.Sleep(3500 * time.Millisecond)

	sendMutex.Lock()
	defer sendMutex.Unlock()
	assert.Equal(t, 1, sendCount, "Should have sent one bulk after timeout")
}

func TestAlertBulkManager_MultipleContainers(t *testing.T) {
	sendCount := 0
	var sendMutex sync.Mutex
	containerSends := make(map[string]int)

	sendFunc := func(containerID string, alerts []armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string) error {
		sendMutex.Lock()
		defer sendMutex.Unlock()
		sendCount++
		containerSends[containerID]++
		return nil
	}

	manager := NewAlertBulkManager(5, 10, 0, 0, 0, 0, sendFunc) // Use defaults for queue params
	manager.Start()
	defer manager.Stop()

	// Add alerts for container 1
	for i := range 5 {
		alert := createTestAlert("container-1", "test-alert")
		processTree := createTestProcessTree(uint32(100 + i))
		manager.AddAlert(alert, processTree, nil)
	}

	// Add alerts for container 2
	for i := range 5 {
		alert := createTestAlert("container-2", "test-alert")
		processTree := createTestProcessTree(uint32(200 + i))
		manager.AddAlert(alert, processTree, nil)
	}

	// Give some time for flush to complete
	time.Sleep(100 * time.Millisecond)

	sendMutex.Lock()
	assert.Equal(t, 2, sendCount, "Should have sent two bulks (one per container)")
	assert.Equal(t, 1, containerSends["container-1"])
	assert.Equal(t, 1, containerSends["container-2"])
	sendMutex.Unlock()
}

func TestAlertBulkManager_FlushContainer(t *testing.T) {
	sendCount := 0
	var sendMutex sync.Mutex
	var flushedContainerID string

	sendFunc := func(containerID string, alerts []armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string) error {
		sendMutex.Lock()
		defer sendMutex.Unlock()
		sendCount++
		flushedContainerID = containerID
		return nil
	}

	manager := NewAlertBulkManager(50, 10, 0, 0, 0, 0, sendFunc) // Use defaults for queue params
	manager.Start()
	defer manager.Stop()

	containerID := "container-123"

	// Add alerts
	for i := range 3 {
		alert := createTestAlert(containerID, "test-alert")
		processTree := createTestProcessTree(uint32(100 + i))
		manager.AddAlert(alert, processTree, nil)
	}

	assert.Equal(t, 1, manager.GetBulkCount())

	// Flush specific container
	manager.FlushContainer(containerID)

	// Give some time for flush to complete
	time.Sleep(100 * time.Millisecond)

	sendMutex.Lock()
	assert.Equal(t, 1, sendCount)
	assert.Equal(t, containerID, flushedContainerID)
	sendMutex.Unlock()

	assert.Equal(t, 0, manager.GetBulkCount())
}

func TestAlertBulkManager_FlushAll(t *testing.T) {
	sendCount := 0
	var sendMutex sync.Mutex

	sendFunc := func(containerID string, alerts []armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string) error {
		sendMutex.Lock()
		defer sendMutex.Unlock()
		sendCount++
		return nil
	}

	manager := NewAlertBulkManager(50, 10, 0, 0, 0, 0, sendFunc) // Use defaults for queue params
	manager.Start()
	defer manager.Stop()

	// Add alerts for multiple containers
	for c := range 3 {
		containerID := "container-" + string(rune('1'+c))
		for i := range 2 {
			alert := createTestAlert(containerID, "test-alert")
			processTree := createTestProcessTree(uint32(100 + i))
			manager.AddAlert(alert, processTree, nil)
		}
	}

	assert.Equal(t, 3, manager.GetBulkCount())

	// Flush all
	manager.FlushAll()

	// Give some time for flush to complete
	time.Sleep(100 * time.Millisecond)

	sendMutex.Lock()
	assert.Equal(t, 3, sendCount, "Should have flushed all 3 containers")
	sendMutex.Unlock()

	assert.Equal(t, 0, manager.GetBulkCount())
}

func TestAlertBulkManager_EmptyContainerID(t *testing.T) {
	sendCount := 0
	sendFunc := func(containerID string, alerts []armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string) error {
		sendCount++
		return nil
	}

	manager := NewAlertBulkManager(50, 10, 0, 0, 0, 0, sendFunc) // Use defaults for queue params
	manager.Start()
	defer manager.Stop()

	// Add alert with empty container ID
	alert := createTestAlert("", "test-alert")
	processTree := createTestProcessTree(100)
	manager.AddAlert(alert, processTree, nil)

	// Should not create a bulk
	assert.Equal(t, 0, manager.GetBulkCount())
	assert.Equal(t, 0, sendCount)
}

func TestAlertBulkManager_RaceConditionProtection(t *testing.T) {
	// This test verifies that concurrent AddAlert calls and background flush
	// don't cause double-flushing of the same bulk
	sendCount := 0
	var sendMutex sync.Mutex
	sentBulks := make(map[string]int) // containerID -> number of times flushed

	sendFunc := func(containerID string, alerts []armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string) error {
		sendMutex.Lock()
		defer sendMutex.Unlock()
		sendCount++
		sentBulks[containerID]++
		return nil
	}

	manager := NewAlertBulkManager(5, 1, 0, 0, 0, 0, sendFunc) // Small size and timeout, use defaults for queue params
	manager.Start()
	defer manager.Stop()

	containerID := "race-test-container"

	// Use WaitGroup to coordinate goroutines
	var wg sync.WaitGroup

	// Goroutine 1: Add alerts rapidly to trigger size-based flush
	wg.Go(func() {
		for i := range 5 {
			alert := createTestAlert(containerID, "test-alert")
			processTree := createTestProcessTree(uint32(100 + i))
			manager.AddAlert(alert, processTree, nil)
			time.Sleep(10 * time.Millisecond)
		}
	})

	// Goroutine 2: Add alerts to a different bulk
	wg.Go(func() {
		for i := range 3 {
			alert := createTestAlert("container-2", "test-alert")
			processTree := createTestProcessTree(uint32(200 + i))
			manager.AddAlert(alert, processTree, nil)
			time.Sleep(10 * time.Millisecond)
		}
	})

	// Wait for goroutines to complete
	wg.Wait()

	// Wait for background flush to potentially trigger
	time.Sleep(2 * time.Second)

	sendMutex.Lock()
	defer sendMutex.Unlock()

	// Each container should have been flushed exactly once
	// Even though both size limit and timeout could have triggered
	assert.LessOrEqual(t, sentBulks[containerID], 1, "Container should be flushed at most once")
	assert.LessOrEqual(t, sentBulks["container-2"], 1, "Container-2 should be flushed at most once")

	// Total sends should equal number of unique containers that were flushed
	assert.Equal(t, len(sentBulks), sendCount, "Total sends should match unique containers flushed")
}

// ==================== SEND QUEUE TESTS ====================

func TestSendQueue_SuccessfulSendThroughQueue(t *testing.T) {
	sendCount := 0
	var sendMutex sync.Mutex
	receivedContainers := make([]string, 0)

	sendFunc := func(containerID string, alerts []armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string) error {
		sendMutex.Lock()
		defer sendMutex.Unlock()
		sendCount++
		receivedContainers = append(receivedContainers, containerID)
		return nil
	}

	manager := NewAlertBulkManager(5, 10, 0, 0, 0, 0, sendFunc) // Use defaults for queue params
	manager.Start()
	defer manager.Stop()

	// Add alerts to trigger flush
	for i := range 5 {
		alert := createTestAlert("container-1", "test-alert")
		processTree := createTestProcessTree(uint32(100 + i))
		manager.AddAlert(alert, processTree, nil)
	}

	// Wait for async processing
	time.Sleep(500 * time.Millisecond)

	sendMutex.Lock()
	defer sendMutex.Unlock()

	// Verify send occurred
	assert.Equal(t, 1, sendCount, "Should have sent one bulk")
	assert.Contains(t, receivedContainers, "container-1")
}

func TestSendQueue_RetryOnFailure(t *testing.T) {
	sendAttempts := 0
	var sendMutex sync.Mutex
	failUntilAttempt := 2 // Fail first 2 attempts, succeed on 3rd

	sendFunc := func(containerID string, alerts []armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string) error {
		sendMutex.Lock()
		defer sendMutex.Unlock()
		sendAttempts++
		if sendAttempts < failUntilAttempt {
			return assert.AnError // Simulate failure
		}
		return nil // Success
	}

	manager := NewAlertBulkManager(5, 10, 1000, 3, 100, 5000, sendFunc) // Fast retries for testing
	manager.Start()
	defer manager.Stop()

	// Add alerts to trigger flush
	for i := range 5 {
		alert := createTestAlert("container-1", "test-alert")
		processTree := createTestProcessTree(uint32(100 + i))
		manager.AddAlert(alert, processTree, nil)
	}

	// Wait for retries to complete
	time.Sleep(2 * time.Second)

	sendMutex.Lock()
	defer sendMutex.Unlock()

	// Verify retries occurred
	assert.GreaterOrEqual(t, sendAttempts, failUntilAttempt, "Should have retried until success")
}

func TestSendQueue_MaxRetriesExceeded(t *testing.T) {
	sendAttempts := 0
	var sendMutex sync.Mutex

	sendFunc := func(containerID string, alerts []armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string) error {
		sendMutex.Lock()
		defer sendMutex.Unlock()
		sendAttempts++
		return assert.AnError // Always fail
	}

	manager := NewAlertBulkManager(5, 10, 1000, 3, 100, 5000, sendFunc) // Max 3 retries, fast delays
	manager.Start()
	defer manager.Stop()

	// Add alerts to trigger flush
	for i := range 5 {
		alert := createTestAlert("container-1", "test-alert")
		processTree := createTestProcessTree(uint32(100 + i))
		manager.AddAlert(alert, processTree, nil)
	}

	// Wait for all retries to exhaust
	time.Sleep(3 * time.Second)

	sendMutex.Lock()
	defer sendMutex.Unlock()

	// Verify gave up after max retries (1 initial + 3 retries = 4 total attempts)
	assert.Equal(t, 4, sendAttempts, "Should have attempted 1 initial + 3 retries")
}

func TestSendQueue_QueueFullHandling(t *testing.T) {
	var blockMutex sync.Mutex
	blockMutex.Lock() // Lock to block sending

	sendFunc := func(containerID string, alerts []armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string) error {
		blockMutex.Lock()
		defer blockMutex.Unlock()
		return nil
	}

	// Create manager with very small queue
	manager := NewAlertBulkManager(5, 10, 2, 0, 100, 5000, sendFunc) // Queue size of 2
	manager.Start()
	defer func() {
		blockMutex.Unlock() // Unblock to allow graceful shutdown
		manager.Stop()
	}()

	// Try to enqueue more items than queue can hold
	for i := range 10 {
		for j := range 5 {
			alert := createTestAlert("container-"+string(rune('1'+i)), "test-alert")
			processTree := createTestProcessTree(uint32(100 + j))
			manager.AddAlert(alert, processTree, nil)
		}
	}

	// Wait for enqueue attempts
	time.Sleep(2 * time.Second)

	// Queue should have been full, so some bulks were dropped (verified via logs)
}

func TestSendQueue_GracefulShutdownWithDrain(t *testing.T) {
	sendCount := 0
	var sendMutex sync.Mutex
	receivedContainers := make([]string, 0)

	sendFunc := func(containerID string, alerts []armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string) error {
		time.Sleep(50 * time.Millisecond) // Simulate slow send
		sendMutex.Lock()
		defer sendMutex.Unlock()
		sendCount++
		receivedContainers = append(receivedContainers, containerID)
		return nil
	}

	manager := NewAlertBulkManager(5, 10, 0, 0, 0, 0, sendFunc) // Use defaults for queue params
	manager.Start()

	// Enqueue several bulks
	for i := range 3 {
		for j := range 5 {
			alert := createTestAlert("container-"+string(rune('1'+i)), "test-alert")
			processTree := createTestProcessTree(uint32(100 + j))
			manager.AddAlert(alert, processTree, nil)
		}
	}

	// Give a moment for enqueuing
	time.Sleep(100 * time.Millisecond)

	// Stop should drain the queue
	manager.Stop()

	sendMutex.Lock()
	defer sendMutex.Unlock()

	// All bulks should have been sent
	assert.Equal(t, 3, sendCount, "All enqueued bulks should be sent during drain")
}

func TestSendQueue_ConcurrentEnqueueing(t *testing.T) {
	sendCount := 0
	var sendMutex sync.Mutex

	sendFunc := func(containerID string, alerts []armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string) error {
		sendMutex.Lock()
		defer sendMutex.Unlock()
		sendCount++
		return nil
	}

	manager := NewAlertBulkManager(5, 10, 0, 0, 0, 0, sendFunc) // Use defaults for queue params
	manager.Start()
	defer manager.Stop()

	// Multiple goroutines adding alerts concurrently
	var wg sync.WaitGroup
	numGoroutines := 10
	alertsPerGoroutine := 5

	for i := range numGoroutines {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range alertsPerGoroutine {
				alert := createTestAlert("container-"+string(rune('A'+id)), "test-alert")
				processTree := createTestProcessTree(uint32(100 + j))
				manager.AddAlert(alert, processTree, nil)
			}
		}(i)
	}

	wg.Wait()

	// Wait for async processing
	time.Sleep(1 * time.Second)

	sendMutex.Lock()
	defer sendMutex.Unlock()

	// Verify all bulks were sent
	assert.Equal(t, numGoroutines, sendCount, "Should have sent one bulk per container")
}

func TestSendQueue_ExponentialBackoff(t *testing.T) {
	sendAttempts := 0
	attemptTimes := make([]time.Time, 0)
	var sendMutex sync.Mutex

	sendFunc := func(containerID string, alerts []armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string) error {
		sendMutex.Lock()
		defer sendMutex.Unlock()
		sendAttempts++
		attemptTimes = append(attemptTimes, time.Now())
		if sendAttempts < 4 {
			return assert.AnError // Fail first 3 attempts
		}
		return nil
	}

	manager := NewAlertBulkManager(5, 10, 1000, 3, 200, 5000, sendFunc) // 200ms base delay
	manager.Start()
	defer manager.Stop()

	// Add alerts to trigger flush
	for i := range 5 {
		alert := createTestAlert("container-1", "test-alert")
		processTree := createTestProcessTree(uint32(100 + i))
		manager.AddAlert(alert, processTree, nil)
	}

	// Wait for retries to complete
	time.Sleep(3 * time.Second)

	sendMutex.Lock()
	defer sendMutex.Unlock()

	// Verify exponential backoff occurred
	assert.Equal(t, 4, sendAttempts, "Should have 1 initial + 3 retries")
	assert.GreaterOrEqual(t, len(attemptTimes), 4)

	// Check delays between attempts (allowing some tolerance)
	if len(attemptTimes) >= 4 {
		// First retry should be ~200ms after initial
		delay1 := attemptTimes[1].Sub(attemptTimes[0])
		assert.Greater(t, delay1, 150*time.Millisecond, "First retry delay should be ~200ms")
		assert.Less(t, delay1, 400*time.Millisecond)

		// Second retry should be ~400ms after first retry
		delay2 := attemptTimes[2].Sub(attemptTimes[1])
		assert.Greater(t, delay2, 300*time.Millisecond, "Second retry delay should be ~400ms")
		assert.Less(t, delay2, 600*time.Millisecond)
	}
}

func TestSendQueue_FIFOOrderingWithRetry(t *testing.T) {
	// This test verifies that FIFO ordering is maintained even when retries occur
	sendOrder := make([]string, 0)
	var sendMutex sync.Mutex
	failFirstBulk := true

	sendFunc := func(containerID string, alerts []armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string) error {
		sendMutex.Lock()
		defer sendMutex.Unlock()

		// Fail the first bulk on its first attempt only
		if containerID == "container-1" && failFirstBulk {
			failFirstBulk = false
			return assert.AnError
		}

		// Record successful send order
		sendOrder = append(sendOrder, containerID)
		return nil
	}

	manager := NewAlertBulkManager(5, 10, 1000, 3, 100, 5000, sendFunc) // Fast retry for testing
	manager.Start()
	defer manager.Stop()

	// Enqueue three bulks in order: container-1, container-2, container-3
	for i := 1; i <= 3; i++ {
		for j := range 5 {
			alert := createTestAlert("container-"+string(rune('0'+i)), "test-alert")
			processTree := createTestProcessTree(uint32(100*i + j))
			manager.AddAlert(alert, processTree, nil)
		}
		time.Sleep(10 * time.Millisecond) // Small delay to ensure ordering
	}

	// Wait for all to process
	time.Sleep(2 * time.Second)

	sendMutex.Lock()
	defer sendMutex.Unlock()

	// Verify FIFO ordering is maintained despite container-1 retry
	// Expected: container-1 (retry succeeds), container-2, container-3
	assert.Equal(t, 3, len(sendOrder), "Should have sent 3 bulks")
	assert.Equal(t, "container-1", sendOrder[0], "container-1 should be sent first (after retry)")
	assert.Equal(t, "container-2", sendOrder[1], "container-2 should be sent second")
	assert.Equal(t, "container-3", sendOrder[2], "container-3 should be sent third")
}

// TestContainerBulk_MultipleIndependentRoots verifies that multiple independent process trees
// (with different root PIDs) are all included in the merged tree
func TestContainerBulk_MultipleIndependentRoots(t *testing.T) {
	bulk := &containerBulk{
		maxSize:         10,
		timeoutDuration: 10 * time.Second,
		alerts:          make([]armotypes.RuntimeAlert, 0),
		processMap:      make(map[processIdentityKey]*armotypes.Process),
	}

	// Add first alert with process chain starting from PID 1000
	alert1 := createTestAlert("container-1", "alert-1")
	processTree1 := armotypes.ProcessTree{
		ProcessTree: armotypes.Process{
			PID:  1000,
			PPID: 0,
			Comm: "init-1",
			ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
				{PID: 1001}: {
					PID:  1001,
					PPID: 1000,
					Comm: "child-1",
				},
			},
		},
	}
	bulk.addAlert(alert1, processTree1, nil)

	// Add second alert with INDEPENDENT process chain starting from PID 2000
	alert2 := createTestAlert("container-1", "alert-2")
	processTree2 := armotypes.ProcessTree{
		ProcessTree: armotypes.Process{
			PID:  2000,
			PPID: 0,
			Comm: "init-2",
			ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
				{PID: 2001}: {
					PID:  2001,
					PPID: 2000,
					Comm: "child-2",
				},
			},
		},
	}
	bulk.addAlert(alert2, processTree2, nil)

	// Add third alert with ANOTHER independent process chain starting from PID 3000
	alert3 := createTestAlert("container-1", "alert-3")
	processTree3 := armotypes.ProcessTree{
		ProcessTree: armotypes.Process{
			PID:  3000,
			PPID: 0,
			Comm: "init-3",
			ChildrenMap: map[armotypes.CommPID]*armotypes.Process{
				{PID: 3001}: {
					PID:  3001,
					PPID: 3000,
					Comm: "child-3",
				},
			},
		},
	}
	bulk.addAlert(alert3, processTree3, nil)

	// Flush and get merged tree
	alerts, mergedTree, _ := bulk.flush()

	// Verify all alerts are included
	assert.Equal(t, 3, len(alerts), "Should have 3 alerts")

	// Verify merged tree has synthetic root (PID 1)
	assert.Equal(t, uint32(1), mergedTree.ProcessTree.PID, "Root should be synthetic root with PID 1")
	assert.Equal(t, "container-root", mergedTree.ProcessTree.Comm, "Root should be named container-root")

	// Verify all three independent roots are children of synthetic root
	assert.NotNil(t, mergedTree.ProcessTree.ChildrenMap, "Synthetic root should have children")
	assert.Equal(t, 3, len(mergedTree.ProcessTree.ChildrenMap), "Synthetic root should have 3 children (the 3 independent roots)")

	// Verify each independent root is present
	root1, has1 := mergedTree.ProcessTree.ChildrenMap[armotypes.CommPID{PID: 1000}]
	assert.True(t, has1, "PID 1000 should be child of synthetic root")
	assert.Equal(t, "init-1", root1.Comm, "PID 1000 should have correct comm")

	root2, has2 := mergedTree.ProcessTree.ChildrenMap[armotypes.CommPID{PID: 2000}]
	assert.True(t, has2, "PID 2000 should be child of synthetic root")
	assert.Equal(t, "init-2", root2.Comm, "PID 2000 should have correct comm")

	root3, has3 := mergedTree.ProcessTree.ChildrenMap[armotypes.CommPID{PID: 3000}]
	assert.True(t, has3, "PID 3000 should be child of synthetic root")
	assert.Equal(t, "init-3", root3.Comm, "PID 3000 should have correct comm")

	// Verify children of each root are preserved
	assert.NotNil(t, root1.ChildrenMap, "PID 1000 should have children")
	assert.Equal(t, 1, len(root1.ChildrenMap), "PID 1000 should have 1 child")
	child1, hasChild1 := root1.ChildrenMap[armotypes.CommPID{PID: 1001}]
	assert.True(t, hasChild1, "PID 1001 should be child of 1000")
	assert.Equal(t, "child-1", child1.Comm, "Child should have correct comm")

	assert.NotNil(t, root2.ChildrenMap, "PID 2000 should have children")
	assert.Equal(t, 1, len(root2.ChildrenMap), "PID 2000 should have 1 child")

	assert.NotNil(t, root3.ChildrenMap, "PID 3000 should have children")
	assert.Equal(t, 1, len(root3.ChildrenMap), "PID 3000 should have 1 child")
}
