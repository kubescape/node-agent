package exporters

import (
	"context"
	"errors"
	"math"
	"sync"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/processtree"
	"github.com/kubescape/node-agent/pkg/utils"
)

const syntheticRootPID uint32 = 1

type processIdentityKey struct {
	pid         uint32
	startTimeNs uint64
	unknownID   uint64
}

var syntheticRootKey = processIdentityKey{pid: syntheticRootPID, unknownID: ^uint64(0)}

// processIdentitySnapshot holds the start times of every PID touched by one
// alert's process tree, including parents outside the chain. Taking it once
// keeps the conflict check, chain merge and external-parent lookup on the same
// process incarnations even if the creator updates a PID's identity mid-flight.
type processIdentitySnapshot map[uint32]uint64

func takeProcessIdentitySnapshot(processTreeManager processtree.ProcessTreeManager, processTree armotypes.ProcessTree) processIdentitySnapshot {
	snapshot := make(processIdentitySnapshot)
	if processTreeManager == nil || processTree.ProcessTree.PID == 0 {
		return snapshot
	}

	processTree.ProcessTree.MigrateToMap()
	for _, node := range utils.FlattenChainToList(&processTree.ProcessTree) {
		if node == nil {
			continue
		}
		for _, pid := range []uint32{node.PID, node.PPID} {
			if pid == 0 {
				continue
			}
			if _, seen := snapshot[pid]; !seen {
				snapshot[pid] = processTreeManager.GetProcessBootTimeNs(pid)
			}
		}
	}
	return snapshot
}

// containerBulk holds alerts for a single container
type containerBulk struct {
	sync.Mutex
	containerID        string
	alerts             []armotypes.RuntimeAlert
	processMap         map[processIdentityKey]*armotypes.Process // Incremental map keyed by process incarnation
	rootProcess        *armotypes.Process                        // Root of merged tree
	syntheticRoot      *armotypes.Process
	processTreeManager processtree.ProcessTreeManager
	nextUnknownID      uint64
	cloudServices      []string
	firstAlertTime     time.Time
	maxSize            int
	timeoutDuration    time.Duration
}

// shouldFlush returns true if the bulk should be flushed based on size or timeout
func (cb *containerBulk) shouldFlush() bool {
	cb.Lock()
	defer cb.Unlock()

	// Check size limit
	if len(cb.alerts) >= cb.maxSize {
		return true
	}

	// Check timeout
	if !cb.firstAlertTime.IsZero() && time.Since(cb.firstAlertTime) >= cb.timeoutDuration {
		return true
	}

	return false
}

// wouldConflict reports whether merging processTree would put two incarnations
// of one PID in the output tree. armotypes.Process keys children by PID alone,
// so such a chain cannot share one bulk with the existing chains.
func (cb *containerBulk) wouldConflict(processTree armotypes.ProcessTree) bool {
	return cb.wouldConflictWithSnapshot(processTree, takeProcessIdentitySnapshot(cb.processTreeManager, processTree))
}

func (cb *containerBulk) wouldConflictWithSnapshot(processTree armotypes.ProcessTree, snapshot processIdentitySnapshot) bool {
	cb.Lock()
	defer cb.Unlock()

	if len(cb.processMap) == 0 || processTree.ProcessTree.PID == 0 {
		return false
	}

	processTree.ProcessTree.MigrateToMap()
	for _, node := range utils.FlattenChainToList(&processTree.ProcessTree) {
		if node == nil || node.PID == 0 {
			continue
		}

		startTimeNs := snapshot[node.PID]
		for existingKey := range cb.processMap {
			if existingKey.pid != node.PID {
				continue
			}
			if startTimeNs != 0 && existingKey == (processIdentityKey{pid: node.PID, startTimeNs: startTimeNs}) {
				continue
			}
			return true
		}
	}
	return false
}

// addAlert adds an alert to the bulk and merges its process chain
// Optimized for chain-structured process trees (container init -> parent -> ... -> offending process)
func (cb *containerBulk) addAlert(alert armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string) {
	cb.addAlertWithSnapshot(alert, processTree, cloudServices, takeProcessIdentitySnapshot(cb.processTreeManager, processTree))
}

func (cb *containerBulk) addAlertWithSnapshot(alert armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string, snapshot processIdentitySnapshot) {
	cb.Lock()
	defer cb.Unlock()

	// Add alert (maintains temporal order since alerts are added sequentially)
	cb.alerts = append(cb.alerts, alert)

	// Set first alert time if this is the first alert
	if cb.firstAlertTime.IsZero() {
		cb.firstAlertTime = time.Now()
	}

	// Merge process chain (ProcessTree struct wraps Process in .ProcessTree field)
	if processTree.ProcessTree.PID != 0 {
		cb.mergeProcessChain(&processTree.ProcessTree, snapshot)
	}

	// Merge cloud services
	cb.cloudServices = utils.MergeCloudServices(cb.cloudServices, cloudServices)
}

// processIdentity returns the key for one process incarnation. A known start
// time identifies the incarnation; an unknown one gets a fresh identity so it
// never matches an earlier or later process that held the same pid.
func (cb *containerBulk) processIdentity(pid uint32, snapshot processIdentitySnapshot) processIdentityKey {
	if startTimeNs := snapshot[pid]; startTimeNs != 0 {
		return processIdentityKey{pid: pid, startTimeNs: startTimeNs}
	}
	cb.nextUnknownID++
	return processIdentityKey{pid: pid, unknownID: cb.nextUnknownID}
}

func (cb *containerBulk) existingProcessKey(pid uint32, snapshot processIdentitySnapshot) (processIdentityKey, bool) {
	startTimeNs := snapshot[pid]
	if startTimeNs == 0 {
		return processIdentityKey{}, false
	}
	key := processIdentityKey{pid: pid, startTimeNs: startTimeNs}
	_, exists := cb.processMap[key]
	return key, exists
}

func linkProcessChild(parent, child *armotypes.Process) {
	if parent.ChildrenMap == nil {
		parent.ChildrenMap = make(map[armotypes.CommPID]*armotypes.Process)
	}
	parent.ChildrenMap[armotypes.CommPID{PID: child.PID}] = child
}

// mergeProcessChain merges a chain-structured process tree into the accumulated tree
// This is optimized for chains: ContainerInit -> Parent1 -> ... -> OffendingProcess
// Complexity: O(k) where k is chain length, vs O(n) for full tree merge
func (cb *containerBulk) mergeProcessChain(chain *armotypes.Process, snapshot processIdentitySnapshot) {
	if chain == nil || chain.PID == 0 {
		return
	}

	// Lazy initialization
	if cb.processMap == nil {
		cb.processMap = make(map[processIdentityKey]*armotypes.Process)
	}

	// Ensure chain uses map structure
	chain.MigrateToMap()

	// Flatten chain into ordered list (root-first)
	chainList := utils.FlattenChainToList(chain)

	// Keys for nodes in this chain, so parent/child links inside one chain still
	// work when start times are unknown, without matching another chain.
	chainKeys := make(map[uint32]processIdentityKey, len(chainList))

	// Walk chain from root to leaf
	for _, sourceNode := range chainList {
		if sourceNode == nil || sourceNode.PID == 0 {
			continue
		}

		key, seen := chainKeys[sourceNode.PID]
		if !seen {
			key = cb.processIdentity(sourceNode.PID, snapshot)
			chainKeys[sourceNode.PID] = key
		}

		existing, exists := cb.processMap[key]

		if exists {
			// Same process incarnation - enrich with any new information
			utils.EnrichProcess(existing, sourceNode)
			continue
		}

		// New process incarnation - create and link
		newNode := utils.CopyProcess(sourceNode)
		cb.processMap[key] = newNode

		// Set first process as initial root
		if cb.rootProcess == nil {
			cb.rootProcess = newNode
		}

		if newNode.PPID != 0 {
			parentKey, ok := chainKeys[newNode.PPID]
			if !ok {
				parentKey, ok = cb.existingProcessKey(newNode.PPID, snapshot)
			}
			if ok {
				if parent, found := cb.processMap[parentKey]; found {
					linkProcessChild(parent, newNode)
					continue
				}
			}
			// Parent doesn't exist in tree - this is a new root. Handle multiple
			// roots by attaching them to a synthetic parent.
			if newNode != cb.rootProcess {
				cb.attachToSyntheticRoot(newNode)
			}
		} else if cb.rootProcess != newNode {
			// PPID == 0 means this is a root process. If we already have a
			// different root, attach both to synthetic root.
			cb.attachToSyntheticRoot(newNode)
		}
	}
}

// attachToSyntheticRoot creates a synthetic root (PID 1) to hold multiple independent process trees
func (cb *containerBulk) attachToSyntheticRoot(newRoot *armotypes.Process) {
	if newRoot == nil || newRoot == cb.rootProcess {
		return
	}

	if cb.syntheticRoot == nil {
		syntheticRoot := &armotypes.Process{
			PID:         syntheticRootPID,
			PPID:        0,
			Comm:        "container-root",
			ChildrenMap: make(map[armotypes.CommPID]*armotypes.Process),
		}
		cb.syntheticRoot = syntheticRoot
		cb.processMap[syntheticRootKey] = syntheticRoot

		if cb.rootProcess != nil {
			linkProcessChild(syntheticRoot, cb.rootProcess)
		}
		cb.rootProcess = syntheticRoot
	} else if cb.rootProcess != cb.syntheticRoot {
		linkProcessChild(cb.syntheticRoot, cb.rootProcess)
		cb.rootProcess = cb.syntheticRoot
	}

	linkProcessChild(cb.syntheticRoot, newRoot)
}

// flush returns the bulk data and resets the bulk
func (cb *containerBulk) flush() ([]armotypes.RuntimeAlert, armotypes.ProcessTree, []string) {
	cb.Lock()
	defer cb.Unlock()

	alerts := cb.alerts

	// Build result from root process
	processTree := armotypes.ProcessTree{}
	if cb.rootProcess != nil {
		processTree.ProcessTree = *cb.rootProcess
	}

	cloudServices := cb.cloudServices

	// Clear state (bulk is removed from map after flush, so reset is for safety)
	cb.alerts = nil
	cb.processMap = nil
	cb.rootProcess = nil
	cb.syntheticRoot = nil
	cb.cloudServices = nil
	cb.firstAlertTime = time.Time{}

	return alerts, processTree, cloudServices
}

// bulkQueueItem represents a bulk waiting to be sent
type bulkQueueItem struct {
	containerID   string
	alerts        []armotypes.RuntimeAlert
	processTree   armotypes.ProcessTree
	cloudServices []string
	retryCount    int
	enqueuedAt    time.Time
	lastAttemptAt time.Time
}

// AlertBulkManager manages alert bulks per container
type AlertBulkManager struct {
	sync.RWMutex
	bulks               map[string]*containerBulk
	bulkMaxAlerts       int
	bulkTimeoutDuration time.Duration
	flushInterval       time.Duration
	processTreeManager  processtree.ProcessTreeManager

	// Send queue fields
	sendQueue       chan *bulkQueueItem
	sendQueueSize   int
	maxRetries      int
	retryBaseDelay  time.Duration
	retryMaxDelay   time.Duration
	sendWorkerCount int
	// Owned by the single send worker; carries HTTP cooldown across bulks.
	httpNotBefore time.Time

	sendFunc        func(containerID string, alerts []armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string) error
	deliveryMetrics *deliveryMetrics
	stopChan        chan struct{}
	wg              sync.WaitGroup
}

// NewAlertBulkManager creates a new alert bulk manager
func NewAlertBulkManager(
	bulkMaxAlerts int,
	bulkTimeoutSeconds int,
	sendQueueSize int,
	maxRetries int,
	retryBaseDelayMs int,
	retryMaxDelayMs int,
	sendFunc func(containerID string, alerts []armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string) error,
	processTreeManager ...processtree.ProcessTreeManager,
) *AlertBulkManager {
	var ptm processtree.ProcessTreeManager
	if len(processTreeManager) > 0 {
		ptm = processTreeManager[0]
	}

	// Set defaults
	if sendQueueSize == 0 {
		sendQueueSize = 1000
	}
	if maxRetries == 0 {
		maxRetries = 3
	}
	if retryBaseDelayMs == 0 {
		retryBaseDelayMs = 1000
	}
	if retryMaxDelayMs == 0 {
		retryMaxDelayMs = 30000
	}

	return &AlertBulkManager{
		bulks:               make(map[string]*containerBulk),
		bulkMaxAlerts:       bulkMaxAlerts,
		bulkTimeoutDuration: time.Duration(bulkTimeoutSeconds) * time.Second,
		flushInterval:       1 * time.Second, // Fixed 1 second interval
		processTreeManager:  ptm,
		sendQueue:           make(chan *bulkQueueItem, sendQueueSize),
		sendQueueSize:       sendQueueSize,
		maxRetries:          maxRetries,
		retryBaseDelay:      time.Duration(retryBaseDelayMs) * time.Millisecond,
		retryMaxDelay:       time.Duration(retryMaxDelayMs) * time.Millisecond,
		sendWorkerCount:     1, // Default to 1 for FIFO ordering
		sendFunc:            sendFunc,
		stopChan:            make(chan struct{}),
	}
}

// Start begins the background flush goroutine and send workers
func (abm *AlertBulkManager) Start() {
	// Start background flush goroutine
	abm.wg.Add(1)
	go abm.backgroundFlush()

	// Start send worker goroutines
	for i := 0; i < abm.sendWorkerCount; i++ {
		abm.wg.Add(1)
		go abm.sendWorker()
	}

	logger.L().Info("Alert bulk manager started")
}

// Stop stops the background flush goroutine and flushes all pending bulks
func (abm *AlertBulkManager) Stop() {
	// Signal all goroutines to stop
	close(abm.stopChan)

	// Wait for background flush and send workers
	abm.wg.Wait()

	// Note: stopChan close will trigger drainSendQueue() in workers

	logger.L().Info("Alert bulk manager stopped")
}

// AddAlert adds an alert to the appropriate container bulk
func (abm *AlertBulkManager) AddAlert(alert armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string) {
	containerID := alert.RuntimeAlertK8sDetails.ContainerID
	if containerID == "" {
		abm.deliveryMetrics.recordDiscarded([]armotypes.RuntimeAlert{alert}, "missing_container_id")
		logger.L().Warning("AlertBulkManager.AddAlert - containerID is empty, cannot add to bulk")
		return
	}

	abm.Lock()
	identitySnapshot := takeProcessIdentitySnapshot(abm.processTreeManager, processTree)
	// Get or create bulk for this container. A PID reused with a different
	// incarnation cannot share a PID-keyed output tree, so flush the existing
	// bulk first and deliver the new alert in a fresh one.
	bulk, exists := abm.bulks[containerID]
	var bulksToFlush []*containerBulk
	if exists && bulk.wouldConflictWithSnapshot(processTree, identitySnapshot) {
		bulksToFlush = append(bulksToFlush, bulk)
		delete(abm.bulks, containerID)
		exists = false
	}
	if !exists {
		bulk = &containerBulk{
			containerID:        containerID,
			alerts:             make([]armotypes.RuntimeAlert, 0, abm.bulkMaxAlerts),
			cloudServices:      make([]string, 0),
			maxSize:            abm.bulkMaxAlerts,
			timeoutDuration:    abm.bulkTimeoutDuration,
			processTreeManager: abm.processTreeManager,
		}
		abm.bulks[containerID] = bulk
		logger.L().Debug("AlertBulkManager - created new bulk", helpers.String("containerID", containerID))
	}

	// Add alert to bulk (while holding lock)
	bulk.addAlertWithSnapshot(alert, processTree, cloudServices, identitySnapshot)

	// Check if bulk should be flushed immediately (size limit reached)
	// If so, remove it from the map atomically while we have the lock
	if bulk.shouldFlush() {
		bulksToFlush = append(bulksToFlush, bulk)
		delete(abm.bulks, containerID)
	}
	abm.Unlock()

	// Flush outside the lock to avoid holding lock during enqueue
	for _, bulkToFlush := range bulksToFlush {
		abm.sendBulk(containerID, bulkToFlush)
	}
}

// FlushContainer immediately flushes and removes the bulk for a specific container
// This should be called when a container stops
func (abm *AlertBulkManager) FlushContainer(containerID string) {
	abm.flushBulk(containerID)
}

// FlushAll flushes all pending bulks
func (abm *AlertBulkManager) FlushAll() {
	abm.RLock()
	containerIDs := make([]string, 0, len(abm.bulks))
	for containerID := range abm.bulks {
		containerIDs = append(containerIDs, containerID)
	}
	abm.RUnlock()

	for _, containerID := range containerIDs {
		abm.flushBulk(containerID)
	}
}

// flushBulk flushes and removes a specific container bulk
func (abm *AlertBulkManager) flushBulk(containerID string) {
	abm.Lock()
	bulk, exists := abm.bulks[containerID]
	if !exists {
		abm.Unlock()
		return
	}
	// Remove bulk from map atomically
	delete(abm.bulks, containerID)
	abm.Unlock()

	// Flush outside the lock
	abm.sendBulk(containerID, bulk)
}

// sendBulk handles enqueueing a bulk for sending
func (abm *AlertBulkManager) sendBulk(containerID string, bulk *containerBulk) {
	alerts, processTree, cloudServices := bulk.flush()

	if len(alerts) == 0 {
		return
	}

	item := &bulkQueueItem{
		containerID:   containerID,
		alerts:        alerts,
		processTree:   processTree,
		cloudServices: cloudServices,
		retryCount:    0,
		enqueuedAt:    time.Now(),
	}

	// Try to enqueue with timeout to prevent blocking
	select {
	case abm.sendQueue <- item:
		logger.L().Debug("Bulk enqueued for sending",
			helpers.String("containerID", containerID),
			helpers.Int("alertCount", len(alerts)))

	case <-time.After(1 * time.Second):
		// Queue full and timeout - drop bulk
		abm.deliveryMetrics.recordDiscarded(alerts, "queue_full")
		logger.L().Error("Failed to enqueue bulk, queue full or blocked",
			helpers.String("containerID", containerID),
			helpers.Int("alertCount", len(alerts)),
			helpers.Int("queueSize", abm.sendQueueSize))
	}
}

// sendWorker processes items from the send queue
func (abm *AlertBulkManager) sendWorker() {
	defer abm.wg.Done()

	for {
		select {
		case item := <-abm.sendQueue:
			abm.processSendQueueItem(item)
		case <-abm.stopChan:
			// Drain remaining items from queue
			abm.drainSendQueue()
			return
		}
	}
}

// processSendQueueItem attempts to send a bulk with retry logic
// Retries are performed in-place to maintain FIFO ordering
func (abm *AlertBulkManager) processSendQueueItem(item *bulkQueueItem) {
	for {
		if delay := time.Until(abm.httpNotBefore); delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-timer.C:
			case <-abm.stopChan:
				timer.Stop()
				abm.deliveryMetrics.recordDiscarded(item.alerts, "shutdown_cooldown")
				logger.L().Warning("Dropping bulk during HTTP cooldown shutdown", helpers.String("containerID", item.containerID))
				return
			}
		}
		// Attempt send
		err := abm.sendFunc(item.containerID, item.alerts, item.processTree, item.cloudServices)

		if err == nil {
			// Success
			logger.L().Debug("Successfully sent bulk",
				helpers.String("containerID", item.containerID),
				helpers.Int("alertCount", len(item.alerts)),
				helpers.Int("retryCount", item.retryCount))
			return
		}

		rejection, isRejection := errors.AsType[*httpRejection](err)
		if isRejection && rejection.status >= 400 && rejection.status < 500 && !rejection.retryable() {
			abm.deliveryMetrics.recordDiscarded(item.alerts, "non_retryable_rejection")
			logger.L().Warning("Bulk send rejected, not retrying", helpers.Error(err), helpers.String("containerID", item.containerID))
			return
		}

		if isRejection {
			abm.httpNotBefore = maxTime(abm.httpNotBefore, time.Now().Add(rejection.delay(abm.retryBaseDelay, time.Now())))
		}
		// Failed - check if should retry
		if item.retryCount >= abm.maxRetries {
			abm.deliveryMetrics.recordDiscarded(item.alerts, "retries_exhausted")
			logger.L().Ctx(context.Background()).Error("Bulk send failed after max retries",
				helpers.String("containerID", item.containerID),
				helpers.Int("alertCount", len(item.alerts)),
				helpers.Int("retries", item.retryCount),
				helpers.Error(err))
			return
		}

		// Retry with exponential backoff
		item.retryCount++
		item.lastAttemptAt = time.Now()

		// Calculate delay: min(baseDelay * 2^(retryCount-1), maxDelay)
		delay := min(time.Duration(float64(abm.retryBaseDelay)*math.Pow(2, float64(item.retryCount-1))), abm.retryMaxDelay)
		if isRejection && rejection.retryable() {
			delay = rejection.delay(delay, time.Now())
			abm.httpNotBefore = maxTime(abm.httpNotBefore, time.Now().Add(delay))
		}

		logger.L().Warning("Bulk send failed, will retry",
			helpers.String("containerID", item.containerID),
			helpers.Int("alertCount", len(item.alerts)),
			helpers.Int("retryCount", item.retryCount),
			helpers.String("retryAfter", delay.String()),
			helpers.Error(err))

		// Sleep with interruptible context
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
			// Retry time reached, loop will retry
		case <-abm.stopChan:
			timer.Stop()
			// An HTTP rejection must not bypass Retry-After during shutdown.
			if isRejection {
				abm.deliveryMetrics.recordDiscarded(item.alerts, "shutdown_retry")
				logger.L().Warning("Dropping bulk during retry shutdown", helpers.Error(err), helpers.String("containerID", item.containerID))
				return
			}
			// Preserve final-send behavior for generic send callbacks.
			logger.L().Info("Shutdown requested during retry delay, attempting final send",
				helpers.String("containerID", item.containerID))
			// Loop will retry immediately
		}
		// Continue loop to retry
	}
}

// drainSendQueue processes all remaining items in queue with a timeout
func (abm *AlertBulkManager) drainSendQueue() {
	// Flush all pending bulks from the bulk map first
	abm.Lock()
	bulksToFlush := make(map[string]*containerBulk)
	for containerID, bulk := range abm.bulks {
		bulksToFlush[containerID] = bulk
		delete(abm.bulks, containerID)
	}
	abm.Unlock()

	// Enqueue remaining bulks
	for containerID, bulk := range bulksToFlush {
		alerts, processTree, cloudServices := bulk.flush()
		if len(alerts) > 0 {
			item := &bulkQueueItem{
				containerID:   containerID,
				alerts:        alerts,
				processTree:   processTree,
				cloudServices: cloudServices,
				retryCount:    0,
				enqueuedAt:    time.Now(),
			}
			// Non-blocking send
			select {
			case abm.sendQueue <- item:
				// Enqueued successfully
			default:
				abm.deliveryMetrics.recordDiscarded(alerts, "shutdown_queue_full")
				logger.L().Ctx(context.Background()).Warning("Queue full during drain, dropping bulk",
					helpers.String("containerID", containerID),
					helpers.Int("alertCount", len(alerts)))
			}
		}
	}

	// Process all remaining items in queue with a timeout
	timeout := time.After(30 * time.Second)

	for {
		select {
		case item := <-abm.sendQueue:
			// Shutdown never sends through a previously established HTTP cooldown.
			if time.Now().Before(abm.httpNotBefore) {
				abm.deliveryMetrics.recordDiscarded(item.alerts, "shutdown_cooldown")
				logger.L().Warning("Dropping bulk during HTTP cooldown shutdown", helpers.String("containerID", item.containerID))
				continue
			}
			// Try once, preserving any new cooldown for remaining drained bulks.
			err := abm.sendFunc(item.containerID, item.alerts, item.processTree, item.cloudServices)
			if err != nil {
				if rejection, ok := errors.AsType[*httpRejection](err); ok && (rejection.retryable() || rejection.status >= 500 && rejection.status <= 599) {
					abm.httpNotBefore = maxTime(abm.httpNotBefore, time.Now().Add(rejection.delay(abm.retryBaseDelay, time.Now())))
				}
				abm.deliveryMetrics.recordDiscarded(item.alerts, "shutdown_send_failed")
				logger.L().Warning("Failed to send bulk during drain",
					helpers.String("containerID", item.containerID),
					helpers.Error(err))
			}
		case <-timeout:
			remaining := len(abm.sendQueue)
			if remaining > 0 {
				logger.L().Ctx(context.Background()).Warning("Timeout draining send queue",
					helpers.Int("remainingItems", remaining))
			}
			for {
				select {
				case item := <-abm.sendQueue:
					abm.deliveryMetrics.recordDiscarded(item.alerts, "shutdown_timeout")
				default:
					return
				}
			}
		default:
			// Queue is empty
			return
		}
	}
}

// backgroundFlush runs periodically to flush timed-out bulks
func (abm *AlertBulkManager) backgroundFlush() {
	defer abm.wg.Done()

	ticker := time.NewTicker(abm.flushInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			abm.checkAndFlushTimedOutBulks()
		case <-abm.stopChan:
			return
		}
	}
}

// checkAndFlushTimedOutBulks checks all bulks and flushes those that have timed out
func (abm *AlertBulkManager) checkAndFlushTimedOutBulks() {
	abm.Lock()
	// Collect bulks to flush and remove them from map atomically
	bulksToFlush := make(map[string]*containerBulk)
	for containerID, bulk := range abm.bulks {
		if bulk.shouldFlush() {
			bulksToFlush[containerID] = bulk
			delete(abm.bulks, containerID)
		}
	}
	abm.Unlock()

	// Flush outside the lock to avoid holding lock during enqueue
	for containerID, bulk := range bulksToFlush {
		abm.sendBulk(containerID, bulk)
	}
}

// GetBulkCount returns the number of active bulks (for monitoring/testing)
func (abm *AlertBulkManager) GetBulkCount() int {
	abm.RLock()
	defer abm.RUnlock()
	return len(abm.bulks)
}

// sendBulkWrapper is a helper to adapt the bulk send to HTTPExporter's sendAlert method
func (e *HTTPExporter) sendBulkWrapper(containerID string, alerts []armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(e.config.TimeoutSeconds)*time.Second)
	defer cancel()

	payload := e.createAlertPayload(alerts, processTree, cloudServices)
	return e.sendHTTPRequestWithCounts(ctx, payload, alertMetricCounts(alerts))
}
