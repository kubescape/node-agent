package hostfimsensor

import (
	"sync"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/exporters"
	fimtypes "github.com/kubescape/node-agent/pkg/hostfimsensor"
)

// fimShutdownDrainTimeout bounds how long stop waits for in-flight FIM sends,
// leaving time for the remaining shutdown work before the pod is terminated.
const fimShutdownDrainTimeout = 5 * time.Second

// batchCollector handles batching of FIM events
type batchCollector struct {
	mu                    sync.Mutex
	currentBatch          []fimtypes.FimEvent
	exporter              exporters.Exporter
	maxBatchSize          int
	batchTimeout          time.Duration
	timer                 *time.Timer
	stopChan              chan struct{}
	stopOnce              sync.Once
	stopped               bool
	wg                    sync.WaitGroup
	inFlightSends         int
	inFlightEvents        int
	sendsDrained          chan struct{}
	shutdownDrainTimeout  time.Duration
	stopWaitingForSends   chan struct{} // closed after the loop exits, before draining sends
	stopWaitingSignalOnce sync.Once
}

// newBatchCollector creates a new batch collector
func newBatchCollector(exporter exporters.Exporter, maxBatchSize int, batchTimeout time.Duration) *batchCollector {
	return &batchCollector{
		currentBatch:         make([]fimtypes.FimEvent, 0, maxBatchSize),
		exporter:             exporter,
		maxBatchSize:         maxBatchSize,
		batchTimeout:         batchTimeout,
		stopChan:             make(chan struct{}),
		shutdownDrainTimeout: fimShutdownDrainTimeout,
		stopWaitingForSends:  make(chan struct{}),
	}
}

// start begins the batch collector
func (bc *batchCollector) start() {
	bc.wg.Add(1)
	go bc.run()
}

// stop stops the batch collector, waits for the loop to exit and drains
// in-flight exporter calls up to shutdownDrainTimeout
func (bc *batchCollector) stop() {
	bc.stopOnce.Do(func() {
		bc.mu.Lock()
		bc.stopped = true
		close(bc.stopChan)
		bc.mu.Unlock()
	})
	bc.wg.Wait()
	bc.stopWaitingSignalOnce.Do(func() { close(bc.stopWaitingForSends) })
	bc.drainInFlightSends()
}

func (bc *batchCollector) drainInFlightSends() {
	timeout := bc.shutdownDrainTimeout
	if timeout <= 0 {
		timeout = fimShutdownDrainTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	for {
		bc.mu.Lock()
		if bc.inFlightSends == 0 {
			bc.mu.Unlock()
			return
		}
		drained := bc.sendsDrained
		bc.mu.Unlock()

		select {
		case <-drained:
		case <-timer.C:
			bc.mu.Lock()
			sends, events := bc.inFlightSends, bc.inFlightEvents
			bc.mu.Unlock()
			if sends == 0 {
				return
			}
			logger.L().Warning("FIM batch send drain timed out; abandoning in-flight exports",
				helpers.Int("in_flight_sends", sends),
				helpers.Int("in_flight_events", events),
				helpers.String("timeout", timeout.String()))
			return
		}
	}
}

// run is the main loop for the batch collector
func (bc *batchCollector) run() {
	defer bc.wg.Done()

	bc.timer = time.NewTimer(bc.batchTimeout)
	defer bc.timer.Stop()

	for {
		select {
		case <-bc.timer.C:
			bc.sendBatch()
			bc.timer.Reset(bc.batchTimeout)
		case <-bc.stopChan:
			// Send any remaining events before stopping
			bc.sendBatch()
			return
		}
	}
}

// addEvent adds an event to the current batch and sends if full
func (bc *batchCollector) addEvent(event fimtypes.FimEvent) {
	bc.mu.Lock()
	defer bc.mu.Unlock()

	if bc.stopped {
		return
	}

	bc.currentBatch = append(bc.currentBatch, event)

	// If batch is full, send it immediately
	if len(bc.currentBatch) >= bc.maxBatchSize {
		bc.sendBatchLocked()
	}
}

// sendBatch sends the current batch to the exporter
func (bc *batchCollector) sendBatch() {
	bc.mu.Lock()
	defer bc.mu.Unlock()
	bc.sendBatchLocked()
}

// sendBatchLocked sends the current batch (assumes lock is held)
func (bc *batchCollector) sendBatchLocked() {
	if len(bc.currentBatch) == 0 {
		return
	}

	// Create a copy of the batch to send
	batch := make([]fimtypes.FimEvent, len(bc.currentBatch))
	copy(batch, bc.currentBatch)

	// Clear the current batch
	bc.currentBatch = bc.currentBatch[:0]

	if bc.inFlightSends == 0 {
		bc.sendsDrained = make(chan struct{})
	}
	bc.inFlightSends++
	bc.inFlightEvents += len(batch)

	// Send the batch in a goroutine to avoid blocking
	go func() {
		defer bc.finishSend(len(batch))
		bc.exporter.SendFimAlerts(batch)
		logger.L().Debug("FIM batch sent", helpers.Int("events", len(batch)))
	}()
}

func (bc *batchCollector) finishSend(events int) {
	bc.mu.Lock()
	bc.inFlightSends--
	bc.inFlightEvents -= events
	if bc.inFlightSends == 0 {
		close(bc.sendsDrained)
	}
	bc.mu.Unlock()
}
