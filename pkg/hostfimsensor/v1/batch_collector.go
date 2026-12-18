package hostfimsensor

import (
	"sync"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/exporters"
	fimtypes "github.com/kubescape/node-agent/pkg/hostfimsensor"
)

const exportShutdownTimeout = 5 * time.Second

// batchCollector handles batching of FIM events
type batchCollector struct {
	mu              sync.Mutex
	currentBatch    []fimtypes.FimEvent
	exporter        exporters.Exporter
	maxBatchSize    int
	batchTimeout    time.Duration
	timer           *time.Timer
	stopChan        chan struct{}
	stopOnce        sync.Once
	wg              sync.WaitGroup
	inFlightSends   int
	sendsDone       chan struct{}
	shutdownTimeout time.Duration
	stopping        bool
}

// newBatchCollector creates a new batch collector
func newBatchCollector(exporter exporters.Exporter, maxBatchSize int, batchTimeout time.Duration) *batchCollector {
	sendsDone := make(chan struct{})
	close(sendsDone)
	return &batchCollector{
		currentBatch:    make([]fimtypes.FimEvent, 0, maxBatchSize),
		exporter:        exporter,
		maxBatchSize:    maxBatchSize,
		batchTimeout:    batchTimeout,
		stopChan:        make(chan struct{}),
		sendsDone:       sendsDone,
		shutdownTimeout: exportShutdownTimeout,
	}
}

// start begins the batch collector
func (bc *batchCollector) start() {
	bc.wg.Add(1)
	go bc.run()
}

// stop stops the batch collector and waits for it to finish
func (bc *batchCollector) stop() {
	bc.stopOnce.Do(func() {
		bc.mu.Lock()
		bc.stopping = true
		bc.mu.Unlock()
		close(bc.stopChan)
	})
	bc.wg.Wait()

	bc.mu.Lock()
	sendsDone := bc.sendsDone
	bc.mu.Unlock()
	timer := time.NewTimer(bc.shutdownTimeout)
	defer timer.Stop()
	select {
	case <-sendsDone:
	case <-timer.C:
		logger.L().Warning("timed out waiting for in-flight FIM exports during shutdown",
			helpers.Int("timeout_seconds", int(bc.shutdownTimeout/time.Second)))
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
	if bc.stopping {
		logger.L().Warning("dropping FIM event after batch collector stopped",
			helpers.String("path", event.GetPath()), helpers.String("operation", string(event.GetEventType())))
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

	// Send the batch in a goroutine to avoid blocking
	if bc.inFlightSends == 0 {
		bc.sendsDone = make(chan struct{})
	}
	bc.inFlightSends++
	go func() {
		defer bc.completeSend()
		bc.exporter.SendFimAlerts(batch)
		logger.L().Debug("FIM batch sent", helpers.Int("events", len(batch)))
	}()
}

func (bc *batchCollector) completeSend() {
	bc.mu.Lock()
	defer bc.mu.Unlock()
	bc.inFlightSends--
	if bc.inFlightSends == 0 {
		close(bc.sendsDone)
	}
}
