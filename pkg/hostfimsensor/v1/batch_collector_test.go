package hostfimsensor

import (
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/exporters"
	fimtypes "github.com/kubescape/node-agent/pkg/hostfimsensor"
	"github.com/stretchr/testify/require"
)

type blockingExporter struct {
	exporters.ExporterMock
	started   chan struct{}
	release   chan struct{}
	startOnce sync.Once
	mu        sync.Mutex
	batches   [][]fimtypes.FimEvent
}

func (e *blockingExporter) SendFimAlerts(events []fimtypes.FimEvent) {
	e.startOnce.Do(func() { close(e.started) })
	<-e.release
	e.mu.Lock()
	defer e.mu.Unlock()
	e.batches = append(e.batches, events)
}

func (e *blockingExporter) sentBatches() [][]fimtypes.FimEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([][]fimtypes.FimEvent(nil), e.batches...)
}

func waitForStopWaitingForSends(t *testing.T, collector *batchCollector) {
	t.Helper()
	select {
	case <-collector.stopWaitingForSends:
	case <-time.After(5 * time.Second):
		t.Fatal("stop did not reach the in-flight send drain")
	}
}

func releaseOnce(release chan struct{}) func() {
	var once sync.Once
	return func() {
		once.Do(func() { close(release) })
	}
}

func TestBatchCollectorStopWaitsForInFlightSend(t *testing.T) {
	previousProcs := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(previousProcs)

	exporter := &blockingExporter{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	release := releaseOnce(exporter.release)
	defer release()

	collector := newBatchCollector(exporter, 1, time.Hour)
	collector.start()
	collector.addEvent(&fimtypes.FimEventImpl{Path: "/etc/passwd", EventType: fimtypes.FimEventTypeChange})

	select {
	case <-exporter.started:
	case <-time.After(5 * time.Second):
		t.Fatal("exporter was not called")
	}

	stopped := make(chan struct{})
	go func() {
		collector.stop()
		close(stopped)
	}()

	// The barrier is closed once the batch loop has stopped and stop is about
	// to wait for in-flight sends. With one goroutine running, a stop that does
	// not wait returns and closes stopped before the test resumes.
	waitForStopWaitingForSends(t, collector)
	runtime.Gosched()
	select {
	case <-stopped:
		t.Fatal("stop returned while an exporter call was still in flight")
	default:
	}

	release()

	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("stop did not return after the exporter call completed")
	}

	require.Len(t, exporter.sentBatches(), 1)
}

func TestBatchCollectorStopBoundsDrainOfStuckSend(t *testing.T) {
	exporter := &blockingExporter{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	release := releaseOnce(exporter.release)
	defer release()

	collector := newBatchCollector(exporter, 1, time.Hour)
	collector.shutdownDrainTimeout = 50 * time.Millisecond
	collector.start()
	collector.addEvent(&fimtypes.FimEventImpl{Path: "/etc/passwd", EventType: fimtypes.FimEventTypeChange})

	select {
	case <-exporter.started:
	case <-time.After(5 * time.Second):
		t.Fatal("exporter was not called")
	}

	stopped := make(chan struct{})
	go func() {
		collector.stop()
		close(stopped)
	}()
	waitForStopWaitingForSends(t, collector)

	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("stop did not return after the shutdown drain timeout")
	}
}

func TestBatchCollectorStopFlushesPendingBatchAndDropsEventsAfterStop(t *testing.T) {
	exporter := &blockingExporter{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	close(exporter.release)

	collector := newBatchCollector(exporter, 10, time.Hour)
	collector.start()
	collector.addEvent(&fimtypes.FimEventImpl{Path: "/etc/passwd", EventType: fimtypes.FimEventTypeCreate})

	collector.stop()

	batches := exporter.sentBatches()
	require.Len(t, batches, 1)
	require.Len(t, batches[0], 1)

	collector.addEvent(&fimtypes.FimEventImpl{Path: "/etc/shadow", EventType: fimtypes.FimEventTypeCreate})
	require.Equal(t, 0, len(collector.currentBatch))
	require.Len(t, exporter.sentBatches(), 1)
}
