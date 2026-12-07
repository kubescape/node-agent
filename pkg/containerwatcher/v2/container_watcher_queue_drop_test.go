package containerwatcher

import (
	"context"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	"github.com/kubescape/node-agent/pkg/containerprofilemanager"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func newDropAccountingWatcher(t *testing.T, queueSize int) (*ContainerWatcher, *spyProfileManager, *sdkmetric.ManualReader) {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	counter, err := mp.Meter("test").Int64Counter("node_agent.ebpf.events_dropped.total")
	require.NoError(t, err)

	spy := &spyProfileManager{}
	var _ containerprofilemanager.ContainerProfileManagerClient = spy
	return &ContainerWatcher{
		orderedEventQueue:       NewOrderedEventQueue(10*time.Millisecond, queueSize),
		containerProfileManager: spy,
		ebpfDropCounter:         counter,
	}, spy, reader
}

// droppedByReason returns the collected counter values keyed by "event_type/reason".
func droppedByReason(t *testing.T, reader *sdkmetric.ManualReader) map[string]int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	out := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			sum, ok := m.Data.(metricdata.Sum[int64])
			require.True(t, ok)
			for _, dp := range sum.DataPoints {
				et, _ := dp.Attributes.Value(attribute.Key("event_type"))
				reason, _ := dp.Attributes.Value(attribute.Key("reason"))
				out[et.AsString()+"/"+reason.AsString()] += dp.Value
			}
		}
	}
	return out
}

func TestAccountQueueDrops_FullQueueMarksContainerAndCountsMetric(t *testing.T) {
	cw, spy, reader := newDropAccountingWatcher(t, 1)

	cw.orderedEventQueue.AddEventDirect(utils.ExecveEventType, &utils.StructEvent{Timestamp: 1}, "kept", 1)
	for range 3 {
		cw.orderedEventQueue.AddEventDirect(utils.ExecveEventType, &utils.StructEvent{Timestamp: 2}, "c1", 1)
	}
	cw.orderedEventQueue.AddEventDirect(utils.OpenEventType, &utils.StructEvent{Timestamp: 3}, "c1", 1)
	// An event without a container still counts in the metric but has no profile to mark.
	cw.orderedEventQueue.AddEventDirect(utils.ExecveEventType, &utils.StructEvent{Timestamp: 4}, "", 1)

	cw.accountQueueDrops()

	assert.Equal(t, map[string]int64{
		string(utils.ExecveEventType) + "/ordered_queue_full": 4,
		string(utils.OpenEventType) + "/ordered_queue_full":   1,
	}, droppedByReason(t, reader))
	assert.Equal(t, []string{"c1"}, spy.dropped, "each affected container is reported once per drain")

	// A second pass with no new overflow must not double count.
	cw.accountQueueDrops()
	assert.Equal(t, int64(4), droppedByReason(t, reader)[string(utils.ExecveEventType)+"/ordered_queue_full"])
	assert.Equal(t, []string{"c1"}, spy.dropped)
}

func TestAccountQueueDrops_NoOverflowIsNoop(t *testing.T) {
	cw, spy, reader := newDropAccountingWatcher(t, 10)
	cw.orderedEventQueue.AddEventDirect(utils.ExecveEventType, &utils.StructEvent{Timestamp: 1}, "c1", 1)

	cw.accountQueueDrops()

	assert.Empty(t, droppedByReason(t, reader))
	assert.Empty(t, spy.dropped)
	assert.Equal(t, 1, cw.orderedEventQueue.Size())
}

// startLoop runs eventProcessingLoop the way Start does and returns a cancel func plus its done channel.
func startLoop(cw *ContainerWatcher) (cancel context.CancelFunc) {
	cw.ctx, cancel = context.WithCancel(context.Background())
	cw.cfg.EventBatchSize = 10
	cw.processingDone = make(chan struct{})
	go cw.eventProcessingLoop(cw.processingDone)
	return cancel
}

func TestFinishQueueAccounting_DrainsDropsPendingAtShutdown(t *testing.T) {
	cw, spy, reader := newDropAccountingWatcher(t, 1)
	cancel := startLoop(cw)
	cancel()
	<-cw.processingDone // the loop has exited without seeing this drop

	cw.orderedEventQueue.AddEventDirect(utils.ExecveEventType, &utils.StructEvent{Timestamp: 1}, "kept", 1)
	cw.orderedEventQueue.AddEventDirect(utils.OpenEventType, &utils.StructEvent{Timestamp: 2}, "c1", 1)
	require.Empty(t, droppedByReason(t, reader))

	cw.finishQueueAccounting()

	assert.Equal(t, map[string]int64{string(utils.OpenEventType) + "/ordered_queue_full": 1}, droppedByReason(t, reader))
	assert.Equal(t, []string{"c1"}, spy.dropped)
}

func TestFinishQueueAccounting_NoDoubleCount(t *testing.T) {
	cw, spy, reader := newDropAccountingWatcher(t, 1)
	cw.orderedEventQueue.AddEventDirect(utils.ExecveEventType, &utils.StructEvent{Timestamp: 1}, "kept", 1)
	cw.orderedEventQueue.AddEventDirect(utils.OpenEventType, &utils.StructEvent{Timestamp: 2}, "c1", 1)
	cw.accountQueueDrops() // normal processing already accounted for it

	cw.processingDone = make(chan struct{})
	close(cw.processingDone)
	cw.finishQueueAccounting()
	cw.finishQueueAccounting() // repeated shutdown is safe

	assert.Equal(t, map[string]int64{string(utils.OpenEventType) + "/ordered_queue_full": 1}, droppedByReason(t, reader))
	assert.Equal(t, []string{"c1"}, spy.dropped)
}

// The final drain must not run while the processing loop (the owner of droppedBuf) is alive.
func TestFinishQueueAccounting_WaitsForProcessingLoop(t *testing.T) {
	cw, spy, _ := newDropAccountingWatcher(t, 1)
	cw.orderedEventQueue.AddEventDirect(utils.ExecveEventType, &utils.StructEvent{Timestamp: 1}, "kept", 1)
	cw.orderedEventQueue.AddEventDirect(utils.OpenEventType, &utils.StructEvent{Timestamp: 2}, "c1", 1)
	cw.processingDone = make(chan struct{})

	finished := make(chan struct{})
	go func() { cw.finishQueueAccounting(); close(finished) }()

	select {
	case <-finished:
		t.Fatal("final drain completed while the processing loop was still running")
	case <-time.After(50 * time.Millisecond):
	}
	close(cw.processingDone)
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("final drain did not run after the processing loop exited")
	}
	assert.Equal(t, []string{"c1"}, spy.dropped)
}

// The EbpfEventsDroppedAsOf tests are not parallel: the kernel-loss part of
// the count (datasource.LostDataTotal) and its checked time
// (datasource.LostDataCheckedAt) are process-wide, so each test checks the
// increase it caused.

func droppedCount(cw *ContainerWatcher) uint64 {
	n, _ := cw.EbpfEventsDroppedAsOf()
	return n
}

func TestEbpfEventsDroppedAsOf_CountsQueueOverflowBeforeDrain(t *testing.T) {
	cw, _, _ := newDropAccountingWatcher(t, 1)
	base := droppedCount(cw)

	cw.orderedEventQueue.AddEventDirect(utils.ExecveEventType, &utils.StructEvent{Timestamp: 1}, "kept", 1)
	for range 3 {
		cw.orderedEventQueue.AddEventDirect(utils.ExecveEventType, &utils.StructEvent{Timestamp: 2}, "c1", 1)
	}
	require.Equal(t, base+3, droppedCount(cw), "a read right after the overflow, before the processing loop drains it, must include it")

	cw.accountQueueDrops()
	require.Equal(t, base+3, droppedCount(cw), "draining the drops must not count them again")

	cw.accountQueueDrops()
	require.Equal(t, base+3, droppedCount(cw), "a drain with no new drops must not change the count")
}

func TestEbpfEventsDroppedAsOf_CountsKernelLostSamples(t *testing.T) {
	cw, _, _ := newDropAccountingWatcher(t, 1)
	ds, err := datasource.New(datasource.TypeSingle, "lost")
	require.NoError(t, err)
	base := droppedCount(cw)

	// The inspektor-gadget eBPF operator calls ReportLostData with the
	// ring-buffer or perf-buffer lost sample count; no event reaches node-agent.
	ds.ReportLostData(4)
	require.Equal(t, base+4, droppedCount(cw), "kernel lost samples must be counted at once, by sample count")
}

func TestEbpfEventsDroppedAsOf_AsOfIsNotAfterTheCheckedTime(t *testing.T) {
	cw, _, _ := newDropAccountingWatcher(t, 1)

	before := time.Now()
	_, asOf := cw.EbpfEventsDroppedAsOf()
	require.False(t, asOf.Before(before), "with no ring buffer poller registered, asOf is the time of the call")
	require.False(t, asOf.After(time.Now()))

	// A ring buffer tracer registers a checker when it starts; until its
	// first poll the checked time is zero, so nothing is complete yet.
	checker := datasource.RegisterLostDataChecker()
	defer checker.Unregister()
	_, asOf = cw.EbpfEventsDroppedAsOf()
	require.True(t, asOf.IsZero())

	checkedAt := time.Now().Add(-800 * time.Millisecond)
	checker.SetCheckedAt(checkedAt)
	_, asOf = cw.EbpfEventsDroppedAsOf()
	require.Equal(t, checkedAt, asOf, "asOf must not be after the time up to which the poller has counted ring buffer loss")
}

func TestEbpfEventsDroppedAsOf_KernelLossThroughThePollPath(t *testing.T) {
	cw, _, _ := newDropAccountingWatcher(t, 1)
	ds, err := datasource.New(datasource.TypeSingle, "lost_poll")
	require.NoError(t, err)
	checker := datasource.RegisterLostDataChecker()
	defer checker.Unregister()
	checker.SetCheckedAt(time.Now())

	base, asOfBefore := cw.EbpfEventsDroppedAsOf()
	lossAt := time.Now()
	require.True(t, asOfBefore.Before(lossAt) || asOfBefore.Equal(lossAt), "the loss is after asOf, so the count may not hold it yet")

	// What the fork's ring buffer poller does on a poll that finds loss: it
	// takes the time, reads and resets the lost sample map, reports the sum
	// through ReportLostData, then sets the checked time.
	pollAt := time.Now()
	ds.ReportLostData(6)
	checker.SetCheckedAt(pollAt)

	n, asOf := cw.EbpfEventsDroppedAsOf()
	require.False(t, asOf.Before(lossAt), "once polled, asOf has passed the loss")
	require.Equal(t, base+6, n, "and the count includes it, with no ring buffer read")
}
