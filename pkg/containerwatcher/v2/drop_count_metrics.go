package containerwatcher

import (
	"context"
	"math"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	"go.opentelemetry.io/otel/metric"
)

const (
	// dropCountMetricName exports EbpfEventsDroppedAsOf's count.
	dropCountMetricName = "node_agent.ebpf.drop_count.total"
	// lostSamplesMetricName exports the kernel ring and perf buffer loss alone
	// (datasource.LostDataTotal), which node_agent.ebpf.events_dropped.total
	// does not include.
	lostSamplesMetricName = "node_agent.ebpf.lost_samples.total"
)

// registerDropCountMetrics exports the node-wide eBPF drop count as two
// observable counters, read at each collection:
//
//   - node_agent.ebpf.drop_count.total: the count EbpfEventsDroppedAsOf returns
//     (kernel buffer loss, subscriber queue drops, ordered_queue_full, worker_channel_full and samples
//     carried on events), the number the CI job drop rule compares;
//   - node_agent.ebpf.lost_samples.total: the kernel buffer loss alone.
//
// Both are cumulative since the process started and never reset, so a rate
// over a window is their increase. The caller unregisters the returned
// registration when the watcher stops.
func (cw *ContainerWatcher) registerDropCountMetrics(meter metric.Meter) (metric.Registration, error) {
	dropCount, err := meter.Int64ObservableCounter(dropCountMetricName,
		metric.WithDescription("Node-wide eBPF events lost since the agent started: kernel ring and perf buffer loss, subscriber queue drops, ordered_queue_full, worker_channel_full and samples carried on events (EbpfEventsDroppedAsOf)"),
	)
	if err != nil {
		return nil, err
	}
	lostSamples, err := meter.Int64ObservableCounter(lostSamplesMetricName,
		metric.WithDescription("Samples the kernel eBPF ring or perf buffers lost since the agent started (inspektor-gadget ReportLostData)"),
	)
	if err != nil {
		return nil, err
	}
	return meter.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		// Read the buffer loss first: EbpfEventsDroppedAsOf reads it again, and
		// the count never decreases, so drop_count >= lost_samples in one scrape.
		lost := datasource.LostDataTotal()
		dropped, _ := cw.EbpfEventsDroppedAsOf()
		o.ObserveInt64(lostSamples, clampInt64(lost))
		o.ObserveInt64(dropCount, clampInt64(dropped))
		return nil
	}, dropCount, lostSamples)
}

func clampInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}
