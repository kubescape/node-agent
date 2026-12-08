package containerwatcher

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// collectDropCountMetrics returns the drop-count counters by name, and checks
// they are cumulative monotonic sums with one data point each.
func collectDropCountMetrics(t *testing.T, reader *sdkmetric.ManualReader) map[string]int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	out := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			sum, ok := m.Data.(metricdata.Sum[int64])
			require.True(t, ok, m.Name)
			assert.True(t, sum.IsMonotonic, m.Name)
			assert.Equal(t, metricdata.CumulativeTemporality, sum.Temporality, m.Name)
			require.Len(t, sum.DataPoints, 1, m.Name)
			out[m.Name] = sum.DataPoints[0].Value
		}
	}
	return out
}

func TestDropCountMetrics_ExportEbpfEventsDroppedAsOf(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	cw := &ContainerWatcher{orderedEventQueue: NewOrderedEventQueue(10*time.Millisecond, 1)}

	reg, err := cw.registerDropCountMetrics(mp.Meter("test"))
	require.NoError(t, err)

	// datasource.LostDataTotal is process-wide, so the test only relies on the
	// part this watcher adds on top of it.
	before := collectDropCountMetrics(t, reader)
	require.Contains(t, before, dropCountMetricName)
	require.Contains(t, before, lostSamplesMetricName)
	assert.Equal(t, int64(datasource.LostDataTotal()), before[lostSamplesMetricName])
	assert.Equal(t, before[lostSamplesMetricName], before[dropCountMetricName], "no local drops yet")

	// One kept event, two queue overflows, three worker-channel drops.
	for range 3 {
		cw.orderedEventQueue.AddEventDirect(utils.ExecveEventType, &utils.StructEvent{Timestamp: 1}, "c1", 1)
	}
	cw.ebpfDropped.Add(3)

	after := collectDropCountMetrics(t, reader)
	dropped, _ := cw.EbpfEventsDroppedAsOf()
	assert.Equal(t, int64(dropped), after[dropCountMetricName])
	assert.Equal(t, int64(5), after[dropCountMetricName]-after[lostSamplesMetricName],
		"drop_count is the buffer loss plus 2 ordered_queue_full and 3 worker_channel_full")

	// Unregistered, the callback no longer reports.
	require.NoError(t, reg.Unregister())
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			sum, ok := m.Data.(metricdata.Sum[int64])
			if ok {
				assert.Empty(t, sum.DataPoints, m.Name)
			}
		}
	}
}

func TestClampInt64(t *testing.T) {
	assert.Equal(t, int64(0), clampInt64(0))
	assert.Equal(t, int64(42), clampInt64(42))
	assert.Equal(t, int64(math.MaxInt64), clampInt64(math.MaxInt64))
	assert.Equal(t, int64(math.MaxInt64), clampInt64(math.MaxUint64))
}
