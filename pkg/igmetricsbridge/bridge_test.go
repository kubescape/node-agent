package igmetricsbridge

import (
	"context"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/metrics"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func TestInstallForwardsIGCountersToGlobalMeterProvider(t *testing.T) {
	prev := otel.GetMeterProvider()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	otel.SetMeterProvider(provider)
	t.Cleanup(func() {
		otel.SetMeterProvider(prev)
		metrics.UnregisterProvider(provider)
		_ = provider.Shutdown(context.Background())
	})

	require.NoError(t, Install())

	counter, err := metrics.Int64Counter("ig_bridge_test_counter_total")
	require.NoError(t, err)
	counter.Add(t.Context(), 1)

	var data metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(t.Context(), &data))

	var got int64
	var found bool
	for _, scope := range data.ScopeMetrics {
		for _, instrument := range scope.Metrics {
			if instrument.Name != "ig_bridge_test_counter_total" {
				continue
			}
			sum, ok := instrument.Data.(metricdata.Sum[int64])
			require.True(t, ok)
			for _, pt := range sum.DataPoints {
				got += pt.Value
				found = true
			}
		}
	}
	require.True(t, found, "expected counter registered via ig metrics proxy to be collected")
	require.Equal(t, int64(1), got)
}
