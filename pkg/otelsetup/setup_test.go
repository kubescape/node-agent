package otelsetup

import (
	"context"
	"fmt"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	promexporter "go.opentelemetry.io/otel/exporters/prometheus"
	otelmetric "go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
)

func TestResolveMetricCardinalityLimit(t *testing.T) {
	t.Run("disabled returns false", func(t *testing.T) {
		limit, ok := resolveMetricCardinalityLimit(0)
		assert.False(t, ok)
		assert.Equal(t, 0, limit)
	})

	t.Run("uses configured limit when env is unset or invalid", func(t *testing.T) {
		t.Setenv("OTEL_GO_X_CARDINALITY_LIMIT", "")
		limit, ok := resolveMetricCardinalityLimit(DefaultAlertMetricCardinalityLimit)
		assert.True(t, ok)
		assert.Equal(t, DefaultAlertMetricCardinalityLimit, limit)

		t.Setenv("OTEL_GO_X_CARDINALITY_LIMIT", "not-a-number")
		limit, ok = resolveMetricCardinalityLimit(DefaultAlertMetricCardinalityLimit)
		assert.True(t, ok)
		assert.Equal(t, DefaultAlertMetricCardinalityLimit, limit)
	})

	t.Run("defers to explicit valid env override", func(t *testing.T) {
		t.Setenv("OTEL_GO_X_CARDINALITY_LIMIT", "25000")
		_, ok := resolveMetricCardinalityLimit(DefaultAlertMetricCardinalityLimit)
		assert.False(t, ok)
	})
}

func TestPrometheusMeterProviderCardinalityPolicyForWorkloadAlerts(t *testing.T) {
	const containers = 2500 // exceeds the 2,000 OTEL SDK default

	gather := func(t *testing.T, opts providerOptions) []*dto.MetricFamily {
		t.Helper()
		t.Setenv("OTEL_GO_X_CARDINALITY_LIMIT", "")

		reg := prometheus.NewRegistry()
		promExp, err := promexporter.New(
			promexporter.WithRegisterer(reg),
			promexporter.WithoutTargetInfo(),
			promexporter.WithoutScopeInfo(),
		)
		require.NoError(t, err)

		mp := newPrometheusMeterProvider(resource.Empty(), promExp, opts)
		t.Cleanup(func() {
			assert.NoError(t, mp.Shutdown(context.Background()))
		})

		counter, err := mp.Meter("node-agent").Int64Counter("node_agent.alert.total")
		require.NoError(t, err)
		for i := range containers {
			counter.Add(context.Background(), 1, otelmetric.WithAttributeSet(attribute.NewSet(
				attribute.String("rule_id", "R1001"),
				attribute.String("target_namespace", "prod"),
				attribute.String("target_container", fmt.Sprintf("ctr-%d", i)),
			)))
		}

		families, err := reg.Gather()
		require.NoError(t, err)
		return families
	}

	t.Run("with workload alert cardinality policy preserves all 2500 containers without overflow", func(t *testing.T) {
		families := gather(t, providerOptions{metricCardinalityLimit: DefaultAlertMetricCardinalityLimit})
		require.Len(t, families, 1)
		metrics := families[0].GetMetric()
		require.Len(t, metrics, containers)
		for _, m := range metrics {
			labels := make(map[string]string, len(m.GetLabel()))
			for _, lp := range m.GetLabel() {
				labels[lp.GetName()] = lp.GetValue()
			}
			assert.NotContains(t, labels, "otel_metric_overflow")
			assert.Equal(t, "R1001", labels["rule_id"])
			assert.Equal(t, "prod", labels["target_namespace"])
			assert.NotEmpty(t, labels["target_container"])
			assert.Equal(t, float64(1), m.GetCounter().GetValue())
		}
	})

	t.Run("without override confirms SDK default overflows at 2000", func(t *testing.T) {
		families := gather(t, providerOptions{})
		require.Len(t, families, 1)
		metrics := families[0].GetMetric()
		require.Len(t, metrics, 2000)
		var sawOverflow bool
		for _, m := range metrics {
			for _, lp := range m.GetLabel() {
				if lp.GetName() == "otel_metric_overflow" && lp.GetValue() == "true" {
					sawOverflow = true
				}
			}
		}
		assert.True(t, sawOverflow)
	})
}

var _ sdkmetric.Option = sdkmetric.WithCardinalityLimit(1)
