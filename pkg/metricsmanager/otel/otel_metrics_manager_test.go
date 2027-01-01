package otelmetrics

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/kubescape/node-agent/pkg/metricsmanager"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	promexporter "go.opentelemetry.io/otel/exporters/prometheus"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func TestContainerProfileConditionalFetchMetrics(t *testing.T) {
	previousProvider := otel.GetMeterProvider()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	otel.SetMeterProvider(provider)
	t.Cleanup(func() {
		err := provider.Shutdown(context.Background())
		otel.SetMeterProvider(previousProvider)
		assert.NoError(t, err)
	})

	manager := NewOTELMetricsManager("", "", false)
	requestModes := []string{"offered", "missing", "ineligible", "forced_revalidation"}
	responseOutcomes := []string{"body", "unchanged", "not_found", "error", "protocol_error"}
	for _, mode := range requestModes {
		manager.ReportContainerProfileConditionalFetchRequest(mode)
	}
	for _, outcome := range responseOutcomes {
		manager.ReportContainerProfileConditionalFetchResponse(outcome)
	}

	var resourceMetrics metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &resourceMetrics))
	assertCounterAttributeValues(t, resourceMetrics,
		"node_agent.profile.conditional_fetch.requests.total", "mode", requestModes)
	assertCounterAttributeValues(t, resourceMetrics,
		"node_agent.profile.conditional_fetch.responses.total", "outcome", responseOutcomes)
}

func TestSandboxPolicyVerdictTelemetryMetrics(t *testing.T) {
	previousProvider := otel.GetMeterProvider()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	otel.SetMeterProvider(provider)
	t.Cleanup(func() {
		err := provider.Shutdown(context.Background())
		otel.SetMeterProvider(previousProvider)
		assert.NoError(t, err)
	})

	manager := NewOTELMetricsManager("", "", false)
	exporterResults := []string{"enqueued", "delivered", "dropped", "receiver_error", "enrichment_error"}
	kernelResults := []string{"submitted", "lost", "observation_error"}
	for _, result := range exporterResults {
		manager.ReportSandboxPolicyExporterEvents(result, 1)
	}
	for _, result := range kernelResults {
		manager.ReportSandboxPolicyKernelEvents(result, 1)
	}
	manager.ReportSandboxPolicySectionKernelEvents("file", "dropped", 7)
	manager.ReportSandboxPolicyDecodeErrors(3)
	manager.SetSandboxPolicyKernelStatsComplete(false)

	var resourceMetrics metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &resourceMetrics))
	assertCounterAttributeValues(t, resourceMetrics,
		"node_agent.sandbox_policy.exporter.events.total", "result", exporterResults)
	assertCounterAttributeValues(t, resourceMetrics,
		"node_agent.sandbox_policy.kernel.events.total", "result", kernelResults)
	found := map[string]bool{}
	for _, scopeMetrics := range resourceMetrics.ScopeMetrics {
		for _, exportedMetric := range scopeMetrics.Metrics {
			switch exportedMetric.Name {
			case "node_agent.sandbox_policy.section_kernel.events.total":
				sum, ok := exportedMetric.Data.(metricdata.Sum[int64])
				require.True(t, ok)
				require.Len(t, sum.DataPoints, 1)
				point := sum.DataPoints[0]
				assert.Equal(t, int64(7), point.Value)
				assert.ElementsMatch(t, []attribute.KeyValue{
					attribute.String("section", "file"), attribute.String("result", "dropped"),
				}, point.Attributes.ToSlice())
				found[exportedMetric.Name] = true
			case "node_agent.sandbox_policy.decode_errors.total":
				sum, ok := exportedMetric.Data.(metricdata.Sum[int64])
				require.True(t, ok)
				require.Len(t, sum.DataPoints, 1)
				assert.Equal(t, int64(3), sum.DataPoints[0].Value)
				found[exportedMetric.Name] = true
			case "node_agent.sandbox_policy.kernel.stats_complete":
				gauge, ok := exportedMetric.Data.(metricdata.Gauge[float64])
				require.True(t, ok)
				require.Len(t, gauge.DataPoints, 1)
				assert.Equal(t, 0.0, gauge.DataPoints[0].Value)
				found[exportedMetric.Name] = true
			}
		}
	}
	assert.Len(t, found, 3)
}

func assertCounterAttributeValues(
	t *testing.T,
	resourceMetrics metricdata.ResourceMetrics,
	metricName string,
	attributeKey attribute.Key,
	want []string,
) {
	t.Helper()

	seen := make(map[string]int64, len(want))
	for _, scopeMetrics := range resourceMetrics.ScopeMetrics {
		for _, exportedMetric := range scopeMetrics.Metrics {
			if exportedMetric.Name != metricName {
				continue
			}
			sum, ok := exportedMetric.Data.(metricdata.Sum[int64])
			require.True(t, ok, "%s must export as an int64 sum", metricName)
			for _, point := range sum.DataPoints {
				attributes := point.Attributes.ToSlice()
				require.Len(t, attributes, 1, "%s must have only its closed-cardinality attribute", metricName)
				assert.Equal(t, attributeKey, attributes[0].Key)
				seen[attributes[0].Value.AsString()] = point.Value
			}
		}
	}

	require.Len(t, seen, len(want), "%s must export every expected label value", metricName)
	for _, value := range want {
		assert.Equal(t, int64(1), seen[value], "%s{%s=%q}", metricName, attributeKey, value)
	}
}

func setupTestMeterProvider(t *testing.T) *sdkmetric.ManualReader {
	t.Helper()
	previousProvider := otel.GetMeterProvider()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	otel.SetMeterProvider(provider)
	t.Cleanup(func() {
		err := provider.Shutdown(context.Background())
		otel.SetMeterProvider(previousProvider)
		assert.NoError(t, err)
	})
	return reader
}

func collectMetricPoints(t *testing.T, reader *sdkmetric.ManualReader, metricName string) []metricdata.DataPoint[int64] {
	t.Helper()
	var resourceMetrics metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &resourceMetrics))
	for _, scopeMetrics := range resourceMetrics.ScopeMetrics {
		for _, exportedMetric := range scopeMetrics.Metrics {
			if exportedMetric.Name != metricName {
				continue
			}
			sum, ok := exportedMetric.Data.(metricdata.Sum[int64])
			require.True(t, ok, "%s must export as an int64 sum", metricName)
			return sum.DataPoints
		}
	}
	return nil
}

func TestAlertMetricLabels(t *testing.T) {
	t.Run("disabled by default omits workload counters and keeps baseline labels", func(t *testing.T) {
		reader := setupTestMeterProvider(t)
		m := NewOTELMetricsManager("", "", false)

		m.ReportRuleAlert("R1001", metricsmanager.AlertLabels{Namespace: "prod", Container: "web"})
		m.ReportRuleAlert("R1001", metricsmanager.AlertLabels{Namespace: "staging", Container: "worker"})
		m.ReportAlertSuppressed("R1001", "cooldown", metricsmanager.AlertLabels{Namespace: "prod", Container: "web"})

		alertPoints := collectMetricPoints(t, reader, "node_agent.alert.total")
		require.Len(t, alertPoints, 1)
		assert.Equal(t, int64(2), alertPoints[0].Value)
		assert.ElementsMatch(t, []attribute.KeyValue{
			attribute.String("rule_id", "R1001"),
		}, alertPoints[0].Attributes.ToSlice())

		supPoints := collectMetricPoints(t, reader, "node_agent.alert.suppressed.total")
		require.Len(t, supPoints, 1)
		assert.Equal(t, int64(1), supPoints[0].Value)
		assert.ElementsMatch(t, []attribute.KeyValue{
			attribute.String("rule_id", "R1001"),
			attribute.String("reason", "cooldown"),
		}, supPoints[0].Attributes.ToSlice())

		assert.Nil(t, collectMetricPoints(t, reader, "node_agent.alert.workload.total"))
		assert.Nil(t, collectMetricPoints(t, reader, "node_agent.alert.suppressed.workload.total"))
	})

	t.Run("namespace only aggregates containers and keeps baseline counters independent", func(t *testing.T) {
		reader := setupTestMeterProvider(t)
		m := NewOTELMetricsManager("", "", false, WithAlertMetricLabels([]string{
			metricsmanager.AlertMetricLabelTargetNamespace,
		}))

		m.ReportRuleAlert("R1001", metricsmanager.AlertLabels{Namespace: "prod", Container: "web"})
		m.ReportRuleAlert("R1001", metricsmanager.AlertLabels{Namespace: "prod", Container: "sidecar"})
		m.ReportRuleAlert("R1001", metricsmanager.AlertLabels{}) // host event
		m.ReportAlertSuppressed("R1001", "policy", metricsmanager.AlertLabels{Namespace: "prod", Container: "web"})

		baseAlerts := collectMetricPoints(t, reader, "node_agent.alert.total")
		require.Len(t, baseAlerts, 1)
		assert.Equal(t, int64(3), baseAlerts[0].Value)
		assert.ElementsMatch(t, []attribute.KeyValue{
			attribute.String("rule_id", "R1001"),
		}, baseAlerts[0].Attributes.ToSlice())

		workloadAlerts := collectMetricPoints(t, reader, "node_agent.alert.workload.total")
		require.Len(t, workloadAlerts, 2)
		byNS := map[string]int64{}
		for _, pt := range workloadAlerts {
			attrs := pt.Attributes.ToSlice()
			require.Len(t, attrs, 2)
			ns, ok := pt.Attributes.Value("target_namespace")
			require.True(t, ok)
			byNS[ns.AsString()] = pt.Value
		}
		assert.Equal(t, int64(2), byNS["prod"])
		assert.Equal(t, int64(1), byNS[""])

		baseSup := collectMetricPoints(t, reader, "node_agent.alert.suppressed.total")
		require.Len(t, baseSup, 1)
		assert.ElementsMatch(t, []attribute.KeyValue{
			attribute.String("rule_id", "R1001"),
			attribute.String("reason", "policy"),
		}, baseSup[0].Attributes.ToSlice())

		workloadSup := collectMetricPoints(t, reader, "node_agent.alert.suppressed.workload.total")
		require.Len(t, workloadSup, 1)
		assert.ElementsMatch(t, []attribute.KeyValue{
			attribute.String("rule_id", "R1001"),
			attribute.String("reason", "policy"),
			attribute.String("target_namespace", "prod"),
		}, workloadSup[0].Attributes.ToSlice())
	})

	t.Run("container only omits namespace", func(t *testing.T) {
		reader := setupTestMeterProvider(t)
		m := NewOTELMetricsManager("", "", false, WithAlertMetricLabels([]string{
			metricsmanager.AlertMetricLabelTargetContainer,
		}))

		m.ReportRuleAlert("R1001", metricsmanager.AlertLabels{Namespace: "prod", Container: "api"})
		m.ReportAlertSuppressed("R1001", "rate_limit", metricsmanager.AlertLabels{Namespace: "prod", Container: "api"})

		baseAlerts := collectMetricPoints(t, reader, "node_agent.alert.total")
		require.Len(t, baseAlerts, 1)
		assert.ElementsMatch(t, []attribute.KeyValue{attribute.String("rule_id", "R1001")}, baseAlerts[0].Attributes.ToSlice())

		workloadAlerts := collectMetricPoints(t, reader, "node_agent.alert.workload.total")
		require.Len(t, workloadAlerts, 1)
		assert.ElementsMatch(t, []attribute.KeyValue{
			attribute.String("rule_id", "R1001"),
			attribute.String("target_container", "api"),
		}, workloadAlerts[0].Attributes.ToSlice())

		workloadSup := collectMetricPoints(t, reader, "node_agent.alert.suppressed.workload.total")
		require.Len(t, workloadSup, 1)
		assert.ElementsMatch(t, []attribute.KeyValue{
			attribute.String("rule_id", "R1001"),
			attribute.String("reason", "rate_limit"),
			attribute.String("target_container", "api"),
		}, workloadSup[0].Attributes.ToSlice())
	})

	t.Run("both namespace and container enabled including empty host labels", func(t *testing.T) {
		reader := setupTestMeterProvider(t)
		m := NewOTELMetricsManager("", "", false, WithAlertMetricLabels([]string{
			metricsmanager.AlertMetricLabelTargetNamespace,
			metricsmanager.AlertMetricLabelTargetContainer,
		}))

		m.ReportRuleAlert("malware", metricsmanager.AlertLabels{Namespace: "payments", Container: "checkout"})
		m.ReportRuleAlert("R1005", metricsmanager.AlertLabels{}) // host event
		m.ReportAlertSuppressed("R1005", "eval_error", metricsmanager.AlertLabels{Namespace: "payments", Container: "checkout"})

		baseAlerts := collectMetricPoints(t, reader, "node_agent.alert.total")
		require.Len(t, baseAlerts, 2)

		workloadAlerts := collectMetricPoints(t, reader, "node_agent.alert.workload.total")
		require.Len(t, workloadAlerts, 2)

		workloadSup := collectMetricPoints(t, reader, "node_agent.alert.suppressed.workload.total")
		require.Len(t, workloadSup, 1)
		assert.Equal(t, int64(1), workloadSup[0].Value)
		assert.ElementsMatch(t, []attribute.KeyValue{
			attribute.String("rule_id", "R1005"),
			attribute.String("reason", "eval_error"),
			attribute.String("target_namespace", "payments"),
			attribute.String("target_container", "checkout"),
		}, workloadSup[0].Attributes.ToSlice())
	})
}

func TestAlertMetricLabelsOverflowPreservesBaselineAttribution(t *testing.T) {
	t.Setenv("OTEL_GO_X_CARDINALITY_LIMIT", "")
	previousProvider := otel.GetMeterProvider()
	reg := prometheus.NewRegistry()
	promExp, err := promexporter.New(
		promexporter.WithRegisterer(reg),
		promexporter.WithoutTargetInfo(),
		promexporter.WithoutScopeInfo(),
	)
	require.NoError(t, err)
	// Intentionally use the default 2,000-series SDK limit to test real overflow.
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(promExp))
	otel.SetMeterProvider(provider)
	t.Cleanup(func() {
		assert.NoError(t, provider.Shutdown(context.Background()))
		otel.SetMeterProvider(previousProvider)
	})

	m := NewOTELMetricsManager("", "", false, WithAlertMetricLabels([]string{
		metricsmanager.AlertMetricLabelTargetNamespace,
		metricsmanager.AlertMetricLabelTargetContainer,
	}))

	const totalPerRule = 1250
	const totalAlerts = totalPerRule * 2 // 2,500 > 2,000 SDK default limit
	for i := range totalAlerts {
		ruleID := "R1001"
		reason := "cooldown"
		if i%2 == 1 {
			ruleID = "R1002"
			reason = "rate_limit"
		}
		lbls := metricsmanager.AlertLabels{
			Namespace: "prod",
			Container: fmt.Sprintf("ctr-%d", i),
		}
		m.ReportRuleAlert(ruleID, lbls)
		m.ReportAlertSuppressed(ruleID, reason, lbls)
	}

	families, err := reg.Gather()
	require.NoError(t, err)

	byFamily := make(map[string][]map[string]string, len(families))
	valuesByFamily := make(map[string][]float64, len(families))
	for _, mf := range families {
		for _, pt := range mf.GetMetric() {
			lbls := make(map[string]string, len(pt.GetLabel()))
			for _, lp := range pt.GetLabel() {
				lbls[lp.GetName()] = lp.GetValue()
			}
			byFamily[mf.GetName()] = append(byFamily[mf.GetName()], lbls)
			valuesByFamily[mf.GetName()] = append(valuesByFamily[mf.GetName()], pt.GetCounter().GetValue())
		}
	}

	// Baseline rule/reason counters must preserve exact attribution with zero overflow.
	require.Len(t, byFamily["node_agent_alert_total"], 2)
	ruleTotals := map[string]float64{}
	for i, lbls := range byFamily["node_agent_alert_total"] {
		assert.NotContains(t, lbls, "otel_metric_overflow")
		ruleTotals[lbls["rule_id"]] += valuesByFamily["node_agent_alert_total"][i]
	}
	assert.Equal(t, map[string]float64{"R1001": totalPerRule, "R1002": totalPerRule}, ruleTotals)

	require.Len(t, byFamily["node_agent_alert_suppressed_total"], 2)
	reasonTotals := map[string]float64{}
	for i, lbls := range byFamily["node_agent_alert_suppressed_total"] {
		assert.NotContains(t, lbls, "otel_metric_overflow")
		reasonTotals[lbls["rule_id"]+"/"+lbls["reason"]] += valuesByFamily["node_agent_alert_suppressed_total"][i]
	}
	assert.Equal(t, map[string]float64{
		"R1001/cooldown":   totalPerRule,
		"R1002/rate_limit": totalPerRule,
	}, reasonTotals)

	// Workload breakdown counters stay bounded at 2,000 series (1,999 attributed + 1 overflow = 501).
	for _, workloadMetric := range []string{
		"node_agent_alert_workload_total",
		"node_agent_alert_suppressed_workload_total",
	} {
		require.Len(t, byFamily[workloadMetric], 2000)
		var overflowCount int
		var overflowSum, attributedSum float64
		for i, lbls := range byFamily[workloadMetric] {
			val := valuesByFamily[workloadMetric][i]
			if lbls["otel_metric_overflow"] == "true" {
				overflowCount++
				overflowSum += val
			} else {
				assert.Equal(t, "prod", lbls["target_namespace"])
				assert.NotEmpty(t, lbls["target_container"])
				attributedSum += val
			}
		}
		assert.Equal(t, 1, overflowCount)
		assert.Equal(t, float64(501), overflowSum)
		assert.Equal(t, float64(totalAlerts), attributedSum+overflowSum)
	}
}

func TestAlertMetricLabelsBoundedCacheAndConcurrency(t *testing.T) {
	t.Run("wrapper LRU cache stays bounded and evicted keys re-attribute cleanly", func(t *testing.T) {
		previousProvider := otel.GetMeterProvider()
		reader := sdkmetric.NewManualReader()
		const sdkLimit = 10000
		provider := sdkmetric.NewMeterProvider(
			sdkmetric.WithReader(reader),
			sdkmetric.WithCardinalityLimit(sdkLimit),
		)
		otel.SetMeterProvider(provider)
		t.Cleanup(func() {
			assert.NoError(t, provider.Shutdown(context.Background()))
			otel.SetMeterProvider(previousProvider)
		})

		m := NewOTELMetricsManager("", "", false, WithAlertMetricLabels([]string{
			metricsmanager.AlertMetricLabelTargetNamespace,
			metricsmanager.AlertMetricLabelTargetContainer,
		}))

		totalUnique := alertTargetCacheSize + 150
		for i := range totalUnique {
			lbls := metricsmanager.AlertLabels{
				Namespace: "ns",
				Container: fmt.Sprintf("ctr-%d", i),
			}
			m.ReportRuleAlert("R1001", lbls)
			m.ReportAlertSuppressed("R1001", "cooldown", lbls)
		}
		assert.Equal(t, alertTargetCacheSize, m.alertTargetCache.Len())
		assert.Equal(t, alertTargetCacheSize, m.suppressedTargetCache.Len())

		// Re-report an evicted key to verify LRU eviction does not corrupt attribution.
		m.ReportRuleAlert("R1001", metricsmanager.AlertLabels{Namespace: "ns", Container: "ctr-0"})
		m.ReportAlertSuppressed("R1001", "cooldown", metricsmanager.AlertLabels{Namespace: "ns", Container: "ctr-0"})

		baseAlerts := collectMetricPoints(t, reader, "node_agent.alert.total")
		require.Len(t, baseAlerts, 1)
		assert.Equal(t, int64(totalUnique+1), baseAlerts[0].Value)

		baseSup := collectMetricPoints(t, reader, "node_agent.alert.suppressed.total")
		require.Len(t, baseSup, 1)
		assert.Equal(t, int64(totalUnique+1), baseSup[0].Value)

		assertAttributedHighCard := func(points []metricdata.DataPoint[int64], wantReason bool) {
			require.Len(t, points, totalUnique)
			seen := make(map[string]int64, totalUnique)
			for _, pt := range points {
				_, hasOverflow := pt.Attributes.Value("otel.metric.overflow")
				require.False(t, hasOverflow)

				ruleID, ok := pt.Attributes.Value("rule_id")
				require.True(t, ok)
				assert.Equal(t, "R1001", ruleID.AsString())
				if wantReason {
					reason, ok := pt.Attributes.Value("reason")
					require.True(t, ok)
					assert.Equal(t, "cooldown", reason.AsString())
				}
				ns, ok := pt.Attributes.Value("target_namespace")
				require.True(t, ok)
				assert.Equal(t, "ns", ns.AsString())
				ctr, ok := pt.Attributes.Value("target_container")
				require.True(t, ok)
				seen[ctr.AsString()] = pt.Value
			}
			require.Len(t, seen, totalUnique)
			assert.Equal(t, int64(2), seen["ctr-0"])
			assert.Equal(t, int64(1), seen[fmt.Sprintf("ctr-%d", totalUnique-1)])
		}

		assertAttributedHighCard(collectMetricPoints(t, reader, "node_agent.alert.workload.total"), false)
		assertAttributedHighCard(collectMetricPoints(t, reader, "node_agent.alert.suppressed.workload.total"), true)
	})

	t.Run("concurrent increments preserve exact counts", func(t *testing.T) {
		reader := setupTestMeterProvider(t)
		m := NewOTELMetricsManager("", "", false, WithAlertMetricLabels([]string{
			metricsmanager.AlertMetricLabelTargetNamespace,
			metricsmanager.AlertMetricLabelTargetContainer,
		}))

		var wg sync.WaitGroup
		for g := range 8 {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for i := range 25 {
					lbls := metricsmanager.AlertLabels{
						Namespace: fmt.Sprintf("team-%d", id%2),
						Container: fmt.Sprintf("svc-%d", i%5),
					}
					m.ReportRuleAlert("R1002", lbls)
					m.ReportAlertSuppressed("R1002", "policy", lbls)
				}
			}(g)
		}
		wg.Wait()

		sumRule := func(metricName string) int64 {
			var total int64
			for _, pt := range collectMetricPoints(t, reader, metricName) {
				if id, ok := pt.Attributes.Value("rule_id"); ok && id.AsString() == "R1002" {
					total += pt.Value
				}
			}
			return total
		}
		assert.Equal(t, int64(8*25), sumRule("node_agent.alert.total"))
		assert.Equal(t, int64(8*25), sumRule("node_agent.alert.workload.total"))
		assert.Equal(t, int64(8*25), sumRule("node_agent.alert.suppressed.total"))
		assert.Equal(t, int64(8*25), sumRule("node_agent.alert.suppressed.workload.total"))
	})
}

func TestAlertMetricLabelsPrometheusExposition(t *testing.T) {
	previousProvider := otel.GetMeterProvider()
	reg := prometheus.NewRegistry()
	promExp, err := promexporter.New(
		promexporter.WithRegisterer(reg),
		promexporter.WithoutTargetInfo(),
		promexporter.WithoutScopeInfo(),
	)
	require.NoError(t, err)
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(promExp))
	otel.SetMeterProvider(provider)
	t.Cleanup(func() {
		assert.NoError(t, provider.Shutdown(context.Background()))
		otel.SetMeterProvider(previousProvider)
	})

	m := NewOTELMetricsManager("", "", false, WithAlertMetricLabels([]string{
		metricsmanager.AlertMetricLabelTargetNamespace,
		metricsmanager.AlertMetricLabelTargetContainer,
	}))
	m.ReportRuleAlert("R1001", metricsmanager.AlertLabels{Namespace: "prod", Container: "api"})
	m.ReportAlertSuppressed("R1001", "cooldown", metricsmanager.AlertLabels{Namespace: "prod", Container: "api"})

	families, err := reg.Gather()
	require.NoError(t, err)

	byName := make(map[string]map[string]string)
	for _, mf := range families {
		for _, metric := range mf.GetMetric() {
			labels := make(map[string]string, len(metric.GetLabel()))
			for _, lp := range metric.GetLabel() {
				labels[lp.GetName()] = lp.GetValue()
			}
			byName[mf.GetName()] = labels
		}
	}

	assert.Equal(t, map[string]string{
		"rule_id": "R1001",
	}, byName["node_agent_alert_total"])
	assert.Equal(t, map[string]string{
		"rule_id":          "R1001",
		"target_namespace": "prod",
		"target_container": "api",
	}, byName["node_agent_alert_workload_total"])
	assert.Equal(t, map[string]string{
		"rule_id": "R1001",
		"reason":  "cooldown",
	}, byName["node_agent_alert_suppressed_total"])
	assert.Equal(t, map[string]string{
		"rule_id":          "R1001",
		"reason":           "cooldown",
		"target_namespace": "prod",
		"target_container": "api",
	}, byName["node_agent_alert_suppressed_workload_total"])
}
