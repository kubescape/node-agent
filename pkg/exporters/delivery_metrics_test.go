package exporters

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/node-agent/pkg/hostfimsensor"
	mmtypes "github.com/kubescape/node-agent/pkg/malwaremanager/v1/types"
	ruletypes "github.com/kubescape/node-agent/pkg/rulemanager/types"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func deliveryTestExporter(t *testing.T, config HTTPExporterConfig) (*HTTPExporter, *sdkmetric.ManualReader) {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { require.NoError(t, provider.Shutdown(context.Background())) })
	exporter, err := NewHTTPExporter(config, "", "", nil, "", armotypes.AlertSourcePlatformHostAgent)
	require.NoError(t, err)
	exporter.deliveryMetrics = newDeliveryMetrics(provider.Meter("node-agent"))
	if exporter.bulkManager != nil {
		exporter.bulkManager.deliveryMetrics = exporter.deliveryMetrics
	}
	t.Cleanup(func() { _ = exporter.Close() })
	return exporter, reader
}

func deliveryTestCollect(t *testing.T, reader *sdkmetric.ManualReader) metricdata.ResourceMetrics {
	t.Helper()
	var data metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(t.Context(), &data))
	return data
}

func deliveryTestCount(t *testing.T, data metricdata.ResourceMetrics, name string, attrs map[string]string) int64 {
	t.Helper()
	var count int64
	for _, scope := range data.ScopeMetrics {
		for _, instrument := range scope.Metrics {
			if instrument.Name != name {
				continue
			}
			sum, ok := instrument.Data.(metricdata.Sum[int64])
			require.True(t, ok)
			for _, point := range sum.DataPoints {
				matches := true
				for key, value := range attrs {
					got, exists := point.Attributes.Value(attribute.Key(key))
					matches = matches && exists && got.AsString() == value
				}
				if matches {
					count += point.Value
				}
			}
		}
	}
	return count
}

func deliveryTestRule(containerID string) *ruletypes.GenericRuleFailure {
	return &ruletypes.GenericRuleFailure{
		BaseRuntimeAlert:       armotypes.BaseRuntimeAlert{AlertName: "test"},
		RuntimeAlertK8sDetails: armotypes.RuntimeAlertK8sDetails{ContainerID: containerID},
		RuleID:                 "R0001",
	}
}

func TestDeliveryMetricsHTTPStatus(t *testing.T) {
	for _, status := range []int{200, 202, 204, 401, 429, 500, 503} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
			}))
			t.Cleanup(server.Close)

			exporter, reader := deliveryTestExporter(t, HTTPExporterConfig{URL: server.URL})
			// Bypass retry queue to test direct HTTP status accounting synchronously.
			exporter.ruleRetries = nil
			exporter.SendRuleAlert(deliveryTestRule("c1"))

			data := deliveryTestCollect(t, reader)
			kindAttrs := map[string]string{"kind": alertKindRule}
			require.Equal(t, int64(1), deliveryTestCount(t, data, "exporter_alerts_received_total", kindAttrs))
			require.Equal(t, int64(1), deliveryTestCount(t, data, "exporter_alerts_admitted_total", kindAttrs))

			outcome := "http_error"
			accepted, discarded := int64(0), int64(1)
			if status < 300 {
				outcome = "accepted"
				accepted, discarded = 1, 0
			}
			require.Equal(t, accepted, deliveryTestCount(t, data, "exporter_alerts_http_accepted_total", kindAttrs))
			require.Equal(t, discarded, deliveryTestCount(t, data, "exporter_alerts_discarded_total", map[string]string{"kind": alertKindRule, "reason": "direct_send_failed"}))
			require.Equal(t, int64(1), deliveryTestCount(t, data, "exporter_alerts_http_requests_total", map[string]string{
				"outcome":     outcome,
				"status_code": strconv.Itoa(status),
			}))
		})
	}
}

func TestDeliveryMetricsMalwareAndFIM(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	exporter, reader := deliveryTestExporter(t, HTTPExporterConfig{URL: server.URL})
	exporter.SendMalwareAlert(&mmtypes.GenericMalwareResult{
		BasicRuntimeAlert:      armotypes.BaseRuntimeAlert{AlertName: "malware"},
		RuntimeAlertK8sDetails: armotypes.RuntimeAlertK8sDetails{ContainerID: "c1"},
	})
	exporter.SendFimAlerts([]hostfimsensor.FimEvent{
		&hostfimsensor.FimEventImpl{Path: "/etc/passwd", EventType: hostfimsensor.FimEventTypeChange},
		&hostfimsensor.FimEventImpl{Path: "/etc/shadow", EventType: hostfimsensor.FimEventTypeChange},
	})

	data := deliveryTestCollect(t, reader)
	require.Equal(t, int64(1), deliveryTestCount(t, data, "exporter_alerts_received_total", map[string]string{"kind": alertKindMalware}))
	require.Equal(t, int64(1), deliveryTestCount(t, data, "exporter_alerts_http_accepted_total", map[string]string{"kind": alertKindMalware}))
	require.Equal(t, int64(2), deliveryTestCount(t, data, "exporter_alerts_received_total", map[string]string{"kind": alertKindFim}))
	require.Equal(t, int64(2), deliveryTestCount(t, data, "exporter_alerts_admitted_total", map[string]string{"kind": alertKindFim}))
	require.Equal(t, int64(2), deliveryTestCount(t, data, "exporter_alerts_http_accepted_total", map[string]string{"kind": alertKindFim}))
}

func TestDeliveryMetricsRateLimitExcludesNotice(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	exporter, reader := deliveryTestExporter(t, HTTPExporterConfig{
		URL:                server.URL,
		MaxAlertsPerMinute: 1,
	})
	exporter.SendRuleAlert(deliveryTestRule("c1"))
	exporter.SendRuleAlert(deliveryTestRule("c1")) // refused; triggers synthetic AlertLimitReached

	data := deliveryTestCollect(t, reader)
	kindAttrs := map[string]string{"kind": alertKindRule}
	require.Equal(t, int64(2), deliveryTestCount(t, data, "exporter_alerts_received_total", kindAttrs))
	require.Equal(t, int64(1), deliveryTestCount(t, data, "exporter_alerts_admitted_total", kindAttrs))
	require.Equal(t, int64(1), deliveryTestCount(t, data, "exporter_alerts_http_accepted_total", kindAttrs))
	// Two HTTP requests (1 real alert + 1 synthetic limit notice), only 1 real alert accepted.
	require.Equal(t, int64(2), deliveryTestCount(t, data, "exporter_alerts_http_requests_total", map[string]string{
		"outcome":     "accepted",
		"status_code": "200",
	}))
}

func TestDeliveryMetricsRuleRetryQueue(t *testing.T) {
	t.Run("429 then 200 counts two requests and one accepted alert", func(t *testing.T) {
		var calls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if calls.Add(1) == 1 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(server.Close)

		exporter, reader := deliveryTestExporter(t, HTTPExporterConfig{URL: server.URL, MaxAlertsPerMinute: 60000})
		exporter.SendRuleAlert(deliveryTestRule("c1"))

		require.Eventually(t, func() bool {
			data := deliveryTestCollect(t, reader)
			return deliveryTestCount(t, data, "exporter_alerts_http_accepted_total", map[string]string{"kind": alertKindRule}) == 1
		}, 3*time.Second, 20*time.Millisecond)

		data := deliveryTestCollect(t, reader)
		require.Equal(t, int64(1), deliveryTestCount(t, data, "exporter_alerts_http_requests_total", map[string]string{"outcome": "http_error", "status_code": "429"}))
		require.Equal(t, int64(1), deliveryTestCount(t, data, "exporter_alerts_http_requests_total", map[string]string{"outcome": "accepted", "status_code": "200"}))
		require.Equal(t, int64(0), deliveryTestCount(t, data, "exporter_alerts_discarded_total", map[string]string{"kind": alertKindRule}))
	})

	t.Run("close records shutdown discards", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		t.Cleanup(server.Close)

		exporter, reader := deliveryTestExporter(t, HTTPExporterConfig{URL: server.URL})
		exporter.SendRuleAlert(deliveryTestRule("c1"))
		require.NoError(t, exporter.Close())

		data := deliveryTestCollect(t, reader)
		require.Equal(t, int64(1), deliveryTestCount(t, data, "exporter_alerts_discarded_total", map[string]string{
			"kind":   alertKindRule,
			"reason": "shutdown",
		}))
	})
}

func TestDeliveryMetricsBulkManager(t *testing.T) {
	t.Run("missing container id and retries exhausted", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		t.Cleanup(server.Close)

		exporter, reader := deliveryTestExporter(t, HTTPExporterConfig{
			URL:                  server.URL,
			EnableAlertBulking:   true,
			BulkMaxAlerts:        1,
			BulkTimeoutSeconds:   1,
			BulkSendQueueSize:    10,
			BulkMaxRetries:       1,
			BulkRetryBaseDelayMs: 10,
			BulkRetryMaxDelayMs:  20,
		})

		exporter.SendRuleAlert(deliveryTestRule(""))
		exporter.SendRuleAlert(deliveryTestRule("c1"))

		require.Eventually(t, func() bool {
			data := deliveryTestCollect(t, reader)
			return deliveryTestCount(t, data, "exporter_alerts_discarded_total", map[string]string{
				"kind":   alertKindRule,
				"reason": "retries_exhausted",
			}) == 1
		}, 3*time.Second, 20*time.Millisecond)

		data := deliveryTestCollect(t, reader)
		require.Equal(t, int64(1), deliveryTestCount(t, data, "exporter_alerts_discarded_total", map[string]string{
			"kind":   alertKindRule,
			"reason": "missing_container_id",
		}))
	})

	t.Run("non-retryable rejection is discarded immediately", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
		}))
		t.Cleanup(server.Close)

		exporter, reader := deliveryTestExporter(t, HTTPExporterConfig{
			URL:                server.URL,
			EnableAlertBulking: true,
			BulkMaxAlerts:      1,
			BulkTimeoutSeconds: 1,
			BulkSendQueueSize:  10,
			BulkMaxRetries:     3,
		})

		exporter.SendRuleAlert(deliveryTestRule("c1"))

		require.Eventually(t, func() bool {
			data := deliveryTestCollect(t, reader)
			return deliveryTestCount(t, data, "exporter_alerts_discarded_total", map[string]string{
				"kind":   alertKindRule,
				"reason": "non_retryable_rejection",
			}) == 1
		}, 3*time.Second, 20*time.Millisecond)
	})
}
