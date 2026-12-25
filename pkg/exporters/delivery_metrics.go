package exporters

import (
	"context"
	"strconv"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Closed set of alert kinds for delivery metrics so label cardinality stays bounded.
const (
	alertKindRule    = "rule"
	alertKindMalware = "malware"
	alertKindFim     = "fim"
)

// deliveryMetrics records exporter alert lifecycle counts and HTTP request
// outcomes onto an injected metric.Meter. Instruments are instance-scoped so
// tests can pass an isolated MeterProvider and registration failures never
// affect alert delivery.
type deliveryMetrics struct {
	received     metric.Int64Counter
	admitted     metric.Int64Counter
	accepted     metric.Int64Counter
	discarded    metric.Int64Counter
	httpRequests metric.Int64Counter
	httpDuration metric.Float64Histogram
}

func newDeliveryMetrics(meter metric.Meter) *deliveryMetrics {
	m := &deliveryMetrics{}
	for _, instrument := range []struct {
		name        string
		description string
		target      *metric.Int64Counter
	}{
		{"exporter_alerts_received_total", "Individual alerts submitted to the HTTP exporter before rate limiting", &m.received},
		{"exporter_alerts_admitted_total", "Individual alerts admitted by the HTTP exporter rate limiter", &m.admitted},
		{"exporter_alerts_http_accepted_total", "Individual alerts in requests receiving HTTP 2xx; does not imply backend persistence", &m.accepted},
		{"exporter_alerts_discarded_total", "Individual alerts permanently discarded after rate-limit admission, by reason", &m.discarded},
		{"exporter_alerts_http_requests_total", "Alert HTTP request outcomes, including preflight failures and retries", &m.httpRequests},
	} {
		counter, err := meter.Int64Counter(instrument.name, metric.WithDescription(instrument.description))
		if err != nil {
			logger.L().Warning("exporters: delivery metric registration failed", helpers.String("metric", instrument.name), helpers.Error(err))
			continue
		}
		*instrument.target = counter
	}

	var err error
	m.httpDuration, err = meter.Float64Histogram("exporter_alerts_http_request_duration_seconds",
		metric.WithDescription("Alert HTTP request duration"),
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(0.005, 0.01, 0.05, 0.1, 0.5, 1, 5, 10, 30))
	if err != nil {
		logger.L().Warning("exporters: delivery duration metric registration failed", helpers.Error(err))
	}
	return m
}

func (m *deliveryMetrics) recordReceived(kind string, count int) {
	if m != nil {
		recordAlertCount(m.received, kind, count)
	}
}

func (m *deliveryMetrics) recordAdmitted(kind string, count int) {
	if m != nil {
		recordAlertCount(m.admitted, kind, count)
	}
}

func recordAlertCount(counter metric.Int64Counter, kind string, count int) {
	if counter != nil && count > 0 {
		counter.Add(context.Background(), int64(count), metric.WithAttributes(attribute.String("kind", kind)))
	}
}

func (m *deliveryMetrics) recordDiscardedKind(kind string, count int, reason string) {
	if m != nil && m.discarded != nil && count > 0 {
		m.discarded.Add(context.Background(), int64(count), metric.WithAttributes(
			attribute.String("kind", kind),
			attribute.String("reason", reason),
		))
	}
}

func (m *deliveryMetrics) recordDiscardedCounts(kindCounts map[string]int, reason string) {
	for kind, count := range kindCounts {
		m.recordDiscardedKind(kind, count, reason)
	}
}

func (m *deliveryMetrics) recordDiscarded(alerts []armotypes.RuntimeAlert, reason string) {
	m.recordDiscardedCounts(alertMetricCounts(alerts), reason)
}

func (m *deliveryMetrics) recordHTTP(ctx context.Context, kindCounts map[string]int, outcome string, statusCode int, elapsed time.Duration) {
	if m == nil {
		return
	}
	status := "none"
	if statusCode >= 100 && statusCode <= 599 {
		status = strconv.Itoa(statusCode)
	} else if statusCode != 0 {
		status = "other"
	}
	attrs := metric.WithAttributes(
		attribute.String("outcome", outcome),
		attribute.String("status_code", status),
	)
	if m.httpRequests != nil {
		m.httpRequests.Add(ctx, 1, attrs)
	}
	if m.httpDuration != nil {
		m.httpDuration.Record(ctx, elapsed.Seconds(), attrs)
	}
	if outcome == "accepted" {
		for kind, count := range kindCounts {
			recordAlertCount(m.accepted, kind, count)
		}
	}
}

// alertMetricCounts aggregates alerts by closed kind, skipping synthetic
// AlertLimitReached notices so rate-limit warnings are never counted as detections.
func alertMetricCounts(alerts []armotypes.RuntimeAlert) map[string]int {
	counts := make(map[string]int)
	for _, alert := range alerts {
		if alert.RuleID == "" && alert.AlertName == string(AlertTypeLimitReached) {
			continue
		}
		kind := alertKindRule
		if alert.RuleID == malwareRuleID {
			kind = alertKindMalware
		}
		counts[kind]++
	}
	return counts
}
