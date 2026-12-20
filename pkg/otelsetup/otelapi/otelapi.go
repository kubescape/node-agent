// Package otelapi holds the node-agent OTel accessors (Tracer, Meter, Logger),
// the slow-evaluation threshold, the structured alert log record and the
// profile lifecycle tracker. It imports only the OTel API, so code that emits
// telemetry does not link the SDK and the exporters that package otelsetup
// sets up. Package otelsetup re-exports each name.
package otelapi

import (
	"context"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

// slowEvalThresholdNs is the configured slow-evaluation threshold in
// nanoseconds. otelsetup.InitProviders sets it from
// OTEL_SLOW_EVAL_THRESHOLD_MS (default 5ms) and callers read it via
// SlowEvalThreshold().
var slowEvalThresholdNs atomic.Int64

// SlowEvalThreshold returns the threshold above which rule evaluations should
// emit a trace span.
func SlowEvalThreshold() time.Duration {
	return time.Duration(slowEvalThresholdNs.Load())
}

// SetSlowEvalThreshold sets the value SlowEvalThreshold returns.
// otelsetup.InitProviders calls it.
func SetSlowEvalThreshold(d time.Duration) {
	slowEvalThresholdNs.Store(int64(d))
}

// Tracer returns the global node-agent Tracer.
func Tracer() trace.Tracer {
	return otel.GetTracerProvider().Tracer("node-agent")
}

// Logger returns the global node-agent Logger.
func Logger() otellog.Logger {
	return otel.GetLoggerProvider().Logger("node-agent")
}

// Meter returns the global node-agent Meter.
func Meter() metric.Meter {
	return otel.GetMeterProvider().Meter("node-agent")
}

// AlertLogAttrs is the structured attribute payload for EmitAlertLogRecord.
// MalwareSignature is optional — leave empty for non-malware alerts.
type AlertLogAttrs struct {
	RuleID           string
	AlertType        string
	ContainerID      string
	ContainerName    string
	Namespace        string
	PodName          string
	Image            string
	EventType        string
	MalwareSignature string
}

// EmitAlertLogRecord emits a structured "SecurityAlert" log record carrying
// all alert dimensions as record attributes so the back-office can
// index/filter without parsing the body.
func EmitAlertLogRecord(ctx context.Context, attrs AlertLogAttrs) {
	var r otellog.Record
	now := time.Now()
	r.SetTimestamp(now)
	r.SetObservedTimestamp(now)
	r.SetBody(attribute.StringValue("SecurityAlert"))
	r.SetSeverity(otellog.SeverityWarn1)
	r.SetSeverityText("WARN")
	r.AddAttributes(
		attribute.String("rule_id", attrs.RuleID),
		attribute.String("alert_type", attrs.AlertType),
		attribute.String("container.id", attrs.ContainerID),
		attribute.String("container_name", attrs.ContainerName),
		attribute.String("namespace", attrs.Namespace),
		attribute.String("pod_name", attrs.PodName),
		attribute.String("image", attrs.Image),
		attribute.String("event_type", attrs.EventType),
	)
	if attrs.MalwareSignature != "" {
		r.AddAttributes(attribute.String("malware.signature", attrs.MalwareSignature))
	}
	Logger().Emit(ctx, r)
}
