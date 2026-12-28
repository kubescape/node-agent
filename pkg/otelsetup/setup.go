// Package otelsetup is a node-agent-specific wrapper around
// github.com/kubescape/go-logger/otelsetup. It delegates provider
// initialisation to the shared package and adds the node-agent-specific
// slow-evaluation threshold, named accessors, and structured alert log
// emission. Those accessors live in package otelapi, which imports only the
// OTel API; this package re-exports them.
package otelsetup

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	gotelsetup "github.com/kubescape/go-logger/otelsetup"
	"github.com/kubescape/node-agent/pkg/otelsetup/otelapi"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/otel"
	promexporter "go.opentelemetry.io/otel/exporters/prometheus"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	"go.opentelemetry.io/otel/trace"
)

// ProviderConfig is a type alias for the shared config so callers in this
// module need not import go-logger/otelsetup directly.
type ProviderConfig = gotelsetup.ProviderConfig

// DefaultAlertMetricCardinalityLimit raises the Prometheus MeterProvider's
// per-instrument series limit when opt-in alertMetricLabels are enabled so
// workload-labeled alert counters retain attribution beyond the OTEL SDK's
// 2,000-series default while remaining explicitly bounded. Operators can override
// this budget with OTEL_GO_X_CARDINALITY_LIMIT.
const DefaultAlertMetricCardinalityLimit = 10000

type providerOptions struct {
	metricCardinalityLimit int
}

// ProviderOption configures optional behavior on InitProviders.
type ProviderOption func(*providerOptions)

// WithMetricCardinalityLimit configures the per-instrument cardinality limit on
// the Prometheus MeterProvider when OTEL_GO_X_CARDINALITY_LIMIT is not set.
func WithMetricCardinalityLimit(limit int) ProviderOption {
	return func(o *providerOptions) {
		o.metricCardinalityLimit = limit
	}
}

// SlowEvalThreshold returns the threshold above which rule evaluations should
// emit a trace span. It forwards to otelapi.SlowEvalThreshold.
func SlowEvalThreshold() time.Duration {
	return otelapi.SlowEvalThreshold()
}

// Tracer returns the global node-agent Tracer. It forwards to otelapi.Tracer.
func Tracer() trace.Tracer {
	return otelapi.Tracer()
}

// Logger returns the global node-agent Logger. It forwards to otelapi.Logger.
func Logger() otellog.Logger {
	return otelapi.Logger()
}

// Meter returns the global node-agent Meter. It forwards to otelapi.Meter.
func Meter() metric.Meter {
	return otelapi.Meter()
}

// AlertLogAttrs is otelapi.AlertLogAttrs.
type AlertLogAttrs = otelapi.AlertLogAttrs

// EmitAlertLogRecord forwards to otelapi.EmitAlertLogRecord.
func EmitAlertLogRecord(ctx context.Context, attrs AlertLogAttrs) {
	otelapi.EmitAlertLogRecord(ctx, attrs)
}

// ProfileLifecycleTracker is otelapi.ProfileLifecycleTracker.
type ProfileLifecycleTracker = otelapi.ProfileLifecycleTracker

// NewProfileLifecycleTracker forwards to otelapi.NewProfileLifecycleTracker.
func NewProfileLifecycleTracker() *ProfileLifecycleTracker {
	return otelapi.NewProfileLifecycleTracker()
}

// InitProviders initialises OTEL providers via the shared go-logger package
// and resolves the node-agent-specific slow-evaluation threshold.
// When OTEL_METRICS_EXPORTER=prometheus, a Prometheus scrape endpoint is
// started on :8080/metrics in addition to (or instead of) OTLP metric export.
func InitProviders(ctx context.Context, cfg ProviderConfig, opts ...ProviderOption) (shutdown func(context.Context) error, err error) {
	var pOpts providerOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&pOpts)
		}
	}

	thresholdMs := int64(5)
	if v := os.Getenv("OTEL_SLOW_EVAL_THRESHOLD_MS"); v != "" {
		if parsed, perr := strconv.ParseInt(v, 10, 64); perr == nil && parsed > 0 {
			thresholdMs = parsed
		}
	}
	otelapi.SetSlowEvalThreshold(time.Duration(thresholdMs) * time.Millisecond)

	baseShutdown, err := gotelsetup.InitProviders(ctx, cfg)
	if err != nil {
		return nil, err
	}

	// Prometheus metrics mode: set up a scrape endpoint and override the
	// MeterProvider. This is mutually exclusive with OTLP metric push — when
	// OTEL_METRICS_EXPORTER=prometheus is set, the OTLP metric exporter that
	// go-logger may have configured is replaced by the prometheus reader.
	if os.Getenv("OTEL_METRICS_EXPORTER") == "prometheus" {
		promShutdown, perr := initPrometheusMeterProvider(cfg, pOpts)
		if perr != nil {
			// Soft-fail: port conflict (e.g. sidecar process when main agent owns :8080)
			// or other listener issue. Traces and logs from baseShutdown are preserved;
			// only metrics are unavailable.
			logger.L().Warning("otelsetup: Prometheus metrics listener unavailable, continuing without metrics", helpers.Error(perr))
			return baseShutdown, nil
		}
		return func(ctx context.Context) error {
			return errors.Join(baseShutdown(ctx), promShutdown(ctx))
		}, nil
	}

	return baseShutdown, nil
}

// initPrometheusMeterProvider creates a prometheus.Exporter-backed MeterProvider,
// registers it as the global provider, and starts an HTTP server on :8080/metrics.
// Returns a shutdown func that stops the HTTP server and flushes the provider.
func initPrometheusMeterProvider(cfg ProviderConfig, opts providerOptions) (func(context.Context) error, error) {
	res, err := resource.Merge(resource.Default(), resource.NewSchemaless(
		semconv.ServiceName(cfg.ServiceName),
		semconv.ServiceVersion(cfg.ServiceVersion),
		semconv.K8SClusterName(cfg.ClusterName),
		semconv.K8SNodeName(cfg.NodeName),
		semconv.K8SPodName(cfg.PodName),
		semconv.K8SNamespaceName(cfg.Namespace),
	))
	if err != nil {
		return nil, err
	}

	// Bind the port before touching the global MeterProvider so a port-conflict
	// error leaves the existing provider intact (the sidecar soft-fail path).
	ln, err := net.Listen("tcp", ":8080")
	if err != nil {
		return nil, fmt.Errorf("otelsetup: prometheus metrics listener: %w", err)
	}

	promExp, err := promexporter.New()
	if err != nil {
		_ = ln.Close()
		return nil, err
	}

	mp := newPrometheusMeterProvider(res, promExp, opts)
	otel.SetMeterProvider(mp)

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		if serr := srv.Serve(ln); serr != nil && !errors.Is(serr, http.ErrServerClosed) {
			logger.L().Warning("otelsetup: prometheus metrics server stopped", helpers.Error(serr))
		}
	}()

	return func(ctx context.Context) error {
		return errors.Join(srv.Shutdown(ctx), mp.Shutdown(ctx))
	}, nil
}

func resolveMetricCardinalityLimit(configured int) (int, bool) {
	if configured <= 0 {
		return 0, false
	}
	// Honor an explicit OTEL_GO_X_CARDINALITY_LIMIT override when set and valid.
	if v := strings.TrimSpace(os.Getenv("OTEL_GO_X_CARDINALITY_LIMIT")); v != "" {
		if _, err := strconv.Atoi(v); err == nil {
			return 0, false
		}
	}
	return configured, true
}

func newPrometheusMeterProvider(res *resource.Resource, reader sdkmetric.Reader, opts providerOptions) *sdkmetric.MeterProvider {
	meterOpts := []sdkmetric.Option{
		sdkmetric.WithReader(reader),
		sdkmetric.WithResource(res),
	}
	if limit, ok := resolveMetricCardinalityLimit(opts.metricCardinalityLimit); ok {
		meterOpts = append(meterOpts, sdkmetric.WithCardinalityLimit(limit))
	}
	return sdkmetric.NewMeterProvider(meterOpts...)
}
