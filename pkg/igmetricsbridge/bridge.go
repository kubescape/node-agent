// Package igmetricsbridge bridges Inspektor Gadget's internal pkg/metrics
// singleton proxy into node-agent's active OpenTelemetry MeterProvider.
//
// Packages inside Inspektor Gadget (such as pkg/gadget-service and runtime
// gadget internals) create instruments through metrics.Int64Counter(...) against
// that singleton rather than otel.Meter(...) directly; without registering a
// provider, those instruments remain no-ops and never appear in OTEL or
// Prometheus output.
package igmetricsbridge

import (
	"github.com/inspektor-gadget/inspektor-gadget/pkg/metrics"
	"go.opentelemetry.io/otel"
)

// Install registers the process's global OTEL MeterProvider with
// Inspektor Gadget's internal metrics proxy so counters created through it are
// exported through the same pipeline as node-agent's own metrics.
//
// Must run after otelsetup.InitProviders() so otel.GetMeterProvider() returns
// the configured SDK provider instead of the OTEL no-op default.
func Install() error {
	return metrics.RegisterProvider(otel.GetMeterProvider())
}
