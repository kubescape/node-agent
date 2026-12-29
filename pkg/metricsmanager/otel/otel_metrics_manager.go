package otelmetrics

import (
	"context"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/kubescape/node-agent/pkg/metricsmanager"
	"github.com/kubescape/node-agent/pkg/otelsetup"
	"github.com/kubescape/node-agent/pkg/utils"
)

var _ metricsmanager.MetricsManager = (*OTELMetricsManager)(nil)

type OTELMetricsManager struct {
	// eBPF events — collapsed from 17 individual Prometheus counters into one
	// with an event_type attribute (OTEL convention, avoids metric explosion).
	ebpfEventsTotal metric.Int64Counter
	ebpfFailedTotal metric.Int64Counter

	// Rule metrics
	ruleProcTotal      metric.Int64Counter
	rulePrefiltTotal   metric.Int64Counter
	alertTotal         metric.Int64Counter
	alertWorkloadTotal metric.Int64Counter
	ruleEvalDuration   metric.Float64Histogram

	// Container lifecycle
	containerStartTotal metric.Int64Counter
	containerStopTotal  metric.Int64Counter
	dedupEventsTotal    metric.Int64Counter

	// ContainerProfile cache
	profileLegacyLoadTotal                metric.Int64Counter
	profileCacheEntries                   metric.Float64Gauge
	profileCacheHitTotal                  metric.Int64Counter
	reconcilerDuration                    metric.Float64Histogram
	reconcilerEvictionsTotal              metric.Int64Counter
	profileConditionalFetchRequestsTotal  metric.Int64Counter
	profileConditionalFetchResponsesTotal metric.Int64Counter
	profileSplitTotal                     metric.Int64Counter
	profileChunkDroppedTotal              metric.Int64Counter

	// Rule projection — always-on
	projMissingDeclTotal   metric.Int64Counter
	projUndeclaredLitTotal metric.Int64Counter
	projStaleEntries       metric.Float64Gauge
	projUndeclaredRules    metric.Float64Gauge

	// Rule projection — detailed (gated by caller)
	projSpecCompileTotal              metric.Int64Counter
	projSpecHashChangeTotal           metric.Int64Counter
	projSpecPatterns                  metric.Float64Gauge
	projSpecAllField                  metric.Float64Gauge
	projApplyDuration                 metric.Float64Histogram
	projReconcileTriggeredTotal       metric.Int64Counter
	projHelperCallTotal               metric.Int64Counter
	userDefinedProfileUnresolvedTotal metric.Int64Counter
	userDefinedProfileAdoptedTotal    metric.Int64Counter
	projUndeclaredRulesDetail         metric.Float64Gauge

	// Memory-savings metrics (dev-only, kept for interface compat; candidates for removal)
	profileRawSize         metric.Float64Histogram
	profileProjectedSize   metric.Float64Histogram
	profileEntriesRaw      metric.Float64Histogram
	profileEntriesRetained metric.Float64Histogram
	profileRetentionRatio  metric.Float64Histogram

	// SBOM scan metrics
	sbomScanTotal    metric.Int64Counter
	sbomScanDuration metric.Float64Histogram
	sbomRestarts     metric.Int64Counter
	sbomReady        metric.Float64Gauge

	// Alert suppression funnel
	alertSuppressedTotal         metric.Int64Counter
	alertSuppressedWorkloadTotal metric.Int64Counter

	// SandboxPolicy verdict telemetry
	sandboxExporterEventsTotal      metric.Int64Counter
	sandboxKernelEventsTotal        metric.Int64Counter
	sandboxSectionExporterTotal     metric.Int64Counter
	sandboxSectionKernelTotal       metric.Int64Counter
	sandboxDecodeErrorsTotal        metric.Int64Counter
	sandboxKernelStatsComplete      metric.Float64Gauge
	sandboxAdoptedNoPolicy          metric.Float64Gauge
	sandboxStartGateState           metric.Float64Gauge
	sandboxStartGateDisconnects     metric.Int64Counter
	sandboxExecModeSwitchTotal      metric.Int64Counter
	sandboxExecModeSwitchDrain      metric.Float64Histogram
	sandboxExecModeSwitchIneligible metric.Float64Gauge

	// Live container count — incremented on start, decremented on stop.
	// Exposed as node_agent.container.count observable gauge.
	containerCount atomic.Int64

	// Attribute-set caches: mandatory on the hot path to avoid per-call allocations.
	// Each cache maps a string key → metric.MeasurementOption (pre-built attribute set).
	ruleIDCache     sync.Map // ruleID → MeasurementOption (rule_id attribute)
	ruleEvalCache   sync.Map // ruleID+"\x00"+eventType → MeasurementOption (rule_id + event_type)
	eventTypeCache  sync.Map // eventType string → MeasurementOption (event_type attribute)
	dedupCache      sync.Map // eventType+"\x00"+result → MeasurementOption (event_type + result)
	suppressedCache sync.Map // ruleID+"\x00"+reason → MeasurementOption (rule_id + reason)

	// Optional workload breakdown counters (`node_agent.alert.workload.total` and
	// `node_agent.alert.suppressed.workload.total`), registered and recorded only
	// when `alertMetricLabels` enables `target_namespace` and/or `target_container`.
	// Keeping these separate preserves `node_agent.alert.total` (`rule_id`) and
	// `node_agent.alert.suppressed.total` (`rule_id`, `reason`) independently across
	// OTEL SDK cardinality overflow, while bounded LRU caches cap wrapper option RAM.
	alertIncludeNamespace bool
	alertIncludeContainer bool
	alertTargetCache      *lru.Cache[alertTargetKey, metric.MeasurementOption]
	suppressedTargetCache *lru.Cache[alertTargetKey, metric.MeasurementOption]

	// SetProjectionUndeclaredRulesDetail tracks the current rule ID set so that
	// removed rules can be zeroed out on the next call (no Reset() in OTEL gauges).
	undeclaredRulesMu  sync.Mutex
	undeclaredRulesSet map[string]struct{}
}

// alertTargetCacheSize caps the pre-built MeasurementOption caches when
// optional workload labels (target_namespace, target_container) are enabled.
const alertTargetCacheSize = 4096

type alertTargetKey struct {
	ruleID    string
	reason    string
	namespace string
	container string
}

// Option configures optional behavior on OTELMetricsManager.
type Option func(*OTELMetricsManager)

// WithAlertMetricLabels opts into attaching optional workload attributes
// (target_namespace, target_container) to alert and alert-suppressed counters.
func WithAlertMetricLabels(labels []string) Option {
	return func(m *OTELMetricsManager) {
		for _, raw := range labels {
			switch strings.TrimSpace(raw) {
			case metricsmanager.AlertMetricLabelTargetNamespace:
				m.alertIncludeNamespace = true
			case metricsmanager.AlertMetricLabelTargetContainer:
				m.alertIncludeContainer = true
			}
		}
	}
}

// NewOTELMetricsManager constructs a fully-initialised OTELMetricsManager.
// MUST be called after otelsetup.InitProviders() so that otelsetup.Meter()
// returns the real MeterProvider, not the SDK no-op.
//
// ownContainerID is this agent's own container ID (from the k8s API); it lets
// the cgroup memory gauges resolve the correct container scope. Pass "" when
// unknown.
//
// ownPodUID is this agent's own pod UID (from the same k8s API call); it
// verifies the pod-level cgroup slice the pod memory gauges read from. Pass ""
// when unknown — the pod slice is then accepted on its name shape alone.
//
// hostCgroupMounted MUST be true only for the caller that bind-mounts the
// HOST's /sys/fs/cgroup over its own (the Kubernetes DaemonSet). It MUST be
// false for every other caller — the sbom-scanner sidecar, or any entrypoint
// (cmd/host, cmd/ecs) that mounts its own namespaced /sys/fs/cgroup —
// regardless of whether ownContainerID is known for that call. Getting this
// wrong on a host-mounted caller with an unresolved container ID would
// silently report the whole node's memory as this container's own; see
// resolveCgroupMemoryPathsUnder's doc comment for the full reasoning. When
// hostCgroupMounted is false, a resolution failure simply falls back to
// /proc-based resolution and reports 0 if that also fails.
func NewOTELMetricsManager(ownContainerID, ownPodUID string, hostCgroupMounted bool, opts ...Option) *OTELMetricsManager {
	meter := otelsetup.Meter()
	m := &OTELMetricsManager{
		undeclaredRulesSet: make(map[string]struct{}),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	if m.alertIncludeNamespace || m.alertIncludeContainer {
		// lru.New only fails when size <= 0.
		m.alertTargetCache, _ = lru.New[alertTargetKey, metric.MeasurementOption](alertTargetCacheSize)
		m.suppressedTargetCache, _ = lru.New[alertTargetKey, metric.MeasurementOption](alertTargetCacheSize)
	}

	mustCounter := func(name, desc string) metric.Int64Counter {
		c, err := meter.Int64Counter(name, metric.WithDescription(desc))
		if err != nil {
			panic(fmt.Sprintf("otelmetrics: counter %q: %v", name, err))
		}
		return c
	}
	mustGauge := func(name, desc string) metric.Float64Gauge {
		g, err := meter.Float64Gauge(name, metric.WithDescription(desc))
		if err != nil {
			panic(fmt.Sprintf("otelmetrics: gauge %q: %v", name, err))
		}
		return g
	}
	mustHistogram := func(name, desc, unit string, boundaries []float64) metric.Float64Histogram {
		h, err := meter.Float64Histogram(name,
			metric.WithDescription(desc),
			metric.WithUnit(unit),
			metric.WithExplicitBucketBoundaries(boundaries...),
		)
		if err != nil {
			panic(fmt.Sprintf("otelmetrics: histogram %q: %v", name, err))
		}
		return h
	}

	// Rule-evaluation buckets: covers P99 in 1–10ms range with a 2s tail bucket.
	evalBuckets := []float64{0.0005, 0.001, 0.002, 0.005, 0.010, 0.050, 0.500, 2.0}
	defBuckets := []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0}
	sizeBuckets := []float64{0, 1024, 4096, 16384, 65536, 262144, 1048576, 4194304}
	entryBuckets := []float64{0, 1, 5, 10, 50, 100, 500, 1000, 5000}
	ratioBuckets := []float64{0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0}

	m.ebpfEventsTotal = mustCounter("node_agent.ebpf.events.total",
		"Total eBPF events received, labeled by event_type (collapses 17 Prometheus counters)")
	m.ebpfFailedTotal = mustCounter("node_agent.ebpf.events.failed.total",
		"Total failed eBPF event processing attempts")

	m.ruleProcTotal = mustCounter("node_agent.rule.processed.total",
		"Total rule evaluations by rule_id")
	m.rulePrefiltTotal = mustCounter("node_agent.rule.prefiltered.total",
		"Total rule evaluations skipped by pre-filter")
	m.alertTotal = mustCounter("node_agent.alert.total",
		"Total security alerts fired, labeled by rule_id")
	if m.alertIncludeNamespace || m.alertIncludeContainer {
		m.alertWorkloadTotal = mustCounter("node_agent.alert.workload.total",
			"Total security alerts fired per workload, labeled by rule_id and enabled alertMetricLabels")
	}
	m.ruleEvalDuration = mustHistogram("node_agent.rule.evaluation.duration",
		"Rule evaluation latency by rule_id and event_type", "s", evalBuckets)

	m.containerStartTotal = mustCounter("node_agent.container.start.total",
		"Total container start events")
	m.containerStopTotal = mustCounter("node_agent.container.stop.total",
		"Total container stop events")
	m.dedupEventsTotal = mustCounter("node_agent.ebpf.dedup.total",
		"Total events processed by the dedup layer")

	m.profileLegacyLoadTotal = mustCounter("node_agent.profile.legacy_load.total",
		"Legacy ApplicationProfile/NetworkNeighborhood loads (deprecated, will be removed)")
	m.profileCacheEntries = mustGauge("node_agent.profile.cache.entries",
		"Current ContainerProfile cache entries per kind")
	m.profileCacheHitTotal = mustCounter("node_agent.profile.cache.hit.total",
		"ContainerProfile cache lookups by result (hit/miss)")
	m.reconcilerDuration = mustHistogram("node_agent.profile.reconciler.duration",
		"ContainerProfile reconciler phase duration", "s", defBuckets)
	m.reconcilerEvictionsTotal = mustCounter("node_agent.profile.reconciler.evictions.total",
		"ContainerProfile cache evictions by reason")
	m.profileConditionalFetchRequestsTotal = mustCounter("node_agent.profile.conditional_fetch.requests.total",
		"ContainerProfile conditional-fetch requests by validator mode")
	m.profileConditionalFetchResponsesTotal = mustCounter("node_agent.profile.conditional_fetch.responses.total",
		"ContainerProfile conditional-fetch responses by outcome")
	m.profileSplitTotal = mustCounter("node_agent.profile.split.total",
		"ContainerProfile chunks halved after a transport-level size rejection")
	m.profileChunkDroppedTotal = mustCounter("node_agent.profile.chunk.dropped.total",
		"ContainerProfile chunks dropped because they could not be split further, by reason")

	m.projMissingDeclTotal = mustCounter("node_agent.rule.projection.missing_decl.total",
		"Rules with profileDependency>0 but no profileDataRequired declaration")
	m.projUndeclaredLitTotal = mustCounter("node_agent.rule.projection.undeclared_literal.total",
		"Literals evaluated against an undeclared projected field")
	m.projStaleEntries = mustGauge("node_agent.rule.projection.stale_entries",
		"Projected cache entries whose spec hash is stale")
	m.projUndeclaredRules = mustGauge("node_agent.rule.projection.undeclared_rules",
		"Rules currently loaded with no profileDataRequired field")

	m.projSpecCompileTotal = mustCounter("node_agent.rule.projection.spec_compile.total",
		"Total projection spec compilations")
	m.projSpecHashChangeTotal = mustCounter("node_agent.rule.projection.spec_hash_change.total",
		"Total projection spec hash changes")
	m.projSpecPatterns = mustGauge("node_agent.rule.projection.spec_patterns",
		"Projection spec pattern counts per field and kind")
	m.projSpecAllField = mustGauge("node_agent.rule.projection.spec_all_field",
		"Whether a projection spec field has All=true (1) or not (0)")
	m.projApplyDuration = mustHistogram("node_agent.rule.projection.apply.duration",
		"Profile projection Apply call duration", "s", defBuckets)
	m.projReconcileTriggeredTotal = mustCounter("node_agent.rule.projection.reconcile_triggered.total",
		"Projection reconcile triggers by type")
	m.projHelperCallTotal = mustCounter("node_agent.rule.projection.helper_call.total",
		"Profile-helper CEL function calls by helper name")
	m.userDefinedProfileUnresolvedTotal = mustCounter("node_agent.container_profile.user_defined_unresolved.total",
		"Times a pod's user-defined-profile label was set but no ContainerProfile resolved")
	m.userDefinedProfileAdoptedTotal = mustCounter("node_agent.container_profile.user_defined_adopted.total",
		"Times an authored ContainerProfile was adopted as the authoritative base for a container")
	// program runtime gauges intentionally omitted — dead code since initial implementation
	m.projUndeclaredRulesDetail = mustGauge("node_agent.rule.projection.undeclared_rules_detail",
		"Per-rule gauge for undeclared rules (high-cardinality; candidate for removal in Phase 3)")

	m.profileRawSize = mustHistogram("node_agent.profile.raw_size",
		"Raw ContainerProfile data size before projection (dev-only)", "By", sizeBuckets)
	m.profileProjectedSize = mustHistogram("node_agent.profile.projected_size",
		"Projected ContainerProfile data size after projection (dev-only)", "By", sizeBuckets)
	m.profileEntriesRaw = mustHistogram("node_agent.profile.entries_raw",
		"Entries per field before projection (dev-only)", "{entry}", entryBuckets)
	m.profileEntriesRetained = mustHistogram("node_agent.profile.entries_retained",
		"Entries per field after projection (dev-only)", "{entry}", entryBuckets)
	m.profileRetentionRatio = mustHistogram("node_agent.profile.retention_ratio",
		"Entry retention ratio per field after projection (dev-only)", "1", ratioBuckets)

	// SBOM scan buckets: covers 1s–15min (scans can take several minutes for large images).
	sbomBuckets := []float64{1, 2, 5, 10, 30, 60, 120, 300, 600, 900}
	m.sbomScanTotal = mustCounter("node_agent.sbom.scan.total",
		"Total SBOM scan attempts by status (success/error/timeout/oom_killed/busy/rejected/too_large) and path (in_process/sidecar)")
	m.sbomScanDuration = mustHistogram("node_agent.sbom.scan.duration",
		"SBOM scan duration by status and path (in_process/sidecar)", "s", sbomBuckets)
	m.sbomRestarts = mustCounter("node_agent.sbom.scanner.restarts.total",
		"Total SBOM scanner sidecar restarts detected via connection loss")
	m.sbomReady = mustGauge("node_agent.sbom.scanner.ready",
		"Whether the SBOM scanner sidecar is ready (1=ready, 0=not ready)")

	m.alertSuppressedTotal = mustCounter("node_agent.alert.suppressed.total",
		"Total alerts suppressed before delivery, labeled by rule_id and reason")
	if m.alertIncludeNamespace || m.alertIncludeContainer {
		m.alertSuppressedWorkloadTotal = mustCounter("node_agent.alert.suppressed.workload.total",
			"Total alerts suppressed before delivery per workload, labeled by rule_id, reason, and enabled alertMetricLabels")
	}

	m.sandboxExporterEventsTotal = mustCounter("node_agent.sandbox_policy.exporter.events.total",
		"SandboxPolicy verdict exporter events by result (enqueued/delivered/dropped/receiver_error/enrichment_error)")
	m.sandboxKernelEventsTotal = mustCounter("node_agent.sandbox_policy.kernel.events.total",
		"SandboxPolicy kernel verdict events by result (submitted/lost/observation_error)")
	m.sandboxSectionExporterTotal = mustCounter("node_agent.sandbox_policy.section_exporter.events.total",
		"SandboxPolicy section verdict exporter events (privilege, network, file) by result (enqueued/delivered/dropped/receiver_error/enrichment_error)")
	m.sandboxSectionKernelTotal = mustCounter("node_agent.sandbox_policy.section_kernel.events.total",
		"SandboxPolicy section gadget kernel verdict counters by section and result (denied/submitted/dropped/rate_limited/section_error/summary_overflow)")
	m.sandboxDecodeErrorsTotal = mustCounter("node_agent.sandbox_policy.decode_errors.total",
		"SandboxPolicy verdict events dropped because they could not be read or decoded")
	m.sandboxKernelStatsComplete = mustGauge("node_agent.sandbox_policy.kernel.stats_complete",
		"Whether every SandboxPolicy kernel verdict counter was readable (1) or the kernel totals are a lower bound (0)")
	m.sandboxAdoptedNoPolicy = mustGauge("node_agent.sandbox_policy.adopted_without_policy",
		"Kernel bindings a previous node-agent run left (restart survival) whose policy no longer exists, by section")
	m.sandboxStartGateState = mustGauge("node_agent.sandbox_policy.start_gate.state",
		"NRI start gate connection state: 1 for the current state (Connected/Connecting/Unavailable), 0 for the others")
	m.sandboxStartGateDisconnects = mustCounter("node_agent.sandbox_policy.start_gate.disconnects.total",
		"Registered NRI connections the start gate lost")
	m.sandboxExecModeSwitchTotal = mustCounter("node_agent.sandbox_policy.exec_mode_switch.total",
		"Live exec mode switch outcomes of running containers, by direction and result")
	m.sandboxExecModeSwitchDrain = mustHistogram("node_agent.sandbox_policy.exec_mode_switch.drain_seconds",
		"Duration of a live exec mode switch's exec backend call (committed, or refused while in-flight execs drained); other sections' work is not included", "s",
		[]float64{0.01, 0.05, 0.1, 0.5, 1, 2.5, 5, 10, 15, 30})

	m.sandboxExecModeSwitchIneligible = mustGauge("node_agent.sandbox_policy.exec_mode_switch.ineligible_bindings",
		"Audit exec bindings whose policy moved toward Strict at the last reconcile, by census: ineligible (IG's class-change census read Audit history, a restart is needed) or unknown (the census could not be read)")

	registerResourceMetrics(meter, &m.containerCount, ownContainerID, ownPodUID, hostCgroupMounted)

	return m
}

// Start is a no-op: the Prometheus HTTP listener (if configured) is started
// inside otelsetup.InitProviders when OTEL_METRICS_EXPORTER=prometheus.
func (m *OTELMetricsManager) Start() {}

// Destroy is a no-op: provider shutdown is handled by the otelsetup shutdown func.
func (m *OTELMetricsManager) Destroy() {}

// ── Attribute-set cache helpers ─────────────────────────────────────────────

func (m *OTELMetricsManager) ruleIDOption(ruleID string) metric.MeasurementOption {
	if v, ok := m.ruleIDCache.Load(ruleID); ok {
		return v.(metric.MeasurementOption)
	}
	opt := metric.WithAttributeSet(attribute.NewSet(attribute.String("rule_id", ruleID)))
	m.ruleIDCache.Store(ruleID, opt)
	return opt
}

func (m *OTELMetricsManager) ruleEvalOption(ruleID string, et utils.EventType) metric.MeasurementOption {
	key := ruleID + "\x00" + string(et)
	if v, ok := m.ruleEvalCache.Load(key); ok {
		return v.(metric.MeasurementOption)
	}
	opt := metric.WithAttributeSet(attribute.NewSet(
		attribute.String("rule_id", ruleID),
		attribute.String("event_type", string(et)),
	))
	m.ruleEvalCache.Store(key, opt)
	return opt
}

func (m *OTELMetricsManager) eventTypeOption(et utils.EventType) metric.MeasurementOption {
	key := string(et)
	if v, ok := m.eventTypeCache.Load(key); ok {
		return v.(metric.MeasurementOption)
	}
	opt := metric.WithAttributeSet(attribute.NewSet(attribute.String("event_type", key)))
	m.eventTypeCache.Store(key, opt)
	return opt
}

func (m *OTELMetricsManager) dedupOption(et utils.EventType, duplicate bool) metric.MeasurementOption {
	result := "passed"
	if duplicate {
		result = "deduplicated"
	}
	key := string(et) + "\x00" + result
	if v, ok := m.dedupCache.Load(key); ok {
		return v.(metric.MeasurementOption)
	}
	opt := metric.WithAttributeSet(attribute.NewSet(
		attribute.String("event_type", string(et)),
		attribute.String("result", result),
	))
	m.dedupCache.Store(key, opt)
	return opt
}

// ── Interface implementation ─────────────────────────────────────────────────

func (m *OTELMetricsManager) ReportEvent(eventType utils.EventType) {
	m.ebpfEventsTotal.Add(context.Background(), 1, m.eventTypeOption(eventType))
}

func (m *OTELMetricsManager) ReportFailedEvent() {
	m.ebpfFailedTotal.Add(context.Background(), 1)
}

func (m *OTELMetricsManager) ReportRuleProcessed(ruleID string) {
	m.ruleProcTotal.Add(context.Background(), 1, m.ruleIDOption(ruleID))
}

func (m *OTELMetricsManager) ReportRulePrefiltered(ruleID string) {
	m.rulePrefiltTotal.Add(context.Background(), 1, m.ruleIDOption(ruleID))
}

func (m *OTELMetricsManager) targetCacheKey(ruleID, reason string, labels metricsmanager.AlertLabels) alertTargetKey {
	key := alertTargetKey{ruleID: ruleID, reason: reason}
	if m.alertIncludeNamespace {
		key.namespace = labels.Namespace
	}
	if m.alertIncludeContainer {
		key.container = labels.Container
	}
	return key
}

func (m *OTELMetricsManager) cachedTargetOption(
	cache *lru.Cache[alertTargetKey, metric.MeasurementOption],
	ruleID, reason string,
	hasReason bool,
	labels metricsmanager.AlertLabels,
) metric.MeasurementOption {
	key := m.targetCacheKey(ruleID, reason, labels)
	if v, ok := cache.Get(key); ok {
		return v
	}
	attrs := make([]attribute.KeyValue, 0, 4)
	attrs = append(attrs, attribute.String("rule_id", ruleID))
	if hasReason {
		attrs = append(attrs, attribute.String("reason", reason))
	}
	if m.alertIncludeNamespace {
		attrs = append(attrs, attribute.String(metricsmanager.AlertMetricLabelTargetNamespace, labels.Namespace))
	}
	if m.alertIncludeContainer {
		attrs = append(attrs, attribute.String(metricsmanager.AlertMetricLabelTargetContainer, labels.Container))
	}
	opt := metric.WithAttributeSet(attribute.NewSet(attrs...))
	cache.Add(key, opt)
	return opt
}

func (m *OTELMetricsManager) ReportRuleAlert(ruleID string, labels metricsmanager.AlertLabels) {
	m.alertTotal.Add(context.Background(), 1, m.ruleIDOption(ruleID))
	if m.alertIncludeNamespace || m.alertIncludeContainer {
		m.alertWorkloadTotal.Add(context.Background(), 1, m.cachedTargetOption(m.alertTargetCache, ruleID, "", false, labels))
	}
}

func (m *OTELMetricsManager) ReportRuleEvaluationTime(ctx context.Context, ruleID string, eventType utils.EventType, duration time.Duration) {
	m.ruleEvalDuration.Record(ctx, duration.Seconds(), m.ruleEvalOption(ruleID, eventType))
}

func (m *OTELMetricsManager) ReportContainerStart() {
	m.containerStartTotal.Add(context.Background(), 1)
	m.containerCount.Add(1)
}

func (m *OTELMetricsManager) ReportContainerStop() {
	m.containerStopTotal.Add(context.Background(), 1)
	m.containerCount.Add(-1)
}

func (m *OTELMetricsManager) ReportDedupEvent(eventType utils.EventType, duplicate bool) {
	m.dedupEventsTotal.Add(context.Background(), 1, m.dedupOption(eventType, duplicate))
}

func (m *OTELMetricsManager) ReportContainerProfileLegacyLoad(kind, completeness string) {
	m.profileLegacyLoadTotal.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String("kind", kind),
		attribute.String("completeness", completeness),
	))
}

func (m *OTELMetricsManager) SetContainerProfileCacheEntries(kind string, count float64) {
	m.profileCacheEntries.Record(context.Background(), count, metric.WithAttributes(
		attribute.String("kind", kind),
	))
}

func (m *OTELMetricsManager) ReportContainerProfileCacheHit(hit bool) {
	result := "hit"
	if !hit {
		result = "miss"
	}
	m.profileCacheHitTotal.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String("result", result),
	))
}

func (m *OTELMetricsManager) ReportContainerProfileReconcilerDuration(phase string, duration time.Duration) {
	m.reconcilerDuration.Record(context.Background(), duration.Seconds(), metric.WithAttributes(
		attribute.String("phase", phase),
	))
}

func (m *OTELMetricsManager) ReportContainerProfileReconcilerEviction(reason string) {
	m.reconcilerEvictionsTotal.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String("reason", reason),
	))
}

func (m *OTELMetricsManager) ReportContainerProfileConditionalFetchRequest(mode string) {
	m.profileConditionalFetchRequestsTotal.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String("mode", mode),
	))
}

func (m *OTELMetricsManager) ReportContainerProfileConditionalFetchResponse(outcome string) {
	m.profileConditionalFetchResponsesTotal.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String("outcome", outcome),
	))
}

func (m *OTELMetricsManager) ReportContainerProfileSplit() {
	m.profileSplitTotal.Add(context.Background(), 1)
}

func (m *OTELMetricsManager) ReportContainerProfileChunkDropped(reason string) {
	m.profileChunkDroppedTotal.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String("reason", reason),
	))
}

func (m *OTELMetricsManager) IncMissingProfileDataRequired(ruleID string) {
	m.projMissingDeclTotal.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String("rule_id", ruleID),
	))
}

func (m *OTELMetricsManager) IncProjectionUndeclaredLiteral(helper string) {
	m.projUndeclaredLitTotal.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String("helper", helper),
	))
}

func (m *OTELMetricsManager) SetProjectionStaleEntries(count float64) {
	m.projStaleEntries.Record(context.Background(), count)
}

func (m *OTELMetricsManager) SetProjectionUndeclaredRules(count float64) {
	m.projUndeclaredRules.Record(context.Background(), count)
}

func (m *OTELMetricsManager) IncProjectionSpecCompile() {
	m.projSpecCompileTotal.Add(context.Background(), 1)
}

func (m *OTELMetricsManager) IncProjectionSpecHashChange() {
	m.projSpecHashChangeTotal.Add(context.Background(), 1)
}

func (m *OTELMetricsManager) SetProjectionSpecPatterns(field, kind string, count float64) {
	m.projSpecPatterns.Record(context.Background(), count, metric.WithAttributes(
		attribute.String("field", field),
		attribute.String("kind", kind),
	))
}

func (m *OTELMetricsManager) SetProjectionSpecAllField(field string, isAll bool) {
	v := float64(0)
	if isAll {
		v = 1
	}
	m.projSpecAllField.Record(context.Background(), v, metric.WithAttributes(
		attribute.String("field", field),
	))
}

func (m *OTELMetricsManager) ObserveProjectionApplyDuration(d time.Duration) {
	m.projApplyDuration.Record(context.Background(), d.Seconds())
}

func (m *OTELMetricsManager) IncProjectionReconcileTriggered(trigger string) {
	m.projReconcileTriggeredTotal.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String("trigger", trigger),
	))
}

func (m *OTELMetricsManager) IncHelperCall(helper string) {
	m.projHelperCallTotal.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String("helper", helper),
	))
}

func (m *OTELMetricsManager) IncUserDefinedProfileUnresolved(namespace string) {
	m.userDefinedProfileUnresolvedTotal.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String("namespace", namespace),
	))
}

func (m *OTELMetricsManager) IncUserDefinedProfileAdopted(namespace string) {
	m.userDefinedProfileAdoptedTotal.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String("namespace", namespace),
	))
}

// SetProjectionUndeclaredRulesDetail records 1 for each rule currently undeclared
// and 0 for rules that were in the previous call but are no longer undeclared.
// OTEL synchronous gauges have no Reset(); zeroing removed entries is the equivalent.
func (m *OTELMetricsManager) SetProjectionUndeclaredRulesDetail(ruleIDs []string) {
	m.undeclaredRulesMu.Lock()
	defer m.undeclaredRulesMu.Unlock()

	newSet := make(map[string]struct{}, len(ruleIDs))
	for _, id := range ruleIDs {
		newSet[id] = struct{}{}
	}
	for id := range m.undeclaredRulesSet {
		if _, still := newSet[id]; !still {
			m.projUndeclaredRulesDetail.Record(context.Background(), 0, metric.WithAttributes(
				attribute.String("rule_id", id),
			))
		}
	}
	for _, id := range ruleIDs {
		m.projUndeclaredRulesDetail.Record(context.Background(), 1, metric.WithAttributes(
			attribute.String("rule_id", id),
		))
	}
	m.undeclaredRulesSet = newSet
}

func (m *OTELMetricsManager) ObserveProfileRawSize(bytes float64) {
	m.profileRawSize.Record(context.Background(), bytes)
}

func (m *OTELMetricsManager) ObserveProfileProjectedSize(bytes float64) {
	m.profileProjectedSize.Record(context.Background(), bytes)
}

func (m *OTELMetricsManager) ObserveProfileEntriesRaw(field string, count float64) {
	m.profileEntriesRaw.Record(context.Background(), count, metric.WithAttributes(
		attribute.String("field", field),
	))
}

func (m *OTELMetricsManager) ObserveProfileEntriesRetained(field string, count float64) {
	m.profileEntriesRetained.Record(context.Background(), count, metric.WithAttributes(
		attribute.String("field", field),
	))
}

func (m *OTELMetricsManager) ObserveProfileRetentionRatio(field string, ratio float64) {
	m.profileRetentionRatio.Record(context.Background(), ratio, metric.WithAttributes(
		attribute.String("field", field),
	))
}

func (m *OTELMetricsManager) ReportSBOMScan(status, path string) {
	m.sbomScanTotal.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String("status", status),
		attribute.String("path", path),
	))
}

func (m *OTELMetricsManager) ObserveSBOMScanDuration(status, path string, d time.Duration) {
	m.sbomScanDuration.Record(context.Background(), d.Seconds(), metric.WithAttributes(
		attribute.String("status", status),
		attribute.String("path", path),
	))
}

func (m *OTELMetricsManager) ReportSBOMScannerRestart() {
	m.sbomRestarts.Add(context.Background(), 1)
}

func (m *OTELMetricsManager) SetSBOMScannerReady(ready bool) {
	v := 0.0
	if ready {
		v = 1.0
	}
	m.sbomReady.Record(context.Background(), v)
}

func (m *OTELMetricsManager) suppressedOption(ruleID, reason string) metric.MeasurementOption {
	key := ruleID + "\x00" + reason
	if v, ok := m.suppressedCache.Load(key); ok {
		return v.(metric.MeasurementOption)
	}
	opt := metric.WithAttributeSet(attribute.NewSet(
		attribute.String("rule_id", ruleID),
		attribute.String("reason", reason),
	))
	m.suppressedCache.Store(key, opt)
	return opt
}

func (m *OTELMetricsManager) ReportAlertSuppressed(ruleID, reason string, labels metricsmanager.AlertLabels) {
	m.alertSuppressedTotal.Add(context.Background(), 1, m.suppressedOption(ruleID, reason))
	if m.alertIncludeNamespace || m.alertIncludeContainer {
		m.alertSuppressedWorkloadTotal.Add(context.Background(), 1, m.cachedTargetOption(m.suppressedTargetCache, ruleID, reason, true, labels))
	}
}

// sandboxDelta converts a lifetime-counter delta for an Int64Counter.
func sandboxDelta(delta uint64) int64 { return int64(min(delta, math.MaxInt64)) }

func (m *OTELMetricsManager) ReportSandboxPolicyExporterEvents(result string, delta uint64) {
	m.sandboxExporterEventsTotal.Add(context.Background(), sandboxDelta(delta), metric.WithAttributes(attribute.String("result", result)))
}

func (m *OTELMetricsManager) ReportSandboxPolicyKernelEvents(result string, delta uint64) {
	m.sandboxKernelEventsTotal.Add(context.Background(), sandboxDelta(delta), metric.WithAttributes(attribute.String("result", result)))
}

func (m *OTELMetricsManager) ReportSandboxPolicySectionExporterEvents(result string, delta uint64) {
	m.sandboxSectionExporterTotal.Add(context.Background(), sandboxDelta(delta), metric.WithAttributes(attribute.String("result", result)))
}

func (m *OTELMetricsManager) ReportSandboxPolicySectionKernelEvents(section, result string, delta uint64) {
	m.sandboxSectionKernelTotal.Add(context.Background(), sandboxDelta(delta), metric.WithAttributes(attribute.String("section", section), attribute.String("result", result)))
}

func (m *OTELMetricsManager) ReportSandboxPolicyDecodeErrors(delta uint64) {
	m.sandboxDecodeErrorsTotal.Add(context.Background(), sandboxDelta(delta))
}

func (m *OTELMetricsManager) SetSandboxPolicyKernelStatsComplete(complete bool) {
	v := 0.0
	if complete {
		v = 1.0
	}
	m.sandboxKernelStatsComplete.Record(context.Background(), v)
}

func (m *OTELMetricsManager) SetSandboxPolicyStartGateState(state string, current bool) {
	v := 0.0
	if current {
		v = 1.0
	}
	m.sandboxStartGateState.Record(context.Background(), v, metric.WithAttributes(attribute.String("state", state)))
}

func (m *OTELMetricsManager) ReportSandboxPolicyStartGateDisconnects(delta uint64) {
	m.sandboxStartGateDisconnects.Add(context.Background(), sandboxDelta(delta))
}

func (m *OTELMetricsManager) ReportSandboxPolicyExecModeSwitch(direction, result string) {
	m.sandboxExecModeSwitchTotal.Add(context.Background(), 1, metric.WithAttributes(attribute.String("direction", direction), attribute.String("result", result)))
}

func (m *OTELMetricsManager) ReportSandboxPolicyExecModeSwitchIneligible(ineligible, unknown int) {
	m.sandboxExecModeSwitchIneligible.Record(context.Background(), float64(ineligible), metric.WithAttributes(attribute.String("census", "ineligible")))
	m.sandboxExecModeSwitchIneligible.Record(context.Background(), float64(unknown), metric.WithAttributes(attribute.String("census", "unknown")))
}

func (m *OTELMetricsManager) ReportSandboxPolicyExecModeSwitchDrain(seconds float64) {
	m.sandboxExecModeSwitchDrain.Record(context.Background(), seconds)
}

func (m *OTELMetricsManager) SetSandboxPolicyAdoptedWithoutPolicy(section string, bindings int) {
	m.sandboxAdoptedNoPolicy.Record(context.Background(), float64(bindings), metric.WithAttributes(attribute.String("section", section)))
}
