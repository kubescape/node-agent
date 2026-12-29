package metricsmanager

import (
	"context"
	"time"

	"github.com/kubescape/node-agent/pkg/utils"
)

// Scan-path labels for ReportSBOMScan/ObserveSBOMScanDuration. Closed set.
const (
	// ScanPathInProcess marks a scan run inside node-agent itself -- the
	// container path's no-sidecar fallback, or the host path's fallback
	// (which is bounded by the CPU-limit-derived parallelism cap).
	ScanPathInProcess = "in_process"
	// ScanPathSidecar marks a scan delegated to the sbom-scanner sidecar.
	ScanPathSidecar = "sidecar"
)

// Optional workload label keys attached to alert counters when enabled via
// alertMetricLabels configuration. Closed set.
const (
	AlertMetricLabelTargetNamespace = "target_namespace"
	AlertMetricLabelTargetContainer = "target_container"
)

// AlertLabels carries optional workload identity labels attached to alert
// metrics when enabled via alertMetricLabels.
type AlertLabels struct {
	Namespace string
	Container string
}

// AlertLabelsFromEvent extracts workload identity labels from a trigger event,
// falling back to ECS container metadata when Kubernetes container name is empty.
func AlertLabelsFromEvent(event utils.K8sEvent) AlertLabels {
	if event == nil {
		return AlertLabels{}
	}
	var container string
	if enrichable, ok := event.(utils.EnrichEvent); ok {
		container = enrichable.GetContainer()
		if container == "" {
			container = enrichable.GetEcsContainerName()
		}
	}
	return AlertLabels{
		Namespace: event.GetNamespace(),
		Container: container,
	}
}

// AlertLabelsFromDetails builds AlertLabels from Kubernetes/workload metadata,
// falling back to podNamespace and optional trigger event metadata (including ECS
// container name) when K8s fields are empty.
func AlertLabelsFromDetails(namespace, podNamespace, containerName string, trigger utils.K8sEvent) AlertLabels {
	if namespace == "" {
		namespace = podNamespace
	}
	if trigger != nil {
		evLabels := AlertLabelsFromEvent(trigger)
		if namespace == "" {
			namespace = evLabels.Namespace
		}
		if containerName == "" {
			containerName = evLabels.Container
		}
	}
	return AlertLabels{
		Namespace: namespace,
		Container: containerName,
	}
}

// MetricsManager is an interface for reporting metrics
type MetricsManager interface {
	Start()
	Destroy()
	ReportEvent(eventType utils.EventType)
	ReportFailedEvent()
	ReportRuleProcessed(ruleID string)
	ReportRulePrefiltered(ruleName string)
	ReportRuleAlert(ruleID string, labels AlertLabels)
	ReportRuleEvaluationTime(ctx context.Context, ruleID string, eventType utils.EventType, duration time.Duration)
	//ReportEbpfStats(stats *top.Event[toptypes.Stats])
	ReportContainerStart()
	ReportContainerStop()
	ReportDedupEvent(eventType utils.EventType, duplicate bool)
	ReportContainerProfileLegacyLoad(kind, completeness string)
	SetContainerProfileCacheEntries(kind string, count float64)
	ReportContainerProfileCacheHit(hit bool)
	ReportContainerProfileReconcilerDuration(phase string, duration time.Duration)
	ReportContainerProfileReconcilerEviction(reason string)
	// ReportContainerProfileConditionalFetchRequest counts the closed request modes:
	// offered, missing, ineligible, and forced_revalidation.
	ReportContainerProfileConditionalFetchRequest(mode string)
	// ReportContainerProfileConditionalFetchResponse counts the closed outcomes:
	// body, unchanged, not_found, error, and protocol_error.
	ReportContainerProfileConditionalFetchResponse(outcome string)
	// ReportContainerProfileSplit counts chunks halved after a transport-level size rejection.
	ReportContainerProfileSplit()
	// ReportContainerProfileChunkDropped counts chunks discarded because they could not be
	// split further, labeled by the queue's closed set of drop reasons.
	ReportContainerProfileChunkDropped(reason string)

	// Profile-projection metrics — always-on.
	IncMissingProfileDataRequired(ruleID string)  // rule has profileDependency>0 but no profileDataRequired
	IncProjectionUndeclaredLiteral(helper string) // literal evaluated against a projected field not in spec
	SetProjectionStaleEntries(count float64)      // cache entries whose SpecHash != currentSpecHash
	SetProjectionUndeclaredRules(count float64)   // rules loaded with no profileDataRequired

	// Profile-projection metrics — detailed (gated by profileProjection.detailedMetricsEnabled).
	IncProjectionSpecCompile()
	IncProjectionSpecHashChange()
	SetProjectionSpecPatterns(field, kind string, count float64)
	SetProjectionSpecAllField(field string, isAll bool)
	ObserveProjectionApplyDuration(d time.Duration)
	IncProjectionReconcileTriggered(trigger string)
	IncHelperCall(helper string)
	IncUserDefinedProfileUnresolved(namespace string) // user-defined-profile label set but no ContainerProfile resolved (silent-upgrade visibility)
	IncUserDefinedProfileAdopted(namespace string)    // an authored ContainerProfile was adopted as the authoritative base for a container
	SetProjectionUndeclaredRulesDetail(ruleIDs []string)

	// Memory-savings metrics — detailed (gated by profileProjection.detailedMetricsEnabled).
	ObserveProfileRawSize(bytes float64)
	ObserveProfileProjectedSize(bytes float64)
	ObserveProfileEntriesRaw(field string, count float64)
	ObserveProfileEntriesRetained(field string, count float64)
	ObserveProfileRetentionRatio(field string, ratio float64)

	// SBOM scan metrics. path is which process actually produced the scan --
	// ScanPathInProcess or ScanPathSidecar. It is a separate label rather than
	// more status values because status and path are independent: either path
	// can succeed, error or time out, and a run that trivially "passes" because
	// the sidecar was never exercised has to be distinguishable from one that
	// genuinely went through it.
	ReportSBOMScan(status, path string)
	ObserveSBOMScanDuration(status, path string, d time.Duration)
	ReportSBOMScannerRestart()
	SetSBOMScannerReady(ready bool)

	// Alert suppression funnel — counts how many alerts were dropped and why.
	ReportAlertSuppressed(ruleID, reason string, labels AlertLabels)

	// SandboxPolicy verdict telemetry (observability only; enforcement never
	// reads it). Deltas of the service's lifetime counters.
	// ReportSandboxPolicyExporterEvents counts the closed results: enqueued,
	// delivered, dropped, receiver_error and enrichment_error.
	ReportSandboxPolicyExporterEvents(result string, delta uint64)
	// ReportSandboxPolicyKernelEvents counts the closed results: submitted,
	// lost and observation_error.
	ReportSandboxPolicyKernelEvents(result string, delta uint64)
	// ReportSandboxPolicySectionExporterEvents counts the section verdict
	// queue (privilege, network, file) by the same closed results as
	// ReportSandboxPolicyExporterEvents.
	ReportSandboxPolicySectionExporterEvents(result string, delta uint64)
	// ReportSandboxPolicySectionKernelEvents counts the kernel verdict
	// counters of a section gadget (privilege, network, file) by the closed
	// results: denied, submitted, dropped (ring buffer full), rate_limited,
	// section_error and summary_overflow (lost denies with no summary record).
	ReportSandboxPolicySectionKernelEvents(section, result string, delta uint64)
	// ReportSandboxPolicyDecodeErrors counts verdict events dropped because
	// they could not be read or decoded.
	ReportSandboxPolicyDecodeErrors(delta uint64)
	// SetSandboxPolicyKernelStatsComplete is false while some kernel counters
	// are unreadable (the kernel totals are then a lower bound).
	SetSandboxPolicyKernelStatsComplete(complete bool)
	// SetSandboxPolicyAdoptedWithoutPolicy is the number of kernel bindings
	// a previous node-agent run left (restart survival) whose policy no
	// longer exists, per section: a node-level signal (no policy status
	// carries them).
	SetSandboxPolicyAdoptedWithoutPolicy(section string, bindings int)
	// SetSandboxPolicyStartGateState is 1 for the NRI start gate's current
	// connection state (Connected, Connecting, Unavailable) and 0 for the
	// others. Only reported while the gate is enabled.
	SetSandboxPolicyStartGateState(state string, current bool)
	// ReportSandboxPolicyStartGateDisconnects counts the registered NRI
	// connections the start gate lost.
	ReportSandboxPolicyStartGateDisconnects(delta uint64)
	// ReportSandboxPolicyExecModeSwitch counts one live exec mode switch
	// outcome of a running container (direction strict_to_audit: result
	// committed, weaken_pending, draining, failed, interrupted, unknown,
	// unsupported; direction to_strict: committed, tainted, draining,
	// failed, unknown).
	ReportSandboxPolicyExecModeSwitch(direction, result string)
	// ReportSandboxPolicyExecModeSwitchIneligible sets, for the Audit exec
	// bindings whose policy moved toward Strict at the last reconcile, how
	// many IG's census read with Audit history (they cannot switch without a
	// restart) and how many it could not read (unknown, never counted as
	// eligible).
	ReportSandboxPolicyExecModeSwitchIneligible(ineligible, unknown int)
	// ReportSandboxPolicyExecModeSwitchDrain records how long one switch
	// publication took (committed, or refused as draining), in seconds.
	ReportSandboxPolicyExecModeSwitchDrain(seconds float64)
}
