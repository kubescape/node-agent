package metricsmanager

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kubescape/node-agent/pkg/utils"

	"github.com/goradd/maps"
)

var _ MetricsManager = (*MetricsMock)(nil)

type MetricsMock struct {
	FailedEventCounter                     atomic.Int32
	RuleProcessedCounter                   maps.SafeMap[string, int]
	RuleAlertCounter                       maps.SafeMap[string, int]
	EventCounter                           maps.SafeMap[utils.EventType, int]
	RuleEvaluationTime                     maps.SafeMap[string, time.Duration] // key: "ruleID:eventType"
	ProfileConditionalFetchRequestCounter  maps.SafeMap[string, int]
	ProfileConditionalFetchResponseCounter maps.SafeMap[string, int]
	// SandboxPolicyCounter is keyed "exporter/<result>", "kernel/<result>",
	// "section_exporter/<result>", "section_kernel/<section>/<result>" and
	// "decode_error" and "start_gate_disconnects".
	SandboxPolicyCounter maps.SafeMap[string, uint64]
	// SandboxPolicyKernelStatsComplete holds the last reported bool (nil
	// before any report).
	SandboxPolicyKernelStatsComplete atomic.Value
	// AdoptedWithoutPolicy holds the last count per section.
	AdoptedWithoutPolicy map[string]int
	// StartGateState holds the last value per start-gate state.
	StartGateState map[string]bool
	adoptedMu      sync.Mutex
}

func NewMetricsMock() *MetricsMock {
	return &MetricsMock{
		FailedEventCounter: atomic.Int32{},
	}
}

func (m *MetricsMock) Start() {
}

func (m *MetricsMock) Destroy() {
	m.FailedEventCounter.Store(0)
	m.RuleProcessedCounter.Clear()
	m.RuleAlertCounter.Clear()
	m.EventCounter.Clear()
	m.RuleEvaluationTime.Clear()
	m.ProfileConditionalFetchRequestCounter.Clear()
	m.ProfileConditionalFetchResponseCounter.Clear()
	m.SandboxPolicyCounter.Clear()
}

func (m *MetricsMock) ReportFailedEvent() {
	m.FailedEventCounter.Add(1)
}

func (m *MetricsMock) ReportEvent(eventType utils.EventType) {
	m.EventCounter.Set(eventType, m.EventCounter.Get(eventType)+1)
}

func (m *MetricsMock) ReportRuleProcessed(ruleID string) {
	m.RuleProcessedCounter.Set(ruleID, m.RuleProcessedCounter.Get(ruleID)+1)
}

func (m *MetricsMock) ReportRuleAlert(ruleID string) {
	m.RuleAlertCounter.Set(ruleID, m.RuleAlertCounter.Get(ruleID)+1)
}

func (m *MetricsMock) ReportRuleEvaluationTime(_ context.Context, ruleID string, eventType utils.EventType, duration time.Duration) {
	key := ruleID + ":" + string(eventType)
	m.RuleEvaluationTime.Set(key, duration)
}

//func (m *MetricsMock) ReportEbpfStats(stats *top.Event[toptypes.Stats]) {
//}

func (m *MetricsMock) ReportRulePrefiltered(ruleName string) {}

func (m *MetricsMock) ReportContainerStart() {}

func (m *MetricsMock) ReportContainerStop() {}

func (m *MetricsMock) ReportDedupEvent(eventType utils.EventType, duplicate bool)         {}
func (m *MetricsMock) ReportContainerProfileLegacyLoad(_, _ string)                       {}
func (m *MetricsMock) SetContainerProfileCacheEntries(_ string, _ float64)                {}
func (m *MetricsMock) ReportContainerProfileCacheHit(_ bool)                              {}
func (m *MetricsMock) ReportContainerProfileReconcilerDuration(_ string, _ time.Duration) {}
func (m *MetricsMock) ReportContainerProfileReconcilerEviction(_ string)                  {}
func (m *MetricsMock) ReportContainerProfileConditionalFetchRequest(mode string) {
	m.ProfileConditionalFetchRequestCounter.Set(mode, m.ProfileConditionalFetchRequestCounter.Get(mode)+1)
}
func (m *MetricsMock) ReportContainerProfileConditionalFetchResponse(outcome string) {
	m.ProfileConditionalFetchResponseCounter.Set(outcome, m.ProfileConditionalFetchResponseCounter.Get(outcome)+1)
}
func (m *MetricsMock) ReportContainerProfileSplit()                         {}
func (m *MetricsMock) ReportContainerProfileChunkDropped(_ string)          {}
func (m *MetricsMock) IncMissingProfileDataRequired(_ string)               {}
func (m *MetricsMock) IncProjectionUndeclaredLiteral(_ string)              {}
func (m *MetricsMock) SetProjectionStaleEntries(_ float64)                  {}
func (m *MetricsMock) SetProjectionUndeclaredRules(_ float64)               {}
func (m *MetricsMock) IncProjectionSpecCompile()                            {}
func (m *MetricsMock) IncProjectionSpecHashChange()                         {}
func (m *MetricsMock) SetProjectionSpecPatterns(_, _ string, _ float64)     {}
func (m *MetricsMock) SetProjectionSpecAllField(_ string, _ bool)           {}
func (m *MetricsMock) ObserveProjectionApplyDuration(_ time.Duration)       {}
func (m *MetricsMock) IncProjectionReconcileTriggered(_ string)             {}
func (m *MetricsMock) IncHelperCall(_ string)                               {}
func (m *MetricsMock) IncUserDefinedProfileUnresolved(_ string)             {}
func (m *MetricsMock) IncUserDefinedProfileAdopted(_ string)                {}
func (m *MetricsMock) SetProjectionUndeclaredRulesDetail(_ []string)        {}
func (m *MetricsMock) ObserveProfileRawSize(_ float64)                      {}
func (m *MetricsMock) ObserveProfileProjectedSize(_ float64)                {}
func (m *MetricsMock) ObserveProfileEntriesRaw(_ string, _ float64)         {}
func (m *MetricsMock) ObserveProfileEntriesRetained(_ string, _ float64)    {}
func (m *MetricsMock) ObserveProfileRetentionRatio(_ string, _ float64)     {}
func (m *MetricsMock) ReportSBOMScan(_, _ string)                           {}
func (m *MetricsMock) ObserveSBOMScanDuration(_, _ string, _ time.Duration) {}
func (m *MetricsMock) ReportSBOMScannerRestart()                            {}
func (m *MetricsMock) SetSBOMScannerReady(_ bool)                           {}
func (m *MetricsMock) ReportAlertSuppressed(_, _ string)                    {}
func (m *MetricsMock) ReportSandboxPolicyExporterEvents(result string, delta uint64) {
	m.SandboxPolicyCounter.Set("exporter/"+result, m.SandboxPolicyCounter.Get("exporter/"+result)+delta)
}
func (m *MetricsMock) ReportSandboxPolicyKernelEvents(result string, delta uint64) {
	m.SandboxPolicyCounter.Set("kernel/"+result, m.SandboxPolicyCounter.Get("kernel/"+result)+delta)
}
func (m *MetricsMock) ReportSandboxPolicySectionExporterEvents(result string, delta uint64) {
	m.SandboxPolicyCounter.Set("section_exporter/"+result, m.SandboxPolicyCounter.Get("section_exporter/"+result)+delta)
}
func (m *MetricsMock) ReportSandboxPolicySectionKernelEvents(section, result string, delta uint64) {
	key := "section_kernel/" + section + "/" + result
	m.SandboxPolicyCounter.Set(key, m.SandboxPolicyCounter.Get(key)+delta)
}
func (m *MetricsMock) ReportSandboxPolicyDecodeErrors(delta uint64) {
	m.SandboxPolicyCounter.Set("decode_error", m.SandboxPolicyCounter.Get("decode_error")+delta)
}

// SetSandboxPolicyAdoptedWithoutPolicy records the last count per section.
func (m *MetricsMock) SetSandboxPolicyAdoptedWithoutPolicy(section string, bindings int) {
	m.adoptedMu.Lock()
	defer m.adoptedMu.Unlock()
	if m.AdoptedWithoutPolicy == nil {
		m.AdoptedWithoutPolicy = map[string]int{}
	}
	m.AdoptedWithoutPolicy[section] = bindings
}

// SetSandboxPolicyStartGateState records the last value per state.
func (m *MetricsMock) SetSandboxPolicyStartGateState(state string, current bool) {
	m.adoptedMu.Lock()
	defer m.adoptedMu.Unlock()
	if m.StartGateState == nil {
		m.StartGateState = map[string]bool{}
	}
	m.StartGateState[state] = current
}

// StartGateStateValue returns the last value of state, and whether one was
// set, under the mock's lock.
func (m *MetricsMock) StartGateStateValue(state string) (current, ok bool) {
	m.adoptedMu.Lock()
	defer m.adoptedMu.Unlock()
	current, ok = m.StartGateState[state]
	return current, ok
}

func (m *MetricsMock) ReportSandboxPolicyStartGateDisconnects(delta uint64) {
	m.SandboxPolicyCounter.Set("start_gate_disconnects", m.SandboxPolicyCounter.Get("start_gate_disconnects")+delta)
}

func (m *MetricsMock) ReportSandboxPolicyGatewayPinDropped(name string) {
	key := "gateway_pin_dropped/" + name
	m.SandboxPolicyCounter.Set(key, m.SandboxPolicyCounter.Get(key)+1)
}

func (m *MetricsMock) ReportSandboxPolicyExecModeSwitch(direction, result string) {
	key := "exec_mode_switch/" + direction + "/" + result
	m.SandboxPolicyCounter.Set(key, m.SandboxPolicyCounter.Get(key)+1)
}

func (m *MetricsMock) ReportSandboxPolicyExecModeSwitchIneligible(ineligible, unknown int) {
	m.SandboxPolicyCounter.Set("exec_mode_switch_ineligible", uint64(ineligible))
	m.SandboxPolicyCounter.Set("exec_mode_switch_ineligible_unknown", uint64(unknown))
}

func (m *MetricsMock) ReportSandboxPolicyExecModeSwitchDrain(float64) {
	m.SandboxPolicyCounter.Set("exec_mode_switch_drain", m.SandboxPolicyCounter.Get("exec_mode_switch_drain")+1)
}

func (m *MetricsMock) SetSandboxPolicyKernelStatsComplete(complete bool) {
	m.SandboxPolicyKernelStatsComplete.Store(complete)
}
