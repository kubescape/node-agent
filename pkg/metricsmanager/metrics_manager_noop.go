package metricsmanager

import (
	"context"
	"time"

	"github.com/kubescape/node-agent/pkg/utils"
)

var _ MetricsManager = (*MetricsNoop)(nil)

type MetricsNoop struct{}

func NewMetricsNoop() *MetricsNoop                    { return &MetricsNoop{} }
func (m *MetricsNoop) Start()                         {}
func (m *MetricsNoop) Destroy()                       {}
func (m *MetricsNoop) ReportEvent(_ utils.EventType)  {}
func (m *MetricsNoop) ReportFailedEvent()             {}
func (m *MetricsNoop) ReportRuleProcessed(_ string)   {}
func (m *MetricsNoop) ReportRulePrefiltered(_ string) {}
func (m *MetricsNoop) ReportRuleAlert(_ string)       {}
func (m *MetricsNoop) ReportRuleEvaluationTime(_ context.Context, _ string, _ utils.EventType, _ time.Duration) {
}
func (m *MetricsNoop) ReportContainerStart()                                              {}
func (m *MetricsNoop) ReportContainerStop()                                               {}
func (m *MetricsNoop) ReportDedupEvent(_ utils.EventType, _ bool)                         {}
func (m *MetricsNoop) ReportContainerProfileLegacyLoad(_, _ string)                       {}
func (m *MetricsNoop) SetContainerProfileCacheEntries(_ string, _ float64)                {}
func (m *MetricsNoop) ReportContainerProfileCacheHit(_ bool)                              {}
func (m *MetricsNoop) ReportContainerProfileReconcilerDuration(_ string, _ time.Duration) {}
func (m *MetricsNoop) ReportContainerProfileReconcilerEviction(_ string)                  {}
func (m *MetricsNoop) ReportContainerProfileConditionalFetchRequest(_ string)             {}
func (m *MetricsNoop) ReportContainerProfileConditionalFetchResponse(_ string)            {}
func (m *MetricsNoop) ReportContainerProfileSplit()                                       {}
func (m *MetricsNoop) ReportContainerProfileChunkDropped(_ string)                        {}
func (m *MetricsNoop) IncMissingProfileDataRequired(_ string)                             {}
func (m *MetricsNoop) IncProjectionUndeclaredLiteral(_ string)                            {}
func (m *MetricsNoop) SetProjectionStaleEntries(_ float64)                                {}
func (m *MetricsNoop) SetProjectionUndeclaredRules(_ float64)                             {}
func (m *MetricsNoop) IncProjectionSpecCompile()                                          {}
func (m *MetricsNoop) IncProjectionSpecHashChange()                                       {}
func (m *MetricsNoop) SetProjectionSpecPatterns(_, _ string, _ float64)                   {}
func (m *MetricsNoop) SetProjectionSpecAllField(_ string, _ bool)                         {}
func (m *MetricsNoop) ObserveProjectionApplyDuration(_ time.Duration)                     {}
func (m *MetricsNoop) IncProjectionReconcileTriggered(_ string)                           {}
func (m *MetricsNoop) IncHelperCall(_ string)                                             {}
func (m *MetricsNoop) IncUserDefinedProfileUnresolved(_ string)                           {}
func (m *MetricsNoop) IncUserDefinedProfileAdopted(_ string)                              {}
func (m *MetricsNoop) SetProjectionUndeclaredRulesDetail(_ []string)                      {}
func (m *MetricsNoop) ObserveProfileRawSize(_ float64)                                    {}
func (m *MetricsNoop) ObserveProfileProjectedSize(_ float64)                              {}
func (m *MetricsNoop) ObserveProfileEntriesRaw(_ string, _ float64)                       {}
func (m *MetricsNoop) ObserveProfileEntriesRetained(_ string, _ float64)                  {}
func (m *MetricsNoop) ObserveProfileRetentionRatio(_ string, _ float64)                   {}
func (m *MetricsNoop) ReportSBOMScan(_, _ string)                                         {}
func (m *MetricsNoop) ObserveSBOMScanDuration(_, _ string, _ time.Duration)               {}
func (m *MetricsNoop) ReportSBOMScannerRestart()                                          {}
func (m *MetricsNoop) SetSBOMScannerReady(_ bool)                                         {}
func (m *MetricsNoop) ReportAlertSuppressed(_, _ string)                                  {}
func (m *MetricsNoop) ReportSandboxPolicyExporterEvents(_ string, _ uint64)               {}
func (m *MetricsNoop) ReportSandboxPolicyKernelEvents(_ string, _ uint64)                 {}
func (m *MetricsNoop) ReportSandboxPolicySectionExporterEvents(_ string, _ uint64)        {}
func (m *MetricsNoop) ReportSandboxPolicySectionKernelEvents(_, _ string, _ uint64)       {}
func (m *MetricsNoop) ReportSandboxPolicyDecodeErrors(_ uint64)                           {}
func (m *MetricsNoop) SetSandboxPolicyKernelStatsComplete(_ bool)                         {}
func (m *MetricsNoop) SetSandboxPolicyAdoptedWithoutPolicy(_ string, _ int)               {}
func (m *MetricsNoop) SetSandboxPolicyStartGateState(_ string, _ bool)                    {}
func (m *MetricsNoop) ReportSandboxPolicyStartGateDisconnects(_ uint64)                   {}
func (m *MetricsNoop) ReportSandboxPolicyExecModeSwitch(_, _ string)                      {}
func (m *MetricsNoop) ReportSandboxPolicyExecModeSwitchDrain(_ float64)                   {}
func (m *MetricsNoop) ReportSandboxPolicyGatewayPinDropped(_ string)                      {}
func (m *MetricsNoop) ReportSandboxPolicyExecModeSwitchIneligible(_, _ int)               {}
