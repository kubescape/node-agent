package sandboxpolicy

import (
	gadgettypes "github.com/inspektor-gadget/inspektor-gadget/pkg/types"
	"github.com/kubescape/node-agent/pkg/utils"
)

// ExecVerdictEvent is an exec authorization attempt, NOT an observed process creation.
// It deliberately does not implement utils.ExecEvent. The raw Verdict retains
// policy/rule provenance and audit/deny semantics even after optional enrichment.
// Unknown enrichment fields are absent (FieldPresent=false), not fabricated from
// the target executable. In particular GetError's zero means unavailable, not a
// successful exec syscall: this event describes an LSM decision, not syscall exit.
// Keep this event exec-specific. When a second enforce gadget is added, give its
// operation facts a distinct event and dispatch key; extract only metadata proven
// common to both. See docs/features/sandbox-policy.md#adding-a-second-enforcement-gadget.
type ExecVerdictEvent struct {
	Verdict Verdict
	Binding Binding
	extra   any
}

var _ utils.EnrichEvent = (*ExecVerdictEvent)(nil)

func NewExecVerdictEvent(verdict Verdict, binding Binding) *ExecVerdictEvent {
	verdict.PolicySet = append([]PolicyRevision(nil), verdict.PolicySet...)
	verdict.Matches = append([]RuleMatch(nil), verdict.Matches...)
	for i := range verdict.Matches {
		verdict.Matches[i].Origins = append([]string{}, verdict.Matches[i].Origins...)
	}
	verdict.Origins = append([]string{}, verdict.Origins...)
	verdict.Argv = append([]string(nil), verdict.Argv...)
	if verdict.UID != nil {
		value := *verdict.UID
		verdict.UID = &value
	}
	if verdict.FromImage != nil {
		value := *verdict.FromImage
		verdict.FromImage = &value
	}
	if verdict.Pass != nil {
		value := *verdict.Pass
		verdict.Pass = &value
	}
	if verdict.ExecID != nil {
		value := *verdict.ExecID
		verdict.ExecID = &value
	}
	if verdict.TaskCookie != nil {
		value := *verdict.TaskCookie
		verdict.TaskCookie = &value
	}
	if verdict.LoadEpoch != nil {
		value := *verdict.LoadEpoch
		verdict.LoadEpoch = &value
	}
	if verdict.ExecClass != nil {
		value := *verdict.ExecClass
		verdict.ExecClass = &value
	}
	if verdict.Scope != nil {
		value := *verdict.Scope
		verdict.Scope = &value
	}
	if verdict.Uncertain != nil {
		value := *verdict.Uncertain
		verdict.Uncertain = &value
	}
	if verdict.FactsUnknown != nil {
		value := *verdict.FactsUnknown
		verdict.FactsUnknown = &value
	}
	binding.PodLabels = cloneLabels(binding.PodLabels)
	binding.NamespaceLabels = cloneLabels(binding.NamespaceLabels)
	return &ExecVerdictEvent{Verdict: verdict, Binding: binding}
}
func (e *ExecVerdictEvent) GetContainerID() string      { return e.Verdict.ContainerID }
func (*ExecVerdictEvent) GetEventType() utils.EventType { return utils.ExecAuthorizationEventType }
func (e *ExecVerdictEvent) GetNamespace() string        { return e.Binding.Namespace }
func (e *ExecVerdictEvent) GetPod() string              { return e.Binding.PodName }
func (e *ExecVerdictEvent) GetTimestamp() gadgettypes.Time {
	if e.Verdict.Time.IsZero() {
		return 0
	}
	return gadgettypes.Time(e.Verdict.Time.UnixNano())
}
func (*ExecVerdictEvent) HasDroppedEvents() bool            { return false } // loss is exposed by ExporterStats, never invented per record
func (*ExecVerdictEvent) Release()                          {}
func (*ExecVerdictEvent) GetComm() string                   { return "" }
func (e *ExecVerdictEvent) GetContainer() string            { return e.Binding.ContainerName }
func (*ExecVerdictEvent) GetContainerImage() string         { return "" }
func (*ExecVerdictEvent) GetContainerImageDigest() string   { return "" }
func (*ExecVerdictEvent) GetError() int64                   { return 0 }
func (e *ExecVerdictEvent) GetExtra() any                   { return e.extra }
func (e *ExecVerdictEvent) SetExtra(extra any)              { e.extra = extra }
func (*ExecVerdictEvent) GetGid() *uint32                   { return nil }
func (*ExecVerdictEvent) GetHostNetwork() bool              { return false }
func (e *ExecVerdictEvent) GetMountNsID() uint64            { return e.Binding.MountNamespace }
func (*ExecVerdictEvent) GetPcomm() string                  { return "" }
func (e *ExecVerdictEvent) GetPID() uint32                  { return e.Verdict.PID }
func (e *ExecVerdictEvent) GetPID64() uint64                { return uint64(e.Verdict.PID) }
func (e *ExecVerdictEvent) GetPodLabels() map[string]string { return cloneLabels(e.Binding.PodLabels) }
func (e *ExecVerdictEvent) GetPpid() uint32                 { return e.Verdict.ParentPID }
func (e *ExecVerdictEvent) GetUid() *uint32 {
	if e.Verdict.UID == nil {
		return nil
	}
	value := *e.Verdict.UID
	return &value
}
func (*ExecVerdictEvent) GetEcsClusterName() string       { return "" }
func (*ExecVerdictEvent) GetEcsClusterARN() string        { return "" }
func (*ExecVerdictEvent) GetEcsTaskARN() string           { return "" }
func (*ExecVerdictEvent) GetEcsTaskFamily() string        { return "" }
func (*ExecVerdictEvent) GetEcsTaskDefinitionARN() string { return "" }
func (*ExecVerdictEvent) GetEcsServiceName() string       { return "" }
func (*ExecVerdictEvent) GetEcsContainerName() string     { return "" }
func (*ExecVerdictEvent) GetEcsContainerARN() string      { return "" }
func (*ExecVerdictEvent) GetEcsContainerInstance() string { return "" }
func (*ExecVerdictEvent) GetEcsAvailabilityZone() string  { return "" }
func (*ExecVerdictEvent) GetEcsLaunchType() string        { return "" }
func (e *ExecVerdictEvent) FieldPresent(name string) bool {
	switch name {
	case "timestamp":
		return !e.Verdict.Time.IsZero()
	case "pid":
		return e.Verdict.PID != 0
	case "ppid":
		return e.Verdict.ParentPID != 0
	case "uid":
		return e.Verdict.UID != nil
	case "mntns_id":
		return e.Binding.MountNamespace != 0
	default:
		return false
	}
}
