// Package sandboxpolicy selects and compiles Kubernetes sandbox policies. It does
// not attach programs: Backend owns kernel capability validation and lifecycle.
package sandboxpolicy

import (
	"context"
	"fmt"
	"time"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"k8s.io/apimachinery/pkg/types"
)

// Binding is an immutable runtime identity. CgroupID must be verified by the
// backend against the live container, not inferred from pod metadata.
type Binding struct {
	Runtime        string
	CgroupPath     string
	PID            uint32
	MountNamespace uint64
	ContainerID    string
	CgroupID       uint64
	PodUID         types.UID
	// KubeletPodUID is set only for a container of a mirror (static) pod: the
	// kubelet's own pod UID, from the mirror pod's kubernetes.io/config.mirror
	// annotation, that the runtime also reports for the container. The pod's
	// cgroup and its runtime sandbox are named after it, not after PodUID. It
	// is a claim, not a proof: the exec restart fence accepts it only after
	// verifying a kubelet pod cgroup with exactly this UID above the container.
	KubeletPodUID types.UID
	Namespace     string
	PodName       string
	ContainerName string
	// Kind is regular, init, or ephemeral. Wildcard policy selectors match regular only.
	Kind            string
	PodLabels       map[string]string
	NamespaceLabels map[string]string
}

// RuntimePodUID is the pod UID that the container runtime and the kubelet's
// pod cgroup use: KubeletPodUID for a mirror pod, PodUID otherwise.
func (b Binding) RuntimePodUID() types.UID {
	if b.KubeletPodUID != "" {
		return b.KubeletPodUID
	}
	return b.PodUID
}

// BindingPendingError accompanies a selected runtime snapshot while live
// Kubernetes containers that a policy selects, or may select, are not yet
// correlated with a running node pod (kubelet has not reported them Running),
// or while live containers run in their kubelet pod cgroup with no API pod
// claiming them (Unclaimed). Returned together with the correlated bindings,
// it is non-fatal: Refresh binds those as usual, and every policy reports
// Ready False with reason BindingPending while the snapshot has a pending
// container (Containers) or the controller keeps an existing binding for an
// unclaimed one (Kept). A snapshot whose only live uncorrelated containers
// are unclaimed and keep no binding leaves every policy Ready; it is still
// not a complete snapshot, so restart survival does not settle. Returned
// without bindings, it is an ordinary failed snapshot.
type BindingPendingError struct {
	// Containers counts the selected, uncorrelated live containers on the node.
	Containers int
	// Live is the runtime identity (runtime, container ID, cgroup ID and
	// path, PID, mount namespace) of each of them, with untrusted Kubernetes
	// metadata. The controller keeps an existing binding only on an exact
	// match of that identity: a live container is never settled by its pod's
	// absence from the API.
	Live []Binding
	// Unclaimed is the runtime identity, as in Live, of each live container
	// in the kubelet pod cgroup of its runtime pod UID that no API pod claims
	// (a static pod without its mirror object, a pod object removed before
	// its containers) and that no policy selects by the labels at hand (IG's
	// own, possibly stale). It is not counted in Containers and never creates
	// a binding: the controller keeps an existing binding of exactly that
	// identity, and only a binding so kept counts as pending (Kept).
	Unclaimed []Binding
	// Kept counts the existing bindings that the controller keeps for an
	// Unclaimed container that is not also in Live (one also in Live counts
	// in Containers only): each is kept, not newly bound, and its refresh in
	// the same pass may still fail. The binding snapshots do not set it, and
	// the controller ignores the snapshot's value and never modifies the
	// snapshot's error. When no container is pending and none is kept, the
	// controller reports no pending error; otherwise, when the snapshot's
	// value differs from the number kept, it reports a copy with Kept set to
	// that number, under the snapshot's message prefix.
	Kept int
}

// Keeps reports whether b's exact runtime identity is a pending or an
// unclaimed live container: an existing binding of it is kept.
func (e *BindingPendingError) Keeps(b Binding) bool {
	return sameRuntimeIdentity(e.Live, b) || sameRuntimeIdentity(e.Unclaimed, b)
}

// sameRuntimeIdentity reports whether one of live has b's exact runtime identity.
func sameRuntimeIdentity(live []Binding, b Binding) bool {
	for _, l := range live {
		if l.Runtime == b.Runtime && l.ContainerID == b.ContainerID && l.CgroupID == b.CgroupID && l.CgroupPath == b.CgroupPath && l.PID == b.PID && l.MountNamespace == b.MountNamespace {
			return true
		}
	}
	return false
}

func (e *BindingPendingError) Error() string {
	message := fmt.Sprintf("binding pending: %d selected live container(s) not yet correlated with a running node pod", e.Containers)
	if e.Kept > 0 {
		message += fmt.Sprintf("; %d binding(s) kept for live container(s) in their kubelet pod cgroup claimed by no pod", e.Kept)
	}
	if other := len(e.Unclaimed) - e.Kept; other > 0 {
		message += fmt.Sprintf("; %d other live container(s) in their kubelet pod cgroup claimed by no pod, holding no binding", other)
	}
	return message
}

type PolicyIdentity struct {
	Kind       string    `json:"kind"`
	Namespace  string    `json:"namespace,omitempty"`
	Name       string    `json:"name"`
	UID        types.UID `json:"uid"`
	Generation int64     `json:"generation"`
}

// CompiledPolicy keeps policy-local role namespaces, mode overrides and defaults
// separate. Backends must implement deny-wins across policies, not first-match.
type CompiledPolicy struct {
	Identity PolicyIdentity  `json:"identity"`
	Revision string          `json:"revision"`
	Mode     api.PolicyMode  `json:"mode"`
	RootRole string          `json:"rootRole"`
	Exec     api.ExecSection `json:"exec"`
	// Privilege is nil when the policy has no privilege section.
	Privilege *api.PrivilegeSection `json:"privilege,omitempty"`
	// Network is nil when the policy has no network section.
	Network *NetworkPlan `json:"network,omitempty"`
	// File is nil when the policy has no file section.
	File *FilePlan `json:"file,omitempty"`
}

type Plan struct {
	Revision string           `json:"revision"`
	Policies []CompiledPolicy `json:"policies"`
	// GateStrict names the sections whose start-gate pending class is
	// Strict although no policy of the plan is in enforce mode (an Audit
	// policy with an enforce rule or default override). A pod mark or pod
	// binding uses it for its pending class only; policy slots and rates
	// keep the policy mode. Not part of the revision or combination keys.
	GateStrict map[string]bool `json:"-"`
}

// ReplaceResult distinguishes a failed candidate from a committed candidate whose
// old-instance cleanup failed. Committed results MUST identify the desired plan's
// exact revision. An error does not imply rollback after the commit boundary.
type ReplaceResult struct {
	Committed      bool
	ActiveRevision string
	// ProtectionUnconfirmed indicates externally lost/uncertain health or identity
	// of owned enforcement, not an ordinary rejected candidate. Ownership remains
	// for cleanup, but callers MUST NOT claim active or last-good protection. This
	// flag does not relax the requirement to preserve healthy old enforcement when
	// a candidate fails. A confirmed candidate/re-attestation clears it.
	ProtectionUnconfirmed bool
	// IoUringHeld: an Audit binding whose tasks held io_uring rings opened
	// before it (a Strict one is refused instead). Reported in status, never
	// blocking.
	IoUringHeld bool
	// ExecMappingsNotEnforceable: an image-only exec section is published
	// without the executable-mapping gate because the binding has no image
	// index. Mappings of files that are not from the image (LD_PRELOAD,
	// dlopen, an explicit loader) are not judged. Reported in status, never
	// blocking.
	ExecMappingsNotEnforceable bool
}

// WithdrawResult records the point after which this binding is no longer
// protected. Committed=true is required on success and after removal even if
// subsequent resource cleanup fails.
type WithdrawResult struct {
	Committed bool
	// A failed drain/retirement may leave membership present without healthy
	// admission. Do not report that retained owner as confirmed last-good.
	ProtectionUnconfirmed bool
}

// Backend owns candidate readiness, immutable replacement and cleanup. Before
// commit, failure MUST leave the previous plan enforced and clean up the candidate.
// After commit, return Committed=true even if retiring old instances fails; the
// new plan is active but reconciliation remains NotReady until cleanup succeeds.
// Same-plan Replace retries must safely finish cleanup without resetting roles or
// creating gaps. Success requires Committed=true and ActiveRevision=Plan.Revision.
// Temporary overlap may overblock, but never introduce an enforcement gap.
// Unsupported predicates, limits and incomplete identities must return errors.
// Withdraw is idempotent and removes only this exact container/cgroup identity;
// stale deletion must never remove a newer registration. Before commit, errors
// retain enforcement; after commit, errors MUST return Committed=true. Repeated
// calls after removal finish cleanup without touching newer runtime identities.
type Backend interface {
	Replace(context.Context, Binding, Plan) (ReplaceResult, error)
	Withdraw(context.Context, Binding) (WithdrawResult, error)
}

// ProtectionAttester optionally verifies an already-owned exact binding/revision.
// It must not install, update, resume, abort or publish any policy. Unsupported
// attestation leaves ownership retained but protection unconfirmed during discovery
// uncertainty; only an authoritative snapshot may authorize reconciliation again.
type ProtectionAttester interface {
	Attest(context.Context, Binding, string) error
}

// ReplacePreparer optionally does the part of a Replace that can fail without
// changing any binding (for example a new policy slot in a node instance), so
// that a Replace with the same plan right after it is a live map write.
// SectionBackend prepares the privilege section before it commits exec.
type ReplacePreparer interface {
	PrepareReplace(ctx context.Context, binding Binding, plan Plan) error
}

// SlotPreparer optionally prepares enforcement for pods scheduled to this node
// before their containers start. Each plan is what a container of such a pod
// will get. It is a hint: a later Replace must still work without it.
type SlotPreparer interface {
	Prepare(context.Context, []Plan) error
}

// PreparedClearer optionally drops the prepared set of a SlotPreparer whose
// section has no active policy. Unlike Prepare with no plans, it never starts
// an instance.
type PreparedClearer interface {
	ClearPrepared(context.Context) error
}

// SectionPreparer is a SlotPreparer that drives several sections.
// PrepareSections prepares only the sections in active (nil: every section).
type SectionPreparer interface {
	PrepareSections(ctx context.Context, plans []Plan, active map[string]bool) error
}

// PodBinding places the pod-level cgroup of a pod scheduled to this node in
// the plan that every container of the pod gets. Container cgroups are created
// under the pod cgroup, so a container is judged from its first exec, before
// its own binding exists. The container binding still decides once it exists.
type PodBinding struct {
	PodUID     types.UID
	Namespace  string
	PodName    string
	CgroupID   uint64
	CgroupPath string
	Plan       Plan
	// ContainersStarted: a container of the pod exists already (the
	// container collection knows it). A pod binding does not arm the tasks
	// already in the pod cgroup, so such a pod gets no new pod binding, and a
	// pod binding carried into a new instance is not confirmed. Its
	// containers rely on their own container bindings.
	ContainersStarted bool
}

// PodBinder optionally binds pod cgroups. BindPods receives the complete set:
// a pod binding that is not in it is removed. A pod given with an empty Plan
// keeps its current binding (its input is incomplete). Like SlotPreparer, it is a hint
// that changes no container binding.
type PodBinder interface {
	BindPods(context.Context, []PodBinding) error
}

// Settler optionally runs after a refresh that converged: the configuration
// loaded, the snapshot was complete and every binding committed. A node
// backend with restart survival then drops the last-good state of the previous
// node-agent run.
type Settler interface {
	Settle(context.Context) error
}

// AdoptedSlot is a slot of the state a previous node-agent run left (restart
// survival) whose kernel bindings no container of this run took over yet: it
// still enforces the previous run's policies. Policies, Generation and Digest
// come from the previous run's manifest (empty when it had none).
type AdoptedSlot struct {
	Section    string
	Slot       uint32
	Generation uint64
	Digest     string
	Policies   []PolicyRevision
	Bindings   int
	// Degraded: the settle deadline passed and the section keeps adopted
	// bindings only for current Strict plans (fail closed).
	Degraded bool
	// LinkError: a link of a previous run's pinned set no longer runs its
	// program; the adopted state cannot be confirmed.
	LinkError error
	// Unreadable: a kept pinned set of the section could not be read (its
	// policies and bindings are not known); LinkError says why. Every policy
	// of the section reports it.
	Unreadable bool
}

// SectionRestart is whether a section's enforcement survives a node-agent
// restart (its instance is pinned on the host).
type SectionRestart struct {
	Section string
	Pinned  bool
	// Err: the last pin failed (the next restart would not keep enforcing).
	Err error
}

// RestartReporter optionally reports restart survival per section (ok false:
// restart survival is off for that section).
type RestartReporter interface {
	RestartStatus() (SectionRestart, bool)
}

// SnapshotObserver is told that the controller saw a complete binding
// snapshot and committed its plans: after it, a cgroup that has no plan of a
// section has no policy of that section (restart survival drops an adopted
// binding of such a cgroup at the settle deadline).
type SnapshotObserver interface {
	SnapshotComplete()
}

// AdoptionReporter optionally reports the adopted slots, for the
// AdoptedLastGood status condition.
type AdoptionReporter interface {
	Adopted() []AdoptedSlot
}

// PodPlanReporter optionally reports the plans of the pod cgroup bindings, so
// node status counts them like container bindings. confirmed are the plans
// that the witness counters prove: the pod was bound before its containers
// started and its slot has no fault. faulted are the plans whose slot has a
// fault, so their protection cannot be confirmed. A pod bound after its
// containers started is in neither: its containers rely on their own bindings.
type PodPlanReporter interface {
	BoundPodPlans() (confirmed, faulted []Plan)
}

// RuntimeHelperReporter reports the runtime helper exemption: whether the
// host operator enabled it, the plans of the pod bindings that carry it, and
// the execs it exempted on the node (err: unknown).
type RuntimeHelperReporter interface {
	RuntimeHelperStatus() (enabled bool, plans []Plan, exempt uint64, err error)
}

// SourceResolver reads ContainerProfile execs in the selected pod's namespace.
// It must return an error for missing/incomplete profiles; empty successful results
// mean a known complete profile with no execs. Rules retain their predicates.
// The caller invokes Controller.Reconcile when referenced profile content changes.
type SourceResolver interface {
	ResolveExecs(context.Context, string, string, string) ([]api.ExecRule, error)
}

type StatusWriter interface {
	WriteStatus(context.Context, *api.SandboxPolicyNodeStatus) error
}

type policyExecKey struct{}

// WithPolicyExec tells a StatusWriter whether the policy whose report it
// writes carries exec rules (an exec section or ContainerProfile sources).
// The controller sets it on every WriteStatus; exec-only node health (the
// shared exec engine's) applies only to such policies.
func WithPolicyExec(ctx context.Context, hasExec bool) context.Context {
	return context.WithValue(ctx, policyExecKey{}, hasExec)
}

// PolicyExecFrom returns what WithPolicyExec recorded; known is false when
// the caller did not say, and a writer must then treat the policy as an exec
// policy (fail-closed).
func PolicyExecFrom(ctx context.Context) (hasExec, known bool) {
	hasExec, known = ctx.Value(policyExecKey{}).(bool)
	return hasExec, known
}

// PolicyRevision identifies one immutable policy applied to a decision.
type PolicyRevision struct {
	Policy   PolicyIdentity
	Revision string
}

// RuleMatch records a reported match, not necessarily a decisive rule.
type RuleMatch struct {
	Policy   PolicyIdentity
	Revision string
	Name     string
	Origin   string   // Legacy scalar; use Origins for presence-aware provenance.
	Origins  []string `json:"origins"`
	Action   api.Action
	Mode     api.RuleMode
}

// Verdict is independent of observer trace_exec: denied attempts are not process
// creation events. Optional fields remain absent when the backend cannot know them.
type Verdict struct {
	// PolicySet contains every applied policy; Policy/Rule below are singular
	// only when attribution is unambiguous. Matches may be partial on faults.
	PolicySet []PolicyRevision
	Matches   []RuleMatch
	// MatchesComplete is false for legacy events and operational failures.
	MatchesComplete bool
	Time            time.Time
	Policy          PolicyIdentity
	// Revision is always the aggregate Plan.Revision, independent of singular
	// attribution. Policy-specific revisions belong to PolicySet and Matches.
	Revision  string
	Rule      string
	Origin    string   // Legacy scalar; use Origins for presence-aware provenance.
	Origins   []string `json:"origins"`
	Mode      api.RuleMode
	Verdict   api.Action
	WouldDeny bool
	// Reason is "matching_rule" or "section_default" (also "operational_error"
	// for exec). section_default with a non-empty Matches means merge contract
	// rule 4 or 5 applied: no enforced rule matched, and the default deny of
	// other policies decided the outcome (no matching deny rule has its mode).
	// Matches then lists those audit rules, not the cause; Origins name the
	// deciding defaults, and Policy names the default's policy when exactly
	// one decided.
	Reason         string
	ContainerID    string
	PodUID         types.UID
	BindingPID     uint32
	MountNamespace uint64
	CgroupID       uint64
	PID            uint32
	ParentPID      uint32
	UID            *uint32
	ActorPath      string
	TargetPath     string
	Argv           []string
	FromImage      *bool
	// Pass, ExecID, TaskCookie and LoadEpoch are present only on
	// shared-engine events (additive event ABI). Pass is the evaluated bprm
	// pass (absent for a fault); one exec's passes share ExecID, and
	// (LoadEpoch, TaskCookie, ExecID) is node-unique when TaskCookie is
	// present. LoadEpoch is the nonzero per-collection-load epoch: TaskCookie
	// restarts on every load, so it is never a key without LoadEpoch.
	Pass       *uint32
	ExecID     *uint64
	TaskCookie *uint64
	LoadEpoch  *uint64
	// ExecClass (1 Audit, 2 Strict), Scope (the route scope), Uncertain and
	// FactsUnknown (the unknown-fact bitmap) are also present only on
	// shared-engine events, so uncertain verdicts stay visible downstream.
	ExecClass    *uint32
	Scope        *uint64
	Uncertain    *bool
	FactsUnknown *uint32
	// MappingHook is set only on a verdict of the executable-mapping gate:
	// "mmap_file" (a new executable mapping) or "file_mprotect" (mprotect
	// that adds PROT_EXEC). TargetPath is then the mapped file (mmap_file
	// only, information) and Reason one of mapping_not_from_image,
	// mapping_unknown, mapping_anonymous, mapping_written, mapping_other.
	MappingHook string
}

type VerdictReceiver interface {
	ReportVerdict(context.Context, Verdict) error
}

// RateReport is the runtime reporting rule for one policy on this node (see
// enforcement.FailRate): Degraded on any fail-closed refusal (Strict) or
// unevaluated judgement (Audit) in the last 60 s; NotReady above 0.1 % of the
// attempts over 5 min; Unknown when a counter is unreadable or moved
// backwards, never a zero rate.
type RateReport struct {
	Unknown            error
	Degraded, NotReady bool
	Message            string
	// Suppressed counts the denies with no verdict event (the kernel's
	// per-CPU report limit, or a full ring buffer) in the last 60 s of the
	// sections that have the policy. The counters are per section for the
	// whole node, not per policy. Enforcement is unchanged; the status shows
	// it as Degraded (VerdictsSuppressed). SuppressedNote names each section
	// with its count.
	Suppressed     uint64
	SuppressedNote string
	// SummaryOverflow is the part of Suppressed that has no summary record
	// (the section's summary map was full, or had no memory).
	SummaryOverflow uint64
	// SuppressedUnknown names the sections whose lost verdicts cannot be
	// counted: a verdict counter is unreadable (for as long as it stays so),
	// or was unreadable or created again in the last 60 s. Never read as
	// zero loss.
	SuppressedUnknown string
}

// ExecRootReport is the root anchor state of a policy's exec bindings on
// this node (IG SharedBindingStatus.RootAnchored and RootMismatches). It is a
// report, never a fault: a Strict binding fails closed on a root mismatch,
// an Audit binding reports those execs uncertain.
type ExecRootReport struct {
	// Bindings counts the policy's committed exec bindings; Unanchored those
	// whose kernel root anchor is not recorded (yet).
	Bindings, Unanchored int
	// RootMismatches counts exec passes that ran outside the binding's
	// anchored root (a chroot or another mount namespace): their path facts
	// were UNKNOWN. Root changes (seqcount) also count, and a pass is not an
	// exec: the count is evidence, not an exec count.
	RootMismatches uint64
}

// ExecRootReporter optionally reports ExecRootReport per policy (ok false:
// the policy has no committed exec binding with root state).
type ExecRootReporter interface {
	ExecRootStatus(uid types.UID) (ExecRootReport, bool)
}

// RateReporter samples the reporting counters (SampleRates, periodically)
// and applies the rule to a policy (PolicyRates; ok false when no section
// slot has it).
type RateReporter interface {
	SampleRates(now time.Time)
	PolicyRates(uid types.UID, now time.Time) (report RateReport, ok bool)
}
