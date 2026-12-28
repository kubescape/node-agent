package sandboxpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	filepolicy "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_file/policy"
	netpolicy "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_network/policy"
	"github.com/kubescape/node-agent/pkg/watcher"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
)

var PolicyGVR = api.SchemeGroupVersion.WithResource("sandboxpolicies")
var ClusterPolicyGVR = api.SchemeGroupVersion.WithResource("clustersandboxpolicies")
var ClassesGVR = api.SchemeGroupVersion.WithResource("sandboxpolicyclasses")
var NodeStatusGVR = api.SchemeGroupVersion.WithResource("sandboxpolicynodestatuses")

// Options identifies this node and the namespace for cluster-policy reports.
type Options struct {
	Node           api.NodeReference
	AgentNamespace string
	// File describes the node for the file translation.
	File FileNode
	// EnforcementUnavailable says why no section can enforce or audit on this
	// node (for example, BPF LSM is not active). It comes from a probe at startup;
	// nil means the probe passed.
	EnforcementUnavailable error
	// KernelRuntime re-reads the kernel controls that can change while the
	// agent runs (ftrace, livepatch) for a loaded section. It is called at
	// every status write; an error means no binding of that section is
	// protected. Nil: no check.
	KernelRuntime func(section string) error
	// HTTPStatus returns the http block of a policy's node status, and
	// whether it left pod names out. It is called at every status write of a
	// policy with an http section. A nil function or a nil block means this
	// node runs no gateway redirect: no http block is written.
	HTTPStatus func(policyUID types.UID) (*api.HTTPNodeStatus, bool)
	// HooksUnproven returns the BPF LSM hooks of a loaded section that its
	// hook canary does not prove to run. It is called at every status write
	// of a Ready-capable section. Nil: no report.
	HooksUnproven func(section string) HooksUnproven
	// PodPresent reports whether the pod namespace/name with this UID still
	// exists, with its labels and its namespace's labels, read from the API
	// (an error: unknown, the record is kept). It must not answer from a
	// cache: one that lags the binding snapshot can drop a refusal its policy
	// still selects, or keep one it no longer does. It bounds forkRefusals: a
	// refusal is kept only while its pod exists and its policy still selects
	// its container. The integration always sets it when it has a Kubernetes
	// client. Nil (tests, no client): no refusal is kept past its container.
	PodPresent func(ctx context.Context, namespace, name string, uid types.UID) (podLabels, namespaceLabels map[string]string, present bool, err error)
	// ExecFence coordinates the exec restart fence (nil: none).
	ExecFence ExecFence
	// ExecRestartFence: the exec restart fence is active on this node
	// (ExecRestartFence().Active); it selects StopReporting's final report.
	ExecRestartFence bool
	// ExecHoldGrace is how long a running container's exec binding is held
	// as an allow-all revision in its class after its exec section or
	// policy is removed, instead of being withdrawn (withdrawal is terminal
	// per cgroup). Re-adding an exec policy of the same class within it is an
	// in-place edit. Zero or less: no hold (the binding is withdrawn at
	// once). See holdExec.
	ExecHoldGrace time.Duration
	// Now returns the current time (nil: time.Now). Tests set it.
	Now func() time.Time
	// ExecModeSwitchMetrics receives the live exec mode switch metrics
	// (nil: not exported).
	ExecModeSwitchMetrics ExecModeSwitchMetrics
}

// HooksUnproven lists the hooks of a section not proven to run (hook ->
// why). Always: no node can prove them (no harmless trigger); they are
// named in the Ready message. Node: not proven on this node (a refused
// call, io_uring or user namespaces off); they make the policy Degraded
// (reason <Section>HooksUnproven), not NotReady: the section enforces, but
// part of it is not attested.
type HooksUnproven struct {
	Always, Node map[string]string
}

type installed struct {
	binding               Binding
	plan                  Plan
	cleanupPending        bool
	protectionUnconfirmed bool
	// ioUringHeld: an Audit binding whose tasks held io_uring rings opened
	// before it (ReplaceResult.IoUringHeld).
	ioUringHeld bool
	// execMappingsNotEnforceable: the exec section runs without the
	// executable-mapping gate (ReplaceResult.ExecMappingsNotEnforceable).
	execMappingsNotEnforceable bool
	// execKeepsAudit: the binding is unconfirmed only because its exec
	// section keeps its last-good Audit route under a refused Audit to
	// Strict plan (keepsAuditOnly), which attested. Any other cause that
	// marks the binding unconfirmed clears it. Status names the refusal
	// (ExecModeSwitchRestartRequired) only when every unconfirmed binding of
	// the policy has it.
	execKeepsAudit bool
	// execKeepsStrict: the binding is unconfirmed only because the fence
	// keeps its child Strict under a refused Audit plan (keepsStrictOnly),
	// or under this agent's Audit route until it releases a previous
	// agent's child (adoptedOnly),
	// also when another section committed (a partial commit). Status
	// excludes it from the other unconfirmed causes, so an interrupted
	// switch still reports ExecModeSwitchInterrupted (R7).
	execKeepsStrict bool
	// execTerminal: the binding is unconfirmed only because IG will never
	// publish its exec section again (ExecBindingTerminalError, terminalOnly),
	// also when another section committed and confirmed (a partial commit).
	// Status names ExecBindingTerminal only when every unconfirmed binding
	// of the policy has it.
	execTerminal bool
	// fenceWithdrawPending (a tombstone): the native withdrawal committed
	// for an explicit removal but ExecFence.Withdrawn failed; the retry must
	// complete it before the tombstone is cleared.
	fenceWithdrawPending bool
	// execWeakenPending: the exec section committed a Strict to Audit
	// switch whose fence step is pending (ExecFenceWeakenPendingError): the
	// Audit route enforces and attested, the fence child is still Strict.
	// Status keeps Ready, notes it and holds appliedGeneration back; the
	// note stays also when another section leaves the binding unconfirmed
	// (R7: a pending weaken always names its cause). execWeakenCause is
	// the fence's error, named in that note.
	execWeakenPending bool
	execWeakenCause   string
	// execSplit: the binding committed (another section moved) while its
	// exec section did not (refused, held): exec still runs execPolicies,
	// not plan's exec policies. Read through committedExec.
	execSplit    bool
	execPolicies []CompiledPolicy
	// execRoute is the incarnation of the committed exec route (0: none),
	// new whenever exec commits another exec revision (execRevision), or
	// the same one after a withdrawal; a commit of another section keeps
	// it. A class-change census is used only for the route it read
	// (censusWant).
	execRoute    uint64
	execRevision string
	// execWithdrawPending: replaceExec's fence withdrawal of the binding's
	// exec route (an empty exec plan where a route ran) failed; the next
	// replace runs it again, and the binding stays unconfirmed until then.
	execWithdrawPending bool
	// fenceOnly (a tombstone): its backend withdrawal committed cleanly,
	// with no earlier exec cleanup error left; only the fence step is
	// left, so a retry never withdraws the key again (the key may hold a
	// plan published after it).
	fenceOnly bool
}

// committedExec is the exec plan the exec section itself committed: the
// exec class and route come only from exec's own commit, never from a
// commit of the other sections.
func (i installed) committedExec() []CompiledPolicy {
	if i.execSplit {
		return i.execPolicies
	}
	return execPolicies(i.plan)
}

type Controller struct {
	mu          sync.Mutex
	client      dynamic.Interface
	backend     Backend
	resolver    SourceResolver
	writer      StatusWriter
	options     Options
	objects     map[string]*unstructured.Unstructured
	bindings    map[string]Binding
	active      map[string]installed
	withdrawals map[string]installed

	// forkRefusals: the containers whose exec binding IG refused as
	// ForkedBeforeBind, per pod, container name and policy (value: Audit).
	// A crash-looping refused container has no binding between restarts;
	// the record keeps its policy at ExecForkedBeforeBind meanwhile. It is
	// dropped when that container binds without error, its policy is gone,
	// or its pod is gone (PodPresent: a deleted pod, or a new pod of the
	// same name, which has another UID).
	forkRefusals map[forkRefusal]forkRecord
	// supersededOff holds the running containers whose tombstone skipped
	// its fence Off step for a replacement exec plan (reconcile), until
	// that plan commits, the step is done, or the container is gone.
	supersededOff map[string]Binding
	lastError     error
	bindingError  error
	configError   error
	// clusterCIDRs fills the clusterInternal class (SetClusterCIDRs).
	clusterCIDRs ClusterCIDRs
	// readClusterCIDRs, when set, reads the class (SetClusterCIDRsReader).
	readClusterCIDRs func(context.Context) (ClusterCIDRs, bool)
	// networkPlans holds the translated network section of each valid
	// policy from the last reconciliation, for status and preparation.
	networkPlans map[types.UID]*NetworkPlan
	// filePlans holds the translated file section of each valid policy.
	filePlans map[types.UID]*FilePlan
	// podLastGood is the last plan PodPlans computed for each pod (not the
	// plan a backend bound): a policy that fails keeps its version there, as
	// a container binding keeps its last-good compiled policy. PodPlans
	// replaces the map on each call, so it must be given every pod on the
	// node; a pod left out loses its entry. Only PodPlans uses it, under
	// podPlansMu (not c.mu).
	podLastGood map[types.UID]Plan
	// podOverrides holds, for each policy version in podLastGood, the
	// sections it overrides to enforce (enforceOverride), read from the
	// policy's full spec while that version was valid, not from one pod's
	// copy (podPlan strips sections per pod), so every pod's copy shares one
	// record. A last-good version kept for a policy that now fails has no
	// valid spec in the snapshot, so its GateStrict comes from here. Written
	// with podLastGood, under podPlansMu.
	podOverrides map[PolicyIdentity]map[string]bool
	// podPlansMu serializes PodPlans: its read of podLastGood, the plans
	// computed from it and its write of the next podLastGood are one step.
	// Every caller must pass every pod on the node (PodPlans replaces
	// podLastGood with the pods it was given), so its only caller is the
	// integration refresh loop; NRI handlers classify one pod with
	// ClassifyPod, never PodPlans. It is never held with c.mu, and PodPlans
	// takes no other lock, so it waits only for another PodPlans.
	podPlansMu sync.Mutex
	// configSeq counts the writes of objects, configError and clusterCIDRs.
	// It is bumped at each write, under c.mu, and each classification
	// snapshot carries the value it was built at. A bump does not imply a
	// change: SetClusterCIDRs and Refresh bump it for an equal value too.
	// It orders inputs; it is not a change detector.
	configSeq uint64
	// classify is the classification snapshot of the last reconcile
	// (publishClassifySnap). Nil until the first reconcile.
	classify atomic.Pointer[classifySnap]
	// bindingPending is a non-fatal *BindingPendingError from the last snapshot:
	// its bindings were applied, but the policies it concerns stay Ready False
	// (pendingFor).
	bindingPending error
	// failedBindings counts, per policy UID, the bindings of the last
	// reconcile that selected the policy and failed to apply it.
	failedBindings map[string]int
	// stopped: StopReporting ran; no status is written after it.
	stopped atomic.Bool
	// lastExecReports holds the last report writeStatus passed on for each
	// exec policy (by UID), for RewriteExecStatuses. Guarded by mu.
	lastExecReports map[types.UID]*api.SandboxPolicyNodeStatus
	// Refresh publishes immutable versions so watch handlers can check them
	// without waiting for reconciliation or backend operations.
	configurationVersions atomic.Pointer[map[types.UID]string]
	// listedNames holds "namespace/name" of each policy of the same listing
	// (nil when it failed); see ListedPolicies.
	listedNames atomic.Pointer[map[string]bool]
	// plansComplete: the last reconcile applied a complete binding snapshot
	// and built the full desired plan of every binding (no policy error, no
	// retiring binding, no binding over the policy limit). Restart survival
	// settles only then (PlansComplete).
	plansComplete atomic.Bool
	// fileWriteActivity maps the container ID of each binding selected by a
	// valid, not-off policy with FileWriteActivityAnnotation "true" to that
	// binding; set after each reconcile (see FileWriteActivityBinding).
	fileWriteActivity atomic.Pointer[map[string]Binding]
	// execHolds holds, by binding key, the exec binding holds (holdExec).
	// An entry is removed when its binding leaves bindings
	// (pruneExecHolds, at each reconcile) or when an exec policy of the
	// same class comes back. Guarded by mu.
	execHolds map[string]execHold
	// execSwitches: bindings with a Strict to Audit switch in progress
	// (markClassChange), pruned with the binding. Guarded by mu.
	execSwitches map[string]execSwitch
	// strictCensusReads: IG's Audit to Strict census of each binding whose
	// policy moved toward Strict, read once per reconcile (strictCensus);
	// strictEligible is built from them (refreshStrictEligibility). Both
	// are reset at each reconcile and before every other status write
	// (resetStrictEligibility). Guarded by mu.
	strictCensusReads map[string]strictCensusRead
	// strictCensusBudget bounds one round of census reads outside c.mu
	// (readWantedCensuses; 0: execSwitchBudget).
	strictCensusBudget time.Duration
	// censusCache: the last census read outside c.mu per binding, used by
	// strictCensus only for the same identity, plan revision and policy;
	// censusWanted: the reads strictCensus asked for since the last round
	// (each use asks again, so a read is never older than one round);
	// censusMissed: one of them had no usable read (a new Strict edit),
	// so Refresh reads and reconciles once more. Pruned to c.bindings at
	// each round. Guarded by mu.
	censusCache  map[string]censusCacheEntry
	censusWanted map[string]censusWant
	censusMissed map[string]bool
	// execRouteSeq numbers the exec routes (installed.execRoute). Guarded
	// by mu.
	execRouteSeq uint64
	// censusSeq orders census reads and commit refusals; censusTurn is, per
	// binding, when it last had its full turn in a round (or was first
	// wanted), so the next round starts with the one waiting longest.
	// Pruned to c.bindings at each round. Guarded by mu.
	censusSeq  uint64
	censusTurn map[string]uint64
	// switchReported: the switch results counted in the current Refresh
	// (reportSwitch; nil outside one: no suppression). Guarded by mu.
	switchReported map[string]bool
	// rollbackSpent is the rollback time of this reconcile under c.mu
	// (rollbackStrengthen), capped at rollbackCap (0: execRollbackLockCap);
	// reset with strictCensusReads.
	rollbackSpent time.Duration
	rollbackCap   time.Duration
	// strictCounted: the bindings the last refreshStrictEligibility counted
	// in the gauge (kept through resets: a configuration or discovery
	// failure reports those still live as unknown, gaugeUnknown).
	strictCounted map[string]bool
	// rollbackRetried: the pending rollbacks retried in this reconcile
	// (attemptRollback), one attempt each; reset with the deadlines.
	rollbackRetried map[string]bool
	strictEligible  map[string]strictEligibility
	// nativeIDs holds, by binding key, the native policy ID of the
	// binding's exec route (applyNativeID). Pruned with execHolds.
	nativeIDs map[string]types.UID
}

var _ watcher.Adaptor = (*Controller)(nil)

func NewController(client dynamic.Interface, backend Backend, resolver SourceResolver, writer StatusWriter, options Options) (*Controller, error) {
	if client == nil || backend == nil {
		return nil, fmt.Errorf("dynamic client and backend are required")
	}
	if options.Node.Name == "" || options.Node.UID == "" || options.AgentNamespace == "" {
		return nil, fmt.Errorf("node name/UID and agent namespace are required")
	}
	return &Controller{client: client, backend: backend, resolver: resolver, writer: writer, options: options, objects: make(map[string]*unstructured.Unstructured), bindings: make(map[string]Binding), active: make(map[string]installed), withdrawals: make(map[string]installed)}, nil
}

func (*Controller) WatchResources() []watcher.WatchResource {
	return []watcher.WatchResource{watcher.NewWatchResource(PolicyGVR, metav1.ListOptions{}), watcher.NewWatchResource(ClusterPolicyGVR, metav1.ListOptions{}), watcher.NewWatchResource(ClassesGVR, metav1.ListOptions{})}
}

// InitialSync is also the reconnect/relist recovery path. A failed list never
// commits a partial snapshot or withdraws last-good enforcement.
func (c *Controller) InitialSync(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	snapshot, err := c.loadConfiguration(ctx)
	if err != nil {
		c.configError = err
		c.configSeq++
		c.lastError = c.reconcile(ctx)
		return c.lastError
	}
	c.objects = snapshot
	c.configError = nil
	c.configSeq++
	c.lastError = c.reconcile(ctx)
	return c.lastError
}

func (c *Controller) AddHandler(ctx context.Context, obj runtime.Object) { c.change(ctx, obj, false) }
func (c *Controller) ModifyHandler(ctx context.Context, obj runtime.Object) {
	c.change(ctx, obj, false)
}
func (c *Controller) DeleteHandler(ctx context.Context, obj runtime.Object) { c.change(ctx, obj, true) }

func (c *Controller) change(ctx context.Context, obj runtime.Object, deleted bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		c.lastError = err
		return
	}
	u := &unstructured.Unstructured{Object: raw}
	switch u.GetKind() {
	case "SandboxPolicy", "ClusterSandboxPolicy", "SandboxPolicyClasses":
	default:
		return
	}
	// While a coherent configuration snapshot is unavailable, event payloads
	// cannot restore freshness or authorize any transition. Only InitialSync can.
	if c.configError != nil {
		c.lastError = c.reconcile(ctx)
		return
	}
	key := objectKey(u)
	previous := c.objects[key]
	if deleted {
		if previous == nil || previous.GetUID() != u.GetUID() {
			return
		}
		delete(c.objects, key)
	} else {
		if previous != nil && previous.GetUID() == u.GetUID() && previous.GetGeneration() > u.GetGeneration() {
			return
		}
		if previous != nil && previous.GetUID() == u.GetUID() && previous.GetGeneration() == u.GetGeneration() && digest(previous.Object["spec"]) == digest(u.Object["spec"]) {
			return
		}
		c.objects[key] = u.DeepCopy()
	}
	c.configSeq++
	c.lastError = c.reconcile(ctx)
}

// SetBindings replaces an authoritative container snapshot. Call it on container,
// pod-label or namespace-label changes; absent entries are explicitly withdrawn.
// Snapshot subscriptions and live cgroup identity verification belong to the caller
// and Backend respectively. The controller never infers a binding from selectors.
func (c *Controller) SetBindings(ctx context.Context, bindings []Binding) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	next, err := validatedBindings(bindings)
	if err != nil {
		return c.rejectBindings(ctx, err)
	}
	c.bindingError = nil
	c.bindingPending = nil
	c.bindings = next
	c.lastError = c.reconcile(ctx)
	return c.lastError
}

// ReportBindingFailure retains the last authoritative snapshot and publishes
// NotReady when discovery or Kubernetes metadata cannot produce a complete one.
// Only a subsequent successful binding snapshot (SetBindings or Refresh) clears it.
func (c *Controller) ReportBindingFailure(ctx context.Context, failure error) error {
	if failure == nil {
		return fmt.Errorf("binding failure must be non-nil")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rejectBindings(ctx, failure)
}

// Reconcile retries failed backends/status writes and refreshes source imports.
// Invoke on referenced profile updates and periodically for status heartbeats.
func (c *Controller) Reconcile(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastError = c.reconcile(ctx)
	return c.lastError
}

// SetClusterCIDRs sets the pod and service CIDRs of the clusterInternal
// class. The next reconciliation uses them. It reports whether they changed.
func (c *Controller) SetClusterCIDRs(cidrs ClusterCIDRs) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	changed := !reflect.DeepEqual(c.clusterCIDRs, cidrs)
	c.clusterCIDRs = cidrs
	c.configSeq++
	return changed
}

// SetClusterCIDRsReader sets the reader of the clusterInternal class. Refresh
// calls it after it loads a configuration in which an active policy names the
// class, and before it compiles, so the first compile of such a policy already
// has the class. read reports false when it did not read (for example, it
// limits how often it reads); the class then keeps its value. read runs under
// the reconciliation lock and must not call Controller methods.
func (c *Controller) SetClusterCIDRsReader(read func(context.Context) (ClusterCIDRs, bool)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readClusterCIDRs = read
}

// UsesClusterInternal reports whether an active policy names the
// clusterInternal class in a network rule or an except entry, so the caller
// reads the cluster CIDRs only when a policy needs them.
func (c *Controller) UsesClusterInternal() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.usesClusterInternal()
}

// usesClusterInternal is called with c.mu held.
func (c *Controller) usesClusterInternal() bool {
	names := func(t *api.NetworkTarget) bool {
		return t != nil && slices.Contains(t.DestClass, ClassClusterInternal)
	}
	for _, p := range c.slotPolicies() {
		if p.spec.Network == nil {
			continue
		}
		for _, r := range p.spec.Network.Rules {
			if names(&r.Target) {
				return true
			}
			for _, e := range r.Except {
				if names(e.Target) {
					return true
				}
			}
		}
	}
	return false
}

// PrepareScheduled passes, for every container of the given pods (scheduled to
// this node and not finished), the privilege, network and file policies it
// will get to a backend that can prepare them, then one plan per active policy with
// only that policy. So each section prepares a slot for each of its active
// policies before any pod matches it: from the first start of node-agent, and
// when a policy appears or changes. The pod plans come first, so a backend
// that cannot fit every slot keeps theirs. Before pods exist only the policies
// are known, so only a container matched by exactly one policy of a section
// finds its combination this way; a container matched by several policies of
// a section needs their combined slot, which the pod plan prepares once the
// pod is scheduled (an instance replacement). The subsets are not enumerated.
// It is a hint and changes no binding state.
func (c *Controller) PrepareScheduled(ctx context.Context, containers []Binding) error {
	c.mu.Lock()
	preparer, ok := c.backend.(SlotPreparer)
	if !ok || c.configError != nil {
		c.mu.Unlock()
		return nil
	}
	policies := c.slotPolicies()
	networkPlans, filePlans := c.networkPlans, c.filePlans
	c.mu.Unlock()
	active := map[string]bool{}
	for _, p := range policies {
		active[SectionPrivilege] = active[SectionPrivilege] || p.spec.Privilege != nil
		// A network section that did not translate loads no gadget.
		active[SectionNetwork] = active[SectionNetwork] || networkPlans[p.identity.UID] != nil
		active[SectionFile] = active[SectionFile] || filePlans[p.identity.UID] != nil
	}
	// slotPolicy returns the privilege, network and file sections of a policy,
	// and false when it has none (an untranslated network or file section
	// counts as none).
	slotPolicy := func(p desiredPolicy) (CompiledPolicy, bool) {
		compiled := CompiledPolicy{Identity: p.identity, Mode: p.spec.Mode, Privilege: p.spec.Privilege.DeepCopy(), Network: networkPlans[p.identity.UID], File: filePlans[p.identity.UID]}
		return compiled, compiled.Privilege != nil || compiled.Network != nil || compiled.File != nil
	}
	var nonEmpty []Plan
	for _, b := range containers {
		var plan Plan
		for _, p := range policies {
			if compiled, ok := slotPolicy(p); ok && p.matches(b) {
				plan.Policies = append(plan.Policies, compiled)
			}
		}
		if len(plan.Policies) > 0 {
			nonEmpty = append(nonEmpty, plan)
		}
	}
	for _, p := range policies {
		if compiled, ok := slotPolicy(p); ok {
			nonEmpty = append(nonEmpty, Plan{Policies: []CompiledPolicy{compiled}})
		}
	}
	// Outside c.mu: a preparation may start a gadget instance.
	if sections, ok := preparer.(SectionPreparer); ok {
		return sections.PrepareSections(ctx, nonEmpty, active)
	}
	return preparer.Prepare(ctx, nonEmpty)
}

// PodPlans returns the pod plan of each pod scheduled to this node (all its
// declared containers must be given). A pod plan is bound at the pod cgroup
// before the containers start, so a container is judged from its first
// command. It is built per section (privilege, network, file): a section is in the
// pod plan only when every declared container of the pod gets the same
// nonempty set of that section's policies, because a pod binding also judges
// every container of the pod. So a pod can have a network pod binding and no
// privilege one, or both. A pod with no such section has no pod plan. A
// container must also pass the checks that its own binding needs (see
// podContainerPlan), so a pod binding never applies a policy that the
// container binding refuses. As in reconcile, a policy that fails (invalid, a
// class error, does not compile) keeps its version from the pod's last plan,
// or is left out when it has none; the other policies still apply. A pod with
// too many policies gets an empty plan: keep its current pod binding, as a
// container binding keeps its plan. Only an authoritative result (containers
// with different policies, no policy of the section, a policy that needs a
// ContainerProfile) removes it. It returns false when the policies are not
// known (a configuration error, or no reconcile yet). It reads the
// classification snapshot and never takes c.mu; calls are serialized by
// podPlansMu.
func (c *Controller) PodPlans(containers []Binding) (map[types.UID]Plan, bool) {
	plans, _, ok := c.podPlansAt(containers, false)
	return plans, ok
}

// PodPlansAt is PodPlans, and also returns the configSeq of the
// classification snapshot the plans were computed from (0 when ok is
// false), to pair with an input epoch (CaptureInputs) in a sequence. A
// configSeq read separately could belong to a newer snapshot than the plans.
//
// PodPlansAt is the start gate's refresh (main's path calls PodPlans): a pod
// an earlier call listed that this call would leave out while its mark may
// still be needed (any case but the omissions mayOmit allows) is listed as
// a keep entry, so a node owner forgets a proof an earlier positively
// absent listing kept (PR #1231 CodeRabbit 4813948238, 4814491565). PodPlans keeps main's behaviour: such
// a pod is left out (D4/D5: main's paths change only with the gate).
func (c *Controller) PodPlansAt(containers []Binding) (map[types.UID]Plan, uint64, bool) {
	return c.podPlansAt(containers, true)
}

func (c *Controller) podPlansAt(containers []Binding, gated bool) (map[types.UID]Plan, uint64, bool) {
	c.podPlansMu.Lock()
	defer c.podPlansMu.Unlock()
	snap := c.classify.Load()
	if snap == nil || snap.configError != nil {
		return nil, 0, false
	}
	in := snap.pod
	policies, classes, classErrors, networkPlans, filePlans := in.policies, in.classes, in.classErrors, in.networkPlans, in.filePlans
	lastGood := c.podLastGood
	containerPlans := map[types.UID][]Plan{}
	failed := map[types.UID]bool{}
	keep := map[types.UID]bool{}
	// scans: each pod's containerScan (podContainerPlan), for the start
	// gate's omission rule (mayOmit) and Plan.Absent.
	scans := map[types.UID]containerScan{}
	// stale: policy versions that a plan of this call holds from podLastGood
	// rather than compiled from the snapshot (policyOverrides).
	stale := map[PolicyIdentity]bool{}
	for _, b := range containers {
		plan, state, scan := podContainerPlan(policies, classes, classErrors, networkPlans, filePlans, lastGood[b.PodUID].Policies, b, stale)
		prev, seen := scans[b.PodUID]
		scans[b.PodUID] = prev.join(scan, !seen)
		if state == podPlanKeep {
			keep[b.PodUID] = true
		}
		if failed[b.PodUID] {
			continue
		}
		if state != podPlanReady {
			failed[b.PodUID] = true
			delete(containerPlans, b.PodUID)
			continue
		}
		containerPlans[b.PodUID] = append(containerPlans[b.PodUID], plan)
	}
	specs := validSpecs(policies)
	pods := map[types.UID]Plan{}
	for uid, plans := range containerPlans {
		plan := podPlan(plans)
		if len(plan.Policies) > 0 {
			if !scans[uid].certain {
				plan.Absent = nil
			}
			gate, known := gateStrictSections(plan, specs, c.podOverrides, stale)
			if !known {
				// A kept version whose overrides are not recorded:
				// neither raise nor lower the pod's class on a guess.
				keep[uid] = true
				continue
			}
			plan.GateStrict = gate
			pods[uid] = plan
		}
	}
	// With the gate on, a pod that this call has no pod plan for is listed
	// as a keep entry
	// (Plan{}: no write, no unbind, no section absent), so a node owner
	// forgets a proof that an earlier positively absent listing kept,
	// unless its scan shows it may be left out (mayOmit: Unselected, or no
	// pod section and not Strict with a shape, certain). Fail-closed by
	// default: every other way out of the listing keeps it (PR #1231
	// CodeRabbit 4813948238, 4814491565). Also a pod no call listed: a
	// Synchronize proof or a re-proof covers pods the refresh never listed
	// (rev-b MEDIUM-2). For a pod with no record the entry only ends the
	// proof (bindPods binds nothing for an empty plan). Main's path
	// (PodPlans) leaves such pods out (D4/D5).
	for uid, scan := range scans {
		if _, listed := pods[uid]; gated && !listed && !scan.mayOmit() {
			keep[uid] = true
		}
	}
	next := map[types.UID]Plan{}
	for uid, plan := range pods {
		next[uid] = plan
	}
	for uid := range keep {
		pods[uid] = Plan{} // incomplete input: keep the current binding
		if plan, ok := lastGood[uid]; ok {
			next[uid] = plan
			for _, p := range plan.Policies {
				stale[p.Identity] = true
			}
		}
	}
	overrides := map[PolicyIdentity]map[string]bool{}
	for _, plan := range next {
		for _, p := range plan.Policies {
			if o, ok := policyOverrides(p, specs, c.podOverrides, stale); ok {
				overrides[p.Identity] = o
			}
		}
	}
	c.podLastGood, c.podOverrides = next, overrides
	// The caller gets copies: a plan shares its policies with podLastGood
	// and its documents with the snapshot (CodeRabbit 4805356433).
	for uid, plan := range pods {
		pods[uid] = plan.deepCopy()
	}
	return pods, snap.configSeq, true
}

// validSpecs maps each valid policy of a snapshot, at its generation, to its
// spec.
func validSpecs(policies []desiredPolicy) map[PolicyIdentity]api.PolicySpec {
	specs := map[PolicyIdentity]api.PolicySpec{}
	for _, p := range policies {
		if p.err == nil {
			specs[p.identity] = p.spec
		}
	}
	return specs
}

// policyOverrides returns the sections of p's policy version that it
// overrides to enforce (enforceOverride): from its valid spec in the
// snapshot and as recorded in known while that version was valid. false
// when neither has p's version. stale names the versions that a plan holds
// from podLastGood (nil: none).
func policyOverrides(p CompiledPolicy, specs map[PolicyIdentity]api.PolicySpec, known map[PolicyIdentity]map[string]bool, stale map[PolicyIdentity]bool) (map[string]bool, bool) {
	recorded, wasRecorded := known[p.Identity]
	spec, ok := specs[p.Identity]
	if !ok {
		return recorded, wasRecorded
	}
	if !stale[p.Identity] {
		// Every plan holds the version compiled from this spec: its
		// overrides are the spec's, and the record shrinks to them once a
		// rejected replacement is fixed.
		recorded = nil
	}
	// The record and the current spec together: at one identity (no
	// generation bump), a replacement spec that does not compile leaves the
	// recorded version in the plan, and its overrides must not be dropped
	// by the rejected spec (CodeRabbit 4803846302). While a plan holds that
	// version (stale), either content may be what a plan holds, so the union
	// never makes a section less Strict than what it enforces.
	//
	// Every section of the spec, not only the parts p kept: podPlan strips
	// a section per pod, and the record is per policy version, shared by
	// every pod's copy. gateStrictSections reads it only for a part the
	// pod's copy has.
	var out map[string]bool
	for _, sec := range sectionParts {
		if recorded[sec.name] || enforceOverride(spec, sec.name) {
			if out == nil {
				out = map[string]bool{}
			}
			out[sec.name] = true
		}
	}
	return out, true
}

// gateStrictSections returns the sections of a pod plan that are Strict for
// the start gate although no policy of the section is in enforce mode: an
// Audit policy overrides a rule or default of the section to enforce
// (enforceOverride, as classify's SectionPlan.Strict). A last-good version
// kept for a policy that now fails is classified as recorded while it was
// valid (policyOverrides), never as a guess: when a plan policy's overrides
// are not known, known is false and the caller decides nothing from the
// result. http has no section here (F2). nil when no section is named.
func gateStrictSections(plan Plan, specs map[PolicyIdentity]api.PolicySpec, recorded map[PolicyIdentity]map[string]bool, stale map[PolicyIdentity]bool) (gate map[string]bool, known bool) {
	overrides := make([]map[string]bool, len(plan.Policies))
	for i, p := range plan.Policies {
		o, ok := policyOverrides(p, specs, recorded, stale)
		if !ok {
			return nil, false
		}
		overrides[i] = o
	}
	var out map[string]bool
	for _, sec := range sectionParts {
		enforced, override := false, false
		for i, p := range plan.Policies {
			if sec.part(p) == nil {
				continue
			}
			enforced = enforced || p.Mode == api.ModeEnforce
			override = override || overrides[i][sec.name] || servesEnforce(p, sec.name)
		}
		if override && !enforced {
			if out == nil {
				out = map[string]bool{}
			}
			out[sec.name] = true
		}
	}
	return out, true
}

// servesEnforce reports whether the network or file document that p serves
// enforces anything: its mode, or a rule or default overridden to enforce.
// It reads the document, not a spec: while binding discovery fails, the
// snapshot keeps the translations of the last reconcile (podInputs) while
// the policies move on, so a same-identity replacement that drops an
// override is served with the old, still enforcing document. A section is
// never left non-Strict while its served document enforces (Copilot
// 4811715164). The privilege part is the spec's own section, which
// policyOverrides reads.
func servesEnforce(p CompiledPolicy, section string) bool {
	const enforce = string(api.RuleEnforce)
	switch section {
	case SectionNetwork:
		if n := p.Network; n != nil {
			enforces := func(e netpolicy.Section) bool {
				return e.DefaultMode == enforce || slices.ContainsFunc(e.Rules, func(r netpolicy.Rule) bool { return r.Mode == enforce })
			}
			return n.Egress.Policy.Mode == enforce || enforces(n.Egress.Policy.Egress) || enforces(n.Egress.Policy.Listen)
		}
	case SectionFile:
		if f := p.File; f != nil {
			fs := f.Doc.Policy.File
			if f.Doc.Policy.Mode == enforce || slices.ContainsFunc(fs.Rules, func(r filepolicy.Rule) bool { return r.Mode == enforce }) {
				return true
			}
			for _, d := range fs.Defaults {
				if d.Mode == enforce {
					return true
				}
			}
		}
	}
	return false
}

// podPlan keeps, from the container plans of one pod, each section whose
// policies are the same nonempty set in every container plan, and marks
// absent (Plan.Absent) each section that no container plan has a policy
// of. A section whose sets differ per container is neither.
func podPlan(plans []Plan) Plan {
	only := func(plan Plan, part func(CompiledPolicy) any) Plan {
		var out Plan
		for _, p := range plan.Policies {
			if part(p) != nil {
				out.Policies = append(out.Policies, p)
			}
		}
		return out
	}
	keep := make([]bool, len(sectionParts))
	for i, sec := range sectionParts {
		first := only(plans[0], sec.part)
		keep[i] = len(first.Policies) > 0
		for _, plan := range plans[1:] {
			keep[i] = keep[i] && samePolicies(first, only(plan, sec.part))
		}
	}
	var out Plan
	for _, sec := range sectionParts {
		if !slices.ContainsFunc(plans, func(plan Plan) bool { return len(only(plan, sec.part).Policies) > 0 }) {
			if out.Absent == nil {
				out.Absent = map[string]bool{}
			}
			out.Absent[sec.name] = true
		}
	}
	for _, p := range plans[0].Policies {
		kept := false
		for i, sec := range sectionParts {
			if !keep[i] {
				sec.strip(&p)
			}
			kept = kept || sec.part(p) != nil
		}
		if kept {
			out.Policies = append(out.Policies, p)
		}
	}
	return out
}

type podPlanState int

const (
	podPlanNone  podPlanState = iota // no pod binding (authoritative)
	podPlanReady                     // the pod plan
	podPlanKeep                      // incomplete input: keep the current binding
)

// podContainerPlan returns the privilege, network and file policies of a
// container for a pod binding, with the checks of the container's own binding
// (reconcile). A policy that fails there (invalid and possibly selecting it, a
// class error, does not compile) keeps its version in lastGood (the pod's last
// plan), or is left out. Too many policies keep the current binding
// (podPlanKeep). A policy with sources depends on the ContainerProfile, which
// only the container binding resolves: no pod binding (podPlanNone). It adds
// to stale each version it keeps from lastGood.
//
// scan says what the container's selection is, for the start gate's
// omission rule (podPlansAt). Its certain is false when an in-scope policy
// was not compiled from the snapshot (an error, a class error or a compile
// error): it is left out, or held at its last good version, so the plan
// does not show what the policy asks now (rev-b HIGH-4). Every in-scope
// policy is scanned, also after a ContainerProfile source (CodeRabbit
// #1231 4814491567); past a source the scan only reads, so the plan, the
// state and stale are as before.
func podContainerPlan(policies []desiredPolicy, classes api.PolicyClasses, classErrors map[string]error, networkPlans map[types.UID]*NetworkPlan, filePlans map[types.UID]*FilePlan, lastGood []CompiledPolicy, b Binding, stale map[PolicyIdentity]bool) (plan Plan, state podPlanState, scan containerScan) {
	scan.certain = true
	selected := 0
	keepLastGood := func(p desiredPolicy) {
		if scan.sources {
			return // past a source: read only
		}
		for _, previous := range lastGood {
			if previous.Identity.UID == p.identity.UID {
				plan.Policies = append(plan.Policies, previous)
				stale[previous.Identity] = true
				return
			}
		}
	}
	for _, p := range policies {
		if p.err != nil {
			if p.identity.Kind == "SandboxPolicy" && p.identity.Namespace != b.Namespace {
				continue
			}
			selected++
			scan.selected, scan.certain = true, false
			keepLastGood(p)
			continue
		}
		if p.spec.Mode == api.ModeOff || !p.matches(b) {
			continue
		}
		selected++
		scan.selected = true
		scan.strict = scan.strict || p.gateStrict()
		if len(p.spec.Sources) > 0 {
			// Needs the ContainerProfile, which only the container binding
			// resolves: no pod binding (podPlanNone, decided below).
			scan.sources = true
			continue
		}
		if policyClassError(p, classErrors) != nil {
			scan.certain = false
			keepLastGood(p)
			continue
		}
		if _, err := Compile(context.Background(), p.identity, p.spec, classes, b, nil); err != nil {
			scan.certain = false
			keepLastGood(p)
			continue
		}
		if scan.sources {
			continue
		}
		compiled := CompiledPolicy{Identity: p.identity, Mode: p.spec.Mode, Privilege: p.spec.Privilege.DeepCopy(), Network: networkPlans[p.identity.UID], File: filePlans[p.identity.UID]}
		// A served network or file document that still enforces makes the
		// container Strict for the gate, as gateStrictSections does (rev-b
		// LOW-8).
		scan.strict = scan.strict || servesEnforce(compiled, SectionNetwork) || servesEnforce(compiled, SectionFile)
		if compiled.Privilege != nil || compiled.Network != nil || compiled.File != nil {
			plan.Policies = append(plan.Policies, compiled)
		}
	}
	if scan.sources {
		return Plan{}, podPlanNone, scan
	}
	if selected > MaxPoliciesPerBinding {
		scan.certain = false
		return Plan{}, podPlanKeep, scan
	}
	if len(plan.Policies) == 0 {
		return Plan{}, podPlanNone, scan
	}
	scan.sections = true
	return plan, podPlanReady, scan
}

// containerScan is what podContainerPlan saw of a container's selection.
type containerScan struct {
	// certain: every in-scope policy compiled from the snapshot.
	certain bool
	// selected: a policy selects the container (or is in scope with an
	// error); strict: a selecting policy is gate-Strict; sources: one has
	// ContainerProfile sources; sections: the container has a plan.
	selected, strict, sources, sections bool
}

// join adds a container's scan to its pod's.
func (s containerScan) join(o containerScan, first bool) containerScan {
	if first {
		return o
	}
	return containerScan{certain: s.certain && o.certain, selected: s.selected || o.selected, strict: s.strict || o.strict, sources: s.sources || o.sources, sections: s.sections || o.sections}
}

// mayOmit reports whether the start gate may leave a pod an earlier call
// listed out of the listing, from its scan, when it has no pod plan now:
// only when the classification is certain and the pod is positively one of
// the cases whose mark goes (owner batches 8 and 18): Unselected, or
// Selected with no pod section and not Strict with a shape (exec only, or
// any not-Strict pod). A shape here is a source, or a container with
// sections in a pod with no pod plan (sets differ, or a container has
// none). Anything else gets a keep entry (PR #1231 CodeRabbit 4814491565:
// fail-closed by default).
func (s containerScan) mayOmit() bool {
	if !s.certain {
		return false
	}
	shaped := s.sources || s.sections
	return !s.selected || !s.strict || !shaped
}

// policyClassError returns the errors of the shared path classes that p's exec
// rules use, as reconcile does (a class that p defines itself is not shared).
func policyClassError(p desiredPolicy, classErrors map[string]error) error {
	if p.spec.Exec == nil {
		return nil
	}
	var err error
	for _, rule := range p.spec.Exec.Rules {
		for _, name := range rule.Target.PathClass {
			if p.spec.Classes != nil {
				if _, local := p.spec.Classes.PathClasses[name]; local {
					continue
				}
			}
			err = errors.Join(err, classErrors[name])
		}
	}
	return err
}

// samePolicies compares the policy objects and generations of two plans.
func samePolicies(a, b Plan) bool {
	if len(a.Policies) != len(b.Policies) {
		return false
	}
	ids := map[PolicyIdentity]int{}
	for _, p := range a.Policies {
		ids[p.Identity]++
	}
	for _, p := range b.Policies {
		if ids[p.Identity] == 0 {
			return false
		}
		ids[p.Identity]--
	}
	return true
}

// HasSlotPolicies reports whether any active policy has a privilege, a
// network or a file section (the sections with node-wide slots).
func (c *Controller) HasSlotPolicies() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.slotPolicies()) > 0
}

// slotPolicies is called with c.mu held. They are sorted by UID.
func (c *Controller) slotPolicies() []desiredPolicy {
	var policies []desiredPolicy
	for _, obj := range c.objects {
		if obj.GetKind() == "SandboxPolicyClasses" {
			continue
		}
		if p := parsePolicy(obj); p.err == nil && (p.spec.Privilege != nil || p.spec.Network != nil || p.spec.File != nil) && p.spec.Mode != api.ModeOff {
			policies = append(policies, p)
		}
	}
	// A stable order: a backend that cannot fit every slot keeps the first.
	sort.Slice(policies, func(i, j int) bool { return policies[i].identity.UID < policies[j].identity.UID })
	return policies
}

func (c *Controller) LastError() error { c.mu.Lock(); defer c.mu.Unlock(); return c.lastError }

func bindingKey(b Binding) string {
	// Match backend ownership, with PodUID fencing Kubernetes object replacement.
	// Quote strings so embedded separators cannot alias another identity.
	return fmt.Sprintf("%q/%q/%q/%d/%d/%d/%q", b.Runtime, b.ContainerID, b.CgroupPath, b.CgroupID, b.MountNamespace, b.PID, b.PodUID)
}
func objectKey(u *unstructured.Unstructured) string {
	return u.GetKind() + "/" + u.GetNamespace() + "/" + u.GetName()
}
func cloneLabels(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

type desiredPolicy struct {
	identity          PolicyIdentity
	spec              api.PolicySpec
	podSelector       labels.Selector
	namespaceSelector labels.Selector
	// identity is what the identity section cannot express
	// (expandIdentity); the section itself is moved into file and network.
	identityStatus identityReport
	err            error
}

// writeStatus writes p's report unless StopReporting ran (the agent is
// stopping: its AgentStopping report is the last one).
func (c *Controller) writeStatus(ctx context.Context, p desiredPolicy, report *api.SandboxPolicyNodeStatus) error {
	if c.stopped.Load() {
		return nil
	}
	if p.hasExec() && p.identity.UID != "" && report != nil {
		if c.lastExecReports == nil {
			c.lastExecReports = map[types.UID]*api.SandboxPolicyNodeStatus{}
		}
		c.lastExecReports[p.identity.UID] = report.DeepCopy()
	}
	return c.writer.WriteStatus(WithPolicyGate(WithPolicyExecStrict(WithPolicyExec(ctx, p.hasExec()), p.execStrict()), p.gateClass()), report)
}

// errExecStatusNotReported: an exec policy whose report this controller has
// not produced yet is rewritten as not Ready, never as Ready.
var errExecStatusNotReported = errors.New("exec restart fence retired before this policy's first report on this node")

// errExecPoliciesNotListed: the policies were not (completely) listed yet.
var errExecPoliciesNotListed = errors.New("exec policies not listed yet")

// ErrReportingStopped: StopReporting ran, so no status is written any more.
var ErrReportingStopped = errors.New("node status reporting stopped")

// RewriteExecStatuses writes the status of every current exec policy again,
// through the writer chain (whose exec-fence wrapper adds the sticky
// retirement reason): its last report, or a not-Ready report if it has none
// yet. It returns an error unless every write succeeded. It takes the
// controller lock, never the exec fence manager's.
func (c *Controller) RewriteExecStatuses(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped.Load() {
		return ErrReportingStopped
	}
	// Without a complete listing the set of exec policies is unknown: never
	// report it rewritten.
	if c.configurationVersions.Load() == nil || c.listedNames.Load() == nil {
		return errExecPoliciesNotListed
	}
	if c.configError != nil {
		return fmt.Errorf("%w: %w", errExecPoliciesNotListed, c.configError)
	}
	if c.writer == nil {
		return nil
	}
	var errs []error
	current := map[types.UID]bool{}
	for _, obj := range c.objects {
		if obj.GetKind() == "SandboxPolicyClasses" {
			continue
		}
		p := parsePolicy(obj)
		if p.identity.UID == "" || !p.hasExec() {
			continue
		}
		current[p.identity.UID] = true
		report := c.lastExecReports[p.identity.UID]
		if report == nil {
			report = c.report(p, errExecStatusNotReported)
		} else {
			report = report.DeepCopy()
			// The census behind it is not current.
			report.Status.Conditions = slices.DeleteFunc(report.Status.Conditions, func(c metav1.Condition) bool { return c.Type == ExecStrictEligible })
		}
		if err := c.writer.WriteStatus(WithPolicyGate(WithPolicyExecStrict(WithPolicyExec(ctx, true), p.execStrict()), p.gateClass()), report); err != nil {
			errs = append(errs, fmt.Errorf("write node status %s: %w", report.Name, err))
		}
	}
	for uid := range c.lastExecReports {
		if !current[uid] {
			delete(c.lastExecReports, uid)
		}
	}
	return errors.Join(errs...)
}

// AgentStoppingReason identifies the final report when the restart fence
// has been armed before product teardown, or, with the fence dormant (no
// exec restart fence), every final report.
const AgentStoppingReason = "AgentStopping"

// AgentStoppingUnconfirmedReason never asserts fencing without attestation.
const AgentStoppingUnconfirmedReason = "AgentStoppingUnconfirmed"

// agentStoppingFencedMessage is neutral about the policy's containers: the
// node's fence is armed, but it holds exec only for containers whose pod was
// in a committed census (a held pod keeps whatever its rows already held).
const agentStoppingFencedMessage = "node-agent is stopping; the node's exec restart fence is armed, and it fences only containers of a committed census"

// agentStoppingWithdrawnMessage is the final report without an active exec
// restart fence: nothing is enforced once the agent is gone.
const agentStoppingWithdrawnMessage = "node-agent is stopping; enforcement is withdrawn until it restarts"

// AgentStoppingTimeout bounds the AgentStopping writes once they start.
const AgentStoppingTimeout = 2500 * time.Millisecond

// StopReporting ends status reporting without an armed-fence attestation.
// It writes Ready False for every active policy with a section, never
// claiming the fence is armed.
// A bounded final write waits for the controller lock after reconciliation.
// With the fence dormant (Options.ExecRestartFence false) it writes
// AgentStopping (enforcement withdrawn until the agent restarts), as before
// the fence.
func (c *Controller) StopReporting(ctx context.Context) error {
	if c.options.ExecRestartFence {
		return c.stopReporting(ctx, AgentStoppingUnconfirmedReason, agentStoppingUnconfirmedMessage)
	}
	return c.stopReporting(ctx, AgentStoppingReason, agentStoppingWithdrawnMessage)
}

// StopReportingWithdrawn writes the dormant fence's AgentStopping
// (enforcement withdrawn until the agent restarts) in either mode. The active
// fence uses it when it ran its product engine without an adopted fence, and
// a dormant one when it reports a leftover graph or a gate problem. A
// non-empty note is appended to the message (an orphaned fence
// that keeps denying).
func (c *Controller) StopReportingWithdrawn(ctx context.Context, note string) error {
	message := agentStoppingWithdrawnMessage
	if note != "" {
		message += "; " + note
	}
	return c.stopReporting(ctx, AgentStoppingReason, message)
}

// StopReportingFenced retains the non-ready stop state but only reports an
// armed fence when the caller attested it before product teardown.
func (c *Controller) StopReportingFenced(ctx context.Context, fenced bool) error {
	if fenced {
		return c.stopReporting(ctx, AgentStoppingReason, agentStoppingFencedMessage)
	}
	return c.stopReporting(ctx, AgentStoppingUnconfirmedReason, agentStoppingUnconfirmedMessage)
}

const agentStoppingUnconfirmedMessage = "node-agent is stopping; active exec restart fencing is not attested"

func (c *Controller) stopReporting(ctx context.Context, reason, message string) error {
	c.stopped.Store(true)
	done := make(chan error, 1)
	go func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), AgentStoppingTimeout)
		defer cancel()
		done <- c.reportStopping(writeCtx, reason, message)
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return fmt.Errorf("agent stopping status: %w", ctx.Err())
	}
}

func (c *Controller) reportStopping(ctx context.Context, reason, message string) error {
	c.resetStrictEligibility(gaugeStop)
	if c.writer == nil {
		return nil
	}
	// Exec policies first: the section-only writes share the one deadline
	// and must not spend it before every exec policy has its stop report.
	var execPolicies, sectionPolicies []desiredPolicy
	for _, obj := range c.objects {
		if obj.GetKind() == "SandboxPolicyClasses" {
			continue
		}
		p := parsePolicy(obj)
		// Every active policy with a section, not only exec ones: an
		// uninstall removes the section pins too (identity runs as file and
		// network), and nothing attests the sections after the stop. An
		// identity section counts even when it expanded to nothing.
		sections := p.spec.Mode != api.ModeOff && (p.identityStatus.Section || p.spec.Privilege != nil || p.spec.Network != nil || p.spec.File != nil || p.spec.HTTP != nil)
		switch {
		case p.identity.UID == "":
		case p.hasExec():
			execPolicies = append(execPolicies, p)
		case sections:
			sectionPolicies = append(sectionPolicies, p)
		}
	}
	var errs []error
	for _, p := range append(execPolicies, sectionPolicies...) {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(errs, err)...)
		}
		report := c.report(p, nil)
		report.Status.Conditions[0].Status = metav1.ConditionFalse
		report.Status.Conditions[0].Reason = reason
		report.Status.Conditions[0].Message = message
		// The fence does not attest the product policy generation.
		report.Status.AppliedGeneration = 0
		if err := c.writer.WriteStatus(WithPolicyGate(WithPolicyExecStrict(WithPolicyExec(ctx, p.hasExec()), p.execStrict()), p.gateClass()), report); err != nil {
			errs = append(errs, fmt.Errorf("write node status %s: %w", report.Name, err))
		}
	}
	return errors.Join(errs...)
}

// hasExec reports whether the policy carries active exec rules: it is not
// Off and has an exec section or ContainerProfile sources (they import
// execs). A policy that failed to decode or validate counts as one
// (fail-closed).
func (p desiredPolicy) hasExec() bool {
	return p.err != nil || (p.spec.Mode != api.ModeOff && (p.spec.Exec != nil || len(p.spec.Sources) != 0))
}

func decodeSpec(u *unstructured.Unstructured, target any) error {
	data, err := json.Marshal(u.Object["spec"])
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target)
}
func parsePolicy(u *unstructured.Unstructured) desiredPolicy {
	p := desiredPolicy{identity: PolicyIdentity{Kind: u.GetKind(), Namespace: u.GetNamespace(), Name: u.GetName(), UID: u.GetUID(), Generation: u.GetGeneration()}}
	var pod metav1.LabelSelector
	if u.GetKind() == "SandboxPolicy" {
		var spec api.SandboxPolicySpec
		p.err = decodeSpec(u, &spec)
		p.spec = spec.PolicySpec
		pod = spec.Selector.PodSelector
		if p.err == nil {
			p.err = api.ValidateSandboxPolicySpec(spec)
		}
	} else {
		var spec api.ClusterSandboxPolicySpec
		p.err = decodeSpec(u, &spec)
		p.spec = spec.PolicySpec
		pod = spec.Selector.PodSelector
		if p.err == nil {
			p.err = api.ValidateClusterSandboxPolicySpec(spec)
		}
		if spec.Selector.NamespaceSelector != nil {
			selector, err := metav1.LabelSelectorAsSelector(spec.Selector.NamespaceSelector)
			p.namespaceSelector = selector
			p.err = errors.Join(p.err, err)
		}
	}
	selector, err := metav1.LabelSelectorAsSelector(&pod)
	p.podSelector = selector
	p.err = errors.Join(p.err, err)
	if err := validateShape(p.spec); err != nil {
		p.err = errors.Join(p.err, err)
	}
	if p.spec.Mode != api.ModeOff {
		spec, report, err := expandIdentity(p.spec)
		if err != nil {
			p.err = errors.Join(p.err, fmt.Errorf("identity: %w", err))
		}
		p.spec, p.identityStatus = spec, report
	}
	if p.spec.Network != nil && p.spec.Mode != api.ModeOff {
		if err := validateNetwork(*p.spec.Network); err != nil {
			p.err = errors.Join(p.err, fmt.Errorf("network: %w", err))
		}
	}
	if p.spec.File != nil && p.spec.Mode != api.ModeOff {
		if err := validateFile(*p.spec.File); err != nil {
			p.err = errors.Join(p.err, fmt.Errorf("file: %w", err))
		}
	}
	if p.identity.UID == "" {
		p.err = errors.Join(p.err, fmt.Errorf("policy UID is missing"))
	}
	return p
}

// HTTPPolicy is a valid policy as the gateway redirect needs it: who it is,
// whether it binds anything, its fail posture, and whether it has an http
// section. A policy without one binds a prepared pod for observation.
type HTTPPolicy struct {
	Identity PolicyIdentity
	// Off: spec.mode is "off".
	Off bool
	// Deny: http.onUnavailable is "deny".
	Deny bool
	// HTTP: the policy has an http section.
	HTTP   bool
	policy desiredPolicy
}

// Selects reports whether the policy selects the container b belongs to.
func (p HTTPPolicy) Selects(b Binding) bool { return p.policy.matches(b) }

// HTTPPolicies returns the policies from the last listing, with or without an
// http section. A policy that does not decode or validate is left out: it
// binds nothing. A policy without an http section has posture allow.
func (c *Controller) HTTPPolicies() []HTTPPolicy {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []HTTPPolicy
	for _, object := range c.objects {
		p := parsePolicy(object)
		if p.err != nil {
			continue
		}
		h := HTTPPolicy{Identity: p.identity, Off: p.spec.Mode == api.ModeOff, HTTP: p.spec.HTTP != nil, policy: p}
		h.Deny = h.HTTP && p.spec.HTTP.OnUnavailable == api.HTTPUnavailableDeny
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Identity.UID < out[j].Identity.UID })
	return out
}

func (p desiredPolicy) matchesPod(b Binding) bool {
	if p.identity.Kind == "SandboxPolicy" && p.identity.Namespace != b.Namespace {
		return false
	}
	if p.podSelector == nil || !p.podSelector.Matches(labels.Set(b.PodLabels)) {
		return false
	}
	if p.namespaceSelector != nil && !p.namespaceSelector.Matches(labels.Set(b.NamespaceLabels)) {
		return false
	}
	return true
}

func (p desiredPolicy) matches(b Binding) bool {
	if !p.matchesPod(b) {
		return false
	}
	for _, name := range p.spec.Containers {
		if name == b.ContainerName || name == "*" && b.Kind == "regular" {
			return true
		}
	}
	return false
}

type preparedExecBinding struct {
	selected []desiredPolicy
	old      installed
	hasOld   bool
	plan     Plan
	err      error
	// failed holds the policy UIDs that failed to compile for this binding.
	failed map[string]bool
	// held: the binding has an exec hold (holdExec); with neither flag
	// below, plan carries the hold's allow-all revision.
	held *execHold
	// holdRestore: an exec policy of the hold's class is back; plan is its
	// plan, published on the live route (the hold ends when it commits).
	holdRestore bool
	// holdWithdraw: the hold ended with an exec policy present (other
	// class, or past the deadline); plan is the held plan, and the held
	// route is withdrawn instead of replaced (withdrawHeldExec).
	holdWithdraw bool
	// execTerminal: the binding's held route was withdrawn for the
	// cgroup's life; plan has no exec, and the fence census classifies the
	// binding Off.
	execTerminal bool
	// holdRefusal is reported on the selected exec policies (holdWithdraw,
	// or execTerminal with an exec policy selected).
	holdRefusal error
	// holdFenceRetry: execTerminal with the fence step of its withdrawal
	// pending (execHold.fencePending).
	holdFenceRetry bool
	// classChange: plan carries the Strict to Audit switch intent
	// (markClassChange).
	classChange bool
	// switchUnsupported: a Strict to Audit switch of a live route that
	// this node cannot do (no capability): today's refusal applies.
	switchUnsupported bool
	// toStrict: classChange is an Audit to Strict switch (SUB-10616): IG's
	// census read eligible before the fence census.
	toStrict bool
	// strictRefused: an Audit to Strict edit of a live route that IG's
	// census read as ineligible (strictCensus) or could not read (nil):
	// no intent, the last-good Audit route is kept, and the keeps-Audit
	// refusal names the history.
	strictRefused bool
	strictCensus  *ExecStrictCensus
	// strictUnread: strictRefused for an unstamped census and nothing else
	// (ExecStrictCensus.unreadOnly): no history read, so no history
	// claimed and no restart asked for; ExecModeSwitching, retried.
	strictUnread bool
	// strictNotRead: strictUnread only because no census was read outside
	// c.mu yet (errCensusNotRead): Refresh reads it and reconciles again,
	// so this pass counts no switch result.
	strictNotRead bool
}

// prepareBinding compiles the binding's plan from policies, with the network
// and file plans of the same configuration build (networkPlans, filePlans).
func (c *Controller) prepareBinding(ctx context.Context, key string, binding Binding, policies []desiredPolicy,
	classes api.PolicyClasses, classErrors, policyErrors map[string]error, networkPlans map[types.UID]*NetworkPlan, filePlans map[types.UID]*FilePlan,
) preparedExecBinding {
	selected := make([]desiredPolicy, 0)
	for _, p := range policies {
		// Invalid revisions retain previous enforcement even when malformed selectors
		// cannot be evaluated. Only a valid off/delete/nonmatch authorizes withdrawal.
		if p.err != nil {
			if p.identity.Kind == "SandboxPolicy" && p.identity.Namespace != binding.Namespace {
				continue
			}
			selected = append(selected, p)
			continue
		}
		if p.spec.Mode != api.ModeOff && p.matches(binding) {
			selected = append(selected, p)
		}
	}
	old, hasOld := c.active[key]
	oldPolicies := make(map[string]CompiledPolicy)
	if hasOld {
		for _, compiled := range old.plan.Policies {
			oldPolicies[string(compiled.Identity.UID)] = compiled
		}
	}
	plan := Plan{}
	var candidateErr error
	failedHere := make(map[string]bool)
	if len(selected) > MaxPoliciesPerBinding {
		candidateErr = fmt.Errorf("binding exceeds %d policies", MaxPoliciesPerBinding)
	}
	for _, p := range selected {
		uid := string(p.identity.UID)
		err := p.err
		if err == nil {
			if p.spec.Exec != nil {
				for _, rule := range p.spec.Exec.Rules {
					for _, name := range rule.Target.PathClass {
						if p.spec.Classes != nil {
							if _, local := p.spec.Classes.PathClasses[name]; local {
								continue
							}
						}
						err = errors.Join(err, classErrors[name])
					}
				}
			}
		}
		if err == nil {
			compiled, compileErr := Compile(ctx, p.identity, p.spec, classes, binding, c.resolver)
			err = compileErr
			np, fp := networkPlans[p.identity.UID], filePlans[p.identity.UID]
			if err == nil && (np != nil || fp != nil) {
				compiled.Network, compiled.File, compiled.Revision = np, fp, ""
				compiled.Revision = digest(compiled)
			}
			if err == nil {
				plan.Policies = append(plan.Policies, compiled)
			}
		}
		if err != nil {
			policyErrors[uid] = errors.Join(policyErrors[uid], err)
			candidateErr = errors.Join(candidateErr, err)
			failedHere[uid] = true
			if previous, ok := oldPolicies[uid]; ok {
				plan.Policies = append(plan.Policies, previous)
			}
		}
	}
	plan.Revision = digest(plan.Policies)
	return preparedExecBinding{selected: selected, old: old, hasOld: hasOld, plan: plan, err: candidateErr, failed: failedHere}
}

func (b preparedExecBinding) noExec() bool {
	if b.held != nil || b.execTerminal {
		return false
	}
	if b.err != nil || len(b.selected) == 0 {
		return false
	}
	for _, p := range b.selected {
		if p.hasExec() {
			return false
		}
	}
	return true
}

// execScope reports whether p has exec rules that may select a present or
// future container of b's pod. An invalid policy may, in its namespace.
func (p desiredPolicy) execScope(b Binding) bool {
	if !p.hasExec() {
		return false
	}
	if p.err != nil {
		return p.identity.Kind != "SandboxPolicy" || p.identity.Namespace == b.Namespace
	}
	return p.matchesPod(b)
}

// execPlan is the plan the backend gives its exec backend for plan.
func (c *Controller) execPlan(plan Plan) Plan {
	if planner, ok := c.backend.(execPlanner); ok {
		return planner.ExecPlan(plan)
	}
	return plan
}

// fenceCandidate classifies execPlan, the exact plan the exec backend
// receives for the binding (see execPlan).
func fenceCandidate(binding Binding, plan preparedExecBinding, execPlan Plan, policies []desiredPolicy) ExecFenceCandidate {
	candidate := ExecFenceCandidate{Binding: binding, Plan: execPlan, Known: plan.err == nil, NoExec: plan.noExec()}
	for _, p := range policies {
		if !p.execScope(binding) {
			continue
		}
		if p.err != nil {
			candidate.Scope, candidate.MayStrict = true, true
			continue
		}
		candidate.Scope = true
		if p.spec.Mode != api.ModeAudit || len(p.spec.Sources) != 0 {
			candidate.MayStrict = true
		}
		if p.spec.Exec != nil {
			for _, rule := range p.spec.Exec.Rules {
				if rule.Mode == api.RuleEnforce {
					candidate.MayStrict = true
				}
			}
		}
	}
	return candidate
}

func (c *Controller) reconcile(ctx context.Context) error {
	defer c.publishFileWriteActivity()
	// Every path publishes the classification snapshot, the configError
	// and bindingError early returns included (v5.1 addendum item 1).
	var built *configBuild
	defer func() { c.publishClassifySnap(built) }()
	c.plansComplete.Store(false)
	c.resetStrictEligibility(gaugeKeep)
	if c.configError != nil {
		return c.reportConfigFailure(ctx)
	}
	if c.bindingError != nil {
		return c.reportBindingFailure(ctx, errors.Join(c.bindingError, c.withdrawDisabled(ctx)))
	}
	b := buildConfig(c.objects, c.clusterCIDRs, c.options.File)
	built = &b
	now := c.now()
	c.pruneExecHolds()
	failures, policies, classes, classErrors, policyErrors := b.failures, b.policies, b.classes, b.classErrors, b.policyErrors
	networkPlans, filePlans := b.networkPlans, b.filePlans
	failedBindings := make(map[string]int)
	c.networkPlans, c.filePlans = networkPlans, filePlans

	// Stage the complete discoverable pod census before any product
	// mutation. Compile once under the controller's input/reconcile lock.
	var prepared map[string]preparedExecBinding
	var fenceCandidates []ExecFenceCandidate
	// census: the exec fence census was not committed. Only exec is gated on
	// it: exec keeps its last-good plan and fence, and no exec policy is
	// reported protected, while the other sections still reconcile.
	var census error
	// held: the census of these pods was not committed. Their exec is held
	// as above; every other pod's census committed.
	held := map[types.UID]error{}
	if c.options.ExecFence != nil {
		// Every pending rollback first, before any census of the refresh.
		c.retryPendingRollbacks(ctx)
		prepared = make(map[string]preparedExecBinding, len(c.bindings))
		fenceCandidates = make([]ExecFenceCandidate, 0, len(c.bindings))
		for key, binding := range c.bindings {
			b := c.markClassChange(ctx, key, c.applyNativeID(key, c.holdExec(ctx, key, c.prepareBinding(ctx, key, binding, policies, classes, classErrors, policyErrors, networkPlans, filePlans), now)))
			prepared[key] = b
			candidate := holdCandidate(fenceCandidate(binding, b, c.execPlan(b.plan), policies), b)
			sw := c.execSwitches[key]
			candidate.ExecWithdrawn = sw.released && sw.rollbackEnded
			fenceCandidates = append(fenceCandidates, candidate)
		}
		podHolds, err := c.options.ExecFence.Prepare(ctx, fenceCandidates)
		if err != nil {
			census = fmt.Errorf("exec fence census not committed: %w", err)
			failures = append(failures, census)
			for _, p := range policies {
				if uid := string(p.identity.UID); uid != "" && p.hasExec() {
					policyErrors[uid] = errors.Join(policyErrors[uid], census)
				}
			}
		} else {
			for pod, why := range podHolds {
				if why == nil {
					why = errors.New("no reason given")
				}
				held[pod] = &execFencePodHold{fmt.Errorf("exec fence census of pod %s not committed: %w", pod, why)}
			}
			// A hold is a failure where exec may be enforced: a pod in an
			// exec policy's scope or with an owned binding. A static pod
			// that no exec policy selects is held silently.
			matters := map[types.UID]bool{}
			for _, old := range c.active {
				matters[old.binding.PodUID] = true
			}
			for _, candidate := range fenceCandidates {
				matters[candidate.Binding.PodUID] = matters[candidate.Binding.PodUID] || candidate.Scope
			}
			for pod, hold := range held {
				if matters[pod] {
					failures = append(failures, hold)
				}
			}
			// No exec policy that may select a held pod is reported Ready.
			reported := map[string]bool{}
			for _, candidate := range fenceCandidates {
				hold := held[candidate.Binding.PodUID]
				if hold == nil {
					continue
				}
				for _, p := range policies {
					uid := string(p.identity.UID)
					seen := uid + "\x00" + string(candidate.Binding.PodUID)
					if uid != "" && !reported[seen] && p.execScope(candidate.Binding) {
						reported[seen] = true
						policyErrors[uid] = errors.Join(policyErrors[uid], hold)
					}
				}
			}
		}
	}

	// Finish committed removals before admitting a new plan for the same identity.
	// Tombstones are cleanup ownership only, never evidence of active protection.
	for key, old := range c.withdrawals {
		superseded := false
		if p, live := prepared[key]; live && old.fenceWithdrawPending && p.err == nil && !p.noExec() && c.execPlan(p.plan).Revision != "" {
			// The census classifies the live container for an exec plan
			// again (a replacement policy), never Off: this retry skips the
			// old Off step (Withdrawn would refuse it), and the
			// replacement's own fence handover decides the child once the
			// tombstone clears. A candidate with only an error (an invalid
			// policy, a profile read error) has no replacement plan: the
			// step stays.
			// Until the replacement commits, supersededOff keeps the step:
			// a census or backend failure can keep it from committing,
			// and it can go away before it does.
			superseded = true
			old.fenceWithdrawPending, old.execWithdrawPending = false, false
			if c.supersededOff == nil {
				c.supersededOff = map[string]Binding{}
			}
			c.supersededOff[key] = c.bindings[key]
		}
		err := c.withdraw(ctx, old)
		if t, kept := c.withdrawals[key]; kept && superseded {
			// The tombstone stays (a cleanup error): so does its Off step,
			// in case the replacement goes away before it publishes.
			t.fenceWithdrawPending = true
			c.withdrawals[key] = t
		}
		if err != nil {
			failures = append(failures, err)
			for _, p := range old.plan.Policies {
				policyErrors[string(p.Identity.UID)] = errors.Join(policyErrors[string(p.Identity.UID)], err)
			}
		}
	}
	for key, old := range c.active {
		if _, ok := c.bindings[key]; !ok {
			if err := c.withdraw(ctx, old); err != nil {
				failures = append(failures, err)
				for _, p := range old.plan.Policies {
					policyErrors[string(p.Identity.UID)] = err
				}
			} else {
				delete(c.active, key)
			}
		}
	}
	complete := true
	touched := map[forkRefusal]bool{}
	for key, binding := range c.bindings {
		if c.bindingRetiring(key, binding) {
			complete = false
			for _, p := range policies {
				if p.err == nil && p.spec.Mode != api.ModeOff && p.matches(binding) {
					policyErrors[string(p.identity.UID)] = errors.Join(policyErrors[string(p.identity.UID)], &withdrawalCleanupError{fmt.Errorf("previous binding ownership must retire before installing policy")})
					failedBindings[string(p.identity.UID)]++
				}
			}
			continue
		}
		current, found := prepared[key]
		if !found {
			current = c.markClassChange(ctx, key, c.applyNativeID(key, c.holdExec(ctx, key, c.prepareBinding(ctx, key, binding, policies, classes, classErrors, policyErrors, networkPlans, filePlans), now)))
		}
		selected, old, hasOld, plan, candidateErr, failedHere := current.selected, current.old, current.hasOld, current.plan, current.err, current.failed
		census := census
		if census == nil {
			census = held[binding.PodUID]
		}
		if candidateErr != nil {
			failures = append(failures, candidateErr)
			complete = false
		}
		var backendErr error
		if current.holdRefusal != nil {
			// The policy's exec is not applied to this container until it
			// restarts (its held route is withdrawn or being withdrawn).
			current.holdRefusal = c.execSwitches[key].holdRefusal(current.holdRefusal)
			failures = append(failures, current.holdRefusal)
			for _, p := range selected {
				if p.hasExec() {
					uid := string(p.identity.UID)
					policyErrors[uid] = errors.Join(policyErrors[uid], current.holdRefusal)
					failedHere[uid] = true
				}
			}
		}
		var heldFenceErr error
		if current.holdFenceRetry {
			heldFenceErr = c.retryHeldFence(ctx, key, binding)
		}
		var execOut ExecSectionResult
		switchReported := false // execSwitchOutcome stated the switch
		if current.holdWithdraw {
			// Never publish the incoming policy over the held route:
			// withdraw it first (a held pod census is retried at the next
			// reconcile).
			if census != nil {
				backendErr = census
			} else {
				backendErr = c.withdrawHeldExec(ctx, key, old)
			}
		} else if len(selected) > MaxPoliciesPerBinding {
			backendErr = candidateErr
			if hasOld {
				backendErr = errors.Join(backendErr, c.attest(ctx, old))
			}
		} else if !hasOld && binding.PreExisting && errors.Is(candidateErr, ErrSourcesNotReady) {
			// Storage not ready yet in this process: no plan of this process
			// to replace, so keep what the backend holds (a previous run's
			// pins with the sourced policy) rather than install a plan
			// without it. Only a PreExisting container can hold such pins;
			// a later one gets its partial plan below. Every selected
			// policy is failed on this binding (none is enforced by this
			// process here); a refresh once storage is ready installs the
			// full plan.
			backendErr = candidateErr
		} else if len(plan.Policies) > 0 {
			// Same-plan Replace is an attestation/cleanup retry, not a gadget restart.
			// Never infer current protection merely from a prior successful revision.
			if c.options.ExecFence != nil && census == nil && current.noExec() {
				// A binding with no exec policy (http only, for example) gets
				// no exec route and no exec fence: SectionBackend gives exec
				// an empty plan. If a managed route is left, first commit its
				// removal, then replace the binding's other sections.
				backendErr = c.withdrawManagedFence(ctx, binding, old, hasOld)
			}
			if backendErr == nil {
				backendErr = c.replaceExec(ctx, binding, plan, census, &execOut)
				backendErr = c.execSwitchOutcome(ctx, key, current, execOut, backendErr)
				switchReported = true
			}
		} else if hasOld && census != nil && !(errors.As(census, new(*execFencePodHold)) && c.options.ExecFence.NativeOnly(ctx, old.binding)) {
			backendErr = c.withdrawHoldingExec(ctx, old, census)
		} else if hasOld && census != nil {
			// A route published while its pod was held has no fence child of
			// this agent: it is withdrawn as without the fence, never Off.
			backendErr = c.withdraw(ctx, old)
		} else if hasOld {
			backendErr = c.withdrawWithIntent(ctx, old, candidateErr == nil && len(selected) == 0)
		} else if c.options.ExecFence != nil && census == nil && candidateErr == nil && len(selected) == 0 && !current.execTerminal {
			// A terminal held binding's fence step is retried by its hold
			// (retryHeldFence), not withdrawn again here.
			if _, pending := c.withdrawals[key]; !pending {
				backendErr = c.withdrawManagedFence(ctx, binding, old, false)
			}
		}
		backendErr = errors.Join(backendErr, heldFenceErr)
		if state := c.execSwitches[key].unreportedState(); !switchReported && state != nil {
			// A branch that never reaches execSwitchOutcome (a held
			// withdrawal, the policy cap, a fence withdrawal error, no
			// plan) still states a pending rollback (the fence keeps the
			// child Strict, maybe denying every exec) or a switch that
			// ended unknown.
			backendErr = switchState(backendErr, state)
		}
		// The policies that failed before the backend (prepare, a held
		// route): this pass says nothing about their refusal records.
		notBound := maps.Clone(failedHere)
		if backendErr != nil {
			failures = append(failures, backendErr)
			kept := keptAuditPolicies(old, hasOld, plan, backendErr)
			for _, p := range selected {
				uid := string(p.identity.UID)
				if kept[p.identity] {
					continue // still enforced as written by the kept Audit route
				}
				policyErrors[uid] = errors.Join(policyErrors[uid], backendErr)
				failedHere[uid] = true
			}
			for _, p := range old.plan.Policies {
				uid := string(p.Identity.UID)
				if failedHere[uid] || kept[p.Identity] {
					continue // selected: already joined above
				}
				policyErrors[uid] = errors.Join(policyErrors[uid], backendErr)
			}
		}
		c.noteForkRefusals(binding, selected, backendErr, notBound, touched)
		for uid := range failedHere {
			failedBindings[uid]++
		}
		if current.held != nil && !current.holdWithdraw {
			c.holdCommitted(key, current, execOut)
		}
	}
	// A pending exec cleanup of a WithdrawExec whose binding no caller
	// replaces or withdraws again (an exec-only held withdrawal, a route
	// with no plan left) has no other retry. After the binding calls, so
	// a cleanup one of them finished is not reported as pending.
	// A binding whose exec is held (the census, node-wide or of its pod,
	// was not committed) gets no exec change from the sweep either.
	if sections, ok := c.backend.(execSections); ok {
		heldExec := func(b Binding) bool { return census != nil || held[b.PodUID] != nil }
		if err := sections.RetryExecCleanups(ctx, heldExec); err != nil {
			failures = append(failures, err)
		}
	}
	c.failedBindings = failedBindings
	c.plansComplete.Store(complete)
	for key := range c.supersededOff {
		// Gone: no fence row to set Off (as withdrawSealed). Committed: the
		// replacement's handover decided the child.
		old, owned := c.active[key]
		if _, bound := c.bindings[key]; !bound || owned && !old.protectionUnconfirmed && len(old.committedExec()) != 0 {
			delete(c.supersededOff, key)
		}
	}
	if c.options.ExecFence != nil && census == nil && c.bindingPending == nil {
		remaining := make(map[types.UID]bool)
		for key, binding := range c.active {
			b := prepared[key]
			if !b.noExec() || binding.plan.Revision != b.plan.Revision || binding.protectionUnconfirmed {
				remaining[binding.binding.PodUID] = true
			}
		}
		for _, binding := range c.withdrawals {
			remaining[binding.binding.PodUID] = true
		}
		for _, binding := range c.supersededOff {
			remaining[binding.PodUID] = true
		}
		for key, h := range c.execHolds {
			// A held route withdrawn without its fence step done: the
			// pod is not deactivated before its child is Off.
			if h.fencePending {
				remaining[c.bindings[key].PodUID] = true
			}
		}
		for _, candidate := range fenceCandidates {
			if !candidate.Scope && candidate.Known && !remaining[candidate.Binding.PodUID] && held[candidate.Binding.PodUID] == nil {
				if err := c.options.ExecFence.Deactivate(ctx, candidate.Binding); err != nil {
					failures = append(failures, err)
				}
			}
		}
	}

	c.keptForkRefusals(ctx, policies, touched, policyErrors)
	c.refreshStrictEligibility()
	if c.writer != nil {
		for _, p := range policies {
			if p.identity.UID == "" {
				continue
			}
			failure, pending := policyErrors[string(p.identity.UID)], c.pendingFor(p)
			if failure == nil {
				// Unjoined, so report can tell pending-only from other failures.
				failure = pending
			} else if pending != nil {
				failure = errors.Join(failure, pending)
			}
			report := c.report(p, failure)
			if err := c.writeStatus(ctx, p, report); err != nil {
				failures = append(failures, fmt.Errorf("write node status %s: %w", report.Name, err))
			}
		}
	}
	return errors.Join(append(failures, c.bindingPending)...)
}

// pendingFor is the part of bindingPending that p reports: pending and kept
// containers concern every policy on the node, a container missing from
// runtime discovery only the policies that select it.
func (c *Controller) pendingFor(p desiredPolicy) error {
	var pending *BindingPendingError
	if !errors.As(c.bindingPending, &pending) || len(pending.Missing) == 0 {
		return c.bindingPending
	}
	own := *pending
	own.Missing = nil
	if p.err == nil && p.spec.Mode != api.ModeOff {
		for _, m := range pending.Missing {
			if p.matches(m) {
				own.Missing = append(own.Missing, m)
			}
		}
	}
	if own.Containers == 0 && own.Kept == 0 && len(own.Missing) == 0 {
		return nil
	}
	return replacePending(c.bindingPending, pending, &own)
}

// configBuild is what a reconcile derives from the configuration objects and
// the cluster CIDRs alone: the parsed policies (with their translation
// errors), the classes and the network and file plans, and the class and
// translation failures.
type configBuild struct {
	failures     []error
	policies     []desiredPolicy
	classes      api.PolicyClasses
	classErrors  map[string]error
	policyErrors map[string]error
	networkPlans map[types.UID]*NetworkPlan
	filePlans    map[types.UID]*FilePlan
}

// buildConfig derives a configBuild. It reads its arguments only.
func buildConfig(objects map[string]*unstructured.Unstructured, cidrs ClusterCIDRs, fileNode FileNode) configBuild {
	var failures []error
	policies := make([]desiredPolicy, 0)
	classes := api.PolicyClasses{PathClasses: make(map[string][]string)}
	dest := DestClasses{Shared: map[string][]string{}, Ambiguous: map[string]bool{}, Cluster: cidrs}
	destOwners := make(map[string]string)
	classErrors := make(map[string]error)
	// Reject an ambiguous multi-object class namespace rather than choose
	// one definition nondeterministically. Local policy additions are merged.
	classNames := make(map[string]string)
	keys := make([]string, 0, len(objects))
	for key := range objects {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		obj := objects[key]
		if obj.GetKind() != "SandboxPolicyClasses" {
			policies = append(policies, parsePolicy(obj))
			continue
		}
		var spec api.PolicyClasses
		if err := decodeSpec(obj, &spec); err != nil {
			failures = append(failures, fmt.Errorf("classes %s: %w", obj.GetName(), err))
			for name := range spec.PathClasses {
				classErrors[name] = errors.Join(classErrors[name], err)
			}
			continue
		}
		classValidationErr := api.ValidatePolicyClasses(spec)
		if err := classValidationErr; err != nil {
			failures = append(failures, fmt.Errorf("classes %s: %w", obj.GetName(), err))
			// The pinned API validator attributes this exact error only to an
			// empty name. Any other/unknown object-level failure remains atomic.
			if err.Error() == "class names must not be empty" {
				_, badPath := spec.PathClasses[""]
				_, badDest := spec.DestClasses[""]
				if badPath || badDest {
					classErrors[""] = errors.Join(classErrors[""], err)
					delete(spec.PathClasses, "")
					delete(spec.DestClasses, "")
					classValidationErr = api.ValidatePolicyClasses(spec)
				}
			}
			if classValidationErr != nil {
				for name := range spec.PathClasses {
					classErrors[name] = errors.Join(classErrors[name], err)
				}
				continue
			}
		}
		for name, paths := range spec.PathClasses {
			if owner, exists := classNames[name]; exists {
				classErrors[name] = errors.Join(classErrors[name], fmt.Errorf("path class %q occurs in %s and %s", name, owner, obj.GetName()))
				delete(classes.PathClasses, name)
				continue
			}
			classNames[name] = obj.GetName()
			classes.PathClasses[name] = paths
		}
		for name, entries := range spec.DestClasses {
			if _, exists := destOwners[name]; exists {
				dest.Ambiguous[name] = true
			}
			destOwners[name] = obj.GetName()
			dest.Shared[name] = entries
		}
	}
	policyErrors := make(map[string]error)
	networkPlans := make(map[types.UID]*NetworkPlan)
	filePlans := make(map[types.UID]*FilePlan)
	for i := range policies {
		p := &policies[i]
		if p.err == nil && p.spec.Network != nil && p.spec.Mode != api.ModeOff {
			networkPlans[p.identity.UID], p.err = TranslateNetwork(p.spec, dest)
		}
		if p.err == nil && p.spec.File != nil && p.spec.Mode != api.ModeOff {
			filePlans[p.identity.UID], p.err = TranslateFile(p.spec, classes.PathClasses, fileNode,
				IdentityFileRules{OtherProcess: p.identityStatus.OtherProcess, Provisioned: p.identityStatus.Provisioned})
		}
		if p.err != nil {
			policyErrors[string(p.identity.UID)] = p.err
			failures = append(failures, p.err)
		}
	}
	return configBuild{failures: failures, policies: policies, classes: classes, classErrors: classErrors, policyErrors: policyErrors, networkPlans: networkPlans, filePlans: filePlans}
}

// A transient incomplete runtime snapshot is not authorization to remove working
// bindings. Retain the complete previous snapshot and publish the failed barrier.
func (c *Controller) rejectBindings(ctx context.Context, failure error) error {
	c.bindingError = failure
	c.lastError = c.reconcile(ctx)
	return c.lastError
}

func (c *Controller) reportBindingFailure(ctx context.Context, failure error) error {
	c.resetStrictEligibility(gaugeUnknown)
	// No binding was applied from this snapshot: there is no count to report.
	c.failedBindings = nil
	var statusErrors []error
	for _, obj := range c.objects {
		if obj.GetKind() == "SandboxPolicyClasses" {
			continue
		}
		p := parsePolicy(obj)
		if c.writer != nil && p.identity.UID != "" {
			statusErrors = append(statusErrors, c.writeStatus(ctx, p, c.report(p, failure)))
		}
	}
	return errors.Join(append([]error{failure}, statusErrors...)...)
}

// A changed physical identity must not acquire a cgroup until its previous
// owner (including committed-removal cleanup) has completely retired.
func (c *Controller) bindingRetiring(key string, binding Binding) bool {
	for oldKey, old := range c.active {
		if oldKey != key && old.binding.CgroupID == binding.CgroupID {
			return true
		}
	}
	for _, old := range c.withdrawals {
		if old.binding.CgroupID == binding.CgroupID {
			return true
		}
	}
	return false
}

// Snapshot failures permit health observation, never implicit pending publication.
func (c *Controller) attest(ctx context.Context, old installed) error {
	var err error
	if backend, ok := c.backend.(ProtectionAttester); ok {
		err = backend.Attest(ctx, old.binding, old.plan.Revision)
	} else {
		err = fmt.Errorf("backend does not support read-only protection attestation")
	}
	attestErr := err
	if old.execWithdrawPending {
		// The backend no longer knows the route: only the controller does.
		// It is not refenced for that: the withdrawal takes the route away.
		err = errors.Join(err, errExecWithdrawPending)
	}
	old.protectionUnconfirmed = err != nil
	old.execKeepsAudit, old.execKeepsStrict, old.execTerminal = false, false, false
	c.active[bindingKey(old.binding)] = old
	if err != nil {
		if attestErr != nil && c.options.ExecFence != nil {
			// This is an explicit coordinator action after a read-only
			// backend attestation, not a mutation hidden in that API.
			if refErr := c.options.ExecFence.Refence(ctx, old.binding); refErr != nil {
				err = errors.Join(err, &execRefenceError{refErr})
			}
		}
		return &protectionError{err}
	}
	return nil
}

// replace publishes plan. census (not nil: the exec fence census was not
// committed) holds exec on its last-good plan while the other sections move;
// a backend without sections then publishes nothing. A fence refusal of the
// new exec plan (BeforeReplace) holds exec the same way. The fence is keyed
// on the exec plan the backend gives its exec backend; a binding whose exec
// plan is empty publishes no exec route, so the fence has nothing to hand
// over.
func (c *Controller) replace(ctx context.Context, binding Binding, plan Plan, census error) error {
	return c.replaceExec(ctx, binding, plan, census, nil)
}

// replaceExec is replace; out (when not nil) receives the exec section's own
// outcome (zero: nothing was published, for example a fence refusal).
func (c *Controller) replaceExec(ctx context.Context, binding Binding, plan Plan, census error, out *ExecSectionResult) error {
	key := bindingKey(binding)
	sections, hasSections := c.backend.(execSections)
	var result ReplaceResult
	var exec ExecSectionResult
	if out != nil {
		defer func() { *out = exec }()
	}
	var err error
	var execRevision string
	// A census that was not committed (node-wide or this pod's: a full
	// fence_cgroups map or child cap, a held container) leaves a new pod
	// unmarked, so its exec is allowed during the next outage: a held exec
	// section is then unconfirmed, never just not ready.
	censusHeld := census != nil
	// A plan whose exec plan is empty on a binding whose exec route this
	// agent runs (an invalid policy keeping a last-good plan without exec,
	// or withdrawDisabled's retained plan) withdraws that route through the
	// fence's withdrawal steps first, as for a noExec binding. A refusal
	// holds only exec: the other sections still move.
	// A failure keeps the binding unconfirmed and is retried at the next
	// replace (execWithdrawPending): the route may already be gone from the
	// exec section, which then no longer reports it (OwnsExec).
	var withdrawErr error
	// Kept until the gate withdraws cleanly or an exec plan commits (its
	// fence handover replaces the withdrawal): a held or failed exec plan
	// leaves it pending.
	withdrawPending := c.active[key].execWithdrawPending
	if hasSections && c.options.ExecFence != nil && census == nil && c.execPlan(plan).Revision == "" && (sections.OwnsExec(binding) || withdrawPending) {
		retry := withdrawPending
		old, hasOld := c.active[key]
		withdrawErr = c.withdrawManagedFence(ctx, binding, old, hasOld)
		if withdrawErr == nil && retry {
			// The fence may need no step any more (its child went Off with
			// the first attempt): the exec cleanup is retried here, so the
			// flag clears only after a clean withdrawal.
			r, wErr := sections.WithdrawExec(ctx, binding)
			if !r.Committed || r.ProtectionUnconfirmed || wErr != nil {
				withdrawErr = errors.Join(wErr, errors.New("exec withdrawal of the binding's exec route not confirmed"))
			}
		}
		withdrawPending = withdrawErr != nil
		if withdrawPending {
			census = withdrawErr
		}
	}
	// A hold of this pod's census (not a node-wide refusal) does not keep a
	// native-only binding from its product route: the fence says its native
	// custody names no fence child of this agent process (no route yet, or
	// one published while held), so it was never handed over. Its route is
	// published as without the fence and enforces while this agent runs.
	// Only the fence part is skipped: no BeforeReplace, no handover. The
	// restart protection stays unconfirmed. A route whose custody names a
	// child of this agent process stays held as above: updating it would
	// refence that child. The fence decides, not controller memory, so a
	// route handed over without a committed binding is never native-only.
	// weakenPending: the exec section committed a Strict to Audit switch
	// whose fence weaken step failed (ExecFenceWeakenPendingError).
	weakenPending, weakenCause := false, ""
	var podHold *execFencePodHold
	nativeOnly := false
	if errors.As(census, &podHold) {
		nativeOnly = c.options.ExecFence.NativeOnly(ctx, binding)
	}
	if nativeOnly {
		census = nil
	}
	if census == nil && c.options.ExecFence != nil && !nativeOnly {
		execRevision = c.execPlan(plan).Revision
	}
	if execRevision != "" {
		if refusal := c.options.ExecFence.BeforeReplace(ctx, binding, execRevision); refusal != nil {
			old, owned := c.active[key]
			if hasSections {
				// A held partial commit is owned without an exec route.
				owned = sections.OwnsExec(binding)
			}
			// Owning an exec route is not enough: the fence must attest that
			// its Strict child is bound to this agent's live route (a failed
			// Audit to Strict publication can leave an owned Audit route and
			// a refenced Strict child that denies every exec: only when the
			// fence did not know the route's class or the outcome of its
			// last Audit publication; a known Audit route keeps Audit).
			if !owned {
				// No committed exec route of this agent (a first
				// publication that is pending or that IG refused): there
				// is no last-good Audit route to keep.
				disownKeepsAudit(refusal)
			}
			var bound *ExecFenceKeepsStrictError
			attested := errors.As(refusal, &bound)
			// While the route may be Audit (a switch committed before its
			// weaken, an unknown outcome) a bound Strict child is no
			// confirmed Strict route, nor a deny-all: unknown (R4).
			mayAudit := c.execSwitches[key].mayBeAudit()
			owned = owned && attested && bound.Bound && !bound.Unknown && !mayAudit
			if errors.Is(refusal, ErrExecFenceKeepsStrict) {
				refusal = &keepsStrictError{owned: owned, unknown: attested && (bound.Unknown || mayAudit), err: refusal}
			}
			if !hasSections {
				// Refusing new publication does not revoke a healthy last-good
				// handoff. If it is unhealthy, attest explicitly refences it.
				if _, owned := c.active[key]; owned {
					attestErr := c.attest(ctx, old)
					if attestErr != nil {
						var refenceFailed *execRefenceError
						disownKeepsStrict(refusal, !errors.As(attestErr, &refenceFailed))
						disownKeepsAudit(refusal)
					}
					return errors.Join(refusal, attestErr)
				}
				return refusal
			}
			// Only exec is held: the other sections still move.
			census, execRevision = refusal, ""
		}
	}
	if census != nil {
		if !hasSections {
			// Exec is held: the backend is not called (the switch outcome
			// reads it: nothing published or strengthened).
			exec.Held = true
			if old, found := c.active[key]; found {
				old.protectionUnconfirmed = true
				old.execKeepsAudit, old.execKeepsStrict, old.execTerminal = false, false, false
				c.active[key] = old
			}
			return &protectionError{errors.Join(census, errProtectionUnconfirmed)}
		}
		// exec.Published: SectionBackend times its exec call only.
		result, exec, err = sections.ReplaceExec(ctx, binding, plan, census)
		if exec.Held && censusHeld {
			result.ProtectionUnconfirmed = true
		}
		if exec.Held {
			// A held exec route that still attests keeps its handover:
			// refencing it would deny every exec of a healthy Strict child.
			if attestErr := sections.AttestExec(ctx, binding); attestErr != nil {
				refErr := c.options.ExecFence.Refence(ctx, binding)
				if refErr != nil {
					// Neither the route nor the fence is established: the
					// protection is unconfirmed, not deny-all.
					err = errors.Join(err, &protectionError{errors.Join(attestErr, &execRefenceError{refErr}, errProtectionUnconfirmed)})
				} else {
					err = errors.Join(err, attestErr)
				}
				disownKeepsStrict(census, refErr == nil)
				disownKeepsAudit(census)
			}
		}
	} else {
		ownsExec := false
		if hasSections {
			ownsExec = sections.OwnsExec(binding)
			// The exec section's own outcome, also without the fence: the
			// hold (holdCommitted) reads it, and another section's failure
			// must not hide a committed exec section.
			result, exec, err = sections.ReplaceExec(ctx, binding, plan, nil)
		} else {
			_, ownsExec = c.active[key]
			published := c.now()
			result, err = c.backend.Replace(ctx, binding, plan)
			exec = ExecSectionResult{Committed: result.Committed && result.ActiveRevision == plan.Revision, Unconfirmed: result.ProtectionUnconfirmed, Published: c.now().Sub(published)}
		}
		if exec.Unconfirmed || !ownsExec {
			// IG's class-change refusal (no fence) names a kept Audit
			// route only when this agent owns a committed exec route whose
			// health check passed in the same call.
			disownKeepsAudit(err)
		}
		if c.options.ExecFence != nil {
			// A previous agent's Strict child under an Audit publication
			// that did not commit, or committed and failed its health
			// check: still Strict, every exec denied, said so; no refence
			// (the fence refuses it, R1) and no release.
			adoptedFence, _ := c.options.ExecFence.(execAdoptedFence)
			adopted := (!exec.Committed && err != nil || exec.Unconfirmed) && adoptedFence != nil && adoptedFence.AdoptedStrictChild(ctx, binding)
			if adopted {
				why := errAdoptedNotCommitted
				if exec.Committed {
					why = errAdoptedUnhealthy
					exec.FencePending = true
				}
				err = errors.Join(err, &ExecFenceAdoptedError{Err: why})
			}
			// The exec section's own outcome decides: another section's
			// failure leaves a committed exec section handed over.
			switch {
			case adopted:
			case exec.Unconfirmed:
				// The fence refuses this refence while the route may be
				// Audit over a Strict child (R1).
				refErr := c.options.ExecFence.Refence(ctx, binding)
				var terminal *ExecBindingTerminalError
				if f, ok := c.options.ExecFence.(execDenyingFence); ok && refErr == nil && errors.As(err, &terminal) {
					terminal.denied = f.DeniesExec(ctx, binding)
				}
				err = errors.Join(err, refErr)
				if exec.Committed {
					// The fence step did not run: a switch keeps its
					// intent (execSwitch.weakenPending) and retries it.
					exec.FencePending = true
				}
			case exec.Committed && execRevision != "":
				if moveErr := c.options.ExecFence.VerifyAndMove(ctx, binding, execRevision); moveErr != nil {
					exec.FencePending = true
					var weaken *ExecFenceWeakenPendingError
					if errors.As(moveErr, &weaken) {
						// A Strict to Audit switch committed and attested
						// Audit; only the fence weaken step is left. The
						// child stays Strict and bound to this route
						// (stricter than it), so the binding is not
						// unconfirmed: status keeps Ready and notes it.
						weakenPending, weakenCause = true, weaken.Error()
						exec.WeakenPending = true
						break
					}
					result.ProtectionUnconfirmed = true
					err = errors.Join(err, moveErr)
				}
			}
		}
	}
	if nativeOnly {
		result.ProtectionUnconfirmed = true
		err = errors.Join(podHold, err)
	}
	if exec.Committed && execRevision != "" {
		withdrawPending = false
	}
	if withdrawPending {
		result.ProtectionUnconfirmed = true
		err = errors.Join(withdrawErr, err, errExecWithdrawPending)
	}
	// The binding is unconfirmed only by its kept Audit route: no other
	// section, cause or error.
	keptAudit := result.ProtectionUnconfirmed && !result.OtherSectionsUnconfirmed && keepsAuditOnly(err)
	keptStrict := result.ProtectionUnconfirmed && !result.OtherSectionsUnconfirmed && (keepsStrictOnly(err) || adoptedOnly(err))
	keptTerminal := result.ProtectionUnconfirmed && !result.OtherSectionsUnconfirmed && terminalOnly(err)
	if result.ProtectionUnconfirmed {
		err = &protectionError{errors.Join(err, errProtectionUnconfirmed)}
	}
	if result.Committed {
		if result.ActiveRevision != plan.Revision {
			return errors.Join(err, fmt.Errorf("backend committed an unexpected revision %q", result.ActiveRevision))
		}
		next := installed{binding: binding, plan: plan, execWithdrawPending: withdrawPending, cleanupPending: err != nil && !result.ProtectionUnconfirmed, protectionUnconfirmed: result.ProtectionUnconfirmed, ioUringHeld: result.IoUringHeld, execMappingsNotEnforceable: result.ExecMappingsNotEnforceable, execKeepsAudit: keptAudit, execKeepsStrict: keptStrict, execTerminal: keptTerminal, execWeakenPending: weakenPending, execWeakenCause: weakenCause}
		prev := c.active[key]
		next.execRoute, next.execRevision = prev.execRoute, prev.execRevision
		if exec.Committed {
			revision := c.execPlan(plan).Revision
			switch {
			case revision == "" || len(execPolicies(plan)) == 0:
				next.execRoute, next.execRevision = 0, ""
			case prev.execRoute == 0 || prev.execRevision != revision:
				c.execRouteSeq++
				next.execRoute, next.execRevision = c.execRouteSeq, revision
			}
		} else {
			// Another section committed; exec keeps its last-good plan,
			// and a pending weaken of that plan stays pending (R7).
			next.execSplit, next.execPolicies = true, prev.committedExec()
			next.execWeakenPending, next.execWeakenCause = prev.execWeakenPending, prev.execWeakenCause
		}
		c.active[key] = next
		if err != nil && !result.ProtectionUnconfirmed {
			return &cleanupError{err}
		}
	} else {
		if old, ok := c.active[key]; ok {
			// A replace that committed nothing attests nothing: an owned
			// binding already unconfirmed (for example its exec section
			// withdrawn just before) stays unconfirmed until an attestation
			// or a committed replace.
			// An earlier unconfirmed state keeps the flag only if it was
			// the kept Audit route too.
			old.execKeepsAudit = keptAudit && (!old.protectionUnconfirmed || old.execKeepsAudit)
			old.execKeepsStrict = keptStrict && (!old.protectionUnconfirmed || old.execKeepsStrict)
			old.execTerminal = keptTerminal && (!old.protectionUnconfirmed || old.execTerminal)
			old.protectionUnconfirmed = old.protectionUnconfirmed || result.ProtectionUnconfirmed
			// The gate ran (or was skipped) in this call: its outcome is
			// kept also when the replace commits nothing.
			old.execWithdrawPending = withdrawPending
			c.active[key] = old
		}
		if err == nil {
			return fmt.Errorf("backend returned success without committing revision %s", plan.Revision)
		}
	}
	return err
}

// errExecWithdrawPending: replaceExec's fence withdrawal of the binding's
// exec route has not finished (execWithdrawPending); the binding is
// unconfirmed until it does, whatever path writes its state.
var errExecWithdrawPending = errors.New("exec fence withdrawal of the binding's exec route is pending")

type protectionError struct{ error }

// execFencePodHold: the exec fence census of one pod was not committed.
type execFencePodHold struct{ error }

func (e *execFencePodHold) Unwrap() error { return e.error }

// errProtectionUnconfirmed notes that owned enforcement cannot be confirmed;
// the cause, when known, is joined next to it.
var errProtectionUnconfirmed = errors.New("owned enforcement protection cannot be confirmed")

// ErrWitnessUnknown marks a health check that could not read a witness
// counter (slot faults, the node witness): the protection is unknown, not
// lost. Status reports Ready=Unknown (WitnessUnknown) when it is the only
// cause.
var ErrWitnessUnknown = errors.New("witness counter cannot be read")

// witnessOnly reports whether every cause in err is an unreadable witness
// counter: each leaf of the error tree is ErrWitnessUnknown or the
// unconfirmed note. The note with no cause beside it (an unconfirmed result
// with no error, for example a partial commit) is a known loss.
func witnessOnly(err error) bool {
	if err == nil {
		return false
	}
	found := false
	var walk func(error) bool
	walk = func(e error) bool {
		switch {
		case e == ErrWitnessUnknown:
			found = true
			return true
		case e == errProtectionUnconfirmed:
			return true
		}
		switch u := e.(type) {
		case interface{ Unwrap() []error }:
			markerOnly := true
			for _, inner := range u.Unwrap() {
				if inner != nil && inner != errProtectionUnconfirmed {
					markerOnly = false
				}
			}
			if markerOnly {
				return false
			}
			for _, inner := range u.Unwrap() {
				if inner != nil && !walk(inner) {
					return false
				}
			}
			return true
		case interface{ Unwrap() error }:
			if inner := u.Unwrap(); inner != nil && inner != errProtectionUnconfirmed {
				return walk(inner)
			}
		}
		return false
	}
	return walk(err) && found
}

func (e *protectionError) Unwrap() error { return e.error }

type cleanupError struct{ error }

func (e *cleanupError) Unwrap() error { return e.error }

// withdraw distinguishes removal from cleanup: committed failures cannot remain
// in active, or status would falsely claim last-good protection still exists.
func (c *Controller) withdraw(ctx context.Context, old installed) error {
	return c.withdrawWithIntent(ctx, old, false)
}

// Handles an authoritative Off census that may have been inherited from a
// previous process. A missing local owner is not permission to clear the
// exact receipt without first sealing it and confirming native withdrawal.
// With sections, only the exec section is withdrawn: the binding's other
// sections keep enforcing throughout, also when the following replace fails.
func (c *Controller) withdrawManagedFence(ctx context.Context, binding Binding, old installed, hasOld bool) (err error) {
	defer func() {
		if err == nil {
			// The child is Off (or none is managed): a step skipped for a
			// replacement (supersededOff) is done, whichever caller ran it.
			delete(c.supersededOff, bindingKey(binding))
		}
	}()
	needed, err := c.options.ExecFence.PrepareWithdrawal(ctx, binding)
	if err != nil || !needed {
		return err
	}
	if sections, ok := c.backend.(execSections); ok {
		result, err := sections.WithdrawExec(ctx, binding)
		if !result.Committed {
			// As in withdrawSealed: a withdrawal that did not commit and
			// cannot confirm the route leaves it unconfirmed.
			if result.ProtectionUnconfirmed && hasOld {
				old.protectionUnconfirmed = true
				old.execKeepsAudit, old.execKeepsStrict, old.execTerminal = false, false, false
				c.active[bindingKey(binding)] = old
			}
			if err == nil {
				err = fmt.Errorf("backend returned withdrawal success without committing removal")
			}
			return err
		}
		fenceErr := c.fenceWithdrawn(ctx, binding, result)
		if hasOld {
			// Its exec part is gone until the replace that follows commits.
			old.protectionUnconfirmed = true
			old.execKeepsAudit, old.execKeepsStrict, old.execTerminal = false, false, false
			old.execMappingsNotEnforceable = false // no exec route: no gate to report
			old.execRoute, old.execRevision = 0, ""
			// The exec section no longer reports the route (OwnsExec): an
			// unfinished withdrawal is retried by replaceExec's gate.
			old.execWithdrawPending = old.execWithdrawPending || err != nil || fenceErr != nil
			c.active[bindingKey(binding)] = old
		}
		return errors.Join(err, fenceErr)
	}
	if !hasOld {
		old = installed{binding: binding}
	}
	return c.withdrawSealed(ctx, old, true)
}

// fenceWithdrawn publishes the fence child Off after a committed native
// withdrawal, only when that withdrawal is confirmed.
func (c *Controller) fenceWithdrawn(ctx context.Context, binding Binding, result WithdrawResult) error {
	if result.ProtectionUnconfirmed {
		return fmt.Errorf("native withdrawal not confirmed")
	}
	return c.options.ExecFence.Withdrawn(ctx, binding)
}

// withdrawHoldingExec withdraws the other sections of a binding whose
// policies are gone while the exec fence census is not committed. Exec keeps
// its last-good plan, unconfirmed, and the binding stays owned until a
// committed census withdraws exec with its fence.
func (c *Controller) withdrawHoldingExec(ctx context.Context, old installed, census error) error {
	key := bindingKey(old.binding)
	holder, ok := c.backend.(execSections)
	if !ok {
		old.protectionUnconfirmed = true
		old.execKeepsAudit, old.execKeepsStrict, old.execTerminal = false, false, false
		c.active[key] = old
		return census
	}
	result, err := holder.WithdrawHoldingExec(ctx, old.binding, census)
	if !result.Committed {
		if result.ProtectionUnconfirmed {
			old.protectionUnconfirmed = true
			old.execKeepsAudit, old.execKeepsStrict, old.execTerminal = false, false, false
			c.active[key] = old
		}
		if err == nil {
			err = fmt.Errorf("backend returned withdrawal success without committing removal")
		}
		return err
	}
	delete(c.active, key)
	if old.execWithdrawPending {
		// The route went with the gate; its fence step did not: the
		// tombstone retries it (withdrawSealed) once the census allows.
		// Not fenceOnly: a cleanup error of the gate's exec withdrawal
		// stays pending in the section backend (execCleanup), which
		// refuses this held withdrawal while it is; the tombstone's
		// backend Withdraw still retries any exec cleanup, also after the
		// container exits.
		old.fenceWithdrawPending, old.execWithdrawPending = true, false
		err = errors.Join(err, errExecWithdrawPending)
	}
	if err != nil {
		c.withdrawals[key] = old
		return &withdrawalCleanupError{err}
	}
	return nil
}

func (c *Controller) withdrawWithIntent(ctx context.Context, old installed, explicitPolicyRemoval bool) error {
	if explicitPolicyRemoval && c.options.ExecFence != nil {
		if _, err := c.options.ExecFence.PrepareWithdrawal(ctx, old.binding); err != nil {
			return err
		}
	}
	return c.withdrawSealed(ctx, old, explicitPolicyRemoval)
}

func (c *Controller) withdrawSealed(ctx context.Context, old installed, explicitPolicyRemoval bool) error {
	key := bindingKey(old.binding)
	// A gate withdrawal whose fence step failed (execWithdrawPending) is a
	// pending fence step of this withdrawal too.
	// The one place that decides a pending fence step: a container gone
	// from the census has no fence row to set Off (ExecFenceManager.
	// withdrawal refuses it), so it gets none, whatever set the step
	// (execWithdrawPending, or a tombstone of withdrawHoldingExec or of an
	// explicit removal written while it was live).
	_, live := c.bindings[key]
	old.fenceWithdrawPending = live && (old.fenceWithdrawPending || old.execWithdrawPending)
	old.execWithdrawPending = false
	var result WithdrawResult
	var err error
	if old.fenceOnly {
		result = WithdrawResult{Committed: true}
	} else {
		result, err = c.backend.Withdraw(ctx, old.binding)
	}
	backendErr := err
	if result.Committed {
		// A tombstone keeps the removal intent until the fence withdrawal
		// completes (a retry runs without explicit intent).
		if (explicitPolicyRemoval || old.fenceWithdrawPending) && c.options.ExecFence != nil {
			fenceErr := c.fenceWithdrawn(ctx, old.binding, result)
			old.fenceWithdrawPending = fenceErr != nil
			err = errors.Join(err, fenceErr)
		}
		if !old.fenceOnly {
			delete(c.active, key)
		}
		if err != nil {
			// Clean only when confirmed too: fenceWithdrawn refuses an
			// unconfirmed withdrawal, and a fenceOnly retry would set the
			// child Off without withdrawing again.
			old.fenceOnly = backendErr == nil && !result.ProtectionUnconfirmed
			c.withdrawals[key] = old
			return &withdrawalCleanupError{err}
		}
		delete(c.withdrawals, key)
	} else {
		if result.ProtectionUnconfirmed {
			if retained, ok := c.active[key]; ok {
				retained.protectionUnconfirmed = true
				retained.execKeepsAudit, retained.execKeepsStrict, retained.execTerminal = false, false, false
				c.active[key] = retained
			}
		}
		if err == nil {
			err = fmt.Errorf("backend returned withdrawal success without committing removal")
		}

	}
	// A retry failure cannot undo a previously confirmed removal.
	if _, pending := c.withdrawals[key]; pending && err != nil {
		return &withdrawalCleanupError{err}
	}
	return err
}

type withdrawalCleanupError struct{ error }

func (e *withdrawalCleanupError) Unwrap() error { return e.error }

// A failed LIST freezes both installation and withdrawal until all three inputs
// can be listed again. Runtime snapshots are still recorded by SetBindings, so a
// successful recovery withdraws disappeared identities and applies the newest
// authoritative selection. This deliberately retains stale/deleted runtime
// bindings during API loss rather than use an incomplete config snapshot to
// authorize state transitions. Backend.Close remains the shutdown cleanup path.
func (c *Controller) reportConfigFailure(ctx context.Context) error {
	c.resetStrictEligibility(gaugeUnknown)
	// No backend call is safe here: Replace may resume a pending publication.
	// Retain ownership without claiming protection until a fresh attestation.
	for key, old := range c.active {
		old.protectionUnconfirmed = true
		old.execKeepsAudit, old.execKeepsStrict, old.execTerminal = false, false, false
		c.active[key] = old
	}
	failure := errors.Join(c.configError, c.bindingError)
	if c.writer == nil {
		return failure
	}
	var statusErrors []error
	for _, obj := range c.objects {
		if obj.GetKind() == "SandboxPolicyClasses" {
			continue
		}
		p := parsePolicy(obj)
		if p.identity.UID == "" {
			continue
		}
		report := c.report(p, failure)
		report.Status.Stale = true
		report.Status.Conditions[0].Reason = "ConfigurationUnavailable"
		report.Status.Conditions[0].Message = "Configuration snapshot unavailable; existing ownership retained but protection unconfirmed; new or changed bindings not installed"
		if err := c.writeStatus(ctx, p, report); err != nil {
			statusErrors = append(statusErrors, fmt.Errorf("write node status %s: %w", report.Name, err))
		}
	}
	return errors.Join(append([]error{failure}, statusErrors...)...)
}

// BindingSelector snapshots the last coherently loaded policy selectors. It
// performs no I/O and holds no controller lock when invoked. Discovery uses it
// only to determine which authoritative pod/container metadata REQUIRE runtime
// identity: it is not permission to guess an identity or exempt observer-ignored
// workloads. Invalid policies conservatively require every container in their
// owning namespace (or every namespace for cluster policies), retaining last-good
// selection until the invalid revision is repaired or intentionally deleted.
func (c *Controller) BindingSelector() func(Binding) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return selectorFor(c.objects)
}

func selectorFor(objects map[string]*unstructured.Unstructured) func(Binding) bool {
	policies := make([]desiredPolicy, 0, len(objects))
	for _, obj := range objects {
		if obj.GetKind() == "SandboxPolicy" || obj.GetKind() == "ClusterSandboxPolicy" {
			policies = append(policies, parsePolicy(obj))
		}
	}
	return func(binding Binding) bool {
		for _, policy := range policies {
			if policy.identity.Kind == "SandboxPolicy" && policy.identity.Namespace != binding.Namespace {
				continue
			}
			if policy.err != nil {
				return true
			}
			if policy.spec.Mode != api.ModeOff && policy.matches(binding) {
				return true
			}
		}
		return false
	}
}

func validatedBindings(bindings []Binding) (map[string]Binding, error) {
	next := make(map[string]Binding, len(bindings))
	for _, binding := range bindings {
		if binding.ContainerID == "" || binding.CgroupID == 0 || binding.PodUID == "" || binding.Namespace == "" || binding.PodName == "" || binding.ContainerName == "" {
			return nil, fmt.Errorf("incomplete container binding")
		}
		if binding.Kind != "regular" && binding.Kind != "init" && binding.Kind != "ephemeral" {
			return nil, fmt.Errorf("invalid container kind %q", binding.Kind)
		}
		key := bindingKey(binding)
		if _, ok := next[key]; ok {
			return nil, fmt.Errorf("duplicate container binding %s", key)
		}
		binding.PodLabels = cloneLabels(binding.PodLabels)
		binding.NamespaceLabels = cloneLabels(binding.NamespaceLabels)
		next[key] = binding
	}
	return next, nil
}

func (c *Controller) loadConfiguration(ctx context.Context) (map[string]*unstructured.Unstructured, error) {
	snapshot := make(map[string]*unstructured.Unstructured)
	for _, resource := range []schema.GroupVersionResource{PolicyGVR, ClusterPolicyGVR, ClassesGVR} {
		list, err := c.client.Resource(resource).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, fmt.Errorf("configuration snapshot %s unavailable: %w", resource.Resource, err)
		}
		for i := range list.Items {
			obj := list.Items[i].DeepCopy()
			snapshot[objectKey(obj)] = obj
		}
	}
	return snapshot, nil
}

// HasConfigurationVersion reports whether Refresh has already listed this exact
// object revision. Both identity fields must come from the API server.
func (c *Controller) HasConfigurationVersion(uid types.UID, resourceVersion string) bool {
	versions := c.configurationVersions.Load()
	return versions != nil && uid != "" && resourceVersion != "" && (*versions)[uid] == resourceVersion
}

// PlansComplete reports whether the last reconcile applied a complete binding
// snapshot and handed every binding its full desired plan. Backend failures
// are not part of it (SectionBackend tracks them per section), and neither
// are status writes. Then a cgroup with no plan of a section has no policy of
// that section. Lock-free.
func (c *Controller) PlansComplete() bool { return c.plansComplete.Load() }

// ListedPolicies returns the UIDs and the "namespace/name" of the policies in
// the last complete policy listing; ok is false while the last listing failed
// (then nothing may be read as gone).
func (c *Controller) ListedPolicies() (uids, names map[string]bool, ok bool) {
	versions, listed := c.configurationVersions.Load(), c.listedNames.Load()
	if versions == nil || listed == nil {
		return nil, nil, false
	}
	uids = make(map[string]bool, len(*versions))
	for uid := range *versions {
		uids[string(uid)] = true
	}
	return uids, *listed, true
}

// AdoptedWithoutPolicy counts, per section, the kernel bindings a previous
// node-agent run left (restart survival) whose policies are all gone from the
// last listed configuration. No policy status carries them, so the caller
// reports them for the node. ok is false while no configuration was listed.
func (c *Controller) AdoptedWithoutPolicy() (counts map[string]int, ok bool) {
	versions := c.configurationVersions.Load()
	reporter, isReporter := c.backend.(AdoptionReporter)
	if versions == nil || !isReporter {
		return nil, false
	}
	var names map[string]bool
	if n := c.listedNames.Load(); n != nil {
		names = *n
	}
	counts = map[string]int{}
	for _, a := range reporter.Adopted() {
		if len(a.Policies) == 0 {
			continue // no manifest: the policies are not known
		}
		// As the restart settle (igbackend policiesGone): a policy created
		// again under the same namespace and name is not gone.
		gone := true
		for _, p := range a.Policies {
			if _, listed := (*versions)[p.Policy.UID]; listed || names[p.Policy.Namespace+"/"+p.Policy.Name] {
				gone = false
				break
			}
		}
		if gone {
			counts[a.Section] += a.Bindings
		}
	}
	return counts, true
}

// Refresh is the integrated configuration/selection readiness barrier. It reads
// all policy inputs, selects from that candidate configuration, then obtains the
// matching authoritative runtime snapshot BEFORE any installation or Ready report.
// The callback executes under the reconciliation lock and must not call Controller
// methods other than the lock-free HasConfigurationVersion. It must reject incomplete discovery and concurrent churn, not return an
// inferred empty snapshot. The caller remains responsible for subscribe/replay.
// On snapshot failure the fetched config is retained for truthful new-policy
// NotReady reports, while last-good binding state is preserved. Valid explicit
// off/deletion may withdraw previously owned policies; no new plan is installed.
func (c *Controller) Refresh(ctx context.Context, snapshot func(context.Context, func(Binding) bool) ([]Binding, error)) error {
	// IG census reads run outside c.mu (BindStarting takes it within the
	// start gate's work deadline): the round asked for by the last
	// reconciles first, then, when this pass asked for one it had no read
	// for (a binding that just moved toward Strict), that read and one more
	// reconcile.
	// Both passes count each switch result once (switchReported).
	c.readWantedCensuses(ctx, false)
	err := c.refresh(ctx, snapshot)
	c.mu.Lock()
	missed := len(c.censusMissed) > 0
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.switchReported = nil
		c.mu.Unlock()
	}()
	if !missed || !c.readWantedCensuses(ctx, true) {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.configError != nil {
		return err // the pass above reported it; nothing to reconcile
	}
	c.lastError = c.reconcile(ctx)
	return c.lastError
}

// refresh is Refresh's pass under c.mu: lists, bindings, reconcile.
func (c *Controller) refresh(ctx context.Context, snapshot func(context.Context, func(Binding) bool) ([]Binding, error)) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.switchReported = map[string]bool{}
	configuration, err := c.loadConfiguration(ctx)
	if err != nil {
		c.configurationVersions.Store(nil)
		c.listedNames.Store(nil)
		c.configError = err
		c.configSeq++
		c.lastError = c.reconcile(ctx)
		return c.lastError
	}
	// Publish before bindings and reconciliation so a watch replay during the
	// rest of this pass can recognize exactly what was already listed.
	versions := make(map[types.UID]string, len(configuration))
	names := make(map[string]bool, len(configuration))
	for _, obj := range configuration {
		versions[obj.GetUID()] = obj.GetResourceVersion()
		names[obj.GetNamespace()+"/"+obj.GetName()] = true
	}
	c.listedNames.Store(&names)
	c.configurationVersions.Store(&versions)
	var bindings []Binding
	if snapshot == nil {
		err = fmt.Errorf("binding snapshot resolver is required")
	} else {
		selected := selectorFor(configuration)
		// A container whose exec route a hold keeps stays discovered
		// although no policy selects it any more (holdKeeper); its runtime
		// identity is still checked, so an ended container retires.
		keeps := c.holdKeeper()
		bindings, err = snapshot(ctx, func(b Binding) bool { return selected(b) || keeps(b) })
	}
	// A pending-only snapshot still carries the complete correlated set. Bind it;
	// the pending containers keep status NotReady. Pending containers are never
	// correlated, so they cannot make a bound container drop out (withdraw).
	var pending error
	var pendingErr *BindingPendingError
	if errors.As(err, &pendingErr) && bindings != nil {
		pending, err = err, nil
	}
	if err == nil {
		err = ctx.Err()
	}
	var next map[string]Binding
	if err == nil {
		next, err = validatedBindings(bindings)
	}
	if err == nil && pending != nil {
		// A container is settled only when the runtime reports it gone, never
		// by its pod's absence from the API (a static pod whose mirror object
		// is absent, a force-deleted pod): keep the binding of a pending or
		// unclaimed container of exactly the same runtime identity, so none of
		// its sections is withdrawn. A binding kept for an unclaimed container
		// makes it pending; an unclaimed container that holds no binding does
		// not (it is selected by no policy on the labels at hand). The
		// snapshot's error is never modified: the decision counts the kept
		// bindings itself, and the status gets a copy that carries them.
		kept := 0
		for key, old := range c.bindings {
			if _, ok := next[key]; ok {
				continue
			}
			if b, keep := pendingErr.Keep(old); keep {
				next[key] = b
				if sameRuntimeIdentity(pendingErr.Unclaimed, old) && !sameRuntimeIdentity(pendingErr.Live, old) {
					kept++
				}
			}
		}
		switch {
		case pendingErr.Containers == 0 && kept == 0 && len(pendingErr.Missing) == 0:
			pending = nil
		case pendingErr.Kept != kept:
			reported := *pendingErr
			reported.Kept = kept
			pending = replacePending(pending, pendingErr, &reported)
		}
	}
	c.objects = configuration
	c.configError = nil
	c.configSeq++
	if c.readClusterCIDRs != nil && c.usesClusterInternal() {
		if cidrs, ok := c.readClusterCIDRs(ctx); ok {
			c.clusterCIDRs = cidrs
			c.configSeq++
		}
	}
	if err != nil {
		return c.rejectBindings(ctx, err)
	}
	c.bindings = next
	c.bindingError = nil
	c.bindingPending = pending
	c.lastError = c.reconcile(ctx)
	return c.lastError
}

// During binding uncertainty only an authoritative explicit off/delete permits
// changing enforcement. Selector mismatch from old pod/namespace labels does not.
// Partial withdrawal reuses immutable last-good compiled rules for retained UIDs.
func (c *Controller) withdrawDisabled(ctx context.Context) error {
	keep := make(map[string]bool)
	for _, obj := range c.objects {
		if obj.GetKind() == "SandboxPolicyClasses" {
			continue
		}
		p := parsePolicy(obj)
		if p.err != nil || p.spec.Mode != api.ModeOff {
			keep[string(p.identity.UID)] = true
		}
	}
	var failures []error
	for _, pending := range c.withdrawals {
		failures = append(failures, c.withdraw(ctx, pending))
	}
	for key, old := range c.active {
		retained := Plan{}
		for _, p := range old.plan.Policies {
			// A hold's synthetic policy names no object: it is kept while
			// its hold is active (the hold is decided again once the
			// bindings are known), never taken for a deleted policy.
			if keep[string(p.Identity.UID)] || (p.Identity.Kind == execHoldKind && c.activeHold(key)) {
				retained.Policies = append(retained.Policies, p)
			}
		}
		if len(retained.Policies) == len(old.plan.Policies) {
			// Re-attest the immutable last-good plan on every heartbeat: an init
			// exit or quarantine may have invalidated previously healthy protection.
			// Replace is not read-only: it may resume an uncommitted candidate.
			failures = append(failures, c.attest(ctx, old))
			continue
		}
		if len(retained.Policies) == 0 {
			failures = append(failures, c.withdrawWithIntent(ctx, old, true))
			continue
		}
		retained.Revision = digest(retained.Policies)
		failures = append(failures, c.replace(ctx, old.binding, retained, nil))
	}
	// After the binding calls, as in reconcile. This path takes no census:
	// with the exec fence active every binding's exec counts as held.
	if sections, ok := c.backend.(execSections); ok {
		fenced := c.options.ExecFence != nil
		failures = append(failures, sections.RetryExecCleanups(ctx, func(Binding) bool { return fenced }))
	}
	return errors.Join(failures...)
}

// publishFileWriteActivity recomputes the containers whose file writes are
// counted, from the stored policies and bindings. Call with c.mu held.
func (c *Controller) publishFileWriteActivity() {
	var policies []desiredPolicy
	for _, obj := range c.objects {
		if obj.GetKind() != "SandboxPolicy" && obj.GetKind() != "ClusterSandboxPolicy" {
			continue
		}
		if obj.GetAnnotations()[FileWriteActivityAnnotation] != "true" {
			continue
		}
		if p := parsePolicy(obj); p.err == nil && p.spec.Mode != api.ModeOff {
			policies = append(policies, p)
		}
	}
	selected := make(map[string]Binding)
	if len(policies) > 0 {
		for _, b := range c.bindings {
			for _, p := range policies {
				if p.matches(b) {
					// Pod labels stay: the exporter's enrollment gate reads them
					// after the hour, when the pod may be gone.
					b.NamespaceLabels = nil
					selected[b.ContainerID] = b
					break
				}
			}
		}
	}
	c.fileWriteActivity.Store(&selected)
}

// FileWriteActivityBinding returns the binding of a container whose file
// writes are counted (a policy with FileWriteActivityAnnotation "true"
// selects it). Nonblocking.
func (c *Controller) FileWriteActivityBinding(containerID string) (Binding, bool) {
	m := c.fileWriteActivity.Load()
	if m == nil {
		return Binding{}, false
	}
	b, ok := (*m)[containerID]
	return b, ok
}

// forkRefusalPassTimeout bounds all of one pass's PodPresent reads together
// (keptForkRefusals).
const forkRefusalPassTimeout = 2 * time.Second

// forkRefusal is one container's exec refusal that a restart repeats
// (Controller.forkRefusals).
type forkRefusal struct {
	pod       types.UID
	container string
	policy    types.UID
}

// forkRecord is a kept refusal: the route's class at the refusal, and the
// binding's selection metadata (pod, container, labels), against which the
// current policy is matched again before the refusal is reported.
type forkRecord struct {
	audit   bool
	binding Binding
}

// noteForkRefusals records the ForkedBeforeBind refusal of binding for each
// selected exec policy, or drops its records when the binding had no error.
// A policy in notBound (it failed to prepare, or its route is held) was not
// bound by this pass: its record is neither refreshed nor dropped, and
// keptForkRefusals rechecks it. touched collects the records this pass
// refreshed.
func (c *Controller) noteForkRefusals(binding Binding, selected []desiredPolicy, err error, notBound map[string]bool, touched map[forkRefusal]bool) {
	var terminal *ExecBindingTerminalError
	forked := errors.As(err, &terminal) && terminal.ForkedBeforeBind
	for _, p := range selected {
		if notBound[string(p.identity.UID)] {
			continue
		}
		k := forkRefusal{pod: binding.PodUID, container: binding.ContainerName, policy: p.identity.UID}
		touched[k] = true
		switch {
		case forked && p.hasExec() && c.options.PodPresent != nil:
			if c.forkRefusals == nil {
				c.forkRefusals = map[forkRefusal]forkRecord{}
			}
			c.forkRefusals[k] = forkRecord{audit: terminal.Audit, binding: Binding{PodUID: binding.PodUID, Namespace: binding.Namespace, PodName: binding.PodName,
				ContainerName: binding.ContainerName, Kind: binding.Kind, PodLabels: binding.PodLabels, NamespaceLabels: binding.NamespaceLabels}}
		case err == nil:
			delete(c.forkRefusals, k)
		}
	}
}

// keptForkRefusals drops the records whose policy or pod is gone, or whose
// policy no longer selects the container, and reports each remaining one
// this pass did not refresh (its container is between restarts) as its
// policy's ExecForkedBeforeBind failure. A record this pass refreshed came
// from a live binding of the snapshot: it is never dropped here.
func (c *Controller) keptForkRefusals(ctx context.Context, policies []desiredPolicy, touched map[forkRefusal]bool, policyErrors map[string]error) {
	desired := map[types.UID]bool{}
	byUID := map[types.UID]desiredPolicy{}
	// strict: the policy is Strict for exec now. A record made under Audit
	// reports Strict once its policy moved to Strict, before the container's
	// next bind refreshes it (a crash-looping container binds only after
	// its backoff).
	strict := map[types.UID]bool{}
	for _, p := range policies {
		desired[p.identity.UID] = p.err == nil && p.hasExec() && p.spec.Mode != api.ModeOff
		strict[p.identity.UID] = p.execStrict()
		byUID[p.identity.UID] = p
	}
	// One deadline for the whole pass: during an API outage each kept record
	// would otherwise hold the controller lock for its own PodPresent timeout.
	// Once it expires the remaining reads fail at once (unknown: kept).
	ctx, cancel := context.WithTimeout(ctx, forkRefusalPassTimeout)
	defer cancel()
	for k, rec := range c.forkRefusals {
		if !desired[k.policy] || c.options.PodPresent == nil {
			delete(c.forkRefusals, k)
			continue
		}
		if touched[k] {
			continue
		}
		b := rec.binding
		podLabels, namespaceLabels, present, err := c.options.PodPresent(ctx, b.Namespace, b.PodName, k.pod)
		if err == nil && !present {
			delete(c.forkRefusals, k)
			continue
		}
		// The policy (its containers, its selectors) may have moved away
		// from the container meanwhile; no later bind would clear it then.
		// Only labels read in this pass decide: on an error the refusal's
		// own may be older than the policy edit, so the record is kept.
		if b.PodLabels, b.NamespaceLabels = podLabels, namespaceLabels; err == nil && !byUID[k.policy].matches(b) {
			delete(c.forkRefusals, k)
			continue
		}
		uid := string(k.policy)
		policyErrors[uid] = errors.Join(policyErrors[uid], &ExecBindingTerminalError{Audit: rec.audit && !strict[k.policy], ForkedBeforeBind: true,
			Err: fmt.Errorf("container %s of pod %s has no exec binding now (restarting or exited); IG refused its last binding (AdoptionIdentity)", k.container, k.pod)})
	}
}
