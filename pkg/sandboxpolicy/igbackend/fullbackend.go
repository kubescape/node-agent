package igbackend

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	execruntime "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"k8s.io/apimachinery/pkg/types"
)

// FullBindingLease is authenticated runtime evidence, never policy input. Origins
// must describe the same pinned image root for the entire owner lifetime.
// Close consumes all owned resources even on OS close errors; repeated Close is
// harmless. This matches the native Owner.ReleaseAfterDetach contract.
type FullBindingLease interface {
	fullruntime.BindingLease
	ImageOrigins() *execruntime.ImageOriginSnapshot
}

// FullBindingSource transfers an owned lease, including any nonnil lease returned
// alongside an error. The backend retains it until cleanup is confirmed.
// Prepare may run concurrently for distinct bindings.
type FullBindingSource interface {
	Prepare(context.Context, sandboxpolicy.Binding) (FullBindingLease, error)
}

type fullRecord struct {
	// mu serializes native operations. Never wait for it while holding b.mu.
	mu sync.Mutex
	// cancel, draining and drainSequence are protected by b.mu; binding is immutable.
	cancel                    context.CancelFunc
	draining                  bool
	drainSequence             uint64
	binding                   sandboxpolicy.Binding
	instance                  FullInstance
	lease                     FullBindingLease // only until the engine's Acquire transfers it
	releaseFence              func()
	catalog                   *FullVerdictCatalog
	revision, pendingRevision string
	pending                   uint64
	retiring                  bool
	// retryAt, retryDelay: when RetryRetired may next retry the stop of a
	// retiring record, and the backoff after its last failure. Guarded by
	// b.mu.
	retryAt         time.Time
	retryDelay      time.Duration
	protocolFault   bool
	pendingPolicies []types.UID
	// pendingAudit: the pending plan is Audit only (the exec class it
	// commits on the route).
	pendingAudit bool
	// committedAudit: the committed plan (r.revision) is Audit only.
	committedAudit bool
	// pendingClassChange: the pending publication asked IG for the class
	// change (AllowClassChange). A resume is guarded by it, not by the
	// current plan's intent (R2).
	pendingClassChange bool
	// committed is the committed plan's policies and instance, for
	// ExecRootStatus without r.mu (set at commit, under r.mu).
	committed atomic.Pointer[fullCommitted]
}

type fullCommitted struct {
	policies []types.UID
	instance FullInstance
	// audit: the committed plan is Audit only (its exec class on the route).
	// The own-limit of an Audit-class binding is Ready=False, a Strict-class
	// one is Degraded (ExecRootStatus reads this without r.mu).
	audit bool
}

func planPolicies(plan sandboxpolicy.Plan) []types.UID {
	out := make([]types.UID, len(plan.Policies))
	for i, p := range plan.Policies {
		out[i] = p.Identity.UID
	}
	return out
}

// fullRootReporter is an instance whose engine reports its binding's root
// anchor (the shared engine).
type fullRootReporter interface {
	RootStatus() (mismatches uint64, anchored bool)
	ExecLimitLeak() sandboxpolicy.ExecLimitLeak
}

// ExecRootStatus reports the root anchor state of uid's committed bindings
// (a terminal binding's commit is cleared: see Replace).
func (b *FullBackend) ExecRootStatus(uid types.UID) (sandboxpolicy.ExecRootReport, bool) {
	b.mu.Lock()
	records := make([]*fullRecord, 0, len(b.records))
	for _, r := range b.records {
		records = append(records, r)
	}
	b.mu.Unlock()
	// Stable order so the own-limit lead container is deterministic (the map
	// order is not). binding is immutable, so this needs no lock.
	slices.SortFunc(records, func(a, b *fullRecord) int {
		return cmp.Compare(bindingDisplayName(a.binding), bindingDisplayName(b.binding))
	})
	var report sandboxpolicy.ExecRootReport
	for _, r := range records {
		c := r.committed.Load()
		if c == nil || !slices.Contains(c.policies, uid) {
			continue
		}
		reporter, ok := c.instance.(fullRootReporter)
		if !ok {
			continue
		}
		mismatches, anchored := reporter.RootStatus()
		report.Bindings++
		report.RootMismatches += mismatches
		if !anchored {
			report.Unanchored++
		}
		ll := reporter.ExecLimitLeak()
		name := bindingDisplayName(r.binding)
		if ll.Stalled && (ll.TaskLimited || ll.WorkLimited) {
			// Refused while the node reaper was stalled: the stall may be the
			// cause, so never reported as the container's own limit.
			agg := &report.StalledStrict
			if c.audit {
				agg = &report.StalledAudit
			}
			agg.Add(ll.TaskUsed, ll.TaskLimit, 0, name)
			// A held count stays reported under the stall reason.
			agg.AddHeld(ll)
			ll.TaskLimited, ll.WorkLimited = false, false
		}
		if ll.TaskLimited {
			agg := &report.TaskStrict
			if c.audit {
				agg = &report.TaskAudit
			}
			agg.Add(ll.TaskUsed, ll.TaskLimit, ll.Unreaped, name)
			agg.AddHeld(ll)
		}
		if ll.WorkLimited {
			agg := &report.WorkStrict
			if c.audit {
				agg = &report.WorkAudit
			}
			agg.Add(ll.WorkUsed, ll.WorkLimit, 0, name)
		}
		if ll.SuspectedLeaks > 0 {
			report.SuspectedCharges += ll.SuspectedLeaks
			report.SuspectedLeak.Add(0, 0, 0, name)
		}
		if ll.LeakUnreadable {
			report.UnreadableLeak.Add(0, 0, 0, name)
		}
	}
	return report, report.Bindings > 0
}

// bindingDisplayName names a binding's container for a status message:
// namespace/pod/container when known, else the runtime container reference,
// else "" (a host binding has empty Kubernetes names).
func bindingDisplayName(b sandboxpolicy.Binding) string {
	if b.ContainerName != "" {
		if b.Namespace != "" {
			return b.Namespace + "/" + b.PodName + "/" + b.ContainerName
		}
		return b.PodName + "/" + b.ContainerName
	}
	if b.ContainerID != "" {
		return b.Runtime + "://" + b.ContainerID
	}
	return ""
}

// FullBackendMaxBindings includes owners awaiting cleanup.
const FullBackendMaxBindings = 1024

// Bound whole-exec drain/re-attestation even when the service lifetime context
// has no deadline. First admission may need a longer bounded image walk/load.
const FullOperationTimeout = 5 * time.Second
const FullStartupTimeout = 2 * time.Minute

// NativeChangeGuard restores the pod fence before native protection can change.
// Implementations must not call back into this backend while its record is locked.
type NativeChangeGuard interface {
	BeforeNativeChange(context.Context, sandboxpolicy.Binding) error
}

// NativeUpdateGuard is a NativeChangeGuard with an update-specific check
// (R1, "Live switch invariants"): before an update of a live route it
// refuses, with no refence, while the route may already be Audit over a
// Strict child; otherwise it refences as BeforeNativeChange. A teardown
// (stop) still uses BeforeNativeChange.
type NativeUpdateGuard interface {
	BeforeNativeUpdate(ctx context.Context, binding sandboxpolicy.Binding) error
}

// NativeClassChangeGuard is a NativeChangeGuard that can admit a live exec
// class change without the refence BeforeNativeChange does (kept): toward
// Audit the fence child keeps its Strict handover until the fence weakens
// it after the commit; toward Strict the fence strengthens the child in
// place, handover kept. For any other change it refences as
// BeforeNativeChange (kept false).
type NativeClassChangeGuard interface {
	BeforeNativeClassChange(ctx context.Context, binding sandboxpolicy.Binding, revision string) (kept bool, err error)
}

// NativeBindingRetainer is implemented by guards whose teardown evidence must
// survive discovery loss. The returned callback does only local bookkeeping;
// both calls run with the exact native record locked, never under b.mu.
type NativeBindingRetainer interface {
	RetainNativeBinding(context.Context, sandboxpolicy.Binding, string) (release func(), err error)
}

// NativeClassRecorder is implemented by guards that follow the exec class of
// the native route. NativeCommitted runs with the exact native record locked,
// never under b.mu, at each committed publication (a Strict to Audit switch
// included), before any fence step after it can fail: audit is whether the
// committed plan is Audit only. NativeOutcomeUnknown runs the same way
// when an Audit-only publication's outcome is unknown (kept pending): the
// route may already run Audit.
type NativeClassRecorder interface {
	NativeCommitted(binding sandboxpolicy.Binding, audit bool)
	NativeOutcomeUnknown(binding sandboxpolicy.Binding)
}

// FullBackend publishes into one persistent native owner per exact binding.
// Native engine and trusted lease source are explicit: there is no legacy fallback.
type FullBackend struct {
	nativeChangeGuard  NativeChangeGuard
	started            bool
	retiredCounters    KernelEventTotals
	retiredInstances   uint64
	retiredUnavailable uint64
	mu                 sync.Mutex
	closeMu            sync.Mutex
	engineClosed       bool
	engine             FullEngine
	source             FullBindingSource
	receiver           sandboxpolicy.VerdictReceiver
	onError            func(error)
	records            map[identity]*fullRecord
	sequence           uint64
	closed             bool
	operationTimeout   time.Duration
	// now is RetryRetired's clock; nil: time.Now.
	now func() time.Time
}

var _ sandboxpolicy.Backend = (*FullBackend)(nil)
var _ sandboxpolicy.ProtectionAttester = (*FullBackend)(nil)

func NewFull(engine FullEngine, source FullBindingSource, receiver sandboxpolicy.VerdictReceiver, onError func(error)) (*FullBackend, error) {
	if engine == nil || source == nil {
		return nil, fmt.Errorf("full engine and trusted binding source required")
	}
	return &FullBackend{engine: engine, source: source, receiver: receiver, onError: onError, records: map[identity]*fullRecord{}, operationTimeout: FullOperationTimeout}, nil
}

// SetNativeChangeGuard configures the lifecycle gate before the first binding use.
// Once used, even an emptied backend cannot change its guard.
func (b *FullBackend) SetNativeChangeGuard(guard NativeChangeGuard) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.started || b.closed {
		return fmt.Errorf("native change guard must be configured before backend use")
	}
	b.nativeChangeGuard = guard
	return nil
}

// errClassChangeHandoverDropped refuses to resume a class-change
// publication whose guard refenced the child.
var errClassChangeHandoverDropped = errors.New("exec class-change publication not resumed: the exec restart fence did not keep the Strict handover")

func (b *FullBackend) beforeNativeChange(ctx context.Context, r *fullRecord) error {
	b.mu.Lock()
	guard := b.nativeChangeGuard
	b.mu.Unlock()
	if guard == nil {
		return nil
	}
	return guard.BeforeNativeChange(ctx, r.binding)
}

// beforeNativeUpdate is beforeNativeChange for a publication of plan on the
// live route: a class-change publication (Plan.ExecClassChange) asks a
// NativeClassChangeGuard, which keeps the handover only for a binding the
// fence prepared for the switch. dropped: the guard refenced the child (its
// handover is gone until a commit's VerifyAndMove hands it back), so a
// publication that does not commit leaves the binding unconfirmed.
func (b *FullBackend) beforeNativeUpdate(ctx context.Context, r *fullRecord, plan sandboxpolicy.Plan) (dropped bool, err error) {
	b.mu.Lock()
	guard := b.nativeChangeGuard
	b.mu.Unlock()
	if guard == nil {
		return false, nil
	}
	if classGuard, ok := guard.(NativeClassChangeGuard); ok && plan.ExecClassChange {
		kept, err := classGuard.BeforeNativeClassChange(ctx, r.binding, plan.Revision)
		return !kept && err == nil, err
	}
	if updateGuard, ok := guard.(NativeUpdateGuard); ok {
		return true, updateGuard.BeforeNativeUpdate(ctx, r.binding)
	}
	return true, b.beforeNativeChange(ctx, r)
}

// ExecModeSwitchSupported is the engine's (sandboxpolicy.ExecModeSwitcher).
func (b *FullBackend) ExecModeSwitchSupported() bool {
	switcher, ok := b.engine.(sandboxpolicy.ExecModeSwitcher)
	return ok && switcher.ExecModeSwitchSupported()
}

func (b *FullBackend) retainNativeBinding(ctx context.Context, r *fullRecord, revision string) error {
	b.mu.Lock()
	retainer, ok := b.nativeChangeGuard.(NativeBindingRetainer)
	b.mu.Unlock()
	if !ok {
		return nil
	}
	if r.releaseFence != nil {
		return fmt.Errorf("native fence custody already held")
	}
	release, err := retainer.RetainNativeBinding(ctx, r.binding, revision)
	if err != nil {
		return err
	}
	if release == nil {
		return fmt.Errorf("native fence custody callback missing")
	}
	r.releaseFence = release
	return nil
}

func (r *fullRecord) releaseIfEmpty() {
	if r.instance == nil && r.lease == nil && r.releaseFence != nil {
		r.releaseFence()
		r.releaseFence = nil
	}
}

// Attest observes only the exact committed owner; it never resumes a pending
// publication, including an uncommitted candidate from a previously failed reload.
func (b *FullBackend) Attest(ctx context.Context, binding sandboxpolicy.Binding, revision string) error {
	_, err := b.attest(ctx, binding, revision, false)
	return err
}

// AttestFenceGeneration returns only the native route generation actually
// inspected as protected, never the backend's logical publication counter.
func (b *FullBackend) AttestFenceGeneration(ctx context.Context, binding sandboxpolicy.Binding, revision string) (uint64, error) {
	return b.attest(ctx, binding, revision, true)
}

func (b *FullBackend) attest(ctx context.Context, binding sandboxpolicy.Binding, revision string, fence bool) (uint64, error) {
	ctx, cancel := context.WithTimeout(ctx, b.operationTimeout)
	defer cancel()
	r, _, err := b.lockRecord(ctx, binding, false)
	if err != nil {
		return 0, err
	}
	if r == nil {
		return 0, fmt.Errorf("binding has no attestable enforcement owner")
	}
	defer b.unlockRecord(key(binding), r)
	if r.instance == nil || r.retiring || r.protocolFault {
		return 0, fmt.Errorf("binding has no attestable enforcement owner")
	}
	if !sameFullBindingMetadata(r.binding, binding) || revision == "" || r.revision != revision {
		return 0, fmt.Errorf("binding or active revision does not match attestation")
	}
	if r.pending != 0 || r.instance.PendingGeneration() != 0 {
		return 0, fmt.Errorf("pending publication prevents read-only protection attestation")
	}
	if fence {
		instance, ok := r.instance.(*sharedInstance)
		if !ok {
			return 0, fmt.Errorf("native shared protection generation unavailable")
		}
		return instance.attestFenceGeneration(ctx)
	}
	return 0, r.instance.Check(ctx)
}

// AttestCommittedAuditGeneration attests the binding's committed exec route,
// whatever its revision, and returns its native generation: only when that
// route is Audit only and nothing is pending. The fence's rollback of a
// refused Audit to Strict switch binds its strengthened child back to it
// (restartfence CommitClassWeaken). A failure on a route that IG withdrew
// also carries ExecBindingTerminalError: IG's route inspection names no
// withdrawal, so nothing else tells it can never attest again.
func (b *FullBackend) AttestCommittedAuditGeneration(ctx context.Context, binding sandboxpolicy.Binding) (uint64, error) {
	ctx, cancel := context.WithTimeout(ctx, b.operationTimeout)
	defer cancel()
	r, _, err := b.lockRecord(ctx, binding, false)
	if err != nil {
		return 0, err
	}
	if r == nil {
		return 0, fmt.Errorf("binding has no attestable enforcement owner")
	}
	revision, audit := r.revision, r.committedAudit
	instance, _ := r.instance.(*sharedInstance)
	b.unlockRecord(key(binding), r)
	if revision == "" || !audit {
		return 0, fmt.Errorf("binding's committed exec route is not Audit")
	}
	// attest checks the revision again under the record lock.
	generation, err := b.attest(ctx, binding, revision, true)
	if err != nil && instance != nil {
		// Under the record lock, which waits no longer than ctx: a native
		// update holds the instance's and the session's locks for its whole
		// publication. Not locked in time: the next attempt reads it.
		if r, _, lockErr := b.lockRecord(ctx, binding, false); lockErr == nil && r != nil {
			withdrawn := instance.withdrawn(ctx)
			b.unlockRecord(key(binding), r)
			if withdrawn != nil {
				err = errors.Join(err, terminalBindingError(withdrawn))
			}
		}
	}
	return generation, err
}

// fullExecMapReporter is a FullInstance that reports whether its committed
// publication runs without the executable-mapping gate (sharedInstance).
type fullExecMapReporter interface {
	ExecMappingsNotEnforceable() bool
}

func (b *FullBackend) Replace(ctx context.Context, binding sandboxpolicy.Binding, plan sandboxpolicy.Plan) (result sandboxpolicy.ReplaceResult, resultErr error) {
	k := key(binding)
	caller := ctx // without the bounds below
	// The startup bound also bounds queueing; established owners get the shorter
	// native-operation bound after acquiring their own record.
	ctx, cancel := context.WithTimeout(ctx, FullStartupTimeout)
	defer cancel()
	r, drainSequence, err := b.lockRecord(ctx, binding, true)
	if err != nil {
		return sandboxpolicy.ReplaceResult{ProtectionUnconfirmed: true}, err
	}
	defer func() { b.unlockRecord(k, r) }()
	// The publication table (sharedengine.go, publishLocked): a guard that
	// refenced the child for a publication that then did not commit
	// (refused, unknown or pending) leaves the child without its handover,
	// so the fence denies every exec until a commit's VerifyAndMove hands it
	// back: the binding is unconfirmed, never "last-good enforced".
	dropped := false
	defer func() {
		if dropped && !result.Committed {
			result.ProtectionUnconfirmed = true
		}
	}()
	// The executable-mapping gate's state of the committed publication
	// (shared engine): read under the record lock.
	defer func() {
		if m, ok := r.instance.(fullExecMapReporter); ok && result.Committed {
			result.ExecMappingsNotEnforceable = m.ExecMappingsNotEnforceable()
		}
	}()
	if r.instance != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, b.operationTimeout)
		defer cancel()
	}
	ctx, cancelOperation := context.WithCancel(ctx)
	b.mu.Lock()
	if b.closed || b.records[k] != r || r.drainSequence != drainSequence {
		b.mu.Unlock()
		cancelOperation()
		return sandboxpolicy.ReplaceResult{ProtectionUnconfirmed: true}, fmt.Errorf("binding is draining")
	}
	r.cancel = cancelOperation
	draining := r.draining
	b.mu.Unlock()
	defer cancelOperation()
	defer func() {
		// A terminal binding is Audit only while both its latched route
		// (its first and refused plans Audit-only, IG's refusal not
		// Strict; see sharedInstance.endLocked) and the current plan are
		// Audit-only: the plan may have changed since the refusal (Audit
		// to Strict, or Strict to Audit with a latched Strict route). A
		// refused rebind has no latched route of this agent to vouch for,
		// so it is never Audit.
		latchedAudit, cause := fullTerminal(r.instance)
		audit := cause != nil && latchedAudit && sandboxpolicy.ExecPlanAuditOnly(plan)
		if cause != nil {
			// A terminal binding has no root anchor to report: its policy's
			// Ready reason names it, ExecRootStatus no longer counts it.
			r.committed.Store(nil)
		}
		var terminal *sandboxpolicy.ExecBindingTerminalError
		if errors.As(resultErr, &terminal) {
			terminal.Audit = audit
		}
		if r.instance != nil {
			if r.retiring {
				result.ProtectionUnconfirmed = true
				return
			}
			if audit {
				// An Audit-only plan whose route IG withdrew: nothing
				// enforces and nothing remains to confirm
				// (ExecBindingTerminal), unless a protocol fault is latched.
				// A latched protocol fault is a cause of its own, beside the
				// terminal error (ProtectionUnconfirmed, not ExecBindingTerminal).
				if r.protocolFault {
					result.ProtectionUnconfirmed = true
					resultErr = errors.Join(resultErr, errTerminalProtocolFault)
				}
				return
			}
			checkCtx := ctx
			if r.pending == 0 && errors.Is(resultErr, fullruntime.ErrSharedRevisionNotCommitted) {
				// The backend's own bound on ctx may be what stopped the
				// revision: a check on it would fail without looking at the
				// previous route, which IG proved still in force. Only that
				// bound is renewed: the caller's cancel and deadline still
				// end the check.
				var cancel context.CancelFunc
				checkCtx, cancel = context.WithTimeout(caller, b.operationTimeout)
				defer cancel()
				// So do Withdraw and Close, also one that drained the
				// record before this check.
				b.mu.Lock()
				r.cancel = cancel
				if r.draining {
					cancel()
				}
				b.mu.Unlock()
			}
			var health error
			if tc, ok := r.instance.(fullTerminalChecker); ok && terminal != nil && !r.protocolFault {
				// The binding's own faults that IG's terminal refusal causes
				// belong to the terminal error (a restart is the fix); any
				// other cause stays beside it (ProtectionUnconfirmed).
				explained, other := tc.TerminalCheck(checkCtx)
				if explained != nil {
					terminal.Err = errors.Join(terminal.Err, explained)
				}
				result.ProtectionUnconfirmed = result.ProtectionUnconfirmed || explained != nil
				health = other
			} else {
				health = r.instance.Check(checkCtx)
			}
			result.ProtectionUnconfirmed = result.ProtectionUnconfirmed || r.protocolFault || health != nil
			resultErr = errors.Join(resultErr, health)
		} else if terminal != nil {
			// A rebind IG refused (the cgroup is withdrawn): no route of
			// this agent can confirm anything.
			result.ProtectionUnconfirmed = true
		}
	}()
	if !sameFullBindingMetadata(r.binding, binding) {
		return result, fmt.Errorf("binding metadata changed for persistent identity")
	}
	if r.retiring || draining {
		r.retiring = true
		if err := b.stop(ctx, k, r); err != nil {
			return result, err
		}
		// Successful retirement is a new ownership lifetime, not a reopening of
		// the old record. Both queued Replace and Withdraw calls retain the old
		// pointer and must fail revalidation rather than touch the replacement.
		b.mu.Lock()
		if b.closed || b.records[k] != r || r.drainSequence != drainSequence || ctx.Err() != nil {
			b.mu.Unlock()
			return sandboxpolicy.ReplaceResult{ProtectionUnconfirmed: true}, errors.Join(fmt.Errorf("binding ownership changed during retirement"), ctx.Err())
		}
		next := &fullRecord{binding: r.binding, cancel: cancelOperation}
		next.mu.Lock()
		b.records[k] = next
		r.cancel = nil
		b.mu.Unlock()
		r.mu.Unlock()
		r = next
	}
	if _, terminal := fullTerminal(r.instance); terminal != nil {
		// IG never publishes this binding again: publish nothing, and drop
		// any candidate the instance has already discarded.
		if r.pending != 0 && r.instance.PendingGeneration() == 0 {
			if err := r.dropPending(); err != nil {
				r.protocolFault = true
				return sandboxpolicy.ReplaceResult{ProtectionUnconfirmed: true}, errors.Join(terminalBindingError(terminal), err)
			}
			r.pending = 0
			r.pendingRevision = ""
		}
		return result, errors.Join(terminalBindingError(terminal), pendingError(r))
	}
	if r.protocolFault && r.revision == "" && r.pending != 0 {
		// A first publication IG committed with a protocol fault: neither
		// resumed (IG has nothing pending) nor superseded, and the record
		// is not stopped (R6): unconfirmed until the container restarts.
		return sandboxpolicy.ReplaceResult{ProtectionUnconfirmed: true}, errFirstPublicationFault
	}
	if r.pending != 0 && r.pendingRevision != plan.Revision && r.instance.Generation() != r.pending {
		// An uncommitted candidate is not authority to publish a now-superseded
		// revision. Abort its staging before considering the current request.
		aborter, ok := r.instance.(FullPendingAborter)
		if !ok {
			return sandboxpolicy.ReplaceResult{ProtectionUnconfirmed: true}, fmt.Errorf("superseded pending publication cannot be safely aborted")
		}
		// A switch plan (Plan.ExecClassChange) keeps the Strict handover
		// (beforeNativeUpdate): the aborted publication's outcome is
		// unknown, and a refence would deny every exec until the weaken.
		if d, err := b.beforeNativeUpdate(ctx, r, plan); err != nil {
			return sandboxpolicy.ReplaceResult{ProtectionUnconfirmed: true}, err
		} else {
			dropped = dropped || d
		}
		if err := aborter.AbortPending(ctx); err != nil {
			return sandboxpolicy.ReplaceResult{ProtectionUnconfirmed: true}, err
		}
		if r.instance.PendingGeneration() != 0 {
			return sandboxpolicy.ReplaceResult{ProtectionUnconfirmed: true}, fmt.Errorf("superseded publication remains pending after abort")
		}
		if err := r.dropPending(); err != nil {
			r.protocolFault = true
			return sandboxpolicy.ReplaceResult{ProtectionUnconfirmed: true}, err
		}
		r.pending = 0
		r.pendingRevision = ""
	}
	if r.pending != 0 {
		// The pending publication is plan's (the superseded one was
		// aborted above): resuming a switch keeps the Strict handover. The
		// guard follows the pending publication's intent, which a
		// same-revision plan may not carry.
		plan.ExecClassChange = r.pendingClassChange
		if d, err := b.beforeNativeUpdate(ctx, r, plan); err != nil {
			return sandboxpolicy.ReplaceResult{ProtectionUnconfirmed: true}, err
		} else if dropped = dropped || d; d && plan.ExecClassChange {
			// The guard refenced the child: the pending publication
			// carries the intent, and IG could switch the route to Audit
			// next to a child bound to no route. Refused, not resumed.
			return sandboxpolicy.ReplaceResult{ProtectionUnconfirmed: true}, errClassChangeHandoverDropped
		}
		publication, err := r.instance.Resume(ctx)
		if e := b.publication(r, publication); e != nil {
			err = errors.Join(err, e)
		}
		if r.revision == plan.Revision {
			result.Committed = true
			result.ActiveRevision = r.revision
		}
		if err != nil || r.pending != 0 {
			return result, errors.Join(err, pendingError(r))
		}
	}
	if r.instance != nil && r.revision == plan.Revision {
		return sandboxpolicy.ReplaceResult{Committed: true, ActiveRevision: r.revision}, nil
	}
	b.mu.Lock()
	if b.sequence == math.MaxUint64 {
		b.mu.Unlock()
		return result, fmt.Errorf("full generation exhausted")
	}
	b.sequence++
	generation := b.sequence
	b.mu.Unlock()
	var epochs map[string]uint64
	if r.instance != nil {
		epochs = r.instance.Epochs()
	}
	program, err := CompileFull(binding, plan, generation, epochs)
	if err != nil {
		return result, err
	}
	if shared, ok := b.engine.(*SharedEngine); ok {
		if err := shared.checkPolicySize(plan, program); err != nil {
			return result, err
		}
	}
	if r.instance == nil {
		catalog := NewFullVerdictCatalog(binding)
		if engine, ok := b.engine.(sharedAuditFaultEngine); ok {
			catalog.sharedAuditFaults = engine.decodesSharedAuditFaults()
		}
		if err := catalog.Stage(generation, plan, program); err != nil {
			return result, err
		}
		if err := b.retainNativeBinding(ctx, r, plan.Revision); err != nil {
			return result, err
		}
		var lease FullBindingLease
		lease, err = b.source.Prepare(ctx, binding)
		if err != nil || lease == nil {
			if lease != nil {
				r.lease, r.retiring = lease, true
				err = errors.Join(err, b.stop(ctx, k, r))
			}
			if lease == nil {
				err = errors.Join(err, fmt.Errorf("trusted source returned no binding lease"))
			}
			return result, err
		}
		r.lease, r.catalog, r.pending, r.pendingRevision, r.pendingPolicies = lease, catalog, generation, plan.Revision, planPolicies(plan)
		r.pendingAudit = sandboxpolicy.ExecPlanAuditOnly(plan)
		// Acquisition is synchronous during Start. Ownership transfers exactly once;
		// a failure before Acquire leaves the lease here for ordered cleanup.
		acquire := func(ctx context.Context) (fullruntime.BindingLease, error) {
			if r.lease == nil {
				return nil, fmt.Errorf("binding lease already transferred")
			}
			owned := r.lease
			r.lease = nil
			return owned, nil
		}
		origins := lease.ImageOrigins()
		// A new instance has no committed root state until it commits.
		r.committed.Store(nil)
		r.instance, err = b.engine.Start(ctx, fmt.Sprintf("sandbox-full-%d-%d", binding.CgroupID, generation), FullStartConfig{Binding: binding, Program: program, Acquire: acquire, ImageOrigins: origins, Plan: plan}, func(raw RawFullVerdict) {
			verdict, e := catalog.Decode(raw)
			if e != nil {
				e = fmt.Errorf("%w: %w", ErrVerdictDecode, e)
			} else if b.receiver != nil {
				e = b.receiver.ReportVerdict(context.Background(), verdict)
			}
			if e != nil && b.onError != nil {
				b.onError(e)
			}
		})
		if err != nil || r.instance == nil {
			r.retiring = true
			if err == nil {
				err = fmt.Errorf("full engine returned no instance")
			} else if r.instance == nil && sharedTerminal(err) {
				// IG refused the rebind of a withdrawn cgroup: terminal for
				// the container's lifetime, refused again at each refresh.
				err = terminalBindingError(err)
			}
			return result, errors.Join(err, b.stop(ctx, k, r))
		}
		publication, e := r.instance.Activate(ctx)
		err = errors.Join(e, b.publication(r, publication))
	} else {
		if d, err := b.beforeNativeUpdate(ctx, r, plan); err != nil {
			return sandboxpolicy.ReplaceResult{ProtectionUnconfirmed: true}, err
		} else if dropped = dropped || d; d {
			// The guard refenced the child: never ask IG for the class
			// change next to a child bound to no route. Without the
			// intent IG refuses Strict to Audit and the route stays.
			plan.ExecClassChange = false
		}
		if err = r.catalog.Stage(generation, plan, program); err != nil {
			return result, err
		}
		r.pending = generation
		r.pendingRevision = plan.Revision
		r.pendingPolicies = planPolicies(plan)
		r.pendingAudit = sandboxpolicy.ExecPlanAuditOnly(plan)
		r.pendingClassChange = plan.ExecClassChange
		var publication fullruntime.PublicationResult
		var e error
		if updater, ok := r.instance.(FullPlanUpdater); ok {
			publication, e = updater.UpdatePlan(ctx, plan, program)
		} else {
			publication, e = r.instance.Update(ctx, program)
		}
		err = errors.Join(e, b.publication(r, publication))
	}
	if r.revision == plan.Revision {
		result.Committed = true
		result.ActiveRevision = r.revision
	}
	if _, cause := fullTerminal(r.instance); r.revision == "" && r.pending == 0 && cause == nil {
		r.retiring = true
		err = errors.Join(err, b.stop(ctx, k, r))
	}
	return result, errors.Join(err, pendingError(r))
}

// fullTerminal reports whether the instance's latched route can only audit
// and its latched terminal refusal (FullTerminalReporter), or nil.
func fullTerminal(instance FullInstance) (bool, error) {
	if reporter, ok := instance.(FullTerminalReporter); ok {
		return reporter.TerminalError()
	}
	return false, nil
}

// errTerminalProtocolFault: a terminal Audit binding whose record latched
// a protocol fault; the health check is skipped, so this names it.
var errTerminalProtocolFault = errors.New("exec binding protocol fault latched; protection unconfirmed until the container restarts")

// fullTerminalChecker is an instance whose Check splits, for a terminal
// binding, the faults IG's refusal explains from the other ones
// (sharedInstance.TerminalCheck).
type fullTerminalChecker interface {
	TerminalCheck(context.Context) (explained, other error)
}

// fullLatchedReporter is an instance that reports the backend generation of
// a revision IG could not decide and then latched (sharedInstance): the
// kernel may run it for the binding's life.
type fullLatchedReporter interface {
	LatchedGeneration() uint64
}

// dropPending ends r.pending in the catalog: Abort, or Retain when the
// instance reports it latched, so the route's late verdicts still decode.
func (r *fullRecord) dropPending() error {
	if l, ok := r.instance.(fullLatchedReporter); ok && r.pending != 0 && l.LatchedGeneration() == r.pending {
		return r.catalog.Retain(r.pending)
	}
	return r.catalog.Abort(r.pending)
}

func pendingError(r *fullRecord) error {
	if r.pending != 0 {
		if l, ok := r.instance.(fullLatchedReporter); ok && l.LatchedGeneration() == r.pending {
			// Never finalized: no "finalized at the next refresh" text.
			return &sandboxpolicy.PublicationLatchedError{Generation: r.pending}
		}
		return fmt.Errorf("full publication %d requires finalization: %w", r.pending, sandboxpolicy.ErrPublicationPending)
	}
	return nil
}

// errFirstPublicationFault: IG committed a binding's first publication and
// node-agent saw a protocol fault. The route IG runs is kept (stopping the
// record would withdraw it, and IG refuses the cgroup's rebind), its
// publication stays pending, and the binding is unconfirmed for the
// record's life: nothing is resumed or published until the container
// restarts.
var errFirstPublicationFault = errors.New("the binding's first publication committed in IG with a protocol fault: it stays unconfirmed until the container restarts")

// settleCatalog, after IG committed an update with a protocol fault, leaves
// nothing pending, so the next publication can stage. known: IG committed
// r.pending's plan, so its provenance is committed (never Abort a committed
// publication); after a generation mismatch which plan IG committed is
// unknown, so nothing is committed. Any generation still pending is
// dropped. A first publication is never settled (errFirstPublicationFault).
func (r *fullRecord) settleCatalog(known bool) error {
	var err error
	if known {
		err = r.catalog.Commit(r.pending)
	}
	if g := r.catalog.Pending(); g != 0 {
		err = errors.Join(err, r.catalog.Abort(g))
	}
	r.pending, r.pendingRevision = 0, ""
	return err
}

func (b *FullBackend) publication(r *fullRecord, p fullruntime.PublicationResult) (err error) {
	defer func() {
		if err != nil {
			r.protocolFault = true
		}
	}()
	b.mu.Lock()
	recorder, _ := b.nativeChangeGuard.(NativeClassRecorder)
	b.mu.Unlock()
	if p.Committed {
		// IG committed: the fence learns the route's class before any
		// protocol-fault return below, or it would refence a Strict child
		// next to a route that may run Audit (R1). A fault latches
		// protocolFault (unconfirmed for the record's life); nothing stays
		// pending for a Resume that IG would refuse ("nothing pending").
		if p.Generation != r.pending || r.instance.Generation() != r.pending {
			// Which plan IG committed is unknown.
			if recorder != nil && r.pendingAudit {
				recorder.NativeOutcomeUnknown(r.binding)
			}
			err := fmt.Errorf("native publication generation mismatch")
			if r.revision == "" {
				return errors.Join(err, errFirstPublicationFault)
			}
			if r.instance.PendingGeneration() == 0 {
				err = errors.Join(err, r.settleCatalog(false))
			}
			return err
		}
		if recorder != nil {
			recorder.NativeCommitted(r.binding, r.pendingAudit)
		}
		if err := r.catalog.Commit(r.pending); err != nil {
			if r.revision == "" {
				return errors.Join(err, errFirstPublicationFault)
			}
			return errors.Join(err, r.settleCatalog(true))
		}
		r.revision, r.committedAudit = r.pendingRevision, r.pendingAudit
		r.committed.Store(&fullCommitted{policies: r.pendingPolicies, instance: r.instance, audit: r.pendingAudit})
	}
	if r.instance.PendingGeneration() == 0 {
		if !p.Committed {
			if err := r.dropPending(); err != nil {
				return err
			}
		}
		r.pending = 0
		r.pendingRevision = ""
	} else if r.instance.PendingGeneration() != r.pending {
		return fmt.Errorf("native pending generation mismatch")
	} else if r.pendingAudit && recorder != nil {
		recorder.NativeOutcomeUnknown(r.binding)
	}
	return nil
}
func (b *FullBackend) stop(ctx context.Context, _ identity, r *fullRecord) (err error) {
	ctx, cancel := context.WithTimeout(ctx, b.operationTimeout)
	defer cancel()
	defer func() {
		if err != nil {
			b.backoffRetired(r)
		}
	}()
	if r.instance != nil || r.lease != nil {
		if err := b.beforeNativeChange(ctx, r); err != nil {
			return err
		}
	}
	if r.instance != nil {
		if err := r.instance.Stop(ctx); err != nil {
			return err
		}
		b.retainKernelCounters(r.instance)
		r.instance = nil
		// A stopped instance reports no root state (ExecRootStatus).
		r.committed.Store(nil)
	}
	if r.lease != nil {
		if err := r.lease.Close(); err != nil {
			return err
		}
		r.lease = nil
	}
	r.releaseIfEmpty()
	return nil
}

// lockFullMutex permits canceled waiters to leave without spawning lock goroutines.
func lockFullMutex(ctx context.Context, mu *sync.Mutex) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if mu.TryLock() {
		return nil
	}
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
		if mu.TryLock() {
			return nil
		}
	}
}

// lockRecord snapshots the drain sequence before waiting. Only a fresh Replace
// may reconcile a draining record; pre-drain waiters and Attest cannot reopen it.
func (b *FullBackend) lockRecord(ctx context.Context, binding sandboxpolicy.Binding, create bool) (*fullRecord, uint64, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	k := key(binding)
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, 0, fmt.Errorf("backend closed")
	}
	r := b.records[k]
	if create {
		b.started = true
	}
	if r == nil && create {
		if len(b.records) >= FullBackendMaxBindings {
			b.mu.Unlock()
			return nil, 0, fmt.Errorf("full binding ownership capacity exceeded")
		}
		for other := range b.records {
			if other != k && other.cgroup == k.cgroup {
				b.mu.Unlock()
				return nil, 0, fmt.Errorf("cgroup is still owned by another binding")
			}
		}
		// Keep the immutable scalar identity for lifecycle guards, including Close.
		// Selection labels are deliberately not retained or shared with callbacks.
		r = &fullRecord{binding: sandboxpolicy.Binding{
			PodUID: binding.PodUID, KubeletPodUID: binding.KubeletPodUID, Namespace: binding.Namespace, PodName: binding.PodName,
			ContainerName: binding.ContainerName, Kind: binding.Kind,
			Runtime: binding.Runtime, ContainerID: binding.ContainerID,
			CgroupID: binding.CgroupID, CgroupPath: binding.CgroupPath,
			PID: binding.PID, MountNamespace: binding.MountNamespace,
		}}
		// Lock before publishing the reservation, so no waiter can overtake its creator.
		r.mu.Lock()
		b.records[k] = r
		b.mu.Unlock()
		return r, 0, nil
	}
	var drainSequence uint64
	if r != nil {
		drainSequence = r.drainSequence
	}
	b.mu.Unlock()
	if r == nil {
		return nil, 0, nil
	}
	if err := lockFullMutex(ctx, &r.mu); err != nil {
		return nil, 0, err
	}
	b.mu.Lock()
	valid := !b.closed && b.records[k] == r && r.drainSequence == drainSequence && (create || !r.draining)
	b.mu.Unlock()
	if !valid {
		r.mu.Unlock()
		return nil, 0, fmt.Errorf("binding ownership changed or is draining")
	}
	return r, drainSequence, nil
}

// Drop an empty reservation only after native cleanup; stale waiters retain the
// old pointer and cannot operate on or delete a newly admitted identity.
func (b *FullBackend) unlockRecord(k identity, r *fullRecord) {
	r.releaseIfEmpty()
	b.mu.Lock()
	r.cancel = nil
	if b.records[k] == r && r.instance == nil && r.lease == nil {
		delete(b.records, k)
	}
	b.mu.Unlock()
	r.mu.Unlock()
}

func (b *FullBackend) Withdraw(ctx context.Context, binding sandboxpolicy.Binding) (sandboxpolicy.WithdrawResult, error) {
	ctx, cancel := context.WithTimeout(ctx, b.operationTimeout)
	defer cancel()
	k := key(binding)
	b.mu.Lock()
	r := b.records[k]
	if r == nil || !sameFullBindingMetadata(r.binding, binding) {
		b.mu.Unlock()
		return sandboxpolicy.WithdrawResult{Committed: true}, nil
	}
	if r.drainSequence == math.MaxUint64 {
		b.mu.Unlock()
		return sandboxpolicy.WithdrawResult{ProtectionUnconfirmed: true}, fmt.Errorf("binding withdrawal sequence exhausted")
	}
	r.drainSequence++
	r.draining = true
	if r.cancel != nil {
		r.cancel()
	}
	b.mu.Unlock()
	if err := lockFullMutex(ctx, &r.mu); err != nil {
		return sandboxpolicy.WithdrawResult{ProtectionUnconfirmed: true}, err
	}
	defer b.unlockRecord(k, r)
	b.mu.Lock()
	current := b.records[k] == r
	b.mu.Unlock()
	if !current {
		return sandboxpolicy.WithdrawResult{Committed: true}, nil
	}
	r.retiring = true
	if err := b.stop(ctx, k, r); err != nil {
		return sandboxpolicy.WithdrawResult{Committed: r.instance != nil && r.instance.Detached(), ProtectionUnconfirmed: true}, err
	}
	return sandboxpolicy.WithdrawResult{Committed: true}, nil
}

// Backoff of RetryRetired: the first retry after a failed stop waits
// retiredRetryMin, each further failure doubles it up to retiredRetryMax.
const (
	retiredRetryMin = 10 * time.Second
	retiredRetryMax = 5 * time.Minute
)

// backoffRetired delays RetryRetired's next stop of r after a failed stop
// (by any caller, so a Withdraw and RetryRetired do not both stop it in one
// reconcile). Runs with r.mu held, never under b.mu.
func (b *FullBackend) backoffRetired(r *fullRecord) {
	now := time.Now
	if b.now != nil {
		now = b.now
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	r.retryDelay = min(max(2*r.retryDelay, retiredRetryMin), retiredRetryMax)
	r.retryAt = now().Add(r.retryDelay)
}

// RetryRetired retries the stop of every retiring record with no attached
// route left that still holds something: a lease whose Close failed (after
// the instance stopped, or after a failed Prepare or Start in a Replace
// that never committed), or an instance that reports it is detached. Such
// a record keeps its reservation (FullBackendMaxBindings) until the stop
// succeeds. The backend owns these records: they are retried also after
// the caller forgot the binding (its container exited), with backoff per
// record after any failed stop (backoffRetired). A retirement whose
// instance is still attached (the stop failed before the route detached)
// is never stopped here: the route is still live and its caller keeps it
// as last-good, also while exec is held, so only the caller's next call
// retries it. A record locked by another operation is skipped (that
// operation stops it), and so is one whose binding's exec is held (held,
// the caller's census check): its stop runs the native change guard,
// which refences. Failures go to onError. Each stop is bounded by the
// operation timeout.
func (b *FullBackend) RetryRetired(ctx context.Context, held func(sandboxpolicy.Binding) bool) {
	now := time.Now
	if b.now != nil {
		now = b.now
	}
	type due struct {
		k identity
		r *fullRecord
	}
	var list []due
	// retiring and instance are guarded by r.mu: checked once it is held.
	b.mu.Lock()
	if !b.closed {
		at := now()
		for k, r := range b.records {
			if !at.Before(r.retryAt) {
				list = append(list, due{k, r})
			}
		}
	}
	b.mu.Unlock()
	for _, d := range list {
		if !d.r.mu.TryLock() {
			continue
		}
		b.mu.Lock()
		current := !b.closed && b.records[d.k] == d.r
		b.mu.Unlock()
		// No attached route left: a lease only (the instance stopped, or
		// never started), or an instance that reports it is detached.
		attached := d.r.instance != nil && !d.r.instance.Detached()
		if !current || !d.r.retiring || attached || (d.r.instance == nil && d.r.lease == nil) || (held != nil && held(d.r.binding)) {
			d.r.mu.Unlock()
			continue
		}
		err := b.stop(ctx, d.k, d.r)
		b.unlockRecord(d.k, d.r)
		if err != nil && b.onError != nil {
			b.onError(fmt.Errorf("exec binding %s: stop of the withdrawn route: %w", d.r.binding.ContainerID, err))
		}
	}
}

func (b *FullBackend) Close(ctx context.Context) error {
	if err := lockFullMutex(ctx, &b.closeMu); err != nil {
		return err
	}
	defer b.closeMu.Unlock()
	b.mu.Lock()
	b.closed = true
	records := make(map[identity]*fullRecord, len(b.records))
	for k, r := range b.records {
		records[k] = r
		r.draining = true
		if r.cancel != nil {
			r.cancel()
		}
	}
	b.mu.Unlock()
	var errs []error
	for k, r := range records {
		if err := lockFullMutex(ctx, &r.mu); err != nil {
			errs = append(errs, err)
			continue
		}
		r.retiring = true
		errs = append(errs, b.stop(ctx, k, r))
		b.unlockRecord(k, r)
	}
	if !b.engineClosed {
		var err error
		// Also after a failed stop: the engine itself refuses to close while
		// it owns a binding, so a route that may still be bound stays enforced.
		if closer, ok := b.engine.(FullEngineCloser); ok {
			err = closer.Close(ctx)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("close exec engine: %w", err))
		} else {
			b.engineClosed = true
		}
	}
	return errors.Join(errs...)
}

func addKernelCounters(total *KernelEventTotals, counters fullruntime.KernelEventCounters) {
	total.Submitted += counters.Submitted
	total.Lost += counters.Lost
	total.ObservationErrors += counters.ObservationErrors
}

func instanceKernelCounters(instance FullInstance) (fullruntime.KernelEventCounters, error) {
	source, ok := instance.(FullKernelCounterSource)
	if !ok {
		return fullruntime.KernelEventCounters{}, fmt.Errorf("instance kernel counters unavailable")
	}
	return source.KernelEventCounters()
}

// Called exactly once before dropping an instance. Never accept a live sample
// as a final lifetime total, and never let telemetry errors block withdrawal.
func (b *FullBackend) retainKernelCounters(instance FullInstance) {
	counters, err := instanceKernelCounters(instance)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.retiredInstances++
	if err != nil || !counters.Final {
		b.retiredUnavailable++
	}
	addKernelCounters(&b.retiredCounters, counters)
}

// KernelEventStats reads telemetry only; it does not check/repair enforcement.
// Errors describe incomplete totals, never successful zero-loss observations.
func (b *FullBackend) KernelEventStats(ctx context.Context) (KernelEventStats, error) {
	if err := ctx.Err(); err != nil {
		return KernelEventStats{}, err
	}
	// Acquire a consistent registry/retirement snapshot without waiting for any
	// record while holding the registry lock (record operations take reverse order).
	var records []*fullRecord
	var result KernelEventStats
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		if err := lockFullMutex(ctx, &b.mu); err != nil {
			return KernelEventStats{}, err
		}
		complete := true
		for _, r := range b.records {
			if !r.mu.TryLock() {
				complete = false
				break
			}
			records = append(records, r)
		}
		if complete {
			result = KernelEventStats{Retired: b.retiredCounters, RetiredInstances: b.retiredInstances, RetiredUnavailable: b.retiredUnavailable}
			b.mu.Unlock()
			break
		}
		for _, r := range records {
			r.mu.Unlock()
		}
		records = nil
		b.mu.Unlock()
		select {
		case <-ctx.Done():
			return KernelEventStats{}, ctx.Err()
		case <-ticker.C:
		}
	}
	defer func() {
		for _, r := range records {
			r.mu.Unlock()
		}
	}()
	var errs []error
	if result.RetiredUnavailable != 0 {
		errs = append(errs, fmt.Errorf("kernel counters unavailable for %d retired instances", result.RetiredUnavailable))
	}
	for _, record := range records {
		if record.instance == nil {
			continue
		}
		result.OwnedInstances++
		if err := ctx.Err(); err != nil {
			return KernelEventStats{}, err
		}
		counters, err := instanceKernelCounters(record.instance)
		addKernelCounters(&result.Owned, counters)
		if err != nil {
			result.OwnedUnavailable++
			errs = append(errs, err)
			continue
		}
	}
	return result, errors.Join(errs...)
}

func sameFullBindingMetadata(a, b sandboxpolicy.Binding) bool {
	return a.PodUID == b.PodUID && a.KubeletPodUID == b.KubeletPodUID && a.Namespace == b.Namespace && a.PodName == b.PodName && a.ContainerName == b.ContainerName && a.Kind == b.Kind
}
