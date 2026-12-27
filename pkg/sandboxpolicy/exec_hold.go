package sandboxpolicy

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"k8s.io/apimachinery/pkg/types"
)

// DefaultExecHoldGrace is the default of Options.ExecHoldGrace
// (sandboxPolicyExecHoldGrace).
const DefaultExecHoldGrace = 5 * time.Minute

// ExecHoldModeChange is the Ready reason of an exec policy that selects a
// running container whose held exec route was withdrawn because the policy
// came back in the other exec class (Audit or Strict): IG refuses a class
// change on a live route. Exec coverage of that container returns when it
// restarts.
const ExecHoldModeChange = "ExecHoldModeChange"

// ExecHoldExpired is the Ready reason of an exec policy that selects a
// running container whose held exec route was withdrawn at the end of its
// hold. Exec coverage of that container returns when it restarts.
const ExecHoldExpired = "ExecHoldExpired"

// execHoldKind is the kind of the synthetic policy identity of a held exec
// binding. It names no Kubernetes object: no status is written for it, and
// no policy's status counts it as its own binding. It publishes under the
// route's native ID (CompiledPolicy.NativeID).
const execHoldKind = "ExecBindingHold"

// execHoldEnd says how a hold ended. A hold that ended by expiry or class
// change stays recorded for the binding's lifetime: its route is withdrawn
// for the cgroup's life, so the binding's exec is never published or
// classified again (execTerminal). A hold whose policy came back is removed
// once that policy commits.
type execHoldEnd int

const (
	execHoldActive execHoldEnd = iota
	// execHoldExpired: the grace period passed.
	execHoldExpired
	// execHoldModeChanged: an exec policy came back in the other class.
	execHoldModeChanged
)

// execHold is a running container's exec binding kept as an allow-all
// revision in its class after its exec section or policy was removed
// (Options.ExecHoldGrace). An exec policy of the same class back within the
// hold is published on the live route, under the same native ID.
type execHold struct {
	// strict is the class of the exec plan the hold replaced
	// (!ExecPlanAuditOnly): the held revision keeps it.
	strict   bool
	rootRole string
	since    time.Time
	until    time.Time
	end      execHoldEnd
	// committed: the held revision committed (status reports only then).
	committed bool
	// withdrawn: the hold ended and the held route's withdrawal committed
	// (or there was no route left): exec is terminal for the binding.
	withdrawn bool
	// fencePending: the native withdrawal committed but the fence child
	// is not Off yet (ExecFence.Withdrawn failed, or the withdrawal was not
	// confirmed); it is retried at each refresh until it succeeds.
	fencePending bool
	// withdrawUnconfirmed: the native withdrawal committed but was not
	// confirmed: the retry withdraws the exec section again, and the fence
	// child is set Off only once a withdrawal is confirmed.
	withdrawUnconfirmed bool
}

func (h execHold) class() string {
	if h.strict {
		return "Strict"
	}
	return "Audit"
}

func (c *Controller) now() time.Time {
	if c.options.Now != nil {
		return c.options.Now()
	}
	return time.Now()
}

// execPolicies returns the policies of plan that reach exec (carriesExec,
// the test SectionBackend.split uses).
func execPolicies(plan Plan) []CompiledPolicy {
	var out []CompiledPolicy
	for _, p := range plan.Policies {
		if p.carriesExec() {
			out = append(out, p)
		}
	}
	return out
}

// nativeOf is the policy ID p publishes under.
func nativeOf(p CompiledPolicy) types.UID {
	if p.NativeID != "" {
		return p.NativeID
	}
	return p.Identity.UID
}

// withoutExec is plan with no exec section: a policy that has another
// section keeps it, a policy with only exec is dropped.
func withoutExec(plan Plan) Plan {
	var policies []CompiledPolicy
	for _, p := range plan.Policies {
		if !p.carriesExec() {
			policies = append(policies, p)
			continue
		}
		if p.Privilege == nil && p.Network == nil && p.File == nil {
			continue
		}
		p.Exec, p.importsExec, p.execPlaceholder, p.NativeID, p.Revision = api.ExecSection{}, false, false, "", ""
		p.Revision = digest(p)
		policies = append(policies, p)
	}
	return Plan{Revision: digest(policies), Policies: policies}
}

// execHoldRule is the held policy's one rule. IG refuses a shared policy
// with no rule cell ("compiled shared policy has no rule"), so an allow-all
// revision needs one. It allows a path, under a default that already
// allows everything, so it changes no decision.
var execHoldRule = api.ExecRule{
	Rule:   api.Rule{Name: "exec-hold", Action: api.ActionAllow},
	Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/.kubescape-exec-hold"}}},
}

// heldPolicy is the allow-all exec policy of a hold: one policy (the shared
// engine binds a single exec policy), in the class of the plan it replaced.
// Its identity is synthetic and stable per binding, so each reconcile of
// the hold publishes the same revision; applyNativeID gives it the route's
// native ID.
func heldPolicy(key string, h execHold) CompiledPolicy {
	mode := api.ModeAudit
	if h.strict {
		mode = api.ModeEnforce
	}
	p := CompiledPolicy{
		Identity: PolicyIdentity{Kind: execHoldKind, Name: "exec-hold", UID: types.UID("exec-hold-" + digest(key))},
		Mode:     mode,
		RootRole: h.rootRole,
		Exec:     api.ExecSection{Default: api.ActionAllow, Rules: []api.ExecRule{execHoldRule}},
	}
	p.Revision = digest(p)
	return p
}

// withHeld adds the held policy to b's plan.
func withHeld(key string, b preparedExecBinding, h execHold) preparedExecBinding {
	policies := append(append([]CompiledPolicy(nil), b.plan.Policies...), heldPolicy(key, h))
	b.plan = Plan{Revision: digest(policies), Policies: policies}
	b.held = &h
	return b
}

// holdExec applies the exec hold to a prepared binding (see
// Options.ExecHoldGrace and docs/features/sandbox-policy.md, "Exec binding
// hold"). It starts a hold when a valid input removes every exec policy of a
// binding whose committed plan has one, keeps the held allow-all revision in
// the plan while the hold lasts, publishes an exec policy of the same class
// that comes back before the deadline on the live route, and ends the hold
// otherwise. An end with no exec policy takes the usual withdrawal; an end
// with an exec policy (other class, or past the deadline) withdraws the held
// route without ever classifying or publishing that policy's exec
// (holdWithdraw), and from then on exec is terminal for the binding
// (execTerminal). Callers hold c.mu.
func (c *Controller) holdExec(ctx context.Context, key string, b preparedExecBinding, now time.Time) preparedExecBinding {
	h, has := c.execHolds[key]
	newExec := execPolicies(b.plan)
	if has && h.end != execHoldActive {
		if !h.withdrawn && (!b.hasOld || len(b.old.committedExec()) == 0) {
			h.withdrawn = true // nothing of the held route is left
			c.execHolds[key] = h
		}
		switch {
		case h.withdrawn:
			b.execTerminal, b.holdFenceRetry = true, h.fencePending
			if len(newExec) > 0 {
				b.plan = withoutExec(b.plan)
				b.holdRefusal = errExecHoldEnded(c.bindings[key], h)
			}
		case h.end == execHoldExpired && len(newExec) == 0:
			// The usual withdrawal (no exec policy) is retried as is.
		default:
			// The held route's withdrawal did not commit yet: retry it.
			b.plan, b.held, b.holdWithdraw = b.old.plan, &h, true
			b.holdRefusal = errExecHoldEnded(c.bindings[key], h)
		}
		return b
	}
	binding := c.bindings[key]
	if has {
		if sw := c.execSwitches[key]; len(newExec) > 0 && sw.toStrict && sw.unknown && !sw.ended && auditToStrict(!h.strict, h.rootRole, b.plan) {
			// The held Audit route's switch to Strict has an unknown
			// outcome: resume it with the Strict plan (markClassChange),
			// with no census (IG has no committed route to read while it
			// is pending), also past the deadline (the publication is in
			// flight; its outcome decides), for at most one more grace.
			// The hold ends when it commits.
			if now.Before(h.until.Add(c.options.ExecHoldGrace)) {
				b.held, b.holdRestore = &h, true
				return b
			}
			// Still unknown one grace past the deadline: the switch ends
			// unknown (RestartRequired, no claim either way, never
			// resumed), and the hold expires below and is withdrawn, as
			// any other hold past its deadline.
			sw.ended = true
			c.execSwitches[key] = sw
			logger.L().Warning("sandbox policy: exec switch to Strict of a held binding still has an unknown outcome one grace past the hold's deadline; ending it, exec coverage is confirmed again when the container restarts", helpers.String("pod", binding.Namespace+"/"+binding.PodName), helpers.String("container", binding.ContainerName))
		}
		if len(newExec) > 0 {
			if !ExecPlanAuditOnly(Plan{Policies: newExec}) == h.strict && now.Before(h.until) {
				// Published on the live route; the hold ends when it commits.
				b.held, b.holdRestore = &h, true
				return b
			}
			if now.Before(h.until) && strictToAudit(h.strict, h.rootRole, b.plan) && c.execModeSwitchSupported() {
				if b.err != nil || !b.hasOld {
					// markClassChange sets no intent while a selected
					// policy failed (it may be Strict) or without the
					// live route: keep the held allow-all route and wait
					// for it within the hold, instead of a publication
					// the fence refuses until the hold ends withdrawn.
					b.plan = withoutExec(b.plan)
					b = withHeld(key, b, h)
					b.holdRefusal = errExecHoldSwitchWaits(binding, h)
					return b
				}
				// A held Strict route with an Audit policy back: switched
				// in place (markClassChange sets the intent); the hold
				// ends when its exec section commits, as above.
				b.held, b.holdRestore = &h, true
				return b
			}
			if now.Before(h.until) && auditToStrict(!h.strict, h.rootRole, b.plan) && c.execStrictSwitchSupported() {
				// A held Audit route with a Strict policy back (DESIGN 6.2,
				// Q12): switched in place when IG's census reads it
				// eligible (markClassChange sets the intent); otherwise the
				// allow-all Audit hold stays and the switch is retried at
				// each refresh until the hold's deadline, then the
				// ExecHoldExpired path.
				target, _ := strictExecTarget(b.plan)
				census, err := c.strictCensus(ctx, key, target.Identity.UID)
				if b.err == nil && b.hasOld && err == nil && census.Eligible() {
					b.held, b.holdRestore = &h, true
					return b
				}
				b.plan = withoutExec(b.plan)
				b = withHeld(key, b, h)
				if b.err == nil && b.hasOld {
					// The hold's plan has no switch to count later.
					c.reportCensusRefusal(key, census, err)
				}
				if b.err == nil && b.hasOld && censusUnread(census, err) {
					// No history read: not eligible this refresh only.
					b.holdRefusal = execHistoryUnreadState(routeHeld)
				} else if b.err == nil && b.hasOld {
					b.holdRefusal = &execModeSwitchState{reason: ExecModeSwitchRestartRequired, toStrict: true, census: census, route: routeHeld}
				} else {
					b.holdRefusal = errExecHoldSwitchWaits(binding, h)
				}
				return b
			}
			h.end = execHoldExpired
			// A Strict policy back over a held Audit route that this node
			// could switch ends at the deadline as expired (Q12): the class
			// was not what stopped it.
			if !ExecPlanAuditOnly(Plan{Policies: newExec}) != h.strict && !(auditToStrict(!h.strict, h.rootRole, b.plan) && c.execStrictSwitchSupported()) {
				h.end = execHoldModeChanged
			}
			c.execHolds[key] = h
			logger.L().Warning("sandbox policy: exec policy back after its hold ended or in the other class; withdrawing the held exec binding, exec coverage returns when the container restarts", helpers.String("pod", binding.Namespace+"/"+binding.PodName), helpers.String("container", binding.ContainerName), helpers.String("heldClass", h.class()))
			return c.holdExec(ctx, key, b, now)
		}
		if !now.Before(h.until) {
			h.end = execHoldExpired
			c.execHolds[key] = h
			logger.L().Info("sandbox policy: exec binding hold expired; withdrawing exec until the container restarts", helpers.String("pod", binding.Namespace+"/"+binding.PodName), helpers.String("container", binding.ContainerName), helpers.String("class", h.class()))
			return b
		}
		return withHeld(key, b, h)
	}
	if c.options.ExecHoldGrace <= 0 || !b.hasOld || b.err != nil || len(newExec) > 0 || b.old.protectionUnconfirmed || b.old.cleanupPending {
		return b
	}
	oldExec := b.old.committedExec()
	if len(oldExec) == 0 {
		return b
	}
	h = execHold{strict: !ExecPlanAuditOnly(Plan{Policies: oldExec}), rootRole: oldExec[0].RootRole, since: now, until: now.Add(c.options.ExecHoldGrace)}
	if c.execHolds == nil {
		c.execHolds = map[string]execHold{}
	}
	c.execHolds[key] = h
	logger.L().Info("sandbox policy: exec policy removed from a running container; holding its exec binding allow-all", helpers.String("pod", binding.Namespace+"/"+binding.PodName), helpers.String("container", binding.ContainerName), helpers.String("class", h.class()), helpers.String("until", h.until.UTC().Format(time.RFC3339)))
	return withHeld(key, b, h)
}

// applyNativeID gives the exec policies of b's plan the native ID of the
// binding's route: the ID of the first exec publication on it
// (ExecRouteID), kept for the binding's life. A merged route publishes
// under it too (igbackend mergeFull), also after the policy whose UID it is
// is removed.
func (c *Controller) applyNativeID(key string, b preparedExecBinding) preparedExecBinding {
	id, known := c.nativeIDs[key]
	if !known && b.hasOld {
		if oldExec := b.old.committedExec(); len(oldExec) > 0 {
			id, known = ExecRouteID(oldExec), true
			if c.nativeIDs == nil {
				c.nativeIDs = map[string]types.UID{}
			}
			c.nativeIDs[key] = id
		}
	}
	if !known {
		return b
	}
	var policies []CompiledPolicy
	for i, p := range b.plan.Policies {
		if !p.carriesExec() || nativeOf(p) == id && (p.NativeID != "" || len(execPolicies(b.plan)) == 1) {
			continue
		}
		if policies == nil {
			policies = append([]CompiledPolicy(nil), b.plan.Policies...)
		}
		policies[i].NativeID = id
	}
	if policies == nil {
		return b
	}
	b.plan = Plan{Revision: b.plan.Revision, Policies: policies, GateStrict: b.plan.GateStrict, Absent: b.plan.Absent}
	return b
}

// holdCandidate is the exec fence census candidate of a held binding: the
// held class while the hold lasts; Off (no plan, NoExec) for a route being
// withdrawn or withdrawn for good, so the census never classifies, and never
// strengthens the child to, the class of a policy that came back. The child
// keeps its last-good class until the committed withdrawal sets it Off
// (ExecFenceManager.preparePod). An Off child keeps the pod-level Scope and
// MayStrict of fenceCandidate: a policy that came back still selects the pod,
// so the pod keeps its scope (no Deactivate) and its Strict fallback for
// children not yet classified.
func holdCandidate(candidate ExecFenceCandidate, b preparedExecBinding) ExecFenceCandidate {
	switch {
	case b.holdWithdraw || b.execTerminal:
		return ExecFenceCandidate{Binding: candidate.Binding, Known: true, Scope: candidate.Scope, MayStrict: candidate.MayStrict, NoExec: true}
	case b.held != nil && !b.holdRestore:
		candidate.Scope, candidate.NoExec = true, false
		candidate.MayStrict = candidate.MayStrict || b.held.strict
	}
	return candidate
}

// holdCommitted records the outcome of a held binding's replace from the
// exec section's own result (a failing network or file section does not
// keep a restored exec route held, nor end a hold whose exec did not move):
// the held revision committed (status may report it), or the restored
// policy committed (the hold ends).
func (c *Controller) holdCommitted(key string, b preparedExecBinding, exec ExecSectionResult) {
	h, ok := c.execHolds[key]
	if !ok || h.end != execHoldActive || !exec.Committed || exec.Unconfirmed {
		return
	}
	if b.holdRestore {
		delete(c.execHolds, key)
		binding := c.bindings[key]
		logger.L().Info("sandbox policy: exec binding hold ended, an exec policy of the same class is back", helpers.String("pod", binding.Namespace+"/"+binding.PodName), helpers.String("container", binding.ContainerName), helpers.String("class", h.class()))
		return
	}
	h.committed = true
	c.execHolds[key] = h
}

// pruneExecHolds forgets the holds and native IDs of bindings that are gone:
// their container ended, so its cgroup and route went with it.
func (c *Controller) pruneExecHolds() {
	for key := range c.execHolds {
		if _, ok := c.bindings[key]; !ok {
			delete(c.execHolds, key)
		}
	}
	for key := range c.nativeIDs {
		if _, ok := c.bindings[key]; !ok {
			delete(c.nativeIDs, key)
		}
	}
	for key := range c.execSwitches {
		if _, ok := c.bindings[key]; !ok {
			delete(c.execSwitches, key)
		}
	}
}

// holdKeeper returns the test discovery applies, besides the policy
// selectors, to keep a container although no policy selects it any more
// (Refresh): it owns a committed exec route that a removal would hold, or it
// has a hold record. An ended hold keeps the container too, for its
// lifetime, so its exec stays classified Off (execTerminal) and a policy
// selecting it later is never classified over the withdrawn route. A
// container with a pending fence Off step (execWithdrawPending, or a
// tombstone's fenceWithdrawPending, or a step skipped for a replacement that
// has not committed, supersededOff) is kept until the step completes:
// withdrawSealed drops the step of a container gone from c.bindings as
// exited, so a running one must stay there.
//
// Discovery may test a container before it knows its runtime identity (the
// API metadata of a running container: integration snapshotBindings without
// the fence census): such a binding (no container ID, no cgroup) matches a
// kept binding of the same pod UID, container name and kind. A binding with
// its runtime identity matches only on the full binding key, so a restarted
// container (a new cgroup) is never taken for the held one. Callers hold
// c.mu; the returned func reads a copy and is called during the snapshot.
func (c *Controller) holdKeeper() func(Binding) bool {
	type meta struct {
		pod       types.UID
		container string
		kind      string
	}
	full, byMeta := map[string]bool{}, map[meta]bool{}
	add := func(key string, b Binding) {
		full[key] = true
		byMeta[meta{b.PodUID, b.ContainerName, b.Kind}] = true
	}
	for key := range c.execHolds {
		if b, ok := c.bindings[key]; ok {
			add(key, b)
		} else {
			full[key] = true
		}
	}
	for key, old := range c.active {
		if old.execWithdrawPending {
			add(key, old.binding)
		}
	}
	for key, old := range c.withdrawals {
		if old.fenceWithdrawPending {
			add(key, old.binding)
		}
	}
	for key, b := range c.supersededOff {
		add(key, b)
	}
	if c.options.ExecHoldGrace > 0 {
		for key, old := range c.active {
			if !old.protectionUnconfirmed && !old.cleanupPending && len(old.committedExec()) > 0 {
				add(key, old.binding)
			}
		}
	}
	return func(b Binding) bool {
		if b.ContainerID == "" && b.CgroupID == 0 {
			return byMeta[meta{b.PodUID, b.ContainerName, b.Kind}]
		}
		return full[bindingKey(b)]
	}
}

// activeHold reports whether the binding has a hold that has not ended.
func (c *Controller) activeHold(key string) bool {
	h, ok := c.execHolds[key]
	return ok && h.end == execHoldActive
}

// errExecHoldEnded is the refusal reported on the exec policies that select
// a container whose held route was withdrawn (or is being withdrawn).
func errExecHoldEnded(b Binding, h execHold) error {
	if h.end == execHoldModeChanged {
		return &BindingRefusedError{Section: "exec", Reason: ExecHoldModeChange,
			Detail: fmt.Sprintf("the exec binding of %s/%s container %s was held allow-all in %s after its exec policy was removed; a policy in the other class cannot be applied to the live route, so the held binding is withdrawn: restart the workload to apply it", b.Namespace, b.PodName, b.ContainerName, h.class())}
	}
	return &BindingRefusedError{Section: "exec", Reason: ExecHoldExpired,
		Detail: fmt.Sprintf("the exec binding of %s/%s container %s was held allow-all after its exec policy was removed and withdrawn when the hold ended at %s: restart the workload to apply exec policy to it", b.Namespace, b.PodName, b.ContainerName, h.until.UTC().Format(time.RFC3339))}
}

// errExecHoldSwitchWaits is reported on the exec policies of a held Strict
// container whose Audit policy is back while a policy selecting it fails:
// the switch waits for that policy, within the hold.
func errExecHoldSwitchWaits(b Binding, h execHold) error {
	return fmt.Errorf("the exec binding of %s/%s container %s is held allow-all; its Audit exec policy is switched in once every policy selecting the container is valid, if before the hold ends at %s", b.Namespace, b.PodName, b.ContainerName, h.until.UTC().Format(time.RFC3339))
}

// withdrawHeldExec withdraws the held exec route of a binding whose hold
// ended with an exec policy present: only its exec section (with sections),
// with the fence sealed first (its census candidate is Off: holdCandidate)
// and set Off once the native withdrawal is confirmed. The policy's exec is
// never published on the binding afterwards (execTerminal).
func (c *Controller) withdrawHeldExec(ctx context.Context, key string, old installed) error {
	needed := false
	if c.options.ExecFence != nil {
		var err error
		if needed, err = c.options.ExecFence.PrepareWithdrawal(ctx, old.binding); err != nil {
			return err
		}
	}
	sections, ok := c.backend.(execSections)
	if !ok {
		err := c.withdrawSealed(ctx, old, needed)
		if _, still := c.active[key]; !still {
			c.markHeldWithdrawn(key)
		}
		return err
	}
	result, err := sections.WithdrawExec(ctx, old.binding)
	if !result.Committed {
		if result.ProtectionUnconfirmed {
			old.protectionUnconfirmed = true
			old.execKeepsAudit, old.execKeepsStrict, old.execTerminal = false, false, false
			c.active[key] = old
		}
		if err == nil {
			err = errors.New("backend returned withdrawal success without committing removal")
		}
		return err
	}
	c.markHeldWithdrawn(key)
	// Its exec part is gone; the other sections keep their plan until the
	// next replace, which publishes the plan without exec. An exec-only
	// binding has no plan left: the controller no longer owns it, so it
	// does not withdraw it again nor keep its pod from being deactivated
	// (the hold carries a pending fence step). A cleanup error stays
	// pending in the SectionBackend, which retries it (RetryExecCleanups).
	old.plan = withoutExec(old.plan)
	old.execSplit, old.execPolicies = false, nil
	old.execRoute, old.execRevision = 0, ""
	if len(old.plan.Policies) == 0 {
		delete(c.active, key)
	} else {
		old.protectionUnconfirmed = true
		old.execKeepsAudit, old.execKeepsStrict, old.execTerminal = false, false, false
		old.execMappingsNotEnforceable = false
		c.active[key] = old
	}
	if needed {
		fenceErr := c.fenceWithdrawn(ctx, old.binding, result)
		if fenceErr != nil {
			// Only the fence step is left, retried at each refresh
			// (retryHeldFence) as a withdrawSealed tombstone does; an
			// unconfirmed withdrawal is withdrawn again first, and the
			// child stays sealed until one is confirmed.
			c.setHeldFencePending(key, true, result.ProtectionUnconfirmed)
		}
		err = errors.Join(err, fenceErr)
	}
	return err
}

// retryHeldFence retries the fence step for a binding whose held route was
// withdrawn but whose fence child was not set Off (fencePending): a
// withdrawal that was not confirmed is withdrawn again (only the exec
// section) until one is, then ExecFence.Withdrawn. The binding's other
// sections are replaced as usual meanwhile.
func (c *Controller) retryHeldFence(ctx context.Context, key string, binding Binding) error {
	if c.options.ExecFence == nil {
		c.setHeldFencePending(key, false, false)
		return nil
	}
	if c.execHolds[key].withdrawUnconfirmed {
		sections, ok := c.backend.(execSections)
		if !ok {
			return errors.New("exec withdrawal of the held route not confirmed")
		}
		result, err := sections.WithdrawExec(ctx, binding)
		if !result.Committed || result.ProtectionUnconfirmed {
			return fmt.Errorf("exec withdrawal of the held route not confirmed: %w", errors.Join(err, errProtectionUnconfirmed))
		}
		c.setHeldFencePending(key, true, false)
		if err != nil {
			return err
		}
	}
	if err := c.options.ExecFence.Withdrawn(ctx, binding); err != nil {
		return fmt.Errorf("exec fence withdrawal of the held route: %w", err)
	}
	c.setHeldFencePending(key, false, false)
	return nil
}

func (c *Controller) setHeldFencePending(key string, pending, unconfirmed bool) {
	if h, ok := c.execHolds[key]; ok {
		h.fencePending, h.withdrawUnconfirmed = pending, unconfirmed
		c.execHolds[key] = h
	}
}

func (c *Controller) markHeldWithdrawn(key string) {
	if h, ok := c.execHolds[key]; ok {
		h.withdrawn = true
		c.execHolds[key] = h
	}
}

// execHoldNote lists, for the ExecBindingHeld condition, the committed
// active holds of the bindings p selects, matched on the current binding.
// Empty when none.
func (c *Controller) execHoldNote(p desiredPolicy) string {
	var held []string
	for key, h := range c.execHolds {
		b, ok := c.bindings[key]
		if !ok || h.end != execHoldActive || !h.committed || !p.matches(b) {
			continue
		}
		held = append(held, fmt.Sprintf("%s/%s container %s (%s, until %s)", b.Namespace, b.PodName, b.ContainerName, h.class(), h.until.UTC().Format(time.RFC3339)))
	}
	if len(held) == 0 {
		return ""
	}
	sort.Strings(held)
	return fmt.Sprintf("exec binding held allow-all after its exec policy was removed (re-adding an exec policy of the same class before the hold ends keeps exec enforcement without a restart; after the hold, exec is withdrawn until the container restarts): %s", strings.Join(held, "; "))
}
