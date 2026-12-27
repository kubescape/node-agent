package sandboxpolicy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// StartingResult is BindStarting's outcome.
type StartingResult struct {
	// Confirmed: the exec section committed the binding's exec plan
	// (Activate committed a generation and IG adopted the init), the
	// backend's health check after it passed, and the controller owns the
	// binding at that revision. Nothing else confirms: a nil error alone
	// does not.
	Confirmed bool
	// Reason is the Ready reason of a refused binding when the backend gave
	// one (for example ExecBindingCapacityExhausted or ExecBindingTerminal).
	Reason string
	// Prepare, Publish and Attest are how long the fence's per-pod census
	// commit, the publication (with the fence's attested handover) and the
	// post-bind attestation took (zero when not reached), for the start
	// gate's timing evidence against the NRI request timeout.
	Prepare, Publish, Attest time.Duration
	// NotSelected: no exec policy selects this container (the pod has exec
	// rules for another of its containers), decided from the controller's
	// own policy selection with every in-scope policy valid. Nothing is
	// bound and nothing is to bind: it is not a refusal. Any doubt (a policy
	// in scope that does not compile or validate) is an error instead.
	NotSelected bool
	// ExecAudit: the confirmed exec route is Audit only. The start gate
	// refuses the start when the classification moved toward Strict since
	// (DESIGN 5, Q8): no class change runs inside the NRI handler.
	ExecAudit bool
}

// unhashableSeq makes each unhashable value in effectiveConfigDigest
// distinct from every other, so no two digests of one can be equal.
var unhashableSeq atomic.Uint64

// effectiveConfigDigest identifies the configuration that a classification
// and a bind read: of every policy and class object, what parsePolicy and
// buildConfig read (kind, namespace, name, UID, generation and spec: the
// same fields change() treats as a change; status, labels, annotations and
// the rest of the metadata are never read: the identity report comes from
// expandIdentity(spec)), the cluster CIDRs and the configuration error. A
// refresh that relists the same objects, or the agent's own status writes,
// do not move it. Called with c.mu held.
func (c *Controller) effectiveConfigDigest() [32]byte {
	h := sha256.New()
	write := func(v any) {
		raw, err := json.Marshal(v)
		if err != nil {
			// Unhashable: a value no other configuration can equal, so
			// every bind against it is stale (fail-closed).
			raw = []byte(fmt.Sprintf("unhashable %d %v", unhashableSeq.Add(1), err))
		}
		_, _ = fmt.Fprintf(h, "%d:", len(raw))
		_, _ = h.Write(raw)
	}
	for _, key := range slices.Sorted(maps.Keys(c.objects)) {
		obj := c.objects[key]
		write(key)
		write([]any{obj.GetKind(), obj.GetNamespace(), obj.GetName(), string(obj.GetUID()), obj.GetGeneration(), obj.Object["spec"]})
	}
	write(c.clusterCIDRs)
	configError := ""
	if c.configError != nil {
		configError = c.configError.Error()
	}
	write(configError)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// lockBy takes mu, polling until deadline: Refresh holds the controller lock
// across API lists, so a start-gate caller must not queue behind it past its
// NRI work deadline. With starting (nil: none), it gives up at once while
// starting reports a section instance start: a Reconcile or a section
// Replace that holds mu may be waiting for it, and a start can outlast the
// whole budget. The error wraps ErrSectionStarting (retriable; the caller
// refuses, fail closed).
func lockBy(ctx context.Context, mu *sync.Mutex, deadline time.Time, starting func() bool) error {
	for !mu.TryLock() {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("controller lock not taken: %w", err)
		}
		if starting != nil && starting() {
			return fmt.Errorf("controller lock not taken: %w", ErrSectionStarting)
		}
		if !time.Now().Before(deadline) {
			return errors.New("controller lock not taken by the work deadline (a refresh holds it)")
		}
		time.Sleep(time.Millisecond)
	}
	return nil
}

// BindStarting binds one container whose task is created but not started
// (NRI StartContainer, S8a) and publishes its exec route before its init
// runs. It takes the controller lock with deadline, adds the binding to the
// controller's bindings and prepares and replaces this key only: no full
// reconcile and no status write (status follows at the next reconcile). The
// caller keeps the binding in the snapshot (its prestart registry), so a
// reconcile never withdraws it as pending.
//
// class is the classification the caller admitted the container on. The
// bind is refused with an error wrapping ErrStaleSequence, before anything
// is published, when it no longer holds: the controller's effective
// configuration differs from class.ConfigDigest, the binding's pod and
// namespace labels differ from the ones it selected with
// (class.LabelsDigest), or the container's selection is gate-Strict while
// class is not. The caller admits again on a fresh classification, so a
// route is never published for a newer plan (say Strict) than the one the
// container was admitted on, and a Strict admission never binds a looser
// selection than it was decided on (its labels or configuration moved). A
// refresh that relists an unchanged configuration does not make it stale.
//
// With the exec restart fence (S8b) the order is: the fence's census of
// this container (ExecFence.PreparePod), then the publication, whose
// fence handover (VerifyAndMove) attests the committed native generation
// and moves the fence child to it, then a read-only attestation of the
// exec route, then the reply. A container no exec policy selects is still
// prepared, as Off, before NotSelected: in a pod with exec scope a child
// missing from the census stays under the pod's (Strict) fallback, which
// the fence denies. Any missed step leaves a Strict child unbound, which
// the fence denies too (fail-closed).
//
// Every step is bounded by deadline. Any fault returns an error and an
// unconfirmed result; the caller refuses a Strict container on it.
func (c *Controller) BindStarting(ctx context.Context, binding Binding, class PodClassification, deadline time.Time) (StartingResult, error) {
	var starting func() bool
	if st, ok := c.backend.(SectionStarter); ok {
		starting = st.Starting
	}
	if err := lockBy(ctx, &c.mu, deadline, starting); err != nil {
		return StartingResult{}, err
	}
	defer c.mu.Unlock()
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	switch {
	case c.stopped.Load():
		return StartingResult{}, errors.New("the controller stopped (agent shutdown)")
	case class.ConfigDigest != c.effectiveConfigDigest():
		// Before the configuration error (CodeRabbit #1236 4817874299): a
		// relist that failed after the classification moves the digest (it
		// covers the error), so the caller classifies again, on the error
		// snapshot, and refuses Unknown, Audit included.
		return StartingResult{}, fmt.Errorf("the policy configuration changed since the container was classified: %w", ErrStaleSequence)
	case c.configError != nil:
		return StartingResult{}, fmt.Errorf("policy configuration unavailable: %w", c.configError)
	case class.LabelsDigest != LabelsDigest(binding.PodLabels, binding.NamespaceLabels):
		return StartingResult{}, fmt.Errorf("the pod's or its namespace's labels changed since the container was classified: %w", ErrStaleSequence)
	}
	next, err := validatedBindings([]Binding{binding})
	if err != nil {
		return StartingResult{}, err
	}
	key := bindingKey(binding)
	binding = next[key]
	for other, b := range c.bindings {
		if other != key && b.Runtime == binding.Runtime && b.ContainerID == binding.ContainerID {
			return StartingResult{}, fmt.Errorf("container %s is already bound with another identity", binding.ContainerID)
		}
	}
	if _, pending := c.withdrawals[key]; pending {
		return StartingResult{}, errors.New("a withdrawal of this binding is still pending")
	}
	if c.bindingRetiring(key, binding) {
		return StartingResult{}, errors.New("a previous binding of the cgroup must retire first")
	}
	built := buildConfig(c.objects, c.clusterCIDRs, c.options.File)
	// The plans of this build: the controller's cached ones lag when a
	// reconcile stopped early (a binding snapshot failure).
	prepared := c.prepareBinding(ctx, key, binding, built.policies, built.classes, built.classErrors, map[string]error{}, built.networkPlans, built.filePlans)
	switch {
	case prepared.err != nil:
		// An invalid policy in scope is in prepared.selected with its error:
		// the selection is unknown, never "not selected".
		return StartingResult{}, fmt.Errorf("the container's policies do not compile: %w", prepared.err)
	case len(prepared.selected) > MaxPoliciesPerBinding:
		return StartingResult{}, fmt.Errorf("binding exceeds %d policies", MaxPoliciesPerBinding)
	case !class.Strict && slices.ContainsFunc(prepared.selected, desiredPolicy.gateStrict):
		// Defence in depth: with the same configuration and labels the
		// container cannot select a Strict policy its pod's classification
		// did not count.
		return StartingResult{}, fmt.Errorf("the container's selection is Strict, its classification is not: %w", ErrStaleSequence)
	}
	selected := slices.ContainsFunc(prepared.selected, desiredPolicy.hasExec)
	if selected && (len(prepared.plan.Policies) == 0 || len(c.execPlan(prepared.plan).Policies) == 0) {
		return StartingResult{}, errors.New("an exec policy selects the container, but its exec plan is empty")
	}
	var res StartingResult
	if c.options.ExecFence != nil {
		candidate := fenceCandidate(binding, prepared, c.execPlan(prepared.plan), built.policies)
		if !candidate.Known {
			return res, errors.New("the container's exec classification is unknown")
		}
		start := time.Now()
		err := c.options.ExecFence.PreparePod(ctx, candidate)
		res.Prepare = time.Since(start)
		if err != nil {
			return res, fmt.Errorf("exec fence census of the container not committed: %w", err)
		}
	}
	if !selected {
		res.NotSelected = true
		return res, nil
	}
	c.bindings[key] = binding
	var exec ExecSectionResult
	start := time.Now()
	err = c.replaceExec(ctx, binding, prepared.plan, nil, &exec)
	res.Publish = time.Since(start)
	if err != nil {
		res.Reason, _, _ = unavailableReason(err)
		return res, err
	}
	installed, owned := c.active[key]
	switch {
	case !exec.Committed || exec.Held || exec.Unconfirmed:
		return res, fmt.Errorf("the exec route was not committed (committed %t, held %t, unconfirmed %t)", exec.Committed, exec.Held, exec.Unconfirmed)
	case !owned || installed.plan.Revision != prepared.plan.Revision || installed.protectionUnconfirmed:
		return res, errors.New("the controller does not own the binding at the published revision")
	}
	start = time.Now()
	err = c.attestExec(ctx, installed)
	res.Attest = time.Since(start)
	if err != nil {
		return res, fmt.Errorf("the exec route did not attest after the bind: %w", err)
	}
	if ctx.Err() != nil {
		return res, fmt.Errorf("the work deadline passed: %w", ctx.Err())
	}
	res.Confirmed = true
	res.ExecAudit = ExecPlanAuditOnly(c.execPlan(prepared.plan))
	return res, nil
}

// ExecFenceConfigured reports whether the controller coordinates the exec
// restart fence (options, fixed at construction): without it there is no
// census, and PrepareStartingUnbound has nothing to do.
func (c *Controller) ExecFenceConfigured() bool {
	return c.options.ExecFence != nil
}

// PrepareStartingUnbound commits the exact census row of a container the
// start gate admits without its exec bind (S8b LOW-P1: an Audit container
// whose bind was stale twice or failed), and publishes nothing. The pod's
// fallback can be Strict while the gate admits the pod as Audit (an Audit
// policy with ContainerProfile sources is possibly-Strict for the fence,
// fenceCandidate), and a child missing from the census falls under it, so
// an Audit container left out would have its exec denied once a sibling
// prepared the pod. With the row it is classified as itself (Audit, or Off
// when no exec policy selects it). The row is the current configuration's
// classification of the container: no staleness check, since nothing is
// published. Nothing to do without the exec fence, or when the fence's
// current census already holds a committed classification of this exact
// identity (ExecFence.Classified: its bind's PreparePod, or a full Prepare
// of a pod that was not held); preparing it again would reset its native
// receipt. Membership in c.bindings or c.active is no evidence (CodeRabbit
// #1237 4818645947): Refresh sets c.bindings before its census, which may
// be held for the pod, and a held pod's binding with no fence child is
// published natively without a census row. A write here never weakens a
// Strict row: the fence keeps a child's last-good Strict class against a
// weaker one. An error commits nothing of it (the caller still admits an
// Audit container and reports it).
func (c *Controller) PrepareStartingUnbound(ctx context.Context, binding Binding, deadline time.Time) error {
	// Without the fence there is no fallback to keep the container out of:
	// return before the lock, so a refresh holding it never turns this into
	// an error (rev-d LOW-Q1). options is fixed at construction.
	if c.options.ExecFence == nil {
		return nil
	}
	if err := lockBy(ctx, &c.mu, deadline, nil); err != nil {
		return err
	}
	defer c.mu.Unlock()
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	switch {
	case c.stopped.Load():
		return errors.New("the controller stopped (agent shutdown)")
	case c.configError != nil:
		return fmt.Errorf("policy configuration unavailable: %w", c.configError)
	}
	next, err := validatedBindings([]Binding{binding})
	if err != nil {
		return err
	}
	key := bindingKey(binding)
	binding = next[key]
	if c.options.ExecFence.Classified(ctx, binding) {
		return nil
	}
	for other, b := range c.bindings {
		if other != key && b.Runtime == binding.Runtime && b.ContainerID == binding.ContainerID {
			return fmt.Errorf("container %s is already bound with another identity", binding.ContainerID)
		}
	}
	built := buildConfig(c.objects, c.clusterCIDRs, c.options.File)
	prepared := c.prepareBinding(ctx, key, binding, built.policies, built.classes, built.classErrors, map[string]error{}, built.networkPlans, built.filePlans)
	switch {
	case prepared.err != nil:
		return fmt.Errorf("the container's policies do not compile: %w", prepared.err)
	case len(prepared.selected) > MaxPoliciesPerBinding:
		return fmt.Errorf("binding exceeds %d policies", MaxPoliciesPerBinding)
	}
	candidate := fenceCandidate(binding, prepared, c.execPlan(prepared.plan), built.policies)
	if !candidate.Known {
		return errors.New("the container's exec classification is unknown")
	}
	if err := c.options.ExecFence.PreparePod(ctx, candidate); err != nil {
		return fmt.Errorf("exec fence census of the container not committed: %w", err)
	}
	return nil
}

// attestExec is the read-only attestation of the exec route of an owned
// binding after its publication (the exec section's attester with a
// section backend, else the backend's). A failure marks the binding
// unconfirmed and, with the fence, refences its child (a Strict child then
// denies every exec until a route attests again).
func (c *Controller) attestExec(ctx context.Context, owned installed) error {
	var err error
	switch backend := c.backend.(type) {
	case execSections:
		err = backend.AttestExec(ctx, owned.binding)
	case ProtectionAttester:
		err = backend.Attest(ctx, owned.binding, owned.plan.Revision)
	default:
		err = errors.New("backend does not support read-only protection attestation")
	}
	if err == nil {
		return nil
	}
	owned.protectionUnconfirmed = true
	owned.execKeepsAudit, owned.execKeepsStrict, owned.execTerminal = false, false, false
	c.active[bindingKey(owned.binding)] = owned
	if c.options.ExecFence != nil {
		if refErr := c.options.ExecFence.Refence(ctx, owned.binding); refErr != nil {
			err = errors.Join(err, &execRefenceError{refErr})
		}
	}
	return err
}
