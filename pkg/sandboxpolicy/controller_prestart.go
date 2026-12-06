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

// ErrBindStartingNeedsFenceCensus refuses a prestart exec bind while the
// controller coordinates the exec restart fence: the fence's census of the
// pod must be committed first (its per-pod prepare, S8b). Without it the
// fence refuses the publication (no exact prepared exec classification) and
// holds exec, so nothing could be confirmed.
var ErrBindStartingNeedsFenceCensus = errors.New("exec bind before start with the exec restart fence needs the fence's per-pod census (not in this build)")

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
	// NotSelected: no exec policy selects this container (the pod has exec
	// rules for another of its containers), decided from the controller's
	// own policy selection with every in-scope policy valid. Nothing is
	// bound and nothing is to bind: it is not a refusal. Any doubt (a policy
	// in scope that does not compile or validate) is an error instead.
	NotSelected bool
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
// NRI work deadline.
func lockBy(ctx context.Context, mu *sync.Mutex, deadline time.Time) error {
	for !mu.TryLock() {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("controller lock not taken: %w", err)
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
// Every step is bounded by deadline. Any fault returns an error and an
// unconfirmed result; the caller refuses a Strict container on it.
func (c *Controller) BindStarting(ctx context.Context, binding Binding, class PodClassification, deadline time.Time) (StartingResult, error) {
	if err := lockBy(ctx, &c.mu, deadline); err != nil {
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
	case !slices.ContainsFunc(prepared.selected, desiredPolicy.hasExec):
		// Decided on the valid selection, before the fence: a container
		// no exec policy selects has nothing to bind either way.
		return StartingResult{NotSelected: true}, nil
	case len(prepared.plan.Policies) == 0 || len(c.execPlan(prepared.plan).Policies) == 0:
		return StartingResult{}, errors.New("an exec policy selects the container, but its exec plan is empty")
	case c.options.ExecFence != nil:
		return StartingResult{}, ErrBindStartingNeedsFenceCensus
	}
	c.bindings[key] = binding
	var exec ExecSectionResult
	if err := c.replaceExec(ctx, binding, prepared.plan, nil, &exec); err != nil {
		reason, _, _ := unavailableReason(err)
		return StartingResult{Reason: reason}, err
	}
	installed, owned := c.active[key]
	switch {
	case !exec.Committed || exec.Held || exec.Unconfirmed:
		return StartingResult{}, fmt.Errorf("the exec route was not committed (committed %t, held %t, unconfirmed %t)", exec.Committed, exec.Held, exec.Unconfirmed)
	case !owned || installed.plan.Revision != prepared.plan.Revision || installed.protectionUnconfirmed:
		return StartingResult{}, errors.New("the controller does not own the binding at the published revision")
	case ctx.Err() != nil:
		return StartingResult{}, fmt.Errorf("the work deadline passed: %w", ctx.Err())
	}
	return StartingResult{Confirmed: true}, nil
}
