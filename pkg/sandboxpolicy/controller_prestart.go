package sandboxpolicy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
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
// Every step is bounded by deadline. Any fault returns an error and an
// unconfirmed result; the caller refuses a Strict container on it.
func (c *Controller) BindStarting(ctx context.Context, binding Binding, deadline time.Time) (StartingResult, error) {
	if err := lockBy(ctx, &c.mu, deadline); err != nil {
		return StartingResult{}, err
	}
	defer c.mu.Unlock()
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	switch {
	case c.stopped.Load():
		return StartingResult{}, errors.New("the controller stopped (agent shutdown)")
	case c.configError != nil:
		return StartingResult{}, fmt.Errorf("policy configuration unavailable: %w", c.configError)
	case c.options.ExecFence != nil:
		return StartingResult{}, ErrBindStartingNeedsFenceCensus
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
	case !slices.ContainsFunc(prepared.selected, desiredPolicy.hasExec):
		return StartingResult{NotSelected: true}, nil
	case len(prepared.plan.Policies) == 0 || len(c.execPlan(prepared.plan).Policies) == 0:
		return StartingResult{}, errors.New("an exec policy selects the container, but its exec plan is empty")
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
