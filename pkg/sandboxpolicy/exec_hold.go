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

// ExecHoldModeChange is the Ready reason of a policy re-added in the other
// exec class (Audit or Strict) while a running container's exec binding was
// held: IG refuses a class change on a live route, so the held route is
// withdrawn instead, and exec coverage of that container returns when it
// restarts.
const ExecHoldModeChange = "ExecHoldModeChange"

// execHoldKind is the kind of the synthetic policy identity of a held exec
// binding. It names no Kubernetes object: no status is written for it, and
// no policy's status counts it as its own binding.
const execHoldKind = "ExecBindingHold"

// execHoldEnd says why a hold ended. An ended hold stays recorded for the
// binding's lifetime: the binding is never held again (as in V1, its exec
// route is withdrawn for good once removed).
type execHoldEnd int

const (
	execHoldActive execHoldEnd = iota
	// execHoldExpired: the grace period passed with no exec policy back.
	execHoldExpired
	// execHoldModeChanged: an exec policy came back in the other class.
	execHoldModeChanged
)

// execHold is a running container's exec binding kept as an allow-all
// revision in its class after its exec section or policy was removed
// (Options.ExecHoldGrace). Re-adding an exec policy of the same class within
// the hold is an in-place edit of the live route.
type execHold struct {
	binding Binding
	// strict is the class of the exec plan the hold replaced
	// (!ExecPlanAuditOnly): the held revision keeps it.
	strict   bool
	rootRole string
	since    time.Time
	until    time.Time
	end      execHoldEnd
	// withdrawn: after execHoldModeChanged, the held route's withdrawal
	// committed. Until then it is retried at each reconcile, and the new
	// class is never classified or published.
	withdrawn bool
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

// execPolicies returns the policies of plan that carry an exec section (the
// test SectionBackend.split uses).
func execPolicies(plan Plan) []CompiledPolicy {
	var out []CompiledPolicy
	for _, p := range plan.Policies {
		if p.Exec.Default != "" {
			out = append(out, p)
		}
	}
	return out
}

// heldPolicy is the allow-all exec policy of a hold: one policy (the shared
// engine binds a single exec policy), in the class of the plan it replaced.
// Its identity is synthetic and stable per binding, so each reconcile of
// the hold publishes the same revision.
func heldPolicy(key string, h execHold) CompiledPolicy {
	mode := api.ModeAudit
	if h.strict {
		mode = api.ModeEnforce
	}
	p := CompiledPolicy{
		Identity: PolicyIdentity{Kind: execHoldKind, Name: "exec-hold", UID: types.UID("exec-hold-" + digest(key))},
		Mode:     mode,
		RootRole: h.rootRole,
		Exec:     api.ExecSection{Default: api.ActionAllow},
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
// the plan while the hold lasts, and ends the hold when an exec policy comes
// back (same class: the normal in-place edit; other class: the held route
// is withdrawn, never republished in the new class) or when the grace period
// passes (the binding then takes the usual withdrawal). Callers hold c.mu.
func (c *Controller) holdExec(key string, b preparedExecBinding, now time.Time) preparedExecBinding {
	h, has := c.execHolds[key]
	if has && h.end == execHoldModeChanged && !h.withdrawn && b.hasOld {
		// The held route's withdrawal did not commit yet: retry it, and
		// classify the binding by the held plan (never the new class).
		b.plan, b.held, b.holdModeChange = b.old.plan, &h, true
		return b
	}
	if has && h.end != execHoldActive {
		return b
	}
	newExec := execPolicies(b.plan)
	if has {
		if len(newExec) > 0 {
			if !ExecPlanAuditOnly(Plan{Policies: newExec}) == h.strict {
				delete(c.execHolds, key)
				logger.L().Info("sandbox policy: exec binding hold ended, an exec policy of the same class is back", helpers.String("pod", h.binding.Namespace+"/"+h.binding.PodName), helpers.String("container", h.binding.ContainerName), helpers.String("class", h.class()))
				return b
			}
			h.end = execHoldModeChanged
			c.execHolds[key] = h
			logger.L().Warning("sandbox policy: exec policy re-added in the other class while the exec binding was held; withdrawing the held binding, exec coverage returns when the container restarts", helpers.String("pod", h.binding.Namespace+"/"+h.binding.PodName), helpers.String("container", h.binding.ContainerName), helpers.String("heldClass", h.class()))
			if !b.hasOld {
				return b
			}
			b.plan, b.held, b.holdModeChange = b.old.plan, &h, true
			return b
		}
		if !now.Before(h.until) {
			h.end = execHoldExpired
			c.execHolds[key] = h
			logger.L().Info("sandbox policy: exec binding hold expired; withdrawing exec until the container restarts", helpers.String("pod", h.binding.Namespace+"/"+h.binding.PodName), helpers.String("container", h.binding.ContainerName), helpers.String("class", h.class()))
			return b
		}
		return withHeld(key, b, h)
	}
	if c.options.ExecHoldGrace <= 0 || !b.hasOld || b.err != nil || len(newExec) > 0 || b.old.protectionUnconfirmed || b.old.cleanupPending {
		return b
	}
	oldExec := execPolicies(b.old.plan)
	if len(oldExec) == 0 {
		return b
	}
	h = execHold{binding: b.old.binding, strict: !ExecPlanAuditOnly(Plan{Policies: oldExec}), rootRole: oldExec[0].RootRole, since: now, until: now.Add(c.options.ExecHoldGrace)}
	if c.execHolds == nil {
		c.execHolds = map[string]execHold{}
	}
	c.execHolds[key] = h
	logger.L().Info("sandbox policy: exec policy removed from a running container; holding its exec binding allow-all", helpers.String("pod", h.binding.Namespace+"/"+h.binding.PodName), helpers.String("container", h.binding.ContainerName), helpers.String("class", h.class()), helpers.String("until", h.until.UTC().Format(time.RFC3339)))
	return withHeld(key, b, h)
}

// pruneExecHolds forgets the holds of bindings that are gone: their
// container ended, so its cgroup and route went with it.
func (c *Controller) pruneExecHolds() {
	for key := range c.execHolds {
		if _, ok := c.bindings[key]; !ok {
			delete(c.execHolds, key)
		}
	}
}

// errExecHoldModeChange is the refusal reported on the policies that came
// back in the other class over a held binding.
func errExecHoldModeChange(h *execHold) error {
	return &BindingRefusedError{Section: "exec", Reason: ExecHoldModeChange,
		Detail: fmt.Sprintf("the exec binding of %s/%s container %s was held allow-all in %s after its exec policy was removed; a policy in the other class cannot be applied to the live route, so the held binding is withdrawn: restart the workload to apply it", h.binding.Namespace, h.binding.PodName, h.binding.ContainerName, h.class())}
}

// withdrawHeldExec withdraws the held exec route of a binding whose exec
// policy came back in the other class: only its exec section (with
// sections), with the fence sealed first and set Off once the native
// withdrawal is confirmed. The new class is published only after this
// commits, and IG then refuses it on the withdrawn route (as in V1).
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
			c.active[key] = old
		}
		if err == nil {
			err = errors.New("backend returned withdrawal success without committing removal")
		}
		return err
	}
	c.markHeldWithdrawn(key)
	// Its exec part is gone; the other sections keep their plan until the
	// next replace.
	old.protectionUnconfirmed = true
	old.execMappingsNotEnforceable = false
	c.active[key] = old
	if needed {
		err = errors.Join(err, c.fenceWithdrawn(ctx, old.binding, result))
	}
	return err
}

func (c *Controller) markHeldWithdrawn(key string) {
	if h, ok := c.execHolds[key]; ok {
		h.withdrawn = true
		c.execHolds[key] = h
	}
}

// execHoldNote lists, for the ExecBindingHeld condition, the active holds of
// the bindings p selects. Empty when none.
func (c *Controller) execHoldNote(p desiredPolicy) string {
	var held []string
	for _, h := range c.execHolds {
		if h.end != execHoldActive || !p.matches(h.binding) {
			continue
		}
		held = append(held, fmt.Sprintf("%s/%s container %s (%s, until %s)", h.binding.Namespace, h.binding.PodName, h.binding.ContainerName, h.class(), h.until.UTC().Format(time.RFC3339)))
	}
	if len(held) == 0 {
		return ""
	}
	sort.Strings(held)
	return fmt.Sprintf("exec binding held allow-all after its exec policy was removed (re-adding an exec policy of the same class keeps exec enforcement without a restart; after the hold, exec is withdrawn until the container restarts): %s", strings.Join(held, "; "))
}
