package sandboxpolicy

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// EnforcementUnavailableError means a policy section cannot be enforced on this
// node. Reason becomes the Ready condition reason in the node status.
type EnforcementUnavailableError struct {
	Section, Reason, Detail string
}

func (e *EnforcementUnavailableError) Error() string {
	return fmt.Sprintf("%s enforcement is unavailable on this node: %s", e.Section, e.Detail)
}

// SectionAvailability is implemented by a backend that knows whether a policy
// section (SectionPrivilege, SectionNetwork) can be enforced on this node.
type SectionAvailability interface {
	SectionUnavailable(section string) error
}

// sectionUnavailable returns why a section cannot be enforced, or nil. It is
// called with c.mu held.
func (c *Controller) sectionUnavailable(section string) error {
	if a, ok := c.backend.(SectionAvailability); ok {
		return a.SectionUnavailable(section)
	}
	return nil
}

// kernelRuntime runs Options.KernelRuntime for a loaded section, or returns
// nil. It is called with c.mu held.
func (c *Controller) kernelRuntime(section string) error {
	if c.options.KernelRuntime == nil {
		return nil
	}
	return c.options.KernelRuntime(section)
}

// hooksUnproven formats Options.HooksUnproven for the loaded sections:
// always and node are "section: hook (why), ..." lists joined by "; ", and
// nodeReason is <Section>HooksUnproven of the first section with a node
// entry. It is called with c.mu held.
func (c *Controller) hooksUnproven(sections []string) (always, node, nodeReason string) {
	if c.options.HooksUnproven == nil {
		return "", "", ""
	}
	format := func(section string, hooks map[string]string) string {
		names := make([]string, 0, len(hooks))
		for h := range hooks {
			names = append(names, h)
		}
		sort.Strings(names)
		for i, h := range names {
			names[i] = h + " (" + hooks[h] + ")"
		}
		return section + ": " + strings.Join(names, ", ")
	}
	var a, n []string
	for _, section := range sections {
		u := c.options.HooksUnproven(section)
		if len(u.Always) > 0 {
			a = append(a, format(section, u.Always))
		}
		if len(u.Node) > 0 {
			if nodeReason == "" {
				nodeReason = strings.ToUpper(section[:1]) + section[1:] + "HooksUnproven"
			}
			n = append(n, format(section, u.Node))
		}
	}
	return strings.Join(a, "; "), strings.Join(n, "; "), nodeReason
}

// BindingRefusedError is a binding that a section refuses while the node
// still enforces other bindings (Reason names the cause, for example
// IoUringHeld or ExecBindingCapacityExhausted). The binding is retried at the
// next refresh.
type BindingRefusedError struct {
	Section, Reason, Detail string
}

// ExecBindingCapacityExhausted is the Ready reason of a policy whose exec
// binding the shared node refused at its binding limit (IG
// ErrSharedBindingCapacity: 32 per node in the product objects; slots bound,
// being bound, or still reserved). The container runs without exec
// enforcement; the binding is retried at each refresh and can bind once a
// slot is recycled. A refused adoption frees its slot once its route is
// released (kubescape/inspektor-gadget#49): at once under Audit, and under
// Strict once the refused container's cgroup is empty.
const ExecBindingCapacityExhausted = "ExecBindingCapacityExhausted"

func (e *BindingRefusedError) Error() string {
	return fmt.Sprintf("%s binding refused: %s", e.Section, e.Detail)
}

// ExecBindingTerminal is the Ready reason of a policy whose Audit exec
// binding IG will never publish again (ExecBindingTerminalError with Audit):
// for example a refused root-task adoption at its first publication (the
// container forked or exec'd while it was adopted, typically after an agent
// restart), or a route IG withdrew after an unconfirmed first publication.
// The route is gone for the cgroup's lifetime: the container runs without
// exec coverage, nothing is retried, and coverage returns when the container
// restarts (a new cgroup binds afresh).
const ExecBindingTerminal = "ExecBindingTerminal"

// execCoverageEndedMessage is the Ready message of ExecBindingTerminal.
const execCoverageEndedMessage = "exec coverage ended for this container; it returns when the container restarts"

// ExecBindingTerminalError is an exec binding that can never publish again:
// IG refused its root-task adoption (the route was withdrawn, or under
// Strict latched fail-closed until its cgroup is empty) or withdrew its
// route. Every later publication is refused at once without asking IG.
// Audit is derived from the binding's current plan on every call (see
// ExecPlanAuditOnly), never from the class IG latched: only an Audit-only
// plan reports ExecBindingTerminal, because nothing enforces it. Any other
// terminal binding stays ProtectionUnconfirmed.
type ExecBindingTerminalError struct {
	Audit bool
	Err   error
	// denied: the exec fence left the container's child Strict and bound to
	// no route (replaceExec refenced it), so it denies every exec.
	denied bool
}

// execTerminalDeniedMessage: ExecBindingTerminalError.denied (count).
const execTerminalDeniedMessage = "IG no longer accepts an exec policy for %d running container(s): the exec restart fence denies every exec in them until they restart"

func (e *ExecBindingTerminalError) Error() string {
	if e.Audit {
		return fmt.Sprintf("%s: %v", execCoverageEndedMessage, e.Err)
	}
	return fmt.Sprintf("exec binding can no longer be published (IG refused its adoption or withdrew its route); its protection stays unconfirmed until the container restarts: %v", e.Err)
}

// ExecPlanAuditOnly reports whether every policy of an exec plan is Audit:
// Audit mode and no exec rule in Enforce mode (profile sources are already
// resolved into the plan's rules; compare the exec fence's MayStrict test,
// fenceCandidate). An empty plan is not Audit-only.
func ExecPlanAuditOnly(plan Plan) bool {
	if len(plan.Policies) == 0 {
		return false
	}
	for _, p := range plan.Policies {
		if p.Mode != api.ModeAudit {
			return false
		}
		for _, rule := range p.Exec.Rules {
			if rule.Mode == api.RuleEnforce {
				return false
			}
		}
	}
	return true
}

func (e *ExecBindingTerminalError) Unwrap() error { return e.Err }

// unavailableReason returns the reason and message of a node-wide cause
// (EnforcementUnavailableError), of a refused binding (BindingRefusedError)
// or of a refused Audit exec adoption (ExecBindingTerminalError).
func unavailableReason(err error) (string, string, bool) {
	var u *EnforcementUnavailableError
	if errors.As(err, &u) {
		return u.Reason, u.Error(), true
	}
	var r *BindingRefusedError
	if errors.As(err, &r) {
		return r.Reason, r.Error(), true
	}
	var t *ExecBindingTerminalError
	if errors.As(err, &t) && t.Audit {
		return ExecBindingTerminal, execCoverageEndedMessage, true
	}
	return "", "", false
}

// countTerminalDenied counts the distinct denied ExecBindingTerminalErrors
// in err (a policy's failures joined over all its bindings).
func countTerminalDenied(err error) int {
	seen := map[*ExecBindingTerminalError]bool{}
	var walk func(error)
	walk = func(e error) {
		switch u := e.(type) {
		case nil:
			return
		case *ExecBindingTerminalError:
			if u.denied {
				seen[u] = true
			}
			return
		case interface{ Unwrap() []error }:
			for _, inner := range u.Unwrap() {
				walk(inner)
			}
			return
		}
		walk(errors.Unwrap(e))
	}
	walk(err)
	return len(seen)
}
