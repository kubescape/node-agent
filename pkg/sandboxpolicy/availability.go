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
// ErrSharedBindingCapacity: sandboxPolicyExecBindingSlots per node, 32 by default; slots bound,
// being bound, or still reserved). The container runs without exec
// enforcement; the binding is retried at each refresh and can bind once a
// slot is recycled. A refused adoption frees its slot once its route is
// released (kubescape/inspektor-gadget#49): at once under Audit, and under
// Strict once the refused container's cgroup is empty.
const ExecBindingCapacityExhausted = "ExecBindingCapacityExhausted"

// refusedFor returns the first BindingRefusedError in err with reason, also
// behind another refusal that errors.As would find first.
func refusedFor(err error, reason string) *BindingRefusedError {
	switch u := err.(type) {
	case nil:
		return nil
	case *BindingRefusedError:
		if u.Reason == reason {
			return u
		}
		return nil
	case interface{ Unwrap() []error }:
		for _, inner := range u.Unwrap() {
			if r := refusedFor(inner, reason); r != nil {
				return r
			}
		}
		return nil
	}
	return refusedFor(errors.Unwrap(err), reason)
}

func (e *BindingRefusedError) Error() string {
	return fmt.Sprintf("%s binding refused: %s", e.Section, e.Detail)
}

// ExecBindingTerminal is the Ready reason (Ready False) of a policy with an
// exec binding IG will never publish again (ExecBindingTerminalError): for
// example a refused root-task adoption (the container forked or exec'd
// before it was adopted: an exec section added to a running container, or
// an agent restart), or a route IG withdrew. The route is gone for the
// cgroup's lifetime: nothing is retried, and exec enforcement returns only
// when the container restarts (a new cgroup binds afresh). Audit and Strict
// alike, also when the policy binds other sections, but only when every
// unconfirmed binding of the policy is unconfirmed by that alone; otherwise
// ProtectionUnconfirmed. The message counts the containers.
const ExecBindingTerminal = "ExecBindingTerminal"

// Ready messages of ExecBindingTerminal (count of terminal containers):
// every terminal binding Audit, or not.
const (
	execTerminalAuditMessage  = "exec coverage ended for %d running container(s) of this policy; it returns when they restart (kubectl rollout restart the workload)"
	execTerminalStrictMessage = "IG no longer accepts the exec policy of %d running container(s) of this policy (adoption refused or route withdrawn): exec is not enforced as written, and a Strict route may fail closed (over-block), until they restart (kubectl rollout restart the workload)"
)

// ExecForkedBeforeBind is the Ready reason (Ready False) of a policy whose
// terminal exec bindings are all refused by IG's first adoption pass
// (AdoptionIdentity: the cgroup held tasks besides its init when node-agent
// bound it, because the workload forked first, or holds more threads than
// IG's TASK quota). node-agent binds after the container started unless the
// NRI start gate is on, so a restart repeats the refusal: unlike
// ExecBindingTerminal, the fix is the start gate, not a restart. Audit and
// Strict alike, with the same precedence as ExecBindingTerminal. The reason
// stays while the refused container's pod exists, also between restarts of
// a crash-looping container (Controller.forkRefusals).
const ExecForkedBeforeBind = "ExecForkedBeforeBind"

// Ready messages of ExecForkedBeforeBind (count of refused containers):
// every refused binding Audit, or not.
const (
	execForkedAuditMessage  = "exec coverage ended for %d container(s) of this policy: IG refused to adopt them because they had processes besides their init when node-agent bound them after start (the workload forks at start, or has more threads than IG's TASK quota); a restart repeats this: enable the NRI start gate (sandboxPolicyStartGateEnabled, containerd 2.0 or later) so exec is bound before the container starts"
	execForkedStrictMessage = "IG refused to adopt %d container(s) of this policy because they had processes besides their init when node-agent bound them after start (the workload forks at start, or has more threads than IG's TASK quota): exec is not enforced as written, their execs and forks fail closed (the container may crash-loop), and a restart repeats this: enable the NRI start gate (sandboxPolicyStartGateEnabled, containerd 2.0 or later) so exec is bound before the container starts"
)

// execCoverageEndedMessage is the Ready message of ExecBindingTerminal.
const execCoverageEndedMessage = "exec coverage ended for this container; it returns when the container restarts"

// ExecBindingTerminalError is an exec binding that can never publish again:
// IG refused its root-task adoption (the route was withdrawn, or under
// Strict latched fail-closed until its cgroup is empty) or withdrew its
// route. Every later publication is refused at once without asking IG.
// Audit is derived from the binding's current plan on every call (see
// ExecPlanAuditOnly), never from the class IG latched: an Audit-only plan
// reports ExecBindingTerminal (nothing enforces it, nothing to confirm).
// Any other terminal binding is unconfirmed and reports ExecBindingTerminal
// only when it is its policy's sole unconfirmed cause (terminalOnly).
type ExecBindingTerminalError struct {
	Audit bool
	Err   error
	// ForkedBeforeBind: IG's first adoption pass refused the binding
	// (AdoptionIdentity); a restart repeats it (ExecForkedBeforeBind).
	ForkedBeforeBind bool
	// denied: the exec fence left the container's child Strict and bound to
	// no route (replaceExec refenced it), so it denies every exec.
	denied bool
}

// execTerminalDeniedMessage: ExecBindingTerminalError.denied (count).
const execTerminalDeniedMessage = "IG no longer accepts an exec policy for %d running container(s): the exec restart fence denies every exec in them until they restart"

func (e *ExecBindingTerminalError) Error() string {
	if e.ForkedBeforeBind {
		const forked = "IG found processes besides the container's init when it was bound after start; a restart repeats this unless the NRI start gate binds it before start"
		if e.Audit {
			return fmt.Sprintf("exec coverage ended for this container: %s: %v", forked, e.Err)
		}
		return fmt.Sprintf("exec binding can no longer be published: %s: %v", forked, e.Err)
	}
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

// terminalOnly: err holds an ExecBindingTerminalError and no other cause
// than such ones and errProtectionUnconfirmed (wrappers aside).
func terminalOnly(err error) bool {
	return onlyCause(err, func(e error) bool { _, ok := e.(*ExecBindingTerminalError); return ok })
}

// terminalExecs counts the distinct ExecBindingTerminalErrors in err (a
// policy's failures joined over all its bindings), also inside a
// protectionError; audit: every one is Audit; forked: every one is
// ForkedBeforeBind.
func terminalExecs(err error) (n int, audit, forked bool) {
	seen := map[*ExecBindingTerminalError]bool{}
	audit, forked = true, true
	var walk func(error)
	walk = func(e error) {
		switch u := e.(type) {
		case nil:
			return
		case *ExecBindingTerminalError:
			seen[u] = true
			audit = audit && u.Audit
			forked = forked && u.ForkedBeforeBind
			return
		case *protectionError:
			walk(u.error)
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
	return len(seen), audit, forked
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
			// A forked one's message says the fence fails closed already,
			// and a restart does not end it.
			if u.denied && !u.ForkedBeforeBind {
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
