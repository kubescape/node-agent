// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/types"
)

// ErrExecFenceKeepsStrict refuses a native publication that would weaken a
// live Strict fence child to Audit: its last-good Strict class stays until
// the container restarts.
var ErrExecFenceKeepsStrict = errors.New("native publication refused: the exec restart fence keeps this container Strict until it restarts (Strict to Audit is not applied to a live container)")

// ExecFenceKeepsStrictError is the fence's ErrExecFenceKeepsStrict refusal
// with what the fence itself attests about the live Strict child: Bound is
// true only when the child is bound to a native route of this agent's live
// incarnation. Otherwise (refenced after a failed Strict publication or
// attestation, or bound to a previous agent) nothing hands it over and the
// fence denies every exec in the container until it restarts.
// Unknown is true when the fence could not be read: whether a route serves
// the child, or the fence denies its every exec, is not known.
type ExecFenceKeepsStrictError struct{ Bound, Unknown bool }

func (e *ExecFenceKeepsStrictError) Error() string { return ErrExecFenceKeepsStrict.Error() }
func (e *ExecFenceKeepsStrictError) Unwrap() error { return ErrExecFenceKeepsStrict }

// ExecModeSwitchRestartRequired is the Ready reason of a policy whose exec
// plan moved a running container from Audit to Strict: IG cannot change the
// exec class of the container's live route (ErrSharedClassChange), so the
// Strict plan is refused and the container keeps its last-good Audit exec
// route, and its Audit fence class, until it restarts. Its other sections
// (privilege, network, file) still move to the new plan.
const ExecModeSwitchRestartRequired = "ExecModeSwitchRestartRequired"

// ErrExecKeepsAudit refuses a Strict exec publication for a running
// container whose live exec route is Audit. Its text reaches status.Error
// in every state of ExecKeepsAuditError, also when the fence denies every
// exec or the switch is only retried: what serves the container, and
// whether it must restart, is in the Ready message alone.
var ErrExecKeepsAudit = errors.New("native publication refused: Audit to Strict is not applied to a running container's live exec route")

// ErrExecFenceChildUnbound marks a failed rollback of an Audit to Strict
// switch whose fence child is Strict and unbound (refenced): the fence
// denies every exec of the container now, not only after an agent outage.
var ErrExecFenceChildUnbound = errors.New("the exec fence child is Strict and unbound: every exec of the container is denied")

// ErrExecFenceChildBound marks a failed rollback that read the fence child
// Strict and bound (to this agent's route, or another owner's). A failure
// with neither this nor ErrExecFenceChildUnbound did not read the child
// (a refusal, a held census, a budget): the last known state stands.
var ErrExecFenceChildBound = errors.New("the exec fence child is Strict and bound")

// ErrExecFenceRouteGone marks a failed rollback whose binding's exec route
// is gone (its native custody ended, as when IG withdraws it) while the
// child is still strengthened: no Audit route is left to attest, so the
// rollback can never succeed (as execSwitch.rollbackEnded).
var ErrExecFenceRouteGone = errors.New("the exec route is gone with the exec fence child strengthened: no Audit route to bind it back to")

// ExecFenceAdoptedError is the fence step after an Audit route committed
// over a Strict child that a previous agent incarnation left (adopted at
// this incarnation's census: not bound to it, no strengthen record or
// earlier census of this agent). Released: IG attested the committed route
// Audit (nothing pending) and the fence released the child (refence, then
// CommitPolicyWithdrawal Off), so the next census republishes it Audit.
// Otherwise the child stays Strict, denying every exec, and the step is
// retried at each refresh.
type ExecFenceAdoptedError struct {
	Released bool
	Err      error
}

func (e *ExecFenceAdoptedError) Error() string {
	if e.Released {
		return "exec restart fence released a previous agent's Strict child of this container after its Audit exec route committed; Audit pending republish"
	}
	s := "exec restart fence keeps a previous agent's Strict child of this container under its Audit exec route: every exec in it is denied until the release after the Audit commit; retried at each refresh"
	if e.Err != nil {
		s += ": " + e.Err.Error()
	}
	return s
}
func (e *ExecFenceAdoptedError) Unwrap() error { return e.Err }

// execAdoptedFence: the fence's census kept a previous agent's Strict
// child of the binding for an Audit plan (ExecFenceAdoptedError), not
// released yet.
type execAdoptedFence interface {
	AdoptedStrictChild(context.Context, Binding) bool
}

// execDenyingFence: the binding's fence child is Strict and bound to no
// route of this agent, so every exec in the container is denied.
type execDenyingFence interface {
	DeniesExec(context.Context, Binding) bool
}

// errAdoptedNotCommitted: the Audit publication over an adopted Strict
// child did not commit (pending, refused): the fence step never ran.
var errAdoptedNotCommitted = errors.New("this agent's Audit exec publication has not committed: nothing is attested or released")

// errAdoptedUnhealthy: it committed, and its route failed the health check.
var errAdoptedUnhealthy = errors.New("this agent's Audit exec route failed its health check: nothing is released")

// rollbackChildUnbound reports what a failed rollback read of its child:
// unbound, bound, or nothing (read false: keep the last known state).
func rollbackChildUnbound(err error) (unbound, read bool) {
	switch {
	case errors.Is(err, ErrExecFenceChildUnbound):
		return true, true
	case errors.Is(err, ErrExecFenceChildBound):
		return false, true
	}
	return false, false
}

// ExecKeepsAuditError is an ErrExecKeepsAudit refusal: from the exec fence,
// which kept the child's last-good Audit class before the census, or from
// IG's class-change refusal (Err) without the fence. The live Audit route
// stays as it was: nothing was refenced or strengthened, so the fence never
// denies the container's exec for it. Audit allows, as before the edit.
// The controller sets unconfirmed (disownKeepsAudit) when the kept Audit
// route fails its attestation or health check in the same pass, or when
// this agent owns no committed exec route for the binding (a first
// publication that is pending or that IG refused): then nothing establishes
// that an Audit route serves, and the status claims no Audit coverage.
type ExecKeepsAuditError struct {
	Err error
	// Denied: the fence child is Strict and bound to no route, so the fence
	// denies every exec in the container whatever its route is.
	Denied bool
	// Unknown: the fence child could not be read, so the fence may deny
	// every exec: no kept Audit route is claimed.
	Unknown     bool
	unconfirmed bool
	// history: the node can switch a running container to Strict, and the
	// controller refused it before the census because IG's census found
	// Audit history (SUB-10616), or could not be read (historyUnknown).
	history        *ExecStrictCensus
	historyUnknown bool
	// historyUnread: refused for an unstamped census only (no history
	// read): stated as could not be read, not counted as a restart.
	historyUnread bool
	// rollback: an Audit to Strict rollback of this binding is pending
	// (the fence keeps the child Strict over the Audit route): the
	// switch's rollback state states it, and the refusal claims no kept
	// Audit route (markKeepsAuditRollback).
	rollback bool
}

func (e *ExecKeepsAuditError) Error() string {
	if e.Err == nil {
		return ErrExecKeepsAudit.Error()
	}
	return ErrExecKeepsAudit.Error() + ": " + e.Err.Error()
}

// routeUnconfirmed: nothing establishes that the Audit route serves.
func (e *ExecKeepsAuditError) routeUnconfirmed() bool {
	return e.unconfirmed || e.Denied || e.Unknown
}

func (e *ExecKeepsAuditError) Unwrap() []error {
	if e.Err == nil {
		return []error{ErrExecKeepsAudit}
	}
	return []error{ErrExecKeepsAudit, e.Err}
}

const keepsAuditMessage = "Audit to Strict not applied to a running container: its live exec route cannot change class, so it keeps its last-good Audit exec policy until it restarts; restart it to apply Strict"

// keepsAuditDeniedMessage: ExecKeepsAuditError.Denied (count).
const keepsAuditDeniedMessage = "Audit to Strict not applied to %d running container(s) whose Audit exec route is not confirmed: the exec restart fence denies every exec in them until that route is confirmed (retried at each refresh) or they restart"

// keepsAuditChildUnknownMessage: ExecKeepsAuditError.Unknown (count).
const keepsAuditChildUnknownMessage = "Audit to Strict not applied to %d running container(s) whose exec restart fence child could not be read: their exec protection is not confirmed (the fence may deny every exec in them), retried at each refresh"

const keepsAuditUnconfirmedMessage = "Audit to Strict not applied to a running container whose Audit exec route is not confirmed (it failed its health check, or this agent never committed one): its exec protection is not confirmed until it restarts"

// countKeepsAudit counts every distinct ExecKeepsAuditError in err (a
// policy's failures joined over all its bindings): kept Audit routes, and
// unconfirmed ones (routeUnconfirmed).
func countKeepsAudit(err error) (kept, unconfirmed int) {
	seen := map[*ExecKeepsAuditError]bool{}
	var walk func(error)
	walk = func(e error) {
		switch u := e.(type) {
		case nil:
			return
		case *ExecKeepsAuditError:
			seen[u] = true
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
	for e := range seen {
		unconfirmedRoute := e.routeUnconfirmed()
		if e.rollback || e.historyUnread && !unconfirmedRoute {
			continue // the switch state (ExecModeSwitching) states it
		}
		if unconfirmedRoute {
			unconfirmed++
		} else {
			kept++
		}
	}
	return kept, unconfirmed
}

// keepsAuditStatus states a policy's keeps-Audit refusals in err: those of
// a node that cannot switch a running container (keepsAuditStatusMessage),
// and those refused for the container's Audit history, with the counts
// summed over the policy's containers (SUB-10616).
func keepsAuditStatus(err error) string {
	seen := map[*ExecKeepsAuditError]bool{}
	var walk func(error)
	walk = func(e error) {
		switch u := e.(type) {
		case nil:
			return
		case *ExecKeepsAuditError:
			seen[u] = true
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
	kept, unconfirmed, tainted, unread, denied, unknown := 0, 0, 0, 0, 0, 0
	var history ExecStrictCensus
	for e := range seen {
		switch {
		case e.rollback:
		case e.Denied:
			denied++
		case e.Unknown:
			unknown++
		case e.unconfirmed:
			unconfirmed++
		case e.history != nil:
			tainted++
			history = history.add(*e.history)
		case e.historyUnknown, e.historyUnread:
			unread++
		default:
			kept++
		}
	}
	parts := []string{}
	if denied > 0 {
		parts = append(parts, fmt.Sprintf(keepsAuditDeniedMessage, denied))
	}
	if unknown > 0 {
		parts = append(parts, fmt.Sprintf(keepsAuditChildUnknownMessage, unknown))
	}
	if tainted > 0 {
		parts = append(parts, fmt.Sprintf(keepsAuditHistoryMessage, tainted, history))
	}
	if unread > 0 {
		parts = append(parts, fmt.Sprintf(keepsAuditHistoryUnknownMessage, unread))
	}
	if m := keepsAuditStatusMessage(kept, unconfirmed); m != "" {
		parts = append(parts, m)
	}
	return strings.Join(parts, "; ")
}

// keepsAuditHistoryMessage: Audit to Strict refused before the census for
// the containers' Audit history (count, summed census).
const keepsAuditHistoryMessage = "Audit to Strict not applied to %d running container(s) with Audit history (%s): they keep their last-good Audit exec policy and the switch is retried at each refresh; restart them to apply Strict"

// keepsAuditHistoryUnknownMessage: the census could not be read.
const keepsAuditHistoryUnknownMessage = "Audit to Strict not applied to %d running container(s) whose Audit history could not be read: they keep their last-good Audit exec policy and the switch is retried at each refresh"

// markKeepsAuditUnread marks every keeps-Audit refusal in err as refused
// for an unstamped census only (historyUnread).
func markKeepsAuditUnread(err error) {
	var walk func(error)
	walk = func(e error) {
		switch u := e.(type) {
		case nil:
			return
		case *ExecKeepsAuditError:
			u.historyUnread = true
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
}

// markKeepsAuditRollback marks every keeps-Audit refusal in err as covered
// by the binding's pending rollback: no kept Audit route is claimed.
func markKeepsAuditRollback(err error) {
	var walk func(error)
	walk = func(e error) {
		switch u := e.(type) {
		case nil:
			return
		case *ExecKeepsAuditError:
			u.rollback = true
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
}

// markKeepsAuditHistory annotates every keeps-Audit refusal in err with the
// census that refused the switch (nil census: it could not be read).
func markKeepsAuditHistory(err error, census *ExecStrictCensus) {
	var walk func(error)
	walk = func(e error) {
		switch u := e.(type) {
		case nil:
			return
		case *ExecKeepsAuditError:
			u.history, u.historyUnknown = census, census == nil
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
}

// keepsAuditStatusMessage states a policy's keeps-Audit refusals.
func keepsAuditStatusMessage(kept, unconfirmed int) string {
	var parts []string
	switch {
	case kept == 1:
		parts = append(parts, keepsAuditMessage)
	case kept > 1:
		parts = append(parts, fmt.Sprintf("Audit to Strict not applied to %d running containers: their live exec routes cannot change class, so they keep their last-good Audit exec policies until they restart; restart them to apply Strict", kept))
	}
	switch {
	case unconfirmed == 1:
		parts = append(parts, keepsAuditUnconfirmedMessage)
	case unconfirmed > 1:
		parts = append(parts, fmt.Sprintf("Audit to Strict not applied to %d running containers whose Audit exec routes are not confirmed (they failed their health check, or this agent never committed one): their exec protection is not confirmed until they restart", unconfirmed))
	}
	return strings.Join(parts, "; ")
}

// keepsAuditOnly reports whether every cause in err is a kept keeps-Audit
// refusal (not disowned), next to the unconfirmed note: like witnessOnly, the
// note alone, or any other leaf, is not. Wrapping errors (fmt.Errorf, joins,
// protectionError) are walked.
func keepsAuditOnly(err error) bool {
	found := false
	var walk func(error) bool
	walk = func(e error) bool {
		switch u := e.(type) {
		case nil:
			return true
		case *ExecKeepsAuditError:
			kept := !u.routeUnconfirmed()
			found = found || kept
			return kept
		case interface{ Unwrap() []error }:
			for _, inner := range u.Unwrap() {
				if !walk(inner) {
					return false
				}
			}
			return true
		}
		if e == errProtectionUnconfirmed {
			return true
		}
		if inner := errors.Unwrap(e); inner != nil {
			return walk(inner)
		}
		return false
	}
	return err != nil && walk(err) && found
}

// protectionKeepsAuditOnly reports whether every protectionError in err (an
// unconfirmed binding of this pass) is unconfirmed only by a kept
// keeps-Audit refusal (keepsAuditOnly).
func protectionKeepsAuditOnly(err error) bool {
	ok := true
	var walk func(error)
	walk = func(e error) {
		switch u := e.(type) {
		case nil:
			return
		case *protectionError:
			ok = ok && keepsAuditOnly(u.error)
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
	return ok
}

// disownKeepsAudit marks every keeps-Audit refusal in err whose Audit route
// is not established: it failed attestation or its health check in the same
// pass, or this agent never committed one.
func disownKeepsAudit(err error) {
	var walk func(error)
	walk = func(e error) {
		switch u := e.(type) {
		case nil:
			return
		case *ExecKeepsAuditError:
			u.unconfirmed = true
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
}

// keepsStrictError is an ErrExecFenceKeepsStrict refusal, with whether this
// agent owns the binding's last-good native exec route and the fence attests
// the Strict child bound to it. Owned, that Strict route is kept (and
// refenced if it fails attestation). Otherwise the child stays Strict and
// nothing hands it over: the fence denies every exec in the container until
// it restarts. Unknown (never owned): the fence could not be read, or the
// route failed attestation and its refence failed too, so neither is
// established.
type keepsStrictError struct {
	owned   bool
	unknown bool
	err     error
}

const (
	keepsStrictOwnedMessage   = "Strict policy kept: the exec restart fence refuses Strict to Audit for a live container until it restarts; this agent keeps the last-good Strict exec route, which serves while it attests"
	keepsStrictUnownedMessage = "Strict to Audit refused for a live container, and no Strict exec route of this agent serves it: the exec restart fence denies every exec in the container until it restarts"
	keepsStrictUnknownMessage = "Strict to Audit refused for a live container whose exec protection is unknown: its Strict exec route failed attestation and could not be refenced, or its fence or route class is unknown"
)

func (e *keepsStrictError) Error() string {
	if e.unknown {
		return keepsStrictUnknownMessage + ": " + e.err.Error()
	}
	if e.owned {
		return keepsStrictOwnedMessage + ": " + e.err.Error()
	}
	return keepsStrictUnownedMessage + ": " + e.err.Error()
}
func (e *keepsStrictError) Unwrap() error { return e.err }

// countKeepsStrict counts every distinct keeps-Strict refusal in err (a
// policy's failures joined over all its bindings): owned, unowned (the fence
// denies every exec) or unknown. errors.As would see only the first, in
// binding map order.
func countKeepsStrict(err error) (owned, unowned, unknown int) {
	seen := map[*keepsStrictError]bool{}
	var walk func(error)
	walk = func(e error) {
		switch u := e.(type) {
		case nil:
			return
		case *keepsStrictError:
			if !seen[u] {
				seen[u] = true
				switch {
				case u.unknown:
					unknown++
				case u.owned:
					owned++
				default:
					unowned++
				}
			}
		case interface{ Unwrap() []error }:
			for _, inner := range u.Unwrap() {
				walk(inner)
			}
			return
		}
		walk(errors.Unwrap(e))
	}
	walk(err)
	return owned, unowned, unknown
}

// keepsStrictMessage states a policy's keeps-Strict refusals: owned bindings
// keep this agent's last-good Strict route, unowned ones are held Strict with
// no route of this agent, so the fence denies every exec there; for unknown
// ones neither is established.
func keepsStrictMessage(owned, unowned, unknown int) string {
	var unknownPart string
	switch {
	case unknown == 1:
		unknownPart = keepsStrictUnknownMessage
	case unknown > 1:
		unknownPart = fmt.Sprintf("Strict to Audit refused for %d live containers whose exec protection is unknown: their Strict exec routes failed attestation and could not be refenced, or their fence or route class is unknown", unknown)
	}
	if owned+unowned == 0 {
		return unknownPart
	}
	if unknownPart == "" {
		return knownKeepsStrictMessage(owned, unowned)
	}
	return knownKeepsStrictMessage(owned, unowned) + "; " + unknownPart
}

// knownKeepsStrictMessage states the owned and unowned keeps-Strict refusals.
func knownKeepsStrictMessage(owned, unowned int) string {
	switch {
	case unowned == 0 && owned == 1:
		return keepsStrictOwnedMessage
	case owned == 0 && unowned == 1:
		return keepsStrictUnownedMessage
	case unowned == 0:
		return fmt.Sprintf("Strict policy kept on %d bindings: the exec restart fence refuses Strict to Audit for live containers until they restart; this agent keeps their last-good Strict exec routes, which serve while they attest", owned)
	case owned == 0:
		return fmt.Sprintf("Strict to Audit refused for %d live containers, and no Strict exec route of this agent serves them: the exec restart fence denies every exec in them until they restart", unowned)
	}
	return fmt.Sprintf("Strict to Audit refused for %d live containers: no Strict exec route of this agent serves %d of them, and the exec restart fence denies every exec in those until they restart; this agent keeps the last-good Strict exec route of the other %d, which serves while it attests", owned+unowned, unowned, owned)
}

// disownKeepsStrict marks a keeps-Strict refusal in err after its Strict
// route failed attestation in the same pass: it no longer serves. Refenced,
// the fence denies every exec of the container (unowned); if the refence
// failed, the protection is unknown.
func disownKeepsStrict(err error, refenced bool) {
	var keepsStrict *keepsStrictError
	if errors.As(err, &keepsStrict) {
		keepsStrict.owned = false
		keepsStrict.unknown = keepsStrict.unknown || !refenced
	}
}

// execRefenceError is a failed Refence of a route that failed attestation:
// the fence state of its child is not established.
type execRefenceError struct{ err error }

func (e *execRefenceError) Error() string { return "exec fence refence failed: " + e.err.Error() }
func (e *execRefenceError) Unwrap() error { return e.err }

// ExecFenceCandidate binds the resolved plan to its current census identity.
// Scope reports any exec policy potentially selecting a present or future
// child of this pod (pod selector, not just current container matches).
// Unknown candidates may retain last-good mode, never authorize Off.
type ExecFenceCandidate struct {
	Binding Binding
	Plan    Plan
	Known   bool
	Scope   bool
	// MayStrict is pod-level, like Scope (fenceCandidate: every exec policy
	// whose pod selector matches the pod, any container, an invalid one
	// included): a Strict child of the pod may be selected. It is the pod's
	// fallback proof: the census publishes an Audit fallback only when no
	// candidate of the pod has it (and no child is Strict and the pinned row
	// is not Strict), so a one-candidate PreparePod decides the same fallback
	// as a full Prepare.
	MayStrict bool
	// NoExec: the binding is selected only by valid policies without exec
	// (http only, for example). It gets no exec route; a route left from
	// an earlier plan is withdrawn through the fence (withdrawManagedFence),
	// and it is not marked for exec outage enforcement.
	NoExec bool
	// ExecWithdrawn: IG is known to have withdrawn the binding's exec route
	// before its Strict child was released: under a Strict plan the child is
	// republished Strict (every exec denied), never Audit over that route.
	ExecWithdrawn bool
}

// ExecFence coordinates v2 pod marking with exact native publication. It
// runs under the controller's reconciliation lock. All implementations must
// preserve last-good marks if preparation fails.
type ExecFence interface {
	// Prepare commits the census pod by pod. The map holds the pods whose
	// census is held, and why: exec of a held pod keeps its last-good plan
	// and fence rows and is never reported protected or Off, while every
	// other pod proceeds. An error refuses the census for every pod.
	Prepare(context.Context, []ExecFenceCandidate) (map[types.UID]error, error)
	// PreparePod commits one container's classification into its pod's
	// census without the full reset Prepare does (S8b: a binding made at NRI
	// StartContainer, before the task starts). The pod's other rows are
	// retained (a census omission is never withdrawal). The pod's fallback
	// comes from the candidate's pod-level MayStrict (Strict unless it proves
	// no Strict child can be selected), never from this child alone. Only a Known
	// candidate is prepared; an error prepares nothing of it, so its native
	// publication is refused (BeforeReplace) and a Strict pod's new child
	// stays unbound, which the fence denies.
	PreparePod(context.Context, ExecFenceCandidate) error
	BeforeReplace(context.Context, Binding, string) error
	VerifyAndMove(context.Context, Binding, string) error
	Refence(context.Context, Binding) error
	// PrepareWithdrawal seals an inherited or locally handed-over managed
	// child before native withdrawal. False means no managed fence receipt
	// needs withdrawal; it does not attest any native cleanup.
	PrepareWithdrawal(context.Context, Binding) (bool, error)
	Withdrawn(context.Context, Binding) error
	Deactivate(context.Context, Binding) error
	// NativeOnly reports whether the binding's native custody names no
	// fence child of this agent process: no custody, or custody taken while
	// its pod's census was held and never given a child since. A route of
	// such a binding was never handed over. False when unknown.
	NativeOnly(context.Context, Binding) bool
	// Classified reports whether the current census holds a committed
	// classification of the binding's exact identity: its row was committed
	// by the last full Prepare (a pod that was not held) or by a PreparePod
	// since. A held census, a failed PreparePod or a refused fence gives
	// false. PrepareStartingUnbound skips its census write only on it.
	Classified(context.Context, Binding) bool
}

// execPlanner is a Backend that gives its exec backend a plan derived from
// the binding's plan (SectionBackend.ExecPlan). The fence classifies and
// hands over that exact plan, never the whole binding plan.
type execPlanner interface {
	ExecPlan(Plan) Plan
}

// execSections is a Backend with an exec section next to other sections
// (SectionBackend). The fence acts on the exec section alone: without a
// committed census only exec is held while the other sections still
// reconcile; a failing other section never refences a committed exec
// section; and an exec withdrawal never withdraws another section.
type execSections interface {
	ReplaceExec(context.Context, Binding, Plan, error) (ReplaceResult, ExecSectionResult, error)
	AttestExec(context.Context, Binding) error
	OwnsExec(Binding) bool
	WithdrawExec(context.Context, Binding) (WithdrawResult, error)
	WithdrawHoldingExec(context.Context, Binding, error) (WithdrawResult, error)
	RetryExecCleanups(ctx context.Context, held func(Binding) bool) error
}
