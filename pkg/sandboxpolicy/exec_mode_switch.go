// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// Live exec mode switch, Strict to Audit (SUB-10615). A running container's
// exec route is switched in place from Strict to Audit when the product
// exec engine can change the class of a live route (ExecModeSwitcher) and
// the exec restart fence can weaken a committed child (it implements
// execClassWeakenFence). Without either (an older product object, a node
// without the fence's weaken) a Strict to Audit edit of a running container
// keeps the refusal, reported as ExecModeSwitchUnsupported.
// See docs/features/sandbox-policy.md, "Live exec mode switch".

// Ready reasons of the live exec mode switch, in precedence order (highest
// first; ExecModeSwitchRestartRequired, the refused Audit to Strict edit,
// ranks between Interrupted and Draining).
const (
	// ExecModeSwitchInterrupted: the exec restart fence keeps the container
	// Strict and this agent has no live Strict route of it to switch (an
	// agent restart during a switch, or an edit to Audit while the agent was
	// down or after its Strict route was lost). The fence denies its exec
	// while no route of this agent serves it, until it restarts.
	ExecModeSwitchInterrupted = "ExecModeSwitchInterrupted"
	// ExecModeSwitchDraining: the switch was refused because execs of the
	// old revision were still in flight past the drain timeout; the
	// last-good Strict route stays and the switch is retried at each
	// refresh.
	ExecModeSwitchDraining = "ExecModeSwitchDraining"
	// ExecModeSwitchUnsupported: this node's exec engine (or exec restart
	// fence) cannot switch a running container; the container keeps its
	// Strict exec route until it restarts.
	ExecModeSwitchUnsupported = "ExecModeSwitchUnsupported"
	// ExecModeSwitching: a switch was attempted and did not commit for
	// another cause (named in the error); the last-good Strict route stays
	// and the switch is retried at each refresh.
	ExecModeSwitching = "ExecModeSwitching"
)

// execSwitchStrictToAudit is the direction label of the switch metrics.
const execSwitchStrictToAudit = "strict_to_audit"

// ExecModeSwitcher is a Backend whose exec engine can change the exec class
// of a live route (the product object advertises the capability).
type ExecModeSwitcher interface {
	ExecModeSwitchSupported() bool
}

// execClassWeakenFence is an ExecFence that can weaken a live Strict child
// after its route committed Audit (restartfence CommitClassWeaken).
type execClassWeakenFence interface {
	ClassWeakenSupported() bool
}

// ExecModeSwitchMetrics receives the switch metrics (Options.ExecModeSwitchMetrics).
// metricsmanager.MetricsManager implements it.
type ExecModeSwitchMetrics interface {
	// ReportSandboxPolicyExecModeSwitch counts one switch outcome.
	ReportSandboxPolicyExecModeSwitch(direction, result string)
	// ReportSandboxPolicyExecModeSwitchDrain records how long one switch
	// publication (committed or refused as draining) took.
	ReportSandboxPolicyExecModeSwitchDrain(seconds float64)
}

// ExecModeSwitchDrainingError is a class-change publication the exec engine
// refused because execs of the old revision were still in flight (IG's
// revision drain timed out). Nothing was published: the last-good route
// stays.
type ExecModeSwitchDrainingError struct{ Err error }

func (e *ExecModeSwitchDrainingError) Error() string {
	return "exec mode switch not committed: in-flight execs of the old revision did not drain: " + e.Err.Error()
}
func (e *ExecModeSwitchDrainingError) Unwrap() error { return e.Err }

// ExecFenceWeakenPendingError is the fence's refusal to weaken a Strict
// child after its route committed and attested Audit. The child stays
// Strict and bound to this agent's route (stricter than the route: only an
// agent outage denies), and the step is retried at each refresh.
type ExecFenceWeakenPendingError struct{ Err error }

func (e *ExecFenceWeakenPendingError) Error() string {
	return "exec restart fence weaken step pending: " + e.Err.Error()
}
func (e *ExecFenceWeakenPendingError) Unwrap() error { return e.Err }

// execSwitch is a binding's Strict to Audit switch in progress: from the
// first attempt until its route committed Audit and the fence child is
// Audit too. Pruned with the binding (pruneExecHolds).
type execSwitch struct {
	// committed: the Audit route committed (counted once).
	committed bool
	// weakenPending: the route committed Audit but the fence step did not
	// succeed (ExecFence.VerifyAndMove failed): the intent is kept, so each
	// refresh retries the fence step.
	weakenPending bool
	// ended: the binding ended (ExecBindingTerminalError) with the weaken
	// pending, or while unknown. The fence weaken attests the live route
	// first, which IG withdrew, so the child stays Strict until the
	// container restarts; an unknown outcome's route may run Audit until
	// then. The state stays (until the binding goes) and is reported,
	// never "enforced" or the last-good bindings.
	ended bool
	// weakenCounted: weaken_pending was counted (once per switch).
	weakenCounted bool
	// unknown: a switch publication's outcome is unknown (IG may run
	// Audit). Cleared only by a commit, as the fence's maybeAudit: an
	// abort or a refusal does not tell whether that publication committed.
	unknown bool
	// toStrict: the switch is Audit to Strict (SUB-10616). Its unknown
	// outcome may leave the route Strict or Audit; the child is Strict.
	toStrict bool
	// execRollback: the pending rollback of a strengthened child, one
	// unit: cleared (clearRollback) and kept (execSwitchOutcome) whole, so
	// no field of it is missed.
	execRollback
}

// execRollback is the rollback state of an Audit to Strict switch
// (execSwitch.execRollback).
type execRollback struct {
	// rollbackPending: an Audit to Strict switch did not commit after the
	// fence strengthened the child, and binding it back to the Audit route
	// (RollbackClassStrengthen) failed: the child stays Strict and bound
	// (fail-closed: only an agent outage denies). Retried at each refresh
	// whatever the selection says; rollbackCause names the failure.
	rollbackPending bool
	rollbackCause   string
	// rollbackUnbound: the failed rollback found the child Strict and
	// unbound (refenced): every exec of the container is denied now.
	rollbackUnbound bool
	// rollbackEnded: IG withdrew the binding (ExecBindingTerminalError)
	// with the child strengthened: every exec is denied now (the child
	// unbound) or none is checked (still bound: the fence defers to the
	// withdrawn route, which allows); no withdrawal can
	// set it Off while a policy selects the container (the fence needs an
	// Off classification), so only a restart ends it. Still retried.
	rollbackEnded bool
	// rollbackNext, rollbackDelay: the backoff of an ended rollback's
	// retries (it mostly cannot succeed until the container is gone):
	// retried at rollbackNext, the delay doubled up to
	// execRollbackEndedMaxDelay.
	rollbackNext  time.Time
	rollbackDelay time.Duration
	// releaseNext, releaseDelay: the same backoff for the retries of a
	// failed ReleaseStrictChild (apart from the rollback's, so a plan that
	// just turned Audit is released at once).
	releaseNext  time.Time
	releaseDelay time.Duration
	// released: the rollback could never attest (rollbackUnbound or
	// rollbackEnded) and the binding's plan is Audit or has no exec, so the
	// fence released the Strict child (ReleaseStrictChild: Off, nothing
	// denied). rollbackPending stays until a census shows the child
	// republished in its class (StrictChildReleased): no Audit claimed
	// before.
	released bool
	// releaseLost: a plan other than Audit or no exec met the released
	// child while it was Off, or Audit with no Audit route of this agent
	// (sticky): the census republishes it in that class (Strict: no exec
	// route of this agent bound, every exec denied), so it is never stated
	// released again; still cleared as released is (retryRollback).
	releaseLost bool
}

// mayBeAudit: the route may already be Audit (committed with the weaken
// pending, or a switch publication of unknown outcome). The intent is kept
// whatever the selection says now, and the status never claims a Strict
// route for it.
func (sw execSwitch) mayBeAudit() bool { return sw.weakenPending || sw.unknown }

// execModeSwitchState marks a policy failure with a switch reason for one
// binding; status picks the highest reason (execSwitchStatus).
type execModeSwitchState struct {
	reason string
	// cause names the refusal of an ExecModeSwitching switch in the status
	// message, so a refusal that persists is never silent.
	cause string
	// unknown: the switch publication's outcome is unknown (IG may run
	// Audit already), so the message claims no Strict route.
	unknown bool
	// toStrict: the switch is Audit to Strict; census is IG's refusal's
	// census (ExecModeSwitchRestartRequired).
	toStrict bool
	census   *ExecStrictCensus
	// route: what serves the binding while the switch waits, so the
	// message claims Strict enforcement only for a confirmed Strict route
	// (R4): "" the last-good Strict route, routeHeld the exec hold's
	// allow-all route, routeUnconfirmed a binding whose protection is
	// unconfirmed (a refenced child, a partial commit, a held census).
	route string
}

const (
	routeHeld        = "held"
	routeUnconfirmed = "unconfirmed"
	// routeEnded marks a binding that ended with the weaken pending.
	routeEnded = "ended"
	// routeEndedUnknown marks a binding that ended while a switch's outcome
	// was unknown: the route IG keeps may be Audit or Strict.
	routeEndedUnknown = "ended-unknown"
	// routeStrictEdit marks an unknown outcome under an edit back to Strict.
	routeStrictEdit = "strict-edit"
	// routeRollback marks an Audit to Strict switch whose rollback is
	// pending: the fence keeps the child Strict over the Audit route.
	routeRollback = "rollback"
	// routeRollbackUnbound is routeRollback with the child unbound
	// (ErrExecFenceChildUnbound): every exec is denied now.
	routeRollbackUnbound = "rollback-unbound"
	// routeRollbackEnded is a pending rollback whose binding IG withdrew
	// (execSwitch.rollbackEnded).
	routeRollbackEnded = "rollback-ended"
	// routeReleased is a pending rollback whose Strict child the fence
	// released (execSwitch.released), its Audit republish pending.
	routeReleased = "released"
	// routeReleaseLost is a released child that met a non-Audit plan
	// (execSwitch.releaseLost).
	routeReleaseLost = "release-lost"
	// routeAdopted: an Audit route of this agent committed over a previous
	// agent's Strict child (ExecFenceAdoptedError) that the fence has not
	// released yet: every exec is denied until it does.
	routeAdopted = "adopted"
	// routeAdoptedEnded is routeAdopted when IG refuses the container's
	// exec binding for good: no Audit commit, so no release.
	routeAdoptedEnded = "adopted-ended"
	// routeUnknown marks an Audit to Strict switch of unknown outcome that
	// the next refresh resumes.
	routeUnknown = "unknown"
	// routeAuditEdit marks an Audit to Strict switch of unknown outcome
	// under another plan (an edit back to Audit).
	routeAuditEdit = "audit-edit"
)

// strictClaimPhrases: every phrase by which a status claims this agent's
// Strict exec route enforces. A message that contains one is chosen only
// when strictConfirmed holds (R4); the invariant harness checks each
// status against this list, so a new Strict-claiming message must be
// added here.
var strictClaimPhrases = []string{
	"last-good Strict exec policy enforced",
	"keeps its Strict exec policy",
	"keeps the last-good Strict exec route",
	"keep their last-good Strict exec routes",
	"keeps the last-good Strict exec route of the other",
}

// auditClaimPhrase: the weaken note's claim that this agent's Audit exec
// route enforces. Made only on current evidence of the handover: the
// policy is Ready (the R3 exception: attested Audit route, child bound) and
// no binding with the weaken pending is unconfirmed now. Otherwise the note
// keeps the pending weaken and its cause, without the claim. The invariant
// harness checks it.
const auditClaimPhrase = "the Audit exec policy is enforced"

// execEndedMayBeAuditPhrase: the claim of a binding that ended while its
// route may be Audit (the invariant harness checks it, R4).
const execEndedMayBeAuditPhrase = "the exec route may be Audit and protection is unconfirmed until the container restarts"

// switchRoutes orders the route variants of one reason in the message.
var switchRouteOrder = []string{"", routeHeld, routeUnconfirmed, routeAdopted}

// execSwitchMessages: the message of each waiting reason per route variant.
var execSwitchMessages = map[string]map[string]string{
	ExecModeSwitching: {
		"":               execSwitchingMessage,
		routeHeld:        execSwitchHeldMessage,
		routeUnconfirmed: execSwitchUnconfirmedMessage,
		routeAdopted:     execSwitchAdoptedMessage,
	},
	ExecModeSwitchDraining: {
		"":               execSwitchDrainingMessage,
		routeHeld:        execSwitchHeldDrainingMessage,
		routeUnconfirmed: execSwitchUnconfirmedDrainingMessage,
	},
}

func (e *execModeSwitchState) Error() string {
	if e.toStrict {
		return toStrictMessage(e.reason, e.route, e.census)
	}
	switch e.reason {
	case ExecModeSwitchInterrupted:
		return execSwitchInterruptedMessage
	case ExecModeSwitchRestartRequired:
		if e.route == routeEndedUnknown {
			return execSwitchEndedUnknownMessage
		}
		if e.route == routeAdoptedEnded {
			return execSwitchAdoptedEndedMessage
		}
		return execSwitchEndedMessage
	case ExecModeSwitchDraining:
		return execSwitchMessages[ExecModeSwitchDraining][e.route]
	case ExecModeSwitchUnsupported:
		if e.route != "" {
			return execSwitchUnsupportedUnconfirmedMessage
		}
		return execSwitchUnsupportedMessage
	}
	if e.unknown {
		return execSwitchUnknownMessage
	}
	return execSwitchMessages[ExecModeSwitching][e.route]
}

// ErrPublicationPending marks a native publication whose outcome is
// unknown: the backend keeps it pending and finalizes it at the next
// refresh (resumed, or aborted when superseded).
var ErrPublicationPending = errors.New("publication outcome unknown, finalized at the next refresh")

// ErrPublicationLatched marks a pending publication whose outcome is
// unknown and that can never be finalized: the engine publishes nothing more
// on the binding (IG latches its session after an undecidable revision), so
// the next refresh ends the binding and only a container restart resolves
// it. Joined with ErrPublicationPending.
var ErrPublicationLatched = errors.New("the engine publishes nothing more on this binding; a container restart resolves the outcome")

// PublicationLatchedError is the pending publication of a binding whose
// outcome is unknown and never finalized (ErrPublicationLatched): it is
// ErrPublicationPending for callers (errors.Is), without that error's
// "finalized at the next refresh" text, which would contradict the status.
type PublicationLatchedError struct{ Generation uint64 }

func (e *PublicationLatchedError) Error() string {
	return fmt.Sprintf("full publication %d: outcome unknown, never finalized: %v", e.Generation, ErrPublicationLatched)
}

func (e *PublicationLatchedError) Is(target error) bool {
	return target == ErrPublicationPending || target == ErrPublicationLatched
}

const (
	execSwitchAdoptedMessage                = "the exec restart fence keeps a previous agent's Strict child of this container under its Audit exec route: every exec in it is denied until the release after the Audit commit; retried at each refresh"
	execSwitchAdoptedEndedMessage           = "the exec restart fence keeps a previous agent's Strict child of this container, and IG refuses this container's exec binding, so the Audit exec route that would release it cannot commit: every exec in it is denied until the container restarts; restart the container"
	execSwitchInterruptedMessage            = "exec restart fence is still Strict for this container and this agent cannot change it; restart the container to apply Audit"
	execSwitchDrainingMessage               = "switching exec from Strict to Audit: execs of the old revision were still in flight; last-good Strict exec policy enforced, retried at the next refresh"
	execSwitchUnsupportedMessage            = "this node's exec engine cannot switch a running container from Strict to Audit; it keeps its Strict exec policy until it restarts"
	execSwitchUnsupportedUnconfirmedMessage = "this node's exec engine cannot switch a running container from Strict to Audit; no Strict exec policy of this agent is confirmed for it (see the refusal); restart the container to apply Audit"
	execSwitchUnknownMessage                = "switching exec from Strict to Audit: the publication's outcome is unknown (the exec policy is Strict or Audit), finalized at the next refresh"
	execSwitchEndedMessage                  = "the exec route ended (IG withdrew it) before the exec restart fence weakened the child after the switch to Audit: the child stays Strict until the container restarts, and an agent restart before then denies every exec in it; restart the container"
	execSwitchEndedUnknownMessage           = "IG publishes nothing more on this exec binding after a switch to Audit whose outcome is unknown: " + execEndedMayBeAuditPhrase + "; restart the container"
	execSwitchUnknownStrictEditMessage      = "switching exec from Strict to Audit: the publication's outcome is unknown (the exec policy is Strict or Audit); the edit back to Strict is not applied until it is resolved: edit the policy back to Audit to finalize the switch, or restart the container"
	execSwitchingMessage                    = "switching exec from Strict to Audit did not commit; last-good Strict exec policy enforced, retried at the next refresh"
	execSwitchHeldMessage                   = "switching exec from Strict to Audit did not commit; the held allow-all exec route stays (no exec policy is enforced while held), retried at the next refresh"
	execSwitchUnconfirmedMessage            = "switching exec from Strict to Audit did not commit; this binding's exec protection is unconfirmed (no Strict exec policy is confirmed), retried at the next refresh"
	execSwitchUnconfirmedDrainingMessage    = "switching exec from Strict to Audit: execs of the old revision were still in flight; this binding's exec protection is unconfirmed (no Strict exec policy is confirmed), retried at the next refresh"
	execSwitchHeldDrainingMessage           = "switching exec from Strict to Audit: execs of the old revision were still in flight; the held allow-all exec route stays (no exec policy is enforced while held), retried at the next refresh"
	execWeakenPendingNote                   = "exec restart fence still Strict for %d container(s) until its weaken step succeeds (retried at each refresh)"
)

// execSwitchRank orders the switch reasons, ExecModeSwitchRestartRequired
// included (higher wins).
func execSwitchRank(reason string) int {
	switch reason {
	case ExecModeSwitchInterrupted:
		return 5
	case ExecModeSwitchRestartRequired:
		return 4
	case ExecModeSwitchDraining:
		return 3
	case ExecModeSwitchUnsupported:
		return 2
	case ExecModeSwitching:
		return 1
	}
	return 0
}

// execSwitchStatus returns the highest switch reason in err and its message
// (each distinct reason once, highest first; ExecModeSwitching with its
// distinct causes).
func execSwitchStatus(err error) (string, string) {
	reason, parts := execSwitchParts(err)
	message, _ := composeStatusTail(parts, nil)
	return reason, message
}

// execSwitchParts is execSwitchStatus with each part's causes kept apart, so
// the status can cut them to one shared budget (composeStatusTail).
func execSwitchParts(err error) (string, []statusPart) {
	// found: any state of the reason; byRoute: the reasons' states that
	// are not unknown, per route variant, with their causes (each variant
	// its own message).
	found := map[string]bool{}
	byRoute := map[string]map[string]bool{}
	causes := map[string][]string{}
	unknown, unknownStrictEdit := false, false
	strictParts := map[strictPartKey]strictPart{}
	var strictOrder []strictPartKey
	var walk func(error)
	walk = func(e error) {
		switch u := e.(type) {
		case nil:
			return
		case *execModeSwitchState:
			found[u.reason] = true
			if u.toStrict {
				k := strictPartKey{u.reason, u.route}
				if _, ok := strictParts[k]; !ok {
					strictOrder = append(strictOrder, k)
				}
				part := strictParts[k]
				if u.census != nil {
					part.census = part.census.add(*u.census)
					part.counted = true
				}
				if u.cause != "" && !slices.Contains(part.causes, u.cause) {
					part.causes = append(part.causes, u.cause)
				}
				strictParts[k] = part
				return
			}
			if u.unknown {
				if u.route == routeStrictEdit {
					unknownStrictEdit = true
				} else {
					unknown = true
				}
				return
			}
			if byRoute[u.reason] == nil {
				byRoute[u.reason] = map[string]bool{}
			}
			byRoute[u.reason][u.route] = true
			if u.cause != "" && !slices.Contains(causes[u.route], u.cause) {
				causes[u.route] = append(causes[u.route], u.cause)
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
	// Sorted: the error tree is built by ranging over the bindings map, and
	// a reordered message would rewrite the status at every refresh.
	for _, c := range causes {
		slices.Sort(c)
	}
	best := ""
	var parts []statusPart
	for _, r := range []string{ExecModeSwitchInterrupted, ExecModeSwitchRestartRequired, ExecModeSwitchDraining, ExecModeSwitchUnsupported, ExecModeSwitching} {
		if !found[r] {
			continue
		}
		if best == "" {
			best = r
		}
		// Unsupported keeps today's message (the keeps-Strict refusal, or
		// IG's class-change refusal in the error): only the reason names
		// it.
		switch r {
		case ExecModeSwitching, ExecModeSwitchDraining:
			if r == ExecModeSwitching && unknown {
				parts = append(parts, statusPart{text: execSwitchUnknownMessage})
			}
			if r == ExecModeSwitching && unknownStrictEdit {
				parts = append(parts, statusPart{text: execSwitchUnknownStrictEditMessage})
			}
			for _, route := range switchRouteOrder {
				if !byRoute[r][route] {
					continue
				}
				part := statusPart{text: execSwitchMessages[r][route]}
				if r == ExecModeSwitching {
					part.cause = strings.Join(causes[route], "; ")
				}
				parts = append(parts, part)
			}
		case ExecModeSwitchInterrupted:
			parts = append(parts, statusPart{text: execSwitchInterruptedMessage})
		case ExecModeSwitchRestartRequired:
			// A binding that ended with the weaken pending, or while a
			// switch's outcome was unknown.
			if byRoute[r][routeEnded] {
				parts = append(parts, statusPart{text: execSwitchEndedMessage})
			}
			if byRoute[r][routeEndedUnknown] {
				parts = append(parts, statusPart{text: execSwitchEndedUnknownMessage})
			}
			if byRoute[r][routeAdoptedEnded] {
				parts = append(parts, statusPart{text: execSwitchAdoptedEndedMessage})
			}
		}
		// Audit to Strict parts of this reason, in a stable order.
		keys := slices.DeleteFunc(slices.Clone(strictOrder), func(k strictPartKey) bool { return k.reason != r })
		slices.SortFunc(keys, func(a, b strictPartKey) int { return strings.Compare(a.route, b.route) })
		for _, k := range keys {
			part := strictParts[k]
			var census *ExecStrictCensus
			if part.counted {
				census = &part.census
			}
			slices.Sort(part.causes)
			parts = append(parts, statusPart{text: toStrictMessage(k.reason, k.route, census), cause: strings.Join(part.causes, "; ")})
		}
	}
	return best, parts
}

// strictPartKey and strictPart gather the Audit to Strict switch states of
// a policy per reason and route variant, their censuses summed.
type strictPartKey struct{ reason, route string }
type strictPart struct {
	census  ExecStrictCensus
	counted bool
	causes  []string
}

// toStrictMessage is the status text of an Audit to Strict switch that did
// not apply (SUB-10616), per reason and what serves the binding meanwhile
// (route): "" the last-good Audit route (claimed only when confirmed),
// routeUnconfirmed, routeHeld, routeRollback (the fence keeps the child
// Strict), routeEndedUnknown (the outcome is unknown and never finalized).
func toStrictMessage(reason, route string, census *ExecStrictCensus) string {
	switch route {
	case routeRollbackEnded:
		return execSwitchRollbackEndedMessage
	case routeReleased:
		return execSwitchReleasedMessage
	case routeReleaseLost:
		return execSwitchReleaseLostMessage
	case routeEndedUnknown:
		return execSwitchToStrictUnknownMessage
	case routeUnknown:
		return execSwitchToStrictPendingMessage
	case routeAuditEdit:
		return execSwitchToStrictPendingEditMessage
	}
	head := "switching exec from Audit to Strict did not commit"
	switch reason {
	case ExecModeSwitchDraining:
		head = "switching exec from Audit to Strict: execs of the old revision were still in flight"
	case ExecModeSwitchRestartRequired:
		head = "Audit to Strict not applied: the container's Audit history could not be read"
		if census != nil {
			head = "Audit to Strict not applied: the container has Audit history (" + census.String() + "); restart the container to apply Strict"
		}
	}
	tail := "last-good Audit exec policy enforced, retried at the next refresh"
	switch route {
	case routeUnconfirmed:
		tail = "this binding's exec protection is unconfirmed (no Audit exec route is confirmed), retried at the next refresh"
	case routeHeld:
		tail = "the held allow-all exec route stays (no exec policy is enforced while held), retried at the next refresh until the hold ends"
	case routeRollback:
		tail = execSwitchRollbackTail
	case routeRollbackUnbound:
		tail = execSwitchRollbackUnboundTail
	}
	return head + "; " + tail
}

const (
	// execSwitchRollbackTail: the fence keeps the child Strict over the
	// Audit route (fail-closed), no Audit coverage claimed.
	execSwitchRollbackTail = "the exec restart fence keeps this container Strict until the switch's rollback step succeeds (an agent outage denies every exec in it), retried at each refresh"
	// execSwitchRollbackUnboundTail: the child is Strict and unbound
	// (refenced): the fence denies every exec now.
	// The rollback may never attest the Audit route (no fence operation
	// sets the child Audit without one), so a restart is named too.
	execSwitchRollbackUnboundTail = "the exec restart fence holds this container Strict and unbound: every exec in it is denied now, until the switch's rollback step succeeds (retried at each refresh) or the container restarts; restart the container"
	// execSwitchReleasedMessage: the fence released the Strict child
	// (execSwitch.released); never Ready before the census republishes it.
	execSwitchReleasedMessage = "the exec restart fence released this container's Strict child, kept by a switch to Strict that did not commit, for its Audit exec policy, or because no exec policy selects it now: no exec in it is denied; released; Audit exec policy pending republish, confirmed at the next refresh"
	// execSwitchReleaseLostMessage: execSwitch.releaseLost.
	execSwitchReleaseLostMessage = "the exec restart fence released this container's Strict child for an Audit exec policy, and the policy is no longer Audit: the fence republishes the child in the new class with no exec route of this agent bound to it, so every exec in it may be denied now, until the container restarts; restart the container"
	// execSwitchRollbackEndedMessage: IG withdrew the binding after the
	// fence strengthened the child (execSwitch.rollbackEnded). An unbound
	// child is denied every exec; for a bound one the fence defers to IG,
	// whose withdrawn route allows every exec unevaluated.
	execSwitchRollbackEndedMessage = "IG withdrew this exec binding after the exec restart fence made the container Strict for a switch to Strict: every exec in it is denied now, or none is checked, until the container restarts; restart the container"
	// execSwitchToStrictUnknownMessage: an Audit to Strict switch whose
	// outcome is unknown and never finalized (IG latched the binding).
	execSwitchToStrictUnknownMessage = "IG publishes nothing more on this exec binding after a switch to Strict whose outcome is unknown: " + execEndedMayBeAuditPhrase + "; restart the container"
	// execSwitchToStrictPendingMessage: an Audit to Strict switch whose
	// outcome is unknown, resumed at the next refresh.
	execSwitchToStrictPendingMessage = "switching exec from Audit to Strict: the publication's outcome is unknown (the exec route is Audit or Strict; the exec restart fence keeps the container Strict), resumed at the next refresh"
	// execSwitchToStrictPendingEditMessage: the same under another plan.
	execSwitchToStrictPendingEditMessage = "switching exec from Audit to Strict: the publication's outcome is unknown (the exec route is Audit or Strict; the exec restart fence keeps the container Strict); the edit is not applied until it is resolved: edit the policy back to Strict to finalize the switch, or restart the container"
)

// statusPart is one part of a status message: its fixed text, and its
// causes, cut to the part's share of the bound (composeStatusTail).
type statusPart struct{ text, cause string }

// composeStatusTail joins refusals, then parts, within the diagnostic bound
// (R7). The refusals (deny-all, restart-required) come first and whole, so
// any cut lands on the parts. Each part is kept whole (its causes at most
// execWeakenCauseLength) while it fits, else with its text whole and its
// cause cut to the room left (at least statusCauseMinimum runes); a part
// that does not fit even so is dropped and counted in a closing "+N more"
// marker. Its cause stays in the status
// error (Error), which carries every switch and weaken cause.
func composeStatusTail(parts []statusPart, refusals []string) (string, bool) {
	const sep = len("; ")
	room := api.MaxStatusDiagnosticLength
	out := slices.Clone(refusals)
	used := 0
	for _, r := range refusals {
		used += utf8.RuneCountInString(r) + sep
	}
	cut, dropped := false, 0
	// Reserved up front, so the marker always fits.
	marker := func(n int) string { return fmt.Sprintf(statusMoreMarker, n) }
	reserve := utf8.RuneCountInString(marker(len(parts))) + sep
	for i, p := range parts {
		// The room for this part: a marker after it is reserved unless it
		// is the last and nothing was dropped.
		limit := room - used - sep
		if i < len(parts)-1 || dropped > 0 {
			limit -= reserve
		}
		text, n := p.text, utf8.RuneCountInString(p.text)
		if p.cause != "" {
			const wrap = len(" ()")
			causeRoom := min(execWeakenCauseLength, limit-n-wrap)
			if causeRoom < statusCauseMinimum {
				dropped++
				continue
			}
			cause, c := boundedText(p.cause, causeRoom)
			cut = cut || c
			text += " (" + cause + ")"
			n = utf8.RuneCountInString(text)
		}
		if n > limit {
			dropped++
			continue
		}
		out, used = append(out, text), used+n+sep
	}
	if dropped > 0 {
		cut = true
		mark := marker(dropped)
		// The marker always shows: when the refusals alone fill the bound,
		// the later ones are cut for it, never the first (deny-all).
		if len(refusals) > 0 && used+utf8.RuneCountInString(mark) > room {
			block, c := boundedText(strings.Join(refusals, "; "), max(room-utf8.RuneCountInString(mark)-sep, utf8.RuneCountInString(refusals[0])))
			cut = cut || c
			out = append([]string{block}, out[len(refusals):]...)
		}
		out = append(out, mark)
	}
	message, c := boundedText(strings.Join(out, "; "), room)
	return message, cut || c
}

// statusCauseMinimum is the least of its own cause a kept part shows.
const statusCauseMinimum = 32

// statusMoreMarker closes a status message whose switch or weaken parts did
// not all fit; their causes are in the status error.
const statusMoreMarker = "+%d more (see the status error)"

// keepsStrictOnly reports whether err holds a keeps-Strict refusal and no
// cause other than it and errProtectionUnconfirmed (wrappers aside): the
// binding is unconfirmed only by the fence keeping its child Strict.
func keepsStrictOnly(err error) bool {
	return onlyCause(err, func(e error) bool { _, ok := e.(*keepsStrictError); return ok })
}

// adoptedOnly is keepsStrictOnly for an Audit route over a previous
// agent's Strict child (ExecFenceAdoptedError): the fence keeps it Strict.
func adoptedOnly(err error) bool {
	return onlyCause(err, func(e error) bool { _, ok := e.(*ExecFenceAdoptedError); return ok })
}

// onlyCause reports whether err holds a cause that is, and no other cause
// than such ones and errProtectionUnconfirmed (wrappers aside).
func onlyCause(err error, is func(error) bool) bool {
	found := false
	var walk func(error) bool
	walk = func(e error) bool {
		if is(e) {
			found = true
			return true
		}
		switch u := e.(type) {
		case nil:
			return true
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
	return walk(err) && found
}

// protectionKeepsStrictOnly reports whether every protectionError in err (an
// unconfirmed binding of this pass) carries a keeps-Strict refusal: the
// binding is unconfirmed because the fence keeps it Strict over no route of
// this agent.
func protectionKeepsStrictOnly(err error) bool {
	return protectionOnly(err, func(e error) bool { return errors.As(e, new(*keepsStrictError)) })
}

// fenceAdopted finds the ExecFenceAdoptedError in err, also inside a
// protectionError (which errors.As does not open); nil when none.
func fenceAdopted(err error) *ExecFenceAdoptedError {
	var found *ExecFenceAdoptedError
	var walk func(error)
	walk = func(e error) {
		switch u := e.(type) {
		case nil:
			return
		case *ExecFenceAdoptedError:
			found = u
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
	return found
}

// protectionAdoptedOnly: every unconfirmed binding in err is an Audit route
// over a previous agent's Strict child (ExecFenceAdoptedError), whose switch
// state names it.
func protectionAdoptedOnly(err error) bool {
	return protectionOnly(err, func(e error) bool { return errors.As(e, new(*ExecFenceAdoptedError)) })
}

// protectionOnly: every protectionError in err has a cause that is.
func protectionOnly(err error, is func(error) bool) bool {
	ok := true
	var walk func(error)
	walk = func(e error) {
		switch u := e.(type) {
		case nil:
			return
		case *protectionError:
			ok = ok && is(u.error)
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

// execModeSwitchSupported reports whether a running container can switch
// from Strict to Audit on this node: the exec engine can change the class
// of a live route, and the exec restart fence, when there is one, can
// weaken the child after the commit.
func (c *Controller) execModeSwitchSupported() bool {
	switcher, ok := c.backend.(ExecModeSwitcher)
	if !ok || !switcher.ExecModeSwitchSupported() {
		return false
	}
	if c.options.ExecFence == nil {
		return true
	}
	weaken, ok := c.options.ExecFence.(execClassWeakenFence)
	return ok && weaken.ClassWeakenSupported()
}

// singleAuditExec reports whether plan has one exec policy and it is Audit.
func singleAuditExec(plan Plan) (CompiledPolicy, bool) {
	exec := execPolicies(plan)
	if len(exec) != 1 || !ExecPlanAuditOnly(Plan{Policies: exec}) {
		return CompiledPolicy{}, false
	}
	return exec[0], true
}

// strictToAudit reports whether a held Strict exec route (class strict, root
// role rootRole) can switch in place to plan: one Audit exec policy with the
// same root role (IG refuses a root role change on a live route).
func strictToAudit(strict bool, rootRole string, plan Plan) bool {
	p, ok := singleAuditExec(plan)
	return strict && ok && p.RootRole == rootRole
}

// markClassChange sets the class-change intent (Plan.ExecClassChange) on a
// prepared binding whose committed exec plan is one Strict policy and whose
// new exec plan is one Audit policy with the same root role, or whose switch
// may already be Audit (execSwitch.mayBeAudit: committed with the fence step
// pending, or of unknown outcome; the census keeps the child Strict until the
// fence weakens it). Without
// the capability the binding is marked switchUnsupported and nothing else
// changes. Callers hold c.mu.
func (c *Controller) markClassChange(ctx context.Context, key string, b preparedExecBinding) preparedExecBinding {
	c.retryRollback(ctx, key, b)
	sw, has := c.execSwitches[key]
	if exec := execPolicies(b.plan); sw.toStrict && sw.unknown && b.err == nil && len(exec) == 1 && !ExecPlanAuditOnly(Plan{Policies: exec}) {
		// No census is read for it, so ExecStrictEligible says why.
		if c.strictCensusReads == nil {
			c.strictCensusReads = map[string]strictCensusRead{}
		}
		c.strictCensusReads[key] = strictCensusRead{policy: exec[0].Identity.UID, err: errSwitchOutcomeUnknown}
	}
	if has && sw.toStrict && sw.unknown && !sw.ended {
		// An Audit to Strict switch of unknown outcome: the same Strict
		// plan resumes it with the intent (no new census: IG's census runs
		// at the commit); any other plan carries no intent, so it never
		// asks IG for a class change.
		if b.err == nil && b.hasOld && !b.holdWithdraw && !b.execTerminal {
			if oldExec := b.old.committedExec(); len(oldExec) == 1 && auditToStrict(ExecPlanAuditOnly(Plan{Policies: oldExec}), oldExec[0].RootRole, b.plan) {
				b.plan.ExecClassChange, b.classChange, b.toStrict = true, true, true
			}
		}
		return b
	}
	var bindErr error
	if exec := execPolicies(b.plan); b.err == nil && b.hasOld && !b.holdWithdraw && !b.execTerminal && len(exec) > 0 && !ExecPlanAuditOnly(Plan{Policies: exec}) && ExecPlanAuditOnly(Plan{Policies: b.old.committedExec()}) {
		// Whatever the switch decides below: an unbound Strict child over
		// the committed Audit route denies every exec.
		bindErr = c.bindAuditChild(ctx, key)
	}
	if b.err == nil && b.hasOld && !b.holdWithdraw && !b.execTerminal && !sw.mayBeAudit() {
		if oldExec := b.old.committedExec(); len(oldExec) == 1 && auditToStrict(ExecPlanAuditOnly(Plan{Policies: oldExec}), oldExec[0].RootRole, b.plan) {
			return c.markStrictward(ctx, key, b, bindErr)
		}
	}
	_, toAudit := singleAuditExec(b.plan)
	eligible := b.err == nil && toAudit && !b.holdWithdraw && !b.execTerminal
	switching := false
	if eligible && b.hasOld {
		if oldExec := b.old.committedExec(); len(oldExec) == 1 {
			switching = strictToAudit(!ExecPlanAuditOnly(Plan{Policies: oldExec}), oldExec[0].RootRole, b.plan)
		}
	}
	pending := has && sw.mayBeAudit()
	if pending && ExecPlanAuditOnly(Plan{Policies: execPolicies(b.plan)}) && !b.holdWithdraw && !b.execTerminal {
		// The route may already be Audit (IG committed it and only the
		// fence weaken is left, or the outcome is unknown). Keep driving
		// it whatever the selection (a second Audit policy, a failed one)
		// or the capability says now: without the intent the fence keeps
		// the child Strict and the status would claim a kept Strict route
		// over a route that may audit.
		b.plan.ExecClassChange, b.classChange = true, true
		return b
	}
	if !switching && !(pending && eligible) {
		if has && !pending && !sw.rollbackPending {
			delete(c.execSwitches, key)
		}
		return b
	}
	if !c.execModeSwitchSupported() {
		b.switchUnsupported = true
		return b
	}
	if c.execSwitches == nil {
		c.execSwitches = map[string]execSwitch{}
	}
	c.execSwitches[key] = sw
	b.plan.ExecClassChange, b.classChange = true, true
	return b
}

// execSwitchOutcome records the outcome of a binding's replace: the switch
// state, its metrics, and the switch reason joined to backendErr for the
// policy status. exec is the exec section's own result (exec.Published: how
// long its publication took). An Audit to Strict switch (toStrict) has its
// own outcome (strictSwitchOutcome); a rollback of an earlier one still
// pending after markClassChange's retry is reported.
func (c *Controller) execSwitchOutcome(ctx context.Context, key string, b preparedExecBinding, exec ExecSectionResult, backendErr error) error {
	rollback := c.execSwitches[key]
	if rollback.rollbackPending {
		// The fence keeps the child Strict over the Audit route: whatever
		// plan came (one the switch does not cover included: two exec
		// policies, a new root role), the rollback state below states it,
		// never a kept Audit route.
		markKeepsAuditRollback(backendErr)
	}
	if b.strictUnread {
		// No history read: the keeps-Audit refusal keeps its claim (the
		// last-good Audit route serves) with the "could not be read"
		// cause, not counted as a restart; the switch is stated as
		// ExecModeSwitching, retried at the next refresh.
		// A pending rollback states it (the child Strict): the unread
		// cause goes into the rollback state, never a separate last-good
		// Audit part next to it.
		if !rollback.rollbackPending {
			markKeepsAuditUnread(backendErr)
			if !b.strictNotRead {
				c.reportSwitch(key, execSwitchAuditToStrict, "failed")
			}
			b.strictRefused, b.strictUnread = false, false
			route := ""
			if b.held != nil {
				route = routeHeld
			} else if errors.As(backendErr, new(*protectionError)) || b.hasOld && b.old.protectionUnconfirmed {
				route = routeUnconfirmed
			}
			return errors.Join(c.execSwitchOutcome(ctx, key, b, exec, backendErr), execHistoryUnreadState(route))
		}
	}
	if b.strictRefused {
		if !rollback.rollbackPending && !b.strictUnread {
			markKeepsAuditHistory(backendErr, b.strictCensus)
		}
		switch {
		case b.strictNotRead:
		case b.strictUnread:
			// No history read (also under a pending rollback, which
			// skips the unread block above): failed, never tainted.
			c.reportSwitch(key, execSwitchAuditToStrict, "failed")
		case b.strictCensus != nil:
			c.reportSwitch(key, execSwitchAuditToStrict, "tainted")
		}
	}
	if b.toStrict {
		err := c.strictSwitchOutcome(ctx, key, b, exec, backendErr)
		if c.execSwitches[key].rollbackPending {
			// Also a rollback that failed in this refresh: no kept Audit
			// route is claimed next to the rollback wording.
			markKeepsAuditRollback(backendErr)
		}
		return err
	}
	if sw := c.execSwitches[key]; sw.toStrict && sw.unknown && !sw.ended && !exec.Committed {
		// Another plan while a switch to Strict is of unknown outcome: the
		// fence keeps the strengthened child Strict and refuses it; only
		// the Strict plan resumes the switch. No kept Audit route is
		// claimed: IG may run Strict.
		disownKeepsAudit(backendErr)
		if errors.Is(backendErr, ErrPublicationLatched) || errors.As(backendErr, new(*ExecBindingTerminalError)) {
			// IG latched or withdrew the binding: no refresh resumes the
			// switch (markClassChange needs a live binding) and no edit
			// finalizes it, so only a restart resolves it.
			sw.ended = true
			c.execSwitches[key] = sw
			return switchState(backendErr, &execModeSwitchState{reason: ExecModeSwitchRestartRequired, toStrict: true, route: routeEndedUnknown})
		}
		return switchState(backendErr, &execModeSwitchState{reason: ExecModeSwitching, toStrict: true, unknown: true, route: routeAuditEdit})
	}
	err := c.strictwardOutcome(key, b, exec, backendErr)
	if !rollback.rollbackPending {
		return err
	}
	if now, ok := c.execSwitches[key]; ok && now.rollbackPending {
		rollback = now // strictwardOutcome may have ended it (rollbackEnded)
	} else {
		// strictwardOutcome dropped the switch (a known commit without the
		// intent): the pending rollback is not its to drop, the child is
		// still Strict. Kept, with whatever else is left of the switch.
		now.execRollback, now.toStrict = rollback.execRollback, true
		c.execSwitches[key] = now
	}
	// markClassChange retried the rollback before this publication and it
	// failed again: the fence keeps the child Strict (fail-closed). A
	// census refusal in this refresh names the Audit history too.
	state := &execModeSwitchState{reason: rollback.rollbackReason(), toStrict: true, route: rollback.rollbackRoute(), cause: rollback.rollbackCause}
	switch {
	case b.strictUnread:
		// No history read: the rollback's state with the unread cause,
		// never a restart for history.
		state.cause = strings.Join(slices.DeleteFunc([]string{state.cause, execHistoryUnreadCause}, func(s string) bool { return s == "" }), "; ")
	case b.strictRefused:
		state.reason, state.census = ExecModeSwitchRestartRequired, b.strictCensus
	}
	return switchState(err, state)
}

// keepsNoLastGood reports whether the state names no confirmed last-good
// route for its binding (an unknown outcome, or any route): switchState
// disowns kept-route refusals for it, and the status replaces the
// "retaining existing last-good bindings" clause.
func (s *execModeSwitchState) keepsNoLastGood() bool { return s.unknown || s.route != "" }

// lastGoodNotRetained walks err for switch states that keep no last-good
// route (keepsNoLastGood): any, and whether one is Audit to Strict.
func lastGoodNotRetained(err error) (found, toStrict bool) {
	var walk func(error)
	walk = func(e error) {
		switch u := e.(type) {
		case nil:
			return
		case *execModeSwitchState:
			if u.keepsNoLastGood() {
				found, toStrict = true, toStrict || u.toStrict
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
	return found, toStrict
}

// switchState joins a switch state to err, the binding's backend error. A
// state that names no confirmed last-good Audit route (an unknown outcome,
// or any route: unconfirmed, held, rollback, ended, an edit while
// unknown) disowns err's keeps-Audit refusals, so the status never claims
// a kept Audit route next to it; a rollback route also marks them covered
// by the rollback. Every switch state goes through here.
func switchState(err error, state *execModeSwitchState) error {
	if state.keepsNoLastGood() {
		disownKeepsAudit(err)
	}
	switch state.route {
	case routeRollback, routeRollbackUnbound, routeRollbackEnded, routeReleased, routeReleaseLost:
		markKeepsAuditRollback(err)
	}
	return errors.Join(err, state)
}

// execRollbackEndedMinDelay and execRollbackEndedMaxDelay bound the backoff
// of an ended rollback's retries (execSwitch.rollbackNext).
const (
	execRollbackEndedMinDelay = 10 * time.Second
	execRollbackEndedMaxDelay = 5 * time.Minute
)

// backOff schedules an ended rollback's next retry after a failure.
func (sw execSwitch) backOff(now time.Time) execSwitch {
	sw.rollbackDelay = min(max(2*sw.rollbackDelay, execRollbackEndedMinDelay), execRollbackEndedMaxDelay)
	sw.rollbackNext = now.Add(sw.rollbackDelay)
	return sw
}

// unreportedState is the switch state a binding states when its replace
// never reached execSwitchOutcome (nil: none): a pending rollback, or a
// switch to Strict that ended with an unknown outcome.
func (sw execSwitch) unreportedState() *execModeSwitchState {
	switch {
	case sw.rollbackPending:
		return sw.rollbackState()
	case sw.toStrict && sw.unknown && sw.ended:
		return &execModeSwitchState{reason: ExecModeSwitchRestartRequired, toStrict: true, route: routeEndedUnknown}
	}
	return nil
}

// holdRefusal is err, the refusal of a held binding's switch, or, while sw's
// rollback is pending, the rollback's state alone: the Strict child (it may
// deny every exec) serves the container, not the held allow-all route, and a
// second part with the history would cut that from the status.
func (sw execSwitch) holdRefusal(err error) error {
	if state, ok := err.(*execModeSwitchState); ok && state.route == routeHeld && sw.rollbackPending {
		return sw.rollbackState()
	}
	return err
}

// rollbackState is the status state of sw's pending rollback.
func (sw execSwitch) rollbackState() *execModeSwitchState {
	return &execModeSwitchState{reason: sw.rollbackReason(), toStrict: true, route: sw.rollbackRoute(), cause: sw.rollbackCause}
}

// rollbackReason is the status reason of sw's pending rollback.
func (sw execSwitch) rollbackReason() string {
	if sw.releaseLost || sw.rollbackEnded && !sw.released {
		return ExecModeSwitchRestartRequired
	}
	return ExecModeSwitching
}

// rollbackRoute is the status route of sw's pending rollback.
func (sw execSwitch) rollbackRoute() string {
	if sw.releaseLost {
		return routeReleaseLost
	}
	if sw.released {
		return routeReleased
	}
	if sw.rollbackEnded {
		return routeRollbackEnded
	}
	if sw.rollbackUnbound {
		return routeRollbackUnbound
	}
	return routeRollback
}

// retryRollback retries a pending rollback of a strengthened child before
// anything else is prepared for the binding, so the fence's census and this
// refresh's publication see the child as it is: Audit again (cleared), or
// still Strict (the cause updated). Callers hold c.mu.
//
// A rollback that can never attest (an unbound child, or a binding IG
// withdrew) under an Audit plan, or a plan with no exec, releases the
// Strict child instead (releaseStrict): b is the binding prepared in this
// refresh.
func (c *Controller) retryRollback(ctx context.Context, key string, b preparedExecBinding) {
	sw, ok := c.execSwitches[key]
	if !ok || !sw.rollbackPending {
		return
	}
	if sw.unknown {
		// A later switch to Strict has an unknown outcome: IG may commit
		// Strict on the route, so the child stays Strict (R1): no weaken,
		// no release. Kept pending, stated with the unknown wording.
		return
	}
	if sw.released {
		// Never rolled back again: the fence's child is no longer the one
		// it strengthened (a rollback would answer "nothing to roll
		// back"). Cleared only by a census that republished the child in
		// its Audit or no-exec plan's class, or, when the plan is another
		// one now, as Audit over this agent's Audit route: a Strict plan
		// then switches that child, or keeps it Audit, like any other.
		auditOrNone := execPlanAuditOrNone(b)
		if f, ok := c.options.ExecFence.(execStrictReleaseFence); ok {
			over := f.StrictChildReleased
			if !auditOrNone {
				over = f.ReleasedChildKeepsAudit
			}
			if over(ctx, c.bindings[key]) {
				c.clearRollback(key, sw)
				return
			}
		}
		if !auditOrNone {
			// This refresh's census republishes the child (Off, or Audit
			// with no route of this agent) in the new class. A Strict one
			// is bound to no exec route, so every exec is denied: never
			// stated as released again.
			if !sw.releaseLost {
				sw.releaseLost = true
				c.execSwitches[key] = sw
			}
		}
		return // republish pending: still stated as such
	}
	release := c.strictReleasable(sw, b)
	if sw.rollbackEnded && !release && c.now().Before(sw.rollbackNext) {
		return // backing off: still pending, reported as such
	}
	if release && c.now().Before(sw.releaseNext) {
		return // a failed release backing off: still pending, reported as such
	}
	attempted := false
	if (!sw.rollbackEnded || !release) && !c.rollbackRetried[key] {
		attempted = true
		// An ended rollback cannot attest the withdrawn route: released
		// directly when it may be. One attempt per reconcile: the
		// retryPendingRollbacks pass may have run it already.
		var cleared bool
		if sw, cleared = c.attemptRollback(ctx, key, sw); cleared {
			return
		}
		release = c.strictReleasable(sw, b)
	}
	if release {
		f := c.options.ExecFence.(execStrictReleaseFence)
		if err := f.ReleaseStrictChild(ctx, c.bindings[key]); err != nil {
			// Fail-closed: the child stays Strict, stated as before. The
			// cause is this call's: the rollback's just tried, if any, then
			// the release's (never an earlier refresh's release error).
			cause := "release: " + err.Error()
			if attempted && sw.rollbackCause != "" {
				cause = sw.rollbackCause + "; " + cause
			}
			sw.rollbackCause = cause
			sw.releaseDelay = min(max(2*sw.releaseDelay, execRollbackEndedMinDelay), execRollbackEndedMaxDelay)
			sw.releaseNext = c.now().Add(sw.releaseDelay)
		} else {
			// A failed release of an earlier refresh is not this state.
			sw.released = true
			if strings.HasPrefix(sw.rollbackCause, "release: ") {
				sw.rollbackCause = ""
			}
			logger.L().Info("sandbox policy: exec restart fence released a Strict child whose switch rollback cannot attest, for its Audit plan", helpers.String("key", key))
			c.execSwitches[key] = sw
			return
		}
	}
	if sw.rollbackEnded {
		sw = sw.backOff(c.now())
	}
	c.execSwitches[key] = sw
}

// attemptRollback runs one rollback of sw (pending for key), recording what
// the failure read; true when it rolled back (the state cleared). Callers
// hold c.mu.
func (c *Controller) attemptRollback(ctx context.Context, key string, sw execSwitch) (execSwitch, bool) {
	if c.rollbackRetried == nil {
		c.rollbackRetried = map[string]bool{}
	}
	c.rollbackRetried[key] = true
	err := c.rollbackStrengthen(ctx, key)
	if err == nil {
		c.clearRollback(key, sw)
		return sw, true
	}
	sw.rollbackCause = err.Error()
	if unbound, read := rollbackChildUnbound(err); read {
		sw.rollbackUnbound = unbound
	}
	if errors.Is(err, ErrExecFenceRouteGone) || errors.As(err, new(*ExecBindingTerminalError)) {
		// No route left to attest, or IG withdrew it. The publication may
		// never say so: the fence or an unread census refuses it first.
		sw.rollbackEnded = true
	}
	c.execSwitches[key] = sw
	return sw, false
}

// retryPendingRollbacks retries, at the start of a reconcile and before any
// class-change census (holdExec's, markClassChange's), every pending
// rollback that can still attest: not ended (retried with its backoff, or
// released, in markClassChange), not released, no switch outcome unknown
// (R1). The reconcile's rollback cap is still unspent, and no census runs
// under c.mu, so a slow census never keeps a deny-all child for another
// refresh. markClassChange's
// retryRollback then decides only the release. Callers hold c.mu.
func (c *Controller) retryPendingRollbacks(ctx context.Context) {
	for key, sw := range c.execSwitches {
		if !sw.rollbackPending || sw.rollbackEnded || sw.released || sw.unknown || c.rollbackRetried[key] {
			continue
		}
		if _, ok := c.bindings[key]; !ok {
			continue
		}
		c.attemptRollback(ctx, key, sw)
	}
}

// clearRollback ends sw's pending rollback (rolled back, or the released
// child republished); the switch state goes with it when nothing else is
// left.
func (c *Controller) clearRollback(key string, sw execSwitch) {
	sw.execRollback = execRollback{}
	if sw == (execSwitch{toStrict: true}) {
		delete(c.execSwitches, key)
		return
	}
	c.execSwitches[key] = sw
}

// execStrictReleaseFence releases a Strict child that an Audit to Strict
// switch strengthened and whose rollback can never attest (see
// integration.ExecFenceManager.ReleaseStrictChild), and reports when a
// census republished it.
type execStrictReleaseFence interface {
	ReleaseStrictChild(context.Context, Binding) error
	StrictChildReleased(context.Context, Binding) bool
	// ReleasedChildKeepsAudit: the census republished the child Audit and
	// this agent still holds its Audit route, so a Strict plan never leaves
	// it Strict with no route.
	ReleasedChildKeepsAudit(context.Context, Binding) bool
}

// strictReleasable reports whether sw's Strict child may be released: its
// rollback can never attest (unbound, or the binding ended), no Audit to
// Strict outcome is unknown (R1: the route may be Strict, so the child
// stays Strict), and b's plan is Audit or has no exec, with every selected
// policy read (a failed one may be Strict) and none with exec that is not
// Audit: an Audit hold's allow-all plan, while a Strict policy waits, is no
// Audit request. Any doubt keeps it Strict.
func (c *Controller) strictReleasable(sw execSwitch, b preparedExecBinding) bool {
	if _, ok := c.options.ExecFence.(execStrictReleaseFence); !ok {
		return false
	}
	if !sw.rollbackPending || sw.released || !(sw.rollbackUnbound || sw.rollbackEnded) || sw.unknown {
		return false
	}
	return execPlanAuditOrNone(b) && !slices.ContainsFunc(b.selected, func(p desiredPolicy) bool {
		return p.hasExec() && (p.err != nil || p.spec.Mode != api.ModeAudit)
	})
}

// execPlanAuditOrNone reports whether b's exec plan is Audit only, or has
// no exec with no selected exec policy, every selected policy read. Any
// doubt is false. It is the class the census republishes an Off child in (a
// hold's plan included), not what the selected policies ask for.
func execPlanAuditOrNone(b preparedExecBinding) bool {
	if b.err != nil {
		return false
	}
	if exec := execPolicies(b.plan); len(exec) > 0 {
		return ExecPlanAuditOnly(Plan{Policies: exec})
	}
	for _, p := range b.selected {
		if p.hasExec() {
			return false // exec taken out of the plan (a hold): its class is not Audit-only here
		}
	}
	return true
}

// reportSwitch counts one switch result of key. Within one Refresh (its
// second reconcile after a census read outside c.mu included) a result is
// counted once per binding and direction (switchReported), with its drain
// time when given. Callers hold c.mu.
func (c *Controller) reportSwitch(key, direction, result string, drain ...time.Duration) {
	metrics := c.options.ExecModeSwitchMetrics
	if metrics == nil {
		return
	}
	if c.switchReported != nil {
		id := key + "\x00" + direction + "\x00" + result
		if c.switchReported[id] {
			return
		}
		c.switchReported[id] = true
	}
	metrics.ReportSandboxPolicyExecModeSwitch(direction, result)
	for _, d := range drain {
		metrics.ReportSandboxPolicyExecModeSwitchDrain(d.Seconds())
	}
}

// strictwardOutcome is execSwitchOutcome of a binding with no Audit to
// Strict switch in this refresh (release A's Strict to Audit switch).
func (c *Controller) strictwardOutcome(key string, b preparedExecBinding, exec ExecSectionResult, backendErr error) error {
	took := exec.Published
	report := func(result string, drain ...time.Duration) {
		c.reportSwitch(key, execSwitchStrictToAudit, result, drain...)
	}
	if b.switchUnsupported {
		if backendErr == nil {
			return nil
		}
		report("unsupported")
		return switchState(backendErr, &execModeSwitchState{reason: ExecModeSwitchUnsupported, route: c.switchRoute(key, b, backendErr)})
	}
	if errors.As(backendErr, new(*ExecBindingTerminalError)) {
		if sw := c.execSwitches[key]; sw.weakenPending {
			// The switch committed, then the binding ended before the
			// weaken: the child stays Strict, bound to a route that no
			// longer runs. Reported, not dropped (R3, R7).
			sw.ended = true
			c.execSwitches[key] = sw
			return switchState(backendErr, &execModeSwitchState{reason: ExecModeSwitchRestartRequired, route: routeEnded})
		}
		if sw := c.execSwitches[key]; sw.unknown || errors.Is(backendErr, ErrPublicationLatched) {
			// A switch of unknown outcome, then the binding ended (IG
			// latches the session after an undecidable revise): the route
			// IG keeps may be Audit until the container restarts, so the
			// state stays (mayBeAudit: no Strict claim, no Ready) and is
			// reported, never the last-good bindings.
			sw.unknown, sw.ended = true, true
			c.execSwitches[key] = sw
			return switchState(backendErr, &execModeSwitchState{reason: ExecModeSwitchRestartRequired, route: routeEndedUnknown, toStrict: c.execSwitches[key].toStrict})
		}
		if adopted := fenceAdopted(backendErr); adopted != nil && !adopted.Released {
			delete(c.execSwitches, key)
			return switchState(backendErr, &execModeSwitchState{reason: ExecModeSwitchRestartRequired, route: routeAdoptedEnded})
		}
		// The binding ended (IG withdrew it, an adoption refusal): nothing
		// is retried, so the switch ends with no reason and no metric.
		// A pending rollback of a strengthened child stays (retried at
		// each refresh while the fence holds its custody; execSwitchOutcome
		// reports it): the child is Strict.
		if sw := c.execSwitches[key]; sw.rollbackPending {
			if !sw.rollbackEnded {
				sw = sw.backOff(c.now())
			}
			sw.rollbackEnded = true
			c.execSwitches[key] = sw
			return backendErr
		}
		delete(c.execSwitches, key)
		return backendErr
	}
	var keepsStrict *keepsStrictError
	if !b.classChange {
		if adopted := fenceAdopted(backendErr); adopted != nil {
			// An Audit route over a previous agent's Strict child: never
			// the Audit route claimed before the release republishes it.
			if !adopted.Released {
				return switchState(backendErr, &execModeSwitchState{reason: ExecModeSwitching, route: routeAdopted})
			}
			// Released: stated, then cleared once the census republished
			// it (retryRollback's released branch, StrictChildReleased).
			sw := execSwitch{toStrict: true, execRollback: execRollback{rollbackPending: true, released: true}}
			if c.execSwitches == nil {
				c.execSwitches = map[string]execSwitch{}
			}
			c.execSwitches[key] = sw
			logger.L().Info("sandbox policy: exec restart fence released a previous agent's Strict child after its Audit route committed", helpers.String("key", key))
			return switchState(backendErr, sw.rollbackState())
		}
		if exec.Committed {
			// A known commit without the intent (a Strict revision after
			// an aborted unknown switch, an exec section removed): the
			// route's class is known again, so no switch state outlives it.
			delete(c.execSwitches, key)
		} else if sw := c.execSwitches[key]; sw.ended && sw.unknown {
			// The binding ended (or IG latched it) with the outcome
			// unknown: a Strict edit is refused (the fence: the route may
			// be Audit, so no last-good Audit claim either), and nothing
			// but a restart resolves it.
			disownKeepsAudit(backendErr)
			return switchState(backendErr, &execModeSwitchState{reason: ExecModeSwitchRestartRequired, route: routeEndedUnknown, toStrict: c.execSwitches[key].toStrict})
		} else if c.execSwitches[key].unknown {
			// An edit back to Strict while a switch's outcome is unknown:
			// the fence refuses it (the route may be Audit), and IG may
			// run Strict, so neither the last-good Audit nor a Strict
			// route is claimed. The pending publication is not finalized
			// (that would apply the Audit edit the user undid): an edit
			// back to Audit resumes it, a restart ends it.
			disownKeepsAudit(backendErr)
			report("unknown")
			return switchState(backendErr, &execModeSwitchState{reason: ExecModeSwitching, unknown: true, route: routeStrictEdit})
		}
		// No intent: no live Strict route of this agent to switch. The
		// fence keeping the child Strict with no route of this agent is
		// what an interrupted switch leaves behind.
		if backendErr != nil && errors.As(backendErr, &keepsStrict) && !keepsStrict.owned && !keepsStrict.unknown && c.execModeSwitchSupported() {
			report("interrupted")
			return switchState(backendErr, &execModeSwitchState{reason: ExecModeSwitchInterrupted})
		}
		return backendErr
	}
	sw := c.execSwitches[key]
	if sw.weakenPending && !exec.Committed {
		// The switch committed earlier: the route audits and only the
		// fence weaken is left. This revision failed for its own cause;
		// a switch reason would claim the last-good Strict route.
		return backendErr
	}
	var draining *ExecModeSwitchDrainingError
	switch {
	case exec.Committed:
		if !sw.committed {
			sw.committed = true
			report("committed", took)
		}
		if exec.FencePending {
			if exec.WeakenPending && !sw.weakenCounted {
				// Only the weaken step is left; a failed check or
				// attestation is not a pending weaken.
				report("weaken_pending")
				sw.weakenCounted = true
			}
			sw.weakenPending = true
			c.execSwitches[key] = sw
			return backendErr
		}
		delete(c.execSwitches, key)
		return backendErr
	case sw.ended && sw.unknown, errors.Is(backendErr, ErrPublicationLatched):
		// IG latched the binding with the switch's outcome unknown: it is
		// never finalized, so the status asks for a restart at once.
		if !sw.unknown {
			report("unknown")
		}
		sw.unknown, sw.ended = true, true
		c.execSwitches[key] = sw
		return switchState(backendErr, &execModeSwitchState{reason: ExecModeSwitchRestartRequired, route: routeEndedUnknown, toStrict: c.execSwitches[key].toStrict})
	case backendErr != nil && (errors.Is(backendErr, ErrPublicationPending) || sw.unknown):
		// No Strict claim: IG may have committed the Audit route. The
		// fence treats the route as possibly Audit until a commit. Before
		// Draining and the other refusals: they do not resolve an earlier
		// unknown outcome (a resume's refusal, or a definite refusal of a
		// revision published after an abort).
		report("unknown")
		sw.unknown = true
		c.execSwitches[key] = sw
		return switchState(backendErr, &execModeSwitchState{reason: ExecModeSwitching, unknown: true})
	case errors.As(backendErr, &draining):
		report("draining", took)
		c.execSwitches[key] = sw
		return switchState(backendErr, &execModeSwitchState{reason: ExecModeSwitchDraining, route: c.switchRoute(key, b, backendErr)})
	case errors.As(backendErr, &keepsStrict) && !keepsStrict.owned && !keepsStrict.unknown:
		// The fence refused the intent and no Strict route of this agent
		// serves the child. A refusal over an owned route (custody not
		// switchable yet, a held census) or an unknown one (the fence
		// could not be read) is retried as ExecModeSwitching.
		report("interrupted")
		c.execSwitches[key] = sw
		return switchState(backendErr, &execModeSwitchState{reason: ExecModeSwitchInterrupted})
	case backendErr != nil:
		report("failed")
		c.execSwitches[key] = sw
		return switchState(backendErr, &execModeSwitchState{reason: ExecModeSwitching, cause: backendErr.Error(), route: c.switchRoute(key, b, backendErr)})
	}
	return backendErr
}

// switchRoute is what serves a binding whose switch did not commit (R4): the
// exec hold's allow-all route, an unconfirmed binding, or the last-good
// Strict route ("", only when strictConfirmed).
func (c *Controller) switchRoute(key string, b preparedExecBinding, backendErr error) string {
	switch {
	case b.held != nil:
		return routeHeld
	case !c.strictConfirmed(key, b, backendErr):
		return routeUnconfirmed
	}
	return ""
}

// strictConfirmed is the one predicate behind every status claim that this
// agent's Strict exec route enforces (R4, strictClaimPhrases): a keeps-Strict
// refusal in backendErr is owned and known (the fence read the row and
// attests the child bound to this agent's route), the route may not be Audit
// (no switch committed before its weaken, no unknown outcome, no
// keeps-Audit refusal), and protection is not unconfirmed, now or since an
// earlier refresh.
func (c *Controller) strictConfirmed(key string, b preparedExecBinding, backendErr error) bool {
	var keepsStrict *keepsStrictError
	switch {
	case errors.As(backendErr, &keepsStrict) && (!keepsStrict.owned || keepsStrict.unknown):
		return false
	case c.execSwitches[key].mayBeAudit(), errors.As(backendErr, new(*ExecKeepsAuditError)):
		return false
	case errors.As(backendErr, new(*protectionError)), b.hasOld && b.old.protectionUnconfirmed:
		return false
	}
	return true
}

// execWeakenNote states the bindings of p whose switch committed with the
// fence step pending ("" none), and the distinct causes of their failed
// weaken steps (bounded: a restart in this state leaves the container
// denying every exec, so the cause must be visible).
func execWeakenNote(n int, causes []string) string {
	part := execWeakenPart(n, causes, true)
	if part.text == "" {
		return ""
	}
	note, _ := composeStatusTail([]statusPart{part}, nil)
	return note
}

// execWeakenPart is the weaken note with its causes kept apart (no text:
// no pending weaken).
func execWeakenPart(n int, causes []string, claim bool) statusPart {
	if n == 0 {
		return statusPart{}
	}
	// Sorted: c.active is a map, and a reordered message would rewrite the
	// status at every refresh.
	causes = slices.DeleteFunc(slices.Clone(causes), func(c string) bool { return c == "" })
	slices.Sort(causes)
	text := fmt.Sprintf(execWeakenPendingNote, n)
	if claim {
		text += "; " + auditClaimPhrase
	}
	return statusPart{text: text, cause: strings.Join(causes, "; ")}
}

// execWeakenCauseLength bounds the weaken causes in the status note, and
// the switch causes in the switch message.
const execWeakenCauseLength = 256

// execSwitchAuditToStrict is the direction label of an Audit to Strict
// switch (SUB-10616).
const execSwitchAuditToStrict = "to_strict"

// ExecStrictCensus is IG's class-change census of a live Audit exec route
// (DESIGN 3.4): what keeps an Audit to Strict switch from being safe.
type ExecStrictCensus struct {
	// Tainted: live processes Audit let run unchecked or as would-deny
	// (tainted, quarantined or unreadable TASKs).
	Tainted uint32
	// Untracked: live tasks with no TASK (a kubectl exec shell, an
	// unevaluated birth). Entering with kubectl exec also sets Sticky.
	Untracked uint32
	// Sticky: IG's sticky history, an Audit event that left no task mark
	// since adoption: a root barrier operation (root or mount change), a
	// mapping-gate would-deny or an unevaluated birth (a kubectl exec
	// leaves one). Lasts the container's life.
	Sticky bool
	// Unstamped: IG could not read the route's taint cell as this route's
	// (never eligible).
	Unstamped bool
	// KernelMoved: the kernel refused the switch at its commit (IG's K3
	// taint token moved after its census, or the cell was stale): new
	// Audit activity during the switch, which the counts (IG's census
	// that passed) do not show. Never eligible.
	KernelMoved bool
	// CountsUnread: a kept sticky census (IG's lasting history is not read
	// again for the route): the live counts are not read, never claimed.
	CountsUnread bool
}

// Eligible: nothing in the census keeps the switch from being safe.
func (c ExecStrictCensus) Eligible() bool {
	return c.Tainted == 0 && c.Untracked == 0 && !c.Sticky && !c.Unstamped && !c.KernelMoved
}

func (c ExecStrictCensus) String() string {
	const kernel = "the kernel saw new Audit activity during the switch"
	if c.KernelMoved && c.Tainted == 0 && c.Untracked == 0 && !c.Sticky && !c.Unstamped {
		return kernel
	}
	if c.CountsUnread {
		s := "lasting Audit history (a root or mount change, a mapping-gate would-deny or an unchecked birth): yes; live process counts not read again (the lasting history keeps the switch refused until the container restarts)"
		if c.KernelMoved {
			s += "; " + kernel
		}
		return s
	}
	sticky := "no"
	if c.Sticky {
		sticky = "yes"
	}
	s := fmt.Sprintf("%d live processes started by execs Audit let run unchecked or reported as would-deny; %d untracked tasks; lasting Audit history (a root or mount change, a mapping-gate would-deny or an unchecked birth): %s", c.Tainted, c.Untracked, sticky)
	if c.Unstamped {
		s += "; the route's Audit history could not be read"
	}
	if c.KernelMoved {
		s += "; " + kernel
	}
	return s
}

// add sums two censuses (a policy's status over its bindings).
func (c ExecStrictCensus) add(o ExecStrictCensus) ExecStrictCensus {
	return ExecStrictCensus{Tainted: c.Tainted + o.Tainted, Untracked: c.Untracked + o.Untracked, Sticky: c.Sticky || o.Sticky, Unstamped: c.Unstamped || o.Unstamped, KernelMoved: c.KernelMoved || o.KernelMoved, CountsUnread: c.CountsUnread || o.CountsUnread}
}

// ExecStrictEligibilityReader is a Backend that reads IG's class-change
// census of a binding's live Audit exec route (read-only, advisory: IG runs
// it again inside the publish). An error means unknown, never eligible.
type ExecStrictEligibilityReader interface {
	ExecStrictEligibility(context.Context, Binding) (ExecStrictCensus, error)
}

// ExecModeSwitchTaintedError is IG's refusal of an Audit to Strict class
// change at its publication (ErrSharedClassChangeTainted: its own census, or
// the kernel's taint token moved since): nothing was published, the
// last-good Audit route stays. Retried at each refresh.
type ExecModeSwitchTaintedError struct {
	Census ExecStrictCensus
	Err    error
}

func (e *ExecModeSwitchTaintedError) Error() string {
	if e.Census.unreadOnly() {
		return "exec mode switch to Strict refused: " + execHistoryUnreadCause + ": " + e.Err.Error()
	}
	return "exec mode switch to Strict refused: the container has Audit history (" + e.Census.String() + "): " + e.Err.Error()
}

// execHistoryUnreadState is the switch state of a census refused only for
// being unstamped (unreadOnly), on route.
func execHistoryUnreadState(route string) *execModeSwitchState {
	return &execModeSwitchState{reason: ExecModeSwitching, toStrict: true, route: route, cause: execHistoryUnreadCause}
}

// execHistoryUnreadCause: an unstamped census with nothing else counted.
const execHistoryUnreadCause = "the route's Audit history could not be read (a census read error, or IG's history cell is not this route's), retried at the next refresh"

// censusUnread: a class-change census that read no history: a read error
// (an IG timeout, the switch budget, no committed route) or an unstamped
// census with nothing else counted. Every census path maps it the same
// way: ExecModeSwitching with execHistoryUnreadCause, retried, never a
// restart or a history claim.
//
// TODO(IG bump past kubescape/inspektor-gadget#83): IG then refuses an
// unstamped census with fullruntime.ErrSharedClassChangeUnstamped (not a
// SharedClassChangeTaintedError with Stamped false) at the publication and
// the advisory read; map errors.Is(err, ErrSharedClassChangeUnstamped) here
// and in strictSwitchOutcome to execHistoryUnreadCause, and drop the
// Stamped-false path once nothing sends it. A census INVARIANT error of an
// Active route with an unstamped cell is a read error: censusUnread already
// maps it (err != nil).
func censusUnread(census *ExecStrictCensus, err error) bool {
	return err != nil || census == nil || census.unreadOnly()
}

// unreadOnly: the census refused only because it is unstamped (IG's
// history cell belongs to another incarnation): no history is known, so
// the switch is retried, never a restart asked for.
func (c ExecStrictCensus) unreadOnly() bool {
	return c.Unstamped && c.Tainted == 0 && c.Untracked == 0 && !c.Sticky && !c.KernelMoved
}
func (e *ExecModeSwitchTaintedError) Unwrap() error { return e.Err }

// execStrictSwitchSupported reports whether a running container can switch
// from Audit to Strict on this node (SUB-10616): the exec engine can change
// the class of a live route and read IG's census, and the exec restart
// fence, when there is one, can strengthen the child in place and roll it
// back.
func (c *Controller) execStrictSwitchSupported() bool {
	switcher, ok := c.backend.(ExecModeSwitcher)
	if !ok || !switcher.ExecModeSwitchSupported() {
		return false
	}
	if _, ok := c.backend.(ExecStrictEligibilityReader); !ok {
		return false
	}
	if c.options.ExecFence == nil {
		return true
	}
	strengthen, ok := c.options.ExecFence.(execClassStrengthenFence)
	_, rollback := c.options.ExecFence.(execClassRollbackFence)
	return ok && rollback && strengthen.ClassStrengthenSupported()
}

// execClassStrengthenFence is an ExecFence that can strengthen a live Audit
// child in place and weaken it back (restartfence StrengthenChild,
// CommitClassWeaken).
type execClassStrengthenFence interface {
	ClassStrengthenSupported() bool
}

// execClassRollbackFence binds a child the fence strengthened for an Audit
// to Strict switch that did not commit back to the committed Audit route.
type execClassRollbackFence interface {
	RollbackClassStrengthen(context.Context, Binding) error
}

// singleStrictExec reports whether plan has one exec policy and it is Strict.
func singleStrictExec(plan Plan) (CompiledPolicy, bool) {
	exec := execPolicies(plan)
	if len(exec) != 1 || ExecPlanAuditOnly(Plan{Policies: exec}) {
		return CompiledPolicy{}, false
	}
	return exec[0], true
}

// auditToStrict reports whether an Audit exec route (audit, root role
// rootRole) can switch in place to plan: one Strict exec policy with the
// same root role. A new root role, or two exec policies at once, still need
// a restart (DESIGN Q7).
func auditToStrict(audit bool, rootRole string, plan Plan) bool {
	p, ok := singleStrictExec(plan)
	return audit && ok && p.RootRole == rootRole
}

// markStrictward decides an Audit to Strict edit of a live route (DESIGN
// 4.4 step 1), before the fence census: eligible (IG's census reads no Audit
// history), the plan carries the intent and the fence strengthens the child
// right before the publication; otherwise no intent, the census keeps the
// last-good Audit class (no strengthen, no refence) and the keeps-Audit
// refusal names the history (strictRefused). Retried at each refresh, since
// live history clears when its processes exit. Without the capability the
// release A refusal applies unchanged.
// bindErr: the child is not bound to that route (bindAuditChild).
func (c *Controller) markStrictward(ctx context.Context, key string, b preparedExecBinding, bindErr error) preparedExecBinding {
	if !c.execStrictSwitchSupported() {
		return b
	}
	census, err := c.strictCensus(ctx, key, execPolicies(b.plan)[0].Identity.UID)
	if err == nil && census.Eligible() && bindErr != nil {
		// The fence would refuse the switch: never reported eligible.
		read := c.strictCensusReads[key]
		read.census, read.err = nil, bindErr
		c.strictCensusReads[key] = read
		if b.held == nil {
			return b // refused as without the switch (keeps-Audit), retried
		}
		err = bindErr
	}
	if err != nil || !census.Eligible() {
		if b.held != nil && b.holdRestore {
			// A held Audit route (holdExec read the same census, so this
			// is defensive): the allow-all hold stays and the refusal names
			// it, never a kept last-good Audit policy.
			h := *b.held
			b.holdRestore, b.held = false, nil
			b.plan = withoutExec(b.plan)
			b = withHeld(key, b, h)
			b.holdRefusal = &execModeSwitchState{reason: ExecModeSwitchRestartRequired, toStrict: true, census: census, route: routeHeld}
			if censusUnread(census, err) {
				b.holdRefusal = execHistoryUnreadState(routeHeld)
			}
			c.reportCensusRefusal(key, census, err)
			return b
		}
		b.strictRefused, b.strictCensus, b.strictUnread = true, census, censusUnread(census, err)
		b.strictNotRead = errors.Is(err, errCensusNotRead)
		if err != nil {
			b.strictCensus = nil
		}
		return b
	}
	if c.execSwitches == nil {
		c.execSwitches = map[string]execSwitch{}
	}
	sw := c.execSwitches[key]
	sw.toStrict = true
	c.execSwitches[key] = sw
	b.plan.ExecClassChange, b.classChange, b.toStrict = true, true, true
	return b
}

// execAuditBindFence binds a binding's unbound child, Audit afterwards, to
// this agent's attested committed Audit route (nil when it is bound
// already): the fence switches only a bound child to Strict.
type execAuditBindFence interface {
	BindCommittedAudit(context.Context, Binding) error
}

// bindAuditChild is BindCommittedAudit for key, under a Strict plan over its
// committed Audit route (nil with no fence). Callers hold c.mu.
func (c *Controller) bindAuditChild(ctx context.Context, key string) error {
	f, ok := c.options.ExecFence.(execAuditBindFence)
	if !ok {
		return nil
	}
	return c.withRollbackBudget(ctx, func(ctx context.Context) error { return f.BindCommittedAudit(ctx, c.bindings[key]) })
}

// rollbackStrengthen asks the fence to bind a child it strengthened for an
// Audit to Strict switch back to the committed Audit route (nil: nothing to
// do, or no fence).
func (c *Controller) rollbackStrengthen(ctx context.Context, key string) error {
	if c.options.ExecFence == nil {
		return nil
	}
	rollback, ok := c.options.ExecFence.(execClassRollbackFence)
	if !ok {
		return errors.New("the exec restart fence cannot roll back a strengthened child")
	}
	return c.withRollbackBudget(ctx, func(ctx context.Context) error { return rollback.RollbackClassStrengthen(ctx, c.bindings[key]) })
}

// withRollbackBudget runs one fence step that attests a route, within the
// reconcile's rollback cap. Callers hold c.mu.
func (c *Controller) withRollbackBudget(ctx context.Context, step func(context.Context) error) error {
	// Under c.mu, which BindStarting also takes within the start gate's
	// work deadline (the NRI request timeout, 2 s by default, minus a 250 ms
	// reply margin): every rollback of a reconcile (the retries of earlier
	// pending ones, and the one right after this refresh's own refused
	// publication) shares one cap of rollback time (their summed
	// durations, never the wall clock of the publications between them),
	// execRollbackLockCap (500 ms) by default, each at most half of it.
	// Past the cap the fence is still asked, with a context already ended:
	// a child it never strengthened is nil (its kept Audit claim stays
	// true); a strengthened one stays pending (errSwitchBudget), and the
	// next refresh's retry runs it first. IG census reads run outside c.mu
	// (readWantedCensuses).
	limit := c.rollbackCap
	if limit <= 0 {
		limit = execRollbackLockCap
	}
	left := min(limit/2, limit-c.rollbackSpent)
	if left <= 0 {
		spentCtx, cancelSpent := context.WithCancelCause(ctx)
		cancelSpent(errSwitchBudget)
		err := step(spentCtx)
		if err != nil {
			err = fmt.Errorf("%w: %w", errSwitchBudget, err)
		}
		return err
	}
	start := time.Now()
	defer func() { c.rollbackSpent += time.Since(start) }()
	budgetCtx, cancel := context.WithTimeout(ctx, left)
	defer cancel()
	return step(budgetCtx)
}

// strictSwitchOutcome records the outcome of an Audit to Strict switch
// (DESIGN 4.4, 6.3, 6.4). Committed: the fence moved the child to the
// Strict generation (VerifyAndMove), the state ends. An unknown or latched
// outcome: the route may be Audit or Strict and the child is Strict; no
// rollback, no claim either way, restart required (as #1292). Any other
// outcome left the route at its Audit generation: the fence's strengthened
// child is rolled back (a failure keeps it Strict, fail-closed, retried at
// each refresh), and the refusal is reported: IG's census refusal as
// ExecModeSwitchRestartRequired with its counts, a drain as
// ExecModeSwitchDraining, anything else as ExecModeSwitching.
func (c *Controller) strictSwitchOutcome(ctx context.Context, key string, b preparedExecBinding, exec ExecSectionResult, backendErr error) error {
	report := func(result string, drain ...time.Duration) {
		c.reportSwitch(key, execSwitchAuditToStrict, result, drain...)
	}
	sw := c.execSwitches[key]
	sw.toStrict = true
	if exec.Held {
		// The exec backend was not called (the fence census held the
		// pod): nothing was published or strengthened, so there is
		// nothing to roll back and no switch outcome to count. The held
		// exec reports itself; the next refresh reads the census again.
		// A switch of unknown outcome stays unknown (resumed later), as
		// on ErrPublicationPending: the route may be Strict.
		if sw.unknown {
			c.execSwitches[key] = sw
			if sw.ended {
				return switchState(backendErr, &execModeSwitchState{reason: ExecModeSwitchRestartRequired, toStrict: true, route: routeEndedUnknown})
			}
			return switchState(backendErr, &execModeSwitchState{reason: ExecModeSwitching, toStrict: true, unknown: true, route: routeUnknown})
		}
		if !sw.rollbackPending {
			delete(c.execSwitches, key)
			return backendErr
		}
		return switchState(backendErr, &execModeSwitchState{reason: sw.rollbackReason(), toStrict: true, route: sw.rollbackRoute(), cause: sw.rollbackCause})
	}
	if exec.Committed {
		report("committed", exec.Published)
		delete(c.execSwitches, key)
		return backendErr
	}
	terminal := errors.As(backendErr, new(*ExecBindingTerminalError))
	if errors.Is(backendErr, ErrPublicationPending) || sw.unknown && !terminal {
		// IG may have committed Strict, or not: no rollback (the route may
		// be Strict, and the child is), and the status claims neither
		// class. An earlier unknown outcome stays unknown under a refusal
		// of this attempt (a resume's, or a definite refusal of a revision
		// published after FullBackend aborted the superseded one), as in
		// strictwardOutcome. A latched outcome (ErrPublicationLatched, IG made the
		// session terminal) is never finalized, so only a restart ends it;
		// any other pending outcome keeps the intent, and the next refresh
		// resumes it through the class-change guard (no refence).
		if !sw.unknown {
			report("unknown")
		}
		sw.unknown = true
		if sw.ended || errors.Is(backendErr, ErrPublicationLatched) {
			sw.ended = true
			c.execSwitches[key] = sw
			return switchState(backendErr, &execModeSwitchState{reason: ExecModeSwitchRestartRequired, toStrict: true, route: routeEndedUnknown})
		}
		c.execSwitches[key] = sw
		return switchState(backendErr, &execModeSwitchState{reason: ExecModeSwitching, toStrict: true, unknown: true, route: routeUnknown})
	}
	if terminal {
		// IG withdrew the route: nothing to switch; the child stays Strict
		// with no route (fail-closed) until the restart. A pending rollback
		// of the strengthened child stays and is reported (retried at each
		// refresh while the fence holds its custody; the custody goes with
		// the container).
		// A child this refresh strengthened (the fence's receipt) is
		// rolled back too; nil when nothing was strengthened. On a failure
		// (the withdrawn route cannot attest Audit) the Strict child
		// denies every exec: reported until the restart, never dropped.
		if sw.unknown {
			// IG withdrew the binding with the outcome unknown: no
			// rollback (R1), the child stays Strict; only a restart ends it.
			sw.ended = true
			c.execSwitches[key] = sw
			return switchState(backendErr, &execModeSwitchState{reason: ExecModeSwitchRestartRequired, toStrict: true, route: routeEndedUnknown})
		}
		if !sw.rollbackPending {
			if rbErr := c.rollbackStrengthen(ctx, key); rbErr != nil {
				sw.rollbackPending, sw.rollbackCause = true, rbErr.Error()
				if unbound, read := rollbackChildUnbound(rbErr); read {
					sw.rollbackUnbound = unbound
				}
			}
		}
		if sw.rollbackPending {
			if !sw.rollbackEnded {
				sw = sw.backOff(c.now())
			}
			sw.rollbackEnded = true
			c.execSwitches[key] = sw
			return switchState(backendErr, &execModeSwitchState{reason: ExecModeSwitchRestartRequired, toStrict: true, route: sw.rollbackRoute(), cause: "rollback: " + sw.rollbackCause})
		}
		delete(c.execSwitches, key)
		return backendErr
	}
	route := ""
	if sw.released {
		// A released child is not the one this refresh's guard could have
		// strengthened: a nil rollback would not mean rolled back.
		route = sw.rollbackRoute()
	} else if rbErr := c.rollbackStrengthen(ctx, key); rbErr != nil {
		sw.rollbackPending, sw.rollbackCause = true, rbErr.Error()
		if unbound, read := rollbackChildUnbound(rbErr); read {
			sw.rollbackUnbound = unbound
		}
		route = sw.rollbackRoute()
	} else {
		sw.execRollback = execRollback{} // rolled back: nothing of it is left
	}
	if route == "" && (b.held != nil) {
		route = routeHeld
	} else if route == "" && (errors.As(backendErr, new(*protectionError)) || b.hasOld && b.old.protectionUnconfirmed) {
		route = routeUnconfirmed
	}
	if sw.rollbackPending {
		c.execSwitches[key] = sw
	} else {
		delete(c.execSwitches, key)
	}
	var state *execModeSwitchState
	var tainted *ExecModeSwitchTaintedError
	var draining *ExecModeSwitchDrainingError
	switch {
	case errors.As(backendErr, &tainted):
		census := tainted.Census
		if census.unreadOnly() {
			report("failed") // no Audit history known: not counted tainted
		} else {
			report("tainted")
		}
		// IG's census at the commit is newer than the read before the
		// publish: ExecStrictEligible and the gauge count it (never an
		// eligible read next to this refusal).
		c.recordCommitCensus(key, &census)
		if census.unreadOnly() {
			// Unstamped only: no Audit history known, no restart asked
			// for; a refused switch like any other, retried.
			state = &execModeSwitchState{reason: ExecModeSwitching, toStrict: true, route: route, cause: execHistoryUnreadCause}
			break
		}
		state = &execModeSwitchState{reason: ExecModeSwitchRestartRequired, toStrict: true, census: &census, route: route}
	case errors.As(backendErr, &draining):
		report("draining", exec.Published)
		state = &execModeSwitchState{reason: ExecModeSwitchDraining, toStrict: true, route: route}
	case backendErr != nil:
		report("failed")
		state = &execModeSwitchState{reason: ExecModeSwitching, toStrict: true, cause: backendErr.Error(), route: route}
	case sw.rollbackPending:
		// No error and no commit, and the rollback of the strengthened
		// child failed: the fence keeps it Strict, which the status says.
		state = &execModeSwitchState{reason: ExecModeSwitching, toStrict: true, route: route}
	default:
		return backendErr
	}
	if sw.rollbackPending && (route == routeRollback || route == routeRollbackUnbound || route == routeRollbackEnded || route == routeReleased || route == routeReleaseLost) {
		state.cause = strings.Join(slices.DeleteFunc([]string{state.cause, "rollback: " + sw.rollbackCause}, func(s string) bool { return s == "" || s == "rollback: " }), "; ")
	}
	return switchState(backendErr, state)
}
