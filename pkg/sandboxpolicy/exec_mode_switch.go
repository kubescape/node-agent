// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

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
var switchRouteOrder = []string{"", routeHeld, routeUnconfirmed}

// execSwitchMessages: the message of each waiting reason per route variant.
var execSwitchMessages = map[string]map[string]string{
	ExecModeSwitching: {
		"":               execSwitchingMessage,
		routeHeld:        execSwitchHeldMessage,
		routeUnconfirmed: execSwitchUnconfirmedMessage,
	},
	ExecModeSwitchDraining: {
		"":               execSwitchDrainingMessage,
		routeHeld:        execSwitchHeldDrainingMessage,
		routeUnconfirmed: execSwitchUnconfirmedDrainingMessage,
	},
}

func (e *execModeSwitchState) Error() string {
	switch e.reason {
	case ExecModeSwitchInterrupted:
		return execSwitchInterruptedMessage
	case ExecModeSwitchRestartRequired:
		if e.route == routeEndedUnknown {
			return execSwitchEndedUnknownMessage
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
	var walk func(error)
	walk = func(e error) {
		switch u := e.(type) {
		case nil:
			return
		case *execModeSwitchState:
			found[u.reason] = true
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
		}
	}
	return best, parts
}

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
	found := false
	var walk func(error) bool
	walk = func(e error) bool {
		switch u := e.(type) {
		case nil:
			return true
		case *keepsStrictError:
			found = true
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
	ok := true
	var walk func(error)
	walk = func(e error) {
		switch u := e.(type) {
		case nil:
			return
		case *protectionError:
			ok = ok && errors.As(u.error, new(*keepsStrictError))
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
func (c *Controller) markClassChange(key string, b preparedExecBinding) preparedExecBinding {
	sw, has := c.execSwitches[key]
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
		if has && !pending {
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
// long its publication took).
func (c *Controller) execSwitchOutcome(key string, b preparedExecBinding, exec ExecSectionResult, backendErr error) error {
	took := exec.Published
	metrics := c.options.ExecModeSwitchMetrics
	report := func(result string) {
		if metrics != nil {
			metrics.ReportSandboxPolicyExecModeSwitch(execSwitchStrictToAudit, result)
		}
	}
	if b.switchUnsupported {
		if backendErr == nil {
			return nil
		}
		report("unsupported")
		return errors.Join(backendErr, &execModeSwitchState{reason: ExecModeSwitchUnsupported, route: c.switchRoute(key, b, backendErr)})
	}
	if errors.As(backendErr, new(*ExecBindingTerminalError)) {
		if sw := c.execSwitches[key]; sw.weakenPending {
			// The switch committed, then the binding ended before the
			// weaken: the child stays Strict, bound to a route that no
			// longer runs. Reported, not dropped (R3, R7).
			sw.ended = true
			c.execSwitches[key] = sw
			return errors.Join(backendErr, &execModeSwitchState{reason: ExecModeSwitchRestartRequired, route: routeEnded})
		}
		if sw := c.execSwitches[key]; sw.unknown || errors.Is(backendErr, ErrPublicationLatched) {
			// A switch of unknown outcome, then the binding ended (IG
			// latches the session after an undecidable revise): the route
			// IG keeps may be Audit until the container restarts, so the
			// state stays (mayBeAudit: no Strict claim, no Ready) and is
			// reported, never the last-good bindings.
			sw.unknown, sw.ended = true, true
			c.execSwitches[key] = sw
			return errors.Join(backendErr, &execModeSwitchState{reason: ExecModeSwitchRestartRequired, route: routeEndedUnknown})
		}
		// The binding ended (IG withdrew it, an adoption refusal): nothing
		// is retried, so the switch ends with no reason and no metric.
		delete(c.execSwitches, key)
		return backendErr
	}
	var keepsStrict *keepsStrictError
	if !b.classChange {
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
			return errors.Join(backendErr, &execModeSwitchState{reason: ExecModeSwitchRestartRequired, route: routeEndedUnknown})
		} else if c.execSwitches[key].unknown {
			// An edit back to Strict while a switch's outcome is unknown:
			// the fence refuses it (the route may be Audit), and IG may
			// run Strict, so neither the last-good Audit nor a Strict
			// route is claimed. The pending publication is not finalized
			// (that would apply the Audit edit the user undid): an edit
			// back to Audit resumes it, a restart ends it.
			disownKeepsAudit(backendErr)
			report("unknown")
			return errors.Join(backendErr, &execModeSwitchState{reason: ExecModeSwitching, unknown: true, route: routeStrictEdit})
		}
		// No intent: no live Strict route of this agent to switch. The
		// fence keeping the child Strict with no route of this agent is
		// what an interrupted switch leaves behind.
		if backendErr != nil && errors.As(backendErr, &keepsStrict) && !keepsStrict.owned && !keepsStrict.unknown && c.execModeSwitchSupported() {
			report("interrupted")
			return errors.Join(backendErr, &execModeSwitchState{reason: ExecModeSwitchInterrupted})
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
			report("committed")
			if metrics != nil {
				metrics.ReportSandboxPolicyExecModeSwitchDrain(took.Seconds())
			}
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
		return errors.Join(backendErr, &execModeSwitchState{reason: ExecModeSwitchRestartRequired, route: routeEndedUnknown})
	case backendErr != nil && (errors.Is(backendErr, ErrPublicationPending) || sw.unknown):
		// No Strict claim: IG may have committed the Audit route. The
		// fence treats the route as possibly Audit until a commit. Before
		// Draining and the other refusals: they do not resolve an earlier
		// unknown outcome (a resume's refusal, or a definite refusal of a
		// revision published after an abort).
		report("unknown")
		sw.unknown = true
		c.execSwitches[key] = sw
		return errors.Join(backendErr, &execModeSwitchState{reason: ExecModeSwitching, unknown: true})
	case errors.As(backendErr, &draining):
		report("draining")
		if metrics != nil {
			metrics.ReportSandboxPolicyExecModeSwitchDrain(took.Seconds())
		}
		c.execSwitches[key] = sw
		return errors.Join(backendErr, &execModeSwitchState{reason: ExecModeSwitchDraining, route: c.switchRoute(key, b, backendErr)})
	case errors.As(backendErr, &keepsStrict) && !keepsStrict.owned && !keepsStrict.unknown:
		// The fence refused the intent and no Strict route of this agent
		// serves the child. A refusal over an owned route (custody not
		// switchable yet, a held census) or an unknown one (the fence
		// could not be read) is retried as ExecModeSwitching.
		report("interrupted")
		c.execSwitches[key] = sw
		return errors.Join(backendErr, &execModeSwitchState{reason: ExecModeSwitchInterrupted})
	case backendErr != nil:
		report("failed")
		c.execSwitches[key] = sw
		return errors.Join(backendErr, &execModeSwitchState{reason: ExecModeSwitching, cause: backendErr.Error(), route: c.switchRoute(key, b, backendErr)})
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
