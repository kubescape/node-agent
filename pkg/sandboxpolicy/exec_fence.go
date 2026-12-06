// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

import (
	"context"
	"errors"
	"fmt"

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
	keepsStrictUnknownMessage = "Strict to Audit refused for a live container whose exec protection is unknown: its Strict exec route failed attestation and could not be refenced, or the exec restart fence could not be read"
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
		unknownPart = fmt.Sprintf("Strict to Audit refused for %d live containers whose exec protection is unknown: their Strict exec routes failed attestation and could not be refenced, or the exec restart fence could not be read", unknown)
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
	// NoExec is a valid selected empty exec policy. Preserve its usual
	// native lifecycle without marking it for exec outage enforcement.
	NoExec bool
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
}
