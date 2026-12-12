//go:build linux

package integration

import (
	"context"
	"errors"
	"testing"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// weakenFenceFake is a fence with restartfence's CommitClassWeaken (IG
// kubescape/inspektor-gadget#75); runtimeFenceFake alone has none.
type weakenFenceFake struct {
	*runtimeFenceFake
	weakenErr error
	weakened  []weakenCall
}

type weakenCall struct {
	child      rf.ChildRef
	generation uint64
}

func (f *weakenFenceFake) CommitClassWeaken(p rf.PodRef, c rf.ChildRef, generation uint64) (rf.PodRef, error) {
	if f.weakenErr != nil {
		return rf.PodRef{}, f.weakenErr
	}
	f.weakened = append(f.weakened, weakenCall{c, generation})
	p.Revision++
	return p, nil
}

// switchPlan is an Audit plan at revision with the switch intent.
func switchPlan(revision string) sandboxpolicy.Plan {
	p := revisionPlan(api.ModeAudit, revision)
	p.ExecClassChange = true
	return p
}

// liveStrictFence is a fence manager whose binding runs this agent's live
// Strict route (census Strict at "s1", custody class Strict), handed over
// to this agent (owner 1, generation 5). weaken: the fence has
// CommitClassWeaken.
func liveStrictFence(t *testing.T, weaken bool) (*ExecFenceManager, *runtimeFenceFake, *weakenFenceFake, sandboxpolicy.Binding, rf.ChildRef) {
	t.Helper()
	m, f, b := testFenceManager()
	var w *weakenFenceFake
	if weaken {
		w = &weakenFenceFake{runtimeFenceFake: f}
		m.kernel = w
	}
	child := rf.ChildRef{ID: 11, Identity: fenceBindingID(b)}
	f.state = rf.PodState{PodRef: rf.PodRef{ID: 10, UIDHash: fenceHash("pod"), Revision: 2}, Fallback: rf.Strict, Children: []rf.ChildState{{ChildRef: child, Mode: rf.Strict}}}
	strict := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: revisionPlan(api.ModeEnforce, "s1"), Known: true, Scope: true, MayStrict: true}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strict}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.RetainNativeBinding(t.Context(), b, "s1"); err != nil {
		t.Fatal(err)
	}
	f.state.Revision++
	f.state.Children = []rf.ChildState{{ChildRef: child, Mode: rf.Strict, Owner: 1, Generation: 5}}
	f.sealed, f.members = nil, nil
	return m, f, w, b, child
}

// A Strict to Audit switch (DESIGN 4.4): the census keeps the child Strict
// (no refence), BeforeReplace and the class-change guard admit the Audit
// publication without a refence, and VerifyAndMove weakens the child at the
// attested generation (CommitClassWeaken, not MoveChild). Afterwards the
// child is Audit and an Audit plan without the intent publishes as usual.
func TestExecFenceStrictToAuditSwitch(t *testing.T) {
	m, f, w, b, child := liveStrictFence(t, true)
	if !m.ClassWeakenSupported() {
		t.Fatal("fence with CommitClassWeaken reports no weaken support")
	}
	audit := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: switchPlan("a1"), Known: true, Scope: true}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit}); err != nil {
		t.Fatal(err)
	}
	if len(f.sealed) != 0 || len(f.members) != 1 || f.members[0].Mode != rf.Strict {
		t.Fatalf("census: refenced %v members %+v, want the child kept Strict", f.sealed, f.members)
	}
	if err := m.BeforeReplace(t.Context(), b, "a1"); err != nil {
		t.Fatalf("switch publication refused: %v", err)
	}
	if _, err := m.BeforeNativeClassChange(t.Context(), b, "a1"); err != nil || len(f.sealed) != 0 {
		t.Fatalf("class-change guard: err %v refenced %v", err, f.sealed)
	}
	m.SetAttester(fenceTestAttester{generation: 6})
	if err := m.VerifyAndMove(t.Context(), b, "a1"); err != nil {
		t.Fatal(err)
	}
	if len(w.weakened) != 1 || w.weakened[0] != (weakenCall{child, 6}) || len(f.moved) != 0 || len(f.sealed) != 0 {
		t.Fatalf("weakened %v moved %v refenced %v, want one weaken at generation 6", w.weakened, f.moved, f.sealed)
	}
	key := fenceBindingID(b)
	if v := m.bindings[key]; v.mode != rf.Audit || v.switching || m.native[key].class != rf.Audit {
		t.Fatalf("after the weaken: binding %+v custody class %v", v, m.native[key].class)
	}
	// The next census lists the child Audit; a later Audit revision (no
	// intent) is an ordinary same-class publication, handed over by
	// MoveChild.
	f.state.Children = []rf.ChildState{{ChildRef: child, Mode: rf.Audit, Owner: 1, Generation: 6}}
	next := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: revisionPlan(api.ModeAudit, "a2"), Known: true, Scope: true}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{next}); err != nil {
		t.Fatal(err)
	}
	if err := m.BeforeReplace(t.Context(), b, "a2"); err != nil || f.members[0].Mode != rf.Audit {
		t.Fatalf("Audit revision after the switch: %v members %+v", err, f.members)
	}
	m.SetAttester(fenceTestAttester{generation: 7})
	if err := m.VerifyAndMove(t.Context(), b, "a2"); err != nil || len(f.moved) != 1 || len(w.weakened) != 1 {
		t.Fatalf("after the switch: err %v moved %v weakened %v", err, f.moved, w.weakened)
	}
}

// Today's refusal stays without the intent, without CommitClassWeaken (a fence
// kernel without it) and without this agent's Strict custody (a previous agent's
// route after a restart): the child stays Strict and BeforeReplace refuses
// with ErrExecFenceKeepsStrict.
func TestExecFenceStrictToAuditRefusedWithoutSwitch(t *testing.T) {
	for _, tc := range []struct {
		name           string
		weaken, intent bool
		dropCustody    bool
		wantBound      bool
		wantWeakenOK   bool
	}{
		{name: "no intent", weaken: true, wantBound: true, wantWeakenOK: true},
		{name: "pinned fence", intent: true, wantBound: true},
		{name: "no custody", weaken: true, intent: true, dropCustody: true, wantBound: true, wantWeakenOK: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, f, _, b, _ := liveStrictFence(t, tc.weaken)
			if m.ClassWeakenSupported() != tc.wantWeakenOK {
				t.Fatalf("ClassWeakenSupported %v", !tc.wantWeakenOK)
			}
			if tc.dropCustody {
				delete(m.native, fenceBindingID(b))
			}
			plan := revisionPlan(api.ModeAudit, "a1")
			plan.ExecClassChange = tc.intent
			audit := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: plan, Known: true, Scope: true}
			if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit}); err != nil {
				t.Fatal(err)
			}
			if f.members[0].Mode != rf.Strict {
				t.Fatalf("census members %+v", f.members)
			}
			err := m.BeforeReplace(t.Context(), b, "a1")
			var kept *sandboxpolicy.ExecFenceKeepsStrictError
			if !errors.As(err, &kept) || kept.Bound != tc.wantBound {
				t.Fatalf("BeforeReplace: %v, want keeps-Strict (bound %v)", err, tc.wantBound)
			}
			// The class-change guard refuses the publication with the same
			// refusal and no refence: an intent publication next to a
			// refenced child could switch the route to Audit over a child
			// bound to no route.
			if kept, err := m.BeforeNativeClassChange(t.Context(), b, "a1"); kept || !errors.Is(err, sandboxpolicy.ErrExecFenceKeepsStrict) || len(f.sealed) != 0 {
				t.Fatalf("class-change guard on a non-switching binding: kept %v err %v refenced %v", kept, err, f.sealed)
			}
		})
	}
}

// A switching binding is refenced by any native change other than its
// class-change publication (a resume, an abort, a teardown): only
// BeforeNativeClassChange keeps the handover.
func TestExecFenceSwitchingBindingOtherNativeChangeRefences(t *testing.T) {
	m, f, _, b, child := liveStrictFence(t, true)
	audit := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: switchPlan("a1"), Known: true, Scope: true}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit}); err != nil {
		t.Fatal(err)
	}
	if err := m.BeforeNativeChange(t.Context(), b); err != nil || len(f.sealed) != 1 || f.sealed[0] != child {
		t.Fatalf("BeforeNativeChange: err %v refenced %v", err, f.sealed)
	}
	// Another revision than the prepared one is not the switch either: the
	// class-change guard refuses it (no prepared classification), without
	// a refence and without keeping a handover.
	f.sealed = nil
	if kept, err := m.BeforeNativeClassChange(t.Context(), b, "other"); kept || err == nil || len(f.sealed) != 0 {
		t.Fatalf("class-change guard for another revision: kept %v err %v refenced %v", kept, err, f.sealed)
	}
}

// A failed weaken after the attested Audit commit is never refenced: the
// child stays Strict and bound to this agent's route (stricter than it),
// VerifyAndMove reports ExecFenceWeakenPendingError, and the next refresh
// (census with the intent kept, same revision) weakens it.
func TestExecFenceStrictToAuditWeakenRetried(t *testing.T) {
	m, f, w, b, child := liveStrictFence(t, true)
	audit := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: switchPlan("a1"), Known: true, Scope: true}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit}); err != nil {
		t.Fatal(err)
	}
	w.weakenErr = errors.New("fence row busy")
	m.SetAttester(fenceTestAttester{generation: 6})
	err := m.VerifyAndMove(t.Context(), b, "a1")
	var pending *sandboxpolicy.ExecFenceWeakenPendingError
	if !errors.As(err, &pending) {
		t.Fatalf("failed weaken: %v, want ExecFenceWeakenPendingError", err)
	}
	if len(f.sealed) != 0 || len(f.moved) != 0 || m.bindings[fenceBindingID(b)].mode != rf.Strict {
		t.Fatalf("after a failed weaken: refenced %v moved %v binding %+v", f.sealed, f.moved, m.bindings[fenceBindingID(b)])
	}
	// The retry: the route already runs the Audit revision.
	w.weakenErr = nil
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit}); err != nil {
		t.Fatal(err)
	}
	if len(f.sealed) != 0 || f.members[0].Mode != rf.Strict {
		t.Fatalf("retry census: refenced %v members %+v", f.sealed, f.members)
	}
	if err := m.BeforeReplace(t.Context(), b, "a1"); err != nil {
		t.Fatal(err)
	}
	if err := m.VerifyAndMove(t.Context(), b, "a1"); err != nil || len(w.weakened) != 1 || w.weakened[0] != (weakenCall{child, 6}) {
		t.Fatalf("retry: err %v weakened %v", err, w.weakened)
	}
}

// A failed attestation of a switching binding never refences the child: the
// route may already run Audit, so a Strict child bound to no route would
// deny every exec under an Audit policy. The child keeps its Strict
// handover and nothing is weakened yet. It is not a pending weaken (which
// keeps Ready): Ready requires a successful attestation of the route.
func TestExecFenceStrictToAuditAttestationFailureKeepsHandover(t *testing.T) {
	m, f, w, b, _ := liveStrictFence(t, true)
	audit := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: switchPlan("a1"), Known: true, Scope: true}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit}); err != nil {
		t.Fatal(err)
	}
	m.SetAttester(fenceTestAttester{err: errors.New("not protected")})
	err := m.VerifyAndMove(t.Context(), b, "a1")
	if err == nil || errors.As(err, new(*sandboxpolicy.ExecFenceWeakenPendingError)) {
		t.Fatalf("failed attestation: %v, want an unconfirmed error", err)
	}
	if len(w.weakened) != 0 || len(f.sealed) != 0 {
		t.Fatalf("weakened %v refenced %v", w.weakened, f.sealed)
	}
}

// A switching classification never becomes a first publication's custody:
// the switch needs this agent's live Strict route.
func TestExecFenceSwitchRefusesFirstPublicationCustody(t *testing.T) {
	m, _, _, b, _ := liveStrictFence(t, true)
	audit := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: switchPlan("a1"), Known: true, Scope: true}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit}); err != nil {
		t.Fatal(err)
	}
	release := m.native[fenceBindingID(b)]
	delete(m.native, fenceBindingID(b))
	// Custody dropped after the census: the binding stays switching.
	if _, err := m.RetainNativeBinding(t.Context(), b, "a1"); err == nil {
		t.Fatal("first publication admitted for a switching binding")
	}
	m.native[fenceBindingID(b)] = release
}

// An edit back to Strict while a committed switch waits for its weaken: IG
// froze the route Audit, so the Strict publication is refused before any
// refence (ExecKeepsAuditError), and the child stays Strict and bound to
// this agent's Audit route. Before, the census saw Strict over Strict, the
// native change refenced the child, and IG then refused Strict on the Audit
// route: every exec in the container was denied until it restarted. An
// Audit plan with the intent afterwards still completes the weaken.
func TestExecFenceStrictEditWhileWeakenPending(t *testing.T) {
	m, f, w, b, child := liveStrictFence(t, true)
	audit := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: switchPlan("a1"), Known: true, Scope: true}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit}); err != nil {
		t.Fatal(err)
	}
	w.weakenErr = errors.New("fence row busy")
	m.NativeCommitted(b, true) // IG committed the Audit revision
	m.SetAttester(fenceTestAttester{generation: 6})
	if err := m.VerifyAndMove(t.Context(), b, "a1"); !errors.As(err, new(*sandboxpolicy.ExecFenceWeakenPendingError)) {
		t.Fatalf("failed weaken: %v", err)
	}
	strict := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: revisionPlan(api.ModeEnforce, "s2"), Known: true, Scope: true, MayStrict: true}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strict}); err != nil {
		t.Fatal(err)
	}
	if err := m.BeforeReplace(t.Context(), b, "s2"); !errors.As(err, new(*sandboxpolicy.ExecKeepsAuditError)) {
		t.Fatalf("Strict edit while the weaken is pending: %v, want ExecKeepsAuditError", err)
	}
	if len(f.sealed) != 0 || f.members[0].Mode != rf.Strict {
		t.Fatalf("Strict edit: refenced %v members %+v, want the child kept Strict and bound", f.sealed, f.members)
	}
	w.weakenErr = nil
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit}); err != nil {
		t.Fatal(err)
	}
	if err := m.BeforeReplace(t.Context(), b, "a1"); err != nil {
		t.Fatal(err)
	}
	if err := m.VerifyAndMove(t.Context(), b, "a1"); err != nil || len(w.weakened) != 1 || w.weakened[0] != (weakenCall{child, 6}) || len(f.sealed) != 0 {
		t.Fatalf("weaken after the refused edit: err %v weakened %v refenced %v", err, w.weakened, f.sealed)
	}
	if m.native[fenceBindingID(b)].class != rf.Audit {
		t.Fatal("custody class not Audit after the weaken")
	}
}

// epochBumpAttester attests generation, but another native change (another
// binding's refence) runs during the attestation.
type epochBumpAttester struct {
	m          *ExecFenceManager
	generation uint64
}

func (a epochBumpAttester) AttestFenceGeneration(context.Context, sandboxpolicy.Binding, string) (uint64, error) {
	a.m.mu.Lock()
	a.m.nativeEpoch++
	a.m.mu.Unlock()
	return a.generation, nil
}

// IG committed the Audit revision of a switch (NativeCommitted), and
// VerifyAndMove returned before its weaken ran: the fence changed during the
// attestation, or the prepared binding no longer matched. A Strict edit
// then is refused before any refence (ExecKeepsAuditError), and the child
// stays Strict and bound next to the Audit route. Before, only a failed
// weaken recorded the committed Audit route, so these early returns left the
// custody class Strict: the Strict edit refenced the child and IG then
// refused Strict on the Audit route, which denied every exec in the
// container until it restarted.
func TestExecFenceStrictEditAfterVerifyEarlyReturn(t *testing.T) {
	for _, tc := range []string{"fence changed", "prepare error"} {
		t.Run(tc, func(t *testing.T) {
			m, f, w, b, _ := liveStrictFence(t, true)
			audit := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: switchPlan("a1"), Known: true, Scope: true}
			if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit}); err != nil {
				t.Fatal(err)
			}
			if _, err := m.BeforeNativeClassChange(t.Context(), b, "a1"); err != nil {
				t.Fatal(err)
			}
			m.NativeCommitted(b, true) // IG committed the Audit revision
			revision := "a1"
			if tc == "fence changed" {
				m.SetAttester(epochBumpAttester{m: m, generation: 6})
			} else {
				m.SetAttester(fenceTestAttester{generation: 6})
				revision = "other" // beforeReplace: no exact prepared classification
			}
			if err := m.VerifyAndMove(t.Context(), b, revision); err == nil || errors.As(err, new(*sandboxpolicy.ExecFenceWeakenPendingError)) {
				t.Fatalf("VerifyAndMove: %v, want an early return", err)
			}
			if len(w.weakened) != 0 || len(f.sealed) != 0 {
				t.Fatalf("early return: weakened %v refenced %v", w.weakened, f.sealed)
			}
			strict := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: revisionPlan(api.ModeEnforce, "s2"), Known: true, Scope: true, MayStrict: true}
			if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strict}); err != nil {
				t.Fatal(err)
			}
			if err := m.BeforeReplace(t.Context(), b, "s2"); !errors.As(err, new(*sandboxpolicy.ExecKeepsAuditError)) {
				t.Fatalf("Strict edit over the committed Audit route: %v, want ExecKeepsAuditError", err)
			}
			if len(f.sealed) != 0 || f.members[0].Mode != rf.Strict {
				t.Fatalf("Strict edit: refenced %v members %+v", f.sealed, f.members)
			}
			// The intent comes back with the Audit plan: the weaken runs.
			if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit}); err != nil {
				t.Fatal(err)
			}
			m.SetAttester(fenceTestAttester{generation: 6})
			if err := m.VerifyAndMove(t.Context(), b, "a1"); err != nil || len(w.weakened) != 1 || len(f.sealed) != 0 {
				t.Fatalf("weaken after the refused edit: err %v weakened %v refenced %v", err, w.weakened, f.sealed)
			}
		})
	}
}

// R2: the class-change guard keeps the handover (kept) only for a child its
// row shows bound to this incarnation now. A child refenced by an older
// cause (a refused or unknown Strict update, a failed attestation: no
// owner, no generation) has no handover, so the switch is refused as
// keeps-Strict with Bound false (the deny-all refusal), with no refence:
// IG must not switch the route next to an unbound Strict child. The guard
// rereads the row, so a child refenced after the census is refused too.
func TestFenceInvariantR2(t *testing.T) {
	for _, state := range []string{"bound", "refenced (unbound) before the switch", "refenced after the census", "row unreadable after the census"} {
		t.Run(state, func(t *testing.T) {
			m, f, _, b, child := liveStrictFence(t, true)
			unbound := []rf.ChildState{{ChildRef: child, Mode: rf.Strict}}
			if state == "refenced (unbound) before the switch" {
				f.state.Revision++
				f.state.Children = unbound
			}
			audit := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: switchPlan("a1"), Known: true, Scope: true}
			if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit}); err != nil {
				t.Fatal(err)
			}
			replaceErr := m.BeforeReplace(t.Context(), b, "a1")
			switch state {
			case "refenced after the census":
				f.state.Revision++
				f.state.Children = unbound
			case "row unreadable after the census":
				f.err = errors.New("row unreadable")
			}
			kept, err := m.BeforeNativeClassChange(t.Context(), b, "a1")
			f.err = nil
			bound, _ := m.strictChildBound(m.bindings[fenceBindingID(b)])
			if kept && (!bound || state == "row unreadable after the census") {
				t.Fatalf("R2: kept the handover of an unbound child (err %v)", err)
			}
			if len(f.sealed) != 0 {
				t.Fatalf("refused switch refenced %v", f.sealed)
			}
			if state == "bound" {
				if replaceErr != nil || err != nil || !kept {
					t.Fatalf("bound child: replace %v guard %v kept %v", replaceErr, err, kept)
				}
				return
			}
			if kept || err == nil {
				t.Fatalf("unbound child: kept %v err %v, want a refusal", kept, err)
			}
			if state == "refenced (unbound) before the switch" {
				var strict *sandboxpolicy.ExecFenceKeepsStrictError
				if !errors.As(replaceErr, &strict) || strict.Bound {
					t.Fatalf("unbound before the switch: BeforeReplace %v, want keeps-Strict with Bound false", replaceErr)
				}
			}
		})
	}
}

// R4 at the fence: while the route may be Audit (a switch committed before
// its weaken), no refusal claims an owned Strict route. A transient read
// failure in the census does not drop the switch ("not bound"): it holds
// the census; and a keeps-Strict refusal there is unknown, never Bound
// and known.
func TestFenceInvariantR4WeakenPendingTransientRead(t *testing.T) {
	m, f, _, b, _ := liveStrictFence(t, true)
	audit := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: switchPlan("a1"), Known: true, Scope: true}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit}); err != nil {
		t.Fatal(err)
	}
	m.NativeCommitted(b, true) // the route is Audit, the weaken pending
	f.snapshotErrs = 1
	next := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: switchPlan("a2"), Known: true, Scope: true}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{next}); err != nil {
		return // the census is held: nothing is claimed
	}
	var strict *sandboxpolicy.ExecFenceKeepsStrictError
	if err := m.BeforeReplace(t.Context(), b, "a2"); errors.As(err, &strict) && strict.Bound && !strict.Unknown {
		t.Fatalf("R4: owned keeps-Strict while the route may be Audit: %+v", strict)
	}
}

// A switch publication whose outcome is unknown (NativeOutcomeUnknown): IG
// may already run the route Audit, so a Strict edit is refused like over a
// committed Audit route (ExecKeepsAuditError) with no refence. The switch
// plan is still admitted through the class-change guard, and a known commit
// clears the state.
func TestExecFenceStrictEditWhileSwitchOutcomeUnknown(t *testing.T) {
	m, f, _, b, _ := liveStrictFence(t, true)
	audit := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: switchPlan("a1"), Known: true, Scope: true}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit}); err != nil {
		t.Fatal(err)
	}
	m.NativeOutcomeUnknown(b)
	strict := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: revisionPlan(api.ModeEnforce, "s2"), Known: true, Scope: true, MayStrict: true}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strict}); err != nil {
		t.Fatal(err)
	}
	if err := m.BeforeReplace(t.Context(), b, "s2"); !errors.As(err, new(*sandboxpolicy.ExecKeepsAuditError)) {
		t.Fatalf("Strict edit while the switch outcome is unknown: %v, want ExecKeepsAuditError", err)
	}
	if len(f.sealed) != 0 || f.members[0].Mode != rf.Strict {
		t.Fatalf("Strict edit: refenced %v members %+v", f.sealed, f.members)
	}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.BeforeNativeClassChange(t.Context(), b, "a1"); err != nil || len(f.sealed) != 0 {
		t.Fatalf("resumed switch: %v refenced %v", err, f.sealed)
	}
	m.NativeCommitted(b, false) // the resume found the Strict route
	if m.routeAudit(fenceBindingID(b)) {
		t.Fatal("route still possibly Audit after a known Strict commit")
	}
}

// R1 ("Live switch invariants"): the fence never refences a Strict child
// while its route may be Audit, for any native update that reaches it: an
// update of the route (BeforeNativeUpdate, also on the native-only path
// that skips BeforeReplace) or a class-change publication the census did not
// prepare as a switch (BeforeNativeClassChange). States: the switch
// committed Audit with the weaken pending, and a switch publication of
// unknown outcome. The update is refused instead.
func TestFenceInvariantR1(t *testing.T) {
	for _, state := range []string{"committed audit, weaken pending", "unknown outcome"} {
		for _, call := range []string{"update", "class change not prepared as switch", "controller refence"} {
			t.Run(state+"/"+call, func(t *testing.T) {
				m, f, _, b, _ := liveStrictFence(t, true)
				audit := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: switchPlan("a1"), Known: true, Scope: true}
				if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit}); err != nil {
					t.Fatal(err)
				}
				if state == "unknown outcome" {
					m.NativeOutcomeUnknown(b)
				} else {
					m.NativeCommitted(b, true)
				}
				var err error
				switch call {
				case "update":
					err = m.BeforeNativeUpdate(t.Context(), b)
				case "controller refence":
					// An unconfirmed exec result, a failed attestation.
					err = m.Refence(t.Context(), b)
				default:
					// An Audit plan without the intent: classified, not switching.
					plain := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: revisionPlan(api.ModeAudit, "a2"), Known: true, Scope: true}
					if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{plain}); err != nil {
						t.Fatal(err)
					}
					_, err = m.BeforeNativeClassChange(t.Context(), b, "a2")
				}
				if err == nil || len(f.sealed) != 0 {
					t.Fatalf("R1: err %v refenced %v, want a refusal and no refence", err, f.sealed)
				}
			})
		}
	}
}
