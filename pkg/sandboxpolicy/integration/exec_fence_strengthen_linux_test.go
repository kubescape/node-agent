//go:build linux

package integration

import (
	"context"
	"errors"
	"strings"
	"testing"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// strengthenFenceFake is weakenFenceFake with restartfence's StrengthenChild:
// it sets the child Strict in the row and keeps its owner and generation.
type strengthenFenceFake struct {
	*weakenFenceFake
	strengthenErr error
	strengthened  []rf.ChildRef
	// moveErr fails MoveChild only.
	moveErr error
}

func (f *strengthenFenceFake) MoveChild(p rf.PodRef, c rf.ChildRef, g uint64) (rf.PodRef, error) {
	if f.moveErr != nil {
		return rf.PodRef{}, f.moveErr
	}
	return f.weakenFenceFake.MoveChild(p, c, g)
}

// checkStrengthenedStrict: a receipt (or a gone route) marked strengthened
// names a child the fake kernel holds Strict (review round 21 #6).
func (f *strengthenFenceFake) checkStrengthenedStrict(t *testing.T, m *ExecFenceManager, b sandboxpolicy.Binding) {
	t.Helper()
	key := fenceBindingID(b)
	marked := m.strengthenedGone[key]
	if r := m.native[key]; r != nil && r.strengthened {
		marked = true
	}
	if !marked {
		return
	}
	for _, c := range f.state.Children {
		if c.Mode == rf.Strict {
			return
		}
	}
	t.Fatalf("strengthened marked, children %+v: none Strict", f.state.Children)
}

func (f *strengthenFenceFake) StrengthenChild(p rf.PodRef, c rf.ChildRef) (rf.PodRef, error) {
	if f.strengthenErr != nil {
		return rf.PodRef{}, f.strengthenErr
	}
	f.strengthened = append(f.strengthened, c)
	for i := range f.state.Children {
		if f.state.Children[i].ChildRef == c {
			f.state.Children[i].Mode = rf.Strict
		}
	}
	p.Revision++
	return p, nil
}

// auditAttester attests a committed Audit route at generation (the
// rollback's CommittedAuditAttester) and any revision at moveGeneration.
type auditAttester struct {
	generation, moveGeneration uint64
	err                        error
	calls                      int
}

func (a *auditAttester) AttestFenceGeneration(context.Context, sandboxpolicy.Binding, string) (uint64, error) {
	return a.moveGeneration, nil
}

func (a *auditAttester) AttestCommittedAuditGeneration(context.Context, sandboxpolicy.Binding) (uint64, error) {
	a.calls++
	return a.generation, a.err
}

// strictSwitchPlan is a Strict plan at revision with the switch intent.
func strictSwitchPlan(revision string) sandboxpolicy.Plan {
	p := revisionPlan(api.ModeEnforce, revision)
	p.ExecClassChange = true
	return p
}

// liveAuditSwitchFence is a fence manager whose binding runs this agent's live
// Audit route (census Audit at "a1", custody class Audit), handed over to
// this agent (owner 1, generation 5), on a fence with StrengthenChild and
// CommitClassWeaken.
func liveAuditSwitchFence(t *testing.T) (*ExecFenceManager, *strengthenFenceFake, sandboxpolicy.Binding, rf.ChildRef) {
	t.Helper()
	m, f, b := testFenceManager()
	s := &strengthenFenceFake{weakenFenceFake: &weakenFenceFake{runtimeFenceFake: f}}
	m.kernel = s
	child := rf.ChildRef{ID: 11, Identity: fenceBindingID(b)}
	f.state = rf.PodState{PodRef: rf.PodRef{ID: 10, UIDHash: fenceHash("pod"), Revision: 2}, Fallback: rf.Audit, Children: []rf.ChildState{{ChildRef: child, Mode: rf.Audit}}}
	audit := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: revisionPlan(api.ModeAudit, "a1"), Known: true, Scope: true}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.RetainNativeBinding(t.Context(), b, "a1"); err != nil {
		t.Fatal(err)
	}
	if m.native[fenceBindingID(b)].class != rf.Audit {
		t.Fatal("custody not captured Audit")
	}
	f.state.Revision++
	f.state.Children = []rf.ChildState{{ChildRef: child, Mode: rf.Audit, Owner: 1, Generation: 5}}
	f.sealed, f.members = nil, nil
	return m, s, b, child
}

// An eligible Audit to Strict switch (DESIGN 4.4): the census keeps the
// child Audit and its handover (no refence, no strengthen yet); the
// class-change guard strengthens it in place right before the publication
// (StrengthenChild, still no refence: no EPERM window); after the commit
// VerifyAndMove moves it to the attested Strict generation (MoveChild, no
// weaken). Before, the census refused it as keeps-Audit.
func TestExecFenceAuditToStrictSwitch(t *testing.T) {
	m, f, b, child := liveAuditSwitchFence(t)
	if !m.ClassStrengthenSupported() {
		t.Fatal("fence with StrengthenChild reports no strengthen support")
	}
	strict := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: strictSwitchPlan("s1"), Known: true, Scope: true, MayStrict: true}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strict}); err != nil {
		t.Fatal(err)
	}
	if len(f.sealed) != 0 || len(f.strengthened) != 0 || len(f.members) != 1 || f.members[0].Mode != rf.Audit {
		t.Fatalf("census: refenced %v strengthened %v members %+v, want the child kept Audit", f.sealed, f.strengthened, f.members)
	}
	if err := m.BeforeReplace(t.Context(), b, "s1"); err != nil {
		t.Fatalf("switch publication refused: %v", err)
	}
	kept, err := m.BeforeNativeClassChange(t.Context(), b, "s1")
	if err != nil || !kept || len(f.sealed) != 0 || len(f.strengthened) != 1 || f.strengthened[0] != child {
		t.Fatalf("class-change guard: kept %v err %v refenced %v strengthened %v", kept, err, f.sealed, f.strengthened)
	}
	m.NativeCommitted(b, false)
	m.SetAttester(&auditAttester{moveGeneration: 6})
	if err := m.VerifyAndMove(t.Context(), b, "s1"); err != nil {
		t.Fatal(err)
	}
	if len(f.moved) != 1 || len(f.weakened) != 0 || len(f.sealed) != 0 {
		t.Fatalf("moved %v weakened %v refenced %v, want one move", f.moved, f.weakened, f.sealed)
	}
	key := fenceBindingID(b)
	if v := m.bindings[key]; v.mode != rf.Strict || v.strengthen || m.native[key].class != rf.Strict {
		t.Fatalf("after the move: binding %+v custody %v", v, m.native[key].class)
	}
	// Nothing left to roll back on a Strict route.
	if err := m.RollbackClassStrengthen(t.Context(), b); err != nil || len(f.weakened) != 0 {
		t.Fatalf("rollback after the commit: %v weakened %v", err, f.weakened)
	}
}

// A switch that did not commit after the strengthen is rolled back: the
// committed Audit route is attested and CommitClassWeaken binds the child
// back to its unchanged generation (no refence). A second rollback finds
// nothing to do. A failed attestation leaves the child Strict and bound
// (fail-closed) and reports the error for the retry.
func TestExecFenceAuditToStrictRollback(t *testing.T) {
	for _, attestFails := range []bool{false, true} {
		m, f, b, child := liveAuditSwitchFence(t)
		strict := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: strictSwitchPlan("s1"), Known: true, Scope: true, MayStrict: true}
		if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strict}); err != nil {
			t.Fatal(err)
		}
		if _, err := m.BeforeNativeClassChange(t.Context(), b, "s1"); err != nil {
			t.Fatal(err)
		}
		attester := &auditAttester{generation: 5}
		if attestFails {
			attester.err = errors.New("route not protected")
		}
		m.SetAttester(attester)
		err := m.RollbackClassStrengthen(t.Context(), b)
		if attestFails {
			if err == nil || len(f.weakened) != 0 || len(f.sealed) != 0 || m.bindings[fenceBindingID(b)].mode != rf.Strict {
				t.Fatalf("failed attestation: %v weakened %v refenced %v", err, f.weakened, f.sealed)
			}
			// Review round 15: the child was read bound, which the failure
			// says (the controller clears a known unbound state only then).
			if !errors.Is(err, sandboxpolicy.ErrExecFenceChildBound) || errors.Is(err, sandboxpolicy.ErrExecFenceChildUnbound) {
				t.Fatalf("failed attestation of a bound child: %v, want ErrExecFenceChildBound", err)
			}
			continue
		}
		if err != nil || len(f.weakened) != 1 || f.weakened[0] != (weakenCall{child, 5}) || len(f.sealed) != 0 {
			t.Fatalf("rollback: %v weakened %v refenced %v", err, f.weakened, f.sealed)
		}
		if v := m.bindings[fenceBindingID(b)]; v.mode != rf.Audit || v.strengthen {
			t.Fatalf("after the rollback: %+v", v)
		}
		f.state.Children[0].Mode = rf.Audit
		if err := m.RollbackClassStrengthen(t.Context(), b); err != nil || len(f.weakened) != 1 || attester.calls != 1 {
			t.Fatalf("second rollback: %v weakened %v attests %d", err, f.weakened, attester.calls)
		}
	}
}

// A child that is not bound to this incarnation has no handover to keep:
// the census keeps it Audit without the strengthen, and the publication is
// refused as keeps-Audit with nothing refenced or strengthened.
func TestExecFenceAuditToStrictUnboundChild(t *testing.T) {
	m, f, b, child := liveAuditSwitchFence(t)
	f.state.Children = []rf.ChildState{{ChildRef: child, Mode: rf.Audit}}
	strict := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: strictSwitchPlan("s1"), Known: true, Scope: true, MayStrict: true}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strict}); err != nil {
		t.Fatal(err)
	}
	if err := m.BeforeReplace(t.Context(), b, "s1"); !errors.As(err, new(*sandboxpolicy.ExecKeepsAuditError)) {
		t.Fatalf("unbound child: %v", err)
	}
	if len(f.sealed) != 0 || len(f.strengthened) != 0 {
		t.Fatalf("refenced %v strengthened %v", f.sealed, f.strengthened)
	}
}

// After a rollback that failed, the child is Strict over the Audit route. A
// Strict plan with the intent (eligible again) switches from there: the
// census keeps it Strict and bound (no refence), StrengthenChild is a
// no-op. Without the intent it is the routeAudit refusal (keeps-Audit), never
// a refence.
func TestExecFenceAuditToStrictAfterFailedRollback(t *testing.T) {
	for _, intent := range []bool{true, false} {
		m, f, b, child := liveAuditSwitchFence(t)
		f.state.Children = []rf.ChildState{{ChildRef: child, Mode: rf.Strict, Owner: 1, Generation: 5}}
		plan := revisionPlan(api.ModeEnforce, "s1")
		plan.ExecClassChange = intent
		strict := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: plan, Known: true, Scope: true, MayStrict: true}
		if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strict}); err != nil {
			t.Fatal(err)
		}
		err := m.BeforeReplace(t.Context(), b, "s1")
		if intent != (err == nil) || !intent && !errors.As(err, new(*sandboxpolicy.ExecKeepsAuditError)) {
			t.Fatalf("intent %v: %v", intent, err)
		}
		if len(f.sealed) != 0 || f.members[0].Mode != rf.Strict {
			t.Fatalf("intent %v: refenced %v members %+v", intent, f.sealed, f.members)
		}
	}
}

// An agent that crashed after the strengthen, before the commit or the
// rollback (DESIGN 4.5 "A->S after step 2"): the next agent finds the child
// Strict, bound to the dead incarnation, and holds no custody of its route
// (review round 21 #4, owner decision: adoption-time release). An Audit plan
// (the policy reverted) publishes its Audit route over the kept Strict
// child (fail-closed meanwhile); after the commit VerifyAndMove releases the
// child (refence, CommitPolicyWithdrawal Off) once IG attests the committed
// route Audit with nothing pending, never moves it; the next census
// republishes it Audit. Before, the Audit publication was refused as
// keeps-Strict until the container restarted. Kept Strict (keeps-Strict,
// no refence): a Strict plan, a child of this process's own earlier census,
// a disarmed fence, a pending Audit outcome, a failed attestation
// (retried), and a plan without exec.
func TestExecFenceAdoptedStrictChild(t *testing.T) {
	setup := func(t *testing.T) (*ExecFenceManager, *strengthenFenceFake, sandboxpolicy.Binding, rf.ChildRef) {
		m, f, b := testFenceManager()
		s := &strengthenFenceFake{weakenFenceFake: &weakenFenceFake{runtimeFenceFake: f}}
		m.kernel = s
		child := rf.ChildRef{ID: 11, Identity: fenceBindingID(b)}
		f.state = rf.PodState{PodRef: rf.PodRef{ID: 10, UIDHash: fenceHash("pod"), Revision: 4}, Fallback: rf.Strict, Children: []rf.ChildState{{ChildRef: child, Mode: rf.Strict, Owner: 7, Generation: 5}}}
		return m, s, b, child
	}
	audit := func(b sandboxpolicy.Binding, rev string) sandboxpolicy.ExecFenceCandidate {
		return sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: revisionPlan(api.ModeAudit, rev), Known: true, Scope: true}
	}
	// publish runs an Audit publication: BeforeReplace, custody, commit.
	publish := func(t *testing.T, m *ExecFenceManager, b sandboxpolicy.Binding, rev string) {
		t.Helper()
		if err := m.BeforeReplace(t.Context(), b, rev); err != nil {
			t.Fatalf("BeforeReplace: %v, want the Audit publication admitted", err)
		}
		if _, err := m.RetainNativeBinding(t.Context(), b, rev); err != nil {
			t.Fatal(err)
		}
		if m.native[fenceBindingID(b)].class != rf.Audit {
			t.Fatalf("custody class %v, want the route's Audit", m.native[fenceBindingID(b)].class)
		}
		m.NativeCommitted(b, true)
	}
	t.Run("released after the attested Audit commit", func(t *testing.T) {
		m, f, b, child := setup(t)
		if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit(b, "a1")}); err != nil {
			t.Fatal(err)
		}
		if len(f.members) != 1 || f.members[0].Mode != rf.Strict || len(f.sealed) != 0 {
			t.Fatalf("census members %+v refenced %v, want the child kept Strict", f.members, f.sealed)
		}
		publish(t, m, b, "a1")
		att := &auditAttester{generation: 9, moveGeneration: 9}
		m.SetAttester(att)
		var adopted *sandboxpolicy.ExecFenceAdoptedError
		if err := m.VerifyAndMove(t.Context(), b, "a1"); !errors.As(err, &adopted) || !adopted.Released {
			t.Fatalf("VerifyAndMove: %v, want released", err)
		}
		if att.calls != 1 || len(f.moved) != 0 || len(f.sealed) != 1 || f.sealed[0] != child || m.bindings[fenceBindingID(b)].mode != rf.Off {
			t.Fatalf("attests %d moved %v refenced %v binding %+v", att.calls, f.moved, f.sealed, m.bindings[fenceBindingID(b)])
		}
		f.state.Children[0].Mode, f.state.Children[0].Owner, f.state.Children[0].Generation = rf.Off, 0, 0
		if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit(b, "a1")}); err != nil {
			t.Fatal(err)
		}
		if f.members[0].Mode != rf.Audit || !m.StrictChildReleased(t.Context(), b) || m.adopted[fenceBindingID(b)] {
			t.Fatalf("republish members %+v released %v", f.members, m.StrictChildReleased(t.Context(), b))
		}
	})
	kept := func(t *testing.T, m *ExecFenceManager, f *strengthenFenceFake, b sandboxpolicy.Binding, rev string) {
		t.Helper()
		var refusal *sandboxpolicy.ExecFenceKeepsStrictError
		if err := m.BeforeReplace(t.Context(), b, rev); !errors.As(err, &refusal) || refusal.Bound {
			t.Fatalf("BeforeReplace: %v, want keeps-Strict over no route of this agent", err)
		}
		if len(f.sealed) != 0 || len(f.weakened) != 0 {
			t.Fatalf("refenced %v weakened %v, want the child left Strict", f.sealed, f.weakened)
		}
	}
	t.Run("own earlier census", func(t *testing.T) {
		m, f, b, _ := setup(t)
		m.censused = map[uint64]bool{fenceBindingID(b): true}
		if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit(b, "a1")}); err != nil {
			t.Fatal(err)
		}
		kept(t, m, f, b, "a1")
	})
	t.Run("disarmed", func(t *testing.T) {
		m, f, b, _ := setup(t)
		f.snapshot.LiveIncarnation = 0
		if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit(b, "a1")}); err != nil {
			t.Fatal(err)
		}
		kept(t, m, f, b, "a1")
	})
	t.Run("identity mismatch", func(t *testing.T) {
		m, f, b, _ := setup(t)
		f.state.Children[0].Identity++ // a reused cgroup ID of another incarnation
		if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit(b, "a1")}); err == nil {
			t.Fatal("census of a reused child: want the pod held")
		}
		if err := m.BeforeReplace(t.Context(), b, "a1"); err == nil || len(f.sealed) != 0 {
			t.Fatalf("BeforeReplace %v refenced %v, want refused, nothing refenced", err, f.sealed)
		}
	})
	t.Run("strict plan, then audit", func(t *testing.T) {
		m, f, b, _ := setup(t)
		strict := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: revisionPlan(api.ModeEnforce, "s1"), Known: true, Scope: true, MayStrict: true}
		if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strict}); err != nil {
			t.Fatal(err)
		}
		if m.bindings[fenceBindingID(b)].adopted || f.members[0].Mode != rf.Strict {
			t.Fatalf("Strict plan: binding %+v members %+v, want a plain Strict child", m.bindings[fenceBindingID(b)], f.members)
		}
		// Still left behind (not handed over): a later Audit plan adopts it.
		if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit(b, "a1")}); err != nil {
			t.Fatal(err)
		}
		if err := m.BeforeReplace(t.Context(), b, "a1"); err != nil {
			t.Fatalf("Audit after Strict: %v, want admitted", err)
		}
	})
	t.Run("no exec plan", func(t *testing.T) {
		m, f, b, _ := setup(t)
		off := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: revisionPlan(api.ModeAudit, "o1"), Known: true, Scope: true, NoExec: true}
		if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{off}); err != nil {
			t.Fatal(err)
		}
		if m.bindings[fenceBindingID(b)].adopted || f.members[0].Mode != rf.Strict || len(f.sealed) != 0 {
			t.Fatalf("no exec: binding %+v members %+v refenced %v, want kept Strict", m.bindings[fenceBindingID(b)], f.members, f.sealed)
		}
	})
	t.Run("pending or failed attestation kept, retried", func(t *testing.T) {
		m, f, b, _ := setup(t)
		if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit(b, "a1")}); err != nil {
			t.Fatal(err)
		}
		publish(t, m, b, "a1")
		m.NativeOutcomeUnknown(b) // a later Audit publication of unknown outcome
		if err := m.Refence(t.Context(), b); !errors.Is(err, errRefenceOverAudit) || len(f.sealed) != 0 {
			t.Fatalf("Refence while the Audit outcome is unknown: %v refenced %v, want refused", err, f.sealed)
		}
		att := &auditAttester{generation: 9}
		m.SetAttester(att)
		var adopted *sandboxpolicy.ExecFenceAdoptedError
		if err := m.VerifyAndMove(t.Context(), b, "a1"); !errors.As(err, &adopted) || adopted.Released || len(f.sealed) != 0 {
			t.Fatalf("maybe-Audit: %v refenced %v, want kept", err, f.sealed)
		}
		m.NativeCommitted(b, true)
		att.err = errors.New("binding's committed exec route is not Audit")
		if err := m.VerifyAndMove(t.Context(), b, "a1"); !errors.As(err, &adopted) || adopted.Released || len(f.sealed) != 0 || !strings.Contains(err.Error(), "denied until the release") {
			t.Fatalf("attest failure: %v refenced %v, want kept", err, f.sealed)
		}
		// Retried: the next census keeps it adopted, the next attest releases.
		if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit(b, "a1")}); err != nil {
			t.Fatal(err)
		}
		att.err = nil
		if err := m.VerifyAndMove(t.Context(), b, "a1"); !errors.As(err, &adopted) || !adopted.Released {
			t.Fatalf("retry: %v, want released", err)
		}
	})
}

// Review round 3: a rollback that failed, then a census that holds the pod
// (a transient cgroup error) before the retry. The held census prepares no
// binding, but the child is still Strict over this agent's Audit route:
// the retry must fail (the caller keeps it pending), never report done. The
// next census prepares the pod again and the retry rolls back.
func TestExecFenceAuditToStrictRollbackAfterHeldCensus(t *testing.T) {
	m, f, b, child := liveAuditSwitchFence(t)
	strict := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: strictSwitchPlan("s1"), Known: true, Scope: true, MayStrict: true}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strict}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.BeforeNativeClassChange(t.Context(), b, "s1"); err != nil {
		t.Fatal(err)
	}
	attester := &auditAttester{generation: 5, err: errors.New("route not protected")}
	m.SetAttester(attester)
	if err := m.RollbackClassStrengthen(t.Context(), b); err == nil {
		t.Fatal("first rollback: want the attestation error")
	}
	open := m.open
	m.open = func(sandboxpolicy.Binding) (*FenceCgroups, error) { return nil, errors.New("cgroup busy") }
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strict}); err == nil {
		t.Fatal("census: want the pod held")
	}
	attester.err = nil
	if err := m.RollbackClassStrengthen(t.Context(), b); err == nil || len(f.weakened) != 0 {
		t.Fatalf("rollback after a held census: %v weakened %v, want an error (still pending)", err, f.weakened)
	}
	m.open = open
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strict}); err != nil {
		t.Fatal(err)
	}
	if err := m.RollbackClassStrengthen(t.Context(), b); err != nil || len(f.weakened) != 1 || f.weakened[0] != (weakenCall{child, 5}) {
		t.Fatalf("rollback after the census: %v weakened %v", err, f.weakened)
	}
}

// Review round 5: a Strict child that is not bound to this incarnation
// (owner 9) denies every exec, and this agent cannot bind it back over its
// Audit route: the rollback reports an error (stays pending), weakening
// nothing. Before, it returned nil (nothing to do) and the controller
// claimed the last-good Audit route.
func TestExecFenceAuditToStrictRollbackUnboundStrictChild(t *testing.T) {
	m, f, b, child := liveAuditSwitchFence(t)
	strict := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: strictSwitchPlan("s1"), Known: true, Scope: true, MayStrict: true}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strict}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.BeforeNativeClassChange(t.Context(), b, "s1"); err != nil {
		t.Fatal(err)
	}
	f.state.Children = []rf.ChildState{{ChildRef: child, Mode: rf.Strict, Owner: 9, Generation: 5}}
	m.SetAttester(&auditAttester{generation: 5})
	if err := m.RollbackClassStrengthen(t.Context(), b); err == nil || len(f.weakened) != 0 {
		t.Fatalf("rollback of an unbound Strict child: %v weakened %v, want an error", err, f.weakened)
	}
	// An Audit child: nothing to do.
	f.state.Children = []rf.ChildState{{ChildRef: child, Mode: rf.Audit, Owner: 1, Generation: 5}}
	if err := m.RollbackClassStrengthen(t.Context(), b); err != nil || len(f.weakened) != 0 {
		t.Fatalf("rollback of an Audit child: %v weakened %v", err, f.weakened)
	}
}

// Review round 6 #1: a census that holds the pod in the refresh of an
// eligible edit: the publication never reached BeforeNativeClassChange, so
// nothing was strengthened and the rollback has nothing to do (nil). Before,
// it failed ("not prepared"), and the controller reported the child Strict.
func TestExecFenceAuditToStrictRollbackNothingStrengthened(t *testing.T) {
	m, f, b, _ := liveAuditSwitchFence(t)
	strict := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: strictSwitchPlan("s1"), Known: true, Scope: true, MayStrict: true}
	m.open = func(sandboxpolicy.Binding) (*FenceCgroups, error) { return nil, errors.New("cgroup busy") }
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strict}); err == nil {
		t.Fatal("census: want the pod held")
	}
	m.SetAttester(&auditAttester{generation: 5})
	if err := m.RollbackClassStrengthen(t.Context(), b); err != nil || len(f.weakened) != 0 || len(f.strengthened) != 0 {
		t.Fatalf("rollback with nothing strengthened: %v weakened %v strengthened %v", err, f.weakened, f.strengthened)
	}
}

// Review round 6 #3: a strengthened child that was refenced (Strict,
// unbound: it denies every exec now) is rolled back: after the Audit
// route's attestation, CommitClassWeaken binds and weakens it in one row
// update. A failed attestation keeps it pending and says the child is
// unbound (ErrExecFenceChildUnbound). Before, it errored forever.
func TestExecFenceAuditToStrictRollbackRefencedChild(t *testing.T) {
	for _, attestFails := range []bool{true, false} {
		m, f, b, child := liveAuditSwitchFence(t)
		strict := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: strictSwitchPlan("s1"), Known: true, Scope: true, MayStrict: true}
		if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strict}); err != nil {
			t.Fatal(err)
		}
		if _, err := m.BeforeNativeClassChange(t.Context(), b, "s1"); err != nil {
			t.Fatal(err)
		}
		f.state.Children = []rf.ChildState{{ChildRef: child, Mode: rf.Strict}}
		attester := &auditAttester{generation: 5}
		if attestFails {
			attester.err = errors.New("route not protected")
		}
		m.SetAttester(attester)
		err := m.RollbackClassStrengthen(t.Context(), b)
		if attestFails {
			if !errors.Is(err, sandboxpolicy.ErrExecFenceChildUnbound) || len(f.weakened) != 0 {
				t.Fatalf("failed attestation: %v weakened %v, want ErrExecFenceChildUnbound", err, f.weakened)
			}
			continue
		}
		if err != nil || len(f.weakened) != 1 || f.weakened[0] != (weakenCall{child, 5}) {
			t.Fatalf("rollback of a refenced child: %v weakened %v", err, f.weakened)
		}
	}
}

// Review round 12 #1: a Strict route committed over a child the switch
// never strengthened. A refence keeps the child's mode (restartfence
// refencePodChild clears only its binding; the fake's RefenceChild leaves
// the row alone, like IG), so the child is strengthened in place and moved
// to the attested Strict generation: never Audit under a Strict route. A
// failed strengthen is an error (unconfirmed), refenced for the census.
func TestExecFenceAuditToStrictCommittedNotStrengthened(t *testing.T) {
	for _, fails := range []bool{false, true} {
		m, f, b, child := liveAuditSwitchFence(t)
		strict := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: strictSwitchPlan("s1"), Known: true, Scope: true, MayStrict: true}
		if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strict}); err != nil {
			t.Fatal(err)
		}
		if err := m.BeforeReplace(t.Context(), b, "s1"); err != nil {
			t.Fatal(err)
		}
		// No BeforeNativeClassChange: the commit came without the strengthen.
		m.NativeCommitted(b, false)
		m.SetAttester(&auditAttester{moveGeneration: 6})
		if fails {
			f.strengthenErr = errors.New("row busy")
		}
		err := m.VerifyAndMove(t.Context(), b, "s1")
		mode := f.state.Children[0].Mode
		if fails {
			if err == nil || len(f.sealed) != 1 || len(f.moved) != 0 {
				t.Fatalf("failed strengthen: %v refenced %v moved %v", err, f.sealed, f.moved)
			}
			continue
		}
		if err != nil || mode != rf.Strict || len(f.strengthened) != 1 || f.strengthened[0] != child || len(f.moved) != 1 || len(f.sealed) != 0 {
			t.Fatalf("%v: child mode %v strengthened %v moved %v refenced %v", err, mode, f.strengthened, f.moved, f.sealed)
		}
		if v := m.bindings[fenceBindingID(b)]; v.mode != rf.Strict || v.strengthen {
			t.Fatalf("binding %+v", v)
		}
	}
}

// Round 17 (option a): a Strict child that this agent strengthened, whose
// rollback cannot attest (here refenced: unbound), is released for an Audit
// census: refence, then CommitPolicyWithdrawal (Off); the next census
// republishes it Audit, and only then StrictChildReleased. Refused for a
// child this agent did not strengthen, a Strict classification, or a route
// that may still be Strict. Also after the native custody ended (the route
// gone: IG withdrew the binding).
func TestExecFenceReleaseStrictChild(t *testing.T) {
	for _, gone := range []bool{false, true} {
		m, f, b, child := liveAuditSwitchFence(t)
		key := fenceBindingID(b)
		audit := func(rev string) sandboxpolicy.ExecFenceCandidate {
			return sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: revisionPlan(api.ModeAudit, rev), Known: true, Scope: true}
		}
		if err := m.ReleaseStrictChild(t.Context(), b); err == nil {
			t.Fatalf("gone %v: release of a child this agent never strengthened: want refused", gone)
		}
		strict := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: strictSwitchPlan("s1"), Known: true, Scope: true, MayStrict: true}
		if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strict}); err != nil {
			t.Fatal(err)
		}
		if _, err := m.BeforeNativeClassChange(t.Context(), b, "s1"); err != nil {
			t.Fatal(err)
		}
		if err := m.ReleaseStrictChild(t.Context(), b); err == nil {
			t.Fatalf("gone %v: release under a Strict census: want refused", gone)
		}
		// The rollback found the child refenced (unbound), the plan is
		// Audit again: the census keeps the child Strict.
		f.state.Children[0].Owner, f.state.Children[0].Generation = 0, 0
		if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit("a2")}); err != nil {
			t.Fatal(err)
		}
		if f.members[0].Mode != rf.Strict {
			t.Fatalf("gone %v: census %+v, want the child kept Strict", gone, f.members)
		}
		if gone {
			// The native custody ends with the child strengthened.
			if !m.native[key].strengthened {
				t.Fatal("custody not marked strengthened")
			}
			m.endNativeCustody(key, m.native[key])
			if m.native[key] != nil || !m.strengthenedGone[key] {
				t.Fatalf("custody end: native %v gone %v", m.native[key], m.strengthenedGone[key])
			}
			// The rollback cannot attest: never "nothing to roll back".
			if err := m.RollbackClassStrengthen(t.Context(), b); !errors.Is(err, sandboxpolicy.ErrExecFenceRouteGone) {
				t.Fatalf("rollback with the route gone: %v, want ErrExecFenceRouteGone", err)
			}
		} else {
			m.native[key].maybeAudit = true
			if err := m.ReleaseStrictChild(t.Context(), b); err == nil {
				t.Fatal("release while an Audit publication's outcome is unknown: want refused")
			}
			m.native[key].maybeAudit = false
		}
		f.sealed = nil
		if err := m.ReleaseStrictChild(t.Context(), b); err != nil {
			t.Fatalf("gone %v: release: %v", gone, err)
		}
		if len(f.sealed) != 1 || f.sealed[0] != child || m.bindings[key].mode != rf.Off || m.StrictChildReleased(t.Context(), b) {
			t.Fatalf("gone %v: refenced %v binding %+v", gone, f.sealed, m.bindings[key])
		}
		f.state.Children[0].Mode = rf.Off // CommitPolicyWithdrawal
		if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit("a3")}); err != nil {
			t.Fatal(err)
		}
		if f.members[0].Mode != rf.Audit || !m.StrictChildReleased(t.Context(), b) {
			t.Fatalf("gone %v: republish %+v released %v", gone, f.members, m.StrictChildReleased(t.Context(), b))
		}
		if m.strengthenedGone[key] || (m.native[key] != nil && m.native[key].strengthened) {
			t.Fatalf("gone %v: release authorization not consumed", gone)
		}
		if gone {
			continue
		}
		// The republished child, bound again, switches and rolls back like
		// any other (review round 25 #3).
		f.state.Children[0].Mode, f.state.Children[0].Owner, f.state.Children[0].Generation = rf.Audit, 1, 5
		f.strengthened, f.weakened = nil, nil
		strict.Plan = strictSwitchPlan("s2")
		if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strict}); err != nil {
			t.Fatal(err)
		}
		if err := m.BeforeReplace(t.Context(), b, "s2"); err != nil {
			t.Fatal(err)
		}
		if _, err := m.BeforeNativeClassChange(t.Context(), b, "s2"); err != nil || len(f.strengthened) != 1 {
			t.Fatalf("strengthen after the republish: %v %v", err, f.strengthened)
		}
		m.SetAttester(&auditAttester{generation: 5})
		if err := m.RollbackClassStrengthen(t.Context(), b); err != nil || len(f.weakened) != 1 || m.bindings[key].mode != rf.Audit {
			t.Fatalf("rollback after the republish: %v weakened %v binding %+v", err, f.weakened, m.bindings[key])
		}
	}
}

// Review round 17 #1: a child released for a plan with no exec stays Off at
// the next census, which counts as republished (before, only Audit did, so
// the released state never cleared).
func TestExecFenceReleaseStrictChildNoExec(t *testing.T) {
	m, f, b, _ := liveAuditSwitchFence(t)
	strict := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: strictSwitchPlan("s1"), Known: true, Scope: true, MayStrict: true}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strict}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.BeforeNativeClassChange(t.Context(), b, "s1"); err != nil {
		t.Fatal(err)
	}
	f.state.Children[0].Owner, f.state.Children[0].Generation = 0, 0
	noExec := sandboxpolicy.ExecFenceCandidate{Binding: b, Known: true, NoExec: true, Scope: true}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{noExec}); err != nil {
		t.Fatal(err)
	}
	if err := m.ReleaseStrictChild(t.Context(), b); err != nil {
		t.Fatalf("release: %v", err)
	}
	f.state.Children[0].Mode = rf.Off
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{noExec}); err != nil {
		t.Fatal(err)
	}
	if !m.StrictChildReleased(t.Context(), b) {
		t.Fatalf("no-exec child Off after the census: want released, binding %+v", m.bindings[fenceBindingID(b)])
	}
}

// Review round 21 #6: the strengthened mark goes with the strengthen. A
// rollback that reads the child no longer Strict, and a committed Strict
// switch whose MoveChild failed (refenced), leave no child of this switch
// to roll back or release: the mark is cleared, so an ended custody leaves
// no strengthenedGone and a later rollback is not ErrExecFenceRouteGone.
// Before, both kept it.
func TestExecFenceStrengthenedClearedWithTheStrengthen(t *testing.T) {
	strengthen := func(t *testing.T) (*ExecFenceManager, *strengthenFenceFake, sandboxpolicy.Binding) {
		m, f, b, _ := liveAuditSwitchFence(t)
		strict := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: strictSwitchPlan("s1"), Known: true, Scope: true, MayStrict: true}
		if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strict}); err != nil {
			t.Fatal(err)
		}
		if err := m.BeforeReplace(t.Context(), b, "s1"); err != nil {
			t.Fatal(err)
		}
		if _, err := m.BeforeNativeClassChange(t.Context(), b, "s1"); err != nil {
			t.Fatal(err)
		}
		if !m.native[fenceBindingID(b)].strengthened {
			t.Fatal("not marked strengthened")
		}
		return m, f, b
	}
	ended := func(t *testing.T, m *ExecFenceManager, b sandboxpolicy.Binding) {
		t.Helper()
		key := fenceBindingID(b)
		if r := m.native[key]; r != nil {
			if r.strengthened {
				t.Fatal("strengthened mark kept")
			}
			m.endNativeCustody(key, r)
		}
		if m.strengthenedGone[key] {
			t.Fatal("custody ended as strengthened")
		}
		if err := m.RollbackClassStrengthen(t.Context(), b); errors.Is(err, sandboxpolicy.ErrExecFenceRouteGone) {
			t.Fatalf("rollback: %v, want no route-gone for a child not strengthened", err)
		}
	}
	t.Run("rollback reads not Strict", func(t *testing.T) {
		m, f, b := strengthen(t)
		f.state.Children[0].Mode = rf.Audit // weakened outside this switch
		if err := m.RollbackClassStrengthen(t.Context(), b); err != nil {
			t.Fatal(err)
		}
		f.checkStrengthenedStrict(t, m, b)
		ended(t, m, b)
	})
	t.Run("move fails after commit", func(t *testing.T) {
		m, f, b := strengthen(t)
		m.NativeCommitted(b, false)
		m.SetAttester(&auditAttester{moveGeneration: 6})
		f.moveErr = errors.New("move failed")
		if err := m.VerifyAndMove(t.Context(), b, "s1"); err == nil {
			t.Fatal("VerifyAndMove: want the move failure")
		}
		f.checkStrengthenedStrict(t, m, b)
		ended(t, m, b)
	})
}
