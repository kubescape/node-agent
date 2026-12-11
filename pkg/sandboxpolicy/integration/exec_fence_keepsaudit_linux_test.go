//go:build linux

package integration

import (
	"errors"
	"testing"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// revisionPlan is fenceTestPlan in mode with its own revision.
func revisionPlan(mode api.PolicyMode, revision string) sandboxpolicy.Plan {
	p := fenceTestPlan(mode)
	p.Revision = revision
	return p
}

// liveAuditFence is a fence manager whose binding runs this agent's live
// Audit route: the census classified it Audit at revision "a1", the native
// engine took custody of that route (RetainNativeBinding, class Audit), and
// the pinned row shows the child Audit with the given owner (1: handed over
// to this agent's live incarnation; 0: refenced, for example after a failed
// attestation, while the route still runs).
func liveAuditFence(t *testing.T, owner uint64) (*ExecFenceManager, *runtimeFenceFake, sandboxpolicy.Binding, rf.ChildRef) {
	t.Helper()
	m, f, b := testFenceManager()
	child := rf.ChildRef{ID: 11, Identity: fenceBindingID(b)}
	f.state = rf.PodState{PodRef: rf.PodRef{ID: 10, UIDHash: fenceHash("pod"), Revision: 2}, Fallback: rf.Audit, Children: []rf.ChildState{{ChildRef: child, Mode: rf.Audit}}}
	audit := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: revisionPlan(api.ModeAudit, "a1"), Known: true, Scope: true}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.RetainNativeBinding(t.Context(), b, "a1"); err != nil {
		t.Fatal(err)
	}
	f.state.Revision = f.state.Revision + 1
	f.state.Children = []rf.ChildState{{ChildRef: child, Mode: rf.Audit, Owner: owner, Generation: owner * 5}}
	f.sealed, f.members = nil, nil
	return m, f, b, child
}

// SUB-10615 (Q13): an Audit to Strict edit of a container whose live Audit
// route belongs to this agent is refused by IG (ErrSharedClassChange), so
// the fence keeps the child's last-good Audit class: no refence, the census
// lists it Audit (under the Strict fallback the Strict plan asks for, which
// IG's mergeCensus accepts for an Audit child), and BeforeReplace refuses the
// Strict publication with ExecKeepsAuditError, so no native command runs.
// Before the change the child was refenced and published Strict, and the
// fence then denied every exec in the container until it restarted.
func TestExecFenceKeepsLiveAuditRouteOnStrictEdit(t *testing.T) {
	for _, tc := range []struct {
		name  string
		owner uint64
	}{{"handed over", 1}, {"refenced", 0}} {
		t.Run(tc.name, func(t *testing.T) {
			m, f, b, _ := liveAuditFence(t, tc.owner)
			strict := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: revisionPlan(api.ModeEnforce, "s1"), Known: true, Scope: true, MayStrict: true}
			for pass := 0; pass < 3; pass++ {
				if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strict}); err != nil {
					t.Fatal(err)
				}
				if len(f.sealed) != 0 {
					t.Fatalf("pass %d: live Audit child refenced: %v", pass, f.sealed)
				}
				if len(f.members) != 1 || f.members[0].Mode != rf.Audit || f.state.Fallback != rf.Strict {
					t.Fatalf("pass %d: census members %+v fallback %v, want the child Audit under a Strict fallback", pass, f.members, f.state.Fallback)
				}
				err := m.BeforeReplace(t.Context(), b, "s1")
				var kept *sandboxpolicy.ExecKeepsAuditError
				if !errors.As(err, &kept) || !errors.Is(err, sandboxpolicy.ErrExecKeepsAudit) {
					t.Fatalf("pass %d: Strict publication over the live Audit route: %v", pass, err)
				}
				m.SetAttester(fenceTestAttester{generation: 9})
				if err := m.VerifyAndMove(t.Context(), b, "s1"); err == nil || len(f.moved) != 0 {
					t.Fatalf("pass %d: refused revision handed over: %v %v", pass, err, f.moved)
				}
			}
			// Audit -> Strict -> Audit while refused: the Audit plan is the
			// live class, published as any Audit revision.
			back := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: revisionPlan(api.ModeAudit, "a2"), Known: true, Scope: true}
			if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{back}); err != nil {
				t.Fatal(err)
			}
			if len(f.sealed) != 0 || f.members[0].Mode != rf.Audit {
				t.Fatalf("Audit again: refenced %v members %+v", f.sealed, f.members)
			}
			if err := m.BeforeReplace(t.Context(), b, "a2"); err != nil {
				t.Fatalf("Audit revision after the refused Strict edit: %v", err)
			}
		})
	}
}

// With no route of this agent for the binding (the start gate's container
// before its first publication, a first publication that failed and
// released its custody, a child bound to a previous agent's route after a
// restart) a Strict plan is not a class change for IG: the Audit child is
// strengthened as before (refenced when handed over, then Strict).
func TestExecFenceStrengthensAuditWithoutLiveAuditRoute(t *testing.T) {
	for _, tc := range []struct {
		name    string
		owner   uint64
		release bool
	}{{"custody released", 1, true}, {"previous agent's route", 7, false}} {
		t.Run(tc.name, func(t *testing.T) {
			var (
				m     *ExecFenceManager
				f     *runtimeFenceFake
				b     sandboxpolicy.Binding
				child rf.ChildRef
			)
			if tc.release {
				m, f, b, child = liveAuditFence(t, tc.owner)
				delete(m.native, fenceBindingID(b))
			} else {
				m, f, b = testFenceManager()
				child = rf.ChildRef{ID: 11, Identity: fenceBindingID(b)}
				f.state = rf.PodState{PodRef: rf.PodRef{ID: 10, UIDHash: fenceHash("pod"), Revision: 2}, Fallback: rf.Audit, Children: []rf.ChildState{{ChildRef: child, Mode: rf.Audit, Owner: tc.owner, Generation: 5}}}
			}
			strict := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: revisionPlan(api.ModeEnforce, "s1"), Known: true, Scope: true, MayStrict: true}
			if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strict}); err != nil {
				t.Fatal(err)
			}
			if len(f.sealed) != 1 || f.sealed[0] != child || f.members[0].Mode != rf.Strict {
				t.Fatalf("not strengthened: refenced %v members %+v", f.sealed, f.members)
			}
			if err := m.BeforeReplace(t.Context(), b, "s1"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// The start gate prepares one container (PreparePod) before its task runs:
// no route exists yet, so a Strict plan over its Audit row is strengthened,
// not kept Audit.
func TestExecFencePreparePodStrengthensBeforeFirstPublication(t *testing.T) {
	m, f, b := testFenceManager()
	child := rf.ChildRef{ID: 11, Identity: fenceBindingID(b)}
	f.state = rf.PodState{PodRef: rf.PodRef{ID: 10, UIDHash: fenceHash("pod"), Revision: 2}, Fallback: rf.Audit, Children: []rf.ChildState{{ChildRef: child, Mode: rf.Audit}}}
	strict := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: revisionPlan(api.ModeEnforce, "s1"), Known: true, Scope: true, MayStrict: true}
	if err := m.PreparePod(t.Context(), strict); err != nil {
		t.Fatal(err)
	}
	if f.members[0].Mode != rf.Strict || f.state.Fallback != rf.Strict {
		t.Fatalf("members %+v fallback %v", f.members, f.state.Fallback)
	}
	if err := m.BeforeReplace(t.Context(), b, "s1"); err != nil {
		t.Fatal(err)
	}
}

// A held Audit binding whose policy comes back Strict is classified Off
// (holdCandidate), never Strict: it does not reach the keeps-Audit branch.
// The census keeps the last-good Audit class until the committed withdrawal
// (no refence by the census) and the withdrawal path (ExecHoldModeChange)
// proceeds: PrepareWithdrawal refences the child, Withdrawn commits Off.
func TestExecFenceHeldAuditOffCandidateTakesWithdrawalPath(t *testing.T) {
	m, f, b, child := liveAuditFence(t, 1)
	off := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: sandboxpolicy.Plan{Revision: "off"}, Known: true, Scope: true, MayStrict: true, NoExec: true}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{off}); err != nil {
		t.Fatal(err)
	}
	if len(f.sealed) != 0 || f.members[0].Mode != rf.Audit {
		t.Fatalf("census: refenced %v members %+v", f.sealed, f.members)
	}
	if v := m.bindings[fenceBindingID(b)]; v.desired != rf.Off {
		t.Fatalf("held binding classified %v, want Off", v.desired)
	}
	needed, err := m.PrepareWithdrawal(t.Context(), b)
	if err != nil || !needed || len(f.sealed) != 1 || f.sealed[0] != child {
		t.Fatalf("withdrawal: needed %v err %v refenced %v", needed, err, f.sealed)
	}
	if err := m.Withdrawn(t.Context(), b); err != nil {
		t.Fatal(err)
	}
}
