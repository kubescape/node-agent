//go:build linux

package integration

import (
	"context"
	"errors"
	"reflect"
	"testing"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// retiringFence is startupFenceFake whose fence is retired by the arm itself.
type retiringFence struct{ *startupFenceFake }

func (f retiringFence) Arm() error {
	err := f.startupFenceFake.Arm()
	f.snapshot.Retired = true
	return err
}

// A fence retired during the arm is not armed: ArmAndVerify says so, and
// Close reports AgentStoppingUnconfirmed, never AgentStopping.
func TestExecFenceRetiredDuringArmIsNotArmed(t *testing.T) {
	calls := []string{}
	f := &startupFenceFake{calls: &calls, snapshot: rf.Snapshot{Owner: 17}}
	open := func(context.Context, string) (execFenceStartup, error) { return retiringFence{f}, nil }
	if armed, err := newExecFenceManager(t.Context(), "unused", "unused", "unused", open).ArmAndVerify(); armed || err != nil {
		t.Fatalf("ArmAndVerify() = %v, %v; want not armed", armed, err)
	}

	s, _, writer, _ := fencedStopService(t, rf.Snapshot{Owner: 17}, nil)
	f = &startupFenceFake{calls: &calls, snapshot: rf.Snapshot{Owner: 17}}
	s.execFence = newExecFenceManager(t.Context(), "unused", "unused", "unused", open)
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := stopReasons(writer); !reflect.DeepEqual(got, []string{sandboxpolicy.AgentStoppingUnconfirmedReason}) {
		t.Fatalf("stop reports %v, want unconfirmed", got)
	}
}

// A classification error holds the pod; it is never degraded to an unknown
// classification (which would republish a last-good class or the pod
// fallback as if the census were complete).
func TestExecFencePrepareHoldsClassificationError(t *testing.T) {
	m, k, v := holdTestManager()
	normal := kubeletBinding(normalPodUID, normalPodUID, "app", 11)
	broken := kubeletBinding(exitingPodUID, exitingPodUID, "web", 31)
	plan := fenceTestPlan(api.ModeEnforce)
	plan.Policies[0].Exec.Rules = []api.ExecRule{{Rule: api.Rule{Name: "r", Action: "deny"}, Target: api.ExecTarget{PathTarget: api.PathTarget{PathClass: []string{"unresolved"}}}}}
	held, err := m.Prepare(t.Context(), []sandboxpolicy.ExecFenceCandidate{
		strictCandidate(normal),
		{Binding: broken, Plan: plan, Known: true, Scope: true, MayStrict: true},
	})
	if err != nil || len(held) != 1 || held[broken.PodUID] == nil {
		t.Fatalf("held %v err %v, want the pod with the classification error held", held, err)
	}
	if k.publishes != 1 || k.uids[0] != fenceHash(normalPodUID) {
		t.Fatalf("publishes %d uids %v, want the normal pod only", k.publishes, k.uids)
	}
	if err := m.BeforeReplace(t.Context(), broken, plan.Revision); err == nil {
		t.Fatal("unclassified container may publish")
	}
	if v.closed != v.acquired {
		t.Fatalf("leases closed %d of %d", v.closed, v.acquired)
	}
}

// The handover rechecks the live process identity after the attestation: a
// container whose identity changed is refenced, not handed over.
func TestExecFenceVerifyAndMoveRechecksLease(t *testing.T) {
	m, k, v := holdTestManager()
	b := kubeletBinding(normalPodUID, normalPodUID, "app", 11)
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strictCandidate(b)}); err != nil {
		t.Fatal(err)
	}
	m.SetAttester(fenceTestAttester{generation: 7})
	v.stale = map[string]error{b.ContainerID: errors.New("process identity changed")}
	if err := m.VerifyAndMove(t.Context(), b, "r"); err == nil {
		t.Fatal("handover with a changed identity")
	}
	if len(k.moved) != 0 || len(k.sealed) != 1 {
		t.Fatalf("moved %v sealed %v, want refenced only", k.moved, k.sealed)
	}
}

// A keeps-Strict refusal says whether the fence attests the Strict child
// bound to a native route of this agent's live incarnation. A child refenced
// by a failed Audit to Strict publication (the agent still runs its Audit
// route), bound to a previous incarnation, or under a disarmed fence is not
// bound: nothing serves its exec. Each census here follows an earlier one of
// this process (censused): a Strict child found at the first census is a
// previous agent's (adopted, TestExecFenceAdoptedStrictChild).
func TestExecFenceKeepsStrictReportsWhetherChildIsBound(t *testing.T) {
	for _, tc := range []struct {
		name  string
		child rf.ChildState
		live  uint64
		bound bool
	}{
		{"bound to the live route", rf.ChildState{Mode: rf.Strict, Owner: 1, Generation: 5}, 1, true},
		{"refenced after a failed strengthening", rf.ChildState{Mode: rf.Strict}, 1, false},
		{"bound to a previous incarnation", rf.ChildState{Mode: rf.Strict, Owner: 7, Generation: 5}, 1, false},
		{"disarmed", rf.ChildState{Mode: rf.Strict, Owner: 1, Generation: 5}, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, f, b := testFenceManager()
			f.snapshot.LiveIncarnation = tc.live
			tc.child.ChildRef = rf.ChildRef{ID: 11, Identity: fenceBindingID(b)}
			f.state = rf.PodState{PodRef: rf.PodRef{ID: 10, UIDHash: fenceHash("pod"), Revision: 2}, Fallback: rf.Strict, Children: []rf.ChildState{tc.child}}
			c := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: fenceTestPlan(api.ModeAudit), Known: true, Scope: true}
			m.censused = map[uint64]bool{fenceBindingID(b): true}
			if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{c}); err != nil {
				t.Fatal(err)
			}
			err := m.BeforeReplace(t.Context(), b, "r")
			var refusal *sandboxpolicy.ExecFenceKeepsStrictError
			if !errors.Is(err, errExecFenceKeepsStrict) || !errors.As(err, &refusal) || refusal.Bound != tc.bound {
				t.Fatalf("refusal %#v (%v), want bound %v", refusal, err, tc.bound)
			}
		})
	}
}

// The full failed-strengthening sequence on the fence: a handed-over Audit
// child is refenced and published Strict, the Strict route never hands it
// over, and the policy goes back to Audit: the refusal is not bound.
func TestExecFenceFailedStrengtheningRefusalIsUnbound(t *testing.T) {
	m, f, b := testFenceManager()
	child := rf.ChildRef{ID: 11, Identity: fenceBindingID(b)}
	f.state = rf.PodState{PodRef: rf.PodRef{ID: 10, UIDHash: fenceHash("pod"), Revision: 2}, Fallback: rf.Audit, Children: []rf.ChildState{{ChildRef: child, Mode: rf.Audit, Owner: 1, Generation: 5}}}
	strict := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: fenceTestPlan(api.ModeEnforce), Known: true, Scope: true, MayStrict: true}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{strict}); err != nil {
		t.Fatal(err)
	}
	if len(f.sealed) != 1 || f.members[0].Mode != rf.Strict {
		t.Fatalf("setup: refenced %v members %+v", f.sealed, f.members)
	}
	// The kernel row after RefenceChild and the Strict census; the native
	// Strict publication then fails, so nothing moves the child.
	f.state.Children = []rf.ChildState{{ChildRef: child, Mode: rf.Strict}}
	audit := strict
	audit.Plan, audit.MayStrict = fenceTestPlan(api.ModeAudit), false
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{audit}); err != nil {
		t.Fatal(err)
	}
	err := m.BeforeReplace(t.Context(), b, "r")
	var refusal *sandboxpolicy.ExecFenceKeepsStrictError
	if !errors.As(err, &refusal) || refusal.Bound {
		t.Fatalf("refusal after a failed strengthening: %#v (%v)", refusal, err)
	}
}

// strictReadFake is runtimeFenceFake whose Snapshot or ReadPod alone fails.
// Each failing call still returns the readable values, so ignoring its error
// would find the child bound.
type strictReadFake struct {
	*runtimeFenceFake
	snapshotErr, readErr error
}

func (f strictReadFake) Snapshot() (rf.Snapshot, error) {
	s, err := f.runtimeFenceFake.Snapshot()
	return s, errors.Join(err, f.snapshotErr)
}
func (f strictReadFake) ReadPod(id uint64) (rf.PodState, bool, error) {
	s, found, err := f.runtimeFenceFake.ReadPod(id)
	return s, found, errors.Join(err, f.readErr)
}

// A keeps-Strict refusal is bound only when the fence can read the child and
// sees it bound: a Snapshot or ReadPod error, a pod row that is not found and
// a child missing from the row each report it unbound, even when the row
// would otherwise show it bound to the live route. A read error establishes
// nothing: it is reported unknown (neither bound nor denied), unlike a row
// read as absent or without the child.
func TestExecFenceKeepsStrictUnreadableChildIsUnbound(t *testing.T) {
	for _, tc := range []struct {
		name    string
		arrange func(*ExecFenceManager, *runtimeFenceFake)
		bound   bool
		unknown bool
	}{
		{"readable and bound (control)", func(*ExecFenceManager, *runtimeFenceFake) {}, true, false},
		{"snapshot error", func(m *ExecFenceManager, f *runtimeFenceFake) {
			m.kernel = strictReadFake{runtimeFenceFake: f, snapshotErr: errors.New("snapshot unreadable")}
		}, false, true},
		{"pod read error", func(m *ExecFenceManager, f *runtimeFenceFake) {
			m.kernel = strictReadFake{runtimeFenceFake: f, readErr: errors.New("pod unreadable")}
		}, false, true},
		{"pod row not found", func(_ *ExecFenceManager, f *runtimeFenceFake) { f.state.Revision = 0 }, false, false},
		{"child not in the row", func(_ *ExecFenceManager, f *runtimeFenceFake) { f.state.Children[0].ChildRef.ID = 99 }, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, f, b := testFenceManager()
			child := rf.ChildState{ChildRef: rf.ChildRef{ID: 11, Identity: fenceBindingID(b)}, Mode: rf.Strict, Owner: 1, Generation: 5}
			f.state = rf.PodState{PodRef: rf.PodRef{ID: 10, UIDHash: fenceHash("pod"), Revision: 2}, Fallback: rf.Strict, Children: []rf.ChildState{child}}
			c := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: fenceTestPlan(api.ModeAudit), Known: true, Scope: true}
			if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{c}); err != nil {
				t.Fatal(err)
			}
			tc.arrange(m, f)
			err := m.BeforeReplace(t.Context(), b, "r")
			var refusal *sandboxpolicy.ExecFenceKeepsStrictError
			if !errors.Is(err, errExecFenceKeepsStrict) || !errors.As(err, &refusal) || refusal.Bound != tc.bound || refusal.Unknown != tc.unknown {
				t.Fatalf("refusal %#v (%v), want bound %v unknown %v", refusal, err, tc.bound, tc.unknown)
			}
		})
	}
}
