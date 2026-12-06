package integration

import (
	"context"
	"errors"
	"strings"
	"testing"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// TestS8bPreparePodCommitsOneChildWithoutReset: PreparePod publishes the
// candidate's pod census (only that child listed: PublishCensus retains the
// others), classifies it for its publication and handover, and keeps every
// other pod's classification (no full reset).
func TestS8bPreparePodCommitsOneChildWithoutReset(t *testing.T) {
	m, f, other := testFenceManager()
	m.open = func(b sandboxpolicy.Binding) (*FenceCgroups, error) {
		return &FenceCgroups{PodID: b.CgroupID - 1, ContainerID: b.CgroupID}, nil
	}
	m.kernel = &emptyRowsFence{runtimeFenceFake: f}
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{{Binding: other, Plan: fenceTestPlan(api.ModeEnforce), Known: true, Scope: true, MayStrict: true}}); err != nil {
		t.Fatal(err)
	}
	starting := other
	starting.PodUID, starting.ContainerID, starting.CgroupID = "new-pod", "starting", 31
	c := sandboxpolicy.ExecFenceCandidate{Binding: starting, Plan: fenceTestPlan(api.ModeEnforce), Known: true, Scope: true, MayStrict: true}
	publishes := f.publishes
	if err := m.PreparePod(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if f.publishes != publishes+1 || len(f.members) != 1 || f.members[0].Mode != rf.Strict || f.state.Fallback != rf.Strict {
		t.Fatalf("census: publishes %d, members %+v, fallback %v", f.publishes-publishes, f.members, f.state.Fallback)
	}
	for _, b := range []sandboxpolicy.Binding{starting, other} {
		if err := m.BeforeReplace(t.Context(), b, "r"); err != nil {
			t.Fatalf("%s: %v", b.ContainerID, err)
		}
	}
	m.SetAttester(fenceTestAttester{generation: 7})
	if err := m.VerifyAndMove(t.Context(), starting, "r"); err != nil || len(f.moved) != 1 || f.moved[0].ID != 31 {
		t.Fatalf("handover %v, moved %v", err, f.moved)
	}
	// The next full Prepare (the registry feeds the census) classifies it
	// again with the rest.
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{{Binding: other, Plan: fenceTestPlan(api.ModeEnforce), Known: true, Scope: true, MayStrict: true}, c}); err != nil {
		t.Fatal(err)
	}
	if err := m.BeforeReplace(t.Context(), starting, "r"); err != nil {
		t.Fatal(err)
	}
}

// TestS8bPreparePodNotSelectedIsOff: a container no exec policy selects, in
// a pod with exec scope, is listed Off (its exec is not under the pod's
// Strict fallback); nothing is handed over.
func TestS8bPreparePodNotSelectedIsOff(t *testing.T) {
	m, f, b := testFenceManager()
	c := sandboxpolicy.ExecFenceCandidate{Binding: b, Known: true, Scope: true, MayStrict: true}
	if err := m.PreparePod(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if len(f.members) != 1 || f.members[0].Mode != rf.Off || f.state.Fallback != rf.Strict {
		t.Fatalf("members %+v, fallback %v", f.members, f.state.Fallback)
	}
}

// TestS8bPreparePodFaults: a refused fence, an unknown candidate, an
// unopenable cgroup or a failed publication prepares nothing; the
// candidate's earlier classification is dropped, so its publication is
// refused (fail-closed).
func TestS8bPreparePodFaults(t *testing.T) {
	strict := func(b sandboxpolicy.Binding) sandboxpolicy.ExecFenceCandidate {
		return sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: fenceTestPlan(api.ModeEnforce), Known: true, Scope: true, MayStrict: true}
	}
	cases := map[string]func(*ExecFenceManager, *runtimeFenceFake, *sandboxpolicy.ExecFenceCandidate){
		"refused": func(m *ExecFenceManager, _ *runtimeFenceFake, _ *sandboxpolicy.ExecFenceCandidate) {
			m.refusal = errors.New("not adopted")
		},
		"unknown": func(_ *ExecFenceManager, _ *runtimeFenceFake, c *sandboxpolicy.ExecFenceCandidate) { c.Known = false },
		"open": func(m *ExecFenceManager, _ *runtimeFenceFake, _ *sandboxpolicy.ExecFenceCandidate) {
			m.open = func(sandboxpolicy.Binding) (*FenceCgroups, error) { return nil, errors.New("cgroup gone") }
		},
		"publish": func(_ *ExecFenceManager, f *runtimeFenceFake, _ *sandboxpolicy.ExecFenceCandidate) {
			f.err = errors.New("stale")
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			m, f, b := testFenceManager()
			c := strict(b)
			// An earlier census classified it.
			if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{c}); err != nil {
				t.Fatal(err)
			}
			mutate(m, f, &c)
			if err := m.PreparePod(t.Context(), c); err == nil {
				t.Fatal("PreparePod succeeded")
			}
			if name == "refused" {
				return // the refusal refuses every publication anyway
			}
			f.err = nil
			if err := m.BeforeReplace(t.Context(), b, "r"); err == nil {
				t.Fatal("a failed PreparePod left a publishable classification")
			}
		})
	}
}

// TestS8bPreparePodMixedPodFallback (rev-a MEDIUM and LOW-1): one pod, its
// containers prepared one at a time: an Audit child first, then a Strict
// child, then an unselected one. The candidates carry the pod-level proof
// (MayStrict: an enforce exec policy selects the pod), so the first,
// Audit-only, census already publishes the Strict fallback, and it stays
// Strict. Each child keeps its own verdict: Audit, Strict, Off; the two
// selected ones hand over, the Off one has nothing to hand over. Only a pod
// whose candidates prove no Strict child (MayStrict false) gets Audit.
func TestS8bPreparePodMixedPodFallback(t *testing.T) {
	m, f, app := testFenceManager()
	m.SetAttester(fenceTestAttester{generation: 9})
	sidecar, initC := app, app
	sidecar.ContainerID, sidecar.CgroupID, sidecar.ContainerName = "sidecar", 12, "sidecar"
	initC.ContainerID, initC.CgroupID, initC.ContainerName = "init", 13, "init"
	steps := []struct {
		b    sandboxpolicy.Binding
		plan sandboxpolicy.Plan
		mode rf.Mode
	}{
		{app, fenceTestPlan(api.ModeAudit), rf.Audit},
		{sidecar, fenceTestPlan(api.ModeEnforce), rf.Strict},
		{initC, sandboxpolicy.Plan{}, rf.Off},
	}
	for _, s := range steps {
		c := sandboxpolicy.ExecFenceCandidate{Binding: s.b, Plan: s.plan, Known: true, Scope: true, MayStrict: true}
		if err := m.PreparePod(t.Context(), c); err != nil {
			t.Fatalf("%s: %v", s.b.ContainerID, err)
		}
		if f.state.Fallback != rf.Strict || len(f.members) != 1 || f.members[0].Mode != s.mode || f.members[0].Identity != fenceBindingID(s.b) {
			t.Fatalf("%s: fallback %v, members %+v; want Strict fallback and a %v child", s.b.ContainerID, f.state.Fallback, f.members, s.mode)
		}
	}
	for _, s := range steps[:2] {
		if err := m.BeforeReplace(t.Context(), s.b, "r"); err != nil {
			t.Fatalf("%s: %v", s.b.ContainerID, err)
		}
		if err := m.VerifyAndMove(t.Context(), s.b, "r"); err != nil {
			t.Fatalf("%s: %v", s.b.ContainerID, err)
		}
	}
	if len(f.moved) != 2 || f.moved[0].ID != 11 || f.moved[1].ID != 12 {
		t.Fatalf("handovers %v", f.moved)
	}
	if err := m.VerifyAndMove(t.Context(), initC, ""); err == nil || len(f.moved) != 2 {
		t.Fatalf("the Off child was handed over: %v %v", err, f.moved)
	}

	// An all-Audit pod: the pod-level proof holds, so the fallback is Audit.
	m, f, app = testFenceManager()
	if err := m.PreparePod(t.Context(), sandboxpolicy.ExecFenceCandidate{Binding: app, Plan: fenceTestPlan(api.ModeAudit), Known: true, Scope: true}); err != nil {
		t.Fatal(err)
	}
	if f.state.Fallback != rf.Audit || f.members[0].Mode != rf.Audit {
		t.Fatalf("all-Audit pod: fallback %v, members %+v", f.state.Fallback, f.members)
	}
	// A pod row already Strict never weakens, even with an Audit-only proof.
	f.state.Fallback = rf.Strict
	if err := m.PreparePod(t.Context(), sandboxpolicy.ExecFenceCandidate{Binding: sidecar, Plan: fenceTestPlan(api.ModeAudit), Known: true, Scope: true}); err != nil {
		t.Fatal(err)
	}
	if f.state.Fallback != rf.Strict {
		t.Fatalf("a Strict pod row was weakened to %v", f.state.Fallback)
	}
}

// TestS8bUnboundAuditChildListedUnderStrictFallback (LOW-P1): an Audit
// child of a pod whose fallback is Strict (an Audit policy with
// ContainerProfile sources makes the pod possibly-Strict, MayStrict) is
// listed in the census as itself, Audit, by the row the start gate writes
// for it when it is admitted without its bind; it is not left to the Strict
// fallback. The row hands nothing over and publishes no route.
func TestS8bUnboundAuditChildListedUnderStrictFallback(t *testing.T) {
	m, f, sibling := testFenceManager()
	app := sibling
	app.ContainerID, app.CgroupID, app.ContainerName = "app", 12, "app"
	if err := m.PreparePod(t.Context(), sandboxpolicy.ExecFenceCandidate{Binding: sibling, Plan: fenceTestPlan(api.ModeAudit), Known: true, Scope: true, MayStrict: true}); err != nil {
		t.Fatal(err)
	}
	if f.state.Fallback != rf.Strict {
		t.Fatalf("the sibling's census fallback %v, want Strict", f.state.Fallback)
	}
	if err := m.PreparePod(t.Context(), sandboxpolicy.ExecFenceCandidate{Binding: app, Plan: fenceTestPlan(api.ModeAudit), Known: true, Scope: true, MayStrict: true}); err != nil {
		t.Fatal(err)
	}
	if len(f.members) != 1 || f.members[0].Identity != fenceBindingID(app) || f.members[0].Mode != rf.Audit || f.state.Fallback != rf.Strict {
		t.Fatalf("members %+v, fallback %v: want the unbound child listed Audit under the Strict fallback", f.members, f.state.Fallback)
	}
	if len(f.moved) != 0 {
		t.Fatalf("handed over %v", f.moved)
	}
}

// closeFailLease is a lease whose Close fails.
type closeFailLease struct{ fenceTestLease }

func (closeFailLease) Close() error { return errors.New("lease close failed") }

type closeFailValidator struct{}

func (closeFailValidator) Acquire(context.Context, sandboxpolicy.Binding) (igbackend.Lease, error) {
	return closeFailLease{}, nil
}

// TestS8bPreparePodCloseFailureRevokesPublication (CodeRabbit #1237
// 4818455216): when the census committed but releasing the lease fails,
// PreparePod's error leaves no publication authority: BeforeReplace refuses
// the candidate. The committed row stays (the child is listed as itself).
func TestS8bPreparePodCloseFailureRevokesPublication(t *testing.T) {
	m, f, b := testFenceManager()
	m.validator = closeFailValidator{}
	c := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: fenceTestPlan(api.ModeEnforce), Known: true, Scope: true, MayStrict: true}
	if err := m.PreparePod(t.Context(), c); err == nil || !strings.Contains(err.Error(), "lease close failed") {
		t.Fatalf("PreparePod = %v", err)
	}
	if f.publishes != 1 || len(f.members) != 1 || f.members[0].Identity != fenceBindingID(b) || f.members[0].Mode != rf.Strict {
		t.Fatalf("the committed row: publishes %d, members %+v", f.publishes, f.members)
	}
	if err := m.BeforeReplace(t.Context(), b, "r"); err == nil {
		t.Fatal("a failed PreparePod left the candidate publishable")
	}
}

// TestS8bClassifiedEvidence (CodeRabbit #1237 4818645947): Classified, the
// evidence PrepareStartingUnbound skips its census write on, holds only for
// a committed classification of the exact identity in the current census:
// after a PreparePod or a full Prepare that committed the pod; not after a
// held Prepare, a failed PreparePod, for another identity, or with a
// refused fence.
func TestS8bClassifiedEvidence(t *testing.T) {
	m, f, b := testFenceManager()
	c := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: fenceTestPlan(api.ModeAudit), Known: true, Scope: true, MayStrict: true}
	if m.Classified(t.Context(), b) {
		t.Fatal("classified before any census")
	}
	if err := m.PreparePod(t.Context(), c); err != nil || !m.Classified(t.Context(), b) {
		t.Fatalf("after PreparePod: %v, classified %v", err, m.Classified(t.Context(), b))
	}
	other := b
	other.PID++
	if m.Classified(t.Context(), other) {
		t.Fatal("another identity counts as classified")
	}
	// A full Prepare whose pod is held drops the classification.
	m.validator = failingValidator{}
	if held, err := m.Prepare(t.Context(), []sandboxpolicy.ExecFenceCandidate{c}); err != nil || held[b.PodUID] == nil || m.Classified(t.Context(), b) {
		t.Fatalf("held census: held %v, %v, classified %v", held, err, m.Classified(t.Context(), b))
	}
	// A failed PreparePod leaves none.
	m.validator = fenceTestValidator{}
	f.err = errors.New("publish failed")
	if err := m.PreparePod(t.Context(), c); err == nil || m.Classified(t.Context(), b) {
		t.Fatalf("failed PreparePod: %v, classified %v", err, m.Classified(t.Context(), b))
	}
	f.err = nil
	if err := prepareAll(t.Context(), m, []sandboxpolicy.ExecFenceCandidate{c}); err != nil || !m.Classified(t.Context(), b) {
		t.Fatalf("committed Prepare: %v, classified %v", err, m.Classified(t.Context(), b))
	}
	m.refusal = errors.New("not adopted")
	if m.Classified(t.Context(), b) {
		t.Fatal("classified under a refused fence")
	}
}

type failingValidator struct{}

func (failingValidator) Acquire(context.Context, sandboxpolicy.Binding) (igbackend.Lease, error) {
	return nil, errors.New("container not acquired")
}

// TestS8bUnboundRowNeverWeakensStrict (CodeRabbit #1237 4818645947): the
// unbound container's Audit row, written late over a child the fence
// already holds Strict, keeps the child Strict.
func TestS8bUnboundRowNeverWeakensStrict(t *testing.T) {
	m, f, b := testFenceManager()
	f.state = rf.PodState{PodRef: rf.PodRef{ID: 10, UIDHash: fenceHash("pod"), Revision: 2}, Fallback: rf.Strict, Children: []rf.ChildState{{ChildRef: rf.ChildRef{ID: b.CgroupID, Identity: fenceBindingID(b)}, Mode: rf.Strict}}}
	if err := m.PreparePod(t.Context(), sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: fenceTestPlan(api.ModeAudit), Known: true, Scope: true, MayStrict: true}); err != nil {
		t.Fatal(err)
	}
	if len(f.members) != 1 || f.members[0].Mode != rf.Strict || f.state.Fallback != rf.Strict {
		t.Fatalf("members %+v, fallback %v: a late Audit row weakened a Strict child", f.members, f.state.Fallback)
	}
}
