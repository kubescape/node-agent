package integration

import (
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
)

// TestCopilot7RefreshStrictBindIsHeld (Copilot #1176 4799235745): an
// NRI-marked Audit pod that a refresh binds with a Strict plan
// (BindPodsAt, not through the gate entry) may hold a Strict binding: the
// held answer is Strict from before the write, so a later failed unmark of
// a sectionless classification refuses instead of admitting.
func TestCopilot7RefreshStrictBindIsHeld(t *testing.T) {
	s, backend := nriTestService(t)
	req := sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}}
	strictPlan := func() sandboxpolicy.Plan {
		n := s.newNRIGate(backend, "/proc")
		c := n.Classify(t.Context(), req)
		if !c.Strict {
			t.Fatalf("setup: %+v", c)
		}
		return c.Sections[sandboxpolicy.SectionPrivilege].Plan
	}()
	useAuditPolicy(t, s, backend.fakeGateBackend)
	n := readyNRIGate(t, s, backend)
	s.nriGate = n
	c := n.Classify(t.Context(), req)
	sb, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.JoinAndMark(t.Context(), sb, c, soon()); err != nil {
		t.Fatal(err)
	}
	if strict, known := n.HeldMarkStrict("pod-uid"); strict || !known {
		t.Fatalf("setup: an Audit mark held as strict %v known %v", strict, known)
	}
	seq := sandboxpolicy.Seq{Config: c.Seq.Config, Input: c.Seq.Input + 1}
	s.podSeq = &seq
	bound := []sandboxpolicy.PodBinding{{PodUID: "pod-uid", Namespace: "ns", PodName: "pod", CgroupID: sb.CgroupID, CgroupPath: sb.CgroupPath, Plan: strictPlan}}
	heldAtWrite := false
	backend.onBindAt = func() { heldAtWrite, _ = n.HeldMarkStrict("pod-uid") }
	s.bindGatePodPlans(t.Context(), n.gate, bound, nil, false)
	backend.onBindAt = nil
	if backend.count("BindPodsAt") == 0 {
		t.Fatalf("setup: no bind: %v", backend.calls)
	}
	if !heldAtWrite {
		t.Fatal("the refresh's Strict plan was not held before its BindPodsAt ran")
	}
	if strict, known := n.HeldMarkStrict("pod-uid"); !strict || !known {
		t.Fatalf("after a refresh's Strict bind the held mark is strict %v known %v, want Strict", strict, known)
	}
	// A newer accepted unmark replaces it.
	newer := sandboxpolicy.Seq{Config: c.Seq.Config, Input: c.Seq.Input + 2}
	n.mu.Lock()
	n.clearStrictLocked("pod-uid", nil, newer)
	n.mu.Unlock()
	if strict, _ := n.HeldMarkStrict("pod-uid"); strict {
		t.Fatal("a newer replacement did not clear the refresh's Strict note")
	}
}

// c7Setup is an Audit-policy service with an enabled nriGate, the Strict
// plan the enforce policy would give the test pod, and the Audit
// classification.
func c7Setup(t *testing.T) (*Service, *nriTestBackend, *nriGate, sandboxpolicy.Plan, sandboxpolicy.PodClassification) {
	t.Helper()
	s, backend := nriTestService(t)
	req := sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}}
	strict := s.newNRIGate(backend, "/proc").Classify(t.Context(), req)
	if !strict.Strict {
		t.Fatalf("setup: %+v", strict)
	}
	useAuditPolicy(t, s, backend.fakeGateBackend)
	n := readyNRIGate(t, s, backend)
	s.nriGate = n
	audit := n.Classify(t.Context(), req)
	if audit.Strict {
		t.Fatalf("setup: %+v", audit)
	}
	return s, backend, n, strict.Sections[sandboxpolicy.SectionPrivilege].Plan, audit
}

// TestCopilot7JoinDuringTheBindIsHeldStrict (rev-a round 7 LOW 1): the
// pod is not joined when the refresh notes its batch, joins (Audit mark)
// while the batch's BindPodsAt runs, and the bind writes it Strict. The
// held answer must be Strict.
func TestCopilot7JoinDuringTheBindIsHeldStrict(t *testing.T) {
	s, backend, n, strictPlan, audit := c7Setup(t)
	sb, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	seq := sandboxpolicy.Seq{Config: audit.Seq.Config, Input: audit.Seq.Input + 1}
	s.podSeq = &seq
	backend.onBindAt = func() {
		backend.onBindAt = nil
		if _, err := n.JoinAndMark(t.Context(), sb, audit, soon()); err != nil {
			t.Error(err)
		}
	}
	bound := []sandboxpolicy.PodBinding{{PodUID: "pod-uid", Namespace: "ns", PodName: "pod", CgroupID: sb.CgroupID, CgroupPath: sb.CgroupPath, Plan: strictPlan}}
	s.bindGatePodPlans(t.Context(), n.gate, bound, nil, false)
	if strict, known := n.HeldMarkStrict("pod-uid"); !strict || !known {
		t.Fatalf("a pod that joined during a Strict bind is held strict %v known %v, want Strict", strict, known)
	}
}

// TestCopilot7ReleaseAndRejoinDuringTheBindIsHeldStrict (rev-a round 7
// LOW 2): the pod is tracked when the refresh notes its batch; during the
// batch's BindPodsAt its last sandbox is released (its notes dropped) and
// a new sandbox joins (Audit mark). The bind writes the pod Strict: the
// held answer must be Strict.
func TestCopilot7ReleaseAndRejoinDuringTheBindIsHeldStrict(t *testing.T) {
	s, backend, n, strictPlan, audit := c7Setup(t)
	sb1, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.JoinAndMark(t.Context(), sb1, audit, soon()); err != nil {
		t.Fatal(err)
	}
	sb2 := startgate.Sandbox{UID: sb1.UID, Namespace: sb1.Namespace, Name: sb1.Name, ID: "sb2", CgroupID: sb1.CgroupID, CgroupPath: sb1.CgroupPath}
	seq := sandboxpolicy.Seq{Config: audit.Seq.Config, Input: audit.Seq.Input + 1}
	s.podSeq = &seq
	backend.onBindAt = func() {
		backend.onBindAt = nil
		if _, err := n.ReleaseSandbox(t.Context(), sb1, soon()); err != nil {
			t.Error(err)
		}
		if _, err := n.JoinAndMark(t.Context(), sb2, audit, soon()); err != nil {
			t.Error(err)
		}
	}
	bound := []sandboxpolicy.PodBinding{{PodUID: "pod-uid", Namespace: "ns", PodName: "pod", CgroupID: sb1.CgroupID, CgroupPath: sb1.CgroupPath, Plan: strictPlan}}
	s.bindGatePodPlans(t.Context(), n.gate, bound, nil, false)
	if backend.count("ReleasePod") != 1 {
		t.Fatalf("setup: calls %v", backend.calls)
	}
	if strict, known := n.HeldMarkStrict("pod-uid"); !strict || !known {
		t.Fatalf("a pod released and rejoined during a Strict bind is held strict %v known %v, want Strict", strict, known)
	}
}

// TestCopilot7BatchNotesAreBounded (round 7b): a refresh note of a pod the
// gate does not track is forgotten once a later batch no longer has it; a
// tracked pod's note stays until a newer accepted write replaces it.
func TestCopilot7BatchNotesAreBounded(t *testing.T) {
	_, _, n, strictPlan, audit := c7Setup(t)
	sb, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.JoinAndMark(t.Context(), sb, audit, soon()); err != nil {
		t.Fatal(err)
	}
	seq := sandboxpolicy.Seq{Config: audit.Seq.Config, Input: audit.Seq.Input + 1}
	n.noteRefreshStrict([]sandboxpolicy.PodBinding{{PodUID: "pod-uid", Plan: strictPlan}, {PodUID: "other", Plan: strictPlan}}, seq)
	n.noteRefreshStrict(nil, sandboxpolicy.Seq{Config: seq.Config, Input: seq.Input + 1})
	n.mu.Lock()
	_, other := n.batchStrict["other"]
	_, tracked := n.batchStrict["pod-uid"]
	n.mu.Unlock()
	if other || !tracked {
		t.Fatalf("after a batch without them: untracked note kept %v, tracked note kept %v", other, tracked)
	}
}

// c7cStrictBoundThenMissed binds the (not yet joined) test pod with a
// Strict plan in one refresh, then runs a refresh whose batch misses it
// (an informer miss): the backend keeps the binding (gate.sent).
func c7cStrictBoundThenMissed(t *testing.T, s *Service, n *nriGate, strictPlan sandboxpolicy.Plan, audit sandboxpolicy.PodClassification, sb startgate.Sandbox) {
	t.Helper()
	seq := sandboxpolicy.Seq{Config: audit.Seq.Config, Input: audit.Seq.Input + 1}
	s.podSeq = &seq
	bound := []sandboxpolicy.PodBinding{{PodUID: "pod-uid", Namespace: "ns", PodName: "pod", CgroupID: sb.CgroupID, CgroupPath: sb.CgroupPath, Plan: strictPlan}}
	s.bindGatePodPlans(t.Context(), n.gate, bound, nil, false)
	missed := sandboxpolicy.Seq{Config: seq.Config, Input: seq.Input + 1}
	s.podSeq = &missed
	s.bindGatePodPlans(t.Context(), n.gate, nil, nil, false)
	n.gate.podMu.Lock()
	sent := len(n.gate.sent["pod-uid"])
	n.gate.podMu.Unlock()
	if sent == 0 {
		t.Fatal("setup: the backend binding is not retained (gate.sent)")
	}
}

// TestCopilot7cMissedPodKeepsItsStrictNote (rev-a round 7b residual LOW):
// a refresh that misses an untracked pod (an informer miss) whose Strict
// binding the backend keeps (gate.sent) keeps its refresh note; when the
// pod joins later with an Audit mark, the held answer is Strict.
func TestCopilot7cMissedPodKeepsItsStrictNote(t *testing.T) {
	s, _, n, strictPlan, audit := c7Setup(t)
	sb, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	c7cStrictBoundThenMissed(t, s, n, strictPlan, audit, sb)
	if _, err := n.JoinAndMark(t.Context(), sb, audit, soon()); err != nil {
		t.Fatal(err)
	}
	if strict, known := n.HeldMarkStrict("pod-uid"); !strict || !known {
		t.Fatalf("a pod missed by one refresh while its Strict binding stayed is held strict %v known %v, want Strict", strict, known)
	}
	// Nothing retained and out of the batch: forgotten.
	n.mu.Lock()
	n.batchStrict["gone"] = map[string][]sandboxpolicy.Seq{sandboxpolicy.SectionPrivilege: {audit.Seq}}
	n.mu.Unlock()
	n.noteRefreshStrict(nil, sandboxpolicy.Seq{Config: audit.Seq.Config, Input: audit.Seq.Input + 9})
	n.mu.Lock()
	_, kept := n.batchStrict["gone"]
	n.mu.Unlock()
	if kept {
		t.Fatal("a note of a pod with no retained binding and no gate entry was kept")
	}
}
