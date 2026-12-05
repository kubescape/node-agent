package integration

import (
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	"k8s.io/apimachinery/pkg/types"
)

// c5Marked is a ready nriGate with the test pod Strict-marked: the gate,
// its sandbox and classification.
func c5Marked(t *testing.T) (*nriGate, *nriTestBackend, sandboxpolicyClass) {
	t.Helper()
	s, backend := nriTestService(t)
	n := readyNRIGate(t, s, backend)
	c := n.Classify(t.Context(), sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}})
	if !c.Strict {
		t.Fatalf("setup: classification %+v", c)
	}
	sb, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.JoinAndMark(t.Context(), sb, c, soon()); err != nil {
		t.Fatal(err)
	}
	return n, backend, sandboxpolicyClass{sb: sb, c: c}
}

type sandboxpolicyClass struct {
	sb startgate.Sandbox
	c  sandboxpolicy.PodClassification
}

func c5Payload(n *nriGate) (nriPayload, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	p, ok := n.payloads["pod-uid"]
	return p, ok
}

func c5Notes(n *nriGate) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.mayStrict["pod-uid"]) > 0
}

// TestCopilot5UnmarkKeepsANewerMarksPayload (Copilot #1176 4796599256): a
// refresh's unmark completes; before it drops the pod's payload, a
// concurrent create marks the pod at a newer classification and stores its
// payload. The unmark must not drop it: the new mark stays tracked by the
// refresh.
func TestCopilot5UnmarkKeepsANewerMarksPayload(t *testing.T) {
	n, backend, m := c5Marked(t)
	unmarkSeq := sandboxpolicy.Seq{Config: m.c.Seq.Config, Input: m.c.Seq.Input + 1}
	newer := m.c
	newer.Seq = sandboxpolicy.Seq{Config: m.c.Seq.Config, Input: m.c.Seq.Input + 2}
	n.unmarked = func(types.UID) {
		n.unmarked = nil
		if _, err := n.JoinAndMark(t.Context(), m.sb, newer, soon()); err != nil {
			t.Fatal(err)
		}
	}
	if err := n.Unmark(t.Context(), m.sb, unmarkSeq, soon()); err != nil {
		t.Fatal(err)
	}
	if backend.count("UnmarkPod") != 1 || backend.rec("pod-uid") == nil {
		t.Fatalf("setup: unmark then a newer mark: calls %v", backend.calls)
	}
	p, ok := c5Payload(n)
	if !ok || p.seq != newer.Seq {
		t.Fatalf("the newer mark's payload was dropped by the older unmark: payload %+v (present %v)", p, ok)
	}
	if !c5Notes(n) {
		t.Fatal("the newer Strict mark's note was cleared by the older unmark")
	}
}

// TestCopilot5ReleaseKeepsAMarkInFlight (round 3d review LOW 1): a release
// of the pod's last sandbox while a new sandbox's mark is in flight (noted,
// not joined yet) keeps the pod's notes; once no mark is in flight, a
// release drops them.
func TestCopilot5ReleaseKeepsAMarkInFlight(t *testing.T) {
	n, _, m := c5Marked(t)
	n.mu.Lock()
	n.metaLocked("pod-uid").inFlight++
	n.mu.Unlock()
	if _, err := n.ReleaseSandbox(t.Context(), m.sb, soon()); err != nil {
		t.Fatal(err)
	}
	if !c5Notes(n) {
		t.Fatal("a release dropped the notes of a mark in flight")
	}
	n.mu.Lock()
	n.metaLocked("pod-uid").inFlight--
	n.mu.Unlock()
	if _, err := n.ReleaseSandbox(t.Context(), m.sb, soon()); err != nil {
		t.Fatal(err)
	}
	if _, ok := c5Payload(n); ok || c5Notes(n) {
		t.Fatal("a release with no mark in flight kept the pod's metadata")
	}
}

// TestCopilot5PruneKeepsAMarkInFlight (round 3d review LOW 2): prune keeps
// a pruned pod's notes while a mark of it is in flight.
func TestCopilot5PruneKeepsAMarkInFlight(t *testing.T) {
	n, _, m := c5Marked(t)
	n.gate.gone = func(uint64) bool { return true }
	n.gate.prune()
	n.mu.Lock()
	n.metaLocked("pod-uid").inFlight++
	n.mu.Unlock()
	moved := sandboxpolicy.Seq{Config: m.c.Seq.Config, Input: m.c.Seq.Input + 5}
	n.reclassifyUnbound(t.Context(), nil, moved)
	if !c5Notes(n) {
		t.Fatal("prune dropped the notes of a mark in flight")
	}
	n.mu.Lock()
	n.metaLocked("pod-uid").inFlight--
	n.mu.Unlock()
	n.reclassifyUnbound(t.Context(), nil, moved)
	if _, ok := c5Payload(n); ok || c5Notes(n) {
		t.Fatal("prune with no mark in flight kept the pod's metadata")
	}
}

// TestCopilot5UnmarkGenerationSurvivesADrop (rev-a round 5 HIGH, its
// probe): while a refresh's unmark is between its gate write and its
// metadata update, the pod's last sandbox is released (its metadata
// dropped) and a new sandbox is marked. The new mark's generation must not
// come back to the one the unmark captured (ABA), so the unmark keeps the
// new sandbox's payload.
func TestCopilot5UnmarkGenerationSurvivesADrop(t *testing.T) {
	n, backend, m := c5Marked(t)
	unmarkSeq := sandboxpolicy.Seq{Config: m.c.Seq.Config, Input: m.c.Seq.Input + 1}
	newer := m.c
	newer.Seq = sandboxpolicy.Seq{Config: m.c.Seq.Config, Input: m.c.Seq.Input + 2}
	sb2, err := n.Sandbox(nriTestPod("sb2", 42))
	if err != nil {
		t.Fatal(err)
	}
	n.unmarked = func(types.UID) {
		n.unmarked = nil
		if _, err := n.ReleaseSandbox(t.Context(), m.sb, soon()); err != nil {
			t.Fatal(err)
		}
		if _, err := n.JoinAndMark(t.Context(), sb2, newer, soon()); err != nil {
			t.Fatal(err)
		}
	}
	if err := n.Unmark(t.Context(), m.sb, unmarkSeq, soon()); err != nil {
		t.Fatal(err)
	}
	if backend.count("ReleasePod") != 1 || backend.count("MarkPod") != 2 {
		t.Fatalf("setup: unmark, release, new mark: calls %v", backend.calls)
	}
	p, ok := c5Payload(n)
	if !ok || p.sb.ID != "sb2" || p.seq != newer.Seq {
		t.Fatalf("the new sandbox's payload was dropped by the old unmark: payload %+v (present %v); calls %v", p, ok, backend.calls)
	}
}

// TestBatch12ClassificationSeqIsALowerBound (owner batch 12, rev-b): the
// sequence Synchronize captures is in the space of the classifications'
// sequences (configSeq and input epoch), equal to a classification taken
// at once and not after one taken once the input epoch moved.
func TestBatch12ClassificationSeqIsALowerBound(t *testing.T) {
	s, backend := nriTestService(t)
	n := readyNRIGate(t, s, backend)
	req := sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}}
	seq := n.ClassificationSeq(t.Context())
	if c := n.Classify(t.Context(), req); c.Class != sandboxpolicy.PodSelected || c.Seq != seq {
		t.Fatalf("captured %v, classification at once %+v", seq, c)
	}
	s.inputEpoch.Add(1)
	if c := n.Classify(t.Context(), req); c.Seq.Compare(seq) != sandboxpolicy.SeqNewer {
		t.Fatalf("captured %v, a later classification %v is not newer", seq, c.Seq)
	}
	if seq.Config == 0 {
		t.Fatalf("captured %v has no config sequence", seq)
	}
}
