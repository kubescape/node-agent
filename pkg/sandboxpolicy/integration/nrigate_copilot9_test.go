package integration

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"k8s.io/apimachinery/pkg/types"
)

// c9PendingUnmarkBackend models the node owner while its instance is not
// ready (S2 after Copilot #1176 4801294391): every UnmarkPod, the first
// and each same-sequence retry, answers the pending error and removes
// nothing, until ready is set. retryNil models the old S2 answer (nil on a
// same-sequence retry while pending) to show what the guard catches.
type c9PendingUnmarkBackend struct {
	*nriTestBackend
	ready    atomic.Bool
	retryNil bool
	tries    atomic.Int32
	// completed models the refresh's BindPodsAt finishing the pending
	// removal once ready (rev-b, round 9b): the record is gone and a retry
	// at its sequence is done (S2 answers nil).
	completed atomic.Bool
}

func (b *c9PendingUnmarkBackend) UnmarkPod(ctx context.Context, uid types.UID, cgroup uint64, seq sandboxpolicy.Seq) error {
	n := b.tries.Add(1)
	if b.completed.Load() {
		return nil
	}
	if !b.ready.Load() {
		if b.retryNil && n > 1 {
			return nil
		}
		return fmt.Errorf("privilege pod unmark pending: %w", errors.New("instance not ready"))
	}
	return b.nriTestBackend.UnmarkPod(ctx, uid, cgroup, seq)
}

// c9MarkedThenUnselected is a Strict NRI-marked test pod whose policy was
// then deleted, over a backend whose unmark stays pending.
func c9MarkedThenUnselected(t *testing.T, retryNil bool) (*Service, *c9PendingUnmarkBackend, *nriGate) {
	t.Helper()
	s, inner := nriTestService(t)
	backend := &c9PendingUnmarkBackend{nriTestBackend: inner, retryNil: retryNil}
	s.backend = backend
	n := readyNRIGate(t, s, inner)
	c := n.Classify(t.Context(), sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}})
	sb, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.JoinAndMark(t.Context(), sb, c, soon()); err != nil {
		t.Fatal(err)
	}
	useNoPolicy(t, s, inner.fakeGateBackend)
	s.inputEpoch.Add(1)
	return s, backend, n
}

// TestCopilot9PendingUnmarkRetryKeepsTheMark (Copilot #1176 4801294391):
// two unmarks at one sequence while the backend's removal is pending (not
// ready) both fail, and the gate keeps holding the mark and its payload:
// nothing reads the pending removal as done. Once ready, the unmark
// removes it.
func TestCopilot9PendingUnmarkRetryKeepsTheMark(t *testing.T) {
	s, backend, n := c9MarkedThenUnselected(t, false)
	c := n.Classify(t.Context(), sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}})
	if c.Class != sandboxpolicy.PodUnselected {
		t.Fatalf("setup: %+v", c)
	}
	sb, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	for try := range 2 {
		if err := n.Unmark(t.Context(), sb, c.Seq, soon()); err == nil {
			t.Fatalf("unmark %d while the removal is pending returned nil", try+1)
		}
		if !n.HoldsMark("pod-uid") {
			t.Fatalf("after unmark %d the gate no longer holds the pending removal's mark", try+1)
		}
		if _, ok := c5Payload(n); !ok {
			t.Fatalf("after unmark %d the payload was dropped", try+1)
		}
	}
	backend.ready.Store(true)
	if err := n.Unmark(t.Context(), sb, c.Seq, soon()); err != nil {
		t.Fatal(err)
	}
	if n.HoldsMark("pod-uid") || backend.rec("pod-uid") != nil {
		t.Fatalf("the ready unmark did not remove the mark: calls %v", backend.calls)
	}
	_ = s
}
