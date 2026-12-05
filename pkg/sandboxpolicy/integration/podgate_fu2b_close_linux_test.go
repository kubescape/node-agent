//go:build linux

package integration

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// Re-merge review v1 F4: the pod gate under the fence-aware Close. A failed
// arm returns with the backend kept and the gate stopped; a retry whose
// gate.close runs out of ctx (a worker still writing) keeps the backend
// too; the next retry closes the backend only after the worker stopped.
func TestPodGateFenceAwareCloseRetries(t *testing.T) {
	writer := &stopRecordingWriter{}
	s, _, _ := stopTestService(t, writer)
	calls := []string{}
	armErr := errors.New("arm failed")
	f := &startupFenceFake{calls: &calls, snapshot: rf.Snapshot{Owner: 17}, armErr: armErr}
	s.execFence = newExecFenceManager(t.Context(), "unused", "unused", "unused", func(context.Context, string) (execFenceStartup, error) { return f, nil })
	s.uninstallDecided = true
	s.refresh(t.Context()) // the exec policies, for the stop report
	b := newFakeGateBackend()
	s.backend = b
	if err := s.enableStartGate(t.Context(), startGateSyscalls()); err != nil {
		t.Fatal(err)
	}
	g := s.gate.Load()
	// A worker that keeps writing after its context is canceled.
	b.markGate, b.markEntered = make(chan struct{}), make(chan struct{}, 1)
	c := selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce))
	if _, err := g.JoinAndMark(t.Context(), testSandbox("A"), c, time.Now().Add(20*time.Millisecond)); !errors.Is(err, errWorkDeadline) {
		t.Fatal(err)
	}
	<-b.markEntered
	workersDone := false
	b.onClose = func() {
		g.podMu.Lock()
		workersDone = len(g.workers) == 0
		g.podMu.Unlock()
	}

	// 1. The arm fails: nothing closes, the gate is stopped.
	if err := s.Close(t.Context()); !errors.Is(err, armErr) {
		t.Fatalf("Close with a failing arm = %v", err)
	}
	if b.closes != 0 || g.ctx.Err() == nil {
		t.Fatalf("after a failed arm: backend closes %d, gate stopped %v", b.closes, g.ctx.Err() != nil)
	}
	if _, err := g.JoinAndMark(t.Context(), testSandbox("A"), c, soon()); !errors.Is(err, errGateClosed) {
		t.Fatalf("work after a failed arm: %v", err)
	}

	// 2. The arm passes, but the worker still writes when ctx ends.
	f.armErr = nil
	short, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := s.Close(short); err == nil || !strings.Contains(err.Error(), "workers still running") {
		t.Fatalf("Close with a running worker = %v", err)
	}
	if b.closes != 0 {
		t.Fatal("the backend closed while a gate worker was still writing")
	}

	// 3. The worker stops: the retry closes the backend, after it.
	close(b.markGate)
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if b.closes != 1 || !workersDone {
		t.Fatalf("final Close: backend closes %d, workers done at close %v", b.closes, workersDone)
	}
	if got := stopReasons(writer); len(got) != 1 || got[0] != sandboxpolicy.AgentStoppingUnconfirmedReason {
		t.Fatalf("stop reports %v: one, unconfirmed (written at the failed arm)", got)
	}
}
