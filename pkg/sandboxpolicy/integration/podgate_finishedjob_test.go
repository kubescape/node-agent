package integration

import (
	"context"
	"testing"
	"time"
)

// A request enqueued once a job with its key has finished (its waiters see
// it done) runs a new job: it never joins the finished one and takes its
// old result (n2-review/s3-flake-unmark-stale.md: a retried unmark was
// dropped). Deterministic: the test holds podMu from before the job returns,
// so the worker cannot take its next turn; the old worker closed done
// without podMu and left the job current.
func TestPodGateFinishedJobIsNotJoined(t *testing.T) {
	g := newPodGate(t.Context(), newFakeGateBackend(), nil)
	ran := 0
	finish := make(chan struct{})
	job := func() *gateJob {
		return &gateJob{key: "k", run: func(context.Context) gateResult {
			ran++
			<-finish
			return gateResult{}
		}}
	}
	g.podMu.Lock()
	first := g.enqueueLocked("pod-uid", job())
	g.podMu.Unlock()
	for started := false; !started; time.Sleep(time.Millisecond) {
		g.podMu.Lock()
		w := g.workers["pod-uid"]
		started = w != nil && w.current == first
		g.podMu.Unlock()
	}
	g.podMu.Lock()
	close(finish) // the job returns while podMu is held
	select {
	case <-first.done:
		// done is visible while podMu is held: the job must not be current.
	case <-time.After(200 * time.Millisecond):
		// The worker waits for podMu before it publishes done.
		g.podMu.Unlock()
		<-first.done
		g.podMu.Lock()
	}
	finish = make(chan struct{})
	close(finish)
	second := g.enqueueLocked("pod-uid", job())
	g.podMu.Unlock()
	if second == first {
		t.Fatal("a request after a finished job joined it and took its old result")
	}
	<-second.done
	g.wait()
	if ran != 2 {
		t.Fatalf("jobs run: %d, want 2", ran)
	}
}
