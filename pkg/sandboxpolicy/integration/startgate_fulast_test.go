package integration

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// slowNodeGet makes the first Node read of client wait for release (the
// fake client ignores ctx, as a slow apiserver call would until its own
// timeout). started is closed when it begins; returned is set just before
// it returns.
type slowNodeGet struct {
	started, release chan struct{}
	returned         atomic.Bool
}

func newSlowNodeGet(client *fake.Clientset) *slowNodeGet {
	g := &slowNodeGet{started: make(chan struct{}), release: make(chan struct{})}
	var once sync.Once
	client.PrependReactor("get", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
		first := false
		once.Do(func() { first = true })
		if !first {
			return false, nil, nil
		}
		close(g.started)
		<-g.release
		g.returned.Store(true)
		return false, nil, nil
	})
	return g
}

// #1263 follow-up 4 (fu31c review LOW-3): watchStartGate returns only after
// a taint removal in flight ended, so none outlives the reporter.
func TestFULastWatchStartGateWaitsForRemoval(t *testing.T) {
	s, client := s7rService(t, "")
	s.options.StartupTaint = testStartupTaint
	slow := newSlowNodeGet(client)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.watchStartGate(ctx, func() startgate.ConnStatus { return startgate.ConnStatus{State: startgate.ConnConnected} })
	}()
	waitStarted(t, slow.started)
	cancel()
	time.AfterFunc(100*time.Millisecond, func() { close(slow.release) })
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("watchStartGate did not return")
	}
	if !slow.returned.Load() {
		t.Fatal("watchStartGate returned while the taint removal was still in flight")
	}
}

// #1263 follow-up 5 (fu31c review LOW-4): Service.Close joins the start
// gate's reporting goroutines (here the gate-off stale taint removal).
func TestFULastCloseJoinsReporting(t *testing.T) {
	s, client := s7rService(t, "")
	s.options.StartupTaint = testStartupTaint
	slow := newSlowNodeGet(client)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	waitStarted(t, slow.started)
	time.AfterFunc(100*time.Millisecond, func() { close(slow.release) })
	closeCtx, closeCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer closeCancel()
	_ = s.Close(closeCtx)
	if !slow.returned.Load() {
		t.Fatal("Close returned while a start gate reporting goroutine was still running")
	}
}

// Follow-up 5: the join is bounded by Close's ctx: a reporting call that
// does not end does not hold shutdown, and the overrun is reported.
func TestFULastCloseJoinBoundedByCtx(t *testing.T) {
	s, client := s7rService(t, "")
	s.options.StartupTaint = testStartupTaint
	var mu sync.Mutex
	var reports []error
	s.options.OnError = func(err error) { mu.Lock(); reports = append(reports, err); mu.Unlock() }
	slow := newSlowNodeGet(client)
	t.Cleanup(func() { close(slow.release) })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	waitStarted(t, slow.started)
	closeCtx, closeCancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer closeCancel()
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		_ = s.Close(closeCtx)
	}()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close waited past its ctx for the reporting goroutines")
	}
	mu.Lock()
	defer mu.Unlock()
	found := false
	for _, err := range reports {
		found = found || strings.Contains(err.Error(), "start gate reporting still running")
	}
	if !found {
		t.Fatalf("overrun not reported: %v", reports)
	}
}
