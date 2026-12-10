package integration

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"
)

// slowNodeGet makes the first Node read through a Service's client wait for
// release, as a slow apiserver call would until its own timeout. It blocks
// outside the fake clientset (whose reactors run under one lock), so other
// calls, such as the label patch, go on meanwhile (CodeRabbit #1269
// r4861236608). started is closed when it begins; returned is set just
// before it returns.
type slowNodeGet struct {
	started, release chan struct{}
	returned         atomic.Bool
	once             sync.Once
	releaseOnce      sync.Once
}

// unblock releases the blocked read; it is safe to call more than once.
func (g *slowNodeGet) unblock() { g.releaseOnce.Do(func() { close(g.release) }) }

type slowNodeClient struct {
	kubernetes.Interface
	g *slowNodeGet
}

type slowCoreV1 struct {
	corev1client.CoreV1Interface
	g *slowNodeGet
}

type slowNodes struct {
	corev1client.NodeInterface
	g *slowNodeGet
}

func (c slowNodeClient) CoreV1() corev1client.CoreV1Interface {
	return slowCoreV1{c.Interface.CoreV1(), c.g}
}

func (c slowCoreV1) Nodes() corev1client.NodeInterface {
	return slowNodes{c.CoreV1Interface.Nodes(), c.g}
}

func (n slowNodes) Get(ctx context.Context, name string, opts metav1.GetOptions) (*corev1.Node, error) {
	first := false
	n.g.once.Do(func() { first = true })
	if first {
		close(n.g.started)
		<-n.g.release
		defer n.g.returned.Store(true)
	}
	return n.NodeInterface.Get(ctx, name, opts)
}

// newSlowNodeGet installs the wrapper on s. The read is also released at
// cleanup, so a failed assertion does not leak the blocked goroutine.
func newSlowNodeGet(t *testing.T, s *Service) *slowNodeGet {
	g := &slowNodeGet{started: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(g.unblock)
	s.options.Kubernetes = slowNodeClient{s.options.Kubernetes, g}
	return g
}

// stillBlocked fails if done is closed within a short wait.
func stillBlocked(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
		t.Fatalf("%s returned while the blocked Node call was still in flight", what)
	case <-time.After(300 * time.Millisecond):
	}
}

// waitDone fails if done is not closed in time.
func waitDone(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not return", what)
	}
}

// #1263 follow-up 4 (fu31c review LOW-3): watchStartGate returns only after
// a taint removal in flight ended, so none outlives the reporter.
func TestFULastWatchStartGateWaitsForRemoval(t *testing.T) {
	s, client := s7rService(t, "")
	s.options.StartupTaint = testStartupTaint
	slow := newSlowNodeGet(t, s)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.watchStartGate(ctx, func() startgate.ConnStatus { return startgate.ConnStatus{State: startgate.ConnConnected} })
	}()
	waitStarted(t, slow.started)
	// The label patch is not held by the blocked read.
	s7rWaitLabel(t, client, StartGateLabelReady, true)
	cancel()
	stillBlocked(t, done, "watchStartGate")
	slow.unblock()
	waitDone(t, done, "watchStartGate")
	if !slow.returned.Load() {
		t.Fatal("watchStartGate returned before the taint removal's read ended")
	}
}

// #1263 follow-up 5 (fu31c review LOW-4): Service.Close joins the start
// gate's reporting goroutines (here the gate-off stale taint removal).
func TestFULastCloseJoinsReporting(t *testing.T) {
	s, _ := s7rService(t, "")
	s.options.StartupTaint = testStartupTaint
	slow := newSlowNodeGet(t, s)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	waitStarted(t, slow.started)
	closeCtx, closeCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer closeCancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.Close(closeCtx)
	}()
	stillBlocked(t, done, "Close")
	slow.unblock()
	waitDone(t, done, "Close")
	if !slow.returned.Load() {
		t.Fatal("Close returned before the reporting goroutine's read ended")
	}
}

// Follow-up 5: the join is bounded by Close's ctx: a reporting call that
// does not end does not hold shutdown, and the overrun is reported.
func TestFULastCloseJoinBoundedByCtx(t *testing.T) {
	s, _ := s7rService(t, "")
	s.options.StartupTaint = testStartupTaint
	var mu sync.Mutex
	var reports []error
	s.options.OnError = func(err error) { mu.Lock(); reports = append(reports, err); mu.Unlock() }
	slow := newSlowNodeGet(t, s)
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
