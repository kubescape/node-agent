package integration

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"
)

// slowNodePatch makes the first Node patch through a Service's client wait
// for release, outside the fake clientset's lock, as slowNodeGet does for a
// read: the node label is written by a patch alone. started is closed when
// it begins, after ctx holds the patch's context (it ends when the Service's
// run context is cancelled); returned is set just before it returns.
type slowNodePatch struct {
	started, release chan struct{}
	ctx              context.Context
	returned         atomic.Bool
	once             sync.Once
	releaseOnce      sync.Once
}

// unblock releases the blocked patch; it is safe to call more than once.
func (g *slowNodePatch) unblock() { g.releaseOnce.Do(func() { close(g.release) }) }

type slowPatchClient struct {
	kubernetes.Interface
	g *slowNodePatch
}

type slowPatchCoreV1 struct {
	corev1client.CoreV1Interface
	g *slowNodePatch
}

type slowPatchNodes struct {
	corev1client.NodeInterface
	g *slowNodePatch
}

func (c slowPatchClient) CoreV1() corev1client.CoreV1Interface {
	return slowPatchCoreV1{c.Interface.CoreV1(), c.g}
}

func (c slowPatchCoreV1) Nodes() corev1client.NodeInterface {
	return slowPatchNodes{c.CoreV1Interface.Nodes(), c.g}
}

func (n slowPatchNodes) Patch(ctx context.Context, name string, pt types.PatchType, data []byte, opts metav1.PatchOptions, subresources ...string) (*corev1.Node, error) {
	first := false
	n.g.once.Do(func() { first = true })
	if first {
		n.g.ctx = ctx
		close(n.g.started)
		<-n.g.release
		defer n.g.returned.Store(true)
	}
	return n.NodeInterface.Patch(ctx, name, pt, data, opts, subresources...)
}

// newSlowNodePatch installs the wrapper on s. The patch is also released at
// cleanup, so a failed assertion does not leak the blocked goroutine.
func newSlowNodePatch(t *testing.T, s *Service) *slowNodePatch {
	g := &slowNodePatch{started: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(g.unblock)
	s.options.Kubernetes = slowPatchClient{s.options.Kubernetes, g}
	return g
}

// #1269 follow-up 2: Service.Close joins the two reporting goroutines that
// TestFULastCloseJoinsReporting does not cover (it covers the gate-off
// stale taint removal): the gate-on reporter (watchStartGate, whose first
// tick patches the label) and the gate-off stale label removal. Each blocks
// in its first node patch; Close must wait for it.
func TestReportJoinCloseWaitsForLabelGoroutines(t *testing.T) {
	cases := []struct {
		name  string
		label string         // the node's StartGateNodeLabel when node-agent starts
		setup func(*Service) // makes the case's goroutine the one Start runs
	}{
		{
			name: "gate-on watchStartGate",
			setup: func(s *Service) {
				// The gate meant to be on but failed to enable: startGateConn is
				// ok (Unavailable), so Start runs the reporter, not the stale
				// removals.
				_ = s.recordStartGateEnable(errors.New("enable failed"))
			},
		},
		{
			name:  "gate-off removeStaleStartGateLabel",
			label: StartGateLabelReady,
			setup: func(*Service) {},
		},
	}
	for _, tc := range cases {
		// released: the patch is released while Close waits, and Close
		// returns only after it ended. deadline: the patch is never
		// released, and Close reports the overrun at its ctx deadline, which
		// it does only if the goroutine is in reportWG. The second does not
		// depend on how long the rest of Close takes.
		for _, released := range []bool{true, false} {
			mode := "deadline"
			if released {
				mode = "released"
			}
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				s, _ := s7rService(t, tc.label)
				tc.setup(s)
				var mu sync.Mutex
				var reports []error
				s.options.OnError = func(err error) { mu.Lock(); reports = append(reports, err); mu.Unlock() }
				slow := newSlowNodePatch(t, s)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if err := s.Start(ctx); err != nil {
					t.Fatal(err)
				}
				waitStarted(t, slow.started)
				bound := 10 * time.Second
				if !released {
					bound = 2 * time.Second
				}
				closeCtx, closeCancel := context.WithTimeout(context.Background(), bound)
				defer closeCancel()
				done := make(chan struct{})
				var patchEndedAtReturn bool // written before done is closed
				go func() {
					defer close(done)
					_ = s.Close(closeCtx)
					patchEndedAtReturn = slow.returned.Load()
				}()
				// Close's own milestone: it cancels the run context, which
				// ends the blocked patch's context. Only then is Close known
				// to be running, so what follows checks the join, not the
				// scheduler (CodeRabbit #1270 r4871329568).
				select {
				case <-slow.ctx.Done():
					if !errors.Is(slow.ctx.Err(), context.Canceled) {
						t.Fatalf("the patch's context ended by %v, not by Close", slow.ctx.Err())
					}
				case <-time.After(10 * time.Second):
					t.Fatal("Close did not cancel the run context")
				}
				if released {
					stillBlocked(t, done, "Close")
					slow.unblock()
					waitDone(t, done, "Close")
					if !patchEndedAtReturn {
						t.Fatal("Close returned before the reporting goroutine's patch ended")
					}
					return
				}
				waitDone(t, done, "Close")
				if patchEndedAtReturn {
					t.Fatal("the patch ended before Close returned, but it was never released")
				}
				mu.Lock()
				defer mu.Unlock()
				found := false
				for _, err := range reports {
					found = found || strings.Contains(err.Error(), "start gate reporting still running")
				}
				if !found {
					t.Fatalf("Close returned without waiting for the reporting goroutine (no overrun report): %v", reports)
				}
			})
		}
	}
}
