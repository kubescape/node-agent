package startgate

import (
	"context"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// cr2Gate classifies every request as class, guarded for a handler and a
// Synchronize that run concurrently.
type cr2Gate struct {
	classifyByID
	mu    sync.Mutex
	class sandboxpolicy.PodClassification
}

func (g *cr2Gate) Classify(_ context.Context, _ sandboxpolicy.ClassifyRequest) sandboxpolicy.PodClassification {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.class
}

func (g *cr2Gate) set(c sandboxpolicy.PodClassification) {
	g.mu.Lock()
	g.class = c
	g.mu.Unlock()
}

// cr2WaitLocked waits until a goroutine whose stack has every one of in,
// and none of out, waits on a mutex.
func cr2WaitLocked(t *testing.T, in []string, out ...string) {
	t.Helper()
	buf := make([]byte, 1<<20)
	for range 2000 {
		n := runtime.Stack(buf, true)
	next:
		for _, g := range strings.Split(string(buf[:n]), "\n\n") {
			if !strings.Contains(g, "sync.(*Mutex).Lock") {
				continue
			}
			for _, s := range in {
				if !strings.Contains(g, s) {
					continue next
				}
			}
			for _, s := range out {
				if strings.Contains(g, s) {
					continue next
				}
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("no goroutine with %v (and none of %v) waits on a mutex", in, out)
}

// FU-UG CR2 (CodeRabbit #1270 4869691611): a StartContainer of connection
// 5 that admitted the container in time, and is then held off statusMu
// (here: by the test; on a node: by the reconnect's Synchronize) until
// connection 5 is lost and connection 6's Synchronize runs, did not reach
// the runtime and decided nothing. Its decision is judged under statusMu,
// so it neither records the start nor clears the UngatedStart that the
// newer Synchronize lists, whichever of the two takes statusMu first.
func TestFUUGCR2LateDecisionAfterTheConnectionWasLost(t *testing.T) {
	g := &cr2Gate{classifyByID: classifyByID{fakeGate: fakeGate{marks: [][]sandboxpolicy.PodSectionResult{ok()}, confs: conf(sandboxpolicy.PodSectionConfirmed, true)}}, class: exempt}
	var reports []string
	p := fuN41Plugin(t, g, &reports)
	app := ugContainer("sb1", "app", time.Now().Add(time.Minute))
	app.State = api.ContainerState_CONTAINER_RUNNING

	// The exempt start admits without taking statusMu: held, the handler
	// waits for it only to publish its decision.
	p.statusMu.Lock()
	started := make(chan error, 1)
	go func() { started <- p.StartContainer(t.Context(), testPod("sb1"), app) }()
	cr2WaitLocked(t, []string{"(*Plugin).decide"}, "(*Plugin).admitContainer")

	// connLost raises lost, then waits for statusMu to void connection
	// 5's late decisions (CR4): it runs alongside, held off as well.
	lost := make(chan struct{})
	go func() { p.connLost(5); close(lost) }()
	cr2WaitLocked(t, []string{"(*Plugin).connLost"})
	p.epoch.Store(6)
	g.set(sel(true))
	synced := make(chan error, 1)
	go func() {
		_, err := p.Synchronize(t.Context(), []*api.PodSandbox{testPod("sb1")}, []*api.Container{app})
		synced <- err
	}()
	cr2WaitLocked(t, []string{"(*Plugin).Synchronize"})
	p.statusMu.Unlock()
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	if err := <-synced; err != nil {
		t.Fatal(err)
	}
	<-lost
	if st, ok := ugStatus(t, p); !ok || st.State != StateUngatedStart {
		t.Fatalf("status = %+v (listed %v), want UngatedStart", st, ok)
	}
	// A later Synchronize lists it as well: the late start recorded nothing.
	p.connLost(6)
	p.epoch.Store(7)
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{testPod("sb1")}, []*api.Container{app}); err != nil {
		t.Fatal(err)
	}
	if st, ok := ugStatus(t, p); !ok || st.State != StateUngatedStart {
		t.Fatalf("status after the next Synchronize = %+v (listed %v), want UngatedStart", st, ok)
	}
}
