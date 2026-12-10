package startgate

import (
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"
	"github.com/containerd/nri/pkg/stub"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// ugSettle ages every recorded decision past ReturnMargin: the reply went
// out well before the connection ended (a test that decides and then
// loses the connection at once means a decision that reached the runtime).
func ugSettle(p *Plugin) {
	p.statusMu.Lock()
	defer p.statusMu.Unlock()
	for id, seen := range p.seen {
		seen.at = seen.at.Add(-ReturnMargin)
		p.seen[id] = seen
	}
}

// FU-UG CR4 (abfa2c8 LOW on #1270): the runtime closes the plugin for one
// request's overrun, and a reply to another request still in flight is
// dropped; the stub sees the close only after. A decision of the lost
// connection recorded within ReturnMargin before connLost is voided, so
// the reconnect's Synchronize lists the pod UngatedStart. One recorded
// earlier, or on another connection, stands.
func TestFUUGCR4DecisionInFlightAtTheLossIsVoided(t *testing.T) {
	for _, tc := range []struct {
		name    string
		settled bool   // recorded more than ReturnMargin before the loss
		lost    uint64 // the connection that is lost
		want    bool
	}{
		{name: "recorded just before its connection's loss", lost: 5, want: true},
		{name: "recorded ReturnMargin before its connection's loss", settled: true, lost: 5},
		{name: "another connection's loss", lost: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := ugPlugin(t, map[string]sandboxpolicy.PodClassification{"sb1": sel(true)})
			app := ugContainer("sb1", "app", time.Now().Add(time.Minute))
			if _, _, err := p.CreateContainer(t.Context(), testPod("sb1"), app); err != nil {
				t.Fatal(err)
			}
			if err := p.StartContainer(t.Context(), testPod("sb1"), app); err != nil {
				t.Fatal(err)
			}
			if tc.settled {
				ugSettle(p)
			}
			p.connLost(tc.lost)
			if tc.lost != 5 {
				// Connection 5 itself ends long after its reply.
				ugSettle(p)
				p.connLost(5)
			}
			p.epoch.Store(6)
			app.State = api.ContainerState_CONTAINER_RUNNING
			if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{testPod("sb1")}, []*api.Container{app}); err != nil {
				t.Fatal(err)
			}
			st, ok := ugStatus(t, p)
			if got := ok && st.State == StateUngatedStart; got != tc.want {
				t.Fatalf("status = %+v (listed %v), want ungated %v", st, ok, tc.want)
			}
		})
	}
}

// FU-UG CR4 (abfa2c8 LOW on #1270): the stub subscribes what its plugin
// implements; connPlugin implements the seven stub interfaces the
// compile-time guards in plugin.go fix, and none of the others.
func TestFUUGCR4ConnPluginHandlers(t *testing.T) {
	var c any = connPlugin{}
	for name, has := range map[string]bool{
		"Shutdown":                    is[stub.ShutdownInterface](c),
		"UpdatePodSandbox":            is[stub.UpdatePodInterface](c),
		"StopPodSandbox":              is[stub.StopPodInterface](c),
		"PostUpdatePodSandbox":        is[stub.PostUpdatePodInterface](c),
		"UpdateContainer":             is[stub.UpdateContainerInterface](c),
		"StopContainer":               is[stub.StopContainerInterface](c),
		"PostCreateContainer":         is[stub.PostCreateContainerInterface](c),
		"PostStartContainer":          is[stub.PostStartContainerInterface](c),
		"PostUpdateContainer":         is[stub.PostUpdateContainerInterface](c),
		"ValidateContainerAdjustment": is[stub.ValidateContainerAdjustmentInterface](c),
	} {
		if has {
			t.Errorf("connPlugin implements stub handler %s: the stub would subscribe it", name)
		}
	}
}

func is[I any](v any) bool { _, ok := v.(I); return ok }
