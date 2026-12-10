package startgate

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"
	"github.com/containerd/nri/pkg/stub"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// FU-UG CR3 (abfa2c8 LOW on #1270): every handler judges the connection
// that delivered its request (the plugin connect hands that connection's
// stub, forConn), not the newest one when it starts. A handler of
// connection 5 whose goroutine starts only after connection 6 registered:
//   - StartContainer: decides nothing (its reply never reached the
//     runtime), and leaves connection 6's UngatedStart;
//   - CreateContainer or RunPodSandbox finding the pod Unselected, or
//     RemovePodSandbox of its last sandbox: does not drop it (the next
//     Synchronize prunes a pod that is gone);
//   - Synchronize: is stale, records nothing;
//   - Configure refusing: is not connection 6's last error.
//
// A handler of connection 6 itself still decides and clears.
func TestFUUGCR3HandlerJudgesItsOwnConnection(t *testing.T) {
	setup := func(t *testing.T) (*Plugin, *classifyByID, *api.Container) {
		p, g := ugPlugin(t, map[string]sandboxpolicy.PodClassification{"sb1": sel(true)})
		app := ugContainer("sb1", "app", time.Now().Add(time.Minute))
		app.State = api.ContainerState_CONTAINER_RUNNING
		p.connLost(5)
		p.epoch.Store(6)
		if _, err := p.forConn(6).(stub.SynchronizeInterface).Synchronize(t.Context(), []*api.PodSandbox{testPod("sb1")}, []*api.Container{app}); err != nil {
			t.Fatal(err)
		}
		if st, ok := ugStatus(t, p); !ok || st.State != StateUngatedStart {
			t.Fatalf("status after connection 6's Synchronize = %+v, want UngatedStart", st)
		}
		return p, g, app
	}
	ungated := func(t *testing.T, p *Plugin) bool {
		st, ok := ugStatus(t, p)
		return ok && st.State == StateUngatedStart
	}
	for _, tc := range []struct {
		name string
		conn uint64
		want bool
	}{
		{name: "connection 5", conn: 5, want: true},
		{name: "connection 6", conn: 6},
	} {
		t.Run("start, "+tc.name, func(t *testing.T) {
			p, _, app := setup(t)
			if err := p.forConn(tc.conn).(stub.StartContainerInterface).StartContainer(t.Context(), testPod("sb1"), app); err != nil {
				t.Fatal(err)
			}
			if got := ungated(t, p); got != tc.want {
				t.Fatalf("ungated after the start = %v, want %v", got, tc.want)
			}
			ugSettle(p) // the reply reached the runtime (CR4)
			p.connLost(6)
			p.epoch.Store(7)
			if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{testPod("sb1")}, []*api.Container{app}); err != nil {
				t.Fatal(err)
			}
			if got := ungated(t, p); got != tc.want {
				t.Fatalf("ungated after the next Synchronize = %v, want %v (the start counted as decided: %v)", got, tc.want, !got)
			}
		})
		t.Run("unselected create, "+tc.name, func(t *testing.T) {
			p, g, _ := setup(t)
			g.byID["sb1"] = unselected
			side := ugContainer("sb1", "side", time.Now().Add(time.Minute))
			if _, _, err := p.forConn(tc.conn).(stub.CreateContainerInterface).CreateContainer(t.Context(), testPod("sb1"), side); err != nil {
				t.Fatal(err)
			}
			if got := ungated(t, p); got != tc.want {
				t.Fatalf("ungated = %v, want %v", got, tc.want)
			}
		})
		t.Run("unselected sandbox run, "+tc.name, func(t *testing.T) {
			p, g, _ := setup(t)
			g.byID["sb1"] = unselected
			if err := p.forConn(tc.conn).(stub.RunPodInterface).RunPodSandbox(t.Context(), testPod("sb1")); err != nil {
				t.Fatal(err)
			}
			if got := ungated(t, p); got != tc.want {
				t.Fatalf("ungated = %v, want %v", got, tc.want)
			}
		})
		t.Run("last sandbox removed, "+tc.name, func(t *testing.T) {
			p, _, _ := setup(t)
			if err := p.forConn(tc.conn).(stub.RemovePodInterface).RemovePodSandbox(t.Context(), testPod("sb1")); err != nil {
				t.Fatal(err)
			}
			if got := ungated(t, p); got != tc.want {
				t.Fatalf("ungated = %v, want %v", got, tc.want)
			}
		})
	}
	t.Run("synchronize, connection 5", func(t *testing.T) {
		p, _, app := setup(t)
		_, err := p.forConn(5).(stub.SynchronizeInterface).Synchronize(t.Context(), []*api.PodSandbox{testPod("sb1")}, []*api.Container{app})
		if err == nil || !strings.Contains(err.Error(), "stale") {
			t.Fatalf("connection 5's late Synchronize = %v, want stale", err)
		}
	})
	t.Run("configure refusal, connection 5", func(t *testing.T) {
		p, _, _ := setup(t)
		p.gate.(*classifyByID).registerErr = errors.New("connection 5's refusal")
		if _, err := p.forConn(5).(stub.ConfigureInterface).Configure(t.Context(), "", "containerd", "v2"); err == nil {
			t.Fatal("Configure admitted with the registration gate shut")
		}
		if le := p.conn.Status().LastError; strings.Contains(le, "connection 5's refusal") {
			t.Fatalf("last error = %q: an older connection's refusal stamped as connection 6's", le)
		}
	})
}

// FU-UG CR3: connect hands each connection's stub that connection's
// handlers: a connPlugin of this plugin with the epoch connect just
// assigned, and a new one for the next connection.
func TestFUUGCR3ConnectHandsTheStubItsConnection(t *testing.T) {
	var got []any
	newStub = func(p any, _ ...stub.Option) (stub.Stub, error) {
		got = append(got, p)
		return nil, errors.New("no stub in a unit test")
	}
	t.Cleanup(func() { newStub = stub.New })
	p := newPlugin(&fakeGate{}, Options{})
	for want := uint64(1); want <= 2; want++ {
		if err := p.connect(t.Context()); err == nil {
			t.Fatal("connect without a stub succeeded")
		}
		if p.epoch.Load() != want || len(got) != int(want) {
			t.Fatalf("connect %d: epoch %d, %d stubs", want, p.epoch.Load(), len(got))
		}
		c, ok := got[want-1].(connPlugin)
		if !ok || c.Plugin != p || c.epoch != want {
			t.Fatalf("connect %d handed the stub %T %+v, want connPlugin of the plugin on epoch %d", want, got[want-1], got[want-1], want)
		}
	}
}
