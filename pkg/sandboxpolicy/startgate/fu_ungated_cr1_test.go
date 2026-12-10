package startgate

import (
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// FU-UG CR1 (CodeRabbit #1270 4869296013): a create decided in time does
// not cover the start. The connection is lost after the create, and the
// runtime starts the container with no StartContainer delivered: a RUNNING
// container needs its own start decision, so the reconnect's Synchronize
// lists the pod UngatedStart. A CREATED (never started) container keeps
// its create decision; one whose start was decided too is not listed.
func TestFUUGCR1CreateDecisionDoesNotCoverTheStart(t *testing.T) {
	for _, tc := range []struct {
		name  string
		start bool // StartContainer decided in time too
		state api.ContainerState
		want  bool
	}{
		{name: "running, create decided, start undelivered", state: api.ContainerState_CONTAINER_RUNNING, want: true},
		{name: "unknown state, create decided only", state: api.ContainerState_CONTAINER_UNKNOWN, want: true},
		{name: "created, create decided", state: api.ContainerState_CONTAINER_CREATED},
		{name: "running, create and start decided", start: true, state: api.ContainerState_CONTAINER_RUNNING},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := ugPlugin(t, map[string]sandboxpolicy.PodClassification{"sb1": sel(true)})
			app := ugContainer("sb1", "app", time.Now().Add(time.Minute))
			if _, _, err := p.CreateContainer(t.Context(), testPod("sb1"), app); err != nil {
				t.Fatal(err)
			}
			if tc.start {
				if err := p.StartContainer(t.Context(), testPod("sb1"), app); err != nil {
					t.Fatal(err)
				}
			}
			ugSettle(p) // the replies reached the runtime (CR4)
			p.connLost(5)
			p.epoch.Store(6)
			app.State = tc.state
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

// FU-UG CR1 (CodeRabbit #1270 4869296019): a handler of an older connection
// that finds the pod Unselected and resumes only after a newer
// Synchronize published the pod's ungated start does not delete it. A
// handler of the current connection still does.
func TestFUUGCR1StaleDropKeepsANewerUngatedStart(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stale bool
		want  bool
	}{
		{name: "an older connection's handler", stale: true, want: true},
		{name: "the current connection's handler"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &classifyHookGate{classifyByID: classifyByID{fakeGate: fakeGate{marks: [][]sandboxpolicy.PodSectionResult{ok()}, confs: conf(sandboxpolicy.PodSectionConfirmed, true)}, byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected}}}
			var reports []string
			p := fuN41Plugin(t, g, &reports)
			app := ugContainer("sb1", "app", time.Now().Add(time.Minute))
			app.State = api.ContainerState_CONTAINER_RUNNING
			sync := func() {
				g.byID["sb1"] = sel(true)
				p.connLost(p.epoch.Load())
				p.epoch.Add(1)
				if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{testPod("sb1")}, []*api.Container{app}); err != nil {
					t.Error(err)
				}
				if st, ok := ugStatus(t, p); !ok || st.State != StateUngatedStart {
					t.Errorf("status after the Synchronize = %+v, want UngatedStart", st)
				}
				g.byID["sb1"] = unselected
			}
			if tc.stale {
				// The handler starts on connection 5; the newer
				// Synchronize runs while it classifies.
				g.hook = sync
			} else {
				sync()
			}
			side := ugContainer("sb1", "side", time.Now().Add(time.Minute))
			if _, _, err := p.CreateContainer(t.Context(), testPod("sb1"), side); err != nil {
				t.Fatal(err)
			}
			st, ok := ugStatus(t, p)
			if got := ok && st.State == StateUngatedStart; got != tc.want {
				t.Fatalf("status = %+v (listed %v), want ungated %v", st, ok, tc.want)
			}
		})
	}
}
