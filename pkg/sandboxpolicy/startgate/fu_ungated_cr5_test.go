package startgate

import (
	"strings"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"
	"github.com/containerd/nri/pkg/stub"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// slowDisconnectGate's SetNRIDisconnected blocks for block first (the
// backend's mutex held across a Prepare).
type slowDisconnectGate struct {
	classifyByID
	block time.Duration
}

func (g *slowDisconnectGate) SetNRIDisconnected(epoch uint64) {
	time.Sleep(g.block)
	g.classifyByID.SetNRIDisconnected(epoch)
}

func cr5Running() *api.Container {
	app := ugContainer("sb1", "app", time.Now().Add(time.Minute))
	app.State = api.ContainerState_CONTAINER_RUNNING
	return app
}

func cr5Sync(t *testing.T, p *Plugin, ctrs ...*api.Container) {
	t.Helper()
	p.connLost(p.epoch.Load())
	p.epoch.Add(1)
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{testPod("sb1")}, ctrs); err != nil {
		t.Fatal(err)
	}
}

func cr5Ungated(t *testing.T, p *Plugin) bool {
	t.Helper()
	st, ok := ugStatus(t, p)
	return ok && st.State == StateUngatedStart
}

// FU-UG CR5 (CodeRabbit #1270 4871329581): the window of a decision in
// flight is measured to the loss as connLost saw it at entry, not to the
// sweep: SetNRIDisconnected may block first. A decision recorded just
// before the loss is voided however long that blocks; one settled
// ReturnMargin before it stands.
func TestFUUGCR5LossTimeTakenAtEntry(t *testing.T) {
	for _, tc := range []struct {
		name    string
		settled bool
		want    bool
	}{
		{name: "recorded just before the loss", want: true},
		{name: "settled before the loss", settled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &slowDisconnectGate{classifyByID: classifyByID{fakeGate: fakeGate{marks: [][]sandboxpolicy.PodSectionResult{ok()}, confs: conf(sandboxpolicy.PodSectionConfirmed, true)}, byID: map[string]sandboxpolicy.PodClassification{"sb1": sel(true)}}, block: 2 * ReturnMargin}
			var reports []string
			p := fuN41Plugin(t, g, &reports)
			app := cr5Running()
			if _, _, err := p.CreateContainer(t.Context(), testPod("sb1"), app); err != nil {
				t.Fatal(err)
			}
			if err := p.StartContainer(t.Context(), testPod("sb1"), app); err != nil {
				t.Fatal(err)
			}
			if tc.settled {
				ugSettle(p)
			}
			cr5Sync(t, p, app)
			if got := cr5Ungated(t, p); got != tc.want {
				t.Fatalf("ungated = %v, want %v", got, tc.want)
			}
		})
	}
}

// FU-UG CR5 (CodeRabbit #1270 4871329587): a pod listed UngatedStart keeps
// it when a later Synchronize finds it Selected but no longer marked (its
// sections are gone, or it is refused): only the documented events clear
// it. Its container gone from the listing, or the pod Unselected, still
// do. Only the recorded containers are kept: another listed container of
// the pod (here one created before the plugin started) is not added.
func TestFUUGCR5UnmarkedPodKeepsUngatedStart(t *testing.T) {
	for _, tc := range []struct {
		name  string
		class sandboxpolicy.PodClassification
		gone  bool
		want  bool
	}{
		{name: "no section a mark holds now", class: noSections(sel(false)), want: true},
		{name: "still marked", class: sel(true), want: true},
		{name: "unselected now", class: unselected},
		{name: "container gone", class: noSections(sel(false)), gone: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, g := ugPlugin(t, map[string]sandboxpolicy.PodClassification{"sb1": sel(true)})
			app := cr5Running()
			old := ugContainer("sb1", "old", time.Now().Add(-time.Hour))
			old.State = api.ContainerState_CONTAINER_RUNNING
			cr5Sync(t, p, app, old)
			if !cr5Ungated(t, p) {
				t.Fatal("setup: not UngatedStart")
			}
			g.byID["sb1"] = tc.class
			listed := []*api.Container{app, old}
			if tc.gone {
				listed = []*api.Container{old}
			}
			cr5Sync(t, p, listed...)
			st, _ := ugStatus(t, p)
			if got := cr5Ungated(t, p); got != tc.want {
				t.Fatalf("ungated = %v (status %+v), want %v", got, st, tc.want)
			}
			if strings.Contains(st.Reason, ": old") || strings.Contains(st.Reason, ", old") {
				t.Fatalf("reason %q names a container that was never ungated", st.Reason)
			}
		})
	}
}

// FU-UG CR5 (CodeRabbit #1270 4871329597): a StartContainer of a lost
// connection that did not count voids only a decision of its own
// connection (or an older one), not a newer connection's decision for the
// same container.
func TestFUUGCR5StaleStartVoidsOnlyItsOwn(t *testing.T) {
	for _, tc := range []struct {
		name    string
		decided uint64 // the connection that decided the start
		want    bool
	}{
		{name: "newer connection's decision", decided: 6},
		{name: "its own connection's decision", decided: 5, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := ugPlugin(t, map[string]sandboxpolicy.PodClassification{"sb1": sel(true)})
			app := cr5Running()
			if tc.decided == 6 {
				p.connLost(5)
				p.epoch.Store(6)
			}
			h := p.forConn(tc.decided)
			if _, _, err := h.(stub.CreateContainerInterface).CreateContainer(t.Context(), testPod("sb1"), app); err != nil {
				t.Fatal(err)
			}
			if err := h.(stub.StartContainerInterface).StartContainer(t.Context(), testPod("sb1"), app); err != nil {
				t.Fatal(err)
			}
			ugSettle(p)
			if tc.decided == 5 {
				p.connLost(5)
				p.epoch.Store(6)
			}
			// Connection 5's late start: lost, it counts for nothing.
			if err := p.forConn(5).(stub.StartContainerInterface).StartContainer(t.Context(), testPod("sb1"), app); err != nil {
				t.Fatal(err)
			}
			ugSettle(p)
			cr5Sync(t, p, app)
			if got := cr5Ungated(t, p); got != tc.want {
				t.Fatalf("ungated = %v, want %v", got, tc.want)
			}
		})
	}
}

// FU-UG CR5 (abfa2c8 LOW): an entry a Synchronize carries over for an
// unmarked pod is that Synchronize's own record: a late handler of a
// connection between the original record and the carrying Synchronize
// finds the pod Unselected and does not clear it.
func TestFUUGCR5CarriedEntryIsTheCarryingSynchronizes(t *testing.T) {
	p, g := ugPlugin(t, map[string]sandboxpolicy.PodClassification{"sb1": sel(true)})
	app := cr5Running()
	cr5Sync(t, p, app) // recorded on connection 6
	g.byID["sb1"] = noSections(sel(false))
	cr5Sync(t, p, app) // carried on connection 7
	if !cr5Ungated(t, p) {
		t.Fatal("setup: not UngatedStart after the carry")
	}
	g.byID["sb1"] = unselected
	side := ugContainer("sb1", "side", time.Now().Add(time.Minute))
	if _, _, err := p.forConn(6).(stub.CreateContainerInterface).CreateContainer(t.Context(), testPod("sb1"), side); err != nil {
		t.Fatal(err)
	}
	if !cr5Ungated(t, p) {
		st, _ := ugStatus(t, p)
		t.Fatalf("a connection-6 handler cleared connection 7's record: status %+v", st)
	}
}
