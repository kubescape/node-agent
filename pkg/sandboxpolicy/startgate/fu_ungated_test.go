package startgate

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// ugPlugin is a plugin whose classifications come by sandbox ID, with a
// marking and confirming gate (a Selected pod is admitted, Confirmed).
func ugPlugin(t *testing.T, byID map[string]sandboxpolicy.PodClassification) (*Plugin, *classifyByID) {
	t.Helper()
	g := &classifyByID{fakeGate: fakeGate{marks: [][]sandboxpolicy.PodSectionResult{ok()}, confs: conf(sandboxpolicy.PodSectionConfirmed, true)}, byID: byID}
	var reports []string
	return fuN41Plugin(t, g, &reports), g
}

// ugContainer is container name of sandbox sb, created at at (0: unknown).
func ugContainer(sb, name string, at time.Time) *api.Container {
	c := containerIn(sb, name)
	c.Id = sb + "-" + name
	c.Linux.CgroupsPath = "kubepods-besteffort-podpod_uid.slice:cri-containerd:" + c.Id
	if !at.IsZero() {
		c.CreatedAt = at.UnixNano()
	}
	return c
}

func ugStatus(t *testing.T, p *Plugin) (PodStatus, bool) {
	t.Helper()
	for _, st := range p.Status() {
		if st.UID == "pod-uid" {
			return st, true
		}
	}
	return PodStatus{}, false
}

// FU-UG (n3vm, main 5e20fe9f): a RunPodSandbox handler overran, the runtime
// closed the plugin, and the pod's container was created and started with
// no gate. The reconnect's Synchronize lists that Selected pod with a
// container this plugin instance never decided: the pod is listed
// UngatedStart, naming the container, and is never reported as confirmed.
// A container this instance decided, one created before it started, or one
// of an Unselected pod is not.
func TestFUUGSynchronizeRecordsUngatedStart(t *testing.T) {
	for _, tc := range []struct {
		name   string
		class  sandboxpolicy.PodClassification
		decide bool      // a CreateContainer of this instance decided it
		at     time.Time // its creation time (zero: unknown)
		want   bool
	}{
		{name: "strict, created while away", class: sel(true), at: time.Now().Add(time.Minute), want: true},
		{name: "audit, created while away", class: sel(false), at: time.Now().Add(time.Minute), want: true},
		{name: "strict, creation time unknown", class: sel(true), want: true},
		{name: "strict, decided by this instance", class: sel(true), decide: true, at: time.Now().Add(time.Minute)},
		{name: "strict, created before this instance", class: sel(true), at: time.Now().Add(-time.Hour)},
		{name: "unselected", class: unselected, at: time.Now().Add(time.Minute)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := ugPlugin(t, map[string]sandboxpolicy.PodClassification{"sb1": tc.class})
			app := ugContainer("sb1", "app", tc.at)
			if tc.decide {
				// Its create and its start (CR1: a running container
				// needs its start decided).
				if _, _, err := p.CreateContainer(t.Context(), testPod("sb1"), app); err != nil {
					t.Fatal(err)
				}
				if err := p.StartContainer(t.Context(), testPod("sb1"), app); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{testPod("sb1")}, []*api.Container{app}); err != nil {
				t.Fatal(err)
			}
			st, listed := ugStatus(t, p)
			if !tc.want {
				if listed && st.State == StateUngatedStart {
					t.Fatalf("status = %+v, want no ungated start", st)
				}
				return
			}
			if !listed || st.State != StateUngatedStart || !strings.Contains(st.Reason, "container app (sb1-app)") || !strings.Contains(st.Reason, "not connected") || len(st.Policies) == 0 {
				t.Fatalf("status = %+v (listed %v), want UngatedStart naming container app with the pod's policies", st, listed)
			}
		})
	}
}

// FU-UG: the ungated start clears when each such container is re-created
// (or started) through the gate, removed, or no longer listed by a
// registering Synchronize, or when the pod goes; until then no other
// decision (a sibling container's confirmed create) hides it. A stale
// Synchronize changes nothing, and a Synchronize refusal record (Faulted)
// outranks it.
func TestFUUGUngatedStartClears(t *testing.T) {
	away := time.Now().Add(time.Minute)
	for _, tc := range []struct {
		name  string
		run   func(t *testing.T, p *Plugin)
		still bool
	}{
		{name: "a sibling container's confirmed create keeps it", still: true, run: func(t *testing.T, p *Plugin) {
			if _, _, err := p.CreateContainer(t.Context(), testPod("sb1"), ugContainer("sb1", "side", away)); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "re-created through the gate", run: func(t *testing.T, p *Plugin) {
			re := ugContainer("sb1", "app", away)
			re.Id = "sb1-app-2"
			re.Linux.CgroupsPath = "kubepods-besteffort-podpod_uid.slice:cri-containerd:sb1-app-2"
			if _, _, err := p.CreateContainer(t.Context(), testPod("sb1"), re); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "removed", run: func(t *testing.T, p *Plugin) {
			if err := p.RemoveContainer(t.Context(), testPod("sb1"), ugContainer("sb1", "app", away)); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a registering Synchronize no longer lists it", run: func(t *testing.T, p *Plugin) {
			if err := p.synchronize(t.Context(), 6, []*api.PodSandbox{testPod("sb1")}, nil); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a stale Synchronize changes nothing", still: true, run: func(t *testing.T, p *Plugin) {
			if err := p.synchronize(t.Context(), 4, []*api.PodSandbox{testPod("sb1")}, nil); err == nil || !strings.Contains(err.Error(), "stale") {
				t.Fatalf("stale Synchronize = %v", err)
			}
		}},
		{name: "the pod's last sandbox goes", run: func(t *testing.T, p *Plugin) {
			if err := p.RemovePodSandbox(t.Context(), testPod("sb1")); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := ugPlugin(t, map[string]sandboxpolicy.PodClassification{"sb1": sel(true)})
			if err := p.synchronize(t.Context(), 5, []*api.PodSandbox{testPod("sb1")}, []*api.Container{ugContainer("sb1", "app", away)}); err != nil {
				t.Fatal(err)
			}
			if st, ok := ugStatus(t, p); !ok || st.State != StateUngatedStart {
				t.Fatalf("status = %+v, want UngatedStart", st)
			}
			tc.run(t, p)
			st, ok := ugStatus(t, p)
			if got := ok && st.State == StateUngatedStart; got != tc.still {
				t.Fatalf("status = %+v (listed %v), want ungated %v", st, ok, tc.still)
			}
		})
	}
}

// FU-UG: a record of a refused sandbox of the same pod (Faulted) outranks
// the ungated start.
func TestFUUGRecordOutranksUngated(t *testing.T) {
	p, _ := ugPlugin(t, map[string]sandboxpolicy.PodClassification{"sb1": sel(true), "sb2": withExec(sel(true))})
	sib := testPod("sb1")
	sib.Pid = 101
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{sib, testPod("sb2")}, []*api.Container{ugContainer("sb1", "app", time.Now().Add(time.Minute))}); err != nil {
		t.Fatal(err)
	}
	st, ok := ugStatus(t, p)
	if !ok || st.State != StateFaulted || !strings.Contains(st.Reason, "refused at Synchronize") {
		t.Fatalf("status = %+v, want the record's Faulted", st)
	}
}

// FU-UG: a later refusal of another container of the pod (Faulted, a late
// handler's included) does not hide the ungated start: the container runs
// whatever was answered. The refusal stays in the reason.
func TestFUUGUngatedOutranksAFaultedDecision(t *testing.T) {
	away := time.Now().Add(time.Minute)
	p, g := ugPlugin(t, map[string]sandboxpolicy.PodClassification{"sb1": sel(true)})
	if err := p.synchronize(t.Context(), 5, []*api.PodSandbox{testPod("sb1")}, []*api.Container{ugContainer("sb1", "app", away)}); err != nil {
		t.Fatal(err)
	}
	g.byID["sb1"] = withExec(sel(true))
	if _, _, err := p.CreateContainer(t.Context(), testPod("sb1"), ugContainer("sb1", "side", away)); err == nil {
		t.Fatal("CreateContainer of a D2 pod admitted")
	}
	st, ok := ugStatus(t, p)
	if !ok || st.State != StateUngatedStart || !strings.Contains(st.Reason, "last decision: Faulted") || !strings.Contains(st.Reason, "(D2)") {
		t.Fatalf("status = %+v, want UngatedStart naming the later Faulted decision", st)
	}
}

// classifyHookGate is classifyByID that runs hook once, at the first
// Classify (inside a handler).
type classifyHookGate struct {
	classifyByID
	hook func()
}

func (g *classifyHookGate) Classify(ctx context.Context, req sandboxpolicy.ClassifyRequest) sandboxpolicy.PodClassification {
	if h := g.hook; h != nil {
		g.hook = nil
		h()
	}
	return g.classifyByID.Classify(ctx, req)
}

// FU-UG (n3vm N5: per-request closes): a CreateContainer that admits the
// container but whose connection was lost while it ran, or that answers
// past the runtime's request timeout, may not have reached the runtime,
// which then creates the container without the plugin. It is not counted
// as decided, so the reconnect's Synchronize lists the pod UngatedStart.
// One that answers in time on its live connection is decided.
func TestFUUGHandlerThatStoppedWaitingIsNotADecision(t *testing.T) {
	for _, tc := range []struct {
		name    string
		hook    func(p *Plugin)
		refused bool // the handler refuses (D2), yet the runtime lists it
		start   bool // the handler under test is StartContainer after a timely create
		want    bool
	}{
		{name: "answered in time", want: false},
		{name: "connection lost during the handler", hook: func(p *Plugin) { p.connLost(5) }, want: true},
		{name: "answered past the request timeout", hook: func(p *Plugin) { time.Sleep(1100 * time.Millisecond) }, want: true},
		{name: "refused, yet the runtime lists it", refused: true, want: true},
		{name: "answered just inside the timeout, past its margin", hook: func(p *Plugin) { time.Sleep(850 * time.Millisecond) }, want: true},
		{name: "start answered in time", start: true, want: false},
		{name: "start: connection lost during the handler", start: true, hook: func(p *Plugin) { p.connLost(5) }, want: true},
		{name: "start answered past the request timeout", start: true, hook: func(p *Plugin) { time.Sleep(1100 * time.Millisecond) }, want: true},
		{name: "start refused, yet the runtime lists it", start: true, refused: true, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &classifyHookGate{classifyByID: classifyByID{fakeGate: fakeGate{marks: [][]sandboxpolicy.PodSectionResult{ok()}, confs: conf(sandboxpolicy.PodSectionConfirmed, true)}, byID: map[string]sandboxpolicy.PodClassification{"sb1": sel(true)}}}
			var reports []string
			p := fuN41Plugin(t, g, &reports)
			p.requestTimeout.Store(int64(time.Second))
			if tc.hook != nil {
				g.hook = func() { tc.hook(p) }
			}
			app := ugContainer("sb1", "app", time.Now().Add(time.Minute))
			var err error
			if tc.start {
				// The create answered in time; the start is the handler
				// under test.
				hook := g.hook
				g.hook = nil
				if _, _, err := p.CreateContainer(t.Context(), testPod("sb1"), app); err != nil {
					t.Fatal(err)
				}
				g.hook = hook
				if tc.refused {
					g.byID["sb1"] = withExec(sel(true))
				}
				err = p.StartContainer(t.Context(), testPod("sb1"), app)
			} else {
				if tc.refused {
					g.byID["sb1"] = withExec(sel(true))
				}
				_, _, err = p.CreateContainer(t.Context(), testPod("sb1"), app)
			}
			if (err != nil) != tc.refused {
				t.Fatalf("handler = %v, want refused %v", err, tc.refused)
			}
			g.byID["sb1"] = sel(true)
			// A create under test is judged as created (its create
			// decision covers it, CR1); a start under test as running.
			app.State = api.ContainerState_CONTAINER_CREATED
			if tc.start {
				app.State = api.ContainerState_CONTAINER_RUNNING
			}
			p.epoch.Store(6)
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

// FU-UG: a re-create of the ungated container's name whose handler lost
// its connection (or overran) did not reach the runtime as a decision: it
// does not clear the ungated start.
func TestFUUGOverrunReCreateDoesNotClear(t *testing.T) {
	away := time.Now().Add(time.Minute)
	g := &classifyHookGate{classifyByID: classifyByID{fakeGate: fakeGate{marks: [][]sandboxpolicy.PodSectionResult{ok()}, confs: conf(sandboxpolicy.PodSectionConfirmed, true)}, byID: map[string]sandboxpolicy.PodClassification{"sb1": sel(true)}}}
	var reports []string
	p := fuN41Plugin(t, g, &reports)
	if err := p.synchronize(t.Context(), 5, []*api.PodSandbox{testPod("sb1")}, []*api.Container{ugContainer("sb1", "app", away)}); err != nil {
		t.Fatal(err)
	}
	g.hook = func() { p.connLost(5) }
	re := ugContainer("sb1", "app", away)
	re.Id = "sb1-app-2"
	re.Linux.CgroupsPath = "kubepods-besteffort-podpod_uid.slice:cri-containerd:sb1-app-2"
	if _, _, err := p.CreateContainer(t.Context(), testPod("sb1"), re); err != nil {
		t.Fatal(err)
	}
	if st, ok := ugStatus(t, p); !ok || st.State != StateUngatedStart || !strings.Contains(st.Reason, "container app (sb1-app)") {
		t.Fatalf("status = %+v, want the ungated start kept", st)
	}
}
