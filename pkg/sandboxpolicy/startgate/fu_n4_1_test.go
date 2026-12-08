package startgate

import (
	"strings"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// fuN41Plugin is a configured plugin on epoch 5 over g, reporting into
// *reports.
func fuN41Plugin(t *testing.T, g Gate, reports *[]string) *Plugin {
	t.Helper()
	p := newPlugin(g, Options{OnError: func(err error) { *reports = append(*reports, err.Error()) }})
	read := func() time.Duration { return 2 * time.Second }
	p.readTimeout.Store(&read)
	if _, err := p.Configure(t.Context(), "", "containerd", "v2.3.7"); err != nil {
		t.Fatal(err)
	}
	p.epoch.Store(5)
	return p
}

// fuN41Pod is testPod with its own pod UID, so the pods' statuses are
// separate.
func fuN41Pod(id string) *api.PodSandbox {
	pod := testPod(id)
	pod.Uid = id + "-uid"
	return pod
}

func containerIn(sandbox, name string) *api.Container {
	c := testContainer(name)
	c.PodSandboxId = sandbox
	return c
}

// FU-N4-1 (EKS restart deadlock): while the plugin was away, the runtime
// created pause-only sandboxes for pods the gate refuses at create time
// (D2: Strict exec rules without the active exec fence; D1: a refused
// shape). At re-registration they must not fail the Synchronize (D10a would
// block registration, and every create on the node, forever). The sandbox
// is recorded refused, Faulted in the status, and reported once.
func TestFUN41ContainerlessRefusedSandboxRegisters(t *testing.T) {
	for _, tc := range []struct {
		name  string
		class sandboxpolicy.PodClassification
		want  string
	}{
		{name: "strict exec without fence (D2)", class: withExec(sel(true)), want: "(D2)"},
		{name: "strict sources (D1)", class: withShape(sel(true), sandboxpolicy.ShapeSources), want: "(D1)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &classifyByID{byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected, "sb2": tc.class}}
			var reports []string
			p := fuN41Plugin(t, g, &reports)
			pods := []*api.PodSandbox{fuN41Pod("sb1"), fuN41Pod("sb2")}
			ctrs := []*api.Container{containerIn("sb1", "app")}
			if _, err := p.Synchronize(t.Context(), pods, ctrs); err != nil {
				t.Fatalf("Synchronize failed on a container-less refused sandbox (the FU-N4-1 deadlock): %v", err)
			}
			if !p.registered.Load() || p.Connection().State == "" {
				t.Fatal("not registered")
			}
			// Only the Unselected sandbox's cgroup is proven; the refused
			// one's is held (unproven).
			if len(g.synced) != 1 || g.synced[0] != "5:[1]" {
				t.Fatalf("SetNRISynced = %v, want 5:[1] (the refused sandbox's cgroup 2 unproven)", g.synced)
			}
			p.heldMu.Lock()
			heldCgroup := p.held["sb2"]
			p.heldMu.Unlock()
			if heldCgroup != 2 {
				t.Fatalf("held[sb2] = %d, want its cgroup 2", heldCgroup)
			}
			reason, ok := p.syncRefusedReason("sb2")
			if !ok || !strings.Contains(reason, tc.want) {
				t.Fatalf("sb2 recorded %v %q, want the %s refusal", ok, reason, tc.want)
			}
			if _, ok := p.syncRefusedReason("sb1"); ok {
				t.Fatal("the Unselected sandbox was recorded refused")
			}
			faulted := false
			for _, st := range p.Status() {
				faulted = faulted || st.UID == "sb2-uid" && st.State == StateFaulted && strings.Contains(st.Reason, tc.want)
			}
			if !faulted {
				t.Fatalf("status %+v, want the refused pod Faulted", p.Status())
			}
			// Reported once, also across a second Synchronize.
			if _, err := p.Synchronize(t.Context(), pods, ctrs); err != nil {
				t.Fatal(err)
			}
			n := 0
			for _, r := range reports {
				if strings.Contains(r, "FU-N4-1") && strings.Contains(r, "sb2") {
					n++
				}
			}
			if n != 1 {
				t.Fatalf("%d reports of the recorded sandbox, want 1: %q", n, reports)
			}
		})
	}
}

// FU-N4-1: a refused sandbox that has a container (one admitted under an
// earlier configuration) still fails the Synchronize, as D10a requires; so
// does any other failure (an Unknown pod).
func TestFUN41RefusedSandboxWithContainerFailsSynchronize(t *testing.T) {
	for _, tc := range []struct {
		name string
		byID map[string]sandboxpolicy.PodClassification
		ctrs []*api.Container
	}{
		{name: "D2 with a container", byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected, "sb2": withExec(sel(true))}, ctrs: []*api.Container{containerIn("sb2", "app")}},
		{name: "D1 with a container", byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected, "sb2": withShape(sel(true), sandboxpolicy.ShapeSources)}, ctrs: []*api.Container{containerIn("sb2", "app")}},
		{name: "unknown without a container", byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected, "sb2": unknownCls}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &classifyByID{byID: tc.byID}
			var reports []string
			p := fuN41Plugin(t, g, &reports)
			_, err := p.Synchronize(t.Context(), []*api.PodSandbox{testPod("sb1"), testPod("sb2")}, tc.ctrs)
			if err == nil || !strings.Contains(err.Error(), "D10a") {
				t.Fatalf("Synchronize err = %v, want the D10a failure", err)
			}
			if p.registered.Load() || len(g.synced) != 0 {
				t.Fatalf("registered %v, SetNRISynced %v after a D10a failure", p.registered.Load(), g.synced)
			}
			if _, ok := p.syncRefusedReason("sb2"); ok {
				t.Fatal("a sandbox that failed the Synchronize was recorded as container-less refused")
			}
		})
	}
}

// FU-N4-1: every later CreateContainer and StartContainer in a recorded
// sandbox is refused with the recorded reason, even when the pod would now
// be admitted (the exec fence became active, or the pod is Unselected): the
// sandbox was never marked. RemovePodSandbox drops the record; a
// Synchronize that no longer lists the sandbox drops it too.
func TestFUN41RecordedSandboxCreateRefused(t *testing.T) {
	g := &classifyByID{byID: map[string]sandboxpolicy.PodClassification{"sb2": withExec(sel(true))}, fakeGate: fakeGate{marks: [][]sandboxpolicy.PodSectionResult{ok()}}}
	var reports []string
	p := fuN41Plugin(t, g, &reports)
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{testPod("sb2")}, nil); err != nil {
		t.Fatal(err)
	}
	refusedCreate := func(when string) {
		t.Helper()
		_, _, err := p.CreateContainer(t.Context(), testPod("sb2"), testContainer("app"))
		noFatal(t, err)
		if err == nil || !strings.Contains(err.Error(), "refused at Synchronize") || !strings.Contains(err.Error(), "(D2)") {
			t.Fatalf("%s: CreateContainer err = %v, want the recorded D2 refusal", when, err)
		}
		err = p.StartContainer(t.Context(), testPod("sb2"), testContainer("app"))
		if err == nil || !strings.Contains(err.Error(), "refused at Synchronize") {
			t.Fatalf("%s: StartContainer err = %v, want the recorded refusal", when, err)
		}
	}
	refusedCreate("as classified")
	// The fence became active: the classification alone would admit.
	g.mu.Lock()
	g.fenceActive = true
	g.mu.Unlock()
	refusedCreate("fence active")
	g.byID["sb2"] = unselected
	refusedCreate("now Unselected")
	if n := g.count("JoinAndMark sb2"); n != 0 {
		t.Fatalf("the recorded sandbox was marked %d times", n)
	}
	// Removed: the record goes.
	if err := p.RemovePodSandbox(t.Context(), testPod("sb2")); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.syncRefusedReason("sb2"); ok {
		t.Fatal("RemovePodSandbox kept the record")
	}
	// A Synchronize that no longer lists a recorded sandbox drops it.
	g.byID = map[string]sandboxpolicy.PodClassification{"sb3": withExec(sel(true)), "sb4": unselected}
	g.mu.Lock()
	g.fenceActive = false
	g.mu.Unlock()
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{testPod("sb3")}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{testPod("sb4")}, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.syncRefusedReason("sb3"); ok {
		t.Fatal("a Synchronize that does not list the sandbox kept its record")
	}
}

// FU-N4-1 review LOW: a Synchronize that fails for another sandbox (an
// Unknown pod) records and reports no container-less refused sandbox: only
// a registering Synchronize does, so the one report is not spent on a
// failed attempt.
func TestFUN41FailedSynchronizeRecordsNothing(t *testing.T) {
	g := &classifyByID{byID: map[string]sandboxpolicy.PodClassification{"sb1": unknownCls, "sb2": withExec(sel(true))}}
	var reports []string
	p := fuN41Plugin(t, g, &reports)
	pods := []*api.PodSandbox{fuN41Pod("sb1"), fuN41Pod("sb2")}
	if _, err := p.Synchronize(t.Context(), pods, nil); err == nil || !strings.Contains(err.Error(), "D10a") {
		t.Fatalf("Synchronize err = %v, want the D10a failure for the Unknown pod", err)
	}
	if _, ok := p.syncRefusedReason("sb2"); ok {
		t.Fatal("a failed Synchronize recorded the refused sandbox")
	}
	g.byID["sb1"] = unselected
	if _, err := p.Synchronize(t.Context(), pods, nil); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range reports {
		if strings.Contains(r, "FU-N4-1") {
			n++
		}
	}
	if _, ok := p.syncRefusedReason("sb2"); !ok || n != 1 {
		t.Fatalf("after the registering Synchronize: recorded %v, %d reports (want 1)", ok, n)
	}
}
