package startgate

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// TestFU2ReproveAfterTheLastHeldSandbox (rev-a MEDIUM on #1176
// 4802130614): Synchronize does not prove a cgroup that a dead sandbox
// shares with a proven live one. When the last sandbox that held the proof
// back is removed, the gate is asked to prove the cgroup again, for that
// Synchronize's epoch and with the pod's identity; removing a proven
// sandbox, or a held one that is not the last on its cgroup, asks nothing.
// The fake resolves "sb<N>..." to cgroup N.
func TestFU2ReproveAfterTheLastHeldSandbox(t *testing.T) {
	g := &classifyByID{fakeGate: fakeGate{dead: map[string]bool{"sb7-dead": true, "sb9-a": true, "sb9-b": true}},
		byID: map[string]sandboxpolicy.PodClassification{"sb7": unselected, "sb8": unselected}}
	p := syncPlugin(t, g, 2*time.Second)
	p.epoch.Store(3)
	pods := []*api.PodSandbox{testPod("sb7"), testPod("sb7-dead"), testPod("sb8"), testPod("sb9-a"), testPod("sb9-b")}
	if _, err := p.Synchronize(t.Context(), pods, nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(g.synced, []string{"3:[8]"}) {
		t.Fatalf("synced %v, want 3:[8] (7 and 9 held by dead sandboxes)", g.synced)
	}
	remove := func(id string) {
		t.Helper()
		if err := p.removePodSandbox(t.Context(), testPod(id)); err != nil {
			t.Fatal(err)
		}
	}
	remove("sb8")
	remove("sb9-a")
	if n := g.count("Reprove"); n != 0 {
		t.Fatalf("a proven sandbox, or a held one that is not the last, asked for a proof: %v", g.calls)
	}
	remove("sb7-dead")
	if g.count("Reprove 3 sb7-dead 7 pod-uid") != 1 || g.count("Reprove") != 1 {
		t.Fatalf("the last held sandbox of cgroup 7: calls %v", g.calls)
	}
	remove("sb7")
	remove("sb9-b")
	if g.count("Reprove 3 sb9-b 9 pod-uid") != 1 || g.count("Reprove") != 2 {
		t.Fatalf("the last held sandbox of cgroup 9: calls %v", g.calls)
	}
	// Removed again (a retried RemovePodSandbox): nothing more.
	remove("sb9-b")
	if g.count("Reprove") != 2 {
		t.Fatalf("a repeated removal asked again: %v", g.calls)
	}
	// The next completed Synchronize replaces the held sandboxes.
	p.epoch.Store(4)
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{testPod("sb7"), testPod("sb7-dead")}, nil); err != nil {
		t.Fatal(err)
	}
	remove("sb7-dead")
	if g.count("Reprove 4 sb7-dead 7 pod-uid") != 1 {
		t.Fatalf("after the next Synchronize: calls %v", g.calls)
	}
}

// TestFU2StrictSectionlessRefusalKeepsTheMark (rev-b LOW-3): a Strict pod
// with no section a pod mark holds and no exec rules, or with sources, is
// refused at RunPodSandbox and CreateContainer (D1) and the handler leaves
// its mark. The refresh decides it on both of its paths with one rule
// (owner batch 18 read fail-closed): the sectionless one is unmarked, the
// sources one keeps its mark (TestFU2UnmarkPathsAgree in the integration
// package). A Strict pod whose only Strict section is exec is admitted
// under the active fence (owner decision 2026-12-27) and its older mark
// goes, as the refresh would remove it.
func TestFU2StrictSectionlessRefusalKeepsTheMark(t *testing.T) {
	for _, c := range []sandboxpolicy.PodClassification{withShape(sel(true), sandboxpolicy.ShapeSources), noSections(sel(true))} {
		g := &fakeGate{classes: []sandboxpolicy.PodClassification{c}, holdsMark: true, heldStrict: true}
		var alerts []Alert
		p := configured(t, g, &alerts)
		if err := p.RunPodSandbox(t.Context(), testPod("sb1")); err == nil || !strings.Contains(err.Error(), "D1") {
			t.Fatalf("RunPodSandbox: %v, want a D1 refusal", err)
		}
		if _, _, err := p.CreateContainer(t.Context(), testPod("sb1"), testContainer("app")); err == nil || !strings.Contains(err.Error(), "D1") {
			t.Fatalf("CreateContainer: %v, want a D1 refusal", err)
		}
		if n := g.count("Unmark"); n != 0 {
			t.Fatalf("a refusing handler unmarked the pod: %v", g.calls)
		}
	}
	g := &fakeGate{classes: []sandboxpolicy.PodClassification{noSections(withExec(sel(true)))}, holdsMark: true, heldStrict: true, fenceActive: true}
	var alerts []Alert
	p := configured(t, g, &alerts)
	if err := p.RunPodSandbox(t.Context(), testPod("sb1")); err != nil {
		t.Fatalf("exec only, fence active: RunPodSandbox: %v", err)
	}
	if _, _, err := p.CreateContainer(t.Context(), testPod("sb1"), testContainer("app")); err != nil {
		t.Fatalf("exec only, fence active: CreateContainer: %v", err)
	}
	if n := g.count("Unmark"); n != 2 {
		t.Fatalf("exec only, fence active: calls %v, want its older mark removed by both handlers", g.calls)
	}
}
