package startgate

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// underMargin is a handler context whose deadline leaves no work budget.
func underMargin(t *testing.T) context.Context {
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(100*time.Millisecond))
	t.Cleanup(cancel)
	return ctx
}

// TestR1176RemovePodSandboxWithNoBudgetStillReleases (CodeRabbit #1176
// 4810415644): a removal with no work budget still tombstones the sandbox
// and queues the release (ReleaseSandbox, with no wait); the reply says the
// budget was short.
func TestR1176RemovePodSandboxWithNoBudgetStillReleases(t *testing.T) {
	g := &fakeGate{classes: []sandboxpolicy.PodClassification{sel(true)}, marks: [][]sandboxpolicy.PodSectionResult{ok()}}
	var alerts []Alert
	p := configured(t, g, &alerts)
	err := p.removePodSandbox(underMargin(t), testPod("sb9"))
	if err == nil || !strings.Contains(err.Error(), "release queued") {
		t.Fatalf("RemovePodSandbox with no budget: %v, want the timing error", err)
	}
	if g.count("Release sb9 9") != 1 {
		t.Fatalf("no release was queued with no work budget: calls %v", g.calls)
	}
}

// TestR1176RemovePodSandboxKeepsASurvivorsStatus (CodeRabbit #1176
// 4810415652): removing one of a pod's two sandboxes keeps the pod's
// status; removing the last one clears it, even when its release failed.
func TestR1176RemovePodSandboxKeepsASurvivorsStatus(t *testing.T) {
	g := &fakeGate{classes: []sandboxpolicy.PodClassification{sel(true)}, marks: [][]sandboxpolicy.PodSectionResult{ok()}, survivor: true}
	var alerts []Alert
	p := configured(t, g, &alerts)
	p.setStatus(testPod("sb1"), sel(true), StatePending, "admitted on a pending mark")
	if err := p.removePodSandbox(t.Context(), testPod("sb2")); err != nil {
		t.Fatal(err)
	}
	if len(p.Status()) != 1 {
		t.Fatalf("a surviving sandbox's status was dropped: %v", p.Status())
	}
	g.mu.Lock()
	g.survivor, g.releaseErr = false, context.DeadlineExceeded
	g.mu.Unlock()
	if err := p.removePodSandbox(t.Context(), testPod("sb1")); err == nil {
		t.Fatal("setup: the failed release was not reported")
	}
	if len(p.Status()) != 0 {
		t.Fatalf("the last sandbox's status stayed: %v", p.Status())
	}
}

// TestR1176NoWorkBudgetResolvesNoCgroup (CodeRabbit #1176 4810415658): the
// no-work-budget admit of a plain Unselected container asks AdoptedStrict
// with the unresolved cgroup (0) and does not resolve the pod cgroup
// (Gate.Sandbox may read procfs).
func TestR1176NoWorkBudgetResolvesNoCgroup(t *testing.T) {
	g := &ctxGate{fakeGate: fakeGate{classes: []sandboxpolicy.PodClassification{unselected}}}
	var alerts []Alert
	p := configured(t, g, &alerts)
	if _, _, err := p.CreateContainer(underMargin(t), testPod("sb7"), testContainer("app")); err != nil {
		t.Fatalf("no work budget, Unselected, no adopted mark: %v", err)
	}
	if g.count("AdoptedStrict sb7 0") != 1 || g.count("AdoptedStrict") != 1 {
		t.Fatalf("AdoptedStrict was not asked once with cgroup 0: calls %v", g.calls)
	}
}

// TestR1176ExemptRefusedUnderAStrictHeldMark (CodeRabbit #1176 4810415665):
// an exempt container of an Unselected or Audit pod is refused while the
// gate holds a mark of this run that is Strict, or that it cannot tell is
// Audit (an older classification's, which the exempt path does not
// remove); it is admitted under an Audit one, or none.
func TestR1176ExemptRefusedUnderAStrictHeldMark(t *testing.T) {
	for _, pod := range []sandboxpolicy.PodClassification{unselected, sel(false)} {
		for _, tc := range []struct {
			name                   string
			holds, strict, unknown bool
			refused                bool
		}{
			{name: "Strict held", holds: true, strict: true, refused: true},
			{name: "unknown held", holds: true, unknown: true, refused: true},
			{name: "Audit held", holds: true},
			{name: "none held", unknown: true},
		} {
			g := &fakeGate{classes: []sandboxpolicy.PodClassification{exempt, pod}, holdsMark: tc.holds, heldStrict: tc.strict, heldUnknown: tc.unknown}
			var alerts []Alert
			p := configured(t, g, &alerts)
			_, _, err := p.CreateContainer(t.Context(), testPod("sb7"), testContainer("app"))
			if tc.refused != (err != nil) {
				t.Errorf("pod %s, %s: %v, want refused %v", pod.Reason, tc.name, err, tc.refused)
			}
		}
	}
}
