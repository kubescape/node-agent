package startgate

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/containerd/nri/pkg/api"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// FU-UG (Alon, #1270 4873474484): containerd before v2.3 never fills NRI
// Container.CreatedAt. A container with no creation time is not judged:
// it is never listed UngatedStart (that would list every running
// container of every marked pod after each node-agent start), and nothing
// claims it gated either (the pod's own state stands).
func TestFUUGAlonNoCreationTimeIsNotJudged(t *testing.T) {
	p, _ := ugPlugin(t, map[string]sandboxpolicy.PodClassification{"sb1": sel(true)})
	app := ugContainer("sb1", "app", time.Time{})
	app.State = api.ContainerState_CONTAINER_RUNNING
	if app.GetCreatedAt() != 0 {
		t.Fatal("setup: creation time set")
	}
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{testPod("sb1")}, []*api.Container{app}); err != nil {
		t.Fatal(err)
	}
	if st, ok := ugStatus(t, p); ok && st.State == StateUngatedStart {
		t.Fatalf("a container with no creation time listed: %+v", st)
	}
}

// FU-UG (Alon, #1270 4873474493): the UngatedStart reason is short enough
// for the StartGatePods message: no container IDs, at most two names then
// "+N more", and the last decision's state without its reason.
func TestFUUGAlonUngatedReasonIsBounded(t *testing.T) {
	g := &classifyByID{fakeGate: fakeGate{marks: [][]sandboxpolicy.PodSectionResult{ok()}, confs: conf(sandboxpolicy.PodSectionConfirmed, true)}, byID: map[string]sandboxpolicy.PodClassification{"sb1": sel(true)}}
	var reports []string
	p := fuN41Plugin(t, g, &reports)
	var ctrs []*api.Container
	for i := range 5 {
		c := ugContainer("sb1", fmt.Sprintf("container-name-%02d", i), time.Now().Add(time.Minute))
		c.Id = fmt.Sprintf("%064x", i+1)
		c.State = api.ContainerState_CONTAINER_RUNNING
		ctrs = append(ctrs, c)
	}
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{testPod("sb1")}, ctrs); err != nil {
		t.Fatal(err)
	}
	// A later decision for the pod: the reason says it was Faulted.
	g.byID["sb1"] = withExec(sel(true))
	if _, _, err := p.CreateContainer(t.Context(), testPod("sb1"), ugContainer("sb1", "late", time.Now())); err == nil {
		t.Fatal("setup: the D2 create was admitted")
	}
	st, ok := ugStatus(t, p)
	if !ok || st.State != StateUngatedStart {
		t.Fatalf("status = %+v, want UngatedStart", st)
	}
	if n := utf8.RuneCountInString(st.Reason); n > 160 || strings.Contains(st.Reason, fmt.Sprintf("%064x", 1)) ||
		!strings.Contains(st.Reason, "container-name-00, container-name-01 +3 more") || !strings.HasSuffix(st.Reason, "; last decision: Faulted") {
		t.Fatalf("reason (%d runes) = %q", n, st.Reason)
	}
}

// FU-UG (Alon, #1270): the registering Synchronize prunes decided
// containers it does not list, but only decisions written before its walk
// began (seq <= statusFrom): a create decided while the walk runs, of a
// container the listing could not include yet, is kept.
func TestFUUGAlonPruneKeepsADecisionMadeDuringTheWalk(t *testing.T) {
	g := &classifyHookGate{classifyByID: classifyByID{fakeGate: fakeGate{marks: [][]sandboxpolicy.PodSectionResult{ok()}, confs: conf(sandboxpolicy.PodSectionConfirmed, true)}, byID: map[string]sandboxpolicy.PodClassification{"sb1": sel(true)}}}
	var reports []string
	p := fuN41Plugin(t, g, &reports)
	late := ugContainer("sb1", "late", time.Now().Add(time.Minute))
	g.hook = func() {
		if _, _, err := p.CreateContainer(t.Context(), testPod("sb1"), late); err != nil {
			t.Error(err)
		}
	}
	p.connLost(5)
	p.epoch.Store(6)
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{testPod("sb1")}, nil); err != nil {
		t.Fatal(err)
	}
	ugSettle(p)
	p.connLost(6)
	p.epoch.Store(7)
	late.State = api.ContainerState_CONTAINER_CREATED
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{testPod("sb1")}, []*api.Container{late}); err != nil {
		t.Fatal(err)
	}
	if st, ok := ugStatus(t, p); ok && st.State == StateUngatedStart {
		t.Fatalf("the create decided during the walk was pruned: %+v", st)
	}
}
