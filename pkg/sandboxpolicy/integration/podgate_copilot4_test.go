package integration

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	kubefake "k8s.io/client-go/kubernetes/fake"
)

// movedService is deselectService with pod-uid joined by NRI on cgroup 77
// (sandbox sb1), then a refresh that resolves its pod cgroup as 88 and
// moves the binding there.
func movedService(t *testing.T) (*fakeGateBackend, *Service, *podGate) {
	t.Helper()
	b, s, _ := deselectService(t)
	g := s.gate.Load()
	if _, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce)), soon()); err != nil {
		t.Fatal(err)
	}
	first := s.podCgroupID
	s.podCgroupID = func(path string) (uint64, error) {
		if strings.HasSuffix(path, "-podpod_uid.slice") {
			return 88, nil
		}
		return first(path)
	}
	s.inputEpoch.Add(1)
	s.bindPods(t.Context())
	g.wait()
	if r := b.rec("pod-uid"); r == nil || r.cgroup != 88 {
		t.Fatalf("setup: the refresh did not move the binding to 88: %+v", r)
	}
	return b, s, g
}

// Copilot #1165 4796305718: the release of a pod whose binding a refresh
// moved (77 to 88) releases the moved binding too.
func TestReleaseFollowsAMovedBinding(t *testing.T) {
	b, _, g := movedService(t)
	if err := g.ReleaseSandbox(t.Context(), testSandbox("sb1"), soon()); err != nil {
		t.Fatal(err)
	}
	g.wait()
	if r := b.rec("pod-uid"); r != nil {
		t.Fatalf("the release kept the moved binding: %+v (%v)", r, b.callNames())
	}
}

// The repeat release after a BindPodsAt that ran during the release (the
// call may have bound the pod again, on the cgroup it sent) names that
// cgroup and the release's own owners.
func TestReleaseRepeatAfterBindFollowsAMove(t *testing.T) {
	b, s, g := movedService(t)
	released := make(chan error, 1)
	b.onBindAt = func() {
		b.onBindAt = nil
		go func() { released <- g.ReleaseSandbox(t.Context(), testSandbox("sb1"), soon()) }()
		for decided := false; !decided; time.Sleep(time.Millisecond) {
			g.podMu.Lock()
			decided = g.pods["pod-uid"].released
			g.podMu.Unlock()
		}
	}
	s.inputEpoch.Add(1)
	s.bindPods(t.Context())
	if err := <-released; err != nil {
		t.Fatal(err)
	}
	g.wait()
	if r := b.rec("pod-uid"); r != nil {
		t.Fatalf("a release during a bind kept the moved binding: %+v (%v)", r, b.callNames())
	}
	g.podMu.Lock()
	owners := g.pods["pod-uid"].releaseOwners
	g.podMu.Unlock()
	if len(owners) != 2 || owners[0] != 88 || owners[1] != 77 {
		t.Fatalf("release owners %v, want [88 77]", owners)
	}
}

// ReleasePod for the two-section fake: each section releases only a record
// on the cgroup it is given (or any, for 0), as nodeOwner.ReleasePod.
func (b *twoSectionBackend) ReleasePod(_ context.Context, _ types.UID, cgroupID uint64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for name, r := range b.sections {
		if cgroupID == 0 || r.cgroup == cgroupID {
			delete(b.sections, name)
		}
	}
	return nil
}

// A partial move (privilege on 88, file on 77): the release removes both.
func TestReleasePartialMoveTwoSections(t *testing.T) {
	b := &twoSectionBackend{fakeGateBackend: newFakeGateBackend(),
		sections: map[string]*gateRecord{sandboxpolicy.SectionPrivilege: {cgroup: 88}, sandboxpolicy.SectionFile: {cgroup: 77}},
		removed:  map[string]map[uint64]sandboxpolicy.Seq{sandboxpolicy.SectionPrivilege: {}, sandboxpolicy.SectionFile: {}}}
	g := newPodGate(t.Context(), b, nil)
	if err := g.JoinUnselected(testSandbox("sb1")); err != nil {
		t.Fatal(err)
	}
	g.sent["pod-uid"] = []uint64{77, 88}
	if err := g.ReleaseSandbox(t.Context(), testSandbox("sb1"), soon()); err != nil {
		t.Fatal(err)
	}
	g.wait()
	if len(b.sections) != 0 {
		t.Fatalf("records left after the release: %v", b.sections)
	}
}

// Copilot #1165 4796305772: a binding a newer refresh leaves out (an NRI
// pod older than the refresh, an API pod the informer misses) keeps its
// index entry until it is retired (here: a release).
func TestIndexKeepsRetainedBindings(t *testing.T) {
	b, s, _ := deselectService(t)
	g := s.gate.Load()
	nri := gateSandbox{UID: "nri-pod", Namespace: "ns", Name: "nri", SandboxID: "sb9", CgroupID: 90, CgroupPath: "/kubepods/podnri"}
	if _, err := g.JoinAndMark(t.Context(), nri, selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce)), soon()); err != nil {
		t.Fatal(err)
	}
	if err := s.options.Kubernetes.(*kubefake.Clientset).Tracker().Delete(corev1.SchemeGroupVersion.WithResource("pods"), "ns", "pod2", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	s.inputEpoch.Add(5) // newer than the NRI mark: merge leaves it out
	s.bindPods(t.Context())
	g.wait()
	last := b.binds[len(b.binds)-1]
	for _, p := range last {
		if p.PodUID == "nri-pod" || p.PodUID == "pod2-uid" {
			t.Fatalf("setup: %s was sent: %+v", p.PodUID, last)
		}
	}
	for id, want := range map[uint64]sandboxpolicy.Binding{90: {PodUID: "nri-pod", Namespace: "ns", PodName: "nri"}, 78: {PodUID: "pod2-uid", Namespace: "ns", PodName: "pod2"}} {
		s.mu.RLock() // the published index, not the resolver's gate fallback
		got, ok := s.podCgroups[id]
		s.mu.RUnlock()
		if !ok || got.PodUID != want.PodUID || got.Namespace != want.Namespace || got.PodName != want.PodName {
			t.Fatalf("cgroup %d: %+v %v, want %+v", id, got, ok, want)
		}
	}
	if err := g.ReleaseSandbox(t.Context(), nri, soon()); err != nil {
		t.Fatal(err)
	}
	s.bindPods(t.Context())
	g.wait()
	if _, ok := s.resolveCgroup(90); ok {
		t.Fatal("a released binding kept its index entry")
	}
}

// Copilot #1165 4792384813, re-verified at bee9360d: from the real
// classifier to the backend. An Audit policy whose privilege default is
// enforce classifies with GateStrict, and JoinAndMark's mark and the
// hold's plan carry it (the fake's class follows GateStrict, as gateStrict).
func TestGateStrictFromClassifierToMark(t *testing.T) {
	b := newFakeGateBackend()
	s, client := gateTestServiceClient(t, b)
	p := &unstructured.Unstructured{Object: map[string]any{"apiVersion": api.SchemeGroupVersion.String(), "kind": "SandboxPolicy", "metadata": map[string]any{"name": "priv", "namespace": "ns", "uid": "policy-uid", "generation": int64(2)},
		"spec": map[string]any{"selector": map[string]any{"podSelector": map[string]any{}}, "mode": "audit", "containers": []any{"*"},
			"privilege": map[string]any{"default": "allow", "defaultMode": "enforce", "rules": []any{map[string]any{"name": "no-chroot", "action": "deny", "target": map[string]any{"syscall": []any{"chroot"}}}}}}}}
	if _, err := client.Resource(sandboxpolicy.PolicyGVR).Namespace("ns").Update(t.Context(), p, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := s.Controller.InitialSync(t.Context()); err != nil {
		t.Fatal(err)
	}
	facts := sandboxpolicy.PodFacts{UID: "pod-uid", Containers: []sandboxpolicy.PodContainer{{Name: "app", Kind: "regular"}}}
	c := s.Controller.ClassifyPod(t.Context(), sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}},
		sandboxpolicy.PodSource{InputEpoch: func() uint64 { return 1 }, Lookup: func(string, string) (sandboxpolicy.PodFacts, bool) { return facts, true }})
	if c.Class != sandboxpolicy.PodSelected || !c.Sections[sandboxpolicy.SectionPrivilege].Plan.GateStrict[sandboxpolicy.SectionPrivilege] {
		t.Fatalf("classification: %+v", c)
	}
	plan := classificationPlan(c)
	if !plan.GateStrict[sandboxpolicy.SectionPrivilege] || plan.Policies[0].Mode != api.ModeAudit {
		t.Fatalf("the mark plan dropped GateStrict or promoted the mode: %+v", plan)
	}
	if !strings.Contains(planKey(c), "strict:"+sandboxpolicy.SectionPrivilege) {
		t.Fatalf("job key without the class: %q", planKey(c))
	}
	g := newPodGate(t.Context(), b, nil)
	if _, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), c, soon()); err != nil {
		t.Fatal(err)
	}
	if r := b.rec("pod-uid"); r == nil || !r.strict {
		t.Fatalf("the mark is not Strict: %+v", r)
	}
	g.wait()
}
