package integration

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kubefake "k8s.io/client-go/kubernetes/fake"
)

// Copilot #1165 4797717492 and 4799698476: a mark on 77, then more than four
// newer joins on other cgroups whose marks are all refused (the record
// holds 77), each old sandbox removed after its successor joined. 77 stays
// an owner: the unmark owners name it, and the last release removes it.
func TestOwnersSurviveManyRefusedJoins(t *testing.T) {
	b := newFakeGateBackend()
	g := newPodGate(t.Context(), b, nil)
	prev := testSandbox("sb0")
	if _, err := g.JoinAndMark(t.Context(), prev, selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce)), soon()); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 6; i++ {
		sb := testSandbox(fmt.Sprintf("sb%d", i))
		sb.CgroupID = uint64(80 + i)
		res, err := g.JoinAndMark(t.Context(), sb, selected(sandboxpolicy.Seq{Config: uint64(1 + i), Input: uint64(1 + i)}, gatePolicy("p1", api.ModeEnforce)), soon())
		if err != nil || len(res) != 1 || res[0].Err == nil {
			t.Fatalf("setup: the mark on %d must be refused: %+v %v", sb.CgroupID, res, err)
		}
		if err := g.ReleaseSandbox(t.Context(), prev, soon()); err != nil {
			t.Fatal(err)
		}
		prev = sb
	}
	g.podMu.Lock()
	owners := g.ownersLocked("pod-uid", 0)
	g.podMu.Unlock()
	if !slices.Contains(owners, 77) {
		t.Fatalf("the unmark owners lost the marked cgroup 77: %v", owners)
	}
	if err := g.ReleaseSandbox(t.Context(), prev, soon()); err != nil {
		t.Fatal(err)
	}
	g.wait()
	if r := b.rec("pod-uid"); r != nil {
		t.Fatalf("the last release leaked the binding on 77: %+v", r)
	}
}

// Copilot #1165 4797717616: an ordinary pod (the NRI payload does not mark
// it static) still runs after a force-delete; a replacement with its
// namespace and name claims its UID as a mirror. Nothing unmarks the old
// pod; the same claim for a pod the payload marks static still unmarks.
func TestMirrorCorrelationNeedsAStaticPayload(t *testing.T) {
	if deselectJoined(t, false, mirrorPod("ns", "static-node", "replacement-uid")) {
		t.Fatal("a same-name replacement of an ordinary pod unmarked it as its mirror")
	}
	if !deselectJoined(t, true, mirrorPod("ns", "static-node", "mirror-uid")) {
		t.Fatal("a static pod's genuine mirror no longer unmarks it")
	}
}

// Copilot #1165 4797717678: a release whose unbind failed leaves the
// binding in the backend; the index keeps the cgroup's pod until a release
// succeeds or the gone proof drops it.
func TestIndexKeepsAFailedRelease(t *testing.T) {
	b := newFakeGateBackend()
	s := gateTestService(t, b)
	s.inputEpoch.Store(1)
	if err := s.enableStartGate(t.Context(), startGateSyscalls()); err != nil {
		t.Fatal(err)
	}
	g := s.gate.Load()
	nri := gateSandbox{UID: "nri-pod", Namespace: "ns", Name: "nri", SandboxID: "sb9", CgroupID: 90, CgroupPath: "/kubepods/podnri"}
	if _, err := g.JoinAndMark(t.Context(), nri, selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce)), soon()); err != nil {
		t.Fatal(err)
	}
	s.bindPods(t.Context())
	b.mu.Lock()
	b.releaseErr = errors.New("map busy")
	b.mu.Unlock()
	if err := g.ReleaseSandbox(t.Context(), nri, soon()); err == nil {
		t.Fatal("setup: the release must fail")
	}
	s.inputEpoch.Add(1)
	s.bindPods(t.Context())
	g.wait()
	if b.rec("nri-pod") == nil {
		t.Fatal("setup: the backend must still hold the binding")
	}
	if got, ok := s.resolveCgroup(90); !ok || got.PodUID != "nri-pod" || got.Namespace != "ns" || got.PodName != "nri" {
		t.Fatalf("a failed release dropped the still-held cgroup from the index: %+v %v", got, ok)
	}
	// The gone proof retires it.
	g.gone = func(id uint64) bool { return id == 90 }
	s.inputEpoch.Add(1)
	s.bindPods(t.Context())
	if _, ok := s.resolveCgroup(90); ok {
		t.Fatal("the index kept a cgroup proven gone")
	}
}

// Copilot #1165 4797976726: an extra mirror claimant drops its annotation
// without an input epoch bump; the cached duplicate claim blocks the
// deselection only until mirrorCacheTTL.
func TestMirrorCacheExpires(t *testing.T) {
	clock := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	mirrorNow = func() time.Time { return clock }
	t.Cleanup(func() { mirrorNow = time.Now })
	b := newFakeGateBackend()
	s, client := gateTestServiceClient(t, b)
	kube := s.options.Kubernetes.(*kubefake.Clientset)
	if err := kube.Tracker().Add(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "evil"}}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []*corev1.Pod{mirrorPod("ns", "static-node", "mirror-uid"), mirrorPod("evil", "x", "evil-uid")} {
		if err := kube.Tracker().Add(p); err != nil {
			t.Fatal(err)
		}
	}
	s.inputEpoch.Store(1)
	if err := s.enableStartGate(t.Context(), startGateSyscalls()); err != nil {
		t.Fatal(err)
	}
	g := s.gate.Load()
	sb := gateSandbox{UID: "static-uid", Namespace: "ns", Name: "static-node", SandboxID: "sbs", CgroupID: 95, CgroupPath: "/kubepods/podstatic_uid", Static: true}
	if _, err := g.JoinAndMark(t.Context(), sb, selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce)), soon()); err != nil {
		t.Fatal(err)
	}
	deletePolicy(t, client, "priv")
	if err := s.Controller.InitialSync(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.inputEpoch.Store(10)
	refresh := func() {
		s.bindPods(t.Context())
		g.wait()
	}
	refresh()
	if b.rec("static-uid") == nil {
		t.Fatal("setup: two claimants must block the deselection")
	}
	evil, err := kube.CoreV1().Pods("evil").Get(t.Context(), "x", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	delete(evil.Annotations, corev1.MirrorPodAnnotationKey)
	if _, err := kube.CoreV1().Pods("evil").Update(t.Context(), evil, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	refresh() // the same epoch, within the TTL: the cached claim stays
	clock = clock.Add(mirrorCacheTTL)
	refresh()
	if r := b.rec("static-uid"); r != nil {
		t.Fatalf("a stale cached mirror claim keeps blocking the deselection: %+v", r)
	}
}

// Copilot #1165 4799124622: a pod the gate marked before any refresh
// indexed it resolves through the gate.
func TestResolveCgroupFallsBackToTheGate(t *testing.T) {
	s := gateTestService(t, newFakeGateBackend())
	if err := s.enableStartGate(t.Context(), startGateSyscalls()); err != nil {
		t.Fatal(err)
	}
	g := s.gate.Load()
	nri := gateSandbox{UID: "nri-pod", Namespace: "ns", Name: "nri", SandboxID: "sb9", CgroupID: 90, CgroupPath: "/kubepods/podnri"}
	if _, err := g.JoinAndMark(t.Context(), nri, selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce)), soon()); err != nil {
		t.Fatal(err)
	}
	got, ok := s.resolveCgroup(90)
	if !ok || got.PodUID != "nri-pod" || got.Namespace != "ns" || got.PodName != "nri" || got.CgroupPath != "/kubepods/podnri" {
		t.Fatalf("a marked pod no refresh indexed yet does not resolve: %+v %v", got, ok)
	}
	if _, ok := s.resolveCgroup(91); ok {
		t.Fatal("an unknown cgroup resolved")
	}
}

// rev-c LOW 1 (copilot-1165-missed-review-s3.md): a release owner only the
// sent list holds (a refresh moved the binding to 77; the entry's own
// cgroup is 70) stays in the index while the failed release is pending.
// The gate fallback (bindingFor) knows only the entry's own and marked
// cgroups, so it cannot mask the index.
func TestIndexKeepsASentOnlyReleaseOwner(t *testing.T) {
	b := newFakeGateBackend()
	s := gateTestService(t, b)
	s.inputEpoch.Store(1)
	if err := s.enableStartGate(t.Context(), startGateSyscalls()); err != nil {
		t.Fatal(err)
	}
	g := s.gate.Load()
	sb := testSandbox("sb1")
	sb.CgroupID, sb.CgroupPath = 70, "/kubepods/podpod_uid_old"
	if _, err := g.JoinAndMark(t.Context(), sb, selected(sandboxpolicy.Seq{}, gatePolicy("p1", api.ModeEnforce)), soon()); err != nil {
		t.Fatal(err)
	}
	s.bindPods(t.Context()) // the API path resolves the pod cgroup as 77
	g.wait()
	if r := b.rec("pod-uid"); r == nil || r.cgroup != 77 {
		t.Fatalf("setup: the refresh must move the binding to 77: %+v", r)
	}
	b.mu.Lock()
	b.releaseErr = errors.New("map busy")
	b.mu.Unlock()
	if err := g.ReleaseSandbox(t.Context(), sb, soon()); err == nil {
		t.Fatal("setup: the release must fail")
	}
	if _, ok := g.bindingFor(77); ok {
		t.Fatal("setup: the gate fallback must not know 77")
	}
	s.inputEpoch.Add(1)
	s.bindPods(t.Context())
	g.wait()
	if got, ok := s.resolveCgroup(77); !ok || got.PodUID != "pod-uid" {
		t.Fatalf("the failed release dropped its sent-only owner from the index: %+v %v", got, ok)
	}
}
