package integration

import (
	"slices"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	kubefake "k8s.io/client-go/kubernetes/fake"
)

// refusedJoin marks pod-uid on 77 (sandbox sb1), then joins sandbox sb2 on
// 88 at a newer sequence: the backend refuses that mark (the record holds
// 77), and sb2 becomes the entry's sandbox.
func refusedJoin(t *testing.T, g *podGate) {
	t.Helper()
	if _, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce)), soon()); err != nil {
		t.Fatal(err)
	}
	sb2 := testSandbox("sb2")
	sb2.CgroupID, sb2.CgroupPath = 88, "/kubepods/podpod_uid_b"
	res, err := g.JoinAndMark(t.Context(), sb2, selected(sandboxpolicy.Seq{Config: 1, Input: 2}, gatePolicy("p1", api.ModeEnforce)), soon())
	if err != nil || len(res) != 1 || res[0].Err == nil {
		t.Fatalf("setup: the mark on 88 must be refused: %+v %v", res, err)
	}
}

// mirrorPod is an API pod on this node that claims kubelet UID static-uid.
func mirrorPod(namespace, name string, uid types.UID) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, UID: uid, Annotations: map[string]string{corev1.MirrorPodAnnotationKey: "static-uid", "kubernetes.io/config.source": "file"}},
		Spec: corev1.PodSpec{NodeName: "node", Containers: []corev1.Container{{Name: "app"}}}, Status: corev1.PodStatus{Phase: corev1.PodRunning}}
}

// staticDeselect joins the static pod ns/static-node under its kubelet UID
// (static-uid, cgroup 95), adds the API pods claimants, deletes the last
// policy and runs a newer refresh. It reports whether the static pod's mark
// was removed.
func staticDeselect(t *testing.T, claimants ...*corev1.Pod) bool {
	t.Helper()
	return deselectJoined(t, true, claimants...)
}

// deselectJoined is staticDeselect for a pod the NRI payload marks static
// or not (gateSandbox.Static).
func deselectJoined(t *testing.T, static bool, claimants ...*corev1.Pod) bool {
	t.Helper()
	b := newFakeGateBackend()
	s, client := gateTestServiceClient(t, b)
	tracker := s.options.Kubernetes.(*kubefake.Clientset).Tracker()
	if err := tracker.Add(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "evil"}}); err != nil {
		t.Fatal(err)
	}
	for _, p := range claimants {
		if err := tracker.Add(p); err != nil {
			t.Fatal(err)
		}
	}
	s.inputEpoch.Store(1)
	if err := s.enableStartGate(t.Context(), startGateSyscalls()); err != nil {
		t.Fatal(err)
	}
	g := s.gate.Load()
	sb := gateSandbox{UID: "static-uid", Namespace: "ns", Name: "static-node", SandboxID: "sbs", CgroupID: 95, CgroupPath: "/kubepods/podstatic_uid", Static: static}
	if _, err := g.JoinAndMark(t.Context(), sb, selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce)), soon()); err != nil {
		t.Fatal(err)
	}
	deletePolicy(t, client, "priv")
	s.inputEpoch.Store(10)
	resync(t, s)
	return b.rec("static-uid") == nil
}

// Copilot #1165 4797461161: a static pod joined under its kubelet UID is
// listed as its mirror pod (another UID); deleting its last policy unmarks
// it. rev-b (round-6 review, HIGH): only the mirror pod with the static
// pod's own namespace and name, and the only claimant, stands for it.
func TestDeselectStaticPodByMirror(t *testing.T) {
	if !staticDeselect(t, mirrorPod("ns", "static-node", "mirror-uid")) {
		t.Fatal("a joined static pod keeps its binding after its last policy went")
	}
	for name, claimants := range map[string][]*corev1.Pod{
		"foreign namespace":     {mirrorPod("evil", "static-node", "evil-uid")},
		"same namespace, other": {mirrorPod("ns", "x", "evil-uid")},
		"two claimants":         {mirrorPod("ns", "static-node", "mirror-uid"), mirrorPod("evil", "x", "evil-uid")},
	} {
		t.Run(name, func(t *testing.T) {
			if staticDeselect(t, claimants...) {
				t.Fatal("a pod that is not the static pod's mirror unmarked it")
			}
		})
	}
}

// Copilot #1165 4797461211: after a refused join (77 marked, 88 the entry's
// sandbox) and an informer miss, the index still resolves 77.
func TestIndexKeepsMarkedCgroups(t *testing.T) {
	b := newFakeGateBackend()
	s := gateTestService(t, b)
	s.inputEpoch.Store(1)
	if err := s.enableStartGate(t.Context(), startGateSyscalls()); err != nil {
		t.Fatal(err)
	}
	g := s.gate.Load()
	refusedJoin(t, g)
	if err := s.options.Kubernetes.(*kubefake.Clientset).Tracker().Delete(corev1.SchemeGroupVersion.WithResource("pods"), "ns", "pod", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	s.inputEpoch.Store(10)
	s.bindPods(t.Context())
	g.wait()
	if r := b.rec("pod-uid"); r == nil || r.cgroup != 77 {
		t.Fatalf("setup: the backend must hold 77: %+v", r)
	}
	// The published index itself, not resolveCgroup: its gate fallback
	// (bindingFor) would mask a missing entry (CodeRabbit #1165 4806793366).
	s.mu.RLock()
	got, ok := s.podCgroups[77]
	s.mu.RUnlock()
	if !ok || got.PodUID != "pod-uid" || got.Namespace != "ns" || got.PodName != "pod" || got.CgroupPath != "/kubepods/podpod_uid" {
		t.Fatalf("the still-held cgroup 77 lost its index entry: %+v %v", got, ok)
	}
}

// rev-b LOW-1 (copilot-5-review-s3.md): the release after a refused join
// releases the earlier marked cgroup too.
func TestReleaseCoversMarkedCgroups(t *testing.T) {
	b := newFakeGateBackend()
	g := newPodGate(t.Context(), b, nil)
	refusedJoin(t, g)
	for _, id := range []string{"sb1", "sb2"} {
		sb := testSandbox(id)
		if id == "sb2" {
			sb.CgroupID = 88
		}
		if err := g.ReleaseSandbox(t.Context(), sb, soon()); err != nil {
			t.Fatal(err)
		}
	}
	g.wait()
	if r := b.rec("pod-uid"); r != nil {
		t.Fatalf("the release kept the mark on 77: %+v (%v)", r, b.callNames())
	}
}

// rev-b LOW-2: prune keeps an entry while a marked cgroup is live.
func TestPruneKeepsLiveMarkedCgroups(t *testing.T) {
	b := newFakeGateBackend()
	g := newPodGate(t.Context(), b, nil)
	refusedJoin(t, g)
	if err := g.ReleaseSandbox(t.Context(), testSandbox("sb1"), soon()); err != nil {
		t.Fatal(err)
	}
	gone := map[uint64]bool{88: true}
	g.gone = func(id uint64) bool { return gone[id] }
	g.prune()
	g.podMu.Lock()
	kept := g.pods["pod-uid"] != nil
	g.podMu.Unlock()
	if !kept {
		t.Fatal("prune dropped an entry whose marked cgroup 77 is live")
	}
	gone[77] = true
	g.prune()
	g.podMu.Lock()
	kept = g.pods["pod-uid"] != nil
	g.podMu.Unlock()
	if kept {
		t.Fatal("prune kept an entry whose cgroups are all gone")
	}
	g.wait()
}

// rev-b LOW-1: prune drops a marked cgroup proven gone from marked (and the
// index), and keeps the entry while another is live.
func TestPruneRetiresGoneMarkedCgroups(t *testing.T) {
	b := newFakeGateBackend()
	g := newPodGate(t.Context(), b, nil)
	refusedJoin(t, g) // marked [77 88], sandboxes sb1 (77) and sb2 (88)
	if err := g.ReleaseSandbox(t.Context(), testSandbox("sb1"), soon()); err != nil {
		t.Fatal(err)
	}
	g.gone = func(id uint64) bool { return id == 77 }
	g.prune()
	g.podMu.Lock()
	e := g.pods["pod-uid"]
	marked := slices.Clone(e.marked)
	_, path := e.markedPaths[77]
	g.podMu.Unlock()
	if slices.Contains(marked, 77) || path {
		t.Fatalf("a gone marked cgroup stays: %v", marked)
	}
	if _, ok := g.retainedBindings()[77]; ok {
		t.Fatal("the index keeps a gone marked cgroup")
	}
	g.wait()
}

// rev-b LOW-2: without the informer, the mirror pods are listed at most
// once per input epoch.
func TestMirrorPodsListedOncePerEpoch(t *testing.T) {
	s := gateTestService(t, newFakeGateBackend())
	kube := s.options.Kubernetes.(*kubefake.Clientset)
	lists := func() int {
		n := 0
		for _, a := range kube.Actions() {
			if a.GetVerb() == "list" && a.GetResource().Resource == "pods" {
				n++
			}
		}
		return n
	}
	before := lists()
	s.mirrorPods(t.Context(), 3, false)
	s.mirrorPods(t.Context(), 3, false)
	if got := lists() - before; got != 1 {
		t.Fatalf("pod lists at one epoch: %d", got)
	}
	s.mirrorPods(t.Context(), 4, false)
	if got := lists() - before; got != 2 {
		t.Fatalf("pod lists after a new epoch: %d", got)
	}
}

// rev-b's reproduction (round-6 review, HIGH): the static pod stays
// selected (its genuine mirror is listed and planned); a pod of another
// namespace, Unselected there, claims its kubelet UID. Nothing unmarks the
// static pod.
func TestForeignMirrorClaimKeepsTheStaticMark(t *testing.T) {
	b := newFakeGateBackend()
	s, _ := gateTestServiceClient(t, b)
	kube := s.options.Kubernetes.(*kubefake.Clientset)
	evil := mirrorPod("evil", "x", "evil-uid")
	delete(evil.Annotations, "kubernetes.io/config.source")
	for _, o := range []runtime.Object{mirrorPod("ns", "static-node", "mirror-uid"), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "evil"}}, evil} {
		if err := kube.Tracker().Add(o); err != nil {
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
	s.inputEpoch.Store(10)
	resync(t, s)
	if r := b.rec("static-uid"); r == nil {
		t.Fatalf("a foreign pod claiming the mirror annotation unmarked the static pod (%v)", b.callNames())
	}
}
