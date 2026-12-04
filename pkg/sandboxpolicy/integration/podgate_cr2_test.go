package integration

import (
	"errors"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	kubefake "k8s.io/client-go/kubernetes/fake"
)

// CodeRabbit #1165 4806793378: a mark queued behind other work is not
// dispatched once its sandbox was removed, also after prune dropped the
// sandbox's tombstone (its cgroup proven gone).
func TestQueuedMarkOfARemovedSandboxIsNotDispatched(t *testing.T) {
	b := newFakeGateBackend()
	g := newPodGate(t.Context(), b, nil)
	release := holdWorker(t, g)
	marked := make(chan error, 1)
	go func() {
		_, err := g.JoinAndMark(t.Context(), testSandbox("sbA"), selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce)), soon())
		marked <- err
	}()
	waitQueued(t, g, "pod-uid", 1)
	removed := make(chan error, 1)
	go func() { removed <- g.ReleaseSandbox(t.Context(), testSandbox("sbA"), soon()) }()
	waitQueued(t, g, "pod-uid", 2)
	g.gone = func(id uint64) bool { return id == 77 }
	g.prune()
	g.podMu.Lock()
	_, tomb := g.tombstones["sbA"]
	g.podMu.Unlock()
	if tomb {
		t.Fatal("setup: prune must drop the tombstone of a gone cgroup")
	}
	release()
	if err := <-marked; !errors.Is(err, errSandboxRemoved) {
		t.Fatalf("the queued mark of a removed sandbox: %v", err)
	}
	if err := <-removed; err != nil {
		t.Fatal(err)
	}
	g.wait()
	if n := b.count("MarkPod"); n != 0 {
		t.Fatalf("a removed sandbox was marked: %v", b.callNames())
	}
}

// CodeRabbit #1165 4806793392: a failed release's owners stay in the pod
// index after a new sandbox of the pod joins (and replaces the gate entry),
// until the release succeeds or the gone proof drops them.
func TestFailedReleaseOwnersSurviveANewJoin(t *testing.T) {
	b := newFakeGateBackend()
	s := gateTestService(t, b)
	s.inputEpoch.Store(1)
	if err := s.enableStartGate(t.Context(), startGateSyscalls()); err != nil {
		t.Fatal(err)
	}
	g := s.gate.Load()
	old := gateSandbox{UID: "nri-pod", Namespace: "ns", Name: "nri", SandboxID: "sb9", CgroupID: 90, CgroupPath: "/kubepods/podnri"}
	if _, err := g.JoinAndMark(t.Context(), old, selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce)), soon()); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	b.releaseErr = errors.New("map busy")
	b.mu.Unlock()
	if err := g.ReleaseSandbox(t.Context(), old, soon()); err == nil {
		t.Fatal("setup: the release must fail")
	}
	next := gateSandbox{UID: "nri-pod", Namespace: "ns", Name: "nri", SandboxID: "sb10", CgroupID: 91, CgroupPath: "/kubepods/podnri2"}
	if err := g.JoinUnselected(next); err != nil {
		t.Fatal(err)
	}
	s.inputEpoch.Add(1)
	s.bindPods(t.Context())
	g.wait()
	s.mu.RLock()
	got, ok := s.podCgroups[90]
	s.mu.RUnlock()
	if !ok || got.PodUID != "nri-pod" || got.Namespace != "ns" || got.PodName != "nri" || got.CgroupPath != "/kubepods/podnri" {
		t.Fatalf("a new join dropped the failed release's owner from the index: %+v %v", got, ok)
	}
	if b, ok := g.bindingFor(90); !ok || b.PodUID != "nri-pod" {
		t.Fatalf("the gate fallback lost the failed release's owner: %+v %v", b, ok)
	}
	// The gone proof retires it.
	g.gone = func(id uint64) bool { return id == 90 }
	s.inputEpoch.Add(1)
	s.bindPods(t.Context())
	s.mu.RLock()
	_, ok = s.podCgroups[90]
	s.mu.RUnlock()
	g.podMu.Lock()
	left := len(g.unreleased)
	g.podMu.Unlock()
	if ok || left != 0 {
		t.Fatalf("a gone cgroup stays: indexed %v, unreleased %d", ok, left)
	}
}

// CodeRabbit #1165 4806793402: a cached mirror claim is checked again,
// uncached, before the static pod is unmarked: a second claimant that
// appeared since (no epoch bump) blocks the unmark (fail-closed).
func TestStaticUnmarkRechecksTheMirrorClaim(t *testing.T) {
	b := newFakeGateBackend()
	s, client := gateTestServiceClient(t, b)
	kube := s.options.Kubernetes.(*kubefake.Clientset)
	for _, o := range []runtime.Object{&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "evil"}}, mirrorPod("ns", "static-node", "mirror-uid")} {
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
	s.bindPods(t.Context()) // caches the single genuine claim at epoch 10
	g.wait()
	// A second claimant appears without an epoch bump; the last policy goes.
	if err := kube.Tracker().Add(mirrorPod("evil", "x", "evil-uid")); err != nil {
		t.Fatal(err)
	}
	deletePolicy(t, client, "priv")
	if err := s.Controller.InitialSync(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.bindPods(t.Context()) // the same epoch: the cached claim
	g.wait()
	if b.rec("static-uid") == nil {
		t.Fatal("a stale cached mirror claim unmarked the static pod")
	}
}

// rev-c LOW (coderabbit-1165-r2-review-s3.md): a released entry with a
// pending release but no cgroup holds nothing the index needs: a new join
// does not keep it, and prune drops one already kept.
func TestUnreleasedWithoutCgroupsGoes(t *testing.T) {
	b := newFakeGateBackend()
	g := newPodGate(t.Context(), b, func(uint64) bool { return false })
	sb := testSandbox("sb0")
	sb.CgroupID, sb.CgroupPath = 0, ""
	if err := g.JoinUnselected(sb); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	b.releaseErr = errors.New("map busy")
	b.mu.Unlock()
	if err := g.ReleaseSandbox(t.Context(), sb, soon()); err == nil {
		t.Fatal("setup: the release must fail")
	}
	g.podMu.Lock()
	old := g.pods["pod-uid"]
	g.podMu.Unlock()
	if err := g.JoinUnselected(testSandbox("sb1")); err != nil {
		t.Fatal(err)
	}
	g.podMu.Lock()
	kept := len(g.unreleased)
	// One kept before this fix: prune must drop it too.
	g.unreleased = map[types.UID][]*gatePod{"pod-uid": {old}}
	g.podMu.Unlock()
	if kept != 0 {
		t.Fatalf("a join kept an unreleased entry with no cgroup: %d", kept)
	}
	g.prune()
	g.podMu.Lock()
	left := len(g.unreleased)
	g.podMu.Unlock()
	if left != 0 {
		t.Fatalf("prune kept an unreleased entry with no cgroup: %d", left)
	}
	g.wait()
}
