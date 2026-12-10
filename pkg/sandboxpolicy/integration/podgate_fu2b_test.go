package integration

import (
	"context"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	kubefake "k8s.io/client-go/kubernetes/fake"
)

// S3 follow-up (coderabbit-1165-review-s3.md LOW, "a refresh can still bind
// a retired cgroup"): a refresh's merge records cgroup 77 in sent, and an
// older unmark covering 77 is queued while its BindPodsAt runs. The unmark
// never runs between the merge and the write (writeMu): it runs after the
// newer bind, so it cannot retire 77 while the backend still holds it.
// Whatever the order, a cgroup the backend's record holds stays an owner.
func TestRefreshMergeBindWindowIsClosed(t *testing.T) {
	b, s, _ := deselectService(t)
	g := s.gate.Load()
	first := *s.podSeq
	older := sandboxpolicy.Seq{Config: first.Config, Input: 2}
	b.onBindAt = func() {
		b.onBindAt = nil
		// After the merge recorded 77: an older Unselected unmark is queued.
		g.unmarkDeselected("pod-uid", older)
		// Wait, by state and not by time (rev-a LOW 1), until its worker
		// either runs the unmark during the refresh's write or is parked
		// on writeMu behind it: one of the two always happens.
		for deadline := time.Now().Add(10 * time.Second); b.count("UnmarkPod") == 0 && !drainParkedOnWriteMu(g); runtime.Gosched() {
			if time.Now().After(deadline) {
				t.Error("the unmark's worker neither ran nor waited for writeMu")
				break
			}
		}
		b.record("BindPodsAt-end")
	}
	s.inputEpoch.Store(3)
	s.bindPods(t.Context())
	g.wait()
	if s.podSeq.Compare(older) != sandboxpolicy.SeqNewer {
		t.Fatalf("setup: the refresh %+v must be newer than the unmark %+v", *s.podSeq, older)
	}
	calls := b.callNames()
	if end, unmark := slices.Index(calls, "BindPodsAt-end"), slices.Index(calls, "UnmarkPod"); unmark >= 0 && unmark < end {
		t.Fatalf("the unmark ran between the refresh's merge and its write: %v", calls)
	}
	g.podMu.Lock()
	owners := g.ownersLocked("pod-uid", 0)
	g.podMu.Unlock()
	if r := b.rec("pod-uid"); r != nil && !slices.Contains(owners, r.cgroup) {
		t.Fatalf("the backend holds cgroup %d, which the gate retired (owners %v): a release would leak it (%v)", r.cgroup, owners, calls)
	}
}

// drainParkedOnWriteMu reports whether a worker of gate g (podGate.drain,
// whose receiver the traceback prints) is blocked in writeMu.RLock, or polls
// for it in readLock (a refuseBusy job: fu1270 overrun r2).
func drainParkedOnWriteMu(g *podGate) bool {
	buf := make([]byte, 1<<22)
	buf = buf[:runtime.Stack(buf, true)]
	self := fmt.Sprintf("(*podGate).drain(%p", g)
	for _, stack := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(stack, self) && (strings.Contains(stack, "(*RWMutex).RLock") || strings.Contains(stack, "(*podGate).readLock")) {
			return true
		}
	}
	return false
}

// staticMirrorPod is an API pod on this node that claims kubelet UID kubelet.
func staticMirrorPod(name string, uid, kubelet types.UID) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ns", UID: uid, Annotations: map[string]string{corev1.MirrorPodAnnotationKey: string(kubelet), sandboxpolicy.ConfigSourceAnnotation: "file"}},
		Spec: corev1.PodSpec{NodeName: "node", Containers: []corev1.Container{{Name: "app"}}}, Status: corev1.PodStatus{Phase: corev1.PodRunning}}
}

// deselectStatics joins n static pods (kubelet UIDs static-<i>), each with
// its mirror pod, deletes the last policy and runs a newer refresh. It
// returns the pod lists that refresh made, and whether every static pod was
// unmarked.
func deselectStatics(t *testing.T, n int) (int, bool) {
	t.Helper()
	b := newFakeGateBackend()
	s, client := gateTestServiceClient(t, b)
	kube := s.options.Kubernetes.(*kubefake.Clientset)
	for i := range n {
		if err := kube.Tracker().Add(staticMirrorPod(fmt.Sprintf("static-%d-node", i), types.UID(fmt.Sprintf("mirror-%d", i)), types.UID(fmt.Sprintf("static-%d", i)))); err != nil {
			t.Fatal(err)
		}
	}
	s.inputEpoch.Store(1)
	if err := s.enableStartGate(t.Context(), startGateSyscalls()); err != nil {
		t.Fatal(err)
	}
	g := s.gate.Load()
	for i := range n {
		sb := gateSandbox{UID: types.UID(fmt.Sprintf("static-%d", i)), Namespace: "ns", Name: fmt.Sprintf("static-%d-node", i), SandboxID: fmt.Sprintf("sb%d", i),
			CgroupID: uint64(95 + i), CgroupPath: fmt.Sprintf("/kubepods/podstatic_%d", i), Static: true}
		if _, err := g.JoinAndMark(t.Context(), sb, selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce)), soon()); err != nil {
			t.Fatal(err)
		}
	}
	deletePolicy(t, client, "priv")
	lists := func() int {
		count := 0
		for _, a := range kube.Actions() {
			if a.GetVerb() == "list" && a.GetResource().Resource == "pods" {
				count++
			}
		}
		return count
	}
	s.inputEpoch.Store(10)
	before := lists()
	resync(t, s)
	all := true
	for i := range n {
		all = all && b.rec(types.UID(fmt.Sprintf("static-%d", i))) == nil
	}
	return lists() - before, all
}

// S3 follow-up (coderabbit-1165-r2-review-s3.md LOW): the uncached mirror
// re-read before a static pod's unmark is one read per refresh, whatever
// the number of static pods it unmarks.
func TestStaticUnmarkRereadIsBatched(t *testing.T) {
	one, ok := deselectStatics(t, 1)
	if !ok {
		t.Fatal("setup: the static pod was not unmarked")
	}
	three, ok := deselectStatics(t, 3)
	if !ok {
		t.Fatal("three static pods: not all unmarked")
	}
	if three != one {
		t.Fatalf("pod lists of a refresh that unmarks 3 static pods: %d, with one: %d; the re-read must be one per refresh", three, one)
	}
}

// Re-merge review v1 F3: close after every worker stopped is done, even
// with a ctx that has ended (Close's budget spent by the steps before it).
// The wait's select must not pick ctx.Done over workers that are gone.
func TestPodGateCloseAfterWorkersStoppedIsDone(t *testing.T) {
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	for i := range 200 {
		b := newFakeGateBackend()
		g := newPodGate(t.Context(), b, nil)
		if _, err := g.JoinAndMark(t.Context(), testSandbox("A"), selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce)), soon()); err != nil {
			t.Fatal(err)
		}
		g.wait()
		if err := g.close(ended); err != nil {
			t.Fatalf("run %d: close reported stopped workers as running: %v", i, err)
		}
	}
}
