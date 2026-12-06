package integration

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
)

// Owner batch 8 (Copilot #1165 4790513686): a refresh that authoritatively
// classifies a still-scheduled, bound pod Unselected unmarks it, at its
// classification's sequence; an informer miss, an Unknown classification
// and a newer selection keep the binding.

// deselectService is gateTestService with the start gate on, a second
// scheduled pod (pod2-uid, cgroup 78), both bound by a first refresh.
func deselectService(t *testing.T) (*fakeGateBackend, *Service, *dynamicfake.FakeDynamicClient) {
	t.Helper()
	b := newFakeGateBackend()
	s, client := gateTestServiceClient(t, b)
	pod2 := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod2", Namespace: "ns", UID: "pod2-uid"}, Spec: corev1.PodSpec{NodeName: "node", Containers: []corev1.Container{{Name: "app"}}},
		Status: corev1.PodStatus{Phase: corev1.PodPending, QOSClass: corev1.PodQOSBestEffort}}
	if err := s.options.Kubernetes.(*kubefake.Clientset).Tracker().Add(pod2); err != nil {
		t.Fatal(err)
	}
	first := s.podCgroupID
	s.podCgroupID = func(path string) (uint64, error) {
		if strings.HasSuffix(path, "-podpod2_uid.slice") {
			return 78, nil
		}
		return first(path)
	}
	s.inputEpoch.Store(1)
	if err := s.enableStartGate(t.Context(), startGateSyscalls()); err != nil {
		t.Fatal(err)
	}
	s.bindPods(t.Context())
	s.gate.Load().wait()
	if b.rec("pod-uid") == nil || b.rec("pod2-uid") == nil {
		t.Fatalf("the first refresh did not bind both pods: %v", b.callNames())
	}
	return b, s, client
}

// resync makes the controller read the policies again (a new configSeq),
// bumps the input epoch, and runs one refresh.
func resync(t *testing.T, s *Service) {
	t.Helper()
	if err := s.Controller.InitialSync(t.Context()); err != nil {
		// A policy with an error is reported, and still in the snapshot.
		t.Logf("sync: %v", err)
	}
	s.inputEpoch.Add(1)
	s.bindPods(t.Context())
	s.gate.Load().wait()
}

func setPolicy(t *testing.T, client *dynamicfake.FakeDynamicClient, name string, selector map[string]any) {
	t.Helper()
	p := &unstructured.Unstructured{Object: map[string]any{"apiVersion": api.SchemeGroupVersion.String(), "kind": "SandboxPolicy", "metadata": map[string]any{"name": name, "namespace": "ns", "uid": name + "-uid", "generation": int64(1)}, "spec": map[string]any{"selector": map[string]any{"podSelector": selector}, "mode": "enforce", "containers": []any{"*"}, "privilege": map[string]any{"default": "allow", "rules": []any{map[string]any{"name": "no-chroot", "action": "deny", "target": map[string]any{"syscall": []any{"chroot"}}}}}}}}
	res := client.Resource(sandboxpolicy.PolicyGVR).Namespace("ns")
	if _, err := res.Get(t.Context(), name, metav1.GetOptions{}); err == nil {
		if _, err := res.Update(t.Context(), p, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		return
	}
	if _, err := res.Create(t.Context(), p, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
}

func deletePolicy(t *testing.T, client *dynamicfake.FakeDynamicClient, name string) {
	t.Helper()
	if err := client.Resource(sandboxpolicy.PolicyGVR).Namespace("ns").Delete(t.Context(), name, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
}

func TestDeselectLastPolicyDeletedUnmarks(t *testing.T) {
	b, s, client := deselectService(t)
	deletePolicy(t, client, "priv")
	resync(t, s)
	if b.rec("pod-uid") != nil || b.rec("pod2-uid") != nil {
		t.Fatalf("the last policy was deleted, the bindings stay: %v", b.callNames())
	}
	// Done once: the next refresh sends no unmark again.
	n := b.count("UnmarkPod")
	resync(t, s)
	if n != 2 || b.count("UnmarkPod") != n {
		t.Fatalf("unmarks: %d, then %d (%v)", n, b.count("UnmarkPod"), b.callNames())
	}
}

func TestDeselectByLabelUnmarks(t *testing.T) {
	b, s, client := deselectService(t)
	// The policy selects app=web; only pod2 carries it.
	setPolicy(t, client, "priv", map[string]any{"matchLabels": map[string]any{"app": "web"}})
	kube := s.options.Kubernetes.(*kubefake.Clientset)
	pod2, err := kube.CoreV1().Pods("ns").Get(t.Context(), "pod2", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pod2.Labels = map[string]string{"app": "web"}
	if _, err := kube.CoreV1().Pods("ns").Update(t.Context(), pod2, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	resync(t, s)
	if b.rec("pod-uid") != nil {
		t.Fatalf("a pod the policy no longer selects keeps its binding: %v", b.callNames())
	}
	if b.rec("pod2-uid") == nil {
		t.Fatalf("a pod the policy still selects was unmarked: %v", b.callNames())
	}
}

func TestDeselectInformerMissKeeps(t *testing.T) {
	b, s, client := deselectService(t)
	// pod2 is no longer listed (an informer miss) when the policy goes:
	// only pod-uid, still listed and Unselected, is unmarked.
	kube := s.options.Kubernetes.(*kubefake.Clientset)
	if err := kube.Tracker().Delete(corev1.SchemeGroupVersion.WithResource("pods"), "ns", "pod2", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	deletePolicy(t, client, "priv")
	resync(t, s)
	if b.rec("pod2-uid") == nil {
		t.Fatalf("an informer miss removed the binding: %v", b.callNames())
	}
	if b.rec("pod-uid") != nil {
		t.Fatalf("the listed Unselected pod keeps its binding: %v", b.callNames())
	}
}

func TestDeselectUnknownKeeps(t *testing.T) {
	b, s, client := deselectService(t)
	// The selecting policy goes and a policy in scope with an error comes:
	// both pods are Unknown, and keep their bindings.
	deletePolicy(t, client, "priv")
	setPolicy(t, client, "broken", map[string]any{"matchExpressions": []any{map[string]any{"key": "app", "operator": "Bogus", "values": []any{"x"}}}})
	resync(t, s)
	// Planless: at most a keep entry (Plan{}, no policy), which a pod an
	// earlier call listed gets while uncertain (PR #1231 CodeRabbit
	// 4813948238).
	plans, _, ok := s.Controller.PodPlansAt(s.podPods)
	if !ok {
		t.Fatalf("the configuration must be known (Unknown, not a config error): %v", plans)
	}
	for uid, plan := range plans {
		if len(plan.Policies) != 0 || len(plan.Absent) != 0 {
			t.Fatalf("pod %s must be planless (Unknown): %+v", uid, plan)
		}
	}
	if b.rec("pod-uid") == nil || b.rec("pod2-uid") == nil || b.count("UnmarkPod") != 0 {
		t.Fatalf("an Unknown classification unmarked a pod: %v", b.callNames())
	}
	// The broken policy goes: both are Unselected now.
	deletePolicy(t, client, "broken")
	resync(t, s)
	if b.rec("pod-uid") != nil || b.rec("pod2-uid") != nil {
		t.Fatalf("Unselected pods keep their bindings: %v", b.callNames())
	}
}

func TestDeselectNewerSelectionWins(t *testing.T) {
	t.Run("marked newer before the refresh", func(t *testing.T) {
		b, s, client := deselectService(t)
		// An NRI classification far newer than the refresh selects pod-uid.
		newer := sandboxpolicy.Seq{Config: 1 << 40, Input: 1 << 40}
		g := s.gate.Load()
		if _, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), selected(newer, gatePolicy("p1", api.ModeEnforce)), soon()); err != nil {
			t.Fatal(err)
		}
		deletePolicy(t, client, "priv")
		resync(t, s)
		if r := b.rec("pod-uid"); r == nil || r.seq != newer {
			t.Fatalf("an older Unselected removed a newer mark: %+v (%v)", r, b.callNames())
		}
		if b.rec("pod2-uid") != nil {
			t.Fatalf("the Unselected pod keeps its binding: %v", b.callNames())
		}
	})
	t.Run("bound newer while the unmark is queued", func(t *testing.T) {
		b, s, client := deselectService(t)
		g := s.gate.Load()
		deletePolicy(t, client, "priv")
		if err := s.Controller.InitialSync(t.Context()); err != nil {
			t.Fatal(err)
		}
		// During the deselecting refresh's write, a mark job for pod-uid is
		// queued; it runs after the write and is held, so the refresh's
		// unmark is queued behind it.
		hold, entered := make(chan struct{}), make(chan struct{}, 4)
		b.mu.Lock()
		b.markGate, b.markEntered = hold, entered
		b.mu.Unlock()
		marked := make(chan error, 1)
		b.onBindAt = func() {
			b.onBindAt = nil
			go func() {
				_, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p9", api.ModeEnforce)), soon())
				marked <- err
			}()
			for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
				g.podMu.Lock()
				w := g.workers["pod-uid"]
				in := w != nil && (w.current != nil || len(w.queue) > 0)
				g.podMu.Unlock()
				if in {
					break
				}
				if time.Now().After(deadline) {
					t.Error("the mark job was not queued")
					break
				}
			}
		}
		s.inputEpoch.Add(1)
		s.bindPods(t.Context()) // queues the unmarks of pod-uid (behind the mark) and pod2
		<-entered
		waitQueued(t, g, "pod-uid", 1)
		// The policy is back: a newer refresh selects and binds pod-uid
		// again while its unmark is still queued.
		setPolicy(t, client, "priv", map[string]any{})
		if err := s.Controller.InitialSync(t.Context()); err != nil {
			t.Fatal(err)
		}
		s.inputEpoch.Add(1)
		refreshed := make(chan struct{})
		go func() {
			s.bindPods(t.Context())
			close(refreshed)
		}()
		// Wait until the refresh waits for podGate.writeMu (TryRLock fails
		// once a writer waits): a waiting writer goes before the worker's
		// next job, so the newer bind is written before the queued unmark
		// runs.
		for g.writeMu.TryRLock() {
			g.writeMu.RUnlock()
			time.Sleep(time.Millisecond)
		}
		close(hold)
		<-refreshed
		<-marked
		g.wait()
		if r := b.rec("pod-uid"); r == nil || r.seq != *s.podSeq {
			t.Fatalf("an older Unselected removed a newer selection: %+v (%v)", r, b.callNames())
		}
		if b.rec("pod2-uid") == nil {
			// pod2 was unmarked, then the newer refresh bound it again.
			t.Fatalf("pod2 is selected again and must be bound: %v", b.callNames())
		}
		b.mu.Lock()
		calls := slices.Clone(b.calls)
		b.mu.Unlock()
		if bind, unmark := slices.Index(calls, "BindPodsAt 3/3"), slices.Index(calls, "UnmarkPod pod-uid 2/2"); bind < 0 || unmark < bind {
			t.Fatalf("the queued unmark must run after the newer bind (and be refused): %v", calls)
		}
	})
}
