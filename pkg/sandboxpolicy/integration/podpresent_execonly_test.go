package integration

import (
	"errors"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	kubefake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"
)

// TestPodPresentOnExecOnlyNode (SUB-10285 #1456 review): a node with no
// privilege, network or file image still gets PodPresent, so a Strict
// fork-at-start refusal is kept between restarts (F1). No slot-section
// informer is built. A pod the informer holds with the same UID is present
// with its labels; anything else is proven against the API: a pod the
// informer has not seen yet (lag, or not synced) is present, a deleted pod
// or one of another UID is gone, and an API error is unknown.
func TestPodPresentOnExecOnlyNode(t *testing.T) {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "ns", UID: "uid-a", Labels: map[string]string{"app": "a"}}, Spec: corev1.PodSpec{NodeName: "node"}}
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns", Labels: map[string]string{"team": "blue"}}}
	client := kubefake.NewSimpleClientset(pod, ns)
	s := &Service{options: ServiceOptions{Kubernetes: client, NodeName: "node"}}
	s.nodeInformers()
	if s.pods != nil || s.namespaces != nil {
		t.Fatal("an exec-only node built the slot-section informers")
	}
	present := s.podPresent()
	if present == nil {
		t.Fatal("an exec-only node has no PodPresent: fork refusals are not kept (F1)")
	}
	ctx := t.Context()
	// Not synced: the API answers.
	if l, _, ok, err := present(ctx, "ns", "a", "uid-a", false); err != nil || !ok || l["app"] != "a" {
		t.Fatalf("unsynced: %v %v %v, want present from the API", l, ok, err)
	}
	s.presence.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), s.presence.Core().V1().Pods().Informer().HasSynced) {
		t.Fatal("not synced")
	}
	// The cache answers with its labels; fromAPI reads the API's, which a
	// cache that lags may not have yet (CodeRabbit #1456).
	relabelled := pod.DeepCopy()
	relabelled.Labels = map[string]string{"app": "new"}
	// The API answers a GET with the new labels; no watch event reaches
	// the informer, so it keeps the old ones.
	client.PrependReactor("get", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		return a.(k8stesting.GetAction).GetName() == "a", relabelled, nil
	})
	if l, _, ok, err := present(ctx, "ns", "a", "uid-a", false); err != nil || !ok || l["app"] != "a" {
		t.Fatalf("cache: %v %v %v, want the cached labels", l, ok, err)
	}
	// fromAPI also reads the namespace's labels from the API (#1456 review).
	if l, nl, ok, err := present(ctx, "ns", "a", "uid-a", true); err != nil || !ok || l["app"] != "new" || nl["team"] != "blue" {
		t.Fatalf("fromAPI: %v %v %v %v, want the API's pod and namespace labels", l, nl, ok, err)
	}
	// A pod the synced informer has not seen yet (it lags the API).
	late := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "b", Namespace: "ns", UID: "uid-b"}, Spec: corev1.PodSpec{NodeName: "node"}}
	if err := s.presence.Core().V1().Pods().Informer().GetStore().Delete(pod); err != nil {
		t.Fatal(err)
	}
	if err := client.Tracker().Add(late); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, pod string
		uid       string
		want      bool
	}{{"lagging informer, pod in the API", "a", "uid-a", true}, {"new pod not yet cached", "b", "uid-b", true}, {"another UID", "a", "uid-old", false}, {"deleted", "gone", "uid-gone", false}} {
		if _, _, ok, err := present(ctx, "ns", c.pod, types.UID(c.uid), false); err != nil || ok != c.want {
			t.Errorf("%s: %v %v, want %v", c.name, ok, err, c.want)
		}
	}
	// A namespace read error is unknown too.
	client.PrependReactor("get", "namespaces", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, errors.New("api down") })
	if _, _, ok, err := present(ctx, "ns", "a", "uid-a", true); err == nil || ok {
		t.Errorf("a namespace read error answered %v instead of unknown", ok)
	}
	// An API error is unknown.
	client.PrependReactor("get", "pods", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, errors.New("api down") })
	if _, _, _, err := present(ctx, "ns", "gone", "uid-gone", false); err == nil {
		t.Error("an API error answered instead of unknown")
	}
	// Without a Kubernetes client: nil, no record is kept.
	if (&Service{}).podPresent() != nil {
		t.Fatal("no client, no informer: want nil")
	}
}
