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
)

// TestPodPresentReadsTheAPI (SUB-10285 #1456 review): PodPresent is set on
// every node with a Kubernetes client (an exec-only node too, F1) and reads
// the pod and its namespace from the API, never a cache whose labels can lag
// it. A pod of that UID is present with both label sets; a deleted pod or
// one of another UID is gone; a pod or a namespace read error is unknown.
func TestPodPresentReadsTheAPI(t *testing.T) {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "ns", UID: "uid-a", Labels: map[string]string{"app": "a"}}, Spec: corev1.PodSpec{NodeName: "node"}}
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns", Labels: map[string]string{"team": "blue"}}}
	client := kubefake.NewSimpleClientset(pod, ns)
	present := (&Service{options: ServiceOptions{Kubernetes: client, NodeName: "node"}}).podPresent()
	if present == nil {
		t.Fatal("no PodPresent with a client: fork refusals are not kept (F1)")
	}
	ctx := t.Context()
	if l, nl, ok, err := present(ctx, "ns", "a", "uid-a"); err != nil || !ok || l["app"] != "a" || nl["team"] != "blue" {
		t.Fatalf("present: %v %v %v %v, want the API's pod and namespace labels", l, nl, ok, err)
	}
	for _, c := range []struct{ name, pod, uid string }{{"another UID", "a", "uid-old"}, {"deleted", "gone", "uid-gone"}} {
		if _, _, ok, err := present(ctx, "ns", c.pod, types.UID(c.uid)); err != nil || ok {
			t.Errorf("%s: %v %v, want gone", c.name, ok, err)
		}
	}
	client.PrependReactor("get", "namespaces", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, errors.New("api down") })
	if _, _, ok, err := present(ctx, "ns", "a", "uid-a"); err == nil || ok {
		t.Errorf("a namespace read error answered %v instead of unknown", ok)
	}
	client.PrependReactor("get", "pods", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, errors.New("api down") })
	if _, _, _, err := present(ctx, "ns", "gone", "uid-gone"); err == nil {
		t.Error("a pod read error answered instead of unknown")
	}
	if (&Service{}).podPresent() != nil {
		t.Fatal("no client: want nil")
	}
}
