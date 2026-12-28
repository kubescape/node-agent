package integration

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kubefake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/tools/cache"
)

// TestPodPresentOnExecOnlyNode (SUB-10285 #1456 review): a node with no
// privilege, network or file image still gets PodPresent, so a Strict
// fork-at-start refusal is kept between restarts (F1). Before its informer
// synced it answers unknown (an error keeps the record); then it lists the
// node's pods only, by UID. No slot-section informer is built.
func TestPodPresentOnExecOnlyNode(t *testing.T) {
	client := kubefake.NewSimpleClientset(
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "ns", UID: "uid-a"}, Spec: corev1.PodSpec{NodeName: "node"}},
	)
	s := &Service{options: ServiceOptions{Kubernetes: client, NodeName: "node"}}
	s.nodeInformers()
	if s.pods != nil || s.namespaces != nil {
		t.Fatal("an exec-only node built the slot-section informers")
	}
	present := s.podPresent()
	if present == nil {
		t.Fatal("an exec-only node has no PodPresent: fork refusals are not kept (F1)")
	}
	if _, err := present("uid-a"); err == nil {
		t.Fatal("an unsynced informer answered instead of unknown")
	}
	s.presence.Start(t.Context().Done())
	if !cache.WaitForCacheSync(t.Context().Done(), s.presence.Core().V1().Pods().Informer().HasSynced) {
		t.Fatal("not synced")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		ok, err := present("uid-a")
		if err == nil && ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("uid-a: %v %v, want present", ok, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if ok, err := present("uid-other"); err != nil || ok {
		t.Fatalf("an unknown UID: %v %v, want absent", ok, err)
	}
	// Without a Kubernetes client: nil, no record is kept.
	if (&Service{}).podPresent() != nil {
		t.Fatal("no client, no informer: want nil")
	}
}
