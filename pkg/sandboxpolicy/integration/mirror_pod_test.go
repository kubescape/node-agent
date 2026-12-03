package integration

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

const (
	// mirrorAPIUID is the API server's UID of a mirror pod; mirrorKubeletUID
	// is the kubelet's UID of its static pod (an md5 config hash), which the
	// mirror annotation, the runtime labels and the pod cgroup carry.
	mirrorAPIUID     = "55555555-5555-4555-8555-555555555555"
	mirrorKubeletUID = "0123456789abcdef0123456789abcdef"
)

// mirrorFixtures is bindingFixtures for a mirror pod: the runtime reports
// runtimeUID for every container, and the containers live in the kubelet
// pod cgroup of mirrorKubeletUID.
func mirrorFixtures(annotation, runtimeUID string) (*corev1.Pod, *corev1.Namespace, []*containercollection.Container) {
	pod, ns, containers := bindingFixtures()
	pod.UID = mirrorAPIUID
	pod.Annotations = map[string]string{corev1.MirrorPodAnnotationKey: annotation}
	for _, c := range containers {
		c.K8s.PodUID = runtimeUID
		c.CgroupV2 = "/kubepods/burstable/pod" + mirrorKubeletUID + "/" + c.Runtime.ContainerID
	}
	return pod, ns, containers
}

// The runtime names a mirror pod's containers after the kubelet's UID (CRI
// labels and sandbox annotations), not the API UID. The census correlates
// them through the mirror annotation, keeps the API UID as the binding's pod
// identity and carries the kubelet UID as an unproven claim. An IG that
// reports the API UID is handled the same way.
func TestFenceCensusCorrelatesMirrorPodByKubeletUID(t *testing.T) {
	for _, runtimeUID := range []string{mirrorKubeletUID, mirrorAPIUID} {
		t.Run(runtimeUID, func(t *testing.T) {
			pod, ns, containers := mirrorFixtures(mirrorKubeletUID, runtimeUID)
			client := fake.NewSimpleClientset(pod, ns)
			census, err := SnapshotFenceBindingsFromContainers(t.Context(), client, containers, "node")
			if err != nil || len(census.Members) != 3 {
				t.Fatalf("mirror pod refused the census: %+v %v", census, err)
			}
			for _, b := range census.Members {
				if b.PodUID != mirrorAPIUID || b.KubeletPodUID != mirrorKubeletUID || b.Namespace != "ns" || b.PodName != "pod" {
					t.Fatalf("mirror binding identity: %+v", b)
				}
			}
			selected, err := SnapshotSelectedBindingsFromContainers(t.Context(), client, containers, "node", func(b sandboxpolicy.Binding) bool { return b.ContainerName == "app" })
			if err != nil || len(selected) != 1 || selected[0].KubeletPodUID != mirrorKubeletUID {
				t.Fatalf("selected mirror binding: %+v %v", selected, err)
			}
		})
	}
}

// A runtime pod UID that is neither the API UID nor the mirror annotation is
// a metadata contradiction, as for any pod: the snapshot is refused. A pod
// without the annotation never gets a kubelet UID.
func TestFenceCensusMirrorContradictionsFailClosed(t *testing.T) {
	pod, ns, containers := mirrorFixtures(mirrorKubeletUID, "fedcba9876543210fedcba9876543210")
	if census, err := SnapshotFenceBindingsFromContainers(t.Context(), fake.NewSimpleClientset(pod, ns), containers, "node"); err == nil || len(census.Members) != 0 {
		t.Fatalf("contradicting runtime UID accepted: %+v %v", census, err)
	}
	// The annotation names another value than the runtime reports.
	pod, ns, containers = mirrorFixtures("fedcba9876543210fedcba9876543210", mirrorKubeletUID)
	if census, err := SnapshotFenceBindingsFromContainers(t.Context(), fake.NewSimpleClientset(pod, ns), containers, "node"); err == nil || len(census.Members) != 0 {
		t.Fatalf("annotation that disagrees with the runtime accepted: %+v %v", census, err)
	}
	// No annotation: the kubelet UID reported by the runtime is a mismatch.
	pod, ns, containers = mirrorFixtures(mirrorKubeletUID, mirrorKubeletUID)
	pod.Annotations = nil
	if census, err := SnapshotFenceBindingsFromContainers(t.Context(), fake.NewSimpleClientset(pod, ns), containers, "node"); err == nil || len(census.Members) != 0 {
		t.Fatalf("kubelet UID accepted without the mirror annotation: %+v %v", census, err)
	}
	pod, ns, containers = bindingFixtures()
	census, err := SnapshotFenceBindingsFromContainers(t.Context(), fake.NewSimpleClientset(pod, ns), containers, "node")
	if err != nil || len(census.Members) != 3 {
		t.Fatalf("normal pod census: %+v %v", census, err)
	}
	for _, b := range census.Members {
		if b.KubeletPodUID != "" {
			t.Fatalf("normal pod got a kubelet UID: %+v", b)
		}
	}
}

// A selected mirror pod container that kubelet has not reported Running yet
// is pending (found through the annotation), not treated as a deleted pod.
func TestSelectedMirrorPodUncorrelatedIsPending(t *testing.T) {
	pod, ns, containers := mirrorFixtures(mirrorKubeletUID, mirrorKubeletUID)
	pod.Spec.Containers = append(pod.Spec.Containers, corev1.Container{Name: "late"})
	late := *containers[0]
	late.Runtime.ContainerID = strings.Repeat("e", 64)
	late.K8s.ContainerName = "late"
	late.CgroupID = 200
	selected := func(b sandboxpolicy.Binding) bool { return b.ContainerName == "late" }
	bindings, err := SnapshotSelectedBindingsFromContainers(t.Context(), fake.NewSimpleClientset(pod, ns), append(containers, &late), "node", selected)
	var pending *sandboxpolicy.BindingPendingError
	if !errors.As(err, &pending) || pending.Containers != 1 || len(bindings) != 0 {
		t.Fatalf("selected mirror container not pending: %+v %v", bindings, err)
	}
	census, err := SnapshotSelectedFenceBindingsFromContainers(t.Context(), fake.NewSimpleClientset(pod, ns), append(containers, &late), "node", selected)
	if !errors.As(err, &pending) || len(pending.Live) != 1 || pending.Live[0].ContainerID != late.Runtime.ContainerID {
		t.Fatalf("selected mirror container not pending in the census: %+v %v", census, err)
	}
}

// Two pods claiming the same kubelet UID make an uncorrelated container's
// pod undecidable: it stays pending (fail closed), never settled.
func TestSelectedMirrorPodAmbiguousClaimIsPending(t *testing.T) {
	pod, ns, containers := mirrorFixtures(mirrorKubeletUID, mirrorKubeletUID)
	pod.Spec.Containers = append(pod.Spec.Containers, corev1.Container{Name: "late"})
	twin := pod.DeepCopy()
	twin.Name, twin.UID, twin.Status = "twin", "88888888-8888-4888-8888-888888888888", corev1.PodStatus{}
	late := *containers[0]
	late.Runtime.ContainerID = strings.Repeat("e", 64)
	late.K8s.ContainerName = "late"
	late.CgroupID = 200
	selected := func(b sandboxpolicy.Binding) bool { return b.PodName == "nothing" }
	_, err := SnapshotSelectedBindingsFromContainers(t.Context(), fake.NewSimpleClientset(pod, twin, ns), append(containers, &late), "node", selected)
	var pending *sandboxpolicy.BindingPendingError
	if !errors.As(err, &pending) || pending.Containers != 1 {
		t.Fatalf("ambiguous mirror claim settled: %v", err)
	}
}

// A normal pod's container whose runtime reports no pod UID is not
// correlated: the empty UID is never taken for the pod. Only a mirror pod's
// kubelet UID, which is never empty, stands in for the API UID.
func TestFenceCensusEmptyRuntimePodUIDFailsClosed(t *testing.T) {
	pod, ns, containers := bindingFixtures()
	for _, c := range containers {
		c.K8s.PodUID = ""
	}
	if census, err := SnapshotFenceBindingsFromContainers(t.Context(), fake.NewSimpleClientset(pod, ns), containers, "node"); err == nil || len(census.Members) != 0 {
		t.Fatalf("empty runtime pod UID correlated: %+v %v", census, err)
	}
	all := func(sandboxpolicy.Binding) bool { return true }
	if bindings, err := SnapshotSelectedBindingsFromContainers(t.Context(), fake.NewSimpleClientset(pod, ns), containers, "node", all); err == nil || len(bindings) != 0 {
		t.Fatalf("empty runtime pod UID correlated in a selected snapshot: %+v %v", bindings, err)
	}
}

// A pod that claims a mirror pod's kubelet UID under another name is not
// that container's pod: with the real mirror pod absent, the uncorrelated
// container stays pending (undecided), never settled by the forged pod's
// labels.
func TestSelectedMirrorPodForgedClaimIsPending(t *testing.T) {
	// Another name in the container's namespace, and the container's name in
	// another namespace.
	for _, at := range []struct{ namespace, name string }{{"ns", "forged"}, {"other", "pod"}} {
		t.Run(at.namespace+"/"+at.name, func(t *testing.T) {
			_, ns, containers := mirrorFixtures(mirrorKubeletUID, mirrorKubeletUID)
			other := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "other", Labels: map[string]string{"team": "red"}}}
			forged := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: at.name, Namespace: at.namespace, UID: "99999999-9999-4999-8999-999999999999", Labels: map[string]string{"app": "forged"}, Annotations: map[string]string{corev1.MirrorPodAnnotationKey: mirrorKubeletUID}}, Spec: corev1.PodSpec{NodeName: "node", Containers: []corev1.Container{{Name: "app"}}}}
			// The real static pod's labels; neither the forged pod nor IG's
			// stale labels carry them.
			selected := func(b sandboxpolicy.Binding) bool { return b.PodLabels["app"] == "current" }
			bindings, err := SnapshotSelectedBindingsFromContainers(t.Context(), fake.NewSimpleClientset(forged, ns, other), containers, "node", selected)
			var pending *sandboxpolicy.BindingPendingError
			if !errors.As(err, &pending) || pending.Containers != len(containers) || len(bindings) != 0 {
				t.Fatalf("forged mirror claim settled the containers: %+v %v", bindings, err)
			}
			census, err := SnapshotSelectedFenceBindingsFromContainers(t.Context(), fake.NewSimpleClientset(forged, ns, other), containers, "node", selected)
			if !errors.As(err, &pending) || pending.Containers != len(containers) || len(pending.Live) != len(containers) || len(census.Members) != 0 {
				t.Fatalf("forged mirror claim settled the census: %+v %v", census, err)
			}
		})
	}
}

// A static pod's container keeps running while its mirror object is absent
// (deleted, or not yet re-created by the kubelet). No API pod claims it, but
// it lives in the kubelet pod cgroup of its runtime pod UID: it is pending,
// never settled, and the pending error carries its exact runtime identity so
// the controller keeps its binding. Without that pod cgroup ancestor (not a
// kubelet pod container) an unclaimed container is settled, as before.
func TestSelectedStaticPodWithoutMirrorIsPending(t *testing.T) {
	_, ns, containers := mirrorFixtures(mirrorKubeletUID, mirrorKubeletUID)
	selected := func(b sandboxpolicy.Binding) bool { return b.ContainerName == "app" }
	client := fake.NewSimpleClientset(ns) // the mirror pod is absent
	bindings, err := SnapshotSelectedBindingsFromContainers(t.Context(), client, containers, "node", selected)
	var pending *sandboxpolicy.BindingPendingError
	if !errors.As(err, &pending) || pending.Containers != 1 || len(bindings) != 0 {
		t.Fatalf("live static pod container without its mirror settled: %+v %v", bindings, err)
	}
	app := containers[0]
	if len(pending.Live) != 1 {
		t.Fatalf("pending identities: %+v", pending.Live)
	}
	if got := pending.Live[0]; got.Runtime != "containerd" || got.ContainerID != app.Runtime.ContainerID || got.CgroupID != app.CgroupID || got.CgroupPath != app.CgroupV2 || got.PID != app.Runtime.ContainerPID || got.MountNamespace != app.Mntns {
		t.Fatalf("pending identity %+v, want the runtime identity of %s", got, app.Runtime.ContainerID)
	}
	// The two unselected containers (IG's labels, the only ones at hand,
	// select neither) are unclaimed: not counted, but identified.
	if len(pending.Unclaimed) != 2 || pending.Unclaimed[0].ContainerID != containers[1].Runtime.ContainerID || pending.Unclaimed[1].ContainerID != containers[2].Runtime.ContainerID {
		t.Fatalf("unclaimed identities: %+v", pending.Unclaimed)
	}
	// The fence census (the snapshot the agent binds from when the fence
	// runs) returns the same pending error.
	selectedPending := pending
	pending = nil
	census, err := SnapshotSelectedFenceBindingsFromContainers(t.Context(), client, containers, "node", selected)
	if !errors.As(err, &pending) || len(census.Members) != 0 || !reflect.DeepEqual(pending, selectedPending) {
		t.Fatalf("census pending %+v %v, want %+v", census, err, selectedPending)
	}
	// Not in a kubelet pod cgroup of its pod UID: settled. A path that only
	// contains the UID is not a pod cgroup.
	for _, cgroup := range []string{"/kubepods/burstable/pod" + mirrorAPIUID + "/", "/user.slice/x" + mirrorKubeletUID + "/"} {
		for _, c := range containers {
			c.CgroupV2 = cgroup + c.Runtime.ContainerID
		}
		if bindings, err := SnapshotSelectedBindingsFromContainers(t.Context(), client, containers, "node", selected); err != nil || len(bindings) != 0 {
			t.Fatalf("%s: unclaimed container outside its pod cgroup: %+v %v", cgroup, bindings, err)
		}
	}
}
