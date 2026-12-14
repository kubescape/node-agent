package integration

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
)

// podFacts carries the pod's restartPolicy Never and each container's own
// restartPolicy (overriding the pod's; Always on an init container is a
// sidecar), which the start gate's Audit to Strict refusal reads
// (PodClassification.StartRetried). Review rounds 6 and 12.
func TestPodFactsRestart(t *testing.T) {
	always, never := corev1.ContainerRestartPolicyAlways, corev1.ContainerRestartPolicyNever
	pod := &corev1.Pod{Spec: corev1.PodSpec{
		RestartPolicy:  corev1.RestartPolicyNever,
		InitContainers: []corev1.Container{{Name: "init"}, {Name: "side", RestartPolicy: &always}},
		Containers:     []corev1.Container{{Name: "app"}, {Name: "once", RestartPolicy: &never}},
	}}
	f := podFacts(pod, nil)
	want := []string{"", "Always", "", "Never"}
	if !f.RestartNever || len(f.Containers) != len(want) {
		t.Fatalf("facts %+v", f)
	}
	for i, w := range want {
		if f.Containers[i].RestartPolicy != w {
			t.Fatalf("container %s: restartPolicy %q, want %q", f.Containers[i].Name, f.Containers[i].RestartPolicy, w)
		}
	}
	pod.Spec.RestartPolicy = corev1.RestartPolicyOnFailure
	if podFacts(pod, nil).RestartNever {
		t.Fatal("OnFailure read as Never")
	}
}
