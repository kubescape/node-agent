package integration

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
)

// podFacts carries the pod's restartPolicy Never and the sidecar init
// containers (restartPolicy Always), which the start gate's Audit to Strict
// refusal reads (PodClassification.StartRetried). Review round 6.
func TestPodFactsRestart(t *testing.T) {
	always := corev1.ContainerRestartPolicyAlways
	pod := &corev1.Pod{Spec: corev1.PodSpec{
		RestartPolicy:  corev1.RestartPolicyNever,
		InitContainers: []corev1.Container{{Name: "init"}, {Name: "side", RestartPolicy: &always}},
		Containers:     []corev1.Container{{Name: "app"}},
	}}
	f := podFacts(pod, nil)
	if !f.RestartNever || len(f.Containers) != 3 || f.Containers[0].RestartAlways || !f.Containers[1].RestartAlways || f.Containers[2].RestartAlways {
		t.Fatalf("facts %+v", f)
	}
	pod.Spec.RestartPolicy = corev1.RestartPolicyOnFailure
	if podFacts(pod, nil).RestartNever {
		t.Fatal("OnFailure read as Never")
	}
}
