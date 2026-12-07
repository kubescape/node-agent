package integration

import (
	"strings"
	"testing"

	nriapi "github.com/containerd/nri/pkg/api"
)

// TestNRIGateExemptionThroughPlugin: end to end through the plugin, with
// the key from ServiceOptions and the fixture's Strict policy selecting the
// pod.
//   - an exempt pod (pod-wide key) is admitted at RunPodSandbox,
//     CreateContainer and StartContainer with no mark, and the gate's
//     status lists nothing for it (no start-gate state is claimed);
//   - the same pod without the annotation is marked Strict as before;
//   - a malformed annotation refuses the sandbox, with no mark;
//   - a container-form exemption under the Strict pod's mark is refused
//     (the pod mark would judge that container).
func TestNRIGateExemptionThroughPlugin(t *testing.T) {
	requireStartGateBuildable(t)
	ctr := &nriapi.Container{Id: "c-app", Name: "app", PodSandboxId: "sb1", Linux: &nriapi.LinuxContainer{CgroupsPath: "kubepods-besteffort-podpod_uid.slice:cri-containerd:c-app"}}
	pod := func(annotations map[string]string) *nriapi.PodSandbox {
		p := nriTestPod("sb1", 42)
		p.Annotations = annotations
		return p
	}
	t.Run("exempt pod admitted", func(t *testing.T) {
		s, backend := nriTestService(t)
		s.options.StartGateExemptionAnnotation = testGateExemptionKey
		p := readyPlugin(t, readyNRIGate(t, s, backend))
		sb := pod(map[string]string{testGateExemptionKey: "true"})
		if err := p.RunPodSandbox(t.Context(), sb); err != nil {
			t.Fatalf("RunPodSandbox: %v", err)
		}
		if _, _, err := p.CreateContainer(t.Context(), sb, ctr); err != nil {
			t.Fatalf("CreateContainer: %v", err)
		}
		if err := p.StartContainer(t.Context(), sb, ctr); err != nil {
			t.Fatalf("StartContainer: %v", err)
		}
		if backend.count("MarkPod") != 0 || backend.rec("pod-uid") != nil {
			t.Fatalf("an exempt pod was marked: %v", backend.callNames())
		}
		if st := p.Status(); len(st) != 0 {
			t.Fatalf("status of an exempt pod: %+v", st)
		}
	})
	t.Run("non-exempt pod marked", func(t *testing.T) {
		s, backend := nriTestService(t)
		s.options.StartGateExemptionAnnotation = testGateExemptionKey
		p := readyPlugin(t, readyNRIGate(t, s, backend))
		sb := pod(map[string]string{"other.example.com/tolerate": "true"})
		if err := p.RunPodSandbox(t.Context(), sb); err != nil {
			t.Fatalf("RunPodSandbox: %v", err)
		}
		if r := backend.rec("pod-uid"); r == nil || !r.strict || backend.count("MarkPod") != 1 {
			t.Fatalf("a non-exempt pod was not marked Strict: %+v (%v)", r, backend.callNames())
		}
	})
	t.Run("malformed annotation refused", func(t *testing.T) {
		s, backend := nriTestService(t)
		s.options.StartGateExemptionAnnotation = testGateExemptionKey
		p := readyPlugin(t, readyNRIGate(t, s, backend))
		sb := pod(map[string]string{testGateExemptionKey + "/pod": "maybe"})
		if err := p.RunPodSandbox(t.Context(), sb); err == nil || !strings.Contains(err.Error(), "invalid exemption annotation") {
			t.Fatalf("RunPodSandbox with a malformed exemption = %v", err)
		}
		if _, _, err := p.CreateContainer(t.Context(), sb, ctr); err == nil {
			t.Fatal("CreateContainer with a malformed exemption admitted")
		}
		if backend.count("MarkPod") != 0 {
			t.Fatalf("a malformed exemption was marked: %v", backend.callNames())
		}
	})
	t.Run("container form under a Strict mark refused", func(t *testing.T) {
		s, backend := nriTestService(t)
		s.options.StartGateExemptionAnnotation = testGateExemptionKey
		p := readyPlugin(t, readyNRIGate(t, s, backend))
		sb := pod(map[string]string{testGateExemptionKey + "/container.app": "true"})
		if err := p.RunPodSandbox(t.Context(), sb); err != nil {
			t.Fatalf("RunPodSandbox: %v", err)
		}
		if r := backend.rec("pod-uid"); r == nil || !r.strict {
			t.Fatalf("the pod was not marked Strict: %+v (%v)", r, backend.callNames())
		}
		if _, _, err := p.CreateContainer(t.Context(), sb, ctr); err == nil || !strings.Contains(err.Error(), "is exempt, but its pod is Strict") {
			t.Fatalf("CreateContainer of a container-exempt container under a Strict mark = %v", err)
		}
	})
}
