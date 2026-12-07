package integration

import (
	"errors"
	"strings"
	"testing"

	nriapi "github.com/containerd/nri/pkg/api"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	"k8s.io/client-go/informers"
	kubefake "k8s.io/client-go/kubernetes/fake"
)

// readyPlugin is a configured plugin over n.
func readyPlugin(t *testing.T, n *nriGate) *startgate.Plugin {
	t.Helper()
	p, err := startgate.NewPlugin(n, startgate.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Configure(t.Context(), "", "containerd", "v2.3.7"); err != nil {
		t.Fatal(err)
	}
	return p
}

// S5 follow-up (s5-static-review.md): a static pod end to end. The plugin's
// RunPodSandbox joins it with its NRI payload (kubernetes.io/config.source:
// file, under its kubelet UID), classified through its mirror pod. Its last
// policy goes; a refresh lists the mirror pod (another UID, whose
// kubernetes.io/config.mirror names the kubelet UID) as Unselected, and the
// gate's mark is removed through that mirror (unmarkDeselected). The
// service's own NRI reclassification is left out (s.nriGate unset), so only
// the mirror correlation can unmark it.
func TestStaticPodNRIJoinUnmarkedThroughMirror(t *testing.T) {
	requireStartGateBuildable(t)
	b := newFakeGateBackend()
	s, client := gateTestServiceClient(t, b)
	backend := &nriTestBackend{fakeGateBackend: b}
	s.backend = backend
	if err := s.options.Kubernetes.(*kubefake.Clientset).Tracker().Add(mirrorPod("ns", "static-node", "mirror-uid")); err != nil {
		t.Fatal(err)
	}
	s.pods = informers.NewSharedInformerFactory(s.options.Kubernetes, 0)
	s.namespaces = s.pods
	s.inputEpoch.Store(1)
	n := readyNRIGate(t, s, backend)
	const staticPath = "/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-podstatic_uid.slice"
	n.resolve = func(pod podSandbox) (string, uint64, error) {
		if pod.UID != "static-uid" || pod.PausePID != 42 {
			return "", 0, errors.New("pause process: no PID")
		}
		return staticPath, 95, nil
	}
	p := readyPlugin(t, n)
	pod := &nriapi.PodSandbox{Id: "sbs", Uid: "static-uid", Namespace: "ns", Name: "static-node", Pid: 42,
		Annotations: map[string]string{sandboxpolicy.ConfigSourceAnnotation: "file"}, Linux: &nriapi.LinuxPodSandbox{CgroupParent: "kubepods-besteffort-podstatic_uid.slice"}}
	if err := p.RunPodSandbox(t.Context(), pod); err != nil {
		t.Fatalf("RunPodSandbox of the static pod: %v", err)
	}
	if r := b.rec("static-uid"); r == nil || r.cgroup != 95 || !r.strict {
		t.Fatalf("the static pod was not marked Strict on its cgroup: %+v (%v)", r, b.callNames())
	}
	g := s.gate.Load()
	g.podMu.Lock()
	static := g.pods["static-uid"] != nil && g.pods["static-uid"].sandbox.Static
	g.podMu.Unlock()
	if !static {
		t.Fatal("the NRI payload's config.source did not mark the entry static")
	}
	// A refresh while the policy selects it keeps the mark.
	s.inputEpoch.Store(5)
	resync(t, s)
	if b.rec("static-uid") == nil {
		t.Fatalf("a refresh unmarked a selected static pod: %v", b.callNames())
	}
	deletePolicy(t, client, "priv")
	s.inputEpoch.Store(10)
	resync(t, s)
	b.mu.Lock()
	unmarks := 0
	for _, call := range b.calls {
		if strings.HasPrefix(call, "UnmarkPod static-uid ") {
			unmarks++
		}
	}
	b.mu.Unlock()
	if r := b.rec("static-uid"); r != nil || unmarks != 1 {
		t.Fatalf("the deselected static pod kept its mark: %+v (%v)", r, b.callNames())
	}
}

// Re-merge review v1 R3: an enforce policy whose only section is http,
// end to end: classified Selected, not Strict, with no section a pod mark
// holds (owner batch 7 F2), and admitted by the plugin as NotStartGated,
// sandbox and container, with no mark written.
func TestHTTPOnlyPolicyThroughPlugin(t *testing.T) {
	requireStartGateBuildable(t)
	s, backend := nriTestService(t)
	useHTTPOnlyPolicy(t, s, backend.fakeGateBackend)
	n := readyNRIGate(t, s, backend)
	c := n.Classify(t.Context(), sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}})
	if c.Class != sandboxpolicy.PodSelected || c.Strict || len(c.Sections) != 0 || len(c.Policies) != 1 || c.Policies[0].UID != "http-uid" {
		t.Fatalf("classification of an http-only pod: %+v", c)
	}
	p := readyPlugin(t, n)
	if err := p.RunPodSandbox(t.Context(), nriTestPod("sb1", 42)); err != nil {
		t.Fatalf("RunPodSandbox: %v", err)
	}
	ctr := &nriapi.Container{Id: "c-app", Name: "app", PodSandboxId: "sb1", Linux: &nriapi.LinuxContainer{CgroupsPath: "kubepods-besteffort-podpod_uid.slice:cri-containerd:c-app"}}
	if _, _, err := p.CreateContainer(t.Context(), nriTestPod("sb1", 42), ctr); err != nil {
		t.Fatalf("CreateContainer: %v", err)
	}
	if err := p.StartContainer(t.Context(), nriTestPod("sb1", 42), ctr); err != nil {
		t.Fatalf("StartContainer: %v", err)
	}
	if backend.count("MarkPod") != 0 || backend.rec("pod-uid") != nil {
		t.Fatalf("an http-only pod was marked: %v", backend.callNames())
	}
	st := p.Status()
	if len(st) != 1 || st[0].UID != "pod-uid" || st[0].State != startgate.StateNotStartGated || len(st[0].Policies) != 1 || st[0].Policies[0] != "http-uid" {
		t.Fatalf("status: %+v", st)
	}
}
