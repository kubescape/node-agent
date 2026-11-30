package integration

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/httpgateway"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
)

func proxyTestPod(name, namespace, node string, lbls map[string]string, phase corev1.PodPhase) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, UID: types.UID("uid-" + name), Labels: lbls},
		Spec:       corev1.PodSpec{NodeName: node, HostNetwork: true},
		Status:     corev1.PodStatus{Phase: phase, QOSClass: corev1.PodQOSBurstable},
	}
}

func proxyTestNode(name, podCIDR, addr string) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec:       corev1.NodeSpec{PodCIDR: podCIDR, PodCIDRs: []string{podCIDR}},
		Status:     corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: addr}}},
	}
}

func TestGatewayProxySpec(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")
	gw := map[string]string{"app.kubernetes.io/component": "sandbox-gateway"}
	client := fake.NewSimpleClientset(
		proxyTestPod("gw-a", "kubescape", "node-a", gw, corev1.PodRunning),
		proxyTestPod("gw-b", "kubescape", "node-b", gw, corev1.PodRunning),
		proxyTestPod("gw-done", "kubescape", "node-a", gw, corev1.PodSucceeded),
		proxyTestPod("other", "kubescape", "node-a", map[string]string{"app": "node-agent"}, corev1.PodRunning),
		proxyTestPod("gw-elsewhere", "default", "node-a", gw, corev1.PodRunning),
		proxyTestNode("node-a", "10.244.0.0/24", "192.168.1.10"),
		proxyTestNode("node-b", "10.244.1.0/24", "192.168.1.11"),
	)
	dns, err := httpgateway.ParseProxyAllow("10.96.0.10:53")
	if err != nil {
		t.Fatal(err)
	}
	known := true
	var reported []error
	g := &gatewayProxy{
		client: client, nodeName: "node-a", namespace: "kubescape", selector: labels.SelectorFromSet(gw),
		allow: []httpgateway.ProxyAllow{dns}, cidrs: &ClusterCIDRReader{},
		podCgroup: func(pod *corev1.Pod) (string, bool) { return "/kubepods/burstable/pod" + string(pod.UID), known },
		report:    func(err error) { reported = append(reported, err) },
	}
	spec, err := g.spec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(spec.Cgroups, []string{"/kubepods/burstable/poduid-gw-a"}) {
		t.Errorf("cgroups %v, want only the running gateway pod of this node", spec.Cgroups)
	}
	for _, want := range []string{"169.254.0.0/16", "127.0.0.0/8", "10.244.0.0/32", "10.244.1.5/32", "192.168.1.10/32", "192.168.1.11/32"} {
		if !slices.ContainsFunc(spec.Deny, func(p netip.Prefix) bool { return p.Contains(netip.MustParsePrefix(want).Addr()) }) {
			t.Errorf("%s is not covered by the deny set %v", want, spec.Deny)
		}
	}
	api := httpgateway.ProxyAllow{Prefix: netip.MustParsePrefix("10.96.0.1/32"), Port: 443}
	if !slices.Equal(spec.Allow, []httpgateway.ProxyAllow{dns, api}) {
		t.Errorf("allow %v, want the configured entry and the API server", spec.Allow)
	}

	// A gateway pod whose cgroup is not known keeps everything as it is.
	known = false
	if _, err := g.spec(context.Background()); err == nil {
		t.Error("spec with an unknown gateway pod cgroup did not fail")
	}
}

func TestIsGatewayPod(t *testing.T) {
	gw := map[string]string{"app.kubernetes.io/component": "sandbox-gateway"}
	g := &gatewayProxy{namespace: "kubescape", selector: labels.SelectorFromSet(gw)}
	if !g.isGatewayPod(proxyTestPod("gw", "kubescape", "n", gw, corev1.PodRunning)) {
		t.Error("the gateway pod is not recognized")
	}
	if g.isGatewayPod(proxyTestPod("gw", "default", "n", gw, corev1.PodRunning)) {
		t.Error("a pod with the label in another namespace is recognized")
	}
	if g.isGatewayPod(proxyTestPod("x", "kubescape", "n", nil, corev1.PodRunning)) {
		t.Error("another pod of the namespace is recognized")
	}
	if (&gatewayProxy{namespace: "kubescape", selector: labels.Nothing()}).isGatewayPod(proxyTestPod("gw", "kubescape", "n", gw, corev1.PodRunning)) {
		t.Error("no selector recognized a pod")
	}
	var none *gatewayProxy
	if none.isGatewayPod(proxyTestPod("gw", "kubescape", "n", gw, corev1.PodRunning)) {
		t.Error("a nil proxy recognized a pod")
	}
}

func TestAPIServerAllow(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "fd00::1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "6443")
	if a, ok := apiServerAllow(); !ok || a != (httpgateway.ProxyAllow{Prefix: netip.MustParsePrefix("fd00::1/128"), Port: 6443}) {
		t.Errorf("IPv6 API server: %v %t", a, ok)
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	if _, ok := apiServerAllow(); ok {
		t.Error("no API server address gave an entry")
	}
}
