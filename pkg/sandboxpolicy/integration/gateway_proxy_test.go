package integration

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/metricsmanager"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/httpgateway"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"
)

var gatewayLabels = map[string]string{"app.kubernetes.io/component": "sandbox-gateway"}

func proxyTestPod(name, namespace, node string, lbls map[string]string, phase corev1.PodPhase) *corev1.Pod {
	controller := true
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, UID: types.UID("uid-" + name), Labels: lbls,
			OwnerReferences: []metav1.OwnerReference{{Kind: "DaemonSet", Name: "gw", Controller: &controller}}},
		Spec:   corev1.PodSpec{NodeName: node, HostNetwork: true},
		Status: corev1.PodStatus{Phase: phase, QOSClass: corev1.PodQOSBurstable},
	}
}

func proxyTestNode(name, podCIDR, addr string) *corev1.Node {
	n := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Status:     corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: addr}}},
	}
	if podCIDR != "" {
		n.Spec = corev1.NodeSpec{PodCIDR: podCIDR, PodCIDRs: []string{podCIDR}}
	}
	return n
}

func testGatewayProxy(client *fake.Clientset, metrics metricsmanager.MetricsManager, reported *[]error) *gatewayProxy {
	ranges := &gatewayRanges{reader: &ClusterCIDRReader{}, client: client, metrics: metrics, now: time.Now}
	return &gatewayProxy{
		client: client, nodeName: "node-a", namespace: "kubescape", selector: labels.SelectorFromSet(gatewayLabels), ranges: ranges,
		podCgroup: func(pod *corev1.Pod) (string, bool) { return "/kubepods/burstable/pod" + string(pod.UID), true },
		report:    func(err error) { *reported = append(*reported, err) },
	}
}

func denies(spec httpgateway.ProxySpec, addr string) bool {
	all := slices.Concat(spec.Deny, spec.PodRanges, spec.ServiceRanges)
	return slices.ContainsFunc(all, func(p netip.Prefix) bool { return p.Contains(netip.MustParseAddr(addr)) })
}

func TestGatewayProxySpec(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")
	notDS := proxyTestPod("gw-deploy", "kubescape", "node-a", gatewayLabels, corev1.PodRunning)
	notDS.OwnerReferences[0].Kind = "ReplicaSet"
	notHost := proxyTestPod("gw-podnet", "kubescape", "node-a", gatewayLabels, corev1.PodRunning)
	notHost.Spec.HostNetwork = false
	client := fake.NewSimpleClientset(
		proxyTestPod("gw-a", "kubescape", "node-a", gatewayLabels, corev1.PodRunning),
		proxyTestPod("gw-b", "kubescape", "node-b", gatewayLabels, corev1.PodRunning),
		proxyTestPod("gw-done", "kubescape", "node-a", gatewayLabels, corev1.PodSucceeded),
		proxyTestPod("other", "kubescape", "node-a", map[string]string{"app": "node-agent"}, corev1.PodRunning),
		proxyTestPod("gw-elsewhere", "default", "node-a", gatewayLabels, corev1.PodRunning),
		notDS, notHost,
		proxyTestNode("node-a", "10.244.0.0/24", "192.168.1.10"),
		proxyTestNode("node-b", "10.244.1.0/24", "192.168.1.11"),
		serviceCIDR("10.96.0.0/12"),
	)
	dns, err := httpgateway.ParseProxyAllow("10.96.0.10:53")
	if err != nil {
		t.Fatal(err)
	}
	var reported []error
	g := testGatewayProxy(client, nil, &reported)
	g.allow = []httpgateway.ProxyAllow{dns}
	spec, err := g.spec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(spec.Cgroups, []string{"/kubepods/burstable/poduid-gw-a"}) {
		t.Errorf("cgroups %v, want only the running host-network DaemonSet gateway pod of this node", spec.Cgroups)
	}
	if len(spec.NotReady) != 2 {
		t.Errorf("not ready %v, want the two pods that match but are not host-network DaemonSet pods", spec.NotReady)
	}
	for _, addr := range []string{"169.254.169.254", "127.0.0.1", "10.244.0.5", "10.244.1.5", "192.168.1.10", "192.168.1.11", "10.96.0.1", "10.111.0.1", "fd00:ec2::23"} {
		if !denies(spec, addr) {
			t.Errorf("%s is not covered by the deny set %v", addr, spec.Deny)
		}
	}
	if spec.KeepPods || spec.KeepServices {
		t.Error("both ranges were read, but a range is kept")
	}
	api := httpgateway.ProxyAllow{Prefix: netip.MustParsePrefix("10.96.0.1/32"), Port: 443}
	if !slices.Equal(spec.Allow, []httpgateway.ProxyAllow{dns, api}) {
		t.Errorf("allow %v, want the configured entry and the API server", spec.Allow)
	}

	// A gateway pod whose cgroup is not known keeps everything as it is.
	g.podCgroup = func(*corev1.Pod) (string, bool) { return "", false }
	if _, err := g.spec(context.Background()); err == nil {
		t.Error("spec with an unknown gateway pod cgroup did not fail")
	}
}

// TestGatewayProxySpecEKS: no node pod ranges, no kubeadm-config, servicecidrs Forbidden.
func TestGatewayProxySpecEKS(t *testing.T) {
	client := fake.NewSimpleClientset(
		proxyTestPod("gw-a", "kubescape", "node-a", gatewayLabels, corev1.PodRunning),
		proxyTestNode("node-a", "", "10.0.1.10"),
		proxyTestNode("node-b", "", "10.0.2.20"),
	)
	client.PrependReactor("list", "servicecidrs", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "networking.k8s.io", Resource: "servicecidrs"}, "", errors.New("no RBAC"))
	})
	metrics := &metricsmanager.MetricsMock{}
	var reported []error
	g := testGatewayProxy(client, metrics, &reported)
	spec, err := g.spec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !spec.KeepServices || len(spec.NotReady) != 2 {
		t.Errorf("keep services %t, not ready %v: want the service range kept and both ranges reported", spec.KeepServices, spec.NotReady)
	}
	for _, addr := range []string{"169.254.169.254", "127.0.0.1", "10.0.1.10", "10.0.2.20", "fd00:ec2::254"} {
		if !denies(spec, addr) {
			t.Errorf("%s is not covered by the deny set %v", addr, spec.Deny)
		}
	}
	if !metrics.GatewayRangeMissing["pods"] || !metrics.GatewayRangeMissing["services"] {
		t.Errorf("range-missing metric %v, want both parts missing", metrics.GatewayRangeMissing)
	}
	if len(reported) == 0 {
		t.Error("the Forbidden servicecidrs read was not reported")
	}
}

func TestGatewayRangesReadOncePerTTL(t *testing.T) {
	client := fake.NewSimpleClientset(proxyTestNode("node-a", "10.244.0.0/24", "10.0.1.10"), serviceCIDR("10.96.0.0/12"))
	lists := 0
	client.PrependReactor("list", "servicecidrs", func(k8stesting.Action) (bool, runtime.Object, error) {
		lists++
		return false, nil, nil
	})
	now := time.Unix(1000, 0)
	r := &gatewayRanges{reader: &ClusterCIDRReader{}, client: client, now: func() time.Time { return now }}
	for range 3 {
		if _, pods, svc, err := r.read(context.Background()); err != nil || !pods || !svc {
			t.Fatalf("read: %v %t %t", err, pods, svc)
		}
	}
	now = now.Add(gatewayRangesTTL)
	_, _, _, _ = r.read(context.Background())
	if lists != 2 {
		t.Errorf("servicecidrs listed %d times, want once per TTL (2)", lists)
	}
}

func TestNodePodsLeavesOutTheGateway(t *testing.T) {
	g := &gatewayProxy{namespace: "kubescape", selector: labels.SelectorFromSet(gatewayLabels)}
	list := []corev1.Pod{
		*proxyTestPod("gw", "kubescape", "node-a", gatewayLabels, corev1.PodRunning),
		*proxyTestPod("app", "default", "node-a", nil, corev1.PodRunning),
		*proxyTestPod("far", "default", "node-b", nil, corev1.PodRunning),
	}
	impostor := proxyTestPod("impostor", "kubescape", "node-a", gatewayLabels, corev1.PodRunning)
	impostor.Spec.HostNetwork = false
	list = append(list, *impostor)
	got := nodePods(list, "node-a", g)
	if len(got) != 2 || got[0].Name != "app" || got[1].Name != "impostor" {
		t.Errorf("node pods %v, want app and the labelled pod that is not a host-network DaemonSet pod", got)
	}
}

func TestIsGatewayPod(t *testing.T) {
	g := &gatewayProxy{namespace: "kubescape", selector: labels.SelectorFromSet(gatewayLabels)}
	if !g.isGatewayPod(proxyTestPod("gw", "kubescape", "n", gatewayLabels, corev1.PodRunning)) {
		t.Error("the gateway pod is not recognized")
	}
	if g.isGatewayPod(proxyTestPod("gw", "default", "n", gatewayLabels, corev1.PodRunning)) {
		t.Error("a pod with the label in another namespace is recognized")
	}
	if g.isGatewayPod(proxyTestPod("x", "kubescape", "n", nil, corev1.PodRunning)) {
		t.Error("another pod of the namespace is recognized")
	}
	if (&gatewayProxy{namespace: "kubescape", selector: labels.Nothing()}).isGatewayPod(proxyTestPod("gw", "kubescape", "n", gatewayLabels, corev1.PodRunning)) {
		t.Error("no selector recognized a pod")
	}
	var none *gatewayProxy
	if none.isGatewayPod(proxyTestPod("gw", "kubescape", "n", gatewayLabels, corev1.PodRunning)) {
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

func kubernetesService(clusterIP string) *corev1.Service {
	return &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "kubernetes"}, Spec: corev1.ServiceSpec{ClusterIP: clusterIP}}
}

// TestGatewayProxySpecEKSOverride: the configured VPC range covers what detection misses, and counts as present.
func TestGatewayProxySpecEKSOverride(t *testing.T) {
	client := fake.NewSimpleClientset(
		proxyTestPod("gw-a", "kubescape", "node-a", gatewayLabels, corev1.PodRunning),
		proxyTestNode("node-a", "", "10.0.1.10"),
		kubernetesService("10.0.200.1"),
	)
	client.PrependReactor("list", "servicecidrs", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "networking.k8s.io", Resource: "servicecidrs"}, "", errors.New("no RBAC"))
	})
	metrics := &metricsmanager.MetricsMock{}
	var reported []error
	g := testGatewayProxy(client, metrics, &reported)
	g.extraDeny = []string{"10.0.0.0/16"}
	g.ranges.override = true
	g.podIPs = func() []netip.Addr {
		return []netip.Addr{netip.MustParseAddr("10.0.5.5"), netip.MustParseAddr("10.0.7.9")}
	}
	spec, err := g.spec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"10.0.5.5", "10.0.200.1", "169.254.169.254"} {
		if !denies(spec, addr) {
			t.Errorf("%s is not covered by the deny set %v", addr, spec.Deny)
		}
	}
	if denies(spec, "198.51.100.10") {
		t.Error("a public host is denied")
	}
	if len(spec.NotReady) != 0 {
		t.Errorf("not ready %v with the configured range covering both", spec.NotReady)
	}
	// The override covers readiness, but the unknown service range still keeps its old entries.
	if !spec.KeepServices {
		t.Error("an override released the service entries of an earlier run")
	}
	if metrics.GatewayRangeMissing["pods"] || metrics.GatewayRangeMissing["services"] {
		t.Errorf("range-missing metric %v, want both covered by the configured range", metrics.GatewayRangeMissing)
	}
}

// TestGatewayProxySpecOverrideMustCover: a configured range that does not cover
// the known pod addresses, or the API server's ClusterIP, leaves the gateway not
// ready, as does a pod range with no known pod address.
func TestGatewayProxySpecOverrideMustCover(t *testing.T) {
	for name, tc := range map[string]struct {
		podIPs    []string
		clusterIP string
		want      []string
	}{
		"both covered":         {[]string{"10.0.5.5"}, "10.0.200.1", nil},
		"a pod outside":        {[]string{"10.0.5.5", "100.64.1.2"}, "10.0.200.1", []string{"pod range"}},
		"no pod address known": {nil, "10.0.200.1", []string{"pod range"}},
		"ClusterIP outside":    {[]string{"10.0.5.5"}, "172.20.0.1", []string{"service range"}},
		"neither covered":      {[]string{"100.64.1.2"}, "172.20.0.1", []string{"pod range", "service range"}},
	} {
		client := fake.NewSimpleClientset(proxyTestPod("gw-a", "kubescape", "node-a", gatewayLabels, corev1.PodRunning), proxyTestNode("node-a", "", "10.0.1.10"), kubernetesService(tc.clusterIP))
		client.PrependReactor("list", "servicecidrs", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "networking.k8s.io", Resource: "servicecidrs"}, "", errors.New("no RBAC"))
		})
		var reported []error
		g := testGatewayProxy(client, &metricsmanager.MetricsMock{}, &reported)
		g.extraDeny = []string{"10.0.0.0/16"}
		g.ranges.override = true
		var ips []netip.Addr
		for _, a := range tc.podIPs {
			ips = append(ips, netip.MustParseAddr(a))
		}
		g.podIPs = func() []netip.Addr { return ips }
		spec, err := g.spec(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(spec.NotReady) != len(tc.want) {
			t.Errorf("%s: not ready %v, want %v", name, spec.NotReady, tc.want)
			continue
		}
		for i, w := range tc.want {
			if !strings.Contains(spec.NotReady[i], w) {
				t.Errorf("%s: not ready %v, want %v", name, spec.NotReady, tc.want)
			}
		}
	}
}

// TestGatewayProxySpecBadRangeKeeps: a detected range that does not parse keeps the entries of that range.
func TestGatewayProxySpecBadRangeKeeps(t *testing.T) {
	client := fake.NewSimpleClientset(
		proxyTestPod("gw-a", "kubescape", "node-a", gatewayLabels, corev1.PodRunning),
		proxyTestNode("node-a", "10.244.0.0/24", "10.0.1.10"),
		serviceCIDR("10.96.0.0/33"),
	)
	var reported []error
	g := testGatewayProxy(client, nil, &reported)
	spec, err := g.spec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !spec.KeepServices || spec.KeepPods {
		t.Errorf("keep pods %t services %t, want only the service range kept", spec.KeepPods, spec.KeepServices)
	}
	if len(reported) == 0 {
		t.Error("the bad range was not reported")
	}
}

// TestRedirectExemptWaitsForTheRanges: until the service ranges and the API
// server's ClusterIP have been read once, the hook fails so the manager keeps
// adopted entries; a failed read is retried after gatewayRangesRetry, not the TTL.
func TestRedirectExemptWaitsForTheRanges(t *testing.T) {
	client := fake.NewSimpleClientset(proxyTestNode("node-a", "10.244.0.0/24", "10.0.1.10"), serviceCIDR("10.96.0.0/12"), kubernetesService("10.96.0.1"))
	broken, lists := true, 0
	client.PrependReactor("list", "servicecidrs", func(k8stesting.Action) (bool, runtime.Object, error) {
		lists++
		if broken {
			return true, nil, errors.New("api server away")
		}
		return false, nil, nil
	})
	now := time.Unix(1000, 0)
	r := &gatewayRanges{reader: &ClusterCIDRReader{}, client: client, now: func() time.Time { return now }}
	var reported []error
	report := func(err error) { reported = append(reported, err) }
	if _, err := r.redirectExempt(context.Background(), nil, report); err == nil {
		t.Fatal("no error before the service ranges were read")
	}
	if len(reported) == 0 {
		t.Error("the failed read was not reported")
	}
	broken = false
	now = now.Add(time.Second)
	if _, err := r.redirectExempt(context.Background(), nil, report); err == nil || lists != 1 {
		t.Errorf("inside the retry time: %v, %d lists", err, lists)
	}
	now = now.Add(gatewayRangesRetry)
	set, err := r.redirectExempt(context.Background(), []string{"198.51.100.0/24"}, report)
	if err != nil || lists != 2 {
		t.Fatalf("after the retry time: %v, %d lists", err, lists)
	}
	if !slices.Equal(set, []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12"), netip.MustParsePrefix("10.96.0.1/32"), netip.MustParsePrefix("198.51.100.0/24")}) {
		t.Errorf("set %v", set)
	}
	// Once read, a later failure keeps the last good value.
	broken = true
	now = now.Add(gatewayRangesTTL)
	if set, err := r.redirectExempt(context.Background(), nil, report); err != nil || !slices.Contains(set, netip.MustParsePrefix("10.96.0.0/12")) {
		t.Errorf("after a later failure: %v %v", set, err)
	}
}

func TestHeldEscapeCapabilities(t *testing.T) {
	yes := true
	sc := func(add, drop []corev1.Capability) *corev1.SecurityContext {
		return &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Add: add, Drop: drop}}
	}
	for name, tc := range map[string]struct {
		sc   *corev1.SecurityContext
		want []string
	}{
		"drop ALL":                       {sc(nil, []corev1.Capability{"ALL"}), nil},
		"drop all, lower case, CAP_":     {sc(nil, []corev1.Capability{"cap_all"}), nil},
		"drop ALL, add NET_BIND_SERVICE": {sc([]corev1.Capability{"NET_BIND_SERVICE"}, []corev1.Capability{"ALL"}), nil},
		"drop NET_RAW only":              {sc(nil, []corev1.Capability{"NET_RAW"}), nil},
		"no security context":            {nil, []string{"gw: NET_RAW"}},
		"drop other":                     {sc(nil, []corev1.Capability{"CHOWN"}), []string{"gw: NET_RAW"}},
		"drop ALL, add CAP_BPF":          {sc([]corev1.Capability{"CAP_BPF"}, []corev1.Capability{"ALL"}), []string{"gw: BPF"}},
		"drop ALL, add SYS_ADMIN":        {sc([]corev1.Capability{"SYS_ADMIN"}, []corev1.Capability{"ALL"}), []string{"gw: SYS_ADMIN"}},
		"drop ALL, add NET_RAW":          {sc([]corev1.Capability{"NET_RAW"}, []corev1.Capability{"ALL"}), []string{"gw: NET_RAW"}},
		"add ALL":                        {sc([]corev1.Capability{"ALL"}, []corev1.Capability{"ALL"}), []string{"gw: NET_RAW", "gw: BPF", "gw: SYS_ADMIN"}},
		"privileged":                     {&corev1.SecurityContext{Privileged: &yes, Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}}}, []string{"gw: NET_RAW", "gw: BPF", "gw: SYS_ADMIN"}},
	} {
		pod := &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "gw", SecurityContext: tc.sc}}}}
		if got := heldEscapeCapabilities(pod); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	// Every container counts, init and ephemeral ones too.
	dropAll := sc(nil, []corev1.Capability{"ALL"})
	pod := &corev1.Pod{Spec: corev1.PodSpec{
		InitContainers:      []corev1.Container{{Name: "init"}},
		Containers:          []corev1.Container{{Name: "gw", SecurityContext: dropAll}},
		EphemeralContainers: []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "debug"}}},
	}}
	if got := heldEscapeCapabilities(pod); !slices.Equal(got, []string{"init: NET_RAW", "debug: NET_RAW"}) {
		t.Errorf("init and ephemeral: %v", got)
	}
}

// A gateway pod that could hold an escape capability is still limited, and the gateway counts as down.
func TestGatewayProxySpecCapabilities(t *testing.T) {
	pod := proxyTestPod("gw-a", "kubescape", "node-a", gatewayLabels, corev1.PodRunning)
	pod.Spec.Containers = []corev1.Container{{Name: "envoy"}}
	client := fake.NewSimpleClientset(pod, proxyTestNode("node-a", "10.244.0.0/24", "10.0.1.10"), serviceCIDR("10.96.0.0/12"))
	var reported []error
	g := testGatewayProxy(client, &metricsmanager.MetricsMock{}, &reported)
	spec, err := g.spec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Cgroups) != 1 || len(spec.NotReady) != 1 || !strings.Contains(spec.NotReady[0], "envoy: NET_RAW") {
		t.Errorf("cgroups %v not ready %v", spec.Cgroups, spec.NotReady)
	}
	pod.Spec.Containers[0].SecurityContext = &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}}}
	if _, err := client.CoreV1().Pods("kubescape").Update(context.Background(), pod, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if spec, _ := g.spec(context.Background()); len(spec.NotReady) != 0 {
		t.Errorf("drop ALL: not ready %v", spec.NotReady)
	}
}

// A terminating gateway pod's cgroup is listed apart, so a gone one does not block the cleanup.
func TestGatewayProxySpecTerminating(t *testing.T) {
	running := proxyTestPod("gw-a", "kubescape", "node-a", gatewayLabels, corev1.PodRunning)
	leaving := proxyTestPod("gw-b", "kubescape", "node-a", gatewayLabels, corev1.PodRunning)
	now := metav1.Now()
	leaving.DeletionTimestamp = &now
	client := fake.NewSimpleClientset(running, leaving, proxyTestNode("node-a", "10.244.0.0/24", "10.0.1.10"), serviceCIDR("10.96.0.0/12"))
	var reported []error
	spec, err := testGatewayProxy(client, &metricsmanager.MetricsMock{}, &reported).spec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(spec.Cgroups, []string{"/kubepods/burstable/poduid-gw-a"}) || !slices.Equal(spec.Terminating, []string{"/kubepods/burstable/poduid-gw-b"}) {
		t.Errorf("cgroups %v terminating %v", spec.Cgroups, spec.Terminating)
	}
}

func TestSlimNode(t *testing.T) {
	node := proxyTestNode("n1", "10.244.1.0/24", "10.0.1.11")
	node.Status.Images = []corev1.ContainerImage{{Names: []string{"big"}}}
	node.ManagedFields = []metav1.ManagedFieldsEntry{{Manager: "kubelet"}}
	out, _ := slimNode(node)
	slim := out.(*corev1.Node)
	if len(slim.Status.Images) != 0 || len(slim.ManagedFields) != 0 || slim.Name != "n1" || slim.Spec.PodCIDR != "10.244.1.0/24" || len(slim.Spec.PodCIDRs) != 1 || len(slim.Status.Addresses) != 1 {
		t.Errorf("slim node %+v", slim)
	}
	tomb := cache.DeletedFinalStateUnknown{Key: "n1", Obj: node}
	if got, _ := slimNode(tomb); got != tomb {
		t.Error("a tombstone was changed")
	}
}
