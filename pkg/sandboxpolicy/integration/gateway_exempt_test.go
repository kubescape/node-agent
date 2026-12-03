package integration

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/httpgateway"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/tools/cache"
)

func exemptPod(name, phase string, hostNetwork bool, ips ...string) *corev1.Pod {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: name, UID: types.UID("uid-" + name), Labels: map[string]string{"big": "label"}},
		Spec:   corev1.PodSpec{HostNetwork: hostNetwork, Containers: []corev1.Container{{Name: "main", Image: "x"}}},
		Status: corev1.PodStatus{Phase: corev1.PodPhase(phase)}}
	if len(ips) > 0 {
		pod.Status.PodIP = ips[0]
	}
	for _, ip := range ips {
		pod.Status.PodIPs = append(pod.Status.PodIPs, corev1.PodIP{IP: ip})
	}
	return pod
}

func prefixes(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, v := range s {
		out = append(out, netip.MustParsePrefix(v))
	}
	return out
}

func TestPodPrefixes(t *testing.T) {
	for name, tc := range map[string]struct {
		pod  *corev1.Pod
		want []netip.Prefix
	}{
		"dual-stack":   {exemptPod("a", "Running", false, "10.0.0.5", "fd00::5"), prefixes("10.0.0.5/32", "fd00::5/128")},
		"pending":      {exemptPod("a", "Pending", false, "10.0.0.5"), prefixes("10.0.0.5/32")},
		"no address":   {exemptPod("a", "Pending", false), nil},
		"host network": {exemptPod("a", "Running", true, "192.168.1.10"), nil},
		"succeeded":    {exemptPod("a", "Succeeded", false, "10.0.0.5"), nil},
		"failed":       {exemptPod("a", "Failed", false, "10.0.0.5"), nil},
		"mapped":       {exemptPod("a", "Running", false, "::ffff:10.0.0.5"), prefixes("10.0.0.5/32")},
		"garbage":      {exemptPod("a", "Running", false, "nope", "0.0.0.0"), nil},
	} {
		got := podPrefixes(tc.pod)
		// PodIP repeats PodIPs[0]; the table dedups.
		got = slices.Compact(got)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	node := &corev1.Node{Status: corev1.NodeStatus{Addresses: []corev1.NodeAddress{
		{Type: corev1.NodeInternalIP, Address: "192.168.1.10"}, {Type: corev1.NodeExternalIP, Address: "203.0.113.4"},
		{Type: corev1.NodeHostName, Address: "node-a"}, {Type: corev1.NodeInternalIP, Address: "fd00::10"},
	}}}
	if got := nodePrefixes(node); !slices.Equal(got, prefixes("192.168.1.10/32", "203.0.113.4/32", "fd00::10/128")) {
		t.Errorf("node: %v", got)
	}
}

func TestSlimPod(t *testing.T) {
	pod := exemptPod("a", "Running", false, "10.0.0.5")
	out, err := slimPod(pod)
	if err != nil {
		t.Fatal(err)
	}
	slim := out.(*corev1.Pod)
	if slim.Labels != nil || len(slim.Spec.Containers) != 0 || slim.Name != "a" || slim.UID != pod.UID || slim.Status.PodIP != "10.0.0.5" || len(slim.Status.PodIPs) != 1 {
		t.Errorf("slim pod %+v", slim)
	}
	tomb := cache.DeletedFinalStateUnknown{Key: "ns/a", Obj: pod}
	if out, _ := slimPod(tomb); out != tomb {
		t.Error("a tombstone was changed")
	}
}

// The handlers keep one source per object: an update replaces it, a delete
// (or a tombstone) removes it, and an address two pods share stays until both go.
func TestGatewayExemptHandlers(t *testing.T) {
	e := &gatewayExempt{table: httpgateway.NewExemptTable(), report: func(err error) { t.Error(err) }}
	pods, nodes := e.podHandler(), e.nodeHandler()
	a := exemptPod("a", "Running", false, "10.0.0.5")
	b := exemptPod("b", "Running", false, "10.0.0.5")
	pods.OnAdd(a, false)
	pods.OnAdd(b, false)
	nodes.OnAdd(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n1"}, Status: corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "192.168.1.10"}}}}, false)
	if got := e.table.Prefixes(); !slices.Equal(got, prefixes("10.0.0.5/32", "192.168.1.10/32")) {
		t.Fatalf("table %v", got)
	}
	pods.OnDelete(a)
	if got := e.table.Prefixes(); !slices.Contains(got, netip.MustParsePrefix("10.0.0.5/32")) {
		t.Errorf("table %v: pod b still has the address", got)
	}
	moved := exemptPod("b", "Running", false, "10.0.0.6")
	pods.OnUpdate(b, moved)
	pods.OnDelete(cache.DeletedFinalStateUnknown{Key: "ns/b", Obj: moved})
	nodes.OnDelete(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n1"}})
	if got := e.table.Prefixes(); len(got) != 0 {
		t.Errorf("table %v after everything went", got)
	}
	done := exemptPod("c", "Running", false, "10.0.0.7")
	pods.OnAdd(done, false)
	pods.OnUpdate(done, exemptPod("c", "Succeeded", false, "10.0.0.7"))
	if got := e.table.Prefixes(); len(got) != 0 {
		t.Errorf("table %v: a finished pod's address stays", got)
	}
}

// watchPods lists every pod in the cluster, not only the node's.
func TestGatewayExemptWatchPods(t *testing.T) {
	client := fake.NewClientset(
		exemptPod("a", "Running", false, "10.0.0.5"),
		func() *corev1.Pod {
			p := exemptPod("b", "Running", false, "10.0.1.5")
			p.Namespace = "other"
			p.Spec.NodeName = "elsewhere"
			return p
		}(),
		exemptPod("host", "Running", true, "192.168.1.11"),
	)
	e := &gatewayExempt{table: httpgateway.NewExemptTable(), report: func(err error) { t.Error(err) }}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.watchPods(ctx, client); err != nil {
		t.Fatal(err)
	}
	if got := e.table.Prefixes(); !slices.Equal(got, prefixes("10.0.0.5/32", "10.0.1.5/32")) {
		t.Errorf("table %v", got)
	}
}

func TestNodeIPv6(t *testing.T) {
	node := &corev1.Node{Status: corev1.NodeStatus{Addresses: []corev1.NodeAddress{
		{Type: corev1.NodeInternalIP, Address: "192.168.1.10"},
		{Type: corev1.NodeInternalIP, Address: "fe80::1"},
		{Type: corev1.NodeExternalIP, Address: "2001:db8::7"},
		{Type: corev1.NodeInternalIP, Address: "fd00::10"},
	}}}
	if got, ok := nodeIPv6(node); !ok || got != netip.MustParseAddr("fd00::10") {
		t.Errorf("got %v %v", got, ok)
	}
	if _, ok := nodeIPv6(&corev1.Node{}); ok {
		t.Error("a node with no address has an IPv6 address")
	}
}

// Without a running redirect a mesh proxy event does nothing; the first reconcile reads every container.
func TestSkipMeshProxyBeforeTheManager(t *testing.T) {
	s := &Service{}
	c := &containercollection.Container{}
	c.CgroupID = 42
	c.K8s.ContainerName = "istio-proxy"
	s.skipMeshProxy(containercollection.PubSubEvent{Type: containercollection.EventTypeAddContainer, Container: c})
	s.skipMeshProxy(containercollection.PubSubEvent{})
	if got := s.meshProxyCgroups(); len(got) != 0 {
		t.Errorf("no container collection: %v", got)
	}
}

func meshPod(name string, annotations, labels map[string]string) *corev1.Pod {
	p := exemptPod(name, "Running", false, "10.0.0.5")
	p.Annotations, p.Labels = annotations, labels
	return p
}

// A container with a mesh proxy's name is a mesh proxy only when its pod carries that mesh's mark.
func TestMeshProxyNeedsTheInjectionMark(t *testing.T) {
	istio := meshPod("i", map[string]string{"sidecar.istio.io/status": `{"containers":["istio-proxy"]}`}, nil)
	linkerdAnn := meshPod("la", map[string]string{"linkerd.io/proxy-version": "edge-26.11.1"}, nil)
	linkerdLabel := meshPod("ll", nil, map[string]string{"linkerd.io/control-plane-ns": "linkerd"})
	plain := meshPod("p", map[string]string{"other": "x"}, map[string]string{"app": "x"})
	for name, tc := range map[string]struct {
		pod       *corev1.Pod
		container string
		want      bool
	}{
		"istio pod, istio-proxy":                  {istio, "istio-proxy", true},
		"linkerd pod by annotation":               {linkerdAnn, "linkerd-proxy", true},
		"linkerd pod by label":                    {linkerdLabel, "linkerd-proxy", true},
		"no mark, istio-proxy":                    {plain, "istio-proxy", false},
		"no mark, linkerd-proxy":                  {plain, "linkerd-proxy", false},
		"linkerd mark does not cover istio-proxy": {linkerdAnn, "istio-proxy", false},
		"istio mark does not cover linkerd-proxy": {istio, "linkerd-proxy", false},
		"istio pod, another container":            {istio, "app", false},
		"no pod":                                  {nil, "istio-proxy", false},
	} {
		if got := meshProxyOf(tc.pod, tc.container); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	// The cluster-wide cache keeps the marks and nothing else.
	slim, _ := slimPod(meshPod("s", map[string]string{"sidecar.istio.io/status": "x", "big": "y"}, map[string]string{"linkerd.io/control-plane-ns": "linkerd", "app": "z"}))
	sp := slim.(*corev1.Pod)
	if len(sp.Annotations) != 1 || len(sp.Labels) != 1 || sp.Annotations["sidecar.istio.io/status"] != "x" || sp.Labels["linkerd.io/control-plane-ns"] != "linkerd" {
		t.Errorf("slim pod metadata %v %v", sp.Annotations, sp.Labels)
	}

	// Through the watch's cache, as the skip writers ask.
	client := fake.NewClientset(istio, plain)
	e := &gatewayExempt{table: httpgateway.NewExemptTable(), report: func(err error) { t.Error(err) }}
	if e.meshProxy("ns", "i", "istio-proxy") {
		t.Error("answered before the watch")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.watchPods(ctx, client); err != nil {
		t.Fatal(err)
	}
	if !e.meshProxy("ns", "i", "istio-proxy") {
		t.Error("injected istio-proxy not a mesh proxy")
	}
	if e.meshProxy("ns", "p", "istio-proxy") || e.meshProxy("ns", "gone", "istio-proxy") {
		t.Error("istio-proxy without the mark, or of an unknown pod, is a mesh proxy")
	}
	var none *gatewayExempt
	if none.meshProxy("ns", "i", "istio-proxy") {
		t.Error("a nil cache answered")
	}
}

// The gateway pods' deny list takes only the deny key, never the redirect exemption.
func TestGatewayProxyDenyKey(t *testing.T) {
	s := &Service{}
	s.options.Gateway = GatewayOptions{RedirectExemptCIDRs: []string{"198.51.100.0/24"}, ProxyDeniedCIDRs: []string{"10.0.0.0/16"}}
	g := s.newGatewayProxy(&gatewayRanges{})
	if !slices.Equal(g.extraDeny, []string{"10.0.0.0/16"}) {
		t.Errorf("deny list extras %v", g.extraDeny)
	}
}

func TestRedirectExemptRanges(t *testing.T) {
	set, bad := redirectExemptRanges([]string{"10.96.0.0/12"}, []netip.Addr{netip.MustParseAddr("10.96.0.1")}, []string{"198.51.100.0/24", "nope"})
	if !slices.Equal(set, prefixes("10.96.0.0/12", "10.96.0.1/32", "198.51.100.0/24")) || !slices.Equal(bad, []string{"nope"}) {
		t.Errorf("set %v bad %v", set, bad)
	}
}

// The reconcile's skip set holds only mesh proxies whose pod carries the mark.
func TestMeshProxyCgroups(t *testing.T) {
	istio := meshPod("i", map[string]string{"sidecar.istio.io/status": "x"}, nil)
	plain := meshPod("p", nil, nil)
	e := &gatewayExempt{table: httpgateway.NewExemptTable(), report: func(err error) { t.Error(err) }}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.watchPods(ctx, fake.NewClientset(istio, plain)); err != nil {
		t.Fatal(err)
	}
	containers := &containercollection.ContainerCollection{}
	add := func(id uint64, pod, name string) {
		c := &containercollection.Container{CgroupID: id}
		c.Runtime.ContainerID = name + pod
		c.K8s.Namespace, c.K8s.PodName, c.K8s.ContainerName = "ns", pod, name
		containers.AddContainer(c)
	}
	add(1, "i", "istio-proxy")
	add(2, "i", "app")
	add(3, "p", "istio-proxy") // named like the proxy, no mark
	s := &Service{options: ServiceOptions{Containers: containers}}
	if got := s.meshProxyCgroups(); len(got) != 0 {
		t.Errorf("before the pod cache: %v", got)
	}
	s.gatewayPodCache.Store(e)
	if got := s.meshProxyCgroups(); len(got) != 1 || !got[1] {
		t.Errorf("skip set %v, want only cgroup 1", got)
	}
}
