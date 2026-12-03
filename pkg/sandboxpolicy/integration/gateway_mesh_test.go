package integration

import (
	"context"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"
)

func testPod(name, phase string, hostNetwork bool, ips ...string) *corev1.Pod {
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

func TestSlimPod(t *testing.T) {
	pod := meshPod("a", map[string]string{"sidecar.istio.io/status": "x", "big": "y"}, map[string]string{"linkerd.io/control-plane-ns": "linkerd", "app": "z"})
	out, err := slimPod(pod)
	if err != nil {
		t.Fatal(err)
	}
	slim := out.(*corev1.Pod)
	if len(slim.Spec.Containers) != 0 || slim.Name != "a" || slim.UID != pod.UID || slim.Status.PodIP != "" {
		t.Errorf("slim pod %+v", slim)
	}
	// The cache keeps the marks and nothing else.
	if len(slim.Annotations) != 1 || len(slim.Labels) != 1 || slim.Annotations["sidecar.istio.io/status"] != "x" || slim.Labels["linkerd.io/control-plane-ns"] != "linkerd" {
		t.Errorf("slim pod metadata %v %v", slim.Annotations, slim.Labels)
	}
	tomb := cache.DeletedFinalStateUnknown{Key: "ns/a", Obj: pod}
	if out, _ := slimPod(tomb); out != tomb {
		t.Error("a tombstone was changed")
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
	p := testPod(name, "Running", false, "10.0.0.5")
	p.Annotations, p.Labels = annotations, labels
	p.Spec.NodeName = "node-a"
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
	// Through the watch's cache, as the skip writers ask. The watch asks
	// only for the node's pods.
	client := fake.NewClientset(istio, plain)
	var listed []string
	client.PrependReactor("list", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		listed = append(listed, a.(k8stesting.ListAction).GetListRestrictions().Fields.String())
		return false, nil, nil
	})
	e := &meshPods{}
	if e.meshProxy("ns", "i", "uid-i", "istio-proxy") {
		t.Error("answered before the watch")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.watch(ctx, client, "node-a"); err != nil {
		t.Fatal(err)
	}
	if len(listed) == 0 || listed[0] != "spec.nodeName=node-a" {
		t.Errorf("pod lists %q, want them scoped to the node", listed)
	}
	if !e.meshProxy("ns", "i", "uid-i", "istio-proxy") {
		t.Error("injected istio-proxy not a mesh proxy")
	}
	if e.meshProxy("ns", "p", "uid-p", "istio-proxy") || e.meshProxy("ns", "gone", "uid-gone", "istio-proxy") {
		t.Error("istio-proxy without the mark, or of an unknown pod, is a mesh proxy")
	}
	var none *meshPods
	if none.meshProxy("ns", "i", "uid-i", "istio-proxy") {
		t.Error("a nil cache answered")
	}
}

// The gateway pods' deny list takes the configured deny key.
func TestGatewayProxyDenyKey(t *testing.T) {
	s := &Service{}
	s.options.Gateway = GatewayOptions{ProxyDeniedCIDRs: []string{"10.0.0.0/16"}}
	g := s.newGatewayProxy()
	if !slices.Equal(g.extraDeny, []string{"10.0.0.0/16"}) {
		t.Errorf("deny list extras %v", g.extraDeny)
	}
}

// The reconcile's skip set holds only mesh proxies whose pod carries the mark.
func TestMeshProxyCgroups(t *testing.T) {
	istio := meshPod("i", map[string]string{"sidecar.istio.io/status": "x"}, nil)
	plain := meshPod("p", nil, nil)
	e := &meshPods{}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.watch(ctx, fake.NewClientset(istio, plain), "node-a"); err != nil {
		t.Fatal(err)
	}
	containers := &containercollection.ContainerCollection{}
	add := func(id uint64, pod, name string) {
		c := &containercollection.Container{CgroupID: id}
		c.Runtime.ContainerID = name + pod
		c.K8s.Namespace, c.K8s.PodName, c.K8s.ContainerName = "ns", pod, name
		c.K8s.PodUID = "uid-" + pod
		containers.AddContainer(c)
	}
	add(1, "i", "istio-proxy")
	add(2, "i", "app")
	add(3, "p", "istio-proxy") // named like the proxy, no mark
	s := &Service{options: ServiceOptions{Containers: containers}}
	if got := s.meshProxyCgroups(); len(got) != 0 {
		t.Errorf("before the pod cache: %v", got)
	}
	s.gatewayMeshPods.Store(e)
	if got := s.meshProxyCgroups(); len(got) != 1 || !got[1] {
		t.Errorf("skip set %v, want only cgroup 1", got)
	}
}

// A replacement pod with the same name does not inherit the old pod's mesh mark.
func TestMeshProxyNeedsThePodUID(t *testing.T) {
	istio := meshPod("i", map[string]string{"sidecar.istio.io/status": "x"}, nil)
	e := &meshPods{}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.watch(ctx, fake.NewClientset(istio), "node-a"); err != nil {
		t.Fatal(err)
	}
	if !e.meshProxy("ns", "i", "uid-i", "istio-proxy") {
		t.Fatal("the injected pod's own proxy is not a mesh proxy")
	}
	if e.meshProxy("ns", "i", "uid-replacement", "istio-proxy") || e.meshProxy("ns", "i", "", "istio-proxy") {
		t.Error("a container of another pod with the cached pod's name is a mesh proxy")
	}
	containers := &containercollection.ContainerCollection{}
	for id, uid := range map[uint64]string{1: "uid-i", 2: "uid-replacement"} {
		c := &containercollection.Container{CgroupID: id}
		c.Runtime.ContainerID = uid
		c.K8s.Namespace, c.K8s.PodName, c.K8s.ContainerName, c.K8s.PodUID = "ns", "i", "istio-proxy", uid
		containers.AddContainer(c)
	}
	s := &Service{options: ServiceOptions{Containers: containers}}
	s.gatewayMeshPods.Store(e)
	if got := s.meshProxyCgroups(); len(got) != 1 || !got[1] {
		t.Errorf("skip set %v, want only cgroup 1", got)
	}
}

// The watch asks for a reconcile when its cache gains a marked pod, and only then.
func TestMeshPodsAskForAReconcile(t *testing.T) {
	istio := meshPod("i", map[string]string{"sidecar.istio.io/status": "x"}, nil)
	client := fake.NewClientset(istio)
	var kicks atomic.Int32
	e := &meshPods{onMarked: func() { kicks.Add(1) }}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.watch(ctx, client, "node-a"); err != nil {
		t.Fatal(err)
	}
	waitKicks := func(want int32) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for kicks.Load() < want && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		// Let a wrong extra event arrive before comparing.
		time.Sleep(100 * time.Millisecond)
		if got := kicks.Load(); got != want {
			t.Fatalf("%d reconcile requests, want %d", got, want)
		}
	}
	waitKicks(1) // the first list
	pods := client.CoreV1().Pods("ns")
	if _, err := pods.Create(ctx, meshPod("plain", nil, nil), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitKicks(1)
	if _, err := pods.Create(ctx, meshPod("l", nil, map[string]string{"linkerd.io/control-plane-ns": "linkerd"}), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitKicks(2)
	// The same pod with a new UID (a replacement seen as an update) counts as new.
	replaced := meshPod("i", map[string]string{"sidecar.istio.io/status": "x"}, nil)
	replaced.UID = "uid-i-2"
	if _, err := pods.Update(ctx, replaced, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitKicks(3)
	// An update that keeps the UID and the mark is not news.
	replaced.Annotations["sidecar.istio.io/status"] = "y"
	if _, err := pods.Update(ctx, replaced, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitKicks(3)
	// The same UID gaining a second mesh's mark is news: that mesh's proxy becomes eligible.
	replaced.Labels = map[string]string{"linkerd.io/control-plane-ns": "linkerd"}
	if _, err := pods.Update(ctx, replaced, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitKicks(4)
	var s Service
	s.kickGateway() // no manager yet: nothing to ask
}
