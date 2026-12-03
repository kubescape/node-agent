package integration

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stesting "k8s.io/client-go/testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func addrList(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

func TestPodDNSServers(t *testing.T) {
	d := gatewayDNS{Cluster: addrList("10.96.0.10"), Node: addrList("169.254.169.253")}
	pod := func(policy corev1.DNSPolicy, extra ...string) *corev1.Pod {
		p := &corev1.Pod{Spec: corev1.PodSpec{DNSPolicy: policy}}
		if len(extra) > 0 {
			p.Spec.DNSConfig = &corev1.PodDNSConfig{Nameservers: extra}
		}
		return p
	}
	for name, tc := range map[string]struct {
		pod  *corev1.Pod
		want []netip.Addr
	}{
		"cluster first (the default)":  {pod(""), addrList("10.96.0.10")},
		"cluster first plus dnsConfig": {pod(corev1.DNSClusterFirst, "1.1.1.1"), addrList("1.1.1.1", "10.96.0.10")},
		"default: the node's":          {pod(corev1.DNSDefault), addrList("169.254.169.253")},
		"none: only dnsConfig":         {pod(corev1.DNSNone, "8.8.8.8", "bad"), addrList("8.8.8.8")},
		"loopback never trusted":       {pod(corev1.DNSNone, "127.0.0.53", "::1", "8.8.8.8"), addrList("8.8.8.8")},
	} {
		if got := podDNSServers(tc.pod, d); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

func TestPodForgeDNS(t *testing.T) {
	yes := true
	no := false
	caps := func(add, drop []corev1.Capability) *corev1.SecurityContext {
		return &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Add: add, Drop: drop}}
	}
	all := []corev1.Capability{"ALL"}
	for name, tc := range map[string]struct {
		sc   *corev1.SecurityContext
		want string
	}{
		"no context":                {nil, forgeDNSRaw},
		"no capabilities":           {&corev1.SecurityContext{Privileged: &no}, forgeDNSRaw},
		"privileged":                {&corev1.SecurityContext{Privileged: &yes}, forgeDNSPrivileged},
		"privileged drops ALL":      {&corev1.SecurityContext{Privileged: &yes, Capabilities: &corev1.Capabilities{Drop: all}}, forgeDNSPrivileged},
		"NET_ADMIN":                 {caps([]corev1.Capability{"NET_ADMIN"}, all), forgeDNSPrivileged},
		"cap_sys_admin":             {caps([]corev1.Capability{"cap_sys_admin"}, all), forgeDNSPrivileged},
		"adds ALL":                  {caps(all, all), forgeDNSPrivileged},
		"adds NET_RAW":              {caps([]corev1.Capability{"NET_RAW"}, all), forgeDNSRaw},
		"drops NET_ADMIN only":      {caps(nil, []corev1.Capability{"NET_ADMIN"}), forgeDNSRaw},
		"drops NET_RAW":             {caps(nil, []corev1.Capability{"NET_RAW"}), ""},
		"drops cap_net_raw":         {caps(nil, []corev1.Capability{"cap_net_raw"}), ""},
		"drops ALL":                 {caps(nil, all), ""},
		"drops ALL, adds others":    {caps([]corev1.Capability{"NET_BIND_SERVICE"}, all), ""},
		"drops NET_RAW, privileged": {&corev1.SecurityContext{Privileged: &yes, Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"NET_RAW"}}}, forgeDNSPrivileged},
	} {
		// The other container drops ALL, so the verdict is the one container's under test.
		for _, where := range []string{"container", "init", "ephemeral"} {
			pod := &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "plain", SecurityContext: caps(nil, all)}}}}
			switch where {
			case "container":
				pod.Spec.Containers = append(pod.Spec.Containers, corev1.Container{Name: "x", SecurityContext: tc.sc})
			case "init":
				pod.Spec.InitContainers = []corev1.Container{{Name: "x", SecurityContext: tc.sc}}
			case "ephemeral":
				pod.Spec.EphemeralContainers = []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "x", SecurityContext: tc.sc}}}
			}
			if got := podForgeDNS(pod); got != tc.want {
				t.Errorf("%s in an %s container: %q, want %q", name, where, got, tc.want)
			}
		}
	}
	// Every container must drop it: one that keeps the default set turns names off for the pod.
	both := &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{
		{Name: "a", SecurityContext: caps(nil, all)}, {Name: "b", SecurityContext: caps(nil, []corev1.Capability{"NET_RAW"})}}}}
	if got := podForgeDNS(both); got != "" {
		t.Errorf("every container drops NET_RAW: %q", got)
	}
	both.Spec.Containers[1].SecurityContext = nil
	if got := podForgeDNS(both); got != forgeDNSRaw {
		t.Errorf("one container keeps NET_RAW: %q", got)
	}
}

func kubeDNSObjects() []runtime.Object {
	return []runtime.Object{
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "kube-dns"}, Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.10", ClusterIPs: []string{"10.96.0.10", "fd00::a"}}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "metrics-server"}, Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.20"}},
		&discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "kube-dns-x", Labels: map[string]string{discoveryv1.LabelServiceName: "kube-dns"}},
			Endpoints: []discoveryv1.Endpoint{{Addresses: []string{"10.244.0.5"}}}},
		&discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "metrics-x", Labels: map[string]string{discoveryv1.LabelServiceName: "metrics-server"}},
			Endpoints: []discoveryv1.Endpoint{{Addresses: []string{"10.244.0.9"}}}},
	}
}

func TestClusterDNSServers(t *testing.T) {
	ctx := context.Background()
	// The service is found by the kubelet's clusterDNS, whatever its name; other services are not trusted.
	got, err := clusterDNSServers(ctx, fake.NewClientset(kubeDNSObjects()...), addrList("10.96.0.10"))
	if want := addrList("10.96.0.10", "10.244.0.5", "fd00::a"); err != nil || !slices.Equal(got, want) {
		t.Errorf("%v %v, want the service and its endpoints %v", got, err, want)
	}
	// NodeLocal DNSCache as the clusterDNS: trusted as configured, and no service matches it.
	got, _ = clusterDNSServers(ctx, fake.NewClientset(kubeDNSObjects()...), addrList("169.254.20.10"))
	if want := addrList("169.254.20.10"); !slices.Equal(got, want) {
		t.Errorf("NodeLocal DNSCache: %v, want %v", got, want)
	}
	// clusterDNS unknown: kube-system/kube-dns by name.
	got, _ = clusterDNSServers(ctx, fake.NewClientset(kubeDNSObjects()...), nil)
	if want := addrList("10.96.0.10", "10.244.0.5", "fd00::a"); !slices.Equal(got, want) {
		t.Errorf("no clusterDNS: %v, want %v", got, want)
	}
	rke2 := fake.NewClientset(&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "rke2-coredns-rke2-coredns"}, Spec: corev1.ServiceSpec{ClusterIP: "10.43.0.10"}})
	if got, err := clusterDNSServers(ctx, rke2, addrList("10.43.0.10")); err != nil || !slices.Equal(got, addrList("10.43.0.10")) {
		t.Errorf("another service name: %v %v", got, err)
	}
	forbidden := fake.NewClientset(kubeDNSObjects()...)
	forbidden.PrependReactor("list", "endpointslices", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "discovery.k8s.io", Resource: "endpointslices"}, "", errors.New("no RBAC"))
	})
	got, err = clusterDNSServers(ctx, forbidden, addrList("10.96.0.10"))
	if err == nil || !slices.Contains(got, netip.MustParseAddr("10.96.0.10")) || slices.Contains(got, netip.MustParseAddr("10.244.0.5")) {
		t.Errorf("endpoints forbidden: %v %v, want the service address kept and the error reported", got, err)
	}
}

func TestKubernetesAPIAddrs(t *testing.T) {
	port := int32(6443)
	notReady := false
	client := fake.NewClientset(
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "kubernetes"},
			Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.1", ClusterIPs: []string{"10.96.0.1"}, Ports: []corev1.ServicePort{{Name: "https", Port: 443}}}},
		&discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "kubernetes", Labels: map[string]string{discoveryv1.LabelServiceName: "kubernetes"}},
			Ports:     []discoveryv1.EndpointPort{{Port: &port}},
			Endpoints: []discoveryv1.Endpoint{{Addresses: []string{"172.18.0.2"}}, {Addresses: []string{"172.18.0.3"}, Conditions: discoveryv1.EndpointConditions{Ready: &notReady}}}},
		&discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "other", Labels: map[string]string{discoveryv1.LabelServiceName: "other"}},
			Endpoints: []discoveryv1.Endpoint{{Addresses: []string{"10.244.0.9"}}}},
	)
	got, err := kubernetesAPIAddrs(context.Background(), client)
	want := []netip.AddrPort{netip.MustParseAddrPort("10.96.0.1:443"), netip.MustParseAddrPort("172.18.0.2:6443")}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("%v %v, want %v", got, err, want)
	}
	if _, err := kubernetesAPIAddrs(context.Background(), fake.NewClientset()); err == nil {
		t.Error("no error without the service")
	}
}

func TestGatewayInputsKeepTheLastGoodValues(t *testing.T) {
	ctx := context.Background()
	client := fake.NewClientset(append(kubeDNSObjects(),
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "kubernetes"},
			Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.1", Ports: []corev1.ServicePort{{Port: 443}}}})...)
	now := time.Unix(1000, 0)
	var reported []error
	procRoot, hostRoot := fakeKubelet(t, []string{"--cluster-dns=10.96.0.10"}, "")
	in := &gatewayInputs{client: client, procRoot: procRoot, hostRoot: hostRoot, interval: 30 * time.Second,
		report: func(err error) { reported = append(reported, err) }, now: func() time.Time { return now }}
	if api, err := in.KubernetesAPI(ctx); err != nil || len(api) != 1 {
		t.Fatalf("api %v %v", api, err)
	}
	if dns := in.DNS(ctx); !slices.Contains(dns.Cluster, netip.MustParseAddr("10.244.0.5")) {
		t.Fatalf("dns %+v", dns)
	}
	broken := errors.New("apiserver down")
	client.PrependReactor("*", "*", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, broken })
	// Within the interval nothing is read.
	if api, err := in.KubernetesAPI(ctx); err != nil || len(api) != 1 {
		t.Errorf("cached: %v %v", api, err)
	}
	now = now.Add(time.Minute)
	if api, err := in.KubernetesAPI(ctx); !errors.Is(err, broken) || len(api) != 1 {
		t.Errorf("after a failed read: %v %v, want the last addresses and the error", api, err)
	}
	if dns := in.DNS(ctx); !slices.Contains(dns.Cluster, netip.MustParseAddr("10.96.0.10")) {
		t.Errorf("after a failed read the cluster DNS is %v", dns.Cluster)
	}
	if len(reported) == 0 {
		t.Error("the failed cluster DNS read was not reported")
	}
}

func TestReadResolvConf(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(path, []byte("search x\nnameserver 169.254.169.253\nnameserver bad\n# nameserver 1.1.1.1\nnameserver ::ffff:10.0.0.2\nnameserver 127.0.0.53\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, want := readResolvConf(path), addrList("10.0.0.2", "169.254.169.253"); !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
	if got := readResolvConf(filepath.Join(t.TempDir(), "missing")); got != nil {
		t.Errorf("missing file: %v", got)
	}
}

// fakeKubelet writes host init, a kubelet in the host PID namespace and a container process named
// kubelet in another, under procRoot, and the kubelet's config file under hostRoot.
func fakeKubelet(t *testing.T, args []string, config string) (procRoot, hostRoot string) {
	t.Helper()
	procRoot, hostRoot = t.TempDir(), t.TempDir()
	for _, p := range []struct{ pid, comm, ns, cmdline string }{
		{"1", "systemd", "pid:[4026531836]", "/sbin/init\x00"},
		{"50", "kubelet", "pid:[4026532999]", "kubelet\x00--config=/etc/evil.yaml\x00"},
		{"742", "kubelet", "pid:[4026531836]", strings.Join(append([]string{"/usr/bin/kubelet"}, args...), "\x00") + "\x00"},
	} {
		dir := filepath.Join(procRoot, p.pid)
		if err := os.MkdirAll(filepath.Join(dir, "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(dir, "comm"), []byte(p.comm+"\n"), 0o600)
		_ = os.WriteFile(filepath.Join(dir, "cmdline"), []byte(p.cmdline), 0o600)
		if err := os.Symlink(p.ns, filepath.Join(dir, "ns", "pid")); err != nil {
			t.Fatal(err)
		}
	}
	if config != "" {
		_ = os.MkdirAll(filepath.Join(hostRoot, "etc/kubernetes/kubelet"), 0o755)
		_ = os.WriteFile(filepath.Join(hostRoot, "etc/kubernetes/kubelet/config.yaml"), []byte(config), 0o600)
	}
	return procRoot, hostRoot
}

func TestKubeletDNS(t *testing.T) {
	procRoot, hostRoot := fakeKubelet(t, []string{"--config", "/etc/kubernetes/kubelet/config.yaml", "--node-ip=10.0.0.5"},
		"kind: KubeletConfiguration\nclusterDNS:\n- 10.100.0.10\n- 127.0.0.1\nresolvConf: /run/systemd/resolve/resolv.conf\n")
	dns, resolvConf, err := kubeletDNS(procRoot, hostRoot)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(dns, addrList("10.100.0.10")) || resolvConf != "/run/systemd/resolve/resolv.conf" {
		t.Errorf("clusterDNS %v resolvConf %q, want the config's, without loopback", dns, resolvConf)
	}

	procRoot, hostRoot = fakeKubelet(t, []string{"--config=/etc/kubernetes/kubelet/config.yaml", "--cluster-dns=10.43.0.10", "--resolv-conf", "/etc/k8s-resolv.conf"},
		"clusterDNS: [10.100.0.10]\n")
	dns, resolvConf, err = kubeletDNS(procRoot, hostRoot)
	if err != nil || !slices.Equal(dns, addrList("10.43.0.10")) || resolvConf != "/etc/k8s-resolv.conf" {
		t.Errorf("flags: %v %q %v, want them over the config file", dns, resolvConf, err)
	}

	procRoot, hostRoot = fakeKubelet(t, nil, "")
	if _, resolvConf, err = kubeletDNS(procRoot, hostRoot); err != nil || resolvConf != "/etc/resolv.conf" {
		t.Errorf("no flags: %q %v, want the kubelet default", resolvConf, err)
	}
	if _, _, err := kubeletDNS(t.TempDir(), hostRoot); err == nil {
		t.Error("no error without a kubelet process")
	}
	for _, args := range [][]string{{"--config=/etc/../../../root/config.yaml"}, {"--resolv-conf=../../etc/shadow"}, {"--resolv-conf=/etc/../../x"}} {
		procRoot, hostRoot = fakeKubelet(t, args, "")
		if _, _, err := kubeletDNS(procRoot, hostRoot); err == nil {
			t.Errorf("%v: a path that leaves the host root was accepted", args)
		}
	}
}

func TestKubeletDNSIgnoresAContainerProcessNamedKubelet(t *testing.T) {
	procRoot, hostRoot := fakeKubelet(t, []string{"--cluster-dns=10.100.0.10"}, "")
	dns, _, err := kubeletDNS(procRoot, hostRoot)
	if err != nil || !slices.Equal(dns, addrList("10.100.0.10")) {
		t.Errorf("%v %v, want the host kubelet's flags, not the container's", dns, err)
	}
	_ = os.Remove(filepath.Join(procRoot, "742", "ns", "pid"))
	_ = os.Symlink("pid:[4026532999]", filepath.Join(procRoot, "742", "ns", "pid"))
	if _, _, err := kubeletDNS(procRoot, hostRoot); err == nil {
		t.Error("a kubelet outside the host PID namespace was used")
	}
}
