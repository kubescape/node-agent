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

func TestDetectClusterDNS(t *testing.T) {
	client := fake.NewClientset(
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "kube-dns"}, Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.10", ClusterIPs: []string{"10.96.0.10", "fd00::a"}}},
		&discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "kube-dns-x", Labels: map[string]string{discoveryv1.LabelServiceName: "kube-dns"}},
			Endpoints: []discoveryv1.Endpoint{{Addresses: []string{"10.244.0.5"}}}},
		&discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "other", Labels: map[string]string{discoveryv1.LabelServiceName: "other"}},
			Endpoints: []discoveryv1.Endpoint{{Addresses: []string{"10.244.0.9"}}}},
	)
	got, err := detectClusterDNS(context.Background(), client, "kube-system/kube-dns")
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(got, func(a, b netip.Addr) int { return a.Compare(b) })
	got = slices.Compact(got)
	if want := addrList("10.96.0.10", "10.244.0.5", "169.254.20.10", "fd00::a"); !slices.Equal(got, want) {
		t.Errorf("%v, want the service, its endpoints and NodeLocal DNSCache %v", got, want)
	}
	forbidden := fake.NewClientset(&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "kube-dns"}, Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.10"}})
	forbidden.PrependReactor("list", "endpointslices", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "discovery.k8s.io", Resource: "endpointslices"}, "", errors.New("no RBAC"))
	})
	got, err = detectClusterDNS(context.Background(), forbidden, "kube-system/kube-dns")
	if err == nil || !slices.Contains(got, netip.MustParseAddr("10.96.0.10")) {
		t.Errorf("endpoints forbidden: %v %v, want the service address kept and the error reported", got, err)
	}
	if _, err := detectClusterDNS(context.Background(), fake.NewClientset(), "kube-system/kube-dns"); err == nil {
		t.Error("no error without the service")
	}
	rke2 := fake.NewClientset(&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "rke2-coredns-rke2-coredns"}, Spec: corev1.ServiceSpec{ClusterIP: "10.43.0.10"}})
	if got, err := detectClusterDNS(context.Background(), rke2, "kube-system/rke2-coredns-rke2-coredns"); err != nil || !slices.Contains(got, netip.MustParseAddr("10.43.0.10")) {
		t.Errorf("a configured service name: %v %v", got, err)
	}
}

func TestReadResolvConf(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(path, []byte("search x\nnameserver 169.254.169.253\nnameserver bad\n# nameserver 1.1.1.1\nnameserver ::ffff:10.0.0.2\nnameserver 127.0.0.53\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, want := readResolvConf(path), addrList("169.254.169.253", "10.0.0.2"); !slices.Equal(got, want) {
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
