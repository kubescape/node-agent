package integration

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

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
	got, err := detectClusterDNS(context.Background(), client)
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(got, func(a, b netip.Addr) int { return a.Compare(b) })
	got = slices.Compact(got)
	if want := addrList("10.96.0.10", "10.244.0.5", "169.254.20.10", "fd00::a"); !slices.Equal(got, want) {
		t.Errorf("%v, want the service, its endpoints and NodeLocal DNSCache %v", got, want)
	}
	if _, err := detectClusterDNS(context.Background(), fake.NewClientset()); err == nil {
		t.Error("no error without the service")
	}
}

func TestReadResolvConf(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(path, []byte("search x\nnameserver 169.254.169.253\nnameserver bad\n# nameserver 1.1.1.1\nnameserver ::ffff:10.0.0.2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, want := readResolvConf(path), addrList("169.254.169.253", "10.0.0.2"); !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
	if got := readResolvConf(filepath.Join(t.TempDir(), "missing")); got != nil {
		t.Errorf("missing file: %v", got)
	}
}
