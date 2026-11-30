package integration

import (
	"bufio"
	"context"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// nodeLocalDNS is NodeLocal DNSCache's listen address, which pods reach in place of the cluster DNS service.
var nodeLocalDNS = netip.MustParseAddr("169.254.20.10")

// gatewayDNS are the nameservers a pod may be configured with, by DNS policy.
type gatewayDNS struct {
	// Cluster serves ClusterFirst pods: the cluster DNS service and its endpoints, or the configured list.
	Cluster []netip.Addr
	// Node serves Default pods: the node's resolv.conf.
	Node []netip.Addr
}

// podDNSServers returns the nameservers a pod is configured with, as the kubelet writes its resolv.conf.
func podDNSServers(pod *corev1.Pod, d gatewayDNS) []netip.Addr {
	var out []netip.Addr
	switch pod.Spec.DNSPolicy {
	case corev1.DNSNone:
	case corev1.DNSDefault:
		out = append(out, d.Node...)
	default:
		out = append(out, d.Cluster...)
	}
	if pod.Spec.DNSConfig != nil {
		for _, s := range pod.Spec.DNSConfig.Nameservers {
			if a, err := netip.ParseAddr(s); err == nil {
				out = append(out, a.Unmap())
			}
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return slices.Compact(out)
}

// detectClusterDNS reads the kube-system/kube-dns service's addresses and its endpoints, plus NodeLocal DNSCache's address.
func detectClusterDNS(ctx context.Context, client kubernetes.Interface) ([]netip.Addr, error) {
	svc, err := client.CoreV1().Services("kube-system").Get(ctx, "kube-dns", metav1.GetOptions{ResourceVersion: "0"})
	if err != nil {
		return nil, fmt.Errorf("cluster DNS service kube-system/kube-dns: %w", err)
	}
	out := []netip.Addr{nodeLocalDNS}
	for _, ip := range append([]string{svc.Spec.ClusterIP}, svc.Spec.ClusterIPs...) {
		if a, err := netip.ParseAddr(ip); err == nil {
			out = append(out, a.Unmap())
		}
	}
	// With socket-level load balancing a pod's packets carry an endpoint's address, not the service's.
	list, err := client.DiscoveryV1().EndpointSlices("kube-system").List(ctx, metav1.ListOptions{LabelSelector: discoveryv1.LabelServiceName + "=kube-dns", ResourceVersion: "0"})
	if err != nil {
		return nil, fmt.Errorf("cluster DNS endpoints: %w", err)
	}
	for _, s := range list.Items {
		for _, ep := range s.Endpoints {
			for _, ip := range ep.Addresses {
				if a, err := netip.ParseAddr(ip); err == nil {
					out = append(out, a.Unmap())
				}
			}
		}
	}
	return out, nil
}

// readResolvConf returns the nameservers of a resolv.conf file.
func readResolvConf(path string) []netip.Addr {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	var out []netip.Addr
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 2 && fields[0] == "nameserver" {
			if a, err := netip.ParseAddr(fields[1]); err == nil {
				out = append(out, a.Unmap())
			}
		}
	}
	return out
}
