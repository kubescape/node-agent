package integration

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/yaml"
)

// nodeLocalDNS is NodeLocal DNSCache's listen address, which pods reach in place of the cluster DNS service.
var nodeLocalDNS = netip.MustParseAddr("169.254.20.10")

// gatewayDNS are the nameservers a pod may be configured with, by DNS policy. Loopback addresses are never in them.
type gatewayDNS struct {
	// Cluster serves ClusterFirst pods: the kubelet's clusterDNS and the cluster DNS service's endpoints, or the configured list.
	Cluster []netip.Addr
	// Node serves Default pods: the kubelet's resolvConf file.
	Node []netip.Addr
}

// trusted drops loopback addresses: any pod can listen on its own loopback.
func trusted(addrs []netip.Addr) []netip.Addr {
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if a = a.Unmap(); a.IsValid() && !a.IsLoopback() && !a.IsUnspecified() {
			out = append(out, a)
		}
	}
	return out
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
	out = trusted(out)
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return slices.Compact(out)
}

// detectClusterDNS reads a "<namespace>/<name>" DNS service's addresses and endpoints, plus NodeLocal DNSCache's address.
func detectClusterDNS(ctx context.Context, client kubernetes.Interface, service string) ([]netip.Addr, error) {
	namespace, name, ok := strings.Cut(service, "/")
	if !ok {
		return nil, fmt.Errorf("cluster DNS service %q is not <namespace>/<name>", service)
	}
	svc, err := client.CoreV1().Services(namespace).Get(ctx, name, metav1.GetOptions{ResourceVersion: "0"})
	if err != nil {
		return nil, fmt.Errorf("cluster DNS service %s: %w", service, err)
	}
	out := []netip.Addr{nodeLocalDNS}
	for _, ip := range append([]string{svc.Spec.ClusterIP}, svc.Spec.ClusterIPs...) {
		if a, err := netip.ParseAddr(ip); err == nil {
			out = append(out, a.Unmap())
		}
	}
	// With socket-level load balancing a pod's packets carry an endpoint's address, not the service's.
	list, err := client.DiscoveryV1().EndpointSlices(namespace).List(ctx, metav1.ListOptions{LabelSelector: discoveryv1.LabelServiceName + "=" + name, ResourceVersion: "0"})
	if err != nil {
		// The service's own address still holds; only the endpoints, for socket-level load balancing, are missing.
		return trusted(out), fmt.Errorf("cluster DNS endpoints of %s (needs list on discovery.k8s.io endpointslices): %w", service, err)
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
	return trusted(out), nil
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
	return trusted(out)
}

// kubeletDNS reads the kubelet's clusterDNS and resolvConf from its flags or config file (procRoot: host /proc).
func kubeletDNS(procRoot, hostRoot string) (clusterDNS []netip.Addr, resolvConf string, err error) {
	args, err := kubeletArgs(procRoot)
	if err != nil {
		return nil, "", err
	}
	flag := func(name string) (string, bool) {
		for i, a := range args {
			if v, ok := strings.CutPrefix(a, "--"+name+"="); ok {
				return v, true
			}
			if a == "--"+name && i+1 < len(args) {
				return args[i+1], true
			}
		}
		return "", false
	}
	var cfg struct {
		ClusterDNS []string `json:"clusterDNS"`
		ResolvConf *string  `json:"resolvConf"`
	}
	if path, ok := flag("config"); ok {
		if !hostPath(path) {
			return nil, "", fmt.Errorf("kubelet config path %q is not a clean absolute path", path)
		}
		data, err := os.ReadFile(filepath.Join(hostRoot, path))
		if err != nil {
			return nil, "", fmt.Errorf("kubelet config: %w", err)
		}
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return nil, "", fmt.Errorf("kubelet config %s: %w", path, err)
		}
	}
	if v, ok := flag("cluster-dns"); ok {
		cfg.ClusterDNS = strings.Split(v, ",")
	}
	resolvConf = "/etc/resolv.conf"
	if cfg.ResolvConf != nil {
		resolvConf = *cfg.ResolvConf
	}
	if v, ok := flag("resolv-conf"); ok {
		resolvConf = v
	}
	if !hostPath(resolvConf) {
		return nil, "", fmt.Errorf("kubelet resolvConf path %q is not a clean absolute path", resolvConf)
	}
	for _, s := range cfg.ClusterDNS {
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			clusterDNS = append(clusterDNS, a)
		}
	}
	return trusted(clusterDNS), resolvConf, nil
}

// hostPath reports whether p is a clean absolute path, so joined to the host root it stays inside it.
func hostPath(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p
}

// kubeletArgs returns the command line of the kubelet process in the host's PID namespace;
// a container process named kubelet is ignored.
func kubeletArgs(procRoot string) ([]string, error) {
	hostPID, err := os.Readlink(filepath.Join(procRoot, "1", "ns", "pid"))
	if err != nil {
		return nil, fmt.Errorf("host PID namespace: %w", err)
	}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		comm, err := os.ReadFile(filepath.Join(procRoot, e.Name(), "comm"))
		if err != nil || strings.TrimSpace(string(comm)) != "kubelet" {
			continue
		}
		if ns, err := os.Readlink(filepath.Join(procRoot, e.Name(), "ns", "pid")); err != nil || ns != hostPID {
			continue
		}
		cmdline, err := os.ReadFile(filepath.Join(procRoot, e.Name(), "cmdline"))
		if err != nil {
			continue
		}
		return strings.Split(strings.TrimRight(string(cmdline), "\x00"), "\x00"), nil
	}
	return nil, errors.New("no kubelet process found")
}
