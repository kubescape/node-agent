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
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/yaml"
)

// gatewayDNS are the nameservers a pod may be configured with, by DNS policy. Loopback addresses are never in them.
type gatewayDNS struct {
	// Cluster serves ClusterFirst pods: the kubelet's clusterDNS, and the addresses and endpoints of the service behind it.
	Cluster []netip.Addr
	// Node serves Default pods: the kubelet's resolvConf file.
	Node []netip.Addr
}

// trusted drops loopback and unspecified addresses: any pod can listen on its own loopback.
func trusted(addrs []netip.Addr) []netip.Addr {
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if a = a.Unmap(); a.IsValid() && !a.IsLoopback() && !a.IsUnspecified() {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return slices.Compact(out)
}

// podDNSServers returns the nameservers a pod is configured with, as the kubelet writes its resolv.conf from the pod's spec.
// The resolv.conf inside the container is not read: a process in the pod can rewrite it.
func podDNSServers(pod *corev1.Pod, d gatewayDNS) []netip.Addr {
	var out []netip.Addr
	switch pod.Spec.DNSPolicy {
	case corev1.DNSNone:
	case corev1.DNSDefault:
		out = append(out, d.Node...)
	case corev1.DNSClusterFirstWithHostNet:
		out = append(out, d.Cluster...)
	default:
		// ClusterFirst; a host-network pod with it gets the node's servers.
		if pod.Spec.HostNetwork {
			out = append(out, d.Node...)
		} else {
			out = append(out, d.Cluster...)
		}
	}
	if pod.Spec.DNSConfig != nil {
		for _, s := range pod.Spec.DNSConfig.Nameservers {
			if a, err := netip.ParseAddr(s); err == nil {
				out = append(out, a)
			}
		}
	}
	return trusted(out)
}

// Reasons a pod's containers could forge DNS answers that look received from its nameserver.
const (
	forgeDNSPrivileged = "a container is privileged or has NET_ADMIN or SYS_ADMIN, so it could forge its own DNS answers"
	forgeDNSRaw        = "container may send raw packets (NET_RAW not dropped)"
)

// podForgeDNS says why a container could forge DNS answers that look received from its nameserver ("" when none can).
func podForgeDNS(pod *corev1.Pod) string {
	var contexts []*corev1.SecurityContext
	for _, c := range pod.Spec.Containers {
		contexts = append(contexts, c.SecurityContext)
	}
	for _, c := range pod.Spec.InitContainers {
		contexts = append(contexts, c.SecurityContext)
	}
	for _, c := range pod.Spec.EphemeralContainers {
		contexts = append(contexts, c.SecurityContext)
	}
	raw := false
	for _, sc := range contexts {
		if sc != nil && sc.Privileged != nil && *sc.Privileged {
			return forgeDNSPrivileged
		}
		var add, drop []corev1.Capability
		if sc != nil && sc.Capabilities != nil {
			add, drop = sc.Capabilities.Add, sc.Capabilities.Drop
		}
		for _, c := range add {
			switch capName(c) {
			case "NET_ADMIN", "SYS_ADMIN", "ALL":
				return forgeDNSPrivileged
			case "NET_RAW":
				raw = true
			}
		}
		// The runtime's default set may hold NET_RAW (an AF_PACKET socket can inject an answer the tracer never sees leave).
		if !slices.ContainsFunc(drop, func(c corev1.Capability) bool { n := capName(c); return n == "NET_RAW" || n == "ALL" }) {
			raw = true
		}
	}
	if raw {
		return forgeDNSRaw
	}
	return ""
}

func capName(c corev1.Capability) string {
	return strings.TrimPrefix(strings.ToUpper(string(c)), "CAP_")
}

// clusterDNSServers returns the kubelet's clusterDNS plus the ClusterIPs and endpoints of the kube-system service behind it
// (kube-system/kube-dns when clusterDNS is not known). With socket-level load balancing a pod's answers come from an endpoint.
func clusterDNSServers(ctx context.Context, client kubernetes.Interface, clusterDNS []netip.Addr) ([]netip.Addr, error) {
	out := slices.Clone(clusterDNS)
	services, err := client.CoreV1().Services("kube-system").List(ctx, metav1.ListOptions{ResourceVersion: "0"})
	if err != nil {
		return trusted(out), fmt.Errorf("list kube-system services: %w", err)
	}
	var errs []error
	for _, svc := range services.Items {
		ips := serviceIPs(&svc)
		match := len(clusterDNS) == 0 && svc.Name == "kube-dns"
		for _, ip := range ips {
			match = match || slices.Contains(clusterDNS, ip)
		}
		if !match {
			continue
		}
		out = append(out, ips...)
		eps, err := endpointAddrs(ctx, client, svc.Namespace, svc.Name)
		if err != nil {
			errs = append(errs, err)
		}
		for _, ep := range eps {
			out = append(out, ep.Addr())
		}
	}
	return trusted(out), errors.Join(errs...)
}

func serviceIPs(svc *corev1.Service) []netip.Addr {
	var out []netip.Addr
	for _, ip := range append([]string{svc.Spec.ClusterIP}, svc.Spec.ClusterIPs...) {
		if a, err := netip.ParseAddr(ip); err == nil {
			out = append(out, a.Unmap())
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return slices.Compact(out)
}

// endpointAddrs returns the ready addresses of a service's EndpointSlices with each slice's ports (port 0: the slice lists none).
func endpointAddrs(ctx context.Context, client kubernetes.Interface, namespace, service string) ([]netip.AddrPort, error) {
	list, err := client.DiscoveryV1().EndpointSlices(namespace).List(ctx, metav1.ListOptions{LabelSelector: discoveryv1.LabelServiceName + "=" + service, ResourceVersion: "0"})
	if err != nil {
		return nil, fmt.Errorf("endpoints of %s/%s (needs list on discovery.k8s.io endpointslices): %w", namespace, service, err)
	}
	var out []netip.AddrPort
	for _, s := range list.Items {
		var ports []uint16
		for _, p := range s.Ports {
			if p.Port != nil && *p.Port > 0 && *p.Port <= 65535 {
				ports = append(ports, uint16(*p.Port))
			}
		}
		if len(ports) == 0 {
			ports = []uint16{0}
		}
		for _, ep := range s.Endpoints {
			if ep.Conditions.Ready != nil && !*ep.Conditions.Ready {
				continue
			}
			for _, ip := range ep.Addresses {
				a, err := netip.ParseAddr(ip)
				if err != nil {
					continue
				}
				for _, p := range ports {
					out = append(out, netip.AddrPortFrom(a.Unmap(), p))
				}
			}
		}
	}
	return out, nil
}

// kubernetesAPIAddrs returns the default/kubernetes service's ClusterIPs on its ports and its endpoints on theirs.
func kubernetesAPIAddrs(ctx context.Context, client kubernetes.Interface) ([]netip.AddrPort, error) {
	svc, err := client.CoreV1().Services("default").Get(ctx, "kubernetes", metav1.GetOptions{ResourceVersion: "0"})
	if err != nil {
		return nil, fmt.Errorf("service default/kubernetes: %w", err)
	}
	var out []netip.AddrPort
	for _, ip := range serviceIPs(svc) {
		for _, p := range svc.Spec.Ports {
			if p.Port > 0 && p.Port <= 65535 {
				out = append(out, netip.AddrPortFrom(ip, uint16(p.Port)))
			}
		}
	}
	eps, err := endpointAddrs(ctx, client, "default", "kubernetes")
	out = append(out, eps...)
	slices.SortFunc(out, func(a, b netip.AddrPort) int { return a.Compare(b) })
	return slices.Compact(out), err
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
				out = append(out, a)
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

// gatewayInputs reads, at most once per interval, the nameservers pods may use and the API server's addresses.
// A part that cannot be read keeps its last good value.
type gatewayInputs struct {
	client             kubernetes.Interface
	procRoot, hostRoot string
	interval           time.Duration
	report             func(error)
	now                func() time.Time

	mu    sync.Mutex
	dns   gatewayDNS
	dnsAt time.Time
	api   []netip.AddrPort
	apiAt time.Time
}

func (g *gatewayInputs) clock() time.Time {
	if g.now != nil {
		return g.now()
	}
	return time.Now()
}

// DNS returns the nameservers pods may be configured with.
func (g *gatewayInputs) DNS(ctx context.Context) gatewayDNS {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.dnsAt.IsZero() && g.clock().Sub(g.dnsAt) < g.interval {
		return g.dns
	}
	g.dnsAt = g.clock()
	cluster, resolvConf, err := kubeletDNS(g.procRoot, g.hostRoot)
	if err != nil {
		g.report(fmt.Errorf("sandbox gateway bypass names: kubelet DNS settings: %w", err))
		resolvConf = "/etc/resolv.conf"
	}
	next := gatewayDNS{Node: readResolvConf(filepath.Join(g.hostRoot, resolvConf))}
	next.Cluster, err = clusterDNSServers(ctx, g.client, cluster)
	if err != nil {
		g.report(fmt.Errorf("sandbox gateway bypass names: cluster DNS: %w", err))
	}
	if len(next.Cluster) == 0 || (err != nil && len(g.dns.Cluster) > 0) {
		// A partial read (endpoints missing) must not replace the last full list.
		next.Cluster = g.dns.Cluster
	}
	if len(next.Node) == 0 {
		next.Node = g.dns.Node
	}
	g.dns = next
	return next
}

// KubernetesAPI returns the API server's addresses. A failed read keeps the last good ones and returns its error once.
func (g *gatewayInputs) KubernetesAPI(ctx context.Context) ([]netip.AddrPort, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.apiAt.IsZero() && g.clock().Sub(g.apiAt) < g.interval {
		return g.api, nil
	}
	g.apiAt = g.clock()
	api, err := kubernetesAPIAddrs(ctx, g.client)
	if err == nil || len(g.api) == 0 {
		g.api = api
	}
	return g.api, err
}
