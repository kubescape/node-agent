package integration

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/metricsmanager"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/httpgateway"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
)

// gatewayRangesTTL is how long one read of the cluster ranges serves the exempt set and the gateway pod limit.
const gatewayRangesTTL = 30 * time.Second

// gatewayRangesRetry is how soon a failed read is tried again.
const gatewayRangesRetry = 5 * time.Second

// gatewayRanges reads the cluster ranges at most once per TTL and reports a missing part loudly.
type gatewayRanges struct {
	reader  *ClusterCIDRReader
	client  kubernetes.Interface
	metrics metricsmanager.MetricsManager
	now     func() time.Time
	// override: configured ranges (sandboxPolicyGatewayProxyDeniedCIDRs) stand in for a range detection misses.
	override bool

	mu      sync.Mutex
	at      time.Time
	last    sandboxpolicy.ClusterCIDRs
	missing map[string]bool
	// apiIPs are the kubernetes.default ClusterIPs, read at apiAt (apiOK: read once).
	apiIPs []netip.Addr
	apiAt  time.Time
	apiOK  bool
	// failed: the last read of the ranges (or of the ClusterIPs) failed.
	failed, apiFailed bool
}

// fresh reports whether a read at `at` still serves: a good one for the TTL, a failed one for the retry time.
func (g *gatewayRanges) fresh(at time.Time, failed bool) bool {
	ttl := gatewayRangesTTL
	if failed {
		ttl = gatewayRangesRetry
	}
	return !at.IsZero() && g.now().Sub(at) < ttl
}

// kubernetesClusterIPs returns the default/kubernetes ClusterIPs, read at most once per TTL; a failed read keeps the last ones.
func (g *gatewayRanges) kubernetesClusterIPs(ctx context.Context) ([]netip.Addr, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.fresh(g.apiAt, g.apiFailed) {
		return g.apiIPs, nil
	}
	g.apiAt = g.now()
	svc, err := g.client.CoreV1().Services(metav1.NamespaceDefault).Get(ctx, "kubernetes", metav1.GetOptions{ResourceVersion: "0"})
	g.apiFailed = err != nil
	if err != nil {
		return g.apiIPs, fmt.Errorf("get default/kubernetes: %w", err)
	}
	g.apiIPs, g.apiOK = serviceIPs(svc), true
	return g.apiIPs, nil
}

// redirectExempt is the manager's Exempt hook. It fails until the service
// ranges and the kubernetes.default ClusterIPs have been read once, so the
// manager keeps adopted entries instead of pruning them.
func (g *gatewayRanges) redirectExempt(ctx context.Context, configured []string, report func(error)) ([]netip.Prefix, error) {
	cluster, _, svcKnown, readErr := g.read(ctx)
	if readErr != nil {
		report(fmt.Errorf("sandbox gateway redirect: cluster ranges: %w", readErr))
	}
	api, apiErr := g.kubernetesClusterIPs(ctx)
	if apiErr != nil {
		report(fmt.Errorf("sandbox gateway redirect: %w", apiErr))
	}
	g.mu.Lock()
	apiOK := g.apiOK
	g.mu.Unlock()
	if !svcKnown || !apiOK {
		return nil, fmt.Errorf("the service ranges or the API server's ClusterIP have not been read yet")
	}
	set, bad := redirectExemptRanges(cluster.Services, api, configured)
	if len(bad) > 0 {
		report(fmt.Errorf("sandbox gateway redirect: exempt ranges that do not parse: %v", bad))
	}
	return set, nil
}

// read returns the ranges, which parts detection ever read in this process, and the error of a read made by this call.
func (g *gatewayRanges) read(ctx context.Context) (ranges sandboxpolicy.ClusterCIDRs, podsKnown, svcKnown bool, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.fresh(g.at, g.failed) {
		g.last, err = g.reader.Read(ctx, g.client)
		g.at, g.failed = g.now(), err != nil
		g.observeMissing(err)
	}
	podsKnown, svcKnown = g.reader.Known()
	return g.last, podsKnown, svcKnown, err
}

// observeMissing sets the metric for each part and warns when a part becomes missing.
func (g *gatewayRanges) observeMissing(err error) {
	if g.missing == nil {
		g.missing = map[string]bool{}
	}
	for part, list := range map[string][]string{"pods": g.last.Pods, "services": g.last.Services} {
		missing := len(list) == 0 && !g.override
		if g.metrics != nil {
			g.metrics.SetSandboxGatewayRangeMissing(part, missing)
		}
		if was, seen := g.missing[part]; missing && (!seen || !was) {
			logger.L().Warning("sandbox gateway: a cluster range is unknown; the gateway pod limit does not cover it",
				helpers.String("range", part), helpers.Error(err))
		}
		g.missing[part] = missing
	}
}

// gatewayProxy finds the gateway's own pods and the limit on their outbound connections.
type gatewayProxy struct {
	client    kubernetes.Interface
	nodeName  string
	namespace string
	selector  labels.Selector
	allow     []httpgateway.ProxyAllow
	extraDeny []string // sandboxPolicyGatewayProxyDeniedCIDRs, for ranges detection misses
	// podIPs returns the pod addresses the cluster-wide pod watch knows (nil: none known).
	podIPs func() []netip.Addr
	ranges *gatewayRanges
	// nodes and pods are informer caches (nil: the API server is asked).
	nodes corelisters.NodeLister
	pods  corelisters.PodLister
	// podCgroup returns a pod's cgroup path below the cgroup root, or false while it is not known.
	podCgroup func(*corev1.Pod) (string, bool)
	report    func(error)
}

func (s *Service) newGatewayProxy(ranges *gatewayRanges) *gatewayProxy {
	o := s.options.Gateway
	namespace := o.ProxyNamespace
	if namespace == "" {
		namespace = s.options.AgentNamespace
	}
	selector := o.ProxySelector
	if selector == nil {
		selector = labels.Nothing()
	}
	return &gatewayProxy{
		client: s.options.Kubernetes, nodeName: s.options.NodeName, namespace: namespace, selector: selector, allow: o.ProxyAllow, extraDeny: o.ProxyDeniedCIDRs, ranges: ranges,
		podCgroup: func(pod *corev1.Pod) (string, bool) {
			layout, known, _, _, _ := s.podCgroupLayout()
			if !known {
				return "", false
			}
			path := layout.path(pod.UID, pod.Status.QOSClass)
			return path, path != ""
		},
		report: func(err error) { s.report(fmt.Errorf("sandbox gateway redirect: %w", err)) },
	}
}

// watch starts the informers of the gateway pods and the Nodes and waits for
// them; onNode (nil: none) also gets the Node events. Cancel ctx to stop them.
func (g *gatewayProxy) watch(ctx context.Context, onNode cache.ResourceEventHandler) error {
	nodes := informers.NewSharedInformerFactoryWithOptions(g.client, 0, informers.WithTransform(slimNode))
	pods := informers.NewSharedInformerFactoryWithOptions(g.client, 0, informers.WithNamespace(g.namespace), informers.WithTweakListOptions(func(o *metav1.ListOptions) {
		o.FieldSelector = fields.OneTermEqualSelector("spec.nodeName", g.nodeName).String()
		o.LabelSelector = g.selector.String()
	}))
	nodeInformer, podInformer := nodes.Core().V1().Nodes(), pods.Core().V1().Pods()
	if onNode != nil {
		if _, err := nodeInformer.Informer().AddEventHandler(onNode); err != nil {
			return fmt.Errorf("node watch: %w", err)
		}
	}
	synced := []cache.InformerSynced{nodeInformer.Informer().HasSynced, podInformer.Informer().HasSynced}
	nodes.Start(ctx.Done())
	pods.Start(ctx.Done())
	waitCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if !cache.WaitForCacheSync(waitCtx.Done(), synced...) {
		return fmt.Errorf("gateway pod and node caches did not sync")
	}
	g.nodes, g.pods = nodeInformer.Lister(), podInformer.Lister()
	g.ranges.reader.Nodes = g.nodes
	return nil
}

// isGatewayPod reports whether pod is one of the gateway's own pods.
func (g *gatewayProxy) isGatewayPod(pod *corev1.Pod) bool {
	return g != nil && pod.Namespace == g.namespace && g.selector.Matches(labels.Set(pod.Labels))
}

// limitable reports whether a gateway pod looks like the gateway: host network, run by a DaemonSet.
func limitable(pod *corev1.Pod) bool {
	owner := metav1.GetControllerOf(pod)
	return pod.Spec.HostNetwork && owner != nil && owner.Kind == "DaemonSet"
}

// escapeCapabilities could take a gateway pod around its limit: raw and packet
// sockets skip the cgroup socket hooks, and BPF or SYS_ADMIN can detach them.
var escapeCapabilities = []string{"NET_RAW", "BPF", "SYS_ADMIN"}

// heldEscapeCapabilities returns "<container>: <capability>" for each escape
// capability a container of the pod could hold. A privileged container holds
// all. NET_RAW is in the runtime's default set, so it is held unless dropped
// (by name or ALL); BPF and SYS_ADMIN are not, so they are held only when
// added (by name or ALL). Names compare case-insensitively, with or without
// the CAP_ prefix.
func heldEscapeCapabilities(pod *corev1.Pod) []string {
	var out []string
	check := func(name string, sc *corev1.SecurityContext) {
		var add, drop []corev1.Capability
		privileged := false
		if sc != nil {
			privileged = sc.Privileged != nil && *sc.Privileged
			if sc.Capabilities != nil {
				add, drop = sc.Capabilities.Add, sc.Capabilities.Drop
			}
		}
		has := func(list []corev1.Capability, c string) bool {
			return slices.ContainsFunc(list, func(v corev1.Capability) bool {
				n := strings.TrimPrefix(strings.ToUpper(string(v)), "CAP_")
				return n == "ALL" || n == c
			})
		}
		for _, c := range escapeCapabilities {
			held := privileged || has(add, c)
			if c == "NET_RAW" && !has(drop, c) {
				held = true
			}
			if held {
				out = append(out, name+": "+c)
			}
		}
	}
	for _, c := range pod.Spec.InitContainers {
		check(c.Name, c.SecurityContext)
	}
	for _, c := range pod.Spec.Containers {
		check(c.Name, c.SecurityContext)
	}
	for _, c := range pod.Spec.EphemeralContainers {
		check(c.Name, c.SecurityContext)
	}
	return out
}

// slimNode keeps only what the gateway reads of a Node, so the cluster-wide cache stays small.
func slimNode(obj any) (any, error) {
	node, ok := obj.(*corev1.Node)
	if !ok {
		return obj, nil
	}
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: node.Name, UID: node.UID, ResourceVersion: node.ResourceVersion},
		Spec:       corev1.NodeSpec{PodCIDR: node.Spec.PodCIDR, PodCIDRs: node.Spec.PodCIDRs},
		Status:     corev1.NodeStatus{Addresses: node.Status.Addresses},
	}, nil
}

func (g *gatewayProxy) listPods(ctx context.Context) ([]*corev1.Pod, error) {
	if g.pods != nil {
		return g.pods.Pods(g.namespace).List(g.selector)
	}
	list, err := g.client.CoreV1().Pods(g.namespace).List(ctx, metav1.ListOptions{
		LabelSelector: g.selector.String(), FieldSelector: fields.OneTermEqualSelector("spec.nodeName", g.nodeName).String(), ResourceVersion: "0",
	})
	if err != nil {
		return nil, err
	}
	out := make([]*corev1.Pod, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, &list.Items[i])
	}
	return out, nil
}

// spec is the manager's Proxy hook. An error keeps what the kernel has.
func (g *gatewayProxy) spec(ctx context.Context) (httpgateway.ProxySpec, error) {
	pods, err := g.listPods(ctx)
	if err != nil {
		return httpgateway.ProxySpec{}, fmt.Errorf("list gateway pods: %w", err)
	}
	var out httpgateway.ProxySpec
	for _, pod := range pods {
		if pod.Spec.NodeName != g.nodeName || !g.isGatewayPod(pod) || pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		if !limitable(pod) {
			// Not attached, and the gateway counts as down while it runs unlimited.
			out.NotReady = append(out.NotReady, fmt.Sprintf("%s/%s matches the gateway selector but is not a host-network DaemonSet pod", pod.Namespace, pod.Name))
			continue
		}
		if held := heldEscapeCapabilities(pod); len(held) > 0 {
			// Still limited, but the limit can be gone around: the gateway counts as down.
			out.NotReady = append(out.NotReady, fmt.Sprintf("gateway pod %s/%s could hold capabilities that bypass its limit (%s); drop ALL", pod.Namespace, pod.Name, strings.Join(held, ", ")))
		}
		path, ok := g.podCgroup(pod)
		if !ok {
			// Releasing the others now could drop a running pod's limit.
			return httpgateway.ProxySpec{}, fmt.Errorf("gateway pod %s/%s: its cgroup is not known yet", pod.Namespace, pod.Name)
		}
		if pod.DeletionTimestamp != nil {
			out.Terminating = append(out.Terminating, path)
			continue
		}
		out.Cgroups = append(out.Cgroups, path)
	}
	nodes, err := listNodes(ctx, g.client, g.nodes)
	if err != nil {
		return httpgateway.ProxySpec{}, err
	}
	var nodeAddrs []string
	for i := range nodes {
		nodeAddrs = append(nodeAddrs, httpgateway.NodeAddresses(&nodes[i])...)
	}
	ranges, podsKnown, svcKnown, readErr := g.ranges.read(ctx)
	if readErr != nil {
		g.report(fmt.Errorf("gateway pod limit: cluster ranges: %w", readErr))
	}
	deny, bad := httpgateway.ProxyDenySet(nil, nil, nodeAddrs, g.extraDeny)
	podRanges, badPods := httpgateway.ExemptSet(ranges.Pods, nil, nil, nil)
	svcRanges, badSvc := httpgateway.ExemptSet(nil, ranges.Services, nil, nil)
	if bad = append(append(bad, badPods...), badSvc...); len(bad) > 0 {
		g.report(fmt.Errorf("gateway pod limit: ranges that do not parse: %v", bad))
	}
	out.Deny, out.PodRanges, out.ServiceRanges = deny, podRanges, svcRanges
	// Detection that is not good now keeps that range's entries, configured override or not.
	out.KeepPods, out.KeepServices = !podsKnown || len(badPods) > 0, !svcKnown || len(badSvc) > 0
	// A range neither detected nor configured leaves the limit open there: the gateway counts as down.
	// A configured range stands in for a missing one only when it covers the addresses known to be in it.
	if len(podRanges) == 0 {
		var podIPs []netip.Addr
		if g.podIPs != nil {
			podIPs = g.podIPs()
		}
		if !coveredBy(g.extraDeny, podIPs) {
			out.NotReady = append(out.NotReady, "the pod range is unknown and sandboxPolicyGatewayProxyDeniedCIDRs does not cover the pods' addresses")
		}
	}
	if len(svcRanges) == 0 {
		api, err := g.ranges.kubernetesClusterIPs(ctx)
		if err != nil {
			g.report(fmt.Errorf("gateway pod limit: %w", err))
		}
		if !coveredBy(g.extraDeny, api) {
			out.NotReady = append(out.NotReady, "the service range is unknown and sandboxPolicyGatewayProxyDeniedCIDRs does not cover the API server's ClusterIP")
		}
	}
	out.Allow = slices.Clone(g.allow)
	if a, ok := apiServerAllow(); ok {
		out.Allow = append(out.Allow, a)
	}
	return out, nil
}

// coveredBy reports whether every address is inside one of the ranges; no address proves nothing.
func coveredBy(ranges []string, addrs []netip.Addr) bool {
	if len(addrs) == 0 {
		return false
	}
	var prefixes []netip.Prefix
	for _, r := range ranges {
		if p, err := netip.ParsePrefix(r); err == nil {
			prefixes = append(prefixes, p)
		} else if a, err := netip.ParseAddr(r); err == nil {
			prefixes = append(prefixes, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	for _, a := range addrs {
		a = a.Unmap()
		if !slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(a) }) {
			return false
		}
	}
	return true
}

// apiServerAllow returns the API server address node-agent uses, which the gateway's node controller uses too.
func apiServerAllow() (httpgateway.ProxyAllow, bool) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if _, err := strconv.ParseUint(port, 10, 16); err != nil || host == "" {
		return httpgateway.ProxyAllow{}, false
	}
	if _, err := netip.ParseAddr(host); err != nil {
		return httpgateway.ProxyAllow{}, false
	}
	a, err := httpgateway.ParseProxyAllow(net.JoinHostPort(host, port))
	return a, err == nil
}

// nodePods keeps the pods of node, leaving out the gateway's own (host-network DaemonSet pods): they are never bound.
func nodePods(list []corev1.Pod, node string, proxy *gatewayProxy) []*corev1.Pod {
	var out []*corev1.Pod
	for i := range list {
		if list[i].Spec.NodeName == node && (!proxy.isGatewayPod(&list[i]) || !limitable(&list[i])) {
			out = append(out, &list[i])
		}
	}
	return out
}
