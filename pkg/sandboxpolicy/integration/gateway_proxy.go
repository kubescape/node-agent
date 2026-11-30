package integration

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/httpgateway"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/kubernetes"
)

// gatewayProxy finds the gateway's own pods and the limit on their outbound
// connections.
type gatewayProxy struct {
	client    kubernetes.Interface
	nodeName  string
	namespace string
	selector  labels.Selector
	allow     []httpgateway.ProxyAllow
	cidrs     *ClusterCIDRReader
	// podCgroup returns a pod's cgroup path relative to the cgroup root, or
	// false when it cannot be known yet.
	podCgroup func(*corev1.Pod) (string, bool)
	report    func(error)
}

func (s *Service) newGatewayProxy(cidrs *ClusterCIDRReader) *gatewayProxy {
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
		client: s.options.Kubernetes, nodeName: s.options.NodeName, namespace: namespace, selector: selector, allow: o.ProxyAllow, cidrs: cidrs,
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

// isGatewayPod reports whether pod is one of the gateway's own pods.
func (g *gatewayProxy) isGatewayPod(pod *corev1.Pod) bool {
	return g != nil && pod.Namespace == g.namespace && g.selector.Matches(labels.Set(pod.Labels))
}

// spec is the manager's Proxy hook. An error keeps what the kernel has.
func (g *gatewayProxy) spec(ctx context.Context) (httpgateway.ProxySpec, error) {
	list, err := g.client.CoreV1().Pods(g.namespace).List(ctx, metav1.ListOptions{
		LabelSelector: g.selector.String(), FieldSelector: fields.OneTermEqualSelector("spec.nodeName", g.nodeName).String(), ResourceVersion: "0",
	})
	if err != nil {
		return httpgateway.ProxySpec{}, fmt.Errorf("list gateway pods: %w", err)
	}
	var out httpgateway.ProxySpec
	for i := range list.Items {
		pod := &list.Items[i]
		if pod.Spec.NodeName != g.nodeName || !g.isGatewayPod(pod) || pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		path, ok := g.podCgroup(pod)
		if !ok {
			// Releasing the others now could drop a running pod's limit.
			return httpgateway.ProxySpec{}, fmt.Errorf("gateway pod %s/%s: its cgroup is not known yet", pod.Namespace, pod.Name)
		}
		out.Cgroups = append(out.Cgroups, path)
	}
	nodes, err := g.client.CoreV1().Nodes().List(ctx, metav1.ListOptions{ResourceVersion: "0"})
	if err != nil {
		return httpgateway.ProxySpec{}, fmt.Errorf("list nodes: %w", err)
	}
	var nodeAddrs []string
	for i := range nodes.Items {
		nodeAddrs = append(nodeAddrs, httpgateway.NodeAddresses(&nodes.Items[i])...)
	}
	// The reader keeps the last good ranges when a read fails.
	ranges, readErr := g.cidrs.Read(ctx, g.client)
	if readErr != nil {
		g.report(fmt.Errorf("gateway pod limit: cluster ranges: %w", readErr))
	}
	deny, bad := httpgateway.ProxyDenySet(ranges.Pods, ranges.Services, nodeAddrs)
	if len(bad) > 0 {
		g.report(fmt.Errorf("gateway pod limit: ranges that do not parse: %v", bad))
	}
	out.Deny = deny
	out.Allow = slices.Clone(g.allow)
	if a, ok := apiServerAllow(); ok {
		out.Allow = append(out.Allow, a)
	}
	return out, nil
}

// apiServerAllow returns the API server address node-agent itself uses: the
// gateway's node controller reaches the same one.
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
