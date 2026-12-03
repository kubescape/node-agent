package integration

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/httpgateway"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
)

// meshMark is what a mesh's injector sets on a pod it injected: an
// annotation, or a label (one is enough).
type meshMark struct {
	annotations, labels []string
}

// Mesh proxy containers, by name, and the mark their pod must carry: a
// container is skipped only when its pod was injected by that mesh.
var meshProxyContainers = map[string]meshMark{
	"istio-proxy":   {annotations: []string{"sidecar.istio.io/status"}},
	"linkerd-proxy": {annotations: []string{"linkerd.io/proxy-version"}, labels: []string{"linkerd.io/control-plane-ns"}},
}

// injected reports whether the pod carries the mark.
func (m meshMark) injected(annotations, labels map[string]string) bool {
	for _, k := range m.annotations {
		if annotations[k] != "" {
			return true
		}
	}
	for _, k := range m.labels {
		if labels[k] != "" {
			return true
		}
	}
	return false
}

// meshProxyOf reports whether a container of the pod is a mesh proxy the pod's mesh injected.
func meshProxyOf(pod *corev1.Pod, container string) bool {
	mark, ok := meshProxyContainers[container]
	return ok && pod != nil && mark.injected(pod.Annotations, pod.Labels)
}

// meshKeys returns the subset of m that a mesh mark reads.
func meshKeys(m map[string]string, labels bool) map[string]string {
	var out map[string]string
	for _, mark := range meshProxyContainers {
		keys := mark.annotations
		if labels {
			keys = mark.labels
		}
		for _, k := range keys {
			if v, ok := m[k]; ok {
				if out == nil {
					out = map[string]string{}
				}
				out[k] = v
			}
		}
	}
	return out
}

// gatewayExempt feeds the exempt table: every pod's addresses from a
// cluster-wide pod watch and every node's from the Node watch, one source
// per object, updated on each event.
type gatewayExempt struct {
	table  *httpgateway.ExemptTable
	report func(error)
	// pods is the watch's cache, which also answers the mesh marks (nil before the watch).
	pods cache.Indexer
}

// podAddrs returns the addresses of every pod in the watch's cache (nil before the watch).
func (e *gatewayExempt) podAddrs() []netip.Addr {
	if e == nil || e.pods == nil {
		return nil
	}
	var out []netip.Addr
	for _, obj := range e.pods.List() {
		if pod, ok := obj.(*corev1.Pod); ok {
			for _, p := range podPrefixes(pod) {
				out = append(out, p.Addr())
			}
		}
	}
	return out
}

// meshProxy reports whether a container is a mesh proxy its pod's mesh injected.
func (e *gatewayExempt) meshProxy(namespace, pod, container string) bool {
	if e == nil || e.pods == nil {
		return false
	}
	obj, ok, err := e.pods.GetByKey(namespace + "/" + pod)
	if err != nil || !ok {
		return false
	}
	p, _ := obj.(*corev1.Pod)
	return meshProxyOf(p, container)
}

// podPrefixes returns a pod's own addresses as /32 and /128 entries. A
// host-network pod has node addresses, and a finished pod's address may be
// reused, so neither gives any.
func podPrefixes(pod *corev1.Pod) []netip.Prefix {
	if pod.Spec.HostNetwork || pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
		return nil
	}
	ips := []string{pod.Status.PodIP}
	for _, ip := range pod.Status.PodIPs {
		ips = append(ips, ip.IP)
	}
	return hostPrefixes(ips)
}

// nodePrefixes returns a node's internal and external addresses.
func nodePrefixes(node *corev1.Node) []netip.Prefix {
	return hostPrefixes(httpgateway.NodeAddresses(node))
}

func hostPrefixes(ips []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ips {
		if a, err := netip.ParseAddr(s); err == nil && !a.IsUnspecified() {
			a = a.Unmap()
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

// slimPod keeps only what the exempt table and the mesh marks read, so the cluster-wide cache stays small.
func slimPod(obj any) (any, error) {
	pod, ok := obj.(*corev1.Pod)
	if !ok {
		return obj, nil
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: pod.Name, Namespace: pod.Namespace, UID: pod.UID, ResourceVersion: pod.ResourceVersion,
			Annotations: meshKeys(pod.Annotations, false), Labels: meshKeys(pod.Labels, true)},
		Spec:   corev1.PodSpec{HostNetwork: pod.Spec.HostNetwork},
		Status: corev1.PodStatus{Phase: pod.Status.Phase, PodIP: pod.Status.PodIP, PodIPs: pod.Status.PodIPs},
	}, nil
}

// handler sets a source per object, keyed like the informer's own cache.
func (e *gatewayExempt) handler(kind string, prefixes func(any) []netip.Prefix) cache.ResourceEventHandler {
	set := func(obj any, deleted bool) {
		if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
			obj, deleted = d.Obj, true
		}
		key, err := cache.MetaNamespaceKeyFunc(obj)
		if err != nil {
			return
		}
		var want []netip.Prefix
		if !deleted {
			want = prefixes(obj)
		}
		if err := e.table.Set(kind+"/"+key, want); err != nil {
			e.report(fmt.Errorf("sandbox gateway exempt %s %s: %w", kind, key, err))
		}
	}
	return cache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj any) { set(obj, false) },
		UpdateFunc: func(_, obj any) { set(obj, false) },
		DeleteFunc: func(obj any) { set(obj, true) },
	}
}

func (e *gatewayExempt) podHandler() cache.ResourceEventHandler {
	return e.handler("pod", func(obj any) []netip.Prefix {
		if pod, ok := obj.(*corev1.Pod); ok {
			return podPrefixes(pod)
		}
		return nil
	})
}

func (e *gatewayExempt) nodeHandler() cache.ResourceEventHandler {
	return e.handler("node", func(obj any) []netip.Prefix {
		if node, ok := obj.(*corev1.Node); ok {
			return nodePrefixes(node)
		}
		return nil
	})
}

// watchPods starts the cluster-wide pod watch and waits for its first list; cancel ctx to stop it.
func (e *gatewayExempt) watchPods(ctx context.Context, client kubernetes.Interface) error {
	factory := informers.NewSharedInformerFactoryWithOptions(client, 0, informers.WithTransform(slimPod))
	informer := factory.Core().V1().Pods().Informer()
	if _, err := informer.AddEventHandler(e.podHandler()); err != nil {
		return fmt.Errorf("pod watch: %w", err)
	}
	factory.Start(ctx.Done())
	waitCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if !cache.WaitForCacheSync(waitCtx.Done(), informer.HasSynced) {
		return fmt.Errorf("the cluster-wide pod cache did not sync")
	}
	e.pods = informer.GetIndexer()
	return nil
}
