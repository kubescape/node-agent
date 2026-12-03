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

// Mesh proxy containers: their own connections are never redirected.
var meshProxyContainers = map[string]bool{"istio-proxy": true, "linkerd-proxy": true}

// gatewayExempt feeds the exempt table: every pod's addresses from a
// cluster-wide pod watch and every node's from the Node watch, one source
// per object, updated on each event.
type gatewayExempt struct {
	table  *httpgateway.ExemptTable
	report func(error)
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

// slimPod keeps only what the exempt table reads, so the cluster-wide cache stays small.
func slimPod(obj any) (any, error) {
	pod, ok := obj.(*corev1.Pod)
	if !ok {
		return obj, nil
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: pod.Name, Namespace: pod.Namespace, UID: pod.UID, ResourceVersion: pod.ResourceVersion},
		Spec:       corev1.PodSpec{HostNetwork: pod.Spec.HostNetwork},
		Status:     corev1.PodStatus{Phase: pod.Status.Phase, PodIP: pod.Status.PodIP, PodIPs: pod.Status.PodIPs},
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
	return nil
}
