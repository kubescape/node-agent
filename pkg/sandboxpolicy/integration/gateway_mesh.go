package integration

import (
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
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

// meshPods is a watch of the node's pods that answers the mesh marks.
type meshPods struct {
	// pods is the watch's cache (nil before the watch).
	pods cache.Indexer
	// onMarked, when set, runs each time the cache gains a pod with a mesh mark.
	onMarked func()
}

// meshProxy reports whether a container is a mesh proxy its pod's mesh injected; the cached pod must have the container's pod UID.
func (e *meshPods) meshProxy(namespace, pod, uid, container string) bool {
	if e == nil || e.pods == nil || uid == "" {
		return false
	}
	obj, ok, err := e.pods.GetByKey(namespace + "/" + pod)
	if err != nil || !ok {
		return false
	}
	p, ok := obj.(*corev1.Pod)
	if !ok || string(p.UID) != uid {
		return false
	}
	return meshProxyOf(p, container)
}

// meshMarked reports whether a pod carries any mesh's injection mark.
func meshMarked(pod *corev1.Pod) bool {
	for _, mark := range meshProxyContainers {
		if pod != nil && mark.injected(pod.Annotations, pod.Labels) {
			return true
		}
	}
	return false
}

// markedChange reports whether an update gives the cache a mesh mark it did not have: a new pod UID or a newly marked mesh.
func markedChange(oldObj, newObj any) bool {
	n, _ := newObj.(*corev1.Pod)
	if !meshMarked(n) {
		return false
	}
	o, _ := oldObj.(*corev1.Pod)
	if o == nil || o.UID != n.UID {
		return true
	}
	for _, mark := range meshProxyContainers {
		if mark.injected(n.Annotations, n.Labels) && !mark.injected(o.Annotations, o.Labels) {
			return true
		}
	}
	return false
}

// slimPod keeps only what the mesh marks read, so the cache stays small.
func slimPod(obj any) (any, error) {
	pod, ok := obj.(*corev1.Pod)
	if !ok {
		return obj, nil
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: pod.Name, Namespace: pod.Namespace, UID: pod.UID, ResourceVersion: pod.ResourceVersion,
			Annotations: meshKeys(pod.Annotations, false), Labels: meshKeys(pod.Labels, true)},
	}, nil
}

// watch starts the watch of the pods on node and waits for its first list; cancel ctx to stop it.
func (e *meshPods) watch(ctx context.Context, client kubernetes.Interface, node string) error {
	factory := informers.NewSharedInformerFactoryWithOptions(client, 0, informers.WithTransform(slimPod),
		informers.WithTweakListOptions(func(o *metav1.ListOptions) {
			o.FieldSelector = fields.OneTermEqualSelector("spec.nodeName", node).String()
		}))
	informer := factory.Core().V1().Pods().Informer()
	if e.onMarked != nil {
		onMarked := e.onMarked
		if _, err := informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
			AddFunc: func(obj any) {
				if p, _ := obj.(*corev1.Pod); meshMarked(p) {
					onMarked()
				}
			},
			UpdateFunc: func(oldObj, newObj any) {
				if markedChange(oldObj, newObj) {
					onMarked()
				}
			},
		}); err != nil {
			return fmt.Errorf("watch the node's pods: %w", err)
		}
	}
	factory.Start(ctx.Done())
	waitCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if !cache.WaitForCacheSync(waitCtx.Done(), informer.HasSynced) {
		return fmt.Errorf("the node's pod cache did not sync")
	}
	e.pods = informer.GetIndexer()
	return nil
}
