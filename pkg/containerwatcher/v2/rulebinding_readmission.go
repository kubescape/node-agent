package containerwatcher

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/utils"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"
)

const bindingResyncInterval = 5 * time.Second

// An empty uid means whichever pod has this name now.
type boundPod struct {
	namespace, name string
	uid             types.UID
}

// queueLostBindings restores finished containers whose binding is active but
// whose Added never arrived: the rule binding cache drops a notification when
// this watcher is too slow to take it. It must run on the notification loop.
// There a Removed is either handled already, and the cache knows it, or still
// waits and takes the pod out again.
func (cw *ContainerWatcher) queueLostBindings(queue workqueue.TypedRateLimitingInterface[boundPod]) {
	cw.admissionMu.Lock()
	var finished []boundPod
	if cw.removedAfterEOL != nil {
		finished = cw.removedAfterEOL.Values()
	}
	cw.admissionMu.Unlock()
	cw.bindingMu.Lock()
	ifUnbound := cw.removeIfUnbound
	cw.bindingMu.Unlock()
	if ifUnbound == nil {
		return
	}
	for _, key := range finished {
		id := utils.CreateK8sPodID(key.namespace, key.name)
		if cw.ruleManagedPods.Contains(id) || ifUnbound(id, func() {}) {
			continue
		}
		cw.bindingMu.Lock()
		cw.ruleManagedPods.Add(id)
		cw.bindingMu.Unlock()
		queue.Add(key)
	}
}

// A binding can arrive after EOL removed the collection entry. Avoid a
// runtime lookup for pods already monitored or without running containers.
func (cw *ContainerWatcher) missingRunningContainer(pod *corev1.Pod) bool {
	if pod.Spec.NodeName != cw.cfg.NodeName || pod.DeletionTimestamp != nil || cw.cfg.IgnoreContainer(pod.Namespace, pod.Name, pod.Labels) {
		return false
	}
	cw.admissionMu.Lock()
	defer cw.admissionMu.Unlock()
	for _, statuses := range [][]corev1.ContainerStatus{pod.Status.InitContainerStatuses, pod.Status.ContainerStatuses, pod.Status.EphemeralContainerStatuses} {
		for _, status := range statuses {
			if status.State.Running == nil || status.ContainerID == "" {
				continue
			}
			id := status.ContainerID
			if _, raw, ok := strings.Cut(id, "://"); ok {
				id = raw
			}
			if cw.containerCollection.GetContainer(id) == nil {
				return true
			}
		}
	}
	return false
}

// Keep Kubernetes and runtime I/O off the notification loop. Retries are
// coalesced by pod identity and always check the current binding and UID.
func (cw *ContainerWatcher) restoreBoundPods(ctx context.Context, queue workqueue.TypedRateLimitingInterface[boundPod]) {
	for {
		key, shutdown := queue.Get()
		if shutdown {
			return
		}
		if err := cw.restoreBoundPod(ctx, key); err != nil && ctx.Err() == nil {
			logger.L().Warning("Retrying rule binding admission", helpers.String("pod", key.name), helpers.Error(err))
			queue.AddRateLimited(key)
		} else {
			queue.Forget(key)
		}
		queue.Done(key)
	}
}

func (cw *ContainerWatcher) restoreBoundPod(ctx context.Context, key boundPod) error {
	id := utils.CreateK8sPodID(key.namespace, key.name)
	if ctx.Err() != nil || !cw.ruleManagedPods.Contains(id) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, namespaceFilterDiscoveryTimeout)
	defer cancel()
	pod, err := cw.k8sClient.GetKubernetesClient().CoreV1().Pods(key.namespace).Get(ctx, key.name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if key.uid != "" && pod.UID != key.uid || !cw.missingRunningContainer(pod) {
		return nil
	}
	client, closeClient, err := cw.discoveryRuntime(ctx)
	if err != nil {
		return err
	}
	defer closeClient()
	containers, err := runningNamespacePodContainers(ctx, client, pod)
	for i := range containers {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !cw.ruleManagedPods.Contains(id) || cw.cfg.IgnoreContainer(pod.Namespace, pod.Name, pod.Labels) {
			return nil
		}
		c := &containers[i]
		if cw.admitRunningContainer(c) {
			// Discovery can beat the runtime add for a new container. Only
			// re-arm cleanup when this exact runtime ID already reached EOL.
			cw.unregisterContainer(c)
		} else if cw.containerCollection.GetContainer(c.Runtime.ContainerID) == nil {
			return fmt.Errorf("could not restore container %s", c.Runtime.ContainerID)
		}
	}
	return err
}
