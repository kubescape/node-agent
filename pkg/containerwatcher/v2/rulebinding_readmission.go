package containerwatcher

import (
	"context"
	"fmt"
	"strings"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/utils"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"
)

type boundPod struct {
	namespace, name string
	uid             types.UID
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
	if pod.UID != key.uid || !cw.missingRunningContainer(pod) {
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
		cw.admitRunningContainer(c)
		switch cw.containerCollection.GetContainer(c.Runtime.ContainerID) {
		case nil:
			return fmt.Errorf("could not restore container %s", c.Runtime.ContainerID)
		case c:
			// Profiling already ended. Re-arm deferred cleanup for this new
			// instance, or remove it if the binding disappeared during admission.
			cw.unregisterContainer(c)
		}
	}
	return err
}
