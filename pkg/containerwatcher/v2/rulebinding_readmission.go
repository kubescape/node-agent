package containerwatcher

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	runtimeclient "github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/runtime-client"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/rulebindingmanager"
	"github.com/kubescape/node-agent/pkg/utils"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"
)

const bindingResyncInterval = 5 * time.Second

// An empty uid means the pod with this name that still runs a finished container.
type boundPod struct {
	namespace, name string
	uid             types.UID
}

// queueLostBindings restores finished containers whose binding is active but
// whose Added never arrived: the rule binding cache drops a notification when
// this watcher is too slow to take it. A pod can already be rule-managed then,
// because of the EOL of another of its containers.
//
// It must run on the notification loop. There a Removed is either handled
// already, and the cache knows it, or still waits and takes the pod out again.
// It must not make that loop wait, or it would cause such a loss itself.
func (cw *ContainerWatcher) queueLostBindings(queue workqueue.TypedRateLimitingInterface[boundPod]) {
	// The holder can wait for the cache during an API call: skip this round.
	if !cw.admissionMu.TryLock() {
		return
	}
	var finished []boundPod
	if cw.removedAfterEOL != nil {
		finished = cw.removedAfterEOL.Values()
	}
	cw.admissionMu.Unlock()
	cw.bindingMu.Lock()
	hasBinding := cw.hasBinding
	cw.bindingMu.Unlock()
	if hasBinding == nil {
		return
	}
	for _, key := range finished {
		id := utils.CreateK8sPodID(key.namespace, key.name)
		// Re-inclusion admits the bound containers of an excluded namespace.
		if !hasBinding(id) || cw.cfg.IgnoreContainer(key.namespace, key.name, nil) {
			continue
		}
		cw.bindingMu.Lock()
		cw.ruleManagedPods.Add(id)
		cw.bindingMu.Unlock()
		// restoreBoundPod forgets the containers that no longer run, so a
		// pod does not come back here for ever.
		queue.Add(key)
	}
}

// finishedContainers returns the remembered runtime IDs of a pod name.
func (cw *ContainerWatcher) finishedContainers(key boundPod) map[string]struct{} {
	cw.admissionMu.Lock()
	defer cw.admissionMu.Unlock()
	ids := map[string]struct{}{}
	if cw.removedAfterEOL == nil {
		return ids
	}
	for _, id := range cw.removedAfterEOL.Keys() {
		if pod, ok := cw.removedAfterEOL.Peek(id); ok && pod.namespace == key.namespace && pod.name == key.name {
			ids[id] = struct{}{}
		}
	}
	return ids
}

// forgetExited forgets the containers that the runtime reports as exited or no
// longer has. The status of a pod cannot tell: it can lag behind the runtime.
func (cw *ContainerWatcher) forgetExited(client runtimeclient.ContainerRuntimeClient, ids map[string]struct{}) {
	if len(ids) == 0 {
		return
	}
	containers, err := client.GetContainers()
	if err != nil {
		// The next round of queueLostBindings asks again.
		logger.L().Warning("Could not list the containers of the runtime", helpers.Error(err))
		return
	}
	for _, c := range containers {
		if c.Runtime.State != runtimeclient.StateExited {
			delete(ids, c.Runtime.ContainerID)
		}
	}
	cw.admissionMu.Lock()
	defer cw.admissionMu.Unlock()
	for id := range ids {
		cw.removedAfterEOL.Remove(id)
	}
}

func runningContainerIDs(pod *corev1.Pod) []string {
	var ids []string
	for _, statuses := range [][]corev1.ContainerStatus{pod.Status.InitContainerStatuses, pod.Status.ContainerStatuses, pod.Status.EphemeralContainerStatuses} {
		for _, status := range statuses {
			if status.State.Running == nil || status.ContainerID == "" {
				continue
			}
			id := status.ContainerID
			if _, raw, ok := strings.Cut(id, "://"); ok {
				id = raw
			}
			ids = append(ids, id)
		}
	}
	return ids
}

// A binding can arrive after EOL removed the collection entry. Avoid a
// runtime lookup for pods already monitored or without running containers.
func (cw *ContainerWatcher) missingRunningContainer(pod *corev1.Pod) bool {
	if pod.Spec.NodeName != cw.cfg.NodeName || pod.DeletionTimestamp != nil || cw.cfg.IgnoreContainer(pod.Namespace, pod.Name, pod.Labels) {
		return false
	}
	cw.admissionMu.Lock()
	defer cw.admissionMu.Unlock()
	return slices.ContainsFunc(runningContainerIDs(pod), func(id string) bool {
		return cw.containerCollection.GetContainer(id) == nil
	})
}

// Keep Kubernetes and runtime I/O off the notification loop. Retries are
// coalesced by pod identity and always check the current binding and UID.
func (cw *ContainerWatcher) restoreBoundPods(ctx context.Context, queue workqueue.TypedRateLimitingInterface[boundPod]) {
	for {
		key, shutdown := queue.Get()
		if shutdown {
			return
		}
		retry := key
		if err := cw.restoreBoundPod(ctx, &retry); err != nil && ctx.Err() == nil {
			logger.L().Warning("Retrying rule binding admission", helpers.String("pod", key.name), helpers.Error(err))
			if retry != key {
				queue.Forget(key)
			}
			queue.AddRateLimited(retry)
		} else {
			queue.Forget(key)
		}
		queue.Done(key)
	}
}

// restoreBoundPod adds the uid to the key once it knows the pod. A partial
// restore can use up the finished container that a retry would look for.
func (cw *ContainerWatcher) restoreBoundPod(ctx context.Context, key *boundPod) error {
	id := utils.CreateK8sPodID(key.namespace, key.name)
	if ctx.Err() != nil || !cw.ruleManagedPods.Contains(id) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, namespaceFilterDiscoveryTimeout)
	defer cancel()
	unlisted := cw.finishedContainers(*key)
	pod, err := cw.k8sClient.GetKubernetesClient().CoreV1().Pods(key.namespace).Get(ctx, key.name, metav1.GetOptions{})
	restore := false
	if err == nil {
		finished := false
		for _, id := range runningContainerIDs(pod) {
			if _, ok := unlisted[id]; ok {
				finished = true
				delete(unlisted, id)
			}
		}
		// Without a uid, a finished container that still runs identifies the pod.
		// The cache can still hold the binding of a replaced pod with this name.
		restore = (key.uid == "" && finished || key.uid != "" && pod.UID == key.uid) && cw.missingRunningContainer(pod)
	} else if !apierrors.IsNotFound(err) {
		return err
	}
	if !restore && len(unlisted) == 0 {
		return nil
	}
	client, closeClient, err := cw.discoveryRuntime(ctx)
	if err != nil {
		return err
	}
	defer closeClient()
	cw.forgetExited(client, unlisted)
	if !restore {
		return nil
	}
	key.uid = pod.UID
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

// A lost Added may have outlived removedAfterEOL. Queue the current UID
// directly; restoreBoundPod checks the live pod and runtime off this loop.
func (cw *ContainerWatcher) reconcileBindings(repair *rulebindingmanager.RuleBindingNotify, queue workqueue.TypedRateLimitingInterface[boundPod]) bool {
	events, ok := repair.Reconcile(cw.ruleManagedPods.ToSlice())
	if !ok {
		return false
	}
	if len(events) == 0 {
		// No pod event will install the guards for subsequent EOL decisions.
		cw.bindingMu.Lock()
		cw.initializeBindingsLocked(repair)
		cw.bindingMu.Unlock()
	}
	for i := range events {
		n := &events[i]
		if !cw.addRunningContainers(n) {
			return false
		}
		if n.Action == rulebindingmanager.Added && !cw.cfg.IgnoreContainer(n.Pod.Namespace, n.Pod.Name, n.Pod.Labels) {
			queue.Add(boundPod{n.Pod.Namespace, n.Pod.Name, n.Pod.UID})
		}
	}
	return true
}
