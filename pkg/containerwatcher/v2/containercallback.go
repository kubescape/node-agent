package containerwatcher

import (
	"fmt"
	corev1 "k8s.io/api/core/v1"
	"maps"
	"strings"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/utils-k8s-go/wlid"
	"github.com/cenkalti/backoff"
	lru "github.com/hashicorp/golang-lru/v2"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/instanceidhandler/v1"
	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/node-agent/pkg/hostidentity"
	"github.com/kubescape/node-agent/pkg/objectcache"
	"github.com/kubescape/node-agent/pkg/rulebindingmanager"
	"github.com/kubescape/node-agent/pkg/utils"
)

// resolveHostID resolves and caches the node's host identity for the
// lifetime of the ContainerWatcher. It is memoized here (rather than relying
// on callers to call hostidentity.ResolveHostID once) because the host
// add-container notification can be delivered more than once. Only a
// successful resolution is cached: a transient failure (e.g. the HOST_ROOT
// mount not yet ready on the first replay) is retried on the next call
// instead of being locked in forever.
func (cw *ContainerWatcher) resolveHostID() (string, error) {
	cw.hostIdentityMu.Lock()
	defer cw.hostIdentityMu.Unlock()
	if cw.cachedHostID != "" {
		return cw.cachedHostID, nil
	}
	hostID, err := hostidentity.ResolveHostID(&cw.cfg)
	if err != nil {
		return "", err
	}
	cw.cachedHostID = hostID
	return hostID, nil
}

// A late removal callback must finish before a re-admission rebuilds shared data.
func (cw *ContainerWatcher) orderedLifecycle() bool {
	return cw.cfg.NamespaceFilterFile != "" || cw.cfg.EnableRuntimeDetection && !cw.cfg.IgnoreRuleBindings
}

// containerCallback handles container events synchronously
func (cw *ContainerWatcher) containerCallback(notif containercollection.PubSubEvent) {
	logger.L().Debug("ContainerWatcher.containerCallback - received container event", helpers.String("event", fmt.Sprintf("%+v", notif)), helpers.String("container", fmt.Sprintf("%+v", notif.Container)))
	if notif.Container == nil || notif.Container.Runtime.ContainerID == "" {
		logger.L().Info("ContainerWatcher.containerCallback - container is nil or has empty ContainerID")
		return
	}
	// check if the container should be ignored -- the host pseudo-container has
	// no real Kubernetes namespace/pod, so generic ignore-list rules (an empty
	// namespace colliding with cw.cfg.NamespaceName, an IncludeNamespaces
	// allow-list that doesn't list "", etc.) must never apply to it, mirroring
	// the IsHostContainer exemption already used elsewhere (rule_manager.go,
	// malware_manager.go, sbom_manager.go).
	if notif.Type == containercollection.EventTypeAddContainer && !utils.IsHostContainer(notif.Container) && cw.cfg.IgnoreContainer(notif.Container.K8s.Namespace, notif.Container.K8s.PodName, notif.Container.K8s.PodLabels) {
		logger.L().Info("ContainerWatcher.containerCallback - container ignored",
			helpers.String("namespace", notif.Container.K8s.Namespace),
			helpers.String("podName", notif.Container.K8s.PodName),
			helpers.String("containerID", notif.Container.Runtime.ContainerID))
		// Ignored containers must be dropped regardless of rule bindings.
		cw.removeContainer(notif.Container)
		return
	}
	// The collection publishes removal before deleting its lookup. Retire
	// the instance synchronously so a late EOL cannot put it back.
	if cw.cfg.EnableRuntimeDetection && !cw.cfg.IgnoreRuleBindings {
		cw.bindingMu.Lock()
		switch notif.Type {
		case containercollection.EventTypeAddContainer:
			if cw.activeInstances == nil {
				cw.activeInstances = make(map[*containercollection.Container]struct{})
			}
			cw.activeInstances[notif.Container] = struct{}{}
		case containercollection.EventTypeRemoveContainer:
			delete(cw.activeInstances, notif.Container)
			podID := utils.CreateK8sPodID(notif.Container.K8s.Namespace, notif.Container.K8s.PodName)
			delete(cw.deferredEOL[podID], notif.Container)
			if len(cw.deferredEOL[podID]) == 0 {
				delete(cw.deferredEOL, podID)
			}
		}
		cw.bindingMu.Unlock()
	}
	// scale up the pool size if needed pkg/config/config.go:66
	logger.L().Info("ContainerWatcher.containerCallback - processing container",
		helpers.String("containerID", notif.Container.Runtime.ContainerID),
		helpers.String("namespace", notif.Container.K8s.Namespace),
		helpers.String("podName", notif.Container.K8s.PodName),
		helpers.Int("callbackCount", len(cw.callbacks)))
	for i, callback := range cw.callbacks {
		if cw.orderedLifecycle() {
			// Preserve add/remove/re-add order for each receiver. Different
			// receivers run independently: one may wait for another's metadata.
			key := fmt.Sprintf("%d/%s", i, notif.Container.Runtime.ContainerID)
			cw.lifecycleQueue.Submit(key, func() { callback(notif) })
			continue
		}
		cw.pool.Submit(func() {
			callback(notif)
		}, utils.FuncName(callback))
	}
}

// containerCallbackAsync handles container events asynchronously
func (cw *ContainerWatcher) containerCallbackAsync(notif containercollection.PubSubEvent) {
	k8sContainerID := utils.CreateK8sContainerID(notif.Container.K8s.Namespace, notif.Container.K8s.PodName, notif.Container.Runtime.ContainerID)

	switch notif.Type {
	case containercollection.EventTypeAddContainer:
		logger.L().Debug("ContainerWatcher.containerCallback - add container event received",
			helpers.String("container ID", notif.Container.Runtime.ContainerID),
			helpers.String("k8s workload", k8sContainerID),
			helpers.String("ContainerImageDigest", notif.Container.Runtime.ContainerImageDigest),
			helpers.String("ContainerImageName", notif.Container.Runtime.ContainerImageName))
		cw.metrics.ReportContainerStart()

		if utils.IsHostContainer(notif.Container) {
			// The virtual host pseudo-container has no backing Kubernetes
			// workload, so it must never go through setSharedWatchedContainerData:
			// that path calls k8sClient.GetWorkload("", "") in an unbounded
			// exponential-backoff retry loop for a workload that will never
			// exist, leaking a goroutine per node forever. Use the synthetic
			// identity built by pkg/hostidentity instead.
			hostID, err := cw.resolveHostID()
			if err != nil {
				logger.L().Error("ContainerWatcher.containerCallback - failed to resolve host ID for virtual host container", helpers.Error(err))
				return
			}
			hostWatchedContainerData := hostidentity.BuildHostWatchedContainerData(hostID)
			cw.objectCache.K8sObjectCache().SetSharedContainerData(armotypes.HostContainerID, hostWatchedContainerData)
			return
		}

		if !utils.HasKubernetesPodIdentity(notif.Container) {
			// Standalone runtime containers have no Pod to query. Other callback
			// receivers still receive their lifecycle events and monitor them.
			return
		}

		// Set shared watched container data
		if cw.orderedLifecycle() {
			// The per-receiver lifecycle queue orders this write before removal,
			// preventing an old async lookup from resurrecting deleted metadata.
			cw.setSharedWatchedContainerData(notif.Container)
		} else {
			go cw.setSharedWatchedContainerData(notif.Container)
		}
	case containercollection.EventTypeRemoveContainer:
		cw.lateAdmissions.Delete(notif.Container)
		logger.L().Debug("ContainerWatcher.containerCallback - remove container event received",
			helpers.String("container ID", notif.Container.Runtime.ContainerID),
			helpers.String("k8s workload", k8sContainerID),
			helpers.String("ContainerImageDigest", notif.Container.Runtime.ContainerImageDigest),
			helpers.String("ContainerImageName", notif.Container.Runtime.ContainerImageName))
		cw.metrics.ReportContainerStop()
		cw.objectCache.K8sObjectCache().DeleteSharedContainerData(notif.Container.Runtime.ContainerID)
	}
}

// setSharedWatchedContainerData sets shared container data with retry logic
func (cw *ContainerWatcher) setSharedWatchedContainerData(container *containercollection.Container) {
	// don't start monitoring until we have the instanceID - need to retry until the Pod is updated
	var sharedWatchedContainerData *objectcache.WatchedContainerData
	// Metadata must follow the collection's lifecycle, not cw.ctx: after a
	// tracing failure a FIM-only fallback keeps the collection alive while
	// cw.ctx is already canceled. Tests that construct a ContainerWatcher
	// without Start only set cw.ctx, so keep that as the fallback.
	lifecycleCtx := cw.collectionCtx
	if lifecycleCtx == nil {
		lifecycleCtx = cw.ctx
	}
	err := backoff.Retry(func() error {
		if cw.orderedLifecycle() &&
			((lifecycleCtx != nil && lifecycleCtx.Err() != nil) || cw.containerCollection.GetContainer(container.Runtime.ContainerID) != container ||
				cw.cfg.IgnoreContainer(container.K8s.Namespace, container.K8s.PodName, container.K8s.PodLabels)) {
			return backoff.Permanent(fmt.Errorf("container no longer monitored"))
		}
		data, err := cw.getSharedWatchedContainerData(container)
		if err != nil {
			return err
		}
		if data == nil {
			return fmt.Errorf("received nil container data")
		}
		sharedWatchedContainerData = data
		return nil
	}, backoff.NewExponentialBackOff())

	if err != nil {
		logger.L().Error("ContainerWatcher.containerCallback - error getting shared watched container data", helpers.Error(err))
		return // Exit early on error
	}

	if sharedWatchedContainerData == nil {
		logger.L().Error("ContainerWatcher.containerCallback - shared watched container data is nil after retry")
		return
	}

	cw.objectCache.K8sObjectCache().SetSharedContainerData(container.Runtime.ContainerID, sharedWatchedContainerData)
}

// newWatchedContainerData records whether monitoring missed the container's start.
func (cw *ContainerWatcher) newWatchedContainerData(container *containercollection.Container) objectcache.WatchedContainerData {
	_, late := cw.lateAdmissions.Load(container)
	return objectcache.WatchedContainerData{
		ContainerID:         container.Runtime.ContainerID,
		PodName:             container.K8s.PodName,
		Namespace:           container.K8s.Namespace,
		PreRunningContainer: time.Unix(0, int64(container.Runtime.ContainerStartedAt)).Before(cw.agentStartTime),
		LateAdmission:       late,
		// ImageID and ImageTag come from the pod spec for consistency with operator.
	}
}

// getSharedWatchedContainerData gets shared container data from Kubernetes
func (cw *ContainerWatcher) getSharedWatchedContainerData(container *containercollection.Container) (*objectcache.WatchedContainerData, error) {
	watchedContainer := cw.newWatchedContainerData(container)

	wl, err := cw.k8sClient.GetWorkload(container.K8s.Namespace, "Pod", container.K8s.PodName)
	if err != nil {
		return nil, fmt.Errorf("failed to get workload: %w", err)
	}
	// Namespace/name may now identify a replacement Pod while this container's
	// metadata acquisition is retrying. Record the fetched generation, and refuse
	// to bind it to a container with a different known Pod UID.
	podUID := wl.GetUID()
	if podUID == "" {
		return nil, fmt.Errorf("fetched pod has no UID")
	}
	// Static Pods have a runtime UID distinct from their API mirror Pod UID.
	// The mirror annotation identifies the corresponding static Pod generation.
	mirrorUID, _ := wl.GetAnnotation("kubernetes.io/config.mirror")
	if expected := container.K8s.PodUID; expected != "" && expected != podUID && expected != mirrorUID {
		return nil, fmt.Errorf("pod UID changed: expected %s, fetched %s", expected, podUID)
	}
	watchedContainer.PodUID = podUID
	// The pod phase must not gate init containers: a pod executing its init
	// containers is Pending BY DEFINITION, so waiting for phase != Pending
	// means shared data (and with it profile adoption and rule enforcement)
	// can only arrive after the init phase is over - an init container could
	// never be enforced during its own execution. The original intent of the
	// phase check was "ImageID is empty in containerStatuses while pending";
	// check that directly for THIS container across all three status groups
	// instead of gating on the phase.
	podStatus, err := wl.GetPodStatus()
	if err != nil {
		return nil, fmt.Errorf("failed to get pod status: %w", err)
	}
	if container.K8s.PodUID == "" {
		ownsContainer := false
		for _, statuses := range [][]corev1.ContainerStatus{podStatus.ContainerStatuses, podStatus.InitContainerStatuses, podStatus.EphemeralContainerStatuses} {
			for _, status := range statuses {
				id := status.ContainerID
				if _, suffix, ok := strings.Cut(id, "://"); ok {
					id = suffix
				}
				if container.Runtime.ContainerID != "" && id == container.Runtime.ContainerID {
					ownsContainer = true
				}
			}
		}
		if !ownsContainer {
			return nil, fmt.Errorf("fetched pod does not own container %s", container.Runtime.ContainerID)
		}
	}
	if podStatus.Phase == "Pending" {
		imageIDReady := false
		for _, sts := range [][]corev1.ContainerStatus{podStatus.ContainerStatuses, podStatus.InitContainerStatuses, podStatus.EphemeralContainerStatuses} {
			for i := range sts {
				if sts[i].Name == container.K8s.ContainerName && sts[i].ImageID != "" {
					imageIDReady = true
				}
			}
		}
		if !imageIDReady {
			return nil, fmt.Errorf("pod is still pending and container %s has no ImageID yet", container.K8s.ContainerName)
		}
	}
	pod := wl.(*workloadinterface.Workload)
	// fill container type, index and names
	if watchedContainer.ContainerType == objectcache.Unknown {
		if err := watchedContainer.SetContainerInfo(pod, container.K8s.ContainerName); err != nil {
			return nil, fmt.Errorf("failed to set container info: %w", err)
		}
	}
	// find parentWlid
	kind, name, err := cw.k8sClient.CalculateWorkloadParentRecursive(pod)
	if err != nil {
		return nil, fmt.Errorf("failed to calculate parent workload: %w", err)
	}
	// An ownerless Pod is its own workload. Re-fetching it by name could mix
	// the validated generation with a replacement Pod's workload metadata.
	parentWorkload := wl
	if kind != "Pod" || name != pod.GetName() {
		parentWorkload, err = cw.k8sClient.GetWorkload(pod.GetNamespace(), kind, name)
		if err != nil {
			return nil, fmt.Errorf("failed to get parent workload: %w", err)
		}
	}
	w := parentWorkload.(*workloadinterface.Workload)
	watchedContainer.Wlid = w.GenerateWlid(cw.clusterName)
	err = wlid.IsWlidValid(watchedContainer.Wlid)
	if err != nil {
		return nil, fmt.Errorf("failed to validate wlid: %w", err)
	}
	watchedContainer.ParentResourceVersion = w.GetResourceVersion()
	// Extract and store the workload UID (top-level owner from WLID)
	watchedContainer.WorkloadUID = w.GetUID()
	// Keep the labels of the top-level workload for alerts: a label that
	// identifies the workload can be on the owner and not on the pod (a pod
	// that a Job creates). When the pod is its own workload the field stays
	// nil, because the pod labels are already on the alert. Otherwise it is
	// never nil, so that a consumer can tell "the owner has no labels" from
	// "the agent does not report workload labels".
	if parentWorkload != wl {
		watchedContainer.WorkloadLabels = map[string]string{}
		maps.Copy(watchedContainer.WorkloadLabels, w.GetLabels())
	}
	// Override workload-kind and workload-name labels to use top-level workload identity
	// (InstanceID uses the direct pod owner, e.g. ReplicaSet, but profiles should be labeled
	// with the top-level workload, e.g. Deployment, so lookups by workload kind/name work correctly)
	watchedContainer.LabelOverrides = map[string]string{
		helpersv1.RelatedKindMetadataKey: kind,
		helpersv1.RelatedNameMetadataKey: name,
	}
	// find parent selector
	selector, err := w.GetSelector()
	if err != nil {
		return nil, fmt.Errorf("failed to get selector: %w", err)
	}
	watchedContainer.ParentWorkloadSelector = selector
	// find instanceID - this has to be the last one
	instanceIDs, err := instanceidhandler.GenerateInstanceID(pod, cw.cfg.ExcludeJsonPaths)
	if err != nil {
		return nil, fmt.Errorf("failed to generate instance id: %w", err)
	}
	for i := range instanceIDs {
		if instanceIDs[i].GetContainerName() == container.K8s.ContainerName {
			watchedContainer.InstanceID = instanceIDs[i]
		}
	}
	if watchedContainer.InstanceID == nil {
		return nil, fmt.Errorf("failed to find instance id for container %s", container.K8s.ContainerName)
	}
	return &watchedContainer, nil
}

// unregisterContainer unregisters a container from monitoring
func (cw *ContainerWatcher) unregisterContainer(container *containercollection.Container) {
	cw.unregisterIfUnbound(container, nil)
}

func (cw *ContainerWatcher) unregisterIfUnbound(container *containercollection.Container, removal *rulebindingmanager.RuleBindingNotify) bool {
	cw.admissionMu.Lock()
	defer cw.admissionMu.Unlock()
	return cw.unregisterIfUnboundLocked(container, removal)
}

// unregisterIfUnboundLocked requires admissionMu and returns false if a repair must retry this EOL.
func (cw *ContainerWatcher) unregisterIfUnboundLocked(container *containercollection.Container, removal *rulebindingmanager.RuleBindingNotify) bool {
	remove := func() {
		if cw.cfg.EnableRuntimeDetection {
			cw.rememberEOL(container)
		}
		cw.removeContainer(container)
	}
	if current := cw.containerCollection.GetContainer(container.Runtime.ContainerID); current != container {
		// Every caller gets here after the end of profiling. A namespace
		// exclusion can remove the container first: keep the EOL for its return.
		if current == nil && cw.cfg.EnableRuntimeDetection && !cw.cfg.IgnoreRuleBindings {
			cw.rememberEOL(container)
		}
		return true
	}

	k8sPodID := utils.CreateK8sPodID(container.K8s.Namespace, container.K8s.PodName)
	repair := removal != nil && removal.TryRemoveIfUnbound != nil
	var removeIfUnbound func(string, func()) bool
	// When runtime detection is enabled, we need to determine if the container should continue to be monitored.
	// ruleManagedPods tracks pods that have active rule bindings. However, when there are no rule bindings at all,
	// ruleManagedPods will be empty, and we should still keep containers monitored for potential future rules.
	// We only unregister if:
	// 1. Runtime detection is disabled, OR
	// 2. Rule bindings have been initialized AND this pod is not in ruleManagedPods
	if cw.cfg.EnableRuntimeDetection {
		// When rule bindings are ignored, every pod is effectively rule-managed
		// (all rules apply to all pods), so the container must keep being monitored.
		if cw.cfg.IgnoreRuleBindings {
			logger.L().Debug("ContainerWatcher - container should still be monitored for runtime detection (rule bindings ignored)",
				helpers.String("container ID", container.Runtime.ContainerID),
				helpers.String("namespace", container.K8s.Namespace), helpers.String("PodName", container.K8s.PodName), helpers.String("ContainerName", container.K8s.ContainerName),
			)
			return true
		}
		// If the pod is currently in ruleManagedPods, it should still be monitored
		rebound := !repair && removal != nil && removal.StillBound != nil && removal.StillBound()
		cw.bindingMu.Lock()
		initialized := cw.ruleBindingsInitialized
		removeIfUnbound = cw.removeIfUnbound
		// A rebind can commit while waiting for admission or removing a
		// sibling. Restore membership before deferring this instance again.
		if rebound {
			cw.ruleManagedPods.Add(k8sPodID)
		}
		if cw.ruleManagedPods.Contains(k8sPodID) {
			// The mark can be stale when the Removed notification for a deleted
			// pod was dropped. Check the cache before keeping the container.
			// removeIfUnbound runs the removal while it holds the cache lock, so a
			// binding cannot commit between the check and the removal. The decision
			// uses the cache result, not the mark, because a delivered Removed may
			// clear the mark in between.
			if removal == nil && removeIfUnbound != nil {
				// Record the end of profiling before releasing bindingMu.
				// If the cache still sees a binding, an unbind delivered
				// before this call takes bindingMu again must find this
				// container and unregister it.
				cw.deferEOLLocked(k8sPodID, container)
				cw.bindingMu.Unlock()
				removed := removeIfUnbound(k8sPodID, func() {
					cw.bindingMu.Lock()
					cw.ruleManagedPods.Remove(k8sPodID)
					deferred := cw.deferredEOL[k8sPodID]
					delete(cw.deferredEOL, k8sPodID)
					cw.bindingMu.Unlock()
					remove()
					for sibling := range deferred {
						if sibling != container && cw.containerCollection.GetContainer(sibling.Runtime.ContainerID) == sibling {
							if cw.cfg.EnableRuntimeDetection {
								cw.rememberEOL(sibling)
							}
							cw.removeContainer(sibling)
						}
					}
				})
				if removed {
					return true
				}
				cw.bindingMu.Lock()
			}
			cw.deferEOLLocked(k8sPodID, container)
			cw.bindingMu.Unlock()
			logger.L().Debug("ContainerWatcher - container should still be monitored for runtime detection (in ruleManagedPods)",
				helpers.String("container ID", container.Runtime.ContainerID),
				helpers.String("namespace", container.K8s.Namespace), helpers.String("PodName", container.K8s.PodName), helpers.String("ContainerName", container.K8s.ContainerName),
			)
			return true
		}
		// If rule bindings haven't been initialized yet, we should keep monitoring all containers
		// because we don't know yet which pods will have matching rules
		cw.bindingMu.Unlock()
		if !initialized {
			logger.L().Debug("ContainerWatcher - container should still be monitored for runtime detection (rule bindings not initialized yet)",
				helpers.String("container ID", container.Runtime.ContainerID),
				helpers.String("namespace", container.K8s.Namespace), helpers.String("PodName", container.K8s.PodName), helpers.String("ContainerName", container.K8s.ContainerName),
			)
			return true
		}
		// If we get here, rule bindings have been initialized but this pod is not in ruleManagedPods,
		// meaning rule bindings exist but don't apply to this pod - proceed with unregistration
	}

	if repair || removeIfUnbound != nil {
		// A rebind can commit after the optimistic check. Serialize the
		// final decision and removal without holding bindingMu across
		// the synchronous collection callback. Defer the EOL before that:
		// once the guard declines, an unbind can be handled at any time.
		cw.bindingMu.Lock()
		cw.deferEOLLocked(k8sPodID, container)
		cw.bindingMu.Unlock()
		removed, ready := false, true
		if repair {
			// Keep the deferred EOL on both a rebind and contention. Only
			// contention needs another snapshot.
			removed, ready = removal.TryRemoveIfUnbound(remove)
		} else {
			removed = removeIfUnbound(k8sPodID, remove)
		}
		if !removed {
			cw.bindingMu.Lock()
			// An unbind that already took the EOL removes the container.
			if _, deferred := cw.deferredEOL[k8sPodID][container]; deferred {
				cw.ruleManagedPods.Add(k8sPodID)
			}
			cw.bindingMu.Unlock()
		}
		return ready
	}
	remove()
	return true
}

// rememberEOL is called with admissionMu held. A removed instance may exit
// without any further callback, so the number of entries is bounded.
// Eviction conservatively lets a later admission profile to EOL.
func (cw *ContainerWatcher) rememberEOL(container *containercollection.Container) {
	if cw.removedAfterEOL == nil {
		const maxRemovedContainers = 4096
		cw.removedAfterEOL, _ = lru.New[string, boundPod](maxRemovedContainers)
	}
	cw.removedAfterEOL.Add(container.Runtime.ContainerID, boundPod{namespace: container.K8s.Namespace, name: container.K8s.PodName})
}

func (cw *ContainerWatcher) deferEOLLocked(k8sPodID string, container *containercollection.Container) {
	if _, active := cw.activeInstances[container]; active {
		if cw.deferredEOL == nil {
			cw.deferredEOL = make(map[string]map[*containercollection.Container]struct{})
		}
		if cw.deferredEOL[k8sPodID] == nil {
			cw.deferredEOL[k8sPodID] = make(map[*containercollection.Container]struct{})
		}
		cw.deferredEOL[k8sPodID][container] = struct{}{}
	}
}

// removeContainer removes a container from monitoring unconditionally, releasing
// its collection entry and shared cache data. Use this when the container must be
// dropped regardless of rule bindings or runtime detection (e.g. ignored containers).
func (cw *ContainerWatcher) removeContainer(container *containercollection.Container) {
	logger.L().Debug("ContainerWatcher - stopping to monitor on container", helpers.String("container ID", container.Runtime.ContainerID), helpers.String("namespace", container.K8s.Namespace), helpers.String("PodName", container.K8s.PodName), helpers.String("ContainerName", container.K8s.ContainerName))

	cw.containerCollection.RemoveContainer(container.Runtime.ContainerID)
	cw.objectCache.K8sObjectCache().DeleteSharedContainerData(container.Runtime.ContainerID)
}
