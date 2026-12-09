package rulemanager

import (
	"context"
	"fmt"
	"strings"
	"time"

	backoffv5 "github.com/cenkalti/backoff/v5"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/contextdetection/detectors"
	"github.com/kubescape/node-agent/pkg/objectcache"
	"github.com/kubescape/node-agent/pkg/utils"
)

// monitorContainer blocks for the lifetime of one container registration. It
// exits only in response to rm.ctx being cancelled (process shutdown) or to
// done being closed by the specific ContainerCallback removal that created
// it. It intentionally does not re-derive liveness by polling shared mutable
// state (e.g. rm.trackedContainers) on a timer: a container ID that is
// removed and re-added faster than a poll interval would look "tracked
// again" to a stale goroutine from the earlier registration, letting it
// survive alongside the new one. done is scoped per-registration so only the
// registration that owns it is ever told to stop.
func (rm *RuleManager) monitorContainer(container *containercollection.Container, k8sContainerID string, done <-chan struct{}) error {
	logger.L().Debug("RuleManager - start monitor on container",
		helpers.String("container ID", container.Runtime.ContainerID),
		helpers.String("k8s container id", k8sContainerID))

	select {
	case <-rm.ctx.Done():
		logger.L().Debug("RuleManager - stop monitor on container",
			helpers.String("container ID", container.Runtime.ContainerID),
			helpers.String("k8s container id", k8sContainerID))
		return nil
	case <-done:
		logger.L().Debug("RuleManager - container is not tracked",
			helpers.String("container ID", container.Runtime.ContainerID),
			helpers.String("k8s container id", k8sContainerID))
		return nil
	}
}

func (rm *RuleManager) ContainerCallback(notif containercollection.PubSubEvent) {
	// The host pseudo-container has no real Kubernetes namespace/pod, so
	// generic ignore-list rules (an empty namespace colliding with
	// cfg.NamespaceName, an IncludeNamespaces allow-list that doesn't list
	// "", etc.) must never apply to it -- startRuleManager's own
	// IsHostContainer bypass (rule_manager.go:220-231) is unreachable if this
	// earlier, unconditional check already dropped the host event.
	if notif.Type == containercollection.EventTypeAddContainer && !utils.IsHostContainer(notif.Container) && rm.cfg.IgnoreContainer(notif.Container.K8s.Namespace, notif.Container.K8s.PodName, notif.Container.K8s.PodLabels) {
		return
	}

	k8sContainerID := utils.CreateK8sContainerID(notif.Container.K8s.Namespace, notif.Container.K8s.PodName, notif.Container.K8s.ContainerName)
	if !utils.IsHostContainer(notif.Container) && !utils.HasKubernetesPodIdentity(notif.Container) {
		// Empty Kubernetes identities must not merge independent runtime
		// registrations or let one removal stop another container's monitor.
		k8sContainerID = "standalone:" + notif.Container.Runtime.ContainerID
	}
	if utils.IsNestedContainer(notif.Container) {
		// A nested container carries its parent pod's identity, and its name
		// may be one of the pod's container names. A restart keeps the ID: the
		// PID tells the instances apart, so the old one's removal never stops
		// the new one's monitor.
		k8sContainerID = fmt.Sprintf("nested:%s:%d", notif.Container.Runtime.ContainerID, notif.Container.ContainerPid())
	}
	if original, ok := rm.standaloneRuntimeKeys.Load(notif.Container.Runtime.ContainerID); ok {
		k8sContainerID = original
	}

	switch notif.Type {
	case containercollection.EventTypeAddContainer:
		logger.L().Debug("RuleManager - add container",
			helpers.String("container ID", notif.Container.Runtime.ContainerID),
			helpers.String("k8s workload", k8sContainerID))

		if rm.trackedContainers.Contains(k8sContainerID) {
			logger.L().Debug("RuleManager - container already exist in memory",
				helpers.String("container ID", notif.Container.Runtime.ContainerID),
				helpers.String("k8s workload", k8sContainerID))
			return
		}

		// Detect context and add to the registry
		contextInfo, err := rm.detectorManager.DetectContext(notif.Container)
		if err != nil {
			logger.L().Warning("RuleManager - failed to detect context, defaulting to standalone",
				helpers.String("container ID", notif.Container.Runtime.ContainerID),
				helpers.Error(err))
			contextInfo = &detectors.StandaloneContextInfo{
				ContainerID:   notif.Container.Runtime.ContainerID,
				ContainerName: notif.Container.Runtime.ContainerName,
			}
		}

		if contextInfo != nil && notif.Container.Mntns != 0 {
			if err := rm.mntnsRegistry.Register(notif.Container.Mntns, contextInfo); err != nil {
				logger.L().Warning("RuleManager - failed to register in mntns registry",
					helpers.String("container ID", notif.Container.Runtime.ContainerID),
					helpers.Error(err))
			}
		}

		rm.trackedContainers.Add(k8sContainerID)
		if !utils.IsNestedContainer(notif.Container) && !utils.IsHostContainer(notif.Container) && !utils.HasKubernetesPodIdentity(notif.Container) {
			rm.standaloneRuntimeKeys.Set(notif.Container.Runtime.ContainerID, k8sContainerID)
		}
		done := make(chan struct{})
		rm.trackedContainerDone.Set(k8sContainerID, done)
		shim, err := utils.GetProcessStat(int(notif.Container.ContainerPid()))
		if err != nil {
			logger.L().Warning("RuleManager - failed to get shim process", helpers.Error(err))
		}
		rm.pidMapsMu.Lock()
		if err == nil {
			rm.containerIdToShimPid.Set(notif.Container.Runtime.ContainerID, uint32(shim.PPID))
		}
		rm.containerIdToPid.Set(notif.Container.Runtime.ContainerID, notif.Container.ContainerPid())
		rm.pidMapsMu.Unlock()
		go rm.startRuleManager(notif.Container, k8sContainerID, done)
	case containercollection.EventTypeRemoveContainer:
		logger.L().Debug("RuleManager - remove container",
			helpers.String("container ID", notif.Container.Runtime.ContainerID),
			helpers.String("k8s workload", k8sContainerID))

		if notif.Container.Mntns != 0 {
			rm.mntnsRegistry.Unregister(notif.Container.Mntns)
		}

		rm.trackedContainers.Remove(k8sContainerID)
		rm.standaloneRuntimeKeys.Delete(notif.Container.Runtime.ContainerID)
		if done, ok := rm.trackedContainerDone.Load(k8sContainerID); ok {
			close(done)
			rm.trackedContainerDone.Delete(k8sContainerID)
		}
		namespace := notif.Container.K8s.Namespace
		podName := notif.Container.K8s.PodName
		podID := utils.CreateK8sPodID(namespace, podName)

		time.AfterFunc(10*time.Minute, func() {
			stillTracked := false
			rm.trackedContainers.Each(func(id string) bool {
				// Parse the container ID to reliably extract the pod info
				parts := strings.Split(id, "/")
				if len(parts) == 3 && parts[0] == namespace && parts[1] == podName {
					stillTracked = true
					return true // We found a match, can stop iteration
				}
				return false // No match yet, continue looking
			})

			if !stillTracked {
				logger.L().Debug("RuleManager - removing pod from podToWorkload map",
					helpers.String("podID", podID))
				rm.unbindPodWorkload(podID)
			} else {
				logger.L().Debug("RuleManager - keeping pod in podToWorkload map due to active containers",
					helpers.String("podID", podID))
			}
		})

		// A new instance of a restarted nested container (same ID) may be
		// tracked already: keep its PIDs.
		rm.pidMapsMu.Lock()
		defer rm.pidMapsMu.Unlock()
		if pid, ok := rm.containerIdToPid.Load(notif.Container.Runtime.ContainerID); !utils.IsNestedContainer(notif.Container) || !ok || pid == notif.Container.ContainerPid() {
			rm.containerIdToShimPid.Delete(notif.Container.Runtime.ContainerID)
			rm.containerIdToPid.Delete(notif.Container.Runtime.ContainerID)
		}
	}
}

func (rm *RuleManager) waitForSharedContainerData(ctx context.Context, containerID string) (*objectcache.WatchedContainerData, error) {
	return backoffv5.Retry(ctx, func() (*objectcache.WatchedContainerData, error) {
		if sharedData := rm.objectCache.K8sObjectCache().GetSharedContainerData(containerID); sharedData != nil {
			return sharedData, nil
		}
		return nil, fmt.Errorf("container %s not found in shared data", containerID)
	}, backoffv5.WithBackOff(backoffv5.NewExponentialBackOff()))
}
