package containerwatcher

import (
	"context"
	"errors"
	"fmt"
	"time"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/utils"
)

const namespaceFilterPollInterval = 5 * time.Second

// watchNamespaceFilter publishes changes and removes exclusions independently
// of the single admission worker. Each discovery owns a cancellable connection;
// a new generation cancels the old request without delaying publication.
func (cw *ContainerWatcher) watchNamespaceFilter(ctx context.Context, ticks <-chan time.Time) {
	type result struct {
		generation uint64
		err        error
	}
	var pending *config.NamespaceFilter
	var generation uint64
	var done <-chan result
	var cancel context.CancelFunc
	retryRequested := false
	startAdmission := func() {
		if pending == nil || done != nil || ctx.Err() != nil {
			return
		}
		jobCtx, jobCancel := context.WithTimeout(ctx, namespaceFilterDiscoveryTimeout)
		cancel = jobCancel
		results := make(chan result, 1)
		done = results
		previous, revision := pending, generation
		go func() {
			err := cw.reconcileNamespaceFilter(jobCtx, previous, cw.runningContainersForNamespace)
			jobCancel()
			results <- result{revision, err}
		}()
	}
	defer func() {
		if cancel != nil {
			cancel()
			<-done // No orphaned discovery or mutations after collection shutdown.
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case outcome := <-done:
			done, cancel = nil, nil
			if outcome.err == nil && outcome.generation == generation {
				pending = nil
			}
			if outcome.err != nil && !errors.Is(outcome.err, context.Canceled) {
				logger.L().Warning("Namespace filter admission failed; will retry", helpers.Error(outcome.err))
			}
			if retryRequested {
				retryRequested = false
				startAdmission()
			}
		case <-ticks:
			if ctx.Err() != nil {
				return
			}
			previous := cw.cfg.NamespaceFilterSnapshot()
			changed, err := cw.cfg.ReloadNamespaceFilter()
			if err != nil {
				logger.L().Warning("Namespace filter reload failed; keeping last valid settings", helpers.Error(err))
			}
			if changed {
				if pending == nil {
					pending = previous
				} else {
					pending = pending.UnionExclusions(previous)
				}
				generation++
				if cancel != nil {
					cancel()
				}
				logger.L().Info("Namespace filter updated")
			}
			if pending == nil {
				continue
			}
			cw.removeExcludedNamespaceContainers()
			if done != nil {
				retryRequested = true
			} else {
				startAdmission()
			}
		}
	}
}

func (cw *ContainerWatcher) removeExcludedNamespaceContainers() {
	for _, container := range cw.containerCollection.GetContainersBySelector(&containercollection.ContainerSelector{}) {
		if !utils.IsHostContainer(container) && cw.cfg.IgnoreContainer(container.K8s.Namespace, container.K8s.PodName, container.K8s.PodLabels) {
			cw.removeExcludedContainer(container)
		}
	}
}

// removeExcludedContainer keeps the fact that profiling ended. The removal
// drops the deferred EOL of a bound container, and no second one may follow.
func (cw *ContainerWatcher) removeExcludedContainer(container *containercollection.Container) {
	cw.admissionMu.Lock()
	defer cw.admissionMu.Unlock()
	podID := utils.CreateK8sPodID(container.K8s.Namespace, container.K8s.PodName)
	cw.bindingMu.Lock()
	_, finished := cw.deferredEOL[podID][container]
	cw.bindingMu.Unlock()
	if finished {
		cw.rememberEOL(container)
	}
	cw.removeContainer(container)
}

// reconcileNamespaceFilter admits containers independently of filter polling.
// Only namespaces that changed from excluded to included are replayed, so an
// unrelated update does not restart completed profiling sessions.
func (cw *ContainerWatcher) reconcileNamespaceFilter(ctx context.Context, previous *config.NamespaceFilter, running func(context.Context, *config.NamespaceFilter) ([]containercollection.Container, error)) error {
	containers, err := running(ctx, previous)
	// Partial results are useful: retry will skip containers already present.
	for i := range containers {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		container := &containers[i]
		if utils.IsHostContainer(container) || !previous.SkipNamespace(container.K8s.Namespace) || cw.cfg.IgnoreContainer(container.K8s.Namespace, container.K8s.PodName, container.K8s.PodLabels) {
			continue
		}
		if cw.finishedWithoutBinding(container) {
			// A later binding restores it, see restoreBoundPod and queueLostBindings.
			continue
		}
		if cw.admitRunningContainer(container) {
			// Profiling already ended: the next unbind must clean up.
			cw.unregisterContainer(container)
			continue
		}
		if cw.containerCollection.GetContainer(container.Runtime.ContainerID) == nil {
			err = fmt.Errorf("container %s could not be admitted; retrying discovery", container.Runtime.ContainerID)
		}
	}
	return err
}

// finishedWithoutBinding reports whether the watcher removed this runtime
// instance at the end of profiling and no rule needs it now.
//
// It asks the cache without holding admissionMu. The cache can hold its mutex
// during an API call, and the notification loop takes admissionMu for every
// Added: waiting for the cache here would stop that loop, and the cache drops
// notifications that the loop is too slow to take. Nothing is removed here,
// so no admission or removal needs to be serialized with the answer. A
// binding that commits after it reaches the loop as an Added, and
// missingRunningContainer then restores the container that this skipped.
func (cw *ContainerWatcher) finishedWithoutBinding(container *containercollection.Container) bool {
	cw.admissionMu.Lock()
	finished := cw.removedAfterEOL != nil && cw.removedAfterEOL.Contains(container.Runtime.ContainerID)
	cw.admissionMu.Unlock()
	if !finished {
		return false
	}
	podID := utils.CreateK8sPodID(container.K8s.Namespace, container.K8s.PodName)
	cw.bindingMu.Lock()
	bound, ifUnbound := cw.ruleManagedPods.Contains(podID), cw.removeIfUnbound
	cw.bindingMu.Unlock()
	// The cache can know a binding whose Added is still in the queue, or was
	// lost. Without the cache nothing could restore the container later.
	return !bound && ifUnbound != nil && ifUnbound(podID, func() {})
}

// admitRunningContainer reports whether this admission restored a runtime
// instance that the watcher previously removed after the end of profiling.
func (cw *ContainerWatcher) admitRunningContainer(container *containercollection.Container) bool {
	cw.admissionMu.Lock()
	defer cw.admissionMu.Unlock()
	if cw.containerCollection.GetContainer(container.Runtime.ContainerID) != nil {
		return false
	}
	cw.lateAdmissions.Store(container, struct{}{})
	cw.containerCollection.AddContainer(container)
	if cw.containerCollection.GetContainer(container.Runtime.ContainerID) != container {
		cw.lateAdmissions.Delete(container)
		return false
	}
	return cw.removedAfterEOL != nil && cw.removedAfterEOL.Remove(container.Runtime.ContainerID)
}
