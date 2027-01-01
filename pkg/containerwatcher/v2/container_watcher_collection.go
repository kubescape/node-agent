package containerwatcher

import (
	"context"
	"fmt"
	"time"

	"github.com/kubescape/node-agent/pkg/containerwatcher/v2/tracers"

	"github.com/armosec/armoapi-go/armotypes"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	containerutils "github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/socketenricher"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/params"
	eventtypes "github.com/inspektor-gadget/inspektor-gadget/pkg/types"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/utils/host"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/rulebindingmanager"
	"github.com/kubescape/node-agent/pkg/utils"
	"k8s.io/client-go/util/workqueue"
)

// prepareHostFilesystems mounts bpffs, debugfs and tracefs when they are not
// mounted. This is needed when not running as gadget.
// https://github.com/inspektor-gadget/inspektor-gadget/blob/9a797dc046f8bc1f45e85f15db7e99dd4e5cb6e5/cmd/ig/containers/containers.go#L45-L46
func prepareHostFilesystems() error {
	if err := host.Init(host.Config{AutoMountFilesystems: true}); err != nil {
		return fmt.Errorf("initializing host package: %w", err)
	}
	return nil
}

// StartContainerCollection starts the container collection
func (cw *ContainerWatcher) StartContainerCollection(ctx context.Context) error {
	// Start has already done this; it is kept for a caller that starts the
	// collection alone, and does nothing the second time.
	if err := prepareHostFilesystems(); err != nil {
		return err
	}

	// Start the container collection
	containerEventFuncs := []containercollection.FuncNotify{
		func(event containercollection.PubSubEvent) {
			logger.L().TimedWrapper("synchronous containerCallback", 5*time.Second, func() {
				cw.containerCallback(event)
			})
		},
	}

	// Initialize socket enricher for network tracers
	if tracers.NeedsSocketEnricher(cw.cfg) {
		socketEnricherFields := params.ParamDescs{
			{
				Key:         "socket-enricher-fields",
				Description: "Fields to enrich the socket event with",
				TypeHint:    params.TypeString,
			},
		}
		socketEnricherOp := &socketenricher.SocketEnricher{}
		socketEnricherParams := socketEnricherFields.ToParams()
		socketEnricherParams.Get("socket-enricher-fields").Set("cwd=512,exepath=512")
		if err := socketEnricherOp.Init(socketEnricherParams); err != nil {
			return fmt.Errorf("init socket enricher: %w", err)
		}
		cw.socketEnricher = socketEnricherOp
	}

	// Set up container callbacks
	cw.callbacks = []containercollection.FuncNotify{
		cw.containerCallbackAsync,
		// Keeps container info resolvable for in-flight events across the
		// container's end of life (removal grace window, issue #79).
		cw.eventHandlerFactory.ContainerCallback,
		cw.containerProcessTree.ContainerCallback,
		cw.containerProfileManager.ContainerCallback,
		cw.objectCache.ContainerProfileCache().ContainerCallback,
		cw.malwareManager.ContainerCallback,
		cw.ruleManager.ContainerCallback,
		cw.sbomManager.ContainerCallback,
		cw.dnsManager.ContainerCallback,
		cw.networkStreamClient.ContainerCallback,
	}

	for receiver := range cw.thirdPartyContainerReceivers.Iter() {
		cw.callbacks = append(cw.callbacks, receiver.ContainerCallback)
	}

	// Define the different options for the container collection instance
	opts := []containercollection.ContainerCollectionOption{
		// Get Notifications from the container collection
		containercollection.WithPubSub(containerEventFuncs...),

		// Enrich events with OCI config information
		containercollection.WithOCIConfigEnrichment(),

		// Get containers enriched with cgroup information
		containercollection.WithCgroupEnrichment(),

		// Enrich events with Linux namespaces information, it is needed for per container filtering
		containercollection.WithLinuxNamespaceEnrichment(),

		// Get containers created with container runtimes
		containercollection.WithContainerRuntimeEnrichment(cw.runtime),

		// WithProcEnrichment enables the enrichment of events with process information
		containercollection.WithProcEnrichment(),

		// Keep resource-owning options that can fail before WithTracerCollection,
		// which starts a cleanup goroutine. No option after it may fail, so a
		// failed initialization can roll back its registered resources safely.
		// Get containers created with eBPF (works also if hostPid=false)
		containercollection.WithContainerFanotifyEbpf(),

		// WithTracerCollection enables the interation between the TracerCollection and ContainerCollection packages.
		containercollection.WithTracerCollection(cw.tracerCollection),
	}

	// Initialize the container collection
	logger.L().Info("ContainerManager - initializing container collection with options", helpers.Int("optionCount", len(opts)))
	cw.containerCollectionInitAttempted = true
	if err := cw.containerCollection.Initialize(opts...); err != nil {
		return fmt.Errorf("initializing container collection: %w", err)
	}
	cw.containerCollectionInitialized = true
	logger.L().Info("ContainerManager - container collection initialized successfully")

	// Create virtual host container if host monitoring enabled
	if cw.cfg.HostMonitoringEnabled {
		virtualHostContainer, err := GetHostAsContainer()
		if err != nil {
			logger.L().Warning("ContainerManager - failed to create virtual host container",
				helpers.Error(err))
		} else {
			cw.containerCollection.AddContainer(virtualHostContainer)

			// Manually trigger callbacks to ensure context detection runs
			cw.containerCallback(containercollection.PubSubEvent{
				Type:      containercollection.EventTypeAddContainer,
				Container: virtualHostContainer,
			})

			logger.L().Info("ContainerManager - virtual host container created",
				helpers.String("mntns", fmt.Sprintf("%d", virtualHostContainer.Mntns)),
				helpers.String("pid", fmt.Sprintf("%d", virtualHostContainer.Runtime.ContainerPID)))
		}
	}

	// Start monitoring for rule bindings notifications
	cw.bindingWatchDone = make(chan struct{})
	go func() {
		defer close(cw.bindingWatchDone)
		cw.startRunningContainers()
	}()

	return nil
}

// rollbackFailedContainerCollectionInitialization releases resources registered
// by successful options before a later initialization option failed. The pinned
// Inspektor Gadget Close method requires initialized=true; a no-option Initialize
// lets Close run those registered cleanup functions without starting discovery.
func (cw *ContainerWatcher) rollbackFailedContainerCollectionInitialization() {
	if cw.containerCollection == nil {
		return
	}
	// WithContainerRuntimeEnrichment may have staged running containers before a
	// later option failed. Initialize consumes those staged entries, so detach
	// the startup callback first; otherwise rollback publishes adds that never
	// receive matching removals when Close clears the partial collection.
	suppressFailedCollectionAddCallbacks(cw.containerCollection)
	if err := cw.containerCollection.Initialize(); err != nil {
		logger.L().Error("failed to prepare container collection rollback", helpers.Error(err))
		return
	}
	cw.containerCollection.Close()
}

func suppressFailedCollectionAddCallbacks(collection *containercollection.ContainerCollection) {
	collection.Unsubscribe("WithPubSub/0")
}

// StopContainerCollection stops the container collection
func (cw *ContainerWatcher) StopContainerCollection() {
	if cw.tracerCollection != nil {
		cw.tracerCollection.Close()
	}
	if cw.containerCollectionInitialized && cw.containerCollection != nil {
		cw.containerCollection.Close()
		cw.containerCollectionInitialized = false
	}
}

// startRunningContainers monitors for rule binding notifications
func (cw *ContainerWatcher) startRunningContainers() {
	if cw.ruleBindingPodNotify == nil || *cw.ruleBindingPodNotify == nil {
		return
	}
	lifecycleCtx := cw.collectionCtx
	if lifecycleCtx == nil {
		lifecycleCtx = cw.ctx
	}
	var queue workqueue.TypedRateLimitingInterface[boundPod]
	var resync <-chan time.Time
	var repair *rulebindingmanager.RuleBindingNotify
	if cw.cfg.EnableRuntimeDetection && !cw.cfg.IgnoreRuleBindings {
		queue = workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[boundPod]())
		ctx, cancel := context.WithCancel(lifecycleCtx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			cw.restoreBoundPods(ctx, queue)
		}()
		defer func() {
			cancel()
			queue.ShutDown()
			<-done
		}()
		ticker := time.NewTicker(bindingResyncInterval)
		defer ticker.Stop()
		resync = ticker.C
	}
	for {
		select {
		case <-lifecycleCtx.Done():
			return
		case <-resync:
			cw.queueLostBindings(queue)
			if repair == nil {
				continue
			}
		case n, ok := <-*cw.ruleBindingPodNotify:
			if !ok {
				return
			}
			if n.Reconcile != nil {
				repair = &n
			} else {
				cw.addRunningContainers(&n)
				if queue != nil && n.Action == rulebindingmanager.Added && cw.missingRunningContainer(&n.Pod) {
					queue.Add(boundPod{n.Pod.Namespace, n.Pod.Name, n.Pod.UID})
				}
				continue
			}
		}
		if queue != nil && cw.reconcileBindings(repair, queue) {
			repair = nil
		}
	}
}

func (cw *ContainerWatcher) initializeBindingsLocked(notf *rulebindingmanager.RuleBindingNotify) {
	cw.ruleBindingsInitialized = true
	if notf.RemoveIfUnbound != nil {
		cw.removeIfUnbound = notf.RemoveIfUnbound
	}
	if notf.HasBinding != nil {
		cw.hasBinding = notf.HasBinding
	}
}

// addRunningContainers returns false when a repair needs a fresh snapshot.
func (cw *ContainerWatcher) addRunningContainers(notf *rulebindingmanager.RuleBindingNotify) bool {
	pod := notf.GetPod()
	// Removal calls back into the watcher with the cache locked. Never
	// acquire that lock while holding bindingMu.
	var stale bool
	if notf.TryRemoveIfUnbound != nil {
		unbound, ready := notf.TryRemoveIfUnbound(nil)
		if !ready {
			return false
		}
		stale = !unbound
	} else if notf.GetAction() == rulebindingmanager.Removed && notf.StillBound != nil {
		stale = notf.StillBound()
	}

	// Mark that we've received at least one rule binding notification
	cw.bindingMu.Lock()
	cw.initializeBindingsLocked(notf)

	// Dynamic mode retains rule-binding bookkeeping while a namespace is
	// excluded, so inclusion does not require another binding notification.
	if cw.cfg.NamespaceFilterFile == "" && cw.cfg.IgnoreContainer(pod.GetNamespace(), pod.GetName(), pod.GetLabels()) {
		cw.bindingMu.Unlock()
		logger.L().Debug("ContainerWatcher - skipping pod", helpers.String("namespace", pod.GetNamespace()), helpers.String("pod name", pod.GetName()))
		return true
	}

	k8sPodID := utils.CreateK8sPodID(pod.GetNamespace(), pod.GetName())

	var deferred map[*containercollection.Container]struct{}
	unregister := cw.unregisterIfUnbound
	switch notf.GetAction() {
	case rulebindingmanager.Added:
		// add to the list of pods that are being monitored because of rules
		cw.ruleManagedPods.Add(k8sPodID)
	case rulebindingmanager.Removed:
		// Binding notifications can wait in two queues. A rebind may already
		// have committed while the corresponding Added is still in flight.
		if stale {
			cw.bindingMu.Unlock()
			return true
		}
		deferred = cw.deferredEOL[k8sPodID]
		if notf.TryRemoveIfUnbound != nil && len(deferred) > 0 {
			// An ordinary removal can hold admissionMu while waiting on the cache.
			// Try before detaching any EOL so a retry sees the entire pod.
			if !cw.admissionMu.TryLock() {
				cw.bindingMu.Unlock()
				return false
			}
			defer cw.admissionMu.Unlock()
			unregister = cw.unregisterIfUnboundLocked
		}
		cw.ruleManagedPods.Remove(k8sPodID)
		delete(cw.deferredEOL, k8sPodID)
	}
	cw.bindingMu.Unlock()

	// Removal can call back into the watcher. Never hold bindingMu here.
	// Process every sibling even on contention: the deferred set was detached.
	ready := true
	for container := range deferred {
		if !unregister(container, notf) {
			ready = false
		}
	}
	return ready
}

// GetHostAsContainer creates a synthetic container representing the host's mount namespace.
// This enables host-level events to be processed through the standard container infrastructure.
func GetHostAsContainer() (*containercollection.Container, error) {
	hostInitPID := 1

	// Get the mount namespace ID for PID 1 (init process)
	mntns, err := containerutils.GetMntNs(hostInitPID)
	if err != nil {
		return nil, fmt.Errorf("getting mount namespace for host PID %d: %w", hostInitPID, err)
	}

	return &containercollection.Container{
		Runtime: containercollection.RuntimeMetadata{
			BasicRuntimeMetadata: eventtypes.BasicRuntimeMetadata{
				ContainerID:  armotypes.HostContainerID,
				ContainerPID: uint32(hostInitPID),
			},
		},
		Mntns: mntns,
	}, nil
}
