package containerwatcher

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/dnscache"

	mapset "github.com/deckarep/golang-set/v2"
	lru "github.com/hashicorp/golang-lru/v2"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	containerutilsTypes "github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/types"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/nestedcontainers"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/socketenricher"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime/local"
	tracercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/tracer-collection"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/containerprofilemanager"
	"github.com/kubescape/node-agent/pkg/containerwatcher"
	"github.com/kubescape/node-agent/pkg/containerwatcher/v2/tracers"
	"github.com/kubescape/node-agent/pkg/dedupcache"
	"github.com/kubescape/node-agent/pkg/dnsmanager"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/eventreporters/rulepolicy"
	"github.com/kubescape/node-agent/pkg/malwaremanager"
	"github.com/kubescape/node-agent/pkg/metricsmanager"
	"github.com/kubescape/node-agent/pkg/networkstream"
	"github.com/kubescape/node-agent/pkg/objectcache"
	"github.com/kubescape/node-agent/pkg/otelsetup"
	"github.com/kubescape/node-agent/pkg/processtree"
	containerprocesstree "github.com/kubescape/node-agent/pkg/processtree/container"
	"github.com/kubescape/node-agent/pkg/rulebindingmanager"
	"github.com/kubescape/node-agent/pkg/rulemanager"
	"github.com/kubescape/node-agent/pkg/sbommanager"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/kubescape/workerpool"
	"github.com/panjf2000/ants/v2"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

const workerPoolShutdownTimeout = 5 * time.Second

// ContainerWatcher represents the new container watcher implementation
type ContainerWatcher struct {
	running bool
	// Configuration
	cfg                 config.Config
	containerSelector   containercollection.ContainerSelector
	ctx                 context.Context
	cancel              context.CancelFunc
	namespaceFilterDone chan struct{}
	bindingWatchDone    chan struct{}
	lateAdmissions      sync.Map // keyed by container pointer to distinguish readmissions
	clusterName         string
	agentStartTime      time.Time

	// processingDone is closed when eventProcessingLoop returns. droppedBuf is
	// owned by that loop, so Stop waits on this before the final drop drain.
	processingDone                   chan struct{}
	workerPoolDone                   chan struct{}
	containerEolCancel               context.CancelFunc
	collectionCtx                    context.Context
	collectionCancel                 context.CancelFunc
	containerCollectionInitAttempted bool
	containerCollectionInitialized   bool
	fallbackCollectionActive         bool

	// Clients
	containerProfileManager containerprofilemanager.ContainerProfileManagerClient
	igK8sClient             *containercollection.K8sClient
	k8sClient               *k8sinterface.KubernetesApi
	dnsManager              dnsmanager.DNSManagerClient
	ruleManager             rulemanager.RuleManagerClient
	malwareManager          malwaremanager.MalwareManagerClient
	sbomManager             sbommanager.SbomManagerClient
	networkStreamClient     networkstream.NetworkStreamClient
	containerProcessTree    containerprocesstree.ContainerProcessTree

	// IG Collections
	containerCollection *containercollection.ContainerCollection
	tracerCollection    *tracercollection.TracerCollection
	socketEnricher      *socketenricher.SocketEnricher
	// nestedStarted is set when Start started the tracker of nested containers,
	// so Stop stops it.
	nestedStarted bool

	// New components
	orderedEventQueue   *OrderedEventQueue
	batchBuf            []EventEntry
	droppedBuf          []DroppedEvents
	eventHandlerFactory *EventHandlerFactory
	processTreeManager  processtree.ProcessTreeManager
	eventEnricher       *EventEnricher

	// Managers
	tracerManagerV2 *TracerManager

	// Worker pool for processing events
	workerPool      *ants.PoolWithFunc
	workerChan      chan *events.EnrichedEvent // Channel for worker pool invocation
	ebpfDropCounter metric.Int64Counter
	// ebpfDropped counts the worker_channel_full drops written to ebpfDropCounter.
	// Queue overflow is counted by orderedEventQueue.DroppedTotal instead.
	ebpfDropped atomic.Uint64
	// dropCountMetrics is the callback that exports EbpfEventsDroppedAsOf and
	// the kernel buffer loss as observable counters (nil if not registered).
	dropCountMetrics metric.Registration

	// Third party components
	thirdPartyTracersInitializers mapset.Set[containerwatcher.CustomTracerInitializer]
	dnsAnswers                    *dnscache.Hook
	thirdPartyEnricher            containerwatcher.TaskBasedEnricher
	thirdPartyContainerReceivers  mapset.Set[containerwatcher.ContainerReceiver]

	// hostIdentityMu guards cachedHostID: the host add-container notification
	// can be delivered more than once (e.g. the container-watcher collection
	// replays it), and hostidentity.ResolveHostID can read /etc/machine-id
	// from disk, so a successful resolution must not be redone on every
	// replay. Only a SUCCESSFUL resolution is cached -- a transient failure
	// (e.g. the HOST_ROOT mount not yet ready) must be retried on the next
	// notification, not locked in forever the way sync.Once would.
	hostIdentityMu sync.Mutex
	cachedHostID   string

	// Cache and state
	objectCache objectcache.ObjectCache
	// Keep the instance check and ID-based removal together with respect
	// to namespace re-admission. Collection callbacks never take this lock.
	admissionMu sync.Mutex
	// Guarded by admissionMu. Remember runtime IDs, not reusable pod names
	// or pointers to containers that have left the collection. The value
	// names the pod, for bindings whose notification was lost.
	removedAfterEOL *lru.Cache[string, boundPod]
	// Serialize EOL decisions with binding notifications. Only containers
	// retained at EOL need a second look when their pod loses its rules.
	bindingMu               sync.Mutex
	activeInstances         map[*containercollection.Container]struct{}
	deferredEOL             map[string]map[*containercollection.Container]struct{}
	ruleManagedPods         mapset.Set[string]
	removeIfUnbound         func(podID string, remove func()) bool
	hasBinding              func(podID string) bool
	ruleBindingsInitialized bool // tracks whether any rule binding notifications have been processed
	metrics                 metricsmanager.MetricsManager
	ruleBindingPodNotify    *chan rulebindingmanager.RuleBindingNotify
	runtime                 *containerutilsTypes.RuntimeConfig
	pool                    *workerpool.WorkerPool

	// Lifecycle
	gadgetRuntime                   runtime.Runtime
	mutex                           sync.RWMutex
	containerEolNotificationChannel chan *containercollection.Container
	containerEolHandlerDone         chan struct{}
	unregisterContainerFn           func(*containercollection.Container)

	// Container callbacks
	callbacks      []containercollection.FuncNotify
	lifecycleQueue utils.LifecycleQueue

	// collectionReady and collectionReadyDone are the pending OnCollectionReady
	// hook and its done channel (nil once launched or dropped);
	// collectionReadyMaxDelay bounds how long Start and the eBPF tracers wait
	// for it.
	collectionReady         func()
	collectionReadyDone     chan struct{}
	collectionReadyMaxDelay time.Duration

	// startCollection and startTracing replace StartContainerCollection and
	// startTracingPipeline in tests (nil: the real ones).
	startCollection func(context.Context) error
	startTracing    func(ctx context.Context, collectionReady <-chan struct{}, deadline time.Time) error
	// startNested and stopNested replace nestedcontainers.Start and Stop in
	// tests (nil: the real ones).
	startNested func() error
	stopNested  func()
	// prepareHost replaces prepareHostFilesystems in tests (nil: the real one).
	prepareHost func() error
}

var _ containerwatcher.ContainerWatcher = (*ContainerWatcher)(nil)

// CreateContainerWatcher creates a new container watcher with the ordered event processing design
func CreateContainerWatcher(
	cfg config.Config,
	containerProfileManager containerprofilemanager.ContainerProfileManagerClient,
	k8sClient *k8sinterface.KubernetesApi,
	igK8sClient *containercollection.K8sClient,
	dnsManagerClient dnsmanager.DNSManagerClient,
	metrics metricsmanager.MetricsManager,
	ruleManager rulemanager.RuleManagerClient,
	malwareManager malwaremanager.MalwareManagerClient,
	sbomManager sbommanager.SbomManagerClient,
	ruleBindingPodNotify *chan rulebindingmanager.RuleBindingNotify,
	runtime *containerutilsTypes.RuntimeConfig,
	thirdPartyEnricher containerwatcher.TaskBasedEnricher,
	processTreeManager processtree.ProcessTreeManager,
	clusterName string,
	objectCache objectcache.ObjectCache,
	networkStreamClient networkstream.NetworkStreamClient,
	containerProcessTree containerprocesstree.ContainerProcessTree,
	thirdPartyTracers containerwatcher.ThirdPartyTracers,
) (*ContainerWatcher, error) {

	// Create container collection
	containerCollection := &containercollection.ContainerCollection{}

	// Create tracer collection
	tracerCollection, err := tracercollection.NewTracerCollection(containerCollection)
	if err != nil {
		return nil, fmt.Errorf("creating tracer collection: %w", err)
	}

	// Create ordered event queue (50ms collection interval, increased buffer size)
	orderedEventQueue := NewOrderedEventQueue(cfg.OrderedEventQueue.CollectionDelay, cfg.OrderedEventQueue.Size)

	rulePolicyReporter := rulepolicy.NewRulePolicyReporter(ruleManager, containerProfileManager)

	// Create dedup cache if enabled
	var dedupCache *dedupcache.DedupCache
	if cfg.EventDedup.Enabled {
		dedupCache = dedupcache.NewDedupCache(cfg.EventDedup.SlotsExponent)
	}

	// Create event handler factory
	eventHandlerFactory := NewEventHandlerFactory(
		cfg,
		containerCollection,
		containerProfileManager,
		dnsManagerClient,
		ruleManager,
		malwareManager,
		networkStreamClient,
		metrics,
		thirdPartyTracers.ThirdPartyEventReceivers,
		thirdPartyEnricher,
		rulePolicyReporter,
		dedupCache,
	)

	// Create event enricher
	eventEnricher := NewEventEnricher(processTreeManager)

	// Create worker pool for processing individual events
	workerPool, err := newEventWorkerPool(cfg.WorkerPoolSize, eventHandlerFactory)
	if err != nil {
		return nil, fmt.Errorf("creating worker pool: %w", err)
	}

	ebpfDropCounter, _ := otelsetup.Meter().Int64Counter(
		"node_agent.ebpf.events_dropped.total",
		metric.WithDescription("Total eBPF events dropped due to backpressure, profile drops, or missing container attribution"),
	)

	cw := &ContainerWatcher{
		// Configuration
		cfg:               cfg,
		containerSelector: containercollection.ContainerSelector{},
		clusterName:       clusterName,
		agentStartTime:    time.Now(),

		// Clients
		containerProfileManager: containerProfileManager,
		igK8sClient:             igK8sClient,
		k8sClient:               k8sClient,
		dnsManager:              dnsManagerClient,
		ruleManager:             ruleManager,
		malwareManager:          malwareManager,
		sbomManager:             sbomManager,
		networkStreamClient:     networkStreamClient,
		containerProcessTree:    containerProcessTree,

		// IG Collections
		containerCollection: containerCollection,
		tracerCollection:    tracerCollection,

		// New components
		orderedEventQueue:   orderedEventQueue,
		batchBuf:            make([]EventEntry, 0, cfg.EventBatchSize),
		eventHandlerFactory: eventHandlerFactory,
		processTreeManager:  processTreeManager,
		eventEnricher:       eventEnricher,
		workerPool:          workerPool,
		workerChan:          make(chan *events.EnrichedEvent, cfg.WorkerChannelSize),
		ebpfDropCounter:     ebpfDropCounter,

		// Third party components
		thirdPartyTracersInitializers: thirdPartyTracers.ThirdPartyTracersInitializers,
		dnsAnswers:                    thirdPartyTracers.DNSAnswers,
		thirdPartyEnricher:            thirdPartyEnricher,
		thirdPartyContainerReceivers:  mapset.NewSet[containerwatcher.ContainerReceiver](),

		// Cache and state
		objectCache:          objectCache,
		ruleManagedPods:      mapset.NewSet[string](),
		metrics:              metrics,
		ruleBindingPodNotify: ruleBindingPodNotify,
		runtime:              runtime,
		pool:                 workerpool.NewWithMaxRunningTime(cfg.WorkerPoolSize, 5*time.Second),

		// Lifecycle
		containerEolNotificationChannel: make(chan *containercollection.Container, cfg.ContainerEolNotificationBuffer),
	}

	// The drop-count gauges are telemetry only: a registration failure is
	// logged and the watcher runs without them.
	if reg, err := cw.registerDropCountMetrics(otelsetup.Meter()); err != nil {
		logger.L().Warning("registering the eBPF drop count metrics", helpers.Error(err))
	} else {
		cw.dropCountMetrics = reg
	}
	return cw, nil
}

// CreateIGContainerWatcher creates a new container watcher with the ordered event processing design
// This function maintains compatibility with the v1 API while using the new v2 implementation
func CreateIGContainerWatcher(
	cfg config.Config,
	containerProfileManager containerprofilemanager.ContainerProfileManagerClient,
	k8sClient *k8sinterface.KubernetesApi,
	igK8sClient *containercollection.K8sClient,
	dnsManagerClient dnsmanager.DNSManagerClient,
	metrics metricsmanager.MetricsManager,
	ruleManager rulemanager.RuleManagerClient,
	malwareManager malwaremanager.MalwareManagerClient,
	sbomManager sbommanager.SbomManagerClient,
	ruleBindingPodNotify *chan rulebindingmanager.RuleBindingNotify,
	runtime *containerutilsTypes.RuntimeConfig,
	thirdPartyEnricher containerwatcher.TaskBasedEnricher,
	processTreeManager processtree.ProcessTreeManager,
	clusterName string,
	objectCache objectcache.ObjectCache,
	networkStreamClient networkstream.NetworkStreamClient,
	containerProcessTree containerprocesstree.ContainerProcessTree,
	thirdPartyTracers containerwatcher.ThirdPartyTracers,
) (containerwatcher.ContainerWatcher, error) {

	return CreateContainerWatcher(
		cfg,
		containerProfileManager,
		k8sClient,
		igK8sClient,
		dnsManagerClient,
		metrics,
		ruleManager,
		malwareManager,
		sbomManager,
		ruleBindingPodNotify,
		runtime,
		thirdPartyEnricher,
		processTreeManager,
		clusterName,
		objectCache,
		networkStreamClient,
		containerProcessTree,
		thirdPartyTracers,
	)
}

// Start initializes and starts the container watcher
func (cw *ContainerWatcher) Start(ctx context.Context) error {
	cw.mutex.Lock()
	defer cw.mutex.Unlock()
	// A hook not launched by the time Start returns never runs.
	defer cw.dropCollectionReady()

	if cw.running || cw.fallbackCollectionActive || (cw.containerCollectionInitAttempted && !cw.containerCollectionInitialized) {
		return fmt.Errorf("container watcher cannot start in its current lifecycle state")
	}

	cw.processingDone = nil
	cw.workerPoolDone = nil
	cw.bindingWatchDone = nil
	cw.containerEolHandlerDone = nil
	cw.namespaceFilterDone = nil

	// Derive a cancelable context so Stop() can actually terminate the producer
	// (eventProcessingLoop) and consumer (workerPoolLoop) goroutines, which both
	// select on cw.ctx.Done(). The parent ctx is honored too.
	cw.ctx, cw.cancel = context.WithCancel(ctx)
	cw.collectionCtx, cw.collectionCancel = context.WithCancel(ctx)
	eolCtx, cancelEol := context.WithCancel(ctx)
	cw.containerEolCancel = cancelEol
	startSucceeded := false
	defer func() {
		if !startSucceeded {
			cw.cancel()
			if cw.tracerManagerV2 != nil {
				cw.tracerManagerV2.StopAllTracers()
				cw.tracerManagerV2 = nil
			}
			// Release wakes workerPoolLoop if it is blocked in Invoke because all
			// workers are busy. Join the loop only after unblocking submission.
			cw.releaseWorkerPool()
			if cw.workerPoolDone != nil {
				<-cw.workerPoolDone
			}
			cw.workerPool = nil
			if cw.processingDone != nil {
				<-cw.processingDone
			}
			cw.finishQueueAccounting()
			if cw.gadgetRuntime != nil {
				cw.gadgetRuntime.Close()
				cw.gadgetRuntime = nil
			}
			if cw.socketEnricher != nil {
				cw.socketEnricher.Close()
				cw.socketEnricher = nil
			}
			if cw.containerCollectionInitialized && cw.cfg.EnableFIM && ctx.Err() == nil {
				// Keep discovery and its EOL consumer available to the supported
				// FIM-only fallback. Stop closes them when the agent shuts down.
				cw.fallbackCollectionActive = true
				return
			}
			if cw.collectionCancel != nil {
				cw.collectionCancel()
			}
			if cw.bindingWatchDone != nil {
				<-cw.bindingWatchDone
			}
			if cw.containerEolCancel != nil {
				cw.containerEolCancel()
			}
			if cw.containerEolHandlerDone != nil {
				<-cw.containerEolHandlerDone
			}
			if cw.containerCollectionInitAttempted && !cw.containerCollectionInitialized {
				cw.rollbackFailedContainerCollectionInitialization()
			}
			cw.StopContainerCollection()
		}
	}()

	// The tracker attaches syscall tracepoints, which need tracefs. On a node
	// where it is not mounted yet the host preparation mounts it, so that runs
	// first. Without it no gadget can run either, so a failure ends Start as
	// it did when the collection ran the preparation.
	prepareHost := prepareHostFilesystems
	if cw.prepareHost != nil {
		prepareHost = cw.prepareHost
	}
	if err := prepareHost(); err != nil {
		return fmt.Errorf("%w: %w", containerwatcher.ErrContainerCollection, err)
	}

	// The tracker is process-wide and every gadget reads it when it starts, so
	// it starts before the first gadget. The agent builds its own gadget
	// managers, so it starts the tracker itself. A tracker that cannot start
	// must not stop the agent: the gadgets then filter as without the option.
	// Stop does nothing for a watcher that never ran, so a Start that fails
	// gives the reference back itself.
	cw.startNestedTracker(ctx)
	defer func() {
		if !startSucceeded {
			cw.stopNestedTracker()
		}
	}()

	cw.containerEolHandlerDone = make(chan struct{})
	eolDone := cw.containerEolHandlerDone
	unregisterContainer := cw.unregisterContainer
	if cw.unregisterContainerFn != nil {
		unregisterContainer = cw.unregisterContainerFn
	}
	go func() {
		defer close(eolDone)
		// Read from the container EOL notification channel and call unregisterContainer
		for {
			select {
			case container := <-cw.containerEolNotificationChannel:
				if container != nil {
					logger.L().Debug("Container EOL notification received", helpers.String("containerID", container.Runtime.ContainerID))
					unregisterContainer(container)
				}
			case <-eolCtx.Done():
				logger.L().Ctx(eolCtx).Info("Stopping container EOL notification handler")
				return
			}
		}
	}()

	cw.containerProfileManager.RegisterForContainerEndOfLife(cw.containerEolNotificationChannel)

	// Start container collection (similar to v1 startContainerCollection)
	startCollection, startTracing := cw.StartContainerCollection, cw.startTracingPipeline
	if cw.startCollection != nil {
		startCollection = cw.startCollection
	}
	if cw.startTracing != nil {
		startTracing = cw.startTracing
	}
	var containerCollectionErr error
	logger.L().TimedWrapper("StartContainerCollection", 5*time.Second, func() {
		if err := startCollection(cw.collectionCtx); err != nil {
			containerCollectionErr = err
			logger.L().Error("error starting container collection", helpers.Error(err))
		}
	})
	if containerCollectionErr != nil {
		return fmt.Errorf("%w: %w", containerwatcher.ErrContainerCollection, containerCollectionErr)
	}

	// The collection now holds the running containers, enriched. The hook runs
	// alongside the procfs scan. No eBPF tracer starts, and Start does not
	// return, until it has returned or collectionReadyMaxDelay has passed since
	// its launch; past that both go on and the hook keeps running (its caller
	// waits on the OnCollectionReady channel).
	var collectionReadyDeadline time.Time
	if cw.collectionReadyMaxDelay > 0 {
		collectionReadyDeadline = time.Now().Add(cw.collectionReadyMaxDelay)
	}
	collectionReadyDone := cw.runCollectionReady(cw.ctx)
	defer awaitCollectionReady(collectionReadyDone, collectionReadyDeadline)

	if err := startTracing(ctx, collectionReadyDone, collectionReadyDeadline); err != nil {
		return err
	}

	cw.running = true
	startSucceeded = true
	if cw.cfg.NamespaceFilterFile != "" {
		cw.namespaceFilterDone = make(chan struct{})
		go func() {
			defer close(cw.namespaceFilterDone)
			ticker := time.NewTicker(namespaceFilterPollInterval)
			defer ticker.Stop()
			cw.watchNamespaceFilter(cw.ctx, ticker.C)
		}()
	}
	logger.L().Info("ContainerWatcher started successfully")
	return nil
}

// startNestedTracker takes a reference on the process-wide tracker of nested
// containers when the option is on. Callers hold cw.mutex.
func (cw *ContainerWatcher) startNestedTracker(ctx context.Context) {
	if !cw.cfg.NestedContainersEnabled || cw.nestedStarted {
		return
	}
	start := nestedcontainers.Start
	if cw.startNested != nil {
		start = cw.startNested
	}
	if err := start(); err != nil {
		logger.L().Ctx(ctx).Warning("nested containers: the tracker did not start, events of nested containers are not kept", helpers.Error(err))
		return
	}
	cw.nestedStarted = true
}

// stopNestedTracker gives back the reference startNestedTracker took, if any.
// Callers hold cw.mutex.
func (cw *ContainerWatcher) stopNestedTracker() {
	if !cw.nestedStarted {
		return
	}
	stop := nestedcontainers.Stop
	if cw.stopNested != nil {
		stop = cw.stopNested
	}
	stop()
	cw.nestedStarted = false
}

func newEventWorkerPool(size int, eventHandlerFactory *EventHandlerFactory) (*ants.PoolWithFunc, error) {
	return ants.NewPoolWithFunc(size, func(i any) {
		enrichedEvent := i.(*events.EnrichedEvent)
		eventHandlerFactory.ProcessEvent(enrichedEvent)
		enrichedEvent.Event.Release() // at this time we should not need the event anymore
	})
}

// startTracingPipeline starts the event processing and the tracers; the eBPF
// tracers wait for collectionReady until deadline (see OnCollectionReady).
func (cw *ContainerWatcher) startTracingPipeline(ctx context.Context, collectionReady <-chan struct{}, deadline time.Time) error {
	// Start ordered event queue BEFORE tracers

	if cw.workerPool == nil && cw.eventHandlerFactory != nil && cw.cfg.WorkerPoolSize > 0 {
		workerPool, err := newEventWorkerPool(cw.cfg.WorkerPoolSize, cw.eventHandlerFactory)
		if err != nil {
			return fmt.Errorf("creating worker pool: %w", err)
		}
		cw.workerPool = workerPool
	}

	// Start event processing loop
	cw.processingDone = make(chan struct{})
	go cw.eventProcessingLoop(cw.processingDone)

	// Start worker pool goroutine
	workerPoolDone := make(chan struct{})
	cw.workerPoolDone = workerPoolDone
	go func() {
		defer close(workerPoolDone)
		cw.workerPoolLoop()
	}()

	cw.gadgetRuntime = local.New()
	if err := cw.gadgetRuntime.Init(nil); err != nil {
		return fmt.Errorf("initializing gadget runtime: %w", err)
	}

	// Create tracer factory
	tracerFactory := tracers.NewTracerFactory(
		cw.containerCollection,
		cw.tracerCollection,
		cw.containerSelector,
		cw.orderedEventQueue,
		cw.socketEnricher,
		cw.containerProfileManager,
		cw.ruleManager,
		cw.thirdPartyTracersInitializers,
		cw.thirdPartyEnricher,
		cw.cfg,
		cw.processTreeManager,
		cw.gadgetRuntime,
	)
	tracerFactory.DNSAnswers = cw.dnsAnswers

	// Initialize tracer manager
	tracerManagerV2 := NewTracerManager(cw.cfg, tracerFactory)
	tracerManagerV2.beforeEBPFTracers = collectionReady
	tracerManagerV2.beforeEBPFTracersDeadline = deadline
	if err := tracerManagerV2.StartAllTracers(ctx); err != nil {
		return fmt.Errorf("starting tracer manager: %w", err)
	}
	cw.tracerManagerV2 = tracerManagerV2
	return nil
}

// Stop gracefully stops the container watcher
func (cw *ContainerWatcher) Stop() {
	cw.mutex.Lock()
	defer cw.mutex.Unlock()

	if !cw.running && !cw.fallbackCollectionActive {
		return
	}

	logger.L().Info("Stopping ContainerWatcher...")

	// Cancel the loops first. A consumer already blocked in Pool.Invoke needs
	// ReleaseTimeout below to wake it before we join workerPoolLoop.
	if cw.cancel != nil {
		cw.cancel()
	}
	if cw.collectionCancel != nil {
		cw.collectionCancel()
	}
	if cw.tracerManagerV2 != nil {
		cw.tracerManagerV2.StopAllTracers()
		cw.tracerManagerV2 = nil
	}
	if cw.workerPool != nil {
		cw.releaseWorkerPool()
	}
	if cw.containerEolHandlerDone != nil {
		if cw.containerEolCancel != nil {
			cw.containerEolCancel()
		}
		<-cw.containerEolHandlerDone
	}
	if cw.bindingWatchDone != nil {
		<-cw.bindingWatchDone
	}
	if cw.workerPoolDone != nil {
		<-cw.workerPoolDone
	}
	cw.workerPool = nil

	// Finish reload/reconciliation before closing the container collection.
	if cw.namespaceFilterDone != nil {
		<-cw.namespaceFilterDone
	}
	if cw.processingDone != nil {
		<-cw.processingDone
	}

	// Stop the collection only after tracers and their dispatch loops have stopped.
	cw.StopContainerCollection()

	// The processing loop has been cancelled and the tracers were asked to stop: apply
	// whatever drops are pending. Tracer.Stop only cancels the gadget context and does not
	// wait for in-flight callbacks, so a drop recorded after this drain is not accounted.
	cw.finishQueueAccounting()

	if cw.gadgetRuntime != nil {
		cw.gadgetRuntime.Close()
	}

	cw.stopNestedTracker()

	// workerChan is intentionally not closed: the consumer (workerPoolLoop) and
	// producer (eventProcessingLoop -> enrichAndProcess) already exit on
	// cw.ctx.Done() (cancelled above), so closing is unnecessary — and unsafe,
	// since a send racing the close panics with "send on closed channel". The
	// channel is garbage collected with the ContainerWatcher.

	// Close socket enricher
	if cw.socketEnricher != nil {
		cw.socketEnricher.Close()
	}

	if cw.dropCountMetrics != nil {
		if err := cw.dropCountMetrics.Unregister(); err != nil {
			logger.L().Warning("unregistering the eBPF drop count metrics", helpers.Error(err))
		}
		cw.dropCountMetrics = nil
	}

	cw.running = false
	cw.fallbackCollectionActive = false
	logger.L().Info("ContainerWatcher stopped successfully")
}

func (cw *ContainerWatcher) releaseWorkerPool() {
	if cw.workerPool == nil {
		return
	}
	if err := cw.workerPool.ReleaseTimeout(workerPoolShutdownTimeout); err != nil && err != ants.ErrPoolClosed {
		logger.L().Warning("worker pool did not shut down cleanly",
			helpers.String("timeout", workerPoolShutdownTimeout.String()), helpers.Error(err))
	}
}

// Ready returns true if the container watcher is ready to process events
func (cw *ContainerWatcher) Ready() bool {
	cw.mutex.RLock()
	defer cw.mutex.RUnlock()
	return cw.running
}

// GetContainerCollection returns the container collection
func (cw *ContainerWatcher) GetContainerCollection() *containercollection.ContainerCollection {
	return cw.containerCollection
}

// GetTracerCollection returns the tracer collection
func (cw *ContainerWatcher) GetTracerCollection() *tracercollection.TracerCollection {
	return cw.tracerCollection
}

// OnCollectionReady registers fn, which Start runs once, in its own goroutine,
// after the container collection is initialized (the already-running
// containers enumerated and enriched, the tracer collection attached) and
// before any eBPF tracer starts. The returned channel is closed when fn has
// returned, or when Start ends without running it (the collection failed, or
// Start's context was done first). Neither Start nor the eBPF tracers wait for
// fn longer than maxTracerDelay from its launch (0: no bound): past it the
// tracers start and Start returns (releasing the lock Ready needs) while fn
// keeps running, so a caller reads fn's results only after the channel closed.
// Call it once, before Start.
func (cw *ContainerWatcher) OnCollectionReady(fn func(), maxTracerDelay time.Duration) <-chan struct{} {
	cw.collectionReady = fn
	cw.collectionReadyDone = make(chan struct{})
	cw.collectionReadyMaxDelay = maxTracerDelay
	return cw.collectionReadyDone
}

// runCollectionReady launches the pending OnCollectionReady hook in its own
// goroutine and returns its done channel, closed once the hook has returned (at
// once if there is no hook or ctx is done). The hook is consumed: a later call
// does not rerun it.
func (cw *ContainerWatcher) runCollectionReady(ctx context.Context) <-chan struct{} {
	hook, done := cw.collectionReady, cw.collectionReadyDone
	cw.collectionReady, cw.collectionReadyDone = nil, nil
	if done == nil {
		done = make(chan struct{})
	}
	if hook == nil || ctx.Err() != nil {
		close(done)
		return done
	}
	go func() {
		defer close(done)
		hook()
	}()
	return done
}

// dropCollectionReady closes the done channel of a hook Start never launched
// (it failed before the collection was ready), so no caller waits for it.
func (cw *ContainerWatcher) dropCollectionReady() {
	if cw.collectionReadyDone != nil {
		close(cw.collectionReadyDone)
	}
	cw.collectionReady, cw.collectionReadyDone = nil, nil
}

// awaitCollectionReady waits until done is closed or deadline passes (a zero
// deadline: no bound). It reports whether done was closed.
func awaitCollectionReady(done <-chan struct{}, deadline time.Time) bool {
	if deadline.IsZero() {
		<-done
		return true
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

// GetSocketEnricher returns the socket enricher
func (cw *ContainerWatcher) GetSocketEnricher() *socketenricher.SocketEnricher {
	return cw.socketEnricher
}

// GetContainerSelector returns the container selector
func (cw *ContainerWatcher) GetContainerSelector() *containercollection.ContainerSelector {
	return &cw.containerSelector
}

func (cw *ContainerWatcher) RegisterContainerReceiver(receiver containerwatcher.ContainerReceiver) {
	cw.thirdPartyContainerReceivers.Add(receiver)
}

// UnregisterContainerReceiver unregisters a container receiver
func (cw *ContainerWatcher) UnregisterContainerReceiver(receiver containerwatcher.ContainerReceiver) {
	cw.thirdPartyContainerReceivers.Remove(receiver)
}

// finishQueueAccounting performs the final drop accounting at shutdown. It must be
// called after cw.ctx is cancelled and the tracers (the only producers of queue
// drops) have been asked to stop; their in-flight callbacks are not awaited, so drops
// recorded after the final drain are not accounted. It waits for eventProcessingLoop to exit, which also makes
// this goroutine the sole user of droppedBuf, then drains once more. Drops
// already accounted by the loop were removed from the queue by DrainDropped, so
// nothing is counted twice.
func (cw *ContainerWatcher) finishQueueAccounting() {
	if cw.processingDone != nil {
		<-cw.processingDone
	}
	cw.accountQueueDrops()
}

func (cw *ContainerWatcher) eventProcessingLoop(done chan<- struct{}) {
	defer close(done)
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-cw.ctx.Done():
			return
		case <-ticker.C:
			cw.processQueueBatch()
		case <-cw.orderedEventQueue.GetFullQueueAlertChannel():
			logger.L().Warning("ContainerWatcher - Processing events due to full queue alert")
			cw.processQueueBatch()
		}
	}
}

func (cw *ContainerWatcher) workerPoolLoop() {
	for {
		select {
		case <-cw.ctx.Done():
			return
		case enrichedEvent := <-cw.workerChan:
			cw.workerPool.Invoke(enrichedEvent)
		}
	}
}

// EbpfEventsDroppedAsOf returns the node-wide number of eBPF events lost since
// the agent process started, and the time up to which that number is complete.
//
// The number adds up: samples the kernel ring or perf buffer lost (reported by
// inspektor-gadget through ReportLostData into datasource.LostDataTotal),
// ordered-queue overflow, worker-channel overflow and lost samples carried on
// events (profile_drop). The last three are counted when the loss reaches
// node-agent: profile_drop samples when the tracer hands the event to the
// ordered queue, before it waits there or is dropped or filtered. asOf does not
// cover profile_drop: an event that carries a loss from before asOf can still
// be unread or on its way to the queue. Today no event carries one (the pinned
// inspektor-gadget fork returns 0 from every Data.LostSampleCount, see
// TestDatasourceEventCarriesNoLostSamples), so profile_drop is always 0; a
// source that sets it must hold datasource.LostDataCheckedAt, as perf buffer
// tracers do.
//
// Ring buffer loss is counted when inspektor-gadget polls its lost sample map,
// about once a second. asOf is the earlier of the time taken at the start of
// the call and datasource.LostDataCheckedAt(), both read before the counters,
// so every loss before asOf is in the number. Perf buffer loss is only known
// when its reader reaches it, so while a perf buffer tracer runs, or after one
// ran, asOf is the zero time: no moment is covered. A stopped ring buffer
// tracer holds asOf at or before its last poll until its gadget instance is
// closed and a last poll after the detach of its programs succeeds; if that
// poll fails, for the rest of the process.
//
// It counts every container on the node or none, is never reset, and does not
// include events dropped only for missing container attribution. Read-only.
func (cw *ContainerWatcher) EbpfEventsDroppedAsOf() (uint64, time.Time) {
	asOf := time.Now()
	if checked := datasource.LostDataCheckedAt(); checked.Before(asOf) {
		asOf = checked
	}
	n := datasource.LostDataTotal() + cw.ebpfDropped.Load()
	if cw.orderedEventQueue != nil {
		n += cw.orderedEventQueue.DroppedTotal() + cw.orderedEventQueue.CarriedLostTotal()
	}
	return n, asOf
}

// accountQueueDrops applies the drops recorded by the ordered queue's
// producer-side overflow path: it updates the dropped-events metric and marks
// each affected container's profile as partial.
func (cw *ContainerWatcher) accountQueueDrops() {
	if cw.orderedEventQueue == nil {
		return
	}
	cw.droppedBuf = cw.orderedEventQueue.DrainDropped(cw.droppedBuf)
	if len(cw.droppedBuf) == 0 {
		return
	}
	reported := make(map[string]struct{}, len(cw.droppedBuf))
	for _, d := range cw.droppedBuf {
		cw.ebpfDropCounter.Add(context.Background(),
			d.Count,
			metric.WithAttributes(
				attribute.String("event_type", string(d.EventType)),
				attribute.String("reason", "ordered_queue_full"),
			),
		)
		if d.ContainerID == "" {
			continue
		}
		if _, done := reported[d.ContainerID]; !done {
			reported[d.ContainerID] = struct{}{}
			cw.containerProfileManager.ReportDroppedEvent(d.ContainerID)
		}
	}
	clear(cw.droppedBuf)
}

func (cw *ContainerWatcher) processQueueBatch() {
	cw.accountQueueDrops()
	batchSize := cw.cfg.EventBatchSize
	cw.batchBuf = cw.orderedEventQueue.PopBatch(batchSize, cw.batchBuf)
	for i := range cw.batchBuf {
		cw.enrichAndProcess(cw.batchBuf[i])
		cw.batchBuf[i] = EventEntry{}
	}
}

func (cw *ContainerWatcher) enrichAndProcess(entry EventEntry) {
	enrichedEvent := cw.eventEnricher.EnrichEvents(entry)
	enrichedEvent.DedupBucket = uint16(time.Now().UnixNano() / (64 * 1_000_000))

	select {
	case cw.workerChan <- enrichedEvent:
	default:
		if cw.cfg.BlockEvents {
			logger.L().Ctx(context.Background()).Warning("ContainerWatcher - Worker channel full, blocking until space available",
				helpers.String("eventType", string(entry.EventType)),
				helpers.String("containerID", entry.ContainerID))
			// ctx-aware so a full channel does not block forever once the
			// consumer has exited on shutdown (cw.ctx cancelled).
			select {
			case cw.workerChan <- enrichedEvent:
			case <-cw.ctx.Done():
				enrichedEvent.Event.Release()
			}
		} else {
			logger.L().Ctx(context.Background()).Warning("ContainerWatcher - Worker channel full, dropping event",
				helpers.String("eventType", string(entry.EventType)),
				helpers.String("containerID", entry.ContainerID))
			cw.ebpfDropped.Add(1)
			cw.ebpfDropCounter.Add(context.Background(),
				1,
				metric.WithAttributes(
					attribute.String("event_type", string(entry.EventType)),
					attribute.String("reason", "worker_channel_full"),
				),
			)
			cw.containerProfileManager.ReportDroppedEvent(entry.ContainerID)
			enrichedEvent.Event.Release()
		}
	}
}
