package containerwatcher

import (
	"context"
	"sync/atomic"
	"time"

	mapset "github.com/deckarep/golang-set/v2"
	"github.com/goradd/maps"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/containerprofilemanager"
	"github.com/kubescape/node-agent/pkg/containerwatcher"
	"github.com/kubescape/node-agent/pkg/dedupcache"
	"github.com/kubescape/node-agent/pkg/dnsmanager"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/eventreporters/rulepolicy"
	"github.com/kubescape/node-agent/pkg/malwaremanager"
	"github.com/kubescape/node-agent/pkg/metricsmanager"
	"github.com/kubescape/node-agent/pkg/networkstream"
	"github.com/kubescape/node-agent/pkg/otelsetup"
	"github.com/kubescape/node-agent/pkg/rulemanager"
	"github.com/kubescape/node-agent/pkg/utils"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Manager represents a component that can receive events
type Manager any

// ManagerAdapter adapts different manager interfaces to the common Manager interface
type ManagerAdapter struct {
	reportEventFunc func(eventType utils.EventType, event utils.K8sEvent)
}

// NewManagerAdapter creates a new manager adapter
func NewManagerAdapter(reportEventFunc func(eventType utils.EventType, event utils.K8sEvent)) *ManagerAdapter {
	return &ManagerAdapter{
		reportEventFunc: reportEventFunc,
	}
}

// ReportEvent implements the Manager interface
func (ma *ManagerAdapter) ReportEvent(eventType utils.EventType, event utils.K8sEvent) {
	ma.reportEventFunc(eventType, event)
}

// TTL constants for dedup windows in 64ms buckets.
const (
	dedupTTLOpen         uint16 = 156 // 10s
	dedupTTLNetwork      uint16 = 78  // 5s
	dedupTTLCapabilities uint16 = 156 // 10s
	dedupTTLHTTP         uint16 = 31  // 2s
	dedupTTLSSH          uint16 = 156 // 10s
	dedupTTLSymlink      uint16 = 156 // 10s
	dedupTTLHardlink     uint16 = 156 // 10s
	dedupTTLPtrace       uint16 = 156 // 10s
	dedupTTLSyscall      uint16 = 78  // 5s
	// dedupTTLDNS applies to rule-only DNS events (forwarded queries and error
	// responses) only. 5s covers resolver retransmits (musl ~1s, glibc 5s
	// timeout plus retry) and parallel A/AAAA retries; exfil chunks carry
	// unique names, so nothing of interest collapses.
	dedupTTLDNS uint16 = 78 // 5s
)

// EventHandlerFactory manages the mapping of event types to their managers
type EventHandlerFactory struct {
	handlers map[utils.EventType][]Manager
	// ruleOnlyHandlers is the handler list for events marked RuleOnlyEvent
	// (forwarded DNS queries). An event type with no entry here delivers a
	// rule-only event to nobody.
	ruleOnlyHandlers         map[utils.EventType][]Manager
	thirdPartyEventReceivers *maps.SafeMap[utils.EventType, mapset.Set[containerwatcher.GenericEventReceiver]]
	thirdPartyEnricher       containerwatcher.TaskBasedEnricher
	cfg                      config.Config
	containerCollection      *containercollection.ContainerCollection
	containerCache           *maps.SafeMap[string, *containercollection.Container] // Cache for container lookups
	containerProfileManager  containerprofilemanager.ContainerProfileManagerClient
	dedupCache               *dedupcache.DedupCache
	metrics                  metricsmanager.MetricsManager
	dedupSkipSet             map[Manager]struct{} // Managers to skip when event is duplicate
	ebpfDropCounter          metric.Int64Counter
	// ebpfDropped counts the samples lost before profile_drop events (see lostSamples).
	ebpfDropped atomic.Uint64
	listeners   *listenerCache
	// removalGracePeriod overrides removedContainerGracePeriod when > 0.
	// Settable in tests; production uses the default.
	removalGracePeriod time.Duration
}

// NewEventHandlerFactory creates a new event handler factory
func NewEventHandlerFactory(
	cfg config.Config,
	containerCollection *containercollection.ContainerCollection,
	containerProfileManager containerprofilemanager.ContainerProfileManagerClient,
	dnsManager dnsmanager.DNSManagerClient,
	ruleManager rulemanager.RuleManagerClient,
	malwareManager malwaremanager.MalwareManagerClient,
	networkStreamClient networkstream.NetworkStreamClient,
	metrics metricsmanager.MetricsManager,
	thirdPartyEventReceivers *maps.SafeMap[utils.EventType, mapset.Set[containerwatcher.GenericEventReceiver]],
	thirdPartyEnricher containerwatcher.TaskBasedEnricher,
	rulePolicyReporter *rulepolicy.RulePolicyReporter,
	dedupCache *dedupcache.DedupCache,
) *EventHandlerFactory {
	ebpfDropCounter, _ := otelsetup.Meter().Int64Counter(
		"node_agent.ebpf.events_dropped.total",
		metric.WithDescription("Total eBPF events dropped due to backpressure, profile drops, or missing container attribution"),
	)

	factory := &EventHandlerFactory{
		handlers:                 make(map[utils.EventType][]Manager),
		ruleOnlyHandlers:         make(map[utils.EventType][]Manager),
		thirdPartyEventReceivers: thirdPartyEventReceivers,
		thirdPartyEnricher:       thirdPartyEnricher,
		cfg:                      cfg,
		containerCollection:      containerCollection,
		containerCache:           &maps.SafeMap[string, *containercollection.Container]{},
		containerProfileManager:  containerProfileManager,
		dedupCache:               dedupCache,
		listeners:                newListenerCache(),
		metrics:                  metrics,
		dedupSkipSet:             make(map[Manager]struct{}),
		ebpfDropCounter:          ebpfDropCounter,
	}

	// Create adapters for managers that don't implement the Manager interface directly
	containerProfileAdapter := NewManagerAdapter(func(eventType utils.EventType, event utils.K8sEvent) {
		// ContainerProfileManager has specific methods for different event types
		switch eventType {
		case utils.CapabilitiesEventType:
			if capEvent, ok := event.(utils.CapabilitiesEvent); ok {
				containerProfileManager.ReportCapability(capEvent.GetContainerID(), capEvent.GetCapability())
			}
		case utils.ExecveEventType:
			if execEvent, ok := event.(utils.ExecEvent); ok {
				containerProfileManager.ReportFileExec(execEvent.GetContainerID(), execEvent)
			}
		case utils.ProcfsEventType:
			// A process the agent found already running. Its exec happened
			// before the tracer attached and cannot be replayed, but the
			// process is still there and procfs carries what it ran
			// (entlein/node-agent#22).
			// Skip events where container attribution is ambiguous (such as
			// network-namespace fallbacks in multi-container pods) to avoid
			// poisoning container profiles with another container's processes.
			if pe, ok := event.(*events.ProcfsEvent); ok {
				if pe.AmbiguousContainer {
					return
				}
				containerProfileManager.ReportProcfsExec(pe.ContainerID, pe.Path, pe.Argv)
			}
		case utils.OpenEventType:
			if openEvent, ok := event.(utils.OpenEvent); ok {
				containerProfileManager.ReportFileOpen(openEvent.GetContainerID(), openEvent)
			}
		case utils.HTTPEventType:
			if httpEvent, ok := event.(utils.HttpEvent); ok {
				containerProfileManager.ReportHTTPEvent(httpEvent.GetContainerID(), httpEvent)
			}
		case utils.SymlinkEventType:
			if symlinkEvent, ok := event.(utils.LinkEvent); ok {
				containerProfileManager.ReportSymlinkEvent(symlinkEvent.GetContainerID(), symlinkEvent)
			}
		case utils.HardlinkEventType:
			if hardlinkEvent, ok := event.(utils.LinkEvent); ok {
				containerProfileManager.ReportHardlinkEvent(hardlinkEvent.GetContainerID(), hardlinkEvent)
			}
		case utils.NetworkEventType:
			if networkEvent, ok := event.(utils.NetworkEvent); ok {
				containerProfileManager.ReportNetworkEvent(networkEvent.GetContainerID(), networkEvent)
			}
		// SyscallEventType is intentionally absent: SyscallTracer reports syscalls to
		// ContainerProfileManager directly, as a batch, bypassing this generic per-event
		// pipeline entirely (see ContainerProfileManagerClient.ReportSyscalls,
		// kubescape/node-agent#922). RuleManager and metrics still receive individual
		// SyscallEventType events through the handlers table below for rule matching.
		default:
			// For event types that don't have specific handling, we might need to add them
			// or handle them generically
		}
	})

	rulePolicyAdapter := NewManagerAdapter(func(eventType utils.EventType, event utils.K8sEvent) {
		switch eventType {
		// Won't work for 3rd party tracers, we need to extract comm and containerID from the event by interface
		case utils.ExecveEventType:
			if execEvent, ok := event.(utils.ExecEvent); ok {
				rulePolicyReporter.ReportEvent(eventType, event, execEvent.GetContainerID(), execEvent.GetComm())
			}
		case utils.SymlinkEventType:
			if symlinkEvent, ok := event.(utils.LinkEvent); ok {
				rulePolicyReporter.ReportEvent(eventType, event, symlinkEvent.GetContainerID(), symlinkEvent.GetComm())
			}
		case utils.HardlinkEventType:
			if hardlinkEvent, ok := event.(utils.LinkEvent); ok {
				rulePolicyReporter.ReportEvent(eventType, event, hardlinkEvent.GetContainerID(), hardlinkEvent.GetComm())
			}
		case utils.IoUringEventType:
			if iouringEvent, ok := event.(utils.IOUring); ok {
				rulePolicyReporter.ReportEvent(eventType, event, iouringEvent.GetContainerID(), iouringEvent.GetComm())
			}
		}
	})

	dnsAdapter := NewManagerAdapter(func(eventType utils.EventType, event utils.K8sEvent) {
		// DNS manager has specific methods for different event types
		// This would need to be implemented based on the specific event types
		switch eventType {
		case utils.DnsEventType:
			if dnsEvent, ok := event.(utils.DNSEvent); ok {
				dnsManager.ReportEvent(dnsEvent)
			}
		}
	})

	metricsAdapter := NewManagerAdapter(func(eventType utils.EventType, event utils.K8sEvent) {
		metrics.ReportEvent(eventType)
	})

	// Register managers for each event type
	factory.registerHandlers(
		containerProfileAdapter,
		dnsAdapter,
		ruleManager,
		malwareManager,
		networkStreamClient,
		metricsAdapter,
		rulePolicyAdapter,
	)

	// Populate dedupSkipSet: managers that skip processing when event is duplicate.
	// RuleManager checks enrichedEvent.Duplicate internally.
	factory.dedupSkipSet[containerProfileAdapter] = struct{}{}
	factory.dedupSkipSet[malwareManager] = struct{}{}

	return factory
}

// computeEventDedupKey computes a dedup key and TTL for the given event.
// Returns shouldDedup=false for event types that must not be deduplicated.
func computeEventDedupKey(enrichedEvent *events.EnrichedEvent) (key uint64, ttl uint16, shouldDedup bool) {
	event := enrichedEvent.Event
	mntns := enrichedEvent.MountNamespaceID
	if mntns == 0 {
		if ee, ok := event.(utils.EnrichEvent); ok {
			mntns = ee.GetMountNsID()
		}
	}

	switch event.GetEventType() {
	case utils.OpenEventType:
		if e, ok := event.(utils.OpenEvent); ok {
			pid := uint32(0)
			if ee, ok := event.(utils.EnrichEvent); ok {
				pid = ee.GetPID()
			}
			return dedupcache.ComputeOpenKey(mntns, pid, e.GetPath(), e.GetFlagsRaw()), dedupTTLOpen, true
		}
	case utils.NetworkEventType:
		if e, ok := event.(utils.NetworkEvent); ok {
			pid := uint32(0)
			if ee, ok := event.(utils.EnrichEvent); ok {
				pid = ee.GetPID()
			}
			dst := e.GetDstEndpoint()
			return dedupcache.ComputeNetworkKey(mntns, pid, dst.Addr, e.GetDstPort(), e.GetProto()), dedupTTLNetwork, true
		}
	// Answered DNS responses are not deduplicated: the system resolver cache
	// already limits DNS traffic at the network layer, so events reaching the
	// eBPF tracer are almost always unique, and marking one Duplicate would
	// hide it from the existing "dns" rules. Forwarded queries and error
	// responses (rule-only) are deduplicated, since resolver retransmits and
	// parallel A/AAAA retries repeat them within seconds.
	case utils.DnsEventType:
		if e, ok := event.(utils.DNSEvent); ok && utils.IsRuleOnlyEvent(event) {
			return dedupcache.ComputeDNSKey(mntns, e.GetPID(), e.GetDNSName(), string(e.GetQr()), e.GetQtype(), e.GetRcode()), dedupTTLDNS, true
		}
	case utils.CapabilitiesEventType:
		if e, ok := event.(utils.CapabilitiesEvent); ok {
			pid := uint32(0)
			if ee, ok := event.(utils.EnrichEvent); ok {
				pid = ee.GetPID()
			}
			return dedupcache.ComputeCapabilitiesKey(mntns, pid, e.GetCapability(), e.GetSyscall()), dedupTTLCapabilities, true
		}
	case utils.HTTPEventType:
		if e, ok := event.(utils.HttpEvent); ok {
			pid := uint32(0)
			if ee, ok := event.(utils.EnrichEvent); ok {
				pid = ee.GetPID()
			}
			req := e.GetRequest()
			if req == nil || req.URL == nil {
				return 0, 0, false
			}
			return dedupcache.ComputeHTTPKey(mntns, pid, string(e.GetDirection()), req.Method, req.Host, req.URL.Path, req.URL.RawQuery), dedupTTLHTTP, true
		}
	case utils.SSHEventType:
		if e, ok := event.(utils.SshEvent); ok {
			return dedupcache.ComputeSSHKey(mntns, e.GetDstIP(), e.GetDstPort()), dedupTTLSSH, true
		}
	case utils.SymlinkEventType:
		if e, ok := event.(utils.LinkEvent); ok {
			pid := uint32(0)
			if ee, ok := event.(utils.EnrichEvent); ok {
				pid = ee.GetPID()
			}
			return dedupcache.ComputeSymlinkKey(mntns, pid, e.GetOldPath(), e.GetNewPath()), dedupTTLSymlink, true
		}
	case utils.HardlinkEventType:
		if e, ok := event.(utils.LinkEvent); ok {
			pid := uint32(0)
			if ee, ok := event.(utils.EnrichEvent); ok {
				pid = ee.GetPID()
			}
			return dedupcache.ComputeHardlinkKey(mntns, pid, e.GetOldPath(), e.GetNewPath()), dedupTTLHardlink, true
		}
	case utils.PtraceEventType:
		if e, ok := event.(utils.PtraceEvent); ok {
			pid := uint32(0)
			if ee, ok := event.(utils.EnrichEvent); ok {
				pid = ee.GetPID()
			}
			return dedupcache.ComputePtraceKey(mntns, pid, e.GetExePath()), dedupTTLPtrace, true
		}
	case utils.SyscallEventType:
		if e, ok := event.(utils.SyscallEvent); ok {
			pid := uint32(0)
			if ee, ok := event.(utils.EnrichEvent); ok {
				pid = ee.GetPID()
			}
			return dedupcache.ComputeSyscallKey(mntns, pid, e.GetSyscall()), dedupTTLSyscall, true
		}
	}
	// exec, exit, fork, randomx, kmod, bpf, unshare, iouring — no dedup
	return 0, 0, false
}

// EbpfEventsDropped returns the lost samples carried on profile_drop events
// since the factory was created (see lostSamples).
func (ehf *EventHandlerFactory) EbpfEventsDropped() uint64 {
	return ehf.ebpfDropped.Load()
}

// lostSampleCounter is implemented by events that carry the number of samples
// lost before them, such as utils.DatasourceEvent.
type lostSampleCounter interface {
	LostSampleCount() uint64
}

// lostSamples returns the number of samples ev reports as lost: its
// LostSampleCount when it has one, else 1, because HasDroppedEvents only says
// that at least one sample was lost.
func lostSamples(ev utils.K8sEvent) uint64 {
	if c, ok := ev.(lostSampleCounter); ok {
		if n := c.LostSampleCount(); n > 0 {
			return n
		}
	}
	return 1
}

// ProcessEvent processes an event through all registered handlers
func (ehf *EventHandlerFactory) ProcessEvent(enrichedEvent *events.EnrichedEvent) {
	if enrichedEvent.ContainerID == "" {
		ehf.reportAttributionDrop(enrichedEvent, "missing_container_id")
		return
	}

	// Get container information to check if it should be ignored
	container, err := ehf.getContainerInfo(enrichedEvent.ContainerID)
	if err != nil || container == nil {
		ehf.reportAttributionDrop(enrichedEvent, "container_not_found")
		return
	}

	// The host pseudo-container has no real Kubernetes namespace/pod (see
	// GetHostAsContainer), so generic ignore-list rules (an empty namespace
	// colliding with cfg.NamespaceName, an IncludeNamespaces allow-list that
	// doesn't list "", etc.) must never apply to it. Without this exemption,
	// every runtime event (exec/open/syscall/network) for host would be
	// silently dropped here under a realistic production config -- even
	// though the container-add lifecycle callback (containercallback.go) is
	// separately exempted, this is a different gate on the ongoing event
	// stream, not just registration.
	if !utils.IsHostContainer(container) && ehf.cfg.IgnoreContainer(container.K8s.Namespace, container.K8s.PodName, container.K8s.PodLabels) {
		return
	}

	// Always report dropped events regardless of dedup status or unsolicited ingress filtering
	if enrichedEvent.Event.HasDroppedEvents() {
		ehf.containerProfileManager.ReportDroppedEvent(enrichedEvent.Event.GetContainerID())
		ehf.ebpfDropped.Add(lostSamples(enrichedEvent.Event))
		ehf.ebpfDropCounter.Add(context.Background(),
			1,
			metric.WithAttributes(
				attribute.String("event_type", string(enrichedEvent.Event.GetEventType())),
				attribute.String("reason", "profile_drop"),
			),
		)
	}

	if ehf.unsolicitedIngress(enrichedEvent, container) {
		return
	}

	// Dedup check: compute key and check cache before dispatching to handlers
	if ehf.dedupCache != nil {
		key, ttl, shouldDedup := computeEventDedupKey(enrichedEvent)
		if shouldDedup {
			duplicate := ehf.dedupCache.CheckAndSet(key, ttl, enrichedEvent.DedupBucket)
			if duplicate {
				enrichedEvent.Duplicate = true
			}
			ehf.metrics.ReportDedupEvent(enrichedEvent.Event.GetEventType(), duplicate)
		}
	}

	// Get handlers for this event type. A rule-only event (forwarded DNS
	// query) uses the restricted list and never reaches third-party receivers;
	// a duplicate one has no consumer at all, since the rule manager skips
	// duplicates itself. An event type with no built-in handlers (a custom
	// tracer's type) skips the loop below but still reaches the third-party
	// receivers registered for it.
	eventType := enrichedEvent.Event.GetEventType()
	ruleOnly := utils.IsRuleOnlyEvent(enrichedEvent.Event)
	var handlers []Manager
	if ruleOnly {
		if enrichedEvent.Duplicate {
			return
		}
		handlers = ehf.ruleOnlyHandlers[eventType]
	} else {
		handlers = ehf.handlers[eventType]
	}

	// Process event through each handler
	for _, handler := range handlers {
		if enrichedEvent.Duplicate {
			if _, skip := ehf.dedupSkipSet[handler]; skip {
				continue
			}
		}
		if enrichedHandler, ok := handler.(containerwatcher.EnrichedEventReceiver); ok {
			enrichedHandler.ReportEnrichedEvent(enrichedEvent)
		} else if handler, ok := handler.(containerwatcher.EventReceiver); ok {
			handler.ReportEvent(eventType, enrichedEvent.Event)
		}
	}

	// Report to third-party event receivers
	if !ruleOnly {
		ehf.reportEventToThirdPartyTracers(enrichedEvent)
	}
}

func (ehf *EventHandlerFactory) reportAttributionDrop(event *events.EnrichedEvent, reason string) {
	eventType := string(event.Event.GetEventType())
	ehf.ebpfDropCounter.Add(context.Background(), 1,
		metric.WithAttributes(attribute.String("event_type", eventType), attribute.String("reason", reason)))

	// Keep process/container identity in logs only, not metric dimensions.
	var mntns any
	if raw, ok := event.Event.(interface{ GetMountNsID() uint64 }); ok {
		mntns = raw.GetMountNsID()
	}
	logger.L().Debug("EventHandlerFactory - dropping event without container attribution",
		helpers.String("reason", reason),
		helpers.String("eventType", eventType),
		helpers.Interface("pid", event.PID),
		helpers.Interface("mntns", mntns),
		helpers.String("containerID", event.ContainerID))
}

// registerHandlers registers all handlers for different event types
func (ehf *EventHandlerFactory) registerHandlers(
	containerProfileManager *ManagerAdapter,
	dnsManager *ManagerAdapter,
	ruleManager rulemanager.RuleManagerClient,
	malwareManager malwaremanager.MalwareManagerClient,
	networkStreamClient networkstream.NetworkStreamClient,
	metrics *ManagerAdapter,
	rulePolicy *ManagerAdapter,
) {
	// Capabilities events
	ehf.handlers[utils.CapabilitiesEventType] = []Manager{containerProfileManager, ruleManager, metrics}

	// Exec events
	ehf.handlers[utils.ExecveEventType] = []Manager{containerProfileManager, ruleManager, malwareManager, metrics, rulePolicy}

	// Procfs events: the learning retry for a process whose exec the agent
	// missed. The process tree consumes these on its own path; this entry is
	// what carries them to learning.
	ehf.handlers[utils.ProcfsEventType] = []Manager{containerProfileManager}

	// Open events
	ehf.handlers[utils.OpenEventType] = []Manager{containerProfileManager, ruleManager, malwareManager, metrics}

	// Network events
	ehf.handlers[utils.NetworkEventType] = []Manager{containerProfileManager, ruleManager, networkStreamClient, metrics}

	// DNS events
	ehf.handlers[utils.DnsEventType] = []Manager{dnsManager, ruleManager, networkStreamClient, metrics}
	// Forwarded DNS queries and error responses: rule manager only. The DNS
	// manager would issue its own lookup for a name without addresses, and the
	// network stream would record a query as an outbound connection.
	ehf.ruleOnlyHandlers[utils.DnsEventType] = []Manager{ruleManager}

	// RandomX events
	ehf.handlers[utils.RandomXEventType] = []Manager{ruleManager, metrics}

	// Symlink events
	ehf.handlers[utils.SymlinkEventType] = []Manager{containerProfileManager, ruleManager, metrics, rulePolicy}

	// Hardlink events
	ehf.handlers[utils.HardlinkEventType] = []Manager{containerProfileManager, ruleManager, metrics, rulePolicy}

	// SSH events
	ehf.handlers[utils.SSHEventType] = []Manager{ruleManager, metrics}

	// HTTP events
	ehf.handlers[utils.HTTPEventType] = []Manager{containerProfileManager, ruleManager, metrics}

	// Ptrace events
	ehf.handlers[utils.PtraceEventType] = []Manager{ruleManager, metrics}

	// IoUring events
	ehf.handlers[utils.IoUringEventType] = []Manager{ruleManager, metrics, rulePolicy}

	// Syscall events
	// containerProfileManager is deliberately excluded here; see the comment on
	// SyscallEventType's absence from containerProfileAdapter above.
	ehf.handlers[utils.SyscallEventType] = []Manager{ruleManager, metrics}

	// Kmod events
	ehf.handlers[utils.KmodEventType] = []Manager{ruleManager, metrics}

	// Unshare events
	ehf.handlers[utils.UnshareEventType] = []Manager{ruleManager, metrics}

	// Bpf events
	ehf.handlers[utils.BpfEventType] = []Manager{ruleManager, metrics}
}

// reportEventToThirdPartyTracers reports events to third-party tracers
func (ehf *EventHandlerFactory) reportEventToThirdPartyTracers(enrichedEvent *events.EnrichedEvent) {
	if ehf.thirdPartyEventReceivers != nil {
		eventType := enrichedEvent.Event.GetEventType()
		if eventReceivers, ok := ehf.thirdPartyEventReceivers.Load(eventType); ok {
			for receiver := range eventReceivers.Iter() {
				if enrichedHandler, ok := receiver.(containerwatcher.EnrichedEventReceiver); ok {
					enrichedHandler.ReportEnrichedEvent(enrichedEvent)
				} else if handler, ok := receiver.(containerwatcher.EventReceiver); ok {
					handler.ReportEvent(eventType, enrichedEvent.Event)
				}
			}
		}
	}
}

// removedContainerGracePeriod is how long container info remains resolvable
// for event processing after the container's removal. Events emitted during
// the container's life are still in flight through the ordered event queue
// (50ms collection tick + batching) and the worker pool when the remove
// callback runs; without a grace window the terminal events of a short-lived
// container (init containers with a terminal exec, ephemeral debug
// containers) are silently dropped in ProcessEvent (issue #79).
const removedContainerGracePeriod = 10 * time.Second

// ContainerCallback receives container lifecycle events so the factory can
// resolve container info for in-flight events across the container's end of
// life. On add, the lookup cache is warmed so even a container's first-ever
// event resolves after removal. On remove, eviction of the cache entry is
// deferred by removedContainerGracePeriod instead of relying on the live
// collection. Behavior is pinned by event_handler_factory_removal_test.go.
func (ehf *EventHandlerFactory) ContainerCallback(notif containercollection.PubSubEvent) {
	if notif.Container == nil || notif.Container.Runtime.ContainerID == "" {
		return
	}
	containerID := notif.Container.Runtime.ContainerID
	switch notif.Type {
	case containercollection.EventTypeAddContainer:
		ehf.containerCache.Set(containerID, notif.Container)
		if ehf.listeners != nil && containerID != "" {
			ehf.listeners.forget(containerID)
		}
	case containercollection.EventTypeRemoveContainer:
		// Keep the entry resolvable for the grace window, then evict. This
		// also fixes the previous behavior of never evicting lazily-cached
		// entries at all.
		ehf.containerCache.Set(containerID, notif.Container)
		grace := ehf.removalGracePeriod
		if grace <= 0 {
			grace = removedContainerGracePeriod
		}
		time.AfterFunc(grace, func() {
			ehf.containerCache.Delete(containerID)
			if ehf.listeners != nil && containerID != "" {
				ehf.listeners.forget(containerID)
			}
		})
	}
}

// getContainerInfo retrieves container information by container ID
func (ehf *EventHandlerFactory) getContainerInfo(containerID string) (*containercollection.Container, error) {
	// Check cache first
	if container := ehf.containerCache.Get(containerID); container != nil {
		return container, nil
	}

	// Get all containers and search for the one with matching ID
	containers := ehf.containerCollection.GetContainersBySelector(&containercollection.ContainerSelector{})
	for _, container := range containers {
		if container.Runtime.ContainerID == containerID {
			// Cache the result
			ehf.containerCache.Set(containerID, container)
			return container, nil
		}
	}
	return nil, nil // Container not found
}
