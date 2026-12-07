package containerwatcher

import (
	"context"
	"errors"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/dnscache"

	mapset "github.com/deckarep/golang-set/v2"
	"github.com/goradd/maps"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/socketenricher"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime"
	tracercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/tracer-collection"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/utils"
	orasoci "oras.land/oras-go/v2/content/oci"
)

type ResultCallback func(utils.K8sEvent, string, uint32)

// ErrContainerCollection wraps a Start failure of the container collection
// itself (no container discovery; an OnCollectionReady hook never ran).
var ErrContainerCollection = errors.New("starting container collection")

type ContainerWatcher interface {
	Ready() bool
	Start(ctx context.Context) error
	Stop()
	// OnCollectionReady registers a hook Start runs once the container
	// collection is initialized, before any eBPF tracer starts. Start and the
	// eBPF tracers wait at most maxTracerDelay for it; the returned channel is
	// closed once it returned (or will never run).
	OnCollectionReady(fn func(), maxTracerDelay time.Duration) <-chan struct{}
	GetTracerCollection() *tracercollection.TracerCollection
	GetContainerCollection() *containercollection.ContainerCollection
	GetSocketEnricher() *socketenricher.SocketEnricher
	GetContainerSelector() *containercollection.ContainerSelector
	RegisterContainerReceiver(receiver ContainerReceiver)
	UnregisterContainerReceiver(receiver ContainerReceiver)
	// EbpfEventsDroppedAsOf returns the node-wide count of eBPF events (lost
	// samples) lost since the process started: kernel ring or perf buffer
	// loss, queue overflow, worker-channel overflow and lost samples carried
	// on events. The count includes every loss that happened before asOf;
	// later losses may be missing. asOf trails the time of the call by up to
	// about one second, because ring buffer loss is counted when
	// inspektor-gadget polls for it. Perf buffer loss is only known when its
	// reader reaches it, so asOf is the zero time, which covers no moment,
	// while a perf buffer tracer runs or after one ran; it is also zero before
	// a ring buffer tracer's first poll. The count counts all containers or
	// none, is never reset, and is read-only.
	EbpfEventsDroppedAsOf() (dropped uint64, asOf time.Time)
}

type CustomTracerInitializer interface {
	NewTracer(
		kubeManager operators.DataOperator,
		runtime runtime.Runtime,
		ociStore *orasoci.ReadOnlyStore,
		eventCallback ResultCallback,
		thirdPartyEnricher TaskBasedEnricher,
	) (TracerInterface, error)
}

type GenericEventReceiver any

type EventReceiver interface {
	ReportEvent(eventType utils.EventType, event utils.K8sEvent)
}

type EnrichedEventReceiver interface {
	ReportEnrichedEvent(enrichedEvent *events.EnrichedEvent)
}

type ContainerReceiver interface {
	ContainerCallback(notif containercollection.PubSubEvent)
}

type TaskBasedEnricher interface {
	SubmitEnrichmentTask(event utils.EnrichEvent, syscalls []uint64, callback ResultCallback, containerID string, processID uint32)
}

type ThirdPartyTracers struct {
	ThirdPartyTracersInitializers mapset.Set[CustomTracerInitializer]
	ThirdPartyEventReceivers      *maps.SafeMap[utils.EventType, mapset.Set[GenericEventReceiver]] // TODO: either EventReceiver or EnrichedEventReceiver
	// DNSAnswers receives DNS answers straight from the DNS tracer, ahead of the event queue (nil: none).
	DNSAnswers *dnscache.Hook
}
