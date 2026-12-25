package containerwatcher

import (
	"context"
	"testing"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	igtypes "github.com/inspektor-gadget/inspektor-gadget/pkg/types"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// socketlessPacket is what the enrichment by network namespace sees of a
// packet without a socket record, as the packets of a nested container on a
// bridge network are: a network namespace and nothing about the process.
type socketlessPacket struct {
	netns       uint64
	pod         string
	containerID string
}

func (p *socketlessPacket) SetNode(string)     {}
func (p *socketlessPacket) GetNetNSID() uint64 { return p.netns }
func (p *socketlessPacket) SetPodMetadata(c igtypes.Container) {
	p.pod = c.K8sMetadata().PodName
}
func (p *socketlessPacket) SetContainerMetadata(c igtypes.Container) {
	p.pod = c.K8sMetadata().PodName
	p.containerID = c.RuntimeMetadata().ContainerID
}

func makeNetworkEnrichedEvent(containerID string) *events.EnrichedEvent {
	return &events.EnrichedEvent{
		Event:       &utils.StructEvent{EventType: utils.NetworkEventType, ContainerID: containerID},
		ContainerID: containerID,
	}
}

// A nested container on a bridge network sends its packets through the
// network namespace of the pod without a socket there. In a pod with one
// container the namespace names the outer container. In a pod with a sidecar
// it names only the pod, so the event has no container ID and is dropped as
// missing_container_id (docs/features/nested-containers.md, Limits).
func TestNestedPacketWithoutSocketInPodWithSidecar(t *testing.T) {
	const podNetns = 4026530001

	single := &containercollection.ContainerCollection{}
	outer := makeTestContainer("outer", "ns", "runner", "dind", 1001)
	outer.Netns = podNetns
	single.AddContainer(outer)
	alone := &socketlessPacket{netns: podNetns}
	require.True(t, single.EnrichEventByNetNs(alone))
	require.Equal(t, "outer", alone.containerID, "one container in the pod: the packet is attributed to it")

	shared := &containercollection.ContainerCollection{}
	shared.AddContainer(outer)
	sidecar := makeTestContainer("sidecar", "ns", "runner", "runner", 1002)
	sidecar.Netns = podNetns
	shared.AddContainer(sidecar)
	withSidecar := &socketlessPacket{netns: podNetns}
	require.True(t, shared.EnrichEventByNetNs(withSidecar))
	require.Equal(t, "runner", withSidecar.pod)
	require.Empty(t, withSidecar.containerID, "two containers share the namespace: no container is named")

	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { require.NoError(t, provider.Shutdown(context.Background())) })
	counter, err := provider.Meter("nested-sidecar-test").Int64Counter("node_agent.ebpf.events_dropped.total")
	require.NoError(t, err)
	factory := newRemovalTestFactory(t, shared, &enrichedEventSpy{})
	factory.ebpfDropCounter = counter
	factory.ProcessEvent(makeNetworkEnrichedEvent(withSidecar.containerID))

	var collected metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &collected))
	drops := map[string]int64{}
	for _, scope := range collected.ScopeMetrics {
		for _, exported := range scope.Metrics {
			sum, ok := exported.Data.(metricdata.Sum[int64])
			require.True(t, ok)
			for _, point := range sum.DataPoints {
				eventType, _ := point.Attributes.Value("event_type")
				reason, _ := point.Attributes.Value("reason")
				drops[eventType.AsString()+"/"+reason.AsString()] += point.Value
			}
		}
	}
	require.Equal(t, map[string]int64{string(utils.NetworkEventType) + "/missing_container_id": 1}, drops)
}
