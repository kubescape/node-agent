package tracers

import (
	"context"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-context"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/kubeipresolver"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/kubenameresolver"
	ocihandler "github.com/inspektor-gadget/inspektor-gadget/pkg/operators/oci-handler"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/simple"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/socketenricher"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/containerwatcher"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/kubescape/node-agent/pkg/utils/datasourceevent"
	orasoci "oras.land/oras-go/v2/content/oci"
)

const (
	networkImageName = "ghcr.io/inspektor-gadget/gadget/network:latest"
	networkTraceName = "trace_network"
)

var _ containerwatcher.TracerInterface = (*NetworkTracer)(nil)

// NetworkTracer implements TracerInterface for events
type NetworkTracer struct {
	eventCallback      containerwatcher.ResultCallback
	gadgetCtx          *gadgetcontext.GadgetContext
	kubeIPResolver     *kubeipresolver.KubeIPResolver
	kubeManager        operators.DataOperator
	kubeNameResolver   *kubenameresolver.KubeNameResolver
	ociStore           *orasoci.ReadOnlyStore
	runtime            runtime.Runtime
	socketEnricherOp   *socketenricher.SocketEnricher
	thirdPartyEnricher containerwatcher.TaskBasedEnricher
	peers              *peerRepair
}

// NewNetworkTracer creates a new tracer
func NewNetworkTracer(
	kubeIPResolver *kubeipresolver.KubeIPResolver,
	kubeManager operators.DataOperator,
	kubeNameResolver *kubenameresolver.KubeNameResolver,
	runtime runtime.Runtime,
	ociStore *orasoci.ReadOnlyStore,
	eventCallback containerwatcher.ResultCallback,
	thirdPartyEnricher containerwatcher.TaskBasedEnricher,
	socketEnricherOp *socketenricher.SocketEnricher,
	kubernetesMode bool,
) *NetworkTracer {
	var peers *peerRepair
	if kubernetesMode {
		peers = newPeerRepair()
	}
	return &NetworkTracer{
		eventCallback:      eventCallback,
		kubeIPResolver:     kubeIPResolver,
		kubeManager:        kubeManager,
		kubeNameResolver:   kubeNameResolver,
		ociStore:           ociStore,
		runtime:            runtime,
		thirdPartyEnricher: thirdPartyEnricher,
		socketEnricherOp:   socketEnricherOp,
		peers:              peers,
	}
}

// Start initializes and starts the tracer
func (nt *NetworkTracer) Start(ctx context.Context) error {
	nt.gadgetCtx = gadgetcontext.New(
		ctx,
		// This is the image that contains the gadget we want to run.
		networkImageName,
		// List of operators that will be run with the gadget
		gadgetcontext.WithDataOperators(
			nt.kubeIPResolver,
			nt.kubeManager,
			nt.kubeNameResolver,
			ocihandler.OciHandler, // pass singleton instance of the oci-handler
			nt.socketEnricherOp,
			nt.eventOperator(),
		),
		gadgetcontext.WithName(networkTraceName),
		gadgetcontext.WithOrasReadonlyTarget(nt.ociStore),
	)
	go func() {
		params := map[string]string{
			"operator.oci.annotate": "network:kubenameresolver.enable=true",
		}
		err := nt.runtime.RunGadget(nt.gadgetCtx, nil, params)
		if err != nil {
			logger.L().Error("Error running gadget", helpers.String("gadget", nt.gadgetCtx.Name()), helpers.Error(err))
		}
	}()
	return nil
}

// Stop gracefully stops the tracer
func (nt *NetworkTracer) Stop() error {
	if nt.gadgetCtx != nil {
		nt.gadgetCtx.Cancel()
	}
	if nt.peers != nil {
		nt.peers.stop()
	}
	return nil
}

// GetName returns the unique name of the tracer
func (nt *NetworkTracer) GetName() string {
	return networkTraceName
}

// GetEventType returns the event type this tracer produces
func (nt *NetworkTracer) GetEventType() utils.EventType {
	return utils.NetworkEventType
}

// IsEnabled checks if this tracer should be enabled based on configuration
func (nt *NetworkTracer) IsEnabled(cfg config.Config) bool {
	if cfg.DNetwork {
		return false
	}
	return cfg.EnableNetworkTracing || cfg.EnableRuntimeDetection
}

func (nt *NetworkTracer) eventOperator() operators.DataOperator {
	return simple.New(string(utils.NetworkEventType),
		simple.OnInit(func(gadgetCtx operators.GadgetContext) error {
			for _, d := range gadgetCtx.GetDataSources() {
				err := d.Subscribe(func(source datasource.DataSource, data datasource.Data) error {
					copied := source.DeepCopy(data)
					ev := &datasourceevent.DatasourceEvent{Datasource: d, Data: copied, EventType: utils.NetworkEventType}
					if nt.peers != nil && nt.peers.repair(d, copied, ev) {
						ev = &datasourceevent.DatasourceEvent{Datasource: d, Data: copied, EventType: utils.NetworkEventType}
					}
					nt.callback(ev)
					return nil
				}, opPriority)
				if err != nil {
					return err
				}
			}
			return nil
		}), simple.WithPriority(opPriority),
	)
}

// callback handles events from the tracer
func (nt *NetworkTracer) callback(event utils.NetworkEvent) {
	if nt.eventCallback != nil {
		// Extract container ID and process ID from the network event
		containerID := event.GetContainerID()
		processID := event.GetPID()

		nt.eventCallback(event, containerID, processID)
	}
}
