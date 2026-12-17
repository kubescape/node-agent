//go:build subscriber_load

package tracers

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-context"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	ocihandler "github.com/inspektor-gadget/inspektor-gadget/pkg/operators/oci-handler"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/simple"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime/local"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/utils"
	orasoci "oras.land/oras-go/v2/content/oci"
)

// RunSubscriberLoadGadget runs an actual gadget and its production subscriber
// in the isolated benchmark guest. The fixture replaces Kubernetes metadata.
func RunSubscriberLoadGadget(ctx context.Context, rt *local.Runtime, store *orasoci.ReadOnlyStore, kind utils.EventType, queue EventQueueInterface, handoff *SubscriberHandoff, observe func(time.Duration), marker func()) error {
	callback := (&TracerFactory{orderedEventQueue: queue}).createEventCallback(kind)
	ops := []operators.DataOperator{ocihandler.OciHandler}
	var image, name, comm string
	var params api.ParamValues
	switch kind {
	case utils.OpenEventType:
		image, name, comm = openImageName, openTraceName, "openload"
		tracer := NewOpenTracer(nil, rt, store, callback, nil)
		tracer.handoff = handoff
		ops = append(ops, tracer.eventOperator())
		params = openGadgetParams(config.Config{})
	case utils.ExecveEventType:
		image, name, comm = execImageName, execTraceName, "execprobe"
		tracer := NewExecTracer(nil, rt, store, callback, nil)
		tracer.handoff = handoff
		ops = append(ops, NewExecOperator(), tracer.eventOperator())
		params = api.ParamValues{"operator.oci.ebpf.paths": "true"}
	default:
		return fmt.Errorf("unsupported load gadget %q", kind)
	}
	ops = append(ops, loadFixture(comm, observe, marker))
	g := gadgetcontext.New(ctx, image, gadgetcontext.WithName(name),
		gadgetcontext.WithDataOperators(ops...), gadgetcontext.WithOrasReadonlyTarget(store))
	defer g.Cancel()
	err := rt.RunGadget(g, nil, params)
	if ctx.Err() != nil && errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

// Each gadget reads one ring buffer serially. Bracket the subscriber with
// adjacent priorities so metadata setup and argument decoding are untimed.
func loadFixture(comm string, observe func(time.Duration), marker func()) operators.DataOperator {
	return simple.New("load-fixture", simple.WithPriority(opPriority-1), simple.OnInit(func(ctx operators.GadgetContext) error {
		for _, ds := range ctx.GetDataSources() {
			id, err := ds.AddField("runtime.containerId", api.Kind_String)
			if err != nil {
				return err
			}
			process := ds.GetField("proc.comm")
			if process == nil {
				return fmt.Errorf("missing proc.comm for %s", comm)
			}
			var start time.Time
			err = ds.Subscribe(func(_ datasource.DataSource, data datasource.Data) error {
				name, err := process.String(data)
				if err != nil {
					return err
				}
				if name != comm {
					if name == "loadmarker" {
						marker()
					}
					return datasource.ErrDiscard
				}
				if err := id.PutString(data, "load"); err != nil {
					return err
				}
				start = time.Now()
				return nil
			}, opPriority-1)
			if err != nil {
				return err
			}
			err = ds.Subscribe(func(_ datasource.DataSource, _ datasource.Data) error {
				observe(time.Since(start))
				return nil
			}, opPriority+1)
			if err != nil {
				return err
			}
		}
		return nil
	}))
}
