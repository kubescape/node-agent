package tracers

import (
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	"github.com/kubescape/node-agent/pkg/utils"
)

// DirectOperatorForTest exposes the production subscription and direct queue
// callback to external tests. The queue lives in v2, which imports tracers.
func DirectOperatorForTest(kind utils.EventType, queue EventQueueInterface) operators.DataOperator {
	factory := TracerFactory{orderedEventQueue: queue}
	callback := factory.createEventCallback(kind)
	switch kind {
	case utils.ExecveEventType:
		return NewExecTracer(nil, nil, nil, callback, nil).eventOperator()
	case utils.OpenEventType:
		return NewOpenTracer(nil, nil, nil, callback, nil).eventOperator()
	default:
		panic("unsupported test tracer")
	}
}
