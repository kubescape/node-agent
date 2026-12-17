package tracers

import (
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	"github.com/kubescape/node-agent/pkg/containerwatcher"
	"github.com/kubescape/node-agent/pkg/utils"
)

// SubscriberOperatorForTest exposes production subscriptions to external
// tests. The ordered queue lives in v2, which imports tracers.
func SubscriberOperatorForTest(kind utils.EventType, queue EventQueueInterface, handoff *SubscriberHandoff, enricher containerwatcher.TaskBasedEnricher) operators.DataOperator {
	factory := TracerFactory{orderedEventQueue: queue}
	callback := factory.createEventCallback(kind)
	switch kind {
	case utils.ExecveEventType:
		tracer := NewExecTracer(nil, nil, nil, callback, enricher)
		tracer.handoff = handoff
		return tracer.eventOperator()
	case utils.OpenEventType:
		tracer := NewOpenTracer(nil, nil, nil, callback, enricher)
		tracer.handoff = handoff
		return tracer.eventOperator()
	case utils.SSHEventType:
		tracer := NewSSHTracer(nil, nil, nil, callback, nil)
		tracer.handoff = handoff
		return tracer.eventOperator()
	default:
		panic("unsupported test tracer")
	}
}

// FlushForTest waits for all submissions in a round to reach the heap. Only
// used between bursts, with producers stopped and before cancellation.
func (h *SubscriberHandoff) FlushForTest(t testing.TB) {
	if h == nil {
		return
	}
	t.Helper()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	seen := map[*subscriberLane]bool{}
	for _, lane := range h.lanes {
		if seen[lane] {
			continue
		}
		seen[lane] = true
		done := make(chan struct{})
		select {
		case lane.jobs <- subscriberJob{dispatch: func(*utils.DatasourceEvent) { close(done) }}:
		case <-timer.C:
			t.Fatal("blocked sending subscriber barrier")
		}
		select {
		case <-done:
		case <-timer.C:
			t.Fatal("blocked waiting for subscriber barrier")
		}
	}
}
