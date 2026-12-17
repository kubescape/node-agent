package tracers

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/simple"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/utils"
)

type subscriberJob struct {
	event    *utils.DatasourceEvent
	dispatch func(*utils.DatasourceEvent)
	bytes    int64
}

type subscriberLane struct {
	jobs   chan subscriberJob
	budget int64
	used   atomic.Int64
}

// SubscriberHandoff owns copies from admission until dispatch transfers them
// to the existing tracer callback. A nil handoff keeps the synchronous path.
type SubscriberHandoff struct {
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	lanes  map[utils.EventType]*subscriberLane
	sendMu sync.RWMutex // only shutdown takes the write lock
	drop   func(*utils.DatasourceEvent, string)
}

// NewSubscriberHandoff starts one FIFO consumer per lane. The drop callback
// records a loss synchronously and must leave ownership with the handoff.
func NewSubscriberHandoff(parent context.Context, cfg config.SubscriberQueueConfig, drop func(*utils.DatasourceEvent, string)) (*SubscriberHandoff, error) {
	kinds := [...]utils.EventType{utils.ExecveEventType, utils.OpenEventType, utils.SSHEventType}
	n := 1
	switch cfg.Mode {
	case "":
		return nil, nil
	case "shared":
	case "perTracer":
		n = len(kinds)
	default:
		return nil, fmt.Errorf("unknown subscriberQueue.mode %q", cfg.Mode)
	}
	if cfg.Slots < n || cfg.MaxBytes < int64(n)*subscriberOverhead || drop == nil {
		return nil, fmt.Errorf("subscriberQueue requires a drop handler, at least %d slots and %d bytes", n, int64(n)*subscriberOverhead)
	}

	ctx, cancel := context.WithCancel(parent)
	h := &SubscriberHandoff{
		ctx: ctx, cancel: cancel, done: make(chan struct{}), drop: drop,
		lanes: make(map[utils.EventType]*subscriberLane, len(kinds)),
	}
	var workers sync.WaitGroup
	lanes := make([]subscriberLane, n)
	for i := range lanes {
		lane := &lanes[i]
		lane.budget = cfg.MaxBytes / int64(n)
		// Avoid preallocating slots the byte budget can never admit.
		slots := min(int64(cfg.Slots/n), lane.budget/subscriberOverhead)
		lane.jobs = make(chan subscriberJob, slots)
		workers.Go(func() {
			for job := range lane.jobs {
				if ctx.Err() != nil {
					h.reject(job.event, "subscriber_queue_shutdown")
				} else {
					job.dispatch(job.event)
				}
				lane.used.Add(-job.bytes)
			}
		})
	}
	for i, kind := range kinds {
		h.lanes[kind] = &lanes[i%n]
	}
	context.AfterFunc(ctx, func() {
		h.sendMu.Lock()
		for i := range lanes {
			close(lanes[i].jobs)
		}
		h.sendMu.Unlock()
		workers.Wait()
		close(h.done)
	})
	return h, nil
}

// Close rejects new copies, releases pending copies and joins in-flight
// dispatches. A tracer may still call its subscription after Stop returns.
func (h *SubscriberHandoff) Close() {
	if h != nil {
		h.cancel()
		<-h.done
	}
}

func (h *SubscriberHandoff) reject(event *utils.DatasourceEvent, reason string) {
	h.drop(event, reason)
	event.Release()
}

// bind resolves the lane once at subscription time. Never wait for a worker,
// the heap lock, an enrichment task or a free slot on the reader goroutine.
func (h *SubscriberHandoff) bind(kind utils.EventType, dispatch func(*utils.DatasourceEvent)) (func(*utils.DatasourceEvent), error) {
	if h == nil {
		return dispatch, nil
	}
	lane := h.lanes[kind]
	if lane == nil {
		return nil, fmt.Errorf("no subscriber queue configured for event type %q", kind)
	}
	return func(event *utils.DatasourceEvent) {
		if !h.sendMu.TryRLock() {
			h.reject(event, "subscriber_queue_shutdown")
			return
		}
		if h.ctx.Err() != nil {
			h.sendMu.RUnlock()
			h.reject(event, "subscriber_queue_shutdown")
			return
		}
		accepted := lane.offer(event, dispatch)
		h.sendMu.RUnlock()
		if !accepted {
			h.reject(event, "subscriber_queue_full")
		}
	}, nil
}

func (l *subscriberLane) offer(event *utils.DatasourceEvent, dispatch func(*utils.DatasourceEvent)) bool {
	size, ok := subscriberBytes(event.Data)
	if !ok || size > l.budget {
		return false
	}
	for {
		used := l.used.Load()
		if used > l.budget-size {
			return false
		}
		if l.used.CompareAndSwap(used, used+size) {
			break
		}
	}
	select {
	case l.jobs <- subscriberJob{event: event, dispatch: dispatch, bytes: size}:
		return true
	default:
		l.used.Add(-size)
		return false
	}
}

// Allow for the event wrapper and the two fixed IG packet structs. Channel
// storage is separately bounded by slots. Charge the backing capacities of
// the pooled copy, including buffers past len(Payload) after a shorter copy.
const subscriberOverhead = 512

func subscriberBytes(data datasource.Data) (int64, bool) {
	packet, ok := data.(datasource.PacketSingle)
	if !ok {
		return 0, false
	}
	raw, ok := packet.Raw().(*api.GadgetData)
	if !ok || raw == nil || raw.Data == nil {
		return 0, false
	}
	payload := raw.Data.Payload
	size := subscriberOverhead + int64(len(raw.Node)) + 24*int64(cap(payload))
	for _, buf := range payload[:cap(payload)] {
		size += int64(cap(buf))
	}
	return size, true
}

// Only single-packet subscriptions use this operator. All accesses to the
// reader's packet finish before returning to Inspektor Gadget.
func subscriberOperator(h *SubscriberHandoff, kind utils.EventType, fullPath bool, dispatch func(*utils.DatasourceEvent)) operators.DataOperator {
	return simple.New(string(kind),
		simple.OnInit(func(ctx operators.GadgetContext) error {
			submit, err := h.bind(kind, dispatch)
			if err != nil {
				return err
			}
			for _, ds := range ctx.GetDataSources() {
				if h != nil && ds.Type() != datasource.TypeSingle {
					return fmt.Errorf("subscriber queue for %q requires a single-packet datasource", kind)
				}
				err := ds.Subscribe(func(source datasource.DataSource, data datasource.Data) error {
					submit(&utils.DatasourceEvent{Datasource: ds, Data: source.DeepCopy(data), EventType: kind, FullPathTracing: fullPath})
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
