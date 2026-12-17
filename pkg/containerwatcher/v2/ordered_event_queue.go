package containerwatcher

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/kubescape/node-agent/pkg/utils"
)

type EventEntry struct {
	EventType   utils.EventType
	Event       utils.K8sEvent
	Timestamp   time.Time
	ContainerID string
	ProcessID   uint32
}

// DroppedEvents is the number of events of one type dropped for one container
// at one queue stage. ContainerID may be empty for events that cannot
// be attributed to a container.
type DroppedEvents struct {
	EventType   utils.EventType
	ContainerID string
	Count       int64
	Reason      string
}

type droppedKey struct {
	eventType   utils.EventType
	containerID string
	reason      string
}

type OrderedEventQueue struct {
	maxBufferSize  int
	eventQueue     []EventEntry
	mutex          sync.Mutex
	fullQueueAlert chan struct{}
	// A subscriber rejecting a copy must never queue behind PopBatch.
	dropMu sync.Mutex
	// One counter per (event type, container, reason) between drains.
	dropped map[droppedKey]int64
	// droppedTotal counts every queue drop at the moment it happens. Unlike
	// dropped, it is never drained, so a read right after an overflow sees it.
	droppedTotal atomic.Uint64
	// carriedLostTotal counts the samples lost before the events handed to
	// either queue (profile_drop, see lostSamples), at the moment the event
	// arrives, before it can be queued, dropped or filtered.
	carriedLostTotal atomic.Uint64
}

func NewOrderedEventQueue(collectionInterval time.Duration, maxBufferSize int) *OrderedEventQueue {
	return &OrderedEventQueue{
		maxBufferSize:  maxBufferSize,
		eventQueue:     make([]EventEntry, 0, 1024),
		fullQueueAlert: make(chan struct{}, 1),
	}
}

func (oeq *OrderedEventQueue) GetFullQueueAlertChannel() <-chan struct{} {
	return oeq.fullQueueAlert
}

func (oeq *OrderedEventQueue) AddEventDirect(eventType utils.EventType, event utils.K8sEvent, containerID string, processID uint32) {
	// Count the samples lost before this event now, not when ProcessEvent
	// handles it: the event can wait in the queue and the worker channel
	// first, or be dropped or filtered out on the way.
	if event != nil && event.HasDroppedEvents() {
		oeq.carriedLostTotal.Add(lostSamples(event))
	}
	oeq.mutex.Lock()
	if len(oeq.eventQueue) >= oeq.maxBufferSize {
		oeq.mutex.Unlock()
		oeq.recordDrop(eventType, containerID, "ordered_queue_full")
		// Only draining a full heap can relieve this pressure. Subscriber
		// drops are accounted on the normal ticker and at shutdown.
		select {
		case oeq.fullQueueAlert <- struct{}{}:
		default:
		}
		event.Release()
		return
	}

	timestamp := time.Unix(0, int64(event.GetTimestamp()))

	eventEntry := EventEntry{
		EventType:   eventType,
		Event:       event,
		Timestamp:   timestamp,
		ContainerID: containerID,
		ProcessID:   processID,
	}

	oeq.pushHeap(eventEntry)
	oeq.mutex.Unlock()
}

// RecordSubscriberDrop accounts for a copy that will never reach
// AddEventDirect. The subscriber still owns the copy. Read its own
// datasource directly so missing container metadata never logs a warning.
func (oeq *OrderedEventQueue) RecordSubscriberDrop(event *utils.DatasourceEvent, reason string) {
	if lost := event.LostSampleCount(); lost > 0 {
		oeq.carriedLostTotal.Add(lost)
	}
	var containerID string
	if field := event.Datasource.GetField("runtime.containerId"); field != nil {
		containerID, _ = field.String(event.Data)
	}
	oeq.recordDrop(event.EventType, containerID, reason)
}

func (oeq *OrderedEventQueue) recordDrop(kind utils.EventType, containerID, reason string) {
	oeq.droppedTotal.Add(1)
	oeq.dropMu.Lock()
	if oeq.dropped == nil {
		oeq.dropped = make(map[droppedKey]int64)
	}
	oeq.dropped[droppedKey{eventType: kind, containerID: containerID, reason: reason}]++
	oeq.dropMu.Unlock()
}

// DroppedTotal counts rejected copies at either queue before DrainDropped.
// Each copy counts once. Samples reported lost before it are in CarriedLostTotal.
func (oeq *OrderedEventQueue) DroppedTotal() uint64 {
	return oeq.droppedTotal.Load()
}

// CarriedLostTotal counts samples reported lost before events received by
// AddEventDirect or rejected at the subscriber (see lostSamples).
func (oeq *OrderedEventQueue) CarriedLostTotal() uint64 {
	return oeq.carriedLostTotal.Load()
}

// DrainDropped appends the drops recorded since the previous call to dst[:0]
// and resets the counters.
func (oeq *OrderedEventQueue) DrainDropped(dst []DroppedEvents) []DroppedEvents {
	oeq.dropMu.Lock()
	dropped := oeq.dropped
	oeq.dropped = nil
	oeq.dropMu.Unlock()

	dst = dst[:0]
	for key, count := range dropped {
		dst = append(dst, DroppedEvents{EventType: key.eventType, ContainerID: key.containerID, Reason: key.reason, Count: count})
	}
	return dst
}

func (oeq *OrderedEventQueue) PopEvent() (EventEntry, bool) {
	oeq.mutex.Lock()
	defer oeq.mutex.Unlock()

	if len(oeq.eventQueue) == 0 {
		return EventEntry{}, false
	}

	return oeq.popHeap(), true
}

func (oeq *OrderedEventQueue) PopBatch(maxCount int, dst []EventEntry) []EventEntry {
	oeq.mutex.Lock()
	defer oeq.mutex.Unlock()

	dst = dst[:0]
	for len(oeq.eventQueue) > 0 && len(dst) < maxCount {
		dst = append(dst, oeq.popHeap())
	}
	return dst
}

func (oeq *OrderedEventQueue) PeekEvent() (EventEntry, bool) {
	oeq.mutex.Lock()
	defer oeq.mutex.Unlock()

	if len(oeq.eventQueue) == 0 {
		return EventEntry{}, false
	}

	return oeq.eventQueue[0], true
}

// Size returns the number of events in the queue
func (oeq *OrderedEventQueue) Size() int {
	oeq.mutex.Lock()
	defer oeq.mutex.Unlock()
	return len(oeq.eventQueue)
}

// Empty returns whether the queue is empty
func (oeq *OrderedEventQueue) Empty() bool {
	oeq.mutex.Lock()
	defer oeq.mutex.Unlock()
	return len(oeq.eventQueue) == 0
}

func (oeq *OrderedEventQueue) pushHeap(entry EventEntry) {
	oeq.eventQueue = append(oeq.eventQueue, entry)
	oeq.up(len(oeq.eventQueue) - 1)
}

func (oeq *OrderedEventQueue) popHeap() EventEntry {
	n := len(oeq.eventQueue) - 1
	oeq.eventQueue[0], oeq.eventQueue[n] = oeq.eventQueue[n], oeq.eventQueue[0]
	oeq.down(0, n)
	x := oeq.eventQueue[n]
	oeq.eventQueue[n] = EventEntry{}
	oeq.eventQueue = oeq.eventQueue[:n]
	return x
}

func (oeq *OrderedEventQueue) up(j int) {
	for {
		i := (j - 1) / 2 // parent
		if i == j || !oeq.eventQueue[j].Timestamp.Before(oeq.eventQueue[i].Timestamp) {
			break
		}
		oeq.eventQueue[i], oeq.eventQueue[j] = oeq.eventQueue[j], oeq.eventQueue[i]
		j = i
	}
}

func (oeq *OrderedEventQueue) down(i0, n int) {
	i := i0
	for {
		j1 := 2*i + 1
		if j1 >= n || j1 < 0 {
			break
		}
		j := j1
		if j2 := j1 + 1; j2 < n && oeq.eventQueue[j2].Timestamp.Before(oeq.eventQueue[j1].Timestamp) {
			j = j2
		}
		if !oeq.eventQueue[j].Timestamp.Before(oeq.eventQueue[i].Timestamp) {
			break
		}
		oeq.eventQueue[i], oeq.eventQueue[j] = oeq.eventQueue[j], oeq.eventQueue[i]
		i = j
	}
}
