package tracers_test

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	"github.com/kubescape/node-agent/pkg/config"
	watcher "github.com/kubescape/node-agent/pkg/containerwatcher"
	containerwatcher "github.com/kubescape/node-agent/pkg/containerwatcher/v2"
	"github.com/kubescape/node-agent/pkg/containerwatcher/v2/tracers"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/require"
)

// Capture the actual synchronous subscriber so the timer can start after
// input preparation and stop before the reader recycles the input packet.
type replaySource struct {
	datasource.DataSource
	callback  datasource.DataFunc
	packet    datasource.PacketSingle
	timestamp datasource.FieldAccessor
}

func (s *replaySource) Subscribe(fn datasource.DataFunc, _ int) error {
	s.callback = fn
	return nil
}

type replayContext struct {
	operators.GadgetContext
	source *replaySource
}

func (c replayContext) GetDataSources() map[string]datasource.DataSource {
	return map[string]datasource.DataSource{"events": c.source}
}

func newReplaySource(t testing.TB, queue tracers.EventQueueInterface, id int, kind utils.EventType, handoff *tracers.SubscriberHandoff, enricher watcher.TaskBasedEnricher) *replaySource {
	t.Helper()
	ds, err := datasource.New(datasource.TypeSingle, string(kind))
	require.NoError(t, err)
	field := func(name string, typ api.Kind) datasource.FieldAccessor {
		f, err := ds.AddField(name, typ)
		require.NoError(t, err)
		return f
	}
	// DatasourceEvent caches offsets by event type for the entire test
	// binary. All exec/open replays must share this layout. Isolate any
	// future tests decoding real gadget packets in a separate process or
	// switch those getters to per-datasource accessors first.
	s := &replaySource{DataSource: ds, timestamp: field("timestamp_raw", api.Kind_Uint64)}
	container := field("runtime.containerId", api.Kind_String)
	pid := field("proc.pid", api.Kind_Uint32)
	comm := field("proc.comm", api.Kind_String)
	ret := field("error_raw", api.Kind_Int32)
	payload := field("payload", api.Kind_String)
	s.packet, err = ds.NewPacketSingle()
	require.NoError(t, err)
	t.Cleanup(func() { ds.Release(s.packet) })
	require.NoError(t, container.PutString(s.packet, "container-"+strconv.Itoa(id)))
	require.NoError(t, pid.PutUint32(s.packet, uint32(id+1)))
	require.NoError(t, comm.PutString(s.packet, "replay"))
	require.NoError(t, ret.PutInt32(s.packet, 0))
	require.NoError(t, payload.PutString(s.packet, strings.Repeat("x", 256)))
	op := tracers.SubscriberOperatorForTest(kind, queue, handoff, enricher)
	ctx := replayContext{source: s}
	instance, err := op.InstantiateDataOperator(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, instance.Close(ctx)) })
	require.NotNil(t, s.callback)
	return s
}

func (s *replaySource) emit(ts uint64, epoch time.Time) (time.Duration, time.Duration, error) {
	if err := s.timestamp.PutUint64(s.packet, ts); err != nil {
		return 0, 0, err
	}
	start := time.Since(epoch)
	err := s.callback(s, s.packet)
	return start, time.Since(epoch) - start, err
}

type drainMode string

const (
	afterBurst  drainMode = "serial"
	duringBurst drainMode = "concurrent"
	stalled     drainMode = "stalled"
)

type queueReplay struct {
	handoff  *tracers.SubscriberHandoff
	queue    *containerwatcher.OrderedEventQueue
	sources  []*replaySource
	batch    []containerwatcher.EventEntry
	mode     drainMode
	epoch    time.Time
	starts   []time.Duration
	overlaps int
}

// Start each round with one full batch of older events. Both active modes
// offer exactly one more batch and pop the same number of entries. A stalled
// consumer starts at capacity and never drains during the timed replay.
func newQueueReplay(t testing.TB, producers, batch int, mode drainMode, transport string) *queueReplay {
	t.Helper()
	require.Zero(t, batch%producers)
	require.Positive(t, batch)
	capacity := 2 * batch
	if mode == stalled {
		capacity = batch
	}
	r := &queueReplay{
		queue:   containerwatcher.NewOrderedEventQueue(50*time.Millisecond, capacity),
		sources: make([]*replaySource, producers),
		batch:   make([]containerwatcher.EventEntry, 0, batch),
		mode:    mode,
		epoch:   time.Now(),
		starts:  make([]time.Duration, batch),
	}
	if transport != "direct" {
		cfg := config.SubscriberQueueConfig{Mode: transport, Slots: 3 * batch, MaxBytes: 96 << 20}
		var err error
		r.handoff, err = tracers.NewSubscriberHandoff(t.Context(), cfg, r.queue.RecordSubscriberDrop)
		require.NoError(t, err)
		t.Cleanup(r.handoff.Close)
	}
	for i := range r.sources {
		kind := []utils.EventType{utils.ExecveEventType, utils.OpenEventType}[i%2]
		r.sources[i] = newReplaySource(t, r.queue, i, kind, r.handoff, nil)
	}
	t.Cleanup(func() {
		r.handoff.Close()
		r.release()
		for !r.queue.Empty() {
			r.drain()
			r.release()
		}
	})
	for i := range batch {
		_, _, err := r.sources[i%producers].emit(uint64(i+1), r.epoch)
		require.NoError(t, err)
	}
	r.handoff.FlushForTest(t)
	require.Equal(t, batch, r.queue.Size())
	return r
}

func (r *queueReplay) drain() (time.Duration, time.Duration) {
	start := time.Since(r.epoch)
	r.batch = r.queue.PopBatch(cap(r.batch), r.batch)
	return start, time.Since(r.epoch)
}

func (r *queueReplay) release() {
	for i := range r.batch {
		r.batch[i].Event.Release()
		r.batch[i] = containerwatcher.EventEntry{}
	}
	r.batch = r.batch[:0]
}

func (r *queueReplay) round(t testing.TB, base int, samples []time.Duration) time.Duration {
	var workers sync.WaitGroup
	start, pop := make(chan struct{}), make(chan struct{})
	n := len(samples) / len(r.sources)
	for id, s := range r.sources {
		workers.Go(func() {
			<-start
			for i := range n {
				if id == 0 && i == n/4 {
					close(pop)
				}
				// Increasing within each producer. Different producers can
				// arrive out of timestamp order and sift up in the heap.
				ts := base + i*len(r.sources) + id + 1
				begin, elapsed, err := s.emit(uint64(ts), r.epoch)
				if err != nil {
					t.Errorf("producer %d: %v", id, err)
				}
				r.starts[id*n+i], samples[id*n+i] = begin, elapsed
			}
		})
	}
	close(start)
	var begin, end time.Duration
	if r.mode == duringBurst {
		<-pop
		begin, end = r.drain()
	}
	workers.Wait()
	r.handoff.FlushForTest(t)
	if r.mode == afterBurst {
		begin, end = r.drain()
	}
	if r.mode != stalled && len(r.batch) != len(samples) {
		t.Fatalf("drained %d of %d", len(r.batch), len(samples))
	}
	// A scheduled drain can miss a short burst. Check the actual callback
	// intervals instead of assuming concurrent goroutines imply overlap.
	if r.mode == duringBurst {
		for i, start := range r.starts {
			if start < end && start+samples[i] > begin {
				r.overlaps++
				break
			}
		}
	}
	r.release()
	return end - begin
}

func (r *queueReplay) check(t testing.TB, offered int) {
	t.Helper()
	require.Equal(t, cap(r.batch), r.queue.Size())
	want := 0
	if r.mode == stalled {
		want = offered
	}
	require.Equal(t, uint64(want), r.queue.DroppedTotal())
	var attributed int64
	for _, drop := range r.queue.DrainDropped(nil) {
		attributed += drop.Count
	}
	require.Equal(t, int64(want), attributed)
}

// Count returns to the real datasource pool only in the correctness test.
type countedSource struct {
	datasource.DataSource
	released atomic.Int64
}

func (s *countedSource) Release(item any) {
	s.released.Add(1)
	s.DataSource.Release(item)
}

func TestSubscriberQueueReplay(t *testing.T) {
	const batch = 64
	for _, mode := range []drainMode{afterBurst, duringBurst, stalled} {
		for _, transport := range []string{"direct", "shared", "perTracer"} {
			t.Run(string(mode)+"/"+transport, func(t *testing.T) {
				r := newQueueReplay(t, 4, batch, mode, transport)
				for _, source := range r.sources {
					source.DataSource = &countedSource{DataSource: source.DataSource}
				}
				for i := range 3 {
					r.round(t, (i+1)*batch, make([]time.Duration, batch))
				}
				r.check(t, 3*batch)
				r.drain()
				require.Len(t, r.batch, batch)
				for i, event := range r.batch {
					require.Equal(t, "container-"+strconv.Itoa(i%4), event.ContainerID)
					require.Equal(t, uint32(i%4+1), event.ProcessID)
					require.Equal(t, []utils.EventType{utils.ExecveEventType, utils.OpenEventType}[i%2], event.EventType)
					if i > 0 {
						require.True(t, event.Timestamp.After(r.batch[i-1].Timestamp))
					}
					raw := event.Event.(*utils.DatasourceEvent)
					ts, err := r.sources[i%4].timestamp.Uint64(raw.Data)
					require.NoError(t, err)
					want := i + 1
					if mode != stalled {
						want += 3 * batch
					}
					require.Equal(t, uint64(want), ts, "a queued copy must survive input reuse")
				}
				r.release()
				for _, source := range r.sources {
					require.Equal(t, int64(4*batch/len(r.sources)), source.DataSource.(*countedSource).released.Load())
				}
			})
		}
	}
}

func BenchmarkSubscriberQueue(b *testing.B) {
	for _, batch := range []int{256, 15000} {
		for _, producers := range []int{1, 4} {
			for _, mode := range []drainMode{afterBurst, duringBurst} {
				b.Run(fmt.Sprintf("%s/producers=%d/batch=%d", mode, producers, batch), func(b *testing.B) {
					benchmarkSubscriberQueue(b, producers, batch, mode, "direct")
				})
			}
		}
	}
	b.Run("stalled/producers=4/batch=15000", func(b *testing.B) {
		benchmarkSubscriberQueue(b, 4, 15000, stalled, "direct")
	})
}

func BenchmarkSubscriberHandoff(b *testing.B) {
	for _, batch := range []int{256, 15000} {
		for _, transport := range []string{"direct", "shared", "perTracer"} {
			b.Run(fmt.Sprintf("batch=%d/%s", batch, transport), func(b *testing.B) {
				benchmarkSubscriberQueue(b, 4, batch, duringBurst, transport)
			})
		}
	}
}

func benchmarkSubscriberQueue(b *testing.B, producers, batch int, mode drainMode, transport string) {
	r := newQueueReplay(b, producers, batch, mode, transport)
	// Retain whole rounds. Keep the slowest callback from each so a
	// single long wait per 15,000 events cannot disappear below p99.9.
	const limit = 1 << 20
	rounds := limit / batch
	samples := make([]time.Duration, rounds*batch)
	var drain time.Duration
	var count int
	for b.Loop() {
		i := count % rounds * batch
		drain += r.round(b, (count+1)*batch, samples[i:i+batch])
		count++
	}
	r.check(b, count*batch)
	peaks := make([]time.Duration, min(count, rounds))
	for i := range peaks {
		peaks[i] = slices.Max(samples[i*batch : (i+1)*batch])
	}
	samples = samples[:len(peaks)*batch]
	slices.Sort(peaks)
	slices.Sort(samples)
	b.ReportMetric(float64(samples[len(samples)-1-len(samples)/100]), "p99-ns")
	b.ReportMetric(float64(samples[len(samples)-1-len(samples)/1000]), "p99.9-ns")
	b.ReportMetric(float64(peaks[(len(peaks)-1)/2]), "median-peak-ns")
	b.ReportMetric(float64(count*batch)/b.Elapsed().Seconds(), "callbacks/s")
	b.ReportMetric(float64(r.queue.DroppedTotal())/float64(count), "drops/batch")
	if mode != stalled {
		b.ReportMetric(float64(drain)/float64(count), "ns/pop")
	}
	if mode == duringBurst {
		b.ReportMetric(100*float64(r.overlaps)/float64(count), "overlap-%")
	}
}
