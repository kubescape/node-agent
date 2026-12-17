package tracers_test

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/containerwatcher"
	v2 "github.com/kubescape/node-agent/pkg/containerwatcher/v2"
	"github.com/kubescape/node-agent/pkg/containerwatcher/v2/tracers"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/require"
)

type blockedEnricher struct {
	unblock chan struct{}
	calls   int
}

func (e *blockedEnricher) SubmitEnrichmentTask(event utils.EnrichEvent, _ []uint64, callback containerwatcher.ResultCallback, id string, pid uint32) {
	e.calls++
	<-e.unblock
	callback(event, id, pid)
}

func TestSubscriberHandoffBlockedEnrichment(t *testing.T) {
	for _, mode := range []string{"shared", "perTracer"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				q := v2.NewOrderedEventQueue(time.Second, 8)
				cfg := config.SubscriberQueueConfig{Mode: mode, Slots: 3, MaxBytes: 1 << 20}
				h, err := tracers.NewSubscriberHandoff(ctx, cfg, q.RecordSubscriberDrop)
				require.NoError(t, err)
				defer h.Close()
				enricher := &blockedEnricher{unblock: make(chan struct{})}
				resume := sync.OnceFunc(func() { close(enricher.unblock) })
				defer resume()
				exec := newReplaySource(t, q, 0, utils.ExecveEventType, h, enricher)
				ssh := newReplaySource(t, q, 1, utils.SSHEventType, h, nil)
				counter := &countedSource{DataSource: exec.DataSource}
				exec.DataSource = counter
				emit := func(source *replaySource, ts uint64) {
					_, _, err := source.emit(ts, time.Now())
					require.NoError(t, err)
				}
				emit(exec, 1)
				synctest.Wait()
				require.Equal(t, 1, enricher.calls)
				// One dispatch is blocked. Fill every waiting slot for exec,
				// then verify the next copy is rejected synchronously.
				slots := 1
				if mode == "shared" {
					slots = cfg.Slots
				}
				for i := range slots + 1 {
					emit(exec, uint64(i+2))
				}
				require.Equal(t, int64(1), counter.released.Load())
				require.Equal(t, []v2.DroppedEvents{{EventType: utils.ExecveEventType, ContainerID: "container-0", Reason: "subscriber_queue_full", Count: 1}}, q.DrainDropped(nil))
				emit(ssh, 100)
				synctest.Wait()
				if mode == "perTracer" {
					require.Equal(t, 1, q.Size(), "SSH must make progress while exec blocks")
					require.Empty(t, q.DrainDropped(nil))
				} else {
					require.Zero(t, q.Size())
					require.Equal(t, []v2.DroppedEvents{{EventType: utils.SSHEventType, ContainerID: "container-1", Reason: "subscriber_queue_full", Count: 1}}, q.DrainDropped(nil))
				}

				cancel()
				resume()
				h.Close()
				emit(exec, 101) // late subscription after tracer cancellation
				require.Equal(t, 1, enricher.calls)
				require.Equal(t, []v2.DroppedEvents{{EventType: utils.ExecveEventType, ContainerID: "container-0", Reason: "subscriber_queue_shutdown", Count: int64(slots + 1)}}, q.DrainDropped(nil))
				require.Equal(t, int64(slots+2), counter.released.Load())
				for _, item := range q.PopBatch(8, nil) {
					item.Event.Release()
				}
				require.Equal(t, int64(slots+3), counter.released.Load())
			})
		})
	}
}

func TestSubscriberHandoffRejectsBytesAndReleasesFilteredCopies(t *testing.T) {
	for _, kind := range []utils.EventType{utils.ExecveEventType, utils.OpenEventType} {
		t.Run(string(kind), func(t *testing.T) {
			q := v2.NewOrderedEventQueue(time.Second, 1)
			cfg := config.SubscriberQueueConfig{Mode: "shared", Slots: 4, MaxBytes: 2048}
			h, err := tracers.NewSubscriberHandoff(t.Context(), cfg, q.RecordSubscriberDrop)
			require.NoError(t, err)
			defer h.Close()
			s := newReplaySource(t, q, 0, kind, h, nil)
			counter := &countedSource{DataSource: s.DataSource}
			s.DataSource = counter
			code := int32(1)
			if kind == utils.OpenEventType {
				code = -1
			}
			require.NoError(t, s.GetField("error_raw").PutInt32(s.packet, code))
			_, _, err = s.emit(1, time.Now())
			require.NoError(t, err)
			h.FlushForTest(t)
			require.Equal(t, int64(1), counter.released.Load())
			require.Zero(t, q.DroppedTotal(), "filtered events are not queue drops")
			require.NoError(t, s.GetField("error_raw").PutInt32(s.packet, 0))
			require.NoError(t, s.GetField("payload").PutString(s.packet, string(make([]byte, 4096))))
			_, _, err = s.emit(2, time.Now())
			require.NoError(t, err)
			require.Equal(t, int64(2), counter.released.Load())
			require.Equal(t, uint64(1), q.DroppedTotal())
			require.Zero(t, q.Size())
		})
	}
}

func TestSubscriberHandoffConcurrentClose(t *testing.T) {
	const producers, events = 4, 200
	q := v2.NewOrderedEventQueue(time.Second, producers*events)
	h, err := tracers.NewSubscriberHandoff(t.Context(), config.SubscriberQueueConfig{Mode: "shared", Slots: 16, MaxBytes: 1 << 20}, q.RecordSubscriberDrop)
	require.NoError(t, err)
	var workers sync.WaitGroup
	var counters []*countedSource
	start := make(chan struct{})
	for i := range producers {
		s := newReplaySource(t, q, i, utils.OpenEventType, h, nil)
		counter := &countedSource{DataSource: s.DataSource}
		s.DataSource = counter
		counters = append(counters, counter)
		workers.Go(func() {
			<-start
			for j := range events {
				if j == events/2 {
					h.Close()
				}
				if _, _, err := s.emit(uint64(j+1), time.Now()); err != nil {
					t.Error(err)
				}
			}
		})
	}
	close(start)
	workers.Wait()
	h.Close()
	require.Equal(t, uint64(producers*events), q.DroppedTotal()+uint64(q.Size()))
	for _, item := range q.PopBatch(producers*events, nil) {
		item.Event.Release()
	}
	for _, counter := range counters {
		require.Equal(t, int64(events), counter.released.Load())
	}
}

func TestSubscriberHandoffRejectsArrayAtInitialization(t *testing.T) {
	q := v2.NewOrderedEventQueue(time.Second, 1)
	h, err := tracers.NewSubscriberHandoff(t.Context(), config.SubscriberQueueConfig{Mode: "shared", Slots: 1, MaxBytes: 4096}, q.RecordSubscriberDrop)
	require.NoError(t, err)
	defer h.Close()
	ds, err := datasource.New(datasource.TypeArray, "array")
	require.NoError(t, err)
	source := &replaySource{DataSource: ds}
	ctx := replayContext{source: source}
	op := tracers.SubscriberOperatorForTest(utils.OpenEventType, q, h, nil)
	_, err = op.InstantiateDataOperator(ctx, nil)
	require.ErrorContains(t, err, "requires a single-packet datasource")
	require.Nil(t, source.callback)
	require.Zero(t, q.DroppedTotal())
}
