package containerwatcher

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/cespare/xxhash/v2"
	"github.com/kubescape/node-agent/pkg/dedupcache"
	"github.com/kubescape/node-agent/pkg/detection"
	"github.com/kubescape/node-agent/pkg/detection/plan"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/utils"
)

// Replay in arrival order. The cache uses arrival time in 64 ms buckets,
// while detection windows use the kernel timestamp on the open event.
type replayOpen struct {
	event   *utils.StructEvent
	arrival time.Duration
}

func openTrace(paths int, flags uint32) []replayOpen {
	// StructEvent stores the raw and decoded forms independently.
	var decoded []string
	switch flags & utils.O_ACCMODE {
	case utils.O_RDONLY:
		decoded = append(decoded, "O_RDONLY")
	case utils.O_WRONLY:
		decoded = append(decoded, "O_WRONLY")
	case utils.O_RDWR:
		decoded = append(decoded, "O_RDWR")
	}
	if flags&utils.O_CLOEXEC != 0 {
		decoded = append(decoded, "O_CLOEXEC")
	}
	trace := make([]replayOpen, 2048)
	for i := range trace {
		at := time.Duration(i) * time.Millisecond
		trace[i] = replayOpen{
			event: &utils.StructEvent{
				EventType: utils.OpenEventType, Timestamp: int64(at), Pid: 42,
				Path: fmt.Sprintf("/workspace/file-%04d", i%paths), FlagsRaw: flags, Flags: decoded,
			},
			arrival: at,
		}
	}
	return trace
}

type replayStats struct {
	duplicates, updates, crossings int
}

type openObserver func(*utils.StructEvent, int64) (updated, crossed bool)

// Model one process and one container. Compare standalone windows with
// the compiled write filter, typed keys and sharded engine.
func writableOpens(t testing.TB, mode string, n int, width time.Duration) openObserver {
	t.Helper()
	switch mode {
	case "baseline":
		return nil
	case "compiled":
		engine, err := detection.NewEngine(detection.Limits{
			Shards: 64, MaxThreshold: n, MaxWindow: width, MaxKeyBytes: 256,
			MaxKeysPerScope: 1, MaxKeysPerRule: 1, MaxBytes: 1 << 20,
		})
		if err != nil {
			t.Fatal(err)
		}
		scope, err := engine.OpenScope("container:replay")
		if err != nil {
			t.Fatal(err)
		}
		rule, err := plan.ApplyRule(engine, "replay", 1, []plan.Declaration{{
			Name: "paths", Type: detection.CountDistinct, EventType: utils.OpenEventType,
			Scope: "container", GroupBy: "event.pid", DistinctBy: "event.path",
			When:      []plan.Condition{{Field: "event.flags", Op: "in", Value: []string{"O_WRONLY", "O_RDWR"}}},
			Threshold: n, Window: width,
		}})
		if err != nil {
			t.Fatal(err)
		}
		d := rule.Detector("paths")
		return func(e *utils.StructEvent, ts int64) (bool, bool) {
			r, err := d.Observe(scope, e, ts)
			if err != nil {
				t.Fatal(err)
			}
			return r.CappedCount > 0, r.Triggered
		}
	case "threshold":
		counter, err := detection.NewThreshold(n, width)
		if err != nil {
			t.Fatal(err)
		}
		return func(e *utils.StructEvent, ts int64) (bool, bool) {
			if !writeAccess(e) {
				return false, false
			}
			r := counter.Observe(detection.Observation{Timestamp: ts})
			return r.CappedCount > 0, r.Triggered
		}
	case "distinct":
		paths, err := detection.NewDistinct(n, width)
		if err != nil {
			t.Fatal(err)
		}
		return func(e *utils.StructEvent, ts int64) (bool, bool) {
			if !writeAccess(e) {
				return false, false
			}
			r := paths.Observe(detection.Observation{Timestamp: ts, Member: xxhash.Sum64String(e.GetPath())})
			return r.CappedCount > 0, r.Triggered
		}
	default:
		t.Fatalf("unknown replay mode %q", mode)
		return nil
	}
}

func writeAccess(e *utils.StructEvent) bool {
	mode := e.GetFlagsRaw() & utils.O_ACCMODE
	return mode == utils.O_WRONLY || mode == utils.O_RDWR
}

// Use the watcher's actual key and TTL. The optional observer sees events
// before duplicate suppression, without changing production dispatch.
func replayOpens(trace []replayOpen, offset time.Duration, cache *dedupcache.DedupCache, observe openObserver) replayStats {
	var stats replayStats
	for _, item := range trace {
		if cache != nil {
			key, ttl, ok := computeEventDedupKey(&events.EnrichedEvent{Event: item.event, MountNamespaceID: 1})
			bucket := uint16((offset + item.arrival) / (64 * time.Millisecond))
			if ok && cache.CheckAndSet(key, ttl, bucket) {
				stats.duplicates++
			}
		}
		if observe != nil {
			updated, crossed := observe(item.event, int64(offset)+item.event.Timestamp)
			if updated {
				stats.updates++
			}
			if crossed {
				stats.crossings++
			}
		}
	}
	return stats
}

func TestOpenReplayBaseline(t *testing.T) {
	trace := openTrace(1, utils.O_RDWR)
	if got := replayOpens(trace, 0, nil, nil); got != (replayStats{}) {
		t.Fatalf("disabled: %+v", got)
	}
	if got := replayOpens(trace, 0, dedupcache.NewDedupCache(18), nil); got != (replayStats{duplicates: len(trace) - 1}) {
		t.Fatalf("enabled: %+v", got)
	}
}

func TestOpenReplayDistinctRefresh(t *testing.T) {
	// A@0, A@9, B@11. In (1s,11s] the second A is essential to cross.
	// Deliver all three together to simulate a backlog.
	open := func(path string, at time.Duration) replayOpen {
		return replayOpen{
			event:   &utils.StructEvent{EventType: utils.OpenEventType, Pid: 42, Path: path, FlagsRaw: utils.O_RDWR, Flags: []string{"O_RDWR"}, Timestamp: int64(at)},
			arrival: 12 * time.Second,
		}
	}
	trace := []replayOpen{open("/A", 0), open("/A", 9*time.Second), open("/B", 11*time.Second)}
	for _, enabled := range []bool{false, true} {
		var cache *dedupcache.DedupCache
		want := replayStats{updates: 3, crossings: 1}
		if enabled {
			cache = dedupcache.NewDedupCache(18)
			want.duplicates = 1
		}
		got := replayOpens(trace, 0, cache, writableOpens(t, "compiled", 2, 10*time.Second))
		if got != want {
			t.Fatalf("dedup=%t got %+v, want %+v", enabled, got, want)
		}
	}
	// Without the refresh the kernel window excludes A, even though both
	// events reached userspace in the same bucket.
	trace = slices.Delete(trace, 1, 2)
	got := replayOpens(trace, 0, nil, writableOpens(t, "compiled", 2, 10*time.Second))
	if got.crossings != 0 {
		t.Fatalf("crossed using arrival time: %+v", got)
	}
}

func TestOpenReplayBurst(t *testing.T) {
	for _, tc := range []struct {
		mode                      string
		flags                     uint32
		paths, updates, crossings int
	}{
		{"distinct", utils.O_RDONLY, 256, 0, 0},
		{"distinct", utils.O_WRONLY, 99, 2048, 0},
		{"distinct", utils.O_RDWR | utils.O_CLOEXEC, 100, 2048, 1},
		{"threshold", utils.O_WRONLY, 1, 2048, 1},
		{"compiled", utils.O_RDONLY, 256, 0, 0},
		{"compiled", utils.O_WRONLY, 99, 2048, 0},
		{"compiled", utils.O_RDWR | utils.O_CLOEXEC, 100, 2048, 1},
	} {
		got := replayOpens(openTrace(tc.paths, tc.flags), 0, dedupcache.NewDedupCache(18), writableOpens(t, tc.mode, 100, time.Minute))
		if got.updates != tc.updates || got.crossings != tc.crossings || got.duplicates == 0 {
			t.Errorf("%+v: got %+v", tc, got)
		}
	}
}

// Measure the synchronous queue handoff separately from replay. The consumer
// drains after each batch, so this is an uncontended baseline. No tracing,
// event copy, enrichment, worker dispatch or rule evaluation is timed here.
func BenchmarkOpenQueue(b *testing.B) {
	for _, size := range []int{256, 15000} {
		b.Run(fmt.Sprintf("batch=%d", size), func(b *testing.B) {
			trace := openTrace(16, utils.O_RDWR)
			q := NewOrderedEventQueue(50*time.Millisecond, size)
			buf := make([]EventEntry, 0, size)
			samples := make([]int64, 65536)
			var drain time.Duration
			var sample int
			for b.Loop() {
				for i := range size {
					event := trace[i%len(trace)].event
					start := time.Now()
					q.AddEventDirect(utils.OpenEventType, event, "container", event.Pid)
					samples[sample%len(samples)] = time.Since(start).Nanoseconds()
					sample++
				}
				start := time.Now()
				buf = q.PopBatch(size, buf)
				drain += time.Since(start)
				if len(buf) != size {
					b.Fatalf("drained %d of %d", len(buf), size)
				}
			}
			samples = samples[:min(sample, len(samples))]
			slices.Sort(samples)
			b.ReportMetric(float64(drain.Nanoseconds())/float64(b.N), "ns/drain")
			b.ReportMetric(float64(samples[len(samples)*99/100]), "p99-add-ns")
			b.ReportMetric(float64(samples[len(samples)*999/1000]), "p99.9-add-ns")
			b.ReportMetric(float64(sample)/b.Elapsed().Seconds(), "events/s")
		})
	}
}

func BenchmarkOpenReplay(b *testing.B) {
	for _, workload := range []struct {
		name  string
		paths int
		flags uint32
	}{
		{"reads", 256, utils.O_RDONLY},
		{"repeats", 8, utils.O_RDWR},
		{"writes", 2048, utils.O_WRONLY},
	} {
		trace := openTrace(workload.paths, workload.flags)
		for _, dedup := range []bool{false, true} {
			for _, mode := range []string{"baseline", "threshold", "distinct", "compiled"} {
				b.Run(fmt.Sprintf("%s/dedup=%t/%s", workload.name, dedup, mode), func(b *testing.B) {
					benchmarkReplay(b, trace, dedup, writableOpens(b, mode, 100, time.Minute))
				})
			}
		}
	}
}

func benchmarkReplay(b *testing.B, trace []replayOpen, dedup bool, observe openObserver) {
	var cache *dedupcache.DedupCache
	if dedup {
		cache = dedupcache.NewDedupCache(18)
	}
	var total replayStats
	var offset time.Duration
	b.ReportAllocs()
	for b.Loop() {
		stats := replayOpens(trace, offset, cache, observe)
		total.duplicates += stats.duplicates
		total.updates += stats.updates
		total.crossings += stats.crossings
		// Independent bursts. Expire the previous window and cache entries.
		offset += 2 * time.Minute
	}
	n := float64(b.N) * float64(len(trace))
	seconds := b.Elapsed().Seconds()
	b.ReportMetric(n/seconds, "events/s")
	b.ReportMetric(float64(total.duplicates)/seconds, "duplicates/s")
	b.ReportMetric(float64(total.updates)/seconds, "updates/s")
	b.ReportMetric(float64(total.crossings)/seconds, "crossings/s")
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/n, "ns/event")
}
