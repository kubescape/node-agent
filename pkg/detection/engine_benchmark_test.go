package detection

import (
	"fmt"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

func BenchmarkEngine(b *testing.B) {
	for _, shards := range []int{1, 16, 64, 256} {
		for _, tc := range []struct {
			name   string
			kind   Kind
			groups uint64
		}{
			{"hot", CountEvents, 1},
			{"groups", CountEvents, 1024},
			{"distinct", CountDistinct, 1024},
		} {
			b.Run(fmt.Sprintf("%s/shards=%d", tc.name, shards), func(b *testing.B) {
				l := testLimits()
				l.Shards = shards
				e := testEngine(b, l)
				s := testScope(b, e, "container")
				d := testRule(b, e, "r", 1, Definition{Name: "a", Kind: tc.kind, Threshold: 100, Window: time.Minute}).Detector("a")
				// Pre-fill all windows. All workers share a scope, but start
				// at different offsets and generate disjoint member IDs.
				for g := range tc.groups {
					for i := range uint64(100) {
						observe(b, d, s, UintGroup(g), Observation{Member: i})
					}
				}
				var workers atomic.Uint64
				b.ReportAllocs()
				b.ResetTimer()
				b.RunParallel(func(pb *testing.PB) {
					id := workers.Add(1)
					offset := id * 137
					for i := uint64(1); pb.Next(); i++ {
						g := UintGroup((offset + i) % tc.groups)
						if _, err := d.Observe(s, g, Observation{Timestamp: int64(i), Member: id<<48 | i}); err != nil {
							b.Error(err)
							return
						}
					}
				})
			})
		}
	}
}

// BenchmarkRetainedHeap measures the heap delta across a fresh engine at
// capacity. Run in isolation with -cpu=1 -benchtime=1x. The process-wide
// sample is diagnostic and intentionally has no pass/fail threshold.
func BenchmarkRetainedHeap(b *testing.B) {
	const keys = 8192
	heap := func() int64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	for _, n := range []int{2, 100, 300, 512} {
		for _, kind := range []Kind{CountEvents, CountDistinct} {
			b.Run(fmt.Sprintf("%s/N=%d", kind, n), func(b *testing.B) {
				l := testLimits()
				l.Shards, l.MaxKeysPerRule, l.MaxKeysPerScope, l.MaxBytes = 64, keys, keys, 128<<20
				var retained, charged int64
				for b.Loop() {
					before := heap()
					e := testEngine(b, l)
					s := testScope(b, e, "container")
					d := testRule(b, e, "rule", 1, Definition{Name: "detector", Kind: kind, Threshold: n, Window: time.Minute}).Detector("detector")
					for i := range keys {
						if _, err := d.Observe(s, IntGroup(int64(i)), Observation{}); err != nil {
							b.Fatal(err)
						}
					}
					retained += heap() - before
					charged += e.Stats().Bytes
					runtime.KeepAlive(e)
				}
				b.ReportMetric(0, "ns/op")
				b.ReportMetric(float64(retained)/float64(keys*b.N), "heap-B/key")
				b.ReportMetric(float64(charged)/float64(keys*b.N), "charged-B/key")
			})
		}
	}
}

// Compare eviction in a full scope with rejection when no single key
// can free both the required rule slot and the required scope slot.
func BenchmarkEnginePressure(b *testing.B) {
	for _, reject := range []bool{false, true} {
		b.Run(fmt.Sprintf("reject=%t", reject), func(b *testing.B) {
			l := testLimits()
			l.MaxKeysPerRule, l.MaxKeysPerScope = 128, 128
			e := testEngine(b, l)
			d := testDetector(b, e, "r")
			s := testScope(b, e, "s")
			for i := range 128 {
				observe(b, d, s, IntGroup(int64(i)), Observation{})
			}
			var want error
			if reject {
				other := testDetector(b, e, "other")
				s = testScope(b, e, "other")
				for i := range 128 {
					observe(b, other, s, IntGroup(int64(i)), Observation{})
				}
				want = ErrRuleLimit
			}
			var workers atomic.Uint64
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				offset := workers.Add(1) << 48
				for i := uint64(1); pb.Next(); i++ {
					if _, err := d.Observe(s, UintGroup(offset+i), Observation{}); err != want {
						b.Errorf("got %v, want %v", err, want)
						return
					}
				}
			})
		})
	}
}
