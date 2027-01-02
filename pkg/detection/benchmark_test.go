package detection

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

// Compare the ring with keeping timestamps in a contiguous sorted slice.
// Both retain the newest N timestamps and accept out-of-order observations.
type sortedThreshold struct {
	window window
	times  []int64
}

func (s *sortedThreshold) Observe(obs Observation) Result {
	t := obs.Timestamp
	cutoff, ok := s.window.advance(t)
	if !ok {
		return Result{}
	}
	times := s.times
	remove := 0
	for remove < len(times) && times[remove] <= cutoff {
		remove++
	}
	full := remove == 0 && len(times) == cap(times)
	if full {
		if t <= times[0] {
			return Result{CappedCount: int64(len(times))}
		}
		remove = 1
	}
	times = slices.Delete(times, 0, remove)
	i := len(times)
	if t < s.window.latest {
		i, _ = slices.BinarySearch(times, t)
	}
	s.times = slices.Insert(times, i, t)
	return Result{CappedCount: int64(len(s.times)), Triggered: !full && len(s.times) == cap(s.times)}
}

func BenchmarkWindow(b *testing.B) {
	for _, n := range []int{2, 10, 50, 100, 256} {
		for _, pattern := range []string{"ordered", "late", "repeat"} {
			for _, impl := range []string{"threshold-ring", "threshold-slice", "distinct-slice"} {
				if pattern == "repeat" && impl != "distinct-slice" {
					continue
				}
				b.Run(fmt.Sprintf("%s/N=%d/%s", pattern, n, impl), func(b *testing.B) {
					count, distinct := newWindows(b, n, time.Minute)
					var observe func(Observation) Result
					switch impl {
					case "threshold-ring":
						observe = count.Observe
					case "threshold-slice":
						other := &sortedThreshold{window: window{width: int64(time.Minute)}, times: make([]int64, 0, n)}
						observe = other.Observe
					case "distinct-slice":
						observe = distinct.Observe
					}
					// Pre-fill to measure saturated updates. In the late case
					// every fourth timestamp lags by N/2 nanoseconds.
					var obs Observation
					for i := range n {
						obs = Observation{int64(i), uint64(i)}
						observe(obs)
					}
					repeat, late := pattern == "repeat", pattern == "late"
					b.ReportAllocs()
					i := int64(n)
					for b.Loop() {
						obs.Timestamp = i
						if late && i%4 == 0 {
							obs.Timestamp -= int64(n / 2)
						}
						if !repeat {
							obs.Member = uint64(i)
						}
						observe(obs)
						i++
					}
				})
			}
		}
	}
}
