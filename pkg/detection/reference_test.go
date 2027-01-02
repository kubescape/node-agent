package detection

import (
	"math/rand/v2"
	"testing"
	"time"
)

// Keep every accepted event. Recompute cardinalities from scratch at each
// watermark, including repeated members and timestamps discarded by the engine.
func checkAgainstHistory(t *testing.T, n int, width time.Duration, trace []Observation) {
	t.Helper()
	count, distinct := newWindows(t, n, width)
	var history []Observation
	var latest int64
	ids := make(map[uint64]bool)
	for i, obs := range trace {
		latest = max(latest, obs.Timestamp)
		var wantCount, wantDistinct Result
		if obs.Timestamp >= 0 && latest-obs.Timestamp < int64(width) {
			clear(ids)
			active := 0
			for _, prev := range history {
				if latest-prev.Timestamp < int64(width) {
					active++
					ids[prev.Member] = true
				}
			}
			wantCount = Result{int64(min(n, active+1)), active == n-1}
			before := len(ids)
			ids[obs.Member] = true
			wantDistinct = Result{int64(min(n, len(ids))), before < n && len(ids) >= n}
			history = append(history, obs)
		}
		gotCount, gotDistinct := count.Observe(obs), distinct.Observe(obs)
		if gotCount != wantCount || gotDistinct != wantDistinct {
			t.Fatalf("N=%d W=%v step=%d obs=%+v latest=%d: count %+v want %+v, distinct %+v want %+v", n, width, i, obs, latest, gotCount, wantCount, gotDistinct, wantDistinct)
		}
	}
}

func TestAgainstHistory(t *testing.T) {
	rng := rand.New(rand.NewPCG(42, 307))
	for _, n := range []int{1, 2, 3, 10, 50, 100, 256} {
		for _, width := range []time.Duration{1, 10, 100, 1000} {
			trace := make([]Observation, 1200)
			for i := range trace {
				trace[i] = Observation{int64(i) - rng.Int64N(32), rng.Uint64N(uint64(2 * n))}
			}
			checkAgainstHistory(t, n, width, trace)
		}
	}
}

func FuzzWindow(f *testing.F) {
	f.Add(uint8(2), uint8(9), []byte{0, 1, 8, 2, 5, 3, 9, 4, 15, 5, 4, 6})
	f.Add(uint8(1), uint8(9), []byte{0, 1, 9, 1, 11, 2, 6, 1, 17, 2, 19, 3})
	f.Fuzz(func(t *testing.T, n, width uint8, data []byte) {
		// Bound the quadratic reference calculation separately from the window.
		trace := make([]Observation, min(len(data)/2, 512))
		for i := range trace {
			trace[i] = Observation{int64(data[2*i]), uint64(data[2*i+1])}
		}
		checkAgainstHistory(t, int(n)+1, time.Duration(width)+1, trace)
	})
}
