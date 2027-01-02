package detection

import (
	"math"
	"testing"
	"time"
)

func newWindows(t testing.TB, n int, width time.Duration) (*Threshold, *Distinct) {
	t.Helper()
	count, err := NewThreshold(n, width)
	if err != nil {
		t.Fatal(err)
	}
	distinct, err := NewDistinct(n, width)
	if err != nil {
		t.Fatal(err)
	}
	return count, distinct
}

func TestInvalidConfig(t *testing.T) {
	for _, tc := range []struct {
		n     int
		width time.Duration
	}{{0, 1}, {-1, 1}, {1, 0}, {1, -1}} {
		if _, err := NewThreshold(tc.n, tc.width); err == nil {
			t.Errorf("Threshold accepted %+v", tc)
		}
		if _, err := NewDistinct(tc.n, tc.width); err == nil {
			t.Errorf("Distinct accepted %+v", tc)
		}
	}
}

func TestWindow(t *testing.T) {
	type step struct {
		at              int64
		id              uint64
		count, distinct Result
	}
	ignored := Result{}
	one, two, three := Result{1, false}, Result{2, false}, Result{3, false}
	first, second, third := Result{1, true}, Result{2, true}, Result{3, true}
	for _, tc := range []struct {
		name  string
		n     int
		steps []step
	}{
		{"late crossing and rearm at the boundary", 3, []step{
			{0, 1, one, one},
			{8, 2, two, two},
			{5, 3, third, third},
			{9, 4, three, three},
			{15, 5, third, third},
			{4, 6, ignored, ignored},
			{5, 7, ignored, ignored},
			{16, 7, three, three},
			{30, 8, one, one},
		}},
		{"repeat refreshes even if dedup would drop it", 2, []step{
			{0, 1, one, one},
			{9, 1, second, one},
			{11, 2, second, second},
			{6, 1, two, two},
			{17, 2, two, two},
			{19, 3, two, second},
		}},
		{"ties and zero identities", 2, []step{
			{0, 0, one, one},
			{0, 0, second, one},
			{0, 1, two, second},
			{0, 2, two, two},
			{1, 2, two, two},
			{10, 0, second, second},
		}},
		{"single and clock limits", 1, []step{
			{-1, 1, ignored, ignored},
			{0, 1, first, first},
			{9, 1, one, one},
			{2, 2, one, one},
			{19, 1, first, first},
			{math.MaxInt64, math.MaxUint64, first, first},
			{math.MinInt64, 1, ignored, ignored},
			{math.MaxInt64 - 1, 0, one, one},
		}},
		{"continue refreshing a full set", 2, []step{
			{0, 1, one, one},
			{1, 2, second, second},
			{8, 1, two, two},
			{9, 2, two, two},
			{12, 1, two, two},
			{18, 1, two, two},
			{19, 1, two, one},
			{20, 3, two, second},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			count, distinct := newWindows(t, tc.n, 10)
			for i, s := range tc.steps {
				obs := Observation{s.at, s.id}
				if got := count.Observe(obs); got != s.count {
					t.Errorf("step %d %+v: count %+v, want %+v", i, obs, got, s.count)
				}
				if got := distinct.Observe(obs); got != s.distinct {
					t.Errorf("step %d %+v: distinct %+v, want %+v", i, obs, got, s.distinct)
				}
			}
		})
	}
}

func TestWindowStorage(t *testing.T) {
	const n = 100
	count, distinct := newWindows(t, n, 200)
	var ts int64
	allocs := testing.AllocsPerRun(100, func() {
		for i := range 512 {
			obs := Observation{ts - int64(i%7)*3, uint64(i % 171)}
			count.Observe(obs)
			distinct.Observe(obs)
			ts++
		}
		ts += 300 // expire the entire window between runs
	})
	if allocs != 0 {
		t.Errorf("got %v allocations per run, want zero", allocs)
	}
	if cap(count.times) != n || cap(distinct.members) != n {
		t.Errorf("unexpected capacities %d, %d", cap(count.times), cap(distinct.members))
	}
}
