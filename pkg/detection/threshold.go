package detection

import "time"

// Threshold counts occurrences, including events with equal timestamps.
// Retaining the N newest times suffices: discarded events expire no later
// than the oldest retained event. The ring is sorted from oldest to newest.
type Threshold struct {
	window      window
	times       []int64
	head, count int
}

// NewThreshold creates a window that triggers when N occurrences are present.
func NewThreshold(n int, width time.Duration) (*Threshold, error) {
	if err := validate(n, width); err != nil {
		return nil, err
	}
	return newThreshold(n, width), nil
}

func newThreshold(n int, width time.Duration) *Threshold {
	return &Threshold{window: window{width: int64(width)}, times: make([]int64, n)}
}

func (s *Threshold) reset() {
	s.window.latest, s.head, s.count = 0, 0, 0
}

func (s *Threshold) pop() {
	s.head++
	if s.head == len(s.times) {
		s.head = 0
	}
	s.count--
}

// Observe updates the window and reports a crossing only if the count after
// expiry was below N. In-order insertions are amortized O(1). A late event
// shifts only the newer entries and costs at most O(N).
func (s *Threshold) Observe(obs Observation) Result {
	cutoff, ok := s.window.advance(obs.Timestamp)
	if !ok {
		return Result{}
	}
	for s.count > 0 && s.times[s.head] <= cutoff {
		s.pop()
	}

	n := len(s.times)
	full := s.count == n
	if full {
		if obs.Timestamp <= s.times[s.head] {
			return Result{CappedCount: int64(n)}
		}
		s.pop()
	}

	at := s.head + s.count
	if at >= n {
		at -= n
	}
	if obs.Timestamp < s.window.latest {
		for range s.count {
			prev := at - 1
			if prev < 0 {
				prev = n - 1
			}
			if s.times[prev] <= obs.Timestamp {
				break
			}
			s.times[at] = s.times[prev]
			at = prev
		}
	}
	s.times[at] = obs.Timestamp
	s.count++
	return Result{CappedCount: int64(s.count), Triggered: !full && s.count == n}
}
