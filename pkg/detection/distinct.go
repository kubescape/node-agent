package detection

import (
	"cmp"
	"slices"
	"time"
)

// Distinct counts members by their last observation. Members are kept in
// ascending timestamp order. Equality is exact on the supplied uint64 IDs.
// If the caller uses fingerprints, collisions can merge different members.
type Distinct struct {
	window  window
	members []Observation
}

// NewDistinct creates a window that triggers when N distinct members are present.
func NewDistinct(n int, width time.Duration) (*Distinct, error) {
	if err := validate(n, width); err != nil {
		return nil, err
	}
	return newDistinct(n, width), nil
}

func newDistinct(n int, width time.Duration) *Distinct {
	return &Distinct{window: window{width: int64(width)}, members: make([]Observation, 0, n)}
}

func (s *Distinct) reset() {
	s.window.latest = 0
	s.members = s.members[:0]
}

// Observe refreshes a member or adds a new one. The newest N last-seen times
// determine the crossing even after saturation. Ties at the cutoff can be
// discarded in either order since they expire together.
func (s *Distinct) Observe(obs Observation) Result {
	cutoff, ok := s.window.advance(obs.Timestamp)
	if !ok {
		return Result{}
	}
	m := s.members
	expired := 0
	for expired < len(m) && m[expired].Timestamp <= cutoff {
		expired++
	}
	if expired > 0 {
		m = slices.Delete(m, 0, expired)
		s.members = m
	}
	full := len(m) == cap(m)
	if full && obs.Timestamp <= m[0].Timestamp {
		return Result{CappedCount: int64(len(m))}
	}

	// Search from the recent end. A late repeat must never move last-seen back.
	i := len(m) - 1
	for i >= 0 && m[i].Member != obs.Member {
		i--
	}
	if i >= 0 {
		if obs.Timestamp <= m[i].Timestamp {
			return Result{CappedCount: int64(len(m))}
		}
		if i == len(m)-1 {
			// A refresh of the newest member leaves the order unchanged.
			m[i].Timestamp = obs.Timestamp
			return Result{CappedCount: int64(len(m))}
		}
		m = slices.Delete(m, i, i+1)
	} else if full {
		m = slices.Delete(m, 0, 1)
	}
	at := len(m)
	if obs.Timestamp < s.window.latest {
		at, _ = slices.BinarySearchFunc(m, obs.Timestamp, func(a Observation, t int64) int { return cmp.Compare(a.Timestamp, t) })
	}
	s.members = slices.Insert(m, at, obs)
	return Result{CappedCount: int64(len(s.members)), Triggered: !full && len(s.members) == cap(s.members)}
}
