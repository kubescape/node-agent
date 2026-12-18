// Package detection implements bounded event-time windows. Engine budgets
// and serializes updates per key. Callers using a window directly must
// provide their own synchronization and capacity limits.
package detection

import (
	"errors"
	"time"
)

// Observation is one qualifying event. Timestamp is a nonnegative event
// timestamp in nanoseconds. The source must validate its clock before use.
// Member identifies a distinct value and is ignored by Threshold.
type Observation struct {
	Timestamp int64
	Member    uint64
}

// Result is an immutable snapshot for this observation. CappedCount equals N
// for any count >= N. The zero result identifies an ignored observation
// (negative timestamp or outside the current window).
type Result struct {
	CappedCount int64
	Triggered   bool
}

// The caller must enforce the configured memory budget before construction.
// Both windows reserve space for all N entries up front.
func validate(n int, width time.Duration) error {
	if n <= 0 {
		return errors.New("detection: threshold must be positive")
	}
	if width <= 0 {
		return errors.New("detection: window must be positive")
	}
	return nil
}

// The window is (latest - width, latest]. Only nonnegative timestamps
// participate, so subtraction is safe even at the limits of int64.
type window struct {
	latest int64
	width  int64
}

func (w *window) advance(t int64) (cutoff int64, accept bool) {
	w.latest = max(w.latest, t)
	cutoff = w.latest - w.width
	return cutoff, t >= 0 && t > cutoff
}
