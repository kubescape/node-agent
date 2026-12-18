package processtreecreator

import (
	"sync"
	"time"
)

// wallClock is the exit-arrival clock on platforms that have no boot-relative
// process start time (see boottime_other.go). It reports the wall clock in
// nanoseconds since the Unix epoch, the domain of the process creation time on
// those platforms.
//
// A wall clock can be set backward. A process created before such a step would
// then carry a creation time later than the arrival of its own exit, and the
// delayed-deletion guard in exitByPid would keep a dead node. Retaining stale
// state is the harmful direction, so the clock compares the wall clock with the
// monotonic clock on every read, and once it has seen the wall clock go
// backward it reports 0 ("unknown") from then on. That switches the guard off
// and exits are deleted unconditionally, as they are without a clock. A forward
// step keeps the order of creation and exit and needs no handling.
//
// It is kept in a file without a build constraint so that its tests run on
// every platform.
type wallClock struct {
	mu sync.Mutex
	// sample returns the wall clock in nanoseconds since the Unix epoch and a
	// monotonic reading in nanoseconds. Injectable for tests.
	sample      func() (wallNs, monoNs int64)
	lastWallNs  int64
	lastMonoNs  int64
	steppedBack bool
}

// wallClockStepTolerance is the difference between the wall and the monotonic
// clock that is not treated as a step, plus one thousandth of the time since
// the previous read, which covers the rate at which a wall clock is slewed.
const wallClockStepTolerance = time.Second

func newWallClock() *wallClock {
	base := time.Now()
	c := &wallClock{sample: func() (int64, int64) {
		now := time.Now()
		return now.UnixNano(), int64(now.Sub(base))
	}}
	c.lastWallNs, c.lastMonoNs = c.sample()

	return c
}

// nowNs returns the wall clock in nanoseconds since the Unix epoch, or 0 once
// the wall clock has been seen to go backward.
func (c *wallClock) nowNs() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()

	wallNs, monoNs := c.sample()
	monoDelta := monoNs - c.lastMonoNs
	wallDelta := wallNs - c.lastWallNs
	c.lastWallNs, c.lastMonoNs = wallNs, monoNs

	if wallDelta < monoDelta-int64(wallClockStepTolerance)-monoDelta/1000 {
		c.steppedBack = true
	}
	if c.steppedBack || wallNs <= 0 {
		return 0
	}

	return uint64(wallNs)
}
