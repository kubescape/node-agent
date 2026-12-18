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
// state is the harmful direction, so the clock checks every read against the
// previous one, and once it has seen the wall clock go backward it reports 0
// ("unknown") from then on. That switches the guard off and exits are deleted
// unconditionally, as they are without a clock. A forward step keeps the order
// of creation and exit and needs no handling.
//
// Two things count as going backward:
//   - the wall clock reads earlier than at the previous read, whatever the size
//     of the difference;
//   - the wall clock advanced less than the monotonic clock by more than
//     wallClockStepTolerance plus the slew allowance. This catches a step that
//     the time between two reads hides from the first check.
//
// A step smaller than that tolerance, taken between two reads that are further
// apart than the step, is not detected.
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

// wallClockStepTolerance is how far the wall clock may fall behind the
// monotonic clock between two reads without it being treated as a step. It
// covers the granularity of the two readings (a clock tick each, up to 15.6ms
// on Windows). A false detection only switches the guard off, so it is kept
// small.
const wallClockStepTolerance = 50 * time.Millisecond

// wallClockSlewDivisor is the slew allowance as a fraction of the time since
// the previous read: one thousandth, twice the 500 ppm at which a wall clock is
// normally slewed. Slewing never makes the wall clock go backward.
const wallClockSlewDivisor = 1000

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

	if wallDelta < 0 || wallDelta < monoDelta-int64(wallClockStepTolerance)-monoDelta/wallClockSlewDivisor {
		c.steppedBack = true
	}
	if c.steppedBack || wallNs <= 0 {
		return 0
	}

	return uint64(wallNs)
}
