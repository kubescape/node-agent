package processtreecreator

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeWallClock returns a wallClock on a fake time source, and the two
// functions that move it: advance moves both clocks, step moves only the wall
// clock, as setting the system time does.
func fakeWallClock() (c *wallClock, advance func(time.Duration), step func(time.Duration)) {
	wallNs := int64(1_700_000_000_000_000_000)
	monoNs := int64(0)
	c = &wallClock{sample: func() (int64, int64) { return wallNs, monoNs }}
	c.lastWallNs, c.lastMonoNs = wallNs, monoNs
	advance = func(d time.Duration) { wallNs += int64(d); monoNs += int64(d) }
	step = func(d time.Duration) { wallNs += int64(d) }

	return c, advance, step
}

func TestWallClock_ReportsEpochNanoseconds(t *testing.T) {
	c := newWallClock()
	before := uint64(time.Now().UnixNano())
	got := c.nowNs()
	after := uint64(time.Now().UnixNano())

	require.NotZero(t, got)
	assert.GreaterOrEqual(t, got, before)
	assert.LessOrEqual(t, got, after)
}

func TestWallClock_BackwardStepSwitchesItOffForGood(t *testing.T) {
	c, advance, step := fakeWallClock()

	advance(time.Minute)
	require.NotZero(t, c.nowNs())

	step(-time.Minute)
	advance(time.Second)
	assert.Zero(t, c.nowNs(), "a backward step must report unknown")

	advance(time.Hour)
	assert.Zero(t, c.nowNs(), "nodes created before the step can still exit, so it stays unknown")
}

func TestWallClock_ForwardStepAndSlewKeepItOn(t *testing.T) {
	c, advance, step := fakeWallClock()

	advance(time.Minute)
	step(time.Hour)
	assert.NotZero(t, c.nowNs(), "a forward step keeps the order of creation and exit")

	// A day in which the wall clock is slewed back by 500 ppm (43.2s).
	advance(24 * time.Hour)
	step(-43200 * time.Millisecond)
	assert.NotZero(t, c.nowNs(), "slewing is not a step")
}
