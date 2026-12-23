package rulecooldown

import (
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// A rule that fires more often than the cooldown duration must alert again
// after each cooldown, not only once.
func TestShouldCooldownExpiresWhileRuleKeepsFiring(t *testing.T) {
	rc := NewRuleCooldown(RuleCooldownConfig{
		CooldownDuration:   300 * time.Millisecond,
		CooldownAfterCount: 1,
		OnProfileFailure:   true,
		MaxSize:            1000,
	})

	alerts, events := 0, 0
	for start := time.Now(); time.Since(start) < 1500*time.Millisecond; time.Sleep(20 * time.Millisecond) {
		events++
		if cooldown, _ := rc.ShouldCooldown("alert", "container", "R0001"); !cooldown {
			alerts++
		}
	}

	t.Logf("%d events in 1.5s with a cooldown of 300ms: %d alerts", events, alerts)
	assert.GreaterOrEqual(t, alerts, 3)
	assert.Less(t, alerts, events/2)
}

// Workers that see the first event of a key at the same time must share one
// counter, otherwise each of them alerts.
func TestShouldCooldownConcurrentFirstEvents(t *testing.T) {
	const keys, workers = 5000, 8
	rc := NewRuleCooldown(RuleCooldownConfig{
		CooldownDuration:   time.Hour,
		CooldownAfterCount: 1,
		OnProfileFailure:   true,
		MaxSize:            keys,
	})

	var alerts atomic.Int64
	for key := range keys {
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if cooldown, _ := rc.ShouldCooldown(strconv.Itoa(key), "container", "R0001"); !cooldown {
					alerts.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()
	}

	assert.Equal(t, int64(keys), alerts.Load())
}
