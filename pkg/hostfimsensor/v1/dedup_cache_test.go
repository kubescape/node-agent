package hostfimsensor

import (
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	fimtypes "github.com/kubescape/node-agent/pkg/hostfimsensor"
	"github.com/stretchr/testify/require"
)

// Listeners for /etc and /etc/passwd report the same change at the same time.
func TestDedupCacheKeepsOneOfParallelEvents(t *testing.T) {
	cache := newDedupCache(time.Minute, 1000)
	for round := range 20000 {
		path := "/etc/passwd" + strconv.Itoa(round)
		start := make(chan struct{})
		var kept atomic.Int32
		var listeners sync.WaitGroup
		for range 4 {
			listeners.Go(func() {
				<-start
				if !cache.isDuplicate(path, fimtypes.FimEventTypeChange) {
					kept.Add(1)
				}
			})
		}
		close(start)
		listeners.Wait()
		require.EqualValues(t, 1, kept.Load(), "round %d", round)
	}
}
