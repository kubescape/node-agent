package hostfimsensor

import (
	"fmt"
	"sync"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/internal/ttlcache"
	fimtypes "github.com/kubescape/node-agent/pkg/hostfimsensor"
)

// dedupCache handles de-duplication of FIM events using a bounded TTL LRU
type dedupCache struct {
	mu         sync.Mutex                         // several listeners can report the same event
	cache      *ttlcache.Cache[string, time.Time] // key: "path:operation", value: timestamp
	maxSize    int
	timeWindow time.Duration
}

// eventKey generates a unique key for an event based on path and operation
func eventKey(path string, operation fimtypes.FimEventType) string {
	return fmt.Sprintf("%s:%s", path, operation)
}

// newDedupCache creates a new de-duplication cache
func newDedupCache(timeWindow time.Duration, maxSize int) *dedupCache {
	cache := ttlcache.New[string, time.Time](maxSize, timeWindow)

	return &dedupCache{
		cache:      cache,
		maxSize:    maxSize,
		timeWindow: timeWindow,
	}
}

// start is a no-op because the passive cache owns no cleanup routine.
func (dc *dedupCache) start() {
}

// stop is a no-op because the cache owns no background goroutines.
func (dc *dedupCache) stop() {
}

// isDuplicate checks if an event is a duplicate and updates the cache
func (dc *dedupCache) isDuplicate(path string, operation fimtypes.FimEventType) bool {
	if dc == nil {
		logger.L().Debug("FIM dedup cache is nil, skipping deduplication")
		return false
	}

	dc.mu.Lock()
	defer dc.mu.Unlock()

	key := eventKey(path, operation)
	now := time.Now()

	// Check if this event exists in cache
	if lastSeen, exists := dc.cache.Get(key); exists {
		logger.L().Debug("FIM event duplicate detected",
			helpers.String("path", path),
			helpers.String("operation", string(operation)),
			helpers.String("timeSinceLast", now.Sub(lastSeen).String()))
		return true
	}

	// Add the event to cache; expired entries are cleaned lazily on later writes.
	dc.cache.Set(key, now)

	return false
}
