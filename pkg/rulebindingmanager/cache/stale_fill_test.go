package cache

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestListRulesForPodDoesNotRefillStaleRulesAfterDeletion(t *testing.T) {
	c := testCache()
	c.AddHandler(t.Context(), testBinding("selected", "1", "app"))
	stale := 0
	const iterations = 20000
	for i := range iterations {
		pod := testPod("web", "A", "app")
		pod.ResourceVersion = "10"
		c.AddHandler(t.Context(), pod)
		require.NotEmpty(t, ruleIDs(c, "web"))
		// Drop the cached entry so the next reader has to fill it.
		c.rulesForPod.Remove("default/web")

		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			c.ListRulesForPod("default", "web")
		}()
		close(start)
		c.DeleteHandler(t.Context(), pod)
		wg.Wait()

		if len(ruleIDs(c, "web")) != 0 {
			stale++
			c.rulesForPod.Remove("default/web")
		}
		_ = i
	}
	assert.Zero(t, stale, "lookups after deletion returned rules of the deleted pod")
}
