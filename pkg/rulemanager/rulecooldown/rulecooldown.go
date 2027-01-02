package rulecooldown

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/node-agent/internal/ttlcache"
)

type RuleCooldownConfig struct {
	// Disabled is the master kill-switch for rule cooldown. When true, cooldown is
	// bypassed entirely regardless of the other fields. Zero value (false) preserves
	// the historical behavior of being governed by OnProfileFailure.
	Disabled           bool          `mapstructure:"ruleCooldownDisabled"`
	CooldownDuration   time.Duration `mapstructure:"ruleCooldownDuration"`
	CooldownAfterCount int           `mapstructure:"ruleCooldownAfterCount"`
	// Deprecated: retained for backward compatibility. Setting it false still disables
	// cooldown, but new callers should use Disabled as the explicit master switch.
	OnProfileFailure bool `mapstructure:"ruleCooldownOnProfileFailure"`
	MaxSize          int  `mapstructure:"ruleCooldownMaxSize"`
}

type RuleCooldown struct {
	cooldownConfig RuleCooldownConfig
	mu             sync.Mutex // makes the lookup and creation of a counter one step
	cooldownMap    *ttlcache.Cache[string, *atomic.Int64]
}

func NewRuleCooldown(config RuleCooldownConfig) *RuleCooldown {
	if config.MaxSize <= 0 {
		logger.L().Fatal("MaxSize must be greater than 0")
	}

	cache := ttlcache.New[string, *atomic.Int64](config.MaxSize, config.CooldownDuration)

	return &RuleCooldown{
		cooldownConfig: config,
		cooldownMap:    cache,
	}
}

func (rc *RuleCooldown) ShouldCooldown(uniqueID string, containerID string, ruleID string) (bool, int) {
	key := uniqueID + containerID + ruleID

	// Disabled is the explicit master switch; OnProfileFailure is retained for
	// backward compatibility and still disables cooldown when false.
	if rc.cooldownConfig.Disabled || !rc.cooldownConfig.OnProfileFailure {
		return false, 1
	}

	// Set renews the expiry of an entry, so call it only for the first event:
	// otherwise a rule that keeps firing would never leave its cooldown.
	rc.mu.Lock()
	counter, exists := rc.cooldownMap.Get(key)
	if !exists {
		counter = &atomic.Int64{}
		rc.cooldownMap.Set(key, counter)
	}
	rc.mu.Unlock()

	count := int(counter.Add(1))
	return count > rc.cooldownConfig.CooldownAfterCount, count
}
