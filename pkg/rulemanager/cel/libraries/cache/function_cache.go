package cache

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/common/types/traits"
	"github.com/kubescape/node-agent/internal/ttlcache"
	"github.com/kubescape/node-agent/pkg/objectcache"
)

// ProfileNotAvailableErr is a sentinel error message used to indicate that a profile
// is not yet available. This error is NOT cached, allowing retry when profile becomes available.
// After the cache layer, this error should be converted to a default value (e.g., false)
// to allow rule evaluation to continue without failing.
const ProfileNotAvailableErr = "profile not available"

// NewProfileNotAvailableErr creates a new "profile not available" error.
// This error will NOT be cached, allowing the function to be re-evaluated
// when the profile becomes available.
func NewProfileNotAvailableErr(format string, args ...any) ref.Val {
	return types.NewErr(ProfileNotAvailableErr+": "+format, args...)
}

// IsProfileNotAvailableErr checks if the given value is a "profile not available" error.
func IsProfileNotAvailableErr(val ref.Val) bool {
	if !types.IsError(val) {
		return false
	}
	errVal, ok := val.Value().(error)
	if !ok {
		return false
	}
	return strings.Contains(errVal.Error(), ProfileNotAvailableErr)
}

// ConvertProfileNotAvailableErrToBool converts a "profile not available" error to a boolean value.
// This should be called AFTER the cache layer to ensure the error is not cached,
// but the rule evaluation can continue with a default value.
func ConvertProfileNotAvailableErrToBool(val ref.Val, defaultVal bool) ref.Val {
	if IsProfileNotAvailableErr(val) {
		return types.Bool(defaultVal)
	}
	return val
}

type FunctionCacheConfig struct {
	MaxSize int           `mapstructure:"maxSize"`
	TTL     time.Duration `mapstructure:"ttl"`
}

func DefaultFunctionCacheConfig() FunctionCacheConfig {
	return FunctionCacheConfig{
		MaxSize: 1000,
		TTL:     time.Minute,
	}
}

type FunctionCache struct {
	cache *ttlcache.Cache[string, ref.Val]
}

func NewFunctionCache(config FunctionCacheConfig) *FunctionCache {
	if config.MaxSize <= 0 {
		config.MaxSize = 1000
	}
	if config.TTL <= 0 {
		config.TTL = time.Minute
	}

	cache := ttlcache.New[string, ref.Val](config.MaxSize, config.TTL)

	return &FunctionCache{
		cache: cache,
	}
}

type CelFunction func(...ref.Val) ref.Val

// HashForContainerProfile returns a cache token for the projected profile for
// the containerID in values[0]. Each projection rebuild changes its generation,
// including authored profile updates that have no SyncChecksum annotation.
func HashForContainerProfile(oc objectcache.ObjectCache) func([]ref.Val) string {
	return func(values []ref.Val) string {
		if len(values) == 0 || oc == nil {
			return ""
		}
		containerIDStr, ok := values[0].Value().(string)
		if !ok {
			return ""
		}
		cpc := oc.ContainerProfileCache()
		if cpc == nil {
			return ""
		}
		pcp := cpc.GetProjectedContainerProfile(containerIDStr)
		if pcp == nil {
			return ""
		}
		if pcp.CacheGeneration != 0 {
			return "generation:" + strconv.FormatUint(pcp.CacheGeneration, 10)
		}
		// For manually constructed projections without a generation,
		// include SyncChecksum so the key changes when profile content is updated
		// under the same projection spec, preventing stale cached results after
		// the profile learns new paths/execs/etc.
		return pcp.SpecHash + "|" + pcp.SyncChecksum
	}
}

// WithCache wraps fn with an LRU result cache keyed by functionName + arguments.
// extraKeyFn, if provided, is called with the argument slice and its return value
// is appended to the key — use HashForContainerProfile to invalidate on spec changes.
func (fc *FunctionCache) WithCache(fn CelFunction, functionName string, extraKeyFn ...func([]ref.Val) string) CelFunction {
	return func(values ...ref.Val) ref.Val {
		var key strings.Builder
		key.WriteString(fc.generateCacheKey(functionName, values...))
		for _, fn := range extraKeyFn {
			key.WriteString("|" + fn(values))
		}

		if cached, found := fc.cache.Get(key.String()); found {
			return cached
		}

		result := fn(values...)

		if !types.IsError(result) {
			fc.cache.Set(key.String(), result)
		}

		return result
	}
}

func (fc *FunctionCache) generateCacheKey(functionName string, values ...ref.Val) string {
	var keyParts []string
	keyParts = append(keyParts, functionName)

	for _, val := range values {
		keyParts = append(keyParts, fc.valueToString(val))
	}

	// Don't sort - maintain order with function name first, then arguments in order
	return strings.Join(keyParts, "|")
}

// valueToString encodes one argument of the key. Two different argument lists
// must never give the same key, or one call gets another call's cached result:
// an argv of ["curl", "-o /tmp/x"] used to print as [curl -o /tmp/x], the
// same as ["curl", "-o", "/tmp/x"]. So strings are quoted, which keeps a "|",
// space or comma inside an argument from reading as a separator, and a list
// is encoded element by element.
func (fc *FunctionCache) valueToString(val ref.Val) string {
	if val == nil {
		return "nil"
	}

	if list, ok := val.(traits.Lister); ok {
		var parts []string
		for it := list.Iterator(); it.HasNext() == types.True; {
			parts = append(parts, fc.valueToString(it.Next()))
		}
		return "[" + strings.Join(parts, ",") + "]"
	}

	switch v := val.Value().(type) {
	case string:
		return strconv.Quote(v)
	case bool:
		return fmt.Sprintf("%t", v)
	case int64:
		return fmt.Sprintf("%d", v)
	case float64:
		return fmt.Sprintf("%f", v)
	default:
		return fmt.Sprintf("%v", v)
	}
}

func (fc *FunctionCache) ClearCache() {
	fc.cache.DeleteAll()
}

func (fc *FunctionCache) GetCacheStats() (size int) {
	return fc.cache.Len()
}
