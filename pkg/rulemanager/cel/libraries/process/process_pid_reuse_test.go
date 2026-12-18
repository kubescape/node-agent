package process

import (
	"fmt"
	"os"
	"testing"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/common/types/traits"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/rulemanager/cel/libraries/cache"
	"github.com/stretchr/testify/require"
)

// A new process that reuses a PID within the cache TTL must get its own
// environment, not the cached one of the process that held the PID before.
func TestProcessEnvCacheMissesOnPIDReuse(t *testing.T) {
	startTime := "100"
	orig := readStartTime
	readStartTime = func(int) string { return startTime }
	t.Cleanup(func() { readStartTime = orig })

	env := map[string]string{"OWNER": "old"}
	functionCache := cache.NewFunctionCache(cache.FunctionCacheConfig{})
	cached := functionCache.WithCache(func(...ref.Val) ref.Val {
		return types.NewStringStringMap(types.DefaultTypeAdapter, env)
	}, "process.get_process_env", processStartKey)

	pid := types.Int(123)
	require.Equal(t, types.String("old"), cached(pid).(traits.Indexer).Get(types.String("OWNER")))

	// The old process exits and a new one gets PID 123.
	startTime = "200"
	env = map[string]string{"OWNER": "new"}
	require.Equal(t, types.String("new"), cached(pid).(traits.Indexer).Get(types.String("OWNER")))
}

// Both helpers key their cache on the start time of the PID they read.
func TestProcessHelpersKeyOnStartTime(t *testing.T) {
	var pids []int
	orig := readStartTime
	readStartTime = func(pid int) string { pids = append(pids, pid); return orig(pid) }
	t.Cleanup(func() { readStartTime = orig })

	self := os.Getpid()
	env, err := cel.NewEnv(Process(config.Config{}))
	require.NoError(t, err)
	for _, expression := range []string{
		fmt.Sprintf("size(process.get_process_env(%d)) >= 0", self),
		fmt.Sprintf("process.get_ld_hook_var(%du) == process.get_ld_hook_var(%du)", self, self),
	} {
		ast, issues := env.Compile(expression)
		require.NoError(t, issues.Err())
		program, err := env.Program(ast)
		require.NoError(t, err)
		result, _, err := program.Eval(map[string]any{})
		require.NoError(t, err)
		require.Equal(t, types.True, result)
	}
	require.Equal(t, []int{self, self, self}, pids)
	require.NotEmpty(t, orig(self), "a live process must have a start time")
}
