package process

import (
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/stretchr/testify/require"
)

func TestProcessEnvExitedProcess(t *testing.T) {
	cmd := exec.Command("true")
	require.NoError(t, cmd.Run())
	pid := cmd.Process.Pid
	_, err := os.Stat(fmt.Sprintf("/proc/%d", pid))
	require.ErrorIs(t, err, os.ErrNotExist)

	env, err := cel.NewEnv(Process(config.Config{}))
	require.NoError(t, err)
	for index, expression := range []string{
		fmt.Sprintf("size(process.get_process_env(%d)) == 0", pid),
		fmt.Sprintf("'GLIBC_TUNABLES' in process.get_process_env(%d) && process.get_process_env(%d)['GLIBC_TUNABLES'].matches('glibc')", pid, pid),
	} {
		ast, issues := env.Compile(expression)
		require.NoError(t, issues.Err())
		program, err := env.Program(ast)
		require.NoError(t, err)
		result, _, err := program.Eval(map[string]any{})
		require.NoError(t, err)
		if index == 0 {
			require.Equal(t, types.True, result)
		} else {
			require.Equal(t, types.False, result)
		}
	}
}

func TestProcessEnvPreservesOtherErrors(t *testing.T) {
	for _, err := range []error{os.ErrPermission, os.ErrNotExist, fmt.Errorf("unexpected read failure")} {
		result := types.WrapErr(fmt.Errorf("failed to get process environment: %w", err))
		require.Same(t, result, processEnvOrEmpty(result))
	}
}

// An execve keeps the PID and its start time but replaces the environment, and
// a reused PID belongs to another process: each call must read the current
// environment, not an earlier result for the same PID (SUB-10635).
func TestProcessEnvFollowsExec(t *testing.T) {
	cmd := exec.Command("sh", "-c", "read x; exec env OWNER=new LD_BIND_NOW=1 sleep 30")
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "OWNER=old"}
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	pid := cmd.Process.Pid

	env, err := cel.NewEnv(Process(config.Config{}))
	require.NoError(t, err)
	eval := func(expression string) ref.Val {
		ast, issues := env.Compile(expression)
		require.NoError(t, issues.Err())
		program, err := env.Program(ast)
		require.NoError(t, err)
		result, _, err := program.Eval(map[string]any{})
		require.NoError(t, err)
		return result
	}
	owner := fmt.Sprintf("process.get_process_env(%d)['OWNER']", pid)
	ldHook := fmt.Sprintf("process.get_ld_hook_var(%du)", pid)

	waitForOwner(t, pid, "old")
	require.Equal(t, types.String("old"), eval(owner))
	require.Equal(t, types.String(""), eval(ldHook))

	_, err = stdin.Write([]byte("\n"))
	require.NoError(t, err)
	waitForOwner(t, pid, "new")

	require.Equal(t, types.String("new"), eval(owner))
	require.Equal(t, types.String("LD_BIND_NOW"), eval(ldHook))
}

// waitForOwner waits until an execve in pid has made its new environment
// readable. cmd.Start returns, and /proc/<pid>/comm changes, before it is.
func waitForOwner(t *testing.T, pid int, owner string) {
	require.Eventually(t, func() bool {
		env, err := GetProcessEnv(pid)
		return err == nil && env["OWNER"] == owner
	}, 10*time.Second, 10*time.Millisecond)
}
