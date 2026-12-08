package ebpf

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestClassifySyscallEnter(t *testing.T) {
	tests := []struct {
		name        string
		enter, exit uint64
		want        SyscallEnterVerdict
	}{
		{"enter ran for every call", 20, 20, SyscallEnterOK},
		{"other processes added calls", 23, 25, SyscallEnterOK},
		{"enter never ran", 0, 20, SyscallEnterBroken},
		{"enter never ran, other processes exec too", 0, 31, SyscallEnterBroken},
		{"enter ran for some calls", 7, 20, SyscallEnterUnknown},
		{"exit missed our calls", 20, 19, SyscallEnterUnknown},
		{"nothing ran", 0, 0, SyscallEnterUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, classifySyscallEnter(tt.enter, tt.exit, 20))
		})
	}
}

// TestCheckSyscallEnterTracepoint runs the check on this kernel twice: as is,
// and with an extra perf event (no BPF program) on sys_enter_execve on the
// probe CPU. The extra event makes the enter program run on that CPU also on
// an affected kernel, so the second verdict must be OK whatever the kernel.
// This proves the check can report OK; the first verdict must be known.
func TestCheckSyscallEnterTracepoint(t *testing.T) {
	if os.Geteuid() != 0 {
		skipOrFail(t, "needs root to load BPF programs")
	}
	cpu, err := probeCPU()
	if err != nil {
		skipOrFail(t, "needs two CPUs: %v", err)
	}
	// The probe CPU must not be CPU 0, where cilium/ebpf opens the perf event:
	// there the enter program runs on every kernel and the check would always
	// report ok. execveOnCPU also fails if a call runs on another CPU.
	require.NotZero(t, cpu)

	verdict, err := CheckSyscallEnterTracepoint()
	require.NoError(t, err)
	require.NotEqual(t, SyscallEnterUnknown, verdict)
	t.Logf("kernel verdict: %s", verdict)

	fd := openTracepointPerfEvent(t, "sys_enter_execve", cpu)
	defer unix.Close(fd)
	withEvent, err := CheckSyscallEnterTracepoint()
	require.NoError(t, err)
	assert.Equal(t, SyscallEnterOK, withEvent)
}

func openTracepointPerfEvent(t *testing.T, name string, cpu int) int {
	t.Helper()
	var id uint64
	for _, root := range []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"} {
		b, err := os.ReadFile(fmt.Sprintf("%s/events/syscalls/%s/id", root, name))
		if err != nil {
			continue
		}
		id, err = strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		require.NoError(t, err)
		break
	}
	require.NotZero(t, id, "no tracefs id for %s", name)
	attr := unix.PerfEventAttr{
		Type:        unix.PERF_TYPE_TRACEPOINT,
		Config:      id,
		Size:        uint32(unsafe.Sizeof(unix.PerfEventAttr{})),
		Sample_type: unix.PERF_SAMPLE_RAW,
		Sample:      1,
	}
	fd, err := unix.PerfEventOpen(&attr, -1, cpu, -1, unix.PERF_FLAG_FD_CLOEXEC)
	require.NoError(t, err)
	require.NoError(t, unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_ENABLE, 0))
	return fd
}

// skipOrFail skips locally, but fails in CI (CI is set): the unit-test job
// runs as root on a multi-CPU runner, so a skip there would hide the test.
func skipOrFail(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("CI") != "" {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

const nofileHelperEnv = "NODE_AGENT_TEST_NOFILE_HELPER"

// TestExecveOnCPUKeepsNofileLimit checks that the failing execve calls do not
// change RLIMIT_NOFILE. syscall.Exec sets the soft limit back to the one the
// process started with, and does not raise it again when execve fails. Go
// remembers that limit only at startup, when the soft limit is below the hard
// one, so the check runs in a child process started with a lowered soft limit.
func TestExecveOnCPUKeepsNofileLimit(t *testing.T) {
	if os.Getenv(nofileHelperEnv) != "" {
		var before, after unix.Rlimit
		require.NoError(t, unix.Getrlimit(unix.RLIMIT_NOFILE, &before))
		require.NoError(t, execveOnCPU(0, 3))
		require.NoError(t, unix.Getrlimit(unix.RLIMIT_NOFILE, &after))
		assert.Equal(t, before, after)
		return
	}

	var orig unix.Rlimit
	require.NoError(t, unix.Getrlimit(unix.RLIMIT_NOFILE, &orig))
	if orig.Max < 2048 {
		t.Skipf("hard RLIMIT_NOFILE %d is too low to lower the soft limit", orig.Max)
	}
	lowered := unix.Rlimit{Cur: 1024, Max: orig.Max}
	cmd := exec.Command(os.Args[0], "-test.run=^TestExecveOnCPUKeepsNofileLimit$", "-test.count=1")
	cmd.Env = append(os.Environ(), nofileHelperEnv+"=1")
	out := new(strings.Builder)
	cmd.Stdout, cmd.Stderr = out, out
	// The child inherits the soft limit at fork: lower it only around Start.
	require.NoError(t, unix.Setrlimit(unix.RLIMIT_NOFILE, &lowered))
	startErr := cmd.Start()
	require.NoError(t, unix.Setrlimit(unix.RLIMIT_NOFILE, &orig))
	require.NoError(t, startErr)
	require.NoError(t, cmd.Wait(), out.String())
}
