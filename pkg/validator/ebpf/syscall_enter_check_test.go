package ebpf

import (
	"fmt"
	"os"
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
