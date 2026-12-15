package igbackend

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const barrierHelperEnv = "IG_EXEC_E2E_BARRIER_CGROUP"

// barrierSyscallNumbers checks that the exec product's root barrier judges a
// syscall by the low 32 bits of its number, as the x86-64 kernel dispatches
// it. The helper holds CAP_SYS_ADMIN and is in the container's cgroup, as a
// runtime exec entry is: in a bound container no task of the workload has it.
func barrierSyscallNumbers(ctx context.Context, t *testing.T, cgroup string, mode api.PolicyMode) {
	if goruntime.GOARCH != "amd64" {
		return
	}
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestExecBarrierSyscallHelper$", "-test.v")
	cmd.Env = append(os.Environ(), barrierHelperEnv+"="+filepath.Join("/sys/fs/cgroup", cgroup))
	out, err := cmd.CombinedOutput()
	t.Logf("RESULT barrier syscall numbers: %v\n%s", err, out)
	require.NoError(t, err)
	want := 0
	if mode == api.ModeEnforce {
		want = int(unix.EPERM)
	}
	for _, call := range []string{"setns", "setns high bit", "unshare", "unshare high bit"} {
		require.Contains(t, strings.Split(string(out), "\n"), fmt.Sprintf("CALL %s errno=%d", call, want))
	}
}

// TestExecBarrierSyscallHelper is barrierSyscallNumbers' helper process.
func TestExecBarrierSyscallHelper(t *testing.T) {
	dir := os.Getenv(barrierHelperEnv)
	if dir == "" {
		t.Skip("helper process only")
	}
	// Never unlocked: the thread's namespace changes, so it must not be reused.
	goruntime.LockOSThread()
	own, err := os.ReadFile("/proc/self/cgroup")
	require.NoError(t, err)
	_, path, ok := strings.Cut(strings.TrimSpace(string(own)), "0::")
	require.True(t, ok, "%s", own)
	open := func(path string, flags int) int {
		fd, err := unix.Open(path, flags|unix.O_CLOEXEC, 0)
		require.NoError(t, err, path)
		return fd
	}
	join, back := open(filepath.Join(dir, "cgroup.procs"), unix.O_WRONLY), open(filepath.Join("/sys/fs/cgroup", path, "cgroup.procs"), unix.O_WRONLY)
	ns := open("/proc/self/ns/mnt", unix.O_RDONLY)
	// setns into a mount namespace needs an fs_struct of its own.
	require.NoError(t, unix.Unshare(unix.CLONE_FS))

	const high = uintptr(1) << 32
	calls := []struct {
		name   string
		nr     uintptr
		a1, a2 uintptr
		errno  unix.Errno
	}{
		{name: "setns", nr: unix.SYS_SETNS, a1: uintptr(ns), a2: unix.CLONE_NEWNS},
		{name: "setns high bit", nr: unix.SYS_SETNS | high, a1: uintptr(ns), a2: unix.CLONE_NEWNS},
		{name: "unshare", nr: unix.SYS_UNSHARE, a1: unix.CLONE_NEWNS},
		{name: "unshare high bit", nr: unix.SYS_UNSHARE | high, a1: unix.CLONE_NEWNS},
	}
	// Nothing but the calls runs in the container's cgroup.
	_, joinErr := unix.Write(join, []byte("0"))
	if joinErr == nil {
		for i := range calls {
			_, _, calls[i].errno = unix.RawSyscall(calls[i].nr, calls[i].a1, calls[i].a2, 0)
		}
	}
	_, backErr := unix.Write(back, []byte("0"))
	require.NoError(t, joinErr)
	require.NoError(t, backErr)
	for _, c := range calls {
		fmt.Printf("CALL %s errno=%d\n", c.name, int(c.errno))
	}
}
