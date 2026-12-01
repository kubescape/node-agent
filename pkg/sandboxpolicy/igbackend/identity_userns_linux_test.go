package igbackend

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// skipUnlessCI skips a test whose host lacks a prerequisite, but fails it in
// CI: the unit job runs these tests as root on a plain runner (go test -exec
// "sudo --preserve-env=CI"), where every prerequisite holds, so a skip there
// would let CI pass without exercising the user namespace admission check.
func skipUnlessCI(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("CI") != "" {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

// hostUserPin returns the test process's own user namespace, which must be
// the initial one: the pin pinInitialUserNamespace would take from PID 1,
// without needing access to PID 1.
func hostUserPin(t *testing.T) *os.File {
	t.Helper()
	ns, err := os.Open("/proc/self/ns/user")
	require.NoError(t, err)
	id, err := namespaceIdentity(ns, unix.CLONE_NEWUSER)
	require.NoError(t, err)
	if id[1] != initialUserNamespaceInode {
		_ = ns.Close()
		skipUnlessCI(t, "test process is not in the initial user namespace")
	}
	return ns
}

// startInUserNamespace starts a sleeping child in a new unprivileged user
// namespace only: same cgroup and mount namespace as the test process.
func startInUserNamespace(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("sleep", "60")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	}
	if err := cmd.Start(); err != nil {
		skipUnlessCI(t, "cannot create a user namespace here: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd.Process.Pid
}

func TestPinInitialUserNamespace(t *testing.T) {
	fake := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(fake, "1"), 0o700))
	_, err := pinInitialUserNamespace(fake)
	require.ErrorContains(t, err, "host proc is not procfs")
	_, err = pinInitialUserNamespace(filepath.Join(fake, "missing"))
	require.ErrorIs(t, err, os.ErrNotExist)
	hostUserPin(t).Close()
	ns, err := pinInitialUserNamespace("/proc")
	if errors.Is(err, os.ErrPermission) {
		skipUnlessCI(t, "PID 1 namespaces need root")
	}
	require.NoError(t, err)
	require.NoError(t, ns.Close())
}

// The child's /proc entry pins its user namespace; it is not the host's.
func TestLinuxLeaseRefusesForeignUserNamespace(t *testing.T) {
	host := hostUserPin(t)
	pid := startInUserNamespace(t)
	proc, err := os.Open("/proc/" + strconv.Itoa(pid))
	require.NoError(t, err)
	l := &linuxLease{proc: proc, hostUser: host}
	defer func() { require.NoError(t, l.Close()) }()
	requireExecRefusal(t, l.checkHostUserNamespace(), ExecUserNamespaceNotHost, "user namespace is not the host's")

	// The same process in the host user namespace is accepted.
	self, err := os.Open("/proc/self")
	require.NoError(t, err)
	defer self.Close()
	require.NoError(t, (&linuxLease{proc: self, hostUser: host}).checkHostUserNamespace())
}

// The full Check refuses it too, after the start, cgroup and mount namespace
// checks pass (the child shares all three with the test process).
func TestLinuxLeaseCheckRefusesForeignUserNamespace(t *testing.T) {
	host := hostUserPin(t)
	defer host.Close()
	own, err := os.Open("/proc/self/ns/cgroup")
	require.NoError(t, err)
	if requireInitialCgroupNamespace(own) != nil {
		_ = own.Close()
		skipUnlessCI(t, "test process is not in the initial cgroup namespace")
	}
	pid := startInUserNamespace(t)
	proc, err := os.Open("/proc/" + strconv.Itoa(pid))
	require.NoError(t, err)
	var mnt unix.Stat_t
	require.NoError(t, unix.Stat("/proc/self/ns/mnt", &mnt))
	l := &linuxLease{proc: proc, hostCgroup: own, identity: sandboxpolicy.Binding{CgroupPath: unifiedCgroup(t, "/proc/self/cgroup"), MountNamespace: mnt.Ino}}
	defer func() { require.NoError(t, l.Close()) }()
	l.start, err = l.readStart()
	require.NoError(t, err)
	// Without the pin (privilege and network leases) the child is accepted.
	require.NoError(t, l.Check())
	l.hostUser = host
	requireExecRefusal(t, l.Check(), ExecUserNamespaceNotHost, "user namespace is not the host's")
	l.hostUser = nil // closed by the deferred host.Close
}

// Any read error fails closed and is not reported as a user namespace refusal.
func TestLinuxLeaseUserNamespaceReadErrorsFailClosed(t *testing.T) {
	host := hostUserPin(t)
	defer host.Close()
	empty, err := os.Open(t.TempDir())
	require.NoError(t, err)
	defer empty.Close()
	var refused *sandboxpolicy.BindingRefusedError
	err = (&linuxLease{proc: empty, hostUser: host}).checkHostUserNamespace()
	require.ErrorContains(t, err, "process user namespace")
	require.False(t, errors.As(err, &refused))

	// A regular file in place of /proc/<pid>/ns/user is not an nsfs namespace.
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "ns"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "ns", "user"), nil, 0o600))
	fake, err := os.Open(dir)
	require.NoError(t, err)
	defer fake.Close()
	err = (&linuxLease{proc: fake, hostUser: host}).checkHostUserNamespace()
	require.ErrorContains(t, err, "namespace is not NSFS")
	require.False(t, errors.As(err, &refused))

	// A host pin that is not a user namespace fails closed.
	mnt, err := os.Open("/proc/self/ns/mnt")
	require.NoError(t, err)
	defer mnt.Close()
	self, err := os.Open("/proc/self")
	require.NoError(t, err)
	defer self.Close()
	require.ErrorContains(t, (&linuxLease{proc: self, hostUser: mnt}).checkHostUserNamespace(), "host user namespace pin")
}

// Acquire with the pin refuses a process in another user namespace; without
// it (privilege and network) the same process is accepted. Needs root.
func TestLinuxValidatorRequiresHostUserNamespacePin(t *testing.T) {
	hostUserPin(t).Close()
	own, err := os.Open("/proc/self/ns/cgroup")
	require.NoError(t, err)
	initial := requireInitialCgroupNamespace(own) == nil
	require.NoError(t, own.Close())
	if !initial {
		skipUnlessCI(t, "test process is not in the initial cgroup namespace")
	}
	pid := startInUserNamespace(t)
	var cg, mnt unix.Stat_t
	path := unifiedCgroup(t, "/proc/"+strconv.Itoa(pid)+"/cgroup")
	if path == "/" {
		skipUnlessCI(t, "test process is in the root cgroup")
	}
	if err := unix.Stat("/sys/fs/cgroup"+path, &cg); err != nil {
		skipUnlessCI(t, "cgroup v2 not mounted at /sys/fs/cgroup: %v", err)
	}
	require.NoError(t, unix.Stat("/proc/self/ns/mnt", &mnt))
	b := sandboxpolicy.Binding{Runtime: "containerd", ContainerID: "test", PID: uint32(pid), CgroupID: cg.Ino, CgroupPath: path, MountNamespace: mnt.Ino}
	// /proc/1 must be readable to pin the host namespaces.
	for _, pin := range []func(string) (*os.File, error){pinInitialUserNamespace, pinInitialCgroupNamespace} {
		f, err := pin("/proc")
		if err != nil {
			skipUnlessCI(t, "cannot pin PID 1 namespaces here: %v", err)
		}
		require.NoError(t, f.Close())
	}
	lease, err := (LinuxValidator{}).Acquire(context.Background(), b)
	require.NoError(t, err)
	require.NoError(t, lease.Close())
	lease, err = (LinuxValidator{RequireHostUserNamespace: true}).Acquire(context.Background(), b)
	require.Nil(t, lease)
	requireExecRefusal(t, err, ExecUserNamespaceNotHost, "user namespace is not the host's")
}
