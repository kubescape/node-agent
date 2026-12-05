package integration

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// cgroupID returns the cgroup ID (the inode) of the cgroup v2 directory rel
// under root. Symlinks and paths outside root are refused.
func cgroupID(root, rel string) (uint64, error) {
	dir, err := os.Open(root)
	if err != nil {
		return 0, err
	}
	defer dir.Close()
	fd, err := unix.Openat2(int(dir.Fd()), strings.TrimPrefix(rel, "/"), &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return 0, err
	}
	if fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return 0, fmt.Errorf("%s is not on cgroup v2", rel)
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return 0, err
	}
	return stat.Ino, nil
}

// readPauseCgroup runs read (the pause process's /proc/<pid>/cgroup) under a
// pidfd taken before it, and refuses the result when the process exited
// meanwhile: its PID may then name another process. The pidfd is taken in
// node-agent's PID namespace, which HostPIDNamespace proves is the one of
// the procfs at procRoot.
func readPauseCgroup(pid uint32, read func() ([]byte, error)) (data []byte, err error) {
	if pid == 0 {
		return nil, fmt.Errorf("no PID")
	}
	fd, err := unix.PidfdOpen(int(pid), 0)
	if err != nil {
		return nil, fmt.Errorf("pidfd_open %d: %w", pid, err)
	}
	defer func() {
		if closeErr := unix.Close(fd); closeErr != nil {
			data, err = nil, errors.Join(err, closeErr)
		}
	}()
	data, err = read()
	if err != nil {
		return nil, err
	}
	if err := unix.PidfdSendSignal(fd, 0, nil, 0); err != nil {
		return nil, fmt.Errorf("process %d exited during the read: %w", pid, err)
	}
	return data, nil
}

// HostPIDNamespace checks that procRoot is a procfs of node-agent's own PID
// namespace. procRoot itself must be a procfs (statfs PROC_SUPER_MAGIC): a
// plain directory with a crafted self link and self/status would pass the
// file checks below (rev-a, Copilot #1176 round 8 LOW 1). Then
// procRoot/self resolves to os.Getpid(), and the NSpid line of
// procRoot/self/status, which lists this process's PIDs from the procfs's
// own PID namespace down to the process's, has exactly one level, that
// PID. A procfs of an ancestor namespace lists more levels even when the
// numbers coincide; procRoot/self/ns/pid cannot prove it, since it names
// the caller's namespace whichever procfs it is read through (Copilot
// #1176 4800270766). NSpid needs no access to another process (unlike
// procRoot/1/ns/pid). A procfs that cannot prove it (no NSpid) is refused.
// readPauseCgroup takes its pidfd in node-agent's PID namespace and reads
// through procRoot, so both must name the same processes. It proves "the
// procfs at procRoot is of node-agent's own namespace"; that this is the
// node's (containerd's, whose PIDs NRI reports) rests on procRoot being
// host.HostRoot/proc, a hostPath mount of the node's /proc. S5 calls it
// before it wires the pod cgroup resolver, and again at every NRI
// registration.
func HostPIDNamespace(procRoot string) error {
	var fs unix.Statfs_t
	if err := unix.Statfs(procRoot, &fs); err != nil {
		return fmt.Errorf("statfs %s: %w", procRoot, err)
	}
	if fs.Type != unix.PROC_SUPER_MAGIC {
		return fmt.Errorf("%s is not a procfs (filesystem type %#x): cannot prove it is node-agent's PID namespace", procRoot, fs.Type)
	}
	return samePIDNamespace(procRoot)
}

// samePIDNamespace is HostPIDNamespace's proof from procRoot's files, once
// procRoot is known to be a procfs.
func samePIDNamespace(procRoot string) error {
	pid := strconv.Itoa(os.Getpid())
	self, err := os.Readlink(filepath.Join(procRoot, "self"))
	if err != nil {
		return fmt.Errorf("%s/self: %w", procRoot, err)
	}
	if self != pid {
		return fmt.Errorf("%s/self is %q, not this process (%s): not node-agent's PID namespace", procRoot, self, pid)
	}
	status, err := os.ReadFile(filepath.Join(procRoot, "self/status"))
	if err != nil {
		return fmt.Errorf("%s/self/status: %w", procRoot, err)
	}
	for line := range strings.Lines(string(status)) {
		levels, ok := strings.CutPrefix(line, "NSpid:")
		if !ok {
			continue
		}
		if f := strings.Fields(levels); len(f) != 1 || f[0] != pid {
			return fmt.Errorf("%s/self/status NSpid is %v, not just this process's %s: not node-agent's PID namespace", procRoot, f, pid)
		}
		return nil
	}
	return fmt.Errorf("%s/self/status has no NSpid line: cannot prove it is node-agent's PID namespace", procRoot)
}
