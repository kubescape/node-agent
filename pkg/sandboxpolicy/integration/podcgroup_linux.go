package integration

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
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

// cgroupDepthLimit bounds the cgroup tree cgroupTasks walks: a deeper one
// is not proven.
const cgroupDepthLimit = 32

// beneath opens name under the directory fd, refusing symlinks and paths
// outside it.
func beneath(fd int, name string, flags uint64) (int, error) {
	return unix.Openat2(fd, name, &unix.OpenHow{Flags: flags | unix.O_RDONLY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS})
}

// cgroupProcs is one cgroup of a census: its path (rel, then the names
// below it) and the PIDs its cgroup.procs lists.
type cgroupProcs struct {
	path string
	pids []uint32
}

// cgroupTasks returns, by cgroup, the PIDs listed in cgroup.procs of the
// cgroup v2 directory rel under root and of every cgroup below it
// (FU-N4-1). rel must still be cgroup id (its inode). Symlinks and paths
// outside root are refused; any open, read or parse error, a directory not
// on cgroup v2, or a tree deeper than cgroupDepthLimit fails it.
func cgroupTasks(root, rel string, id uint64) ([]cgroupProcs, error) {
	return cgroupTasksOn(root, rel, id, unix.CGROUP2_SUPER_MAGIC)
}

// cgroupTasksOn is cgroupTasks with the filesystem type every directory
// must have (tests: a temporary directory's).
func cgroupTasksOn(root, rel string, id uint64, fsType int64) ([]cgroupProcs, error) {
	dir, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	fd, err := beneath(int(dir.Fd()), strings.TrimPrefix(rel, "/"), unix.O_DIRECTORY)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", rel, err)
	}
	defer unix.Close(fd)
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return nil, fmt.Errorf("%s: %w", rel, err)
	}
	if stat.Ino != id {
		return nil, fmt.Errorf("%s is cgroup %d now, not %d", rel, stat.Ino, id)
	}
	var census []cgroupProcs
	if err := walkCgroupTasks(fd, rel, fsType, 0, &census); err != nil {
		return nil, err
	}
	return census, nil
}

// podCgroupCensus is the census of a pod cgroup that may be gone (FU-N4-1:
// a sandbox whose pause process is gone): nil when the pod cgroup rel
// under root is gone, else, by cgroup, the PIDs that cgroup.procs lists in
// it and in every cgroup below it (cgroupTasks). id, when not 0, is the
// cgroup ID rel must still have. Gone means: rel's parent opens, on cgroup
// v2, and has no entry rel; a missing parent (a wrong root or prefix)
// proves nothing. Any other open, read or parse error, another cgroup at
// rel, a directory not on cgroup v2, or a tree deeper than
// cgroupDepthLimit fails it.
func podCgroupCensus(root, rel string, id uint64) ([]cgroupProcs, error) {
	return podCgroupCensusOn(root, rel, id, unix.CGROUP2_SUPER_MAGIC)
}

// podCgroupCensusOn is podCgroupCensus with the filesystem type every
// directory must have (tests: a temporary directory's).
func podCgroupCensusOn(root, rel string, id uint64, fsType int64) ([]cgroupProcs, error) {
	name := strings.TrimPrefix(rel, "/")
	if name == "" || !strings.HasPrefix(rel, "/") || path.Clean(rel) != rel {
		return nil, fmt.Errorf("%q is not a clean absolute cgroup path", rel)
	}
	dir, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	parent := path.Dir(name)
	pfd, err := beneath(int(dir.Fd()), parent, unix.O_DIRECTORY)
	if err != nil {
		return nil, fmt.Errorf("parent of %s: %w", rel, err)
	}
	defer unix.Close(pfd)
	var fs unix.Statfs_t
	if err := unix.Fstatfs(pfd, &fs); err != nil {
		return nil, fmt.Errorf("parent of %s: %w", rel, err)
	}
	if fs.Type != fsType {
		return nil, fmt.Errorf("parent of %s is not on cgroup v2", rel)
	}
	fd, err := beneath(pfd, path.Base(name), unix.O_DIRECTORY)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", rel, err)
	}
	defer unix.Close(fd)
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return nil, fmt.Errorf("%s: %w", rel, err)
	}
	if id != 0 && stat.Ino != id {
		return nil, fmt.Errorf("%s is cgroup %d now, not %d", rel, stat.Ino, id)
	}
	var census []cgroupProcs
	if err := walkCgroupTasks(fd, rel, fsType, 0, &census); err != nil {
		return nil, err
	}
	return census, nil
}

// walkCgroupTasks adds to census the cgroup.procs of the directory fd
// (path: its path from the census's rel, by which a task is attributed)
// and of every directory below it.
func walkCgroupTasks(fd int, path string, fsType int64, depth int, census *[]cgroupProcs) error {
	if depth > cgroupDepthLimit {
		return fmt.Errorf("%s: deeper than %d cgroups", path, cgroupDepthLimit)
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if fs.Type != fsType {
		return fmt.Errorf("%s is not on cgroup v2", path)
	}
	procs, err := beneath(fd, "cgroup.procs", 0)
	if err != nil {
		return fmt.Errorf("%s/cgroup.procs: %w", path, err)
	}
	pf := os.NewFile(uintptr(procs), path+"/cgroup.procs")
	data, err := io.ReadAll(pf)
	_ = pf.Close()
	if err != nil {
		return fmt.Errorf("%s/cgroup.procs: %w", path, err)
	}
	procsOf := cgroupProcs{path: path}
	for line := range strings.Lines(string(data)) {
		pid, err := strconv.ParseUint(strings.TrimSpace(line), 10, 32)
		if err != nil {
			return fmt.Errorf("%s/cgroup.procs: %w", path, err)
		}
		procsOf.pids = append(procsOf.pids, uint32(pid))
	}
	*census = append(*census, procsOf)
	dup, err := unix.Dup(fd)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	df := os.NewFile(uintptr(dup), path)
	entries, err := df.ReadDir(-1)
	_ = df.Close()
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	for _, e := range entries {
		if !e.IsDir() {
			if !e.Type().IsRegular() {
				// A cgroup directory holds files and cgroups only.
				return fmt.Errorf("%s/%s is neither a file nor a cgroup", path, e.Name())
			}
			continue
		}
		child := path + "/" + e.Name()
		cfd, err := beneath(fd, e.Name(), unix.O_DIRECTORY)
		if err != nil {
			return fmt.Errorf("%s: %w", child, err)
		}
		err = walkCgroupTasks(cfd, child, fsType, depth+1, census)
		_ = unix.Close(cfd)
		if err != nil {
			return err
		}
	}
	return nil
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
