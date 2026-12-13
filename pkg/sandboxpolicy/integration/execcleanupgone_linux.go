package integration

import (
	"errors"
	"path"
	"strings"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"golang.org/x/sys/unix"
)

// fstatfsType returns the filesystem type (statfs f_type) of an open fd.
func fstatfsType(fd int) (int64, error) {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return 0, err
	}
	return int64(fs.Type), nil
}

// execCleanupGone proves that a binding's container cgroup no longer exists,
// for SectionBackend.SetExecCleanupGone: root (the host's cgroup v2 mount)
// is cgroup v2 and the binding's cgroup path under it is missing, or now
// names another cgroup (also on cgroup v2, inode not the binding's cgroup
// ID). Any other outcome (no complete identity, a root or directory that is
// not cgroup v2, an open or stat error) is no proof: a root that is not the
// cgroup v2 mount would make every path missing. A plain path open: no
// capability beyond reading the host cgroupfs, which arming already needs.
// fsType is fstatfsType outside tests.
func execCleanupGone(root string, fsType func(fd int) (int64, error)) func(sandboxpolicy.Binding) bool {
	cgroup2 := func(fd int) bool {
		t, err := fsType(fd)
		return err == nil && t == unix.CGROUP2_SUPER_MAGIC
	}
	return func(b sandboxpolicy.Binding) bool {
		if b.CgroupID == 0 || !path.IsAbs(b.CgroupPath) || path.Clean(b.CgroupPath) != b.CgroupPath || b.CgroupPath == "/" {
			return false
		}
		rootFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return false
		}
		defer func() { _ = unix.Close(rootFD) }()
		if !cgroup2(rootFD) {
			return false
		}
		fd, err := unix.Openat2(rootFD, strings.TrimPrefix(b.CgroupPath, "/"), &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS})
		if err != nil {
			return errors.Is(err, unix.ENOENT)
		}
		defer func() { _ = unix.Close(fd) }()
		if !cgroup2(fd) {
			return false
		}
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return false
		}
		return st.Ino != b.CgroupID
	}
}
