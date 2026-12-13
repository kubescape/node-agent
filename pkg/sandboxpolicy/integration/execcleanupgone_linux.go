package integration

import (
	"errors"
	"path"
	"strings"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"golang.org/x/sys/unix"
)

// cgroupRootIno is the inode of a cgroup v2 hierarchy's root directory.
const cgroupRootIno = 1

// fdStat returns the filesystem type (statfs f_type) and the inode of an
// open fd.
func fdStat(fd int) (int64, uint64, error) {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return 0, 0, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return 0, 0, err
	}
	return int64(fs.Type), st.Ino, nil
}

// execCleanupGone proves that a binding's container cgroup no longer exists,
// for SectionBackend.SetExecCleanupGone: root is the root of the host's
// cgroup v2 hierarchy (cgroup v2, inode 1), the binding's cgroup path under
// it is missing or now names another cgroup (also on cgroup v2, inode not
// the binding's cgroup ID), and a full search of the hierarchy (walk,
// walkCgroupIDs outside tests) finds no directory with the binding's
// cgroup ID. The path alone proves nothing (as liveByPath says: it may be
// another name of a live cgroup); the ID, which the kernel never reuses,
// does. Any other outcome (no complete identity, a root that is not
// cgroup v2 or is a cgroup below the hierarchy root, as in a private
// cgroup namespace, a directory that is not cgroup v2, an open, stat or
// walk error) is no proof. Plain path opens: no capability beyond reading
// the host cgroupfs, which arming already needs. stat is fdStat outside
// tests.
// shortcut: a cgroup renamed across the walk's position while it runs can
// be missed (no runtime renames a container cgroup); add the start gate's
// ESTALE check (cgroupGoneChecker) if one ever does.
func execCleanupGone(root string, stat func(fd int) (fsType int64, ino uint64, err error), walk func(root string) (map[uint64]string, error)) func(sandboxpolicy.Binding) bool {
	cgroup2 := func(fd int) (uint64, bool) {
		t, ino, err := stat(fd)
		return ino, err == nil && t == unix.CGROUP2_SUPER_MAGIC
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
		if ino, ok := cgroup2(rootFD); !ok || ino != cgroupRootIno {
			return false
		}
		fd, err := unix.Openat2(rootFD, strings.TrimPrefix(b.CgroupPath, "/"), &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS})
		if err != nil {
			if !errors.Is(err, unix.ENOENT) {
				return false
			}
		} else {
			ino, ok := cgroup2(fd)
			_ = unix.Close(fd)
			if !ok || ino == b.CgroupID {
				return false
			}
		}
		ids, err := walk(root)
		if err != nil {
			return false
		}
		_, live := ids[b.CgroupID]
		return !live
	}
}
