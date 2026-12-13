package integration

import (
	"errors"
	"path"
	"strings"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"golang.org/x/sys/unix"
)

// execCleanupGone proves that a binding's container cgroup no longer exists,
// for SectionBackend.SetExecCleanupGone: its cgroup path under root (the
// host's cgroup v2 mount) is missing, or now names another cgroup (inode not
// the binding's cgroup ID). Any other outcome (no complete identity, an
// open or stat error) is no proof. A plain path open: no capability beyond
// reading the host cgroupfs, which arming already needs.
func execCleanupGone(root string) func(sandboxpolicy.Binding) bool {
	return func(b sandboxpolicy.Binding) bool {
		if b.CgroupID == 0 || !path.IsAbs(b.CgroupPath) || path.Clean(b.CgroupPath) != b.CgroupPath || b.CgroupPath == "/" {
			return false
		}
		rootFD, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return false
		}
		defer func() { _ = unix.Close(rootFD) }()
		fd, err := unix.Openat2(rootFD, strings.TrimPrefix(b.CgroupPath, "/"), &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS})
		if err != nil {
			return errors.Is(err, unix.ENOENT)
		}
		defer func() { _ = unix.Close(fd) }()
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return false
		}
		return st.Ino != b.CgroupID
	}
}
