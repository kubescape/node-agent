package filetree

import (
	"time"

	"golang.org/x/sys/unix"
)

// birthTime returns the creation time of path. It is zero if the filesystem does not store it, or
// if path no longer has the inode.
func birthTime(path string, inode uint64) time.Time {
	var stat unix.Statx_t
	err := unix.Statx(unix.AT_FDCWD, path, unix.AT_NO_AUTOMOUNT, unix.STATX_BTIME|unix.STATX_INO, &stat)
	if err != nil || stat.Mask&unix.STATX_BTIME == 0 || stat.Ino != inode {
		return time.Time{}
	}
	return time.Unix(stat.Btime.Sec, int64(stat.Btime.Nsec))
}
