package filetree

import (
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// birthTime reads the creation time from the object already opened for the
// snapshot. A later path replacement cannot mix metadata from two objects.
func birthTime(handle *os.File) time.Time {
	var stat unix.Statx_t
	err := unix.Statx(int(handle.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_NO_AUTOMOUNT, unix.STATX_BTIME, &stat)
	if err != nil || stat.Mask&unix.STATX_BTIME == 0 {
		return time.Time{}
	}
	return time.Unix(stat.Btime.Sec, int64(stat.Btime.Nsec))
}
