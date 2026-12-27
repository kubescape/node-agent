package filetree

import (
	"syscall"
	"time"
)

// statusChangeTime returns the time of the last change to the content or the attributes. Unlike
// the modification time, a program cannot set it directly.
func statusChangeTime(stat *syscall.Stat_t) (time.Time, bool) {
	return time.Unix(int64(stat.Ctim.Sec), int64(stat.Ctim.Nsec)), true
}
