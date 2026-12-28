//go:build !linux && !darwin

package filetree

import (
	"syscall"
	"time"
)

func statusChangeTime(*syscall.Stat_t) (time.Time, bool) {
	return time.Time{}, false
}
