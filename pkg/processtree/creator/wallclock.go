package processtreecreator

import "time"

// wallClockNs returns the current wall-clock time in nanoseconds since the
// Unix epoch. It is the exit-arrival clock on platforms that have no
// boot-relative process start time (see boottime_other.go). It is kept in a
// file without a build constraint so that its tests run on every platform.
func wallClockNs() uint64 {
	return uint64(time.Now().UnixNano())
}
