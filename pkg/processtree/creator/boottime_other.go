//go:build !linux

package processtreecreator

// readBootTimeNs returns the current wall-clock time in nanoseconds since the
// Unix epoch.
//
// Outside Linux there is no /proc start time and no CLOCK_BOOTTIME. The
// creation time an operating system records for a process there (on Windows,
// the FILETIME that GetProcessTimes returns) is a wall-clock value, so the wall
// clock is the clock domain of process creation on these platforms. A caller
// that feeds ProcessEvent.StartTimeNs for a procfs-style scan must supply the
// process creation time in the same unit: nanoseconds since the Unix epoch.
//
// Returning 0 here would mean "unknown" to the delayed-deletion guard in
// exitByPid and switch it off for every exit, so a delayed exit of an earlier
// process could delete the node of a live process that reuses its pid.
//
// The clock reports 0 once it has seen the wall clock go backward; see
// wallClock for why.
func readBootTimeNs() uint64 {
	return defaultWallClock.nowNs()
}

var defaultWallClock = newWallClock()
