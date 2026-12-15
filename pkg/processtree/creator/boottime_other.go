//go:build !linux

package processtreecreator

// readBootTimeNs has no CLOCK_BOOTTIME source outside Linux. It returns 0,
// which every consumer treats as "unknown" (see boottime_linux.go), so the
// delayed-deletion guard falls through to unconditional deletion.
func readBootTimeNs() uint64 {
	return 0
}
