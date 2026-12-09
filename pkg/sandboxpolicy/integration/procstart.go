package integration

import (
	"bytes"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/utils/host"
	"golang.org/x/sys/unix"
)

// userHZ is the unit of /proc/<pid>/stat starttime: USER_HZ, which the
// kernel exports as 100 ticks per second on every architecture.
const userHZ = 100

// bootClock returns the time since boot (CLOCK_BOOTTIME), the clock
// /proc/<pid>/stat starttime counts on (since Linux 5.3). A wall-clock step
// does not move it.
func bootClock() (time.Duration, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0, err
	}
	return time.Duration(ts.Nano()), nil
}

// hostProcessStart returns when the host process pid started, as time since
// boot, from the host procfs (sandboxpolicy.Binding.PreExisting).
func hostProcessStart(pid uint32) (time.Duration, error) {
	return processStart(host.HostProcFs, pid)
}

// processStart returns when process pid started, as time since boot:
// starttime (field 22, clock ticks since boot) from <procRoot>/<pid>/stat.
// Any read or parse failure is an error.
func processStart(procRoot string, pid uint32) (time.Duration, error) {
	if pid == 0 {
		return 0, fmt.Errorf("no process id")
	}
	stat, err := os.ReadFile(filepath.Join(procRoot, strconv.FormatUint(uint64(pid), 10), "stat"))
	if err != nil {
		return 0, err
	}
	// comm (field 2) is in parentheses and may hold spaces and ')': the
	// fields after it start after the last ')'.
	end := bytes.LastIndexByte(stat, ')')
	if end < 0 {
		return 0, fmt.Errorf("process %d stat: no command field", pid)
	}
	fields := bytes.Fields(stat[end+1:])
	// fields[0] is field 3 (state), so field 22 is fields[19].
	if len(fields) < 20 {
		return 0, fmt.Errorf("process %d stat: %d fields after the command", pid, len(fields))
	}
	ticks, err := strconv.ParseUint(string(fields[19]), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("process %d stat: starttime: %w", pid, err)
	}
	// One tick is time.Second/userHZ (10 ms): multiply by that, not by
	// time.Second first, so the product cannot overflow within any uptime;
	// an absurd value is an error, never a wrapped duration.
	const tick = time.Second / userHZ
	if ticks > uint64(math.MaxInt64/int64(tick)) {
		return 0, fmt.Errorf("process %d stat: starttime %d out of range", pid, ticks)
	}
	return time.Duration(ticks) * tick, nil
}
