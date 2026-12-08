package integration

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/utils/host"
)

// userHZ is the unit of /proc/<pid>/stat starttime: USER_HZ, which the
// kernel exports as 100 ticks per second on every architecture.
const userHZ = 100

// hostProcessStart returns when the host process pid started, from the host
// procfs (sandboxpolicy.Binding.PreExisting).
func hostProcessStart(pid uint32) (time.Time, error) {
	return processStart(host.HostProcFs, pid)
}

// processStart returns when process pid started: btime from <procRoot>/stat
// plus starttime (field 22, clock ticks since boot) from
// <procRoot>/<pid>/stat. btime has whole seconds, so the result can be up to
// a second early. Any read or parse failure is an error.
func processStart(procRoot string, pid uint32) (time.Time, error) {
	if pid == 0 {
		return time.Time{}, fmt.Errorf("no process id")
	}
	stat, err := os.ReadFile(filepath.Join(procRoot, strconv.FormatUint(uint64(pid), 10), "stat"))
	if err != nil {
		return time.Time{}, err
	}
	// comm (field 2) is in parentheses and may hold spaces and ')': the
	// fields after it start after the last ')'.
	end := bytes.LastIndexByte(stat, ')')
	if end < 0 {
		return time.Time{}, fmt.Errorf("process %d stat: no command field", pid)
	}
	fields := bytes.Fields(stat[end+1:])
	// fields[0] is field 3 (state), so field 22 is fields[19].
	if len(fields) < 20 {
		return time.Time{}, fmt.Errorf("process %d stat: %d fields after the command", pid, len(fields))
	}
	ticks, err := strconv.ParseUint(string(fields[19]), 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("process %d stat: starttime: %w", pid, err)
	}
	btime, err := bootTime(procRoot)
	if err != nil {
		return time.Time{}, err
	}
	return time.Unix(btime, 0).Add(time.Duration(ticks) * time.Second / userHZ), nil
}

func bootTime(procRoot string) (int64, error) {
	f, err := os.Open(filepath.Join(procRoot, "stat"))
	if err != nil {
		return 0, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if value, ok := bytes.CutPrefix(scanner.Bytes(), []byte("btime ")); ok {
			return strconv.ParseInt(string(bytes.TrimSpace(value)), 10, 64)
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	return 0, fmt.Errorf("%s/stat: no btime", procRoot)
}
