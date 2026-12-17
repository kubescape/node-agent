//go:build linux && subscriber_load

// Command agent-load runs only inside the disposable guest from run.sh.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const execRate = 100

func main() {
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil || !slices.Contains(strings.Fields(string(cmdline)), "agent_load=1") {
		log.Fatal("only run inside the load test VM")
	}
	serveFixtures()
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ring, _ := strconv.Atoi(os.Getenv("LOAD_RING"))
	mode := os.Getenv("LOAD_MODE")
	if (mode != "shared" && mode != "direct") || (ring != 262144 && ring != 1048576) {
		return fmt.Errorf("invalid mode %q or ring %d", mode, ring)
	}
	if mode == "direct" {
		mode = ""
	}
	seconds, _ := strconv.Atoi(os.Getenv("LOAD_SECONDS"))
	rate, _ := strconv.Atoi(os.Getenv("LOAD_RATE"))
	if seconds < 1 || seconds > 60 || rate < 1000 || rate > 1000000 || rate%1000 != 0 {
		return fmt.Errorf("invalid workload: %ds at %d/s", seconds, rate)
	}
	config := fmt.Sprintf(`{
        "runtimeDetectionEnabled": true, "hostMonitoringEnabled": true,
        "prometheusExporterEnabled": true, "workerPoolSize": 32, "workerChannelSize": 65536,
        "applicationProfileServiceEnabled": false, "eventDedup": {"enabled":false},
        "dBpf":true, "dCapSys":true, "dDns":true, "dExit":true, "dFork":true, "dHardlink":true,
        "dHttp":true, "dIouring":true, "dKmod":true, "dNetwork":true, "dPtrace":true, "dRandomx":true,
        "dSeccomp":true, "dSsh":true, "dSymlink":true, "dTop":true, "dUnshare":true,
        "openEventsBufferBytes": %d,
        "subscriberQueue": {"mode":%q, "slots":45000, "maxBytes":100663296}
    }`, ring, mode)
	if err := os.WriteFile("/etc/config/config.json", []byte(config), 0o600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(seconds+65)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/node-agent")
	// Only the host mount namespace is monitored. Keep the agent's own
	// file accesses out of the measured stream.
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNS}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	result, err := measure(ctx, cmd.Process.Pid, seconds, rate, ring)
	if err != nil {
		cancel()
		_ = cmd.Wait()
		return err
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		cancel()
		_ = cmd.Wait()
		return err
	}
	if err := cmd.Wait(); err != nil {
		return err
	}
	data, err := json.Marshal(result)
	if err != nil {
		return err
	}
	fmt.Printf("\nAGENT_RESULT %s\n", data)
	return nil
}

func workload(ctx context.Context, seconds, opens, execs int) error {
	gen := exec.CommandContext(ctx, "/openload", strconv.Itoa(seconds), strconv.Itoa(opens), strconv.Itoa(execs))
	// Otherwise os/exec opens /dev/null in the monitored namespace.
	gen.Stdin = os.Stdin
	if out, err := gen.CombinedOutput(); err != nil {
		return fmt.Errorf("producer: %w: %s", err, out)
	}
	return nil
}

// In this guest the other rings are 256 KiB. Check the kernel's map
// sizes before timing so an ignored open buffer override fails the run.
func checkRings(pid, want int) error {
	path := fmt.Sprintf("/proc/%d/fdinfo/", pid)
	infos, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	largest := 0
	for _, info := range infos {
		data, err := os.ReadFile(path + info.Name())
		if errors.Is(err, os.ErrNotExist) {
			// A transient fd closed during enumeration.
			continue
		}
		if err != nil {
			return err
		}
		var kind, size int
		for line := range strings.SplitSeq(string(data), "\n") {
			key, value, _ := strings.Cut(line, ":")
			switch key {
			case "map_type":
				kind, _ = strconv.Atoi(strings.TrimSpace(value))
			case "max_entries":
				size, _ = strconv.Atoi(strings.TrimSpace(value))
			}
		}
		if kind == unix.BPF_MAP_TYPE_RINGBUF {
			largest = max(largest, size)
		}
	}
	if largest != want {
		return fmt.Errorf("largest agent ring has %d bytes, want %d", largest, want)
	}
	return nil
}

func warmup(ctx context.Context, pid, ring int) (counters, error) {
	// Rule delivery via the watch and the first sync are asynchronous.
	var last error
	checked := false
	for range 15 {
		if err := workload(ctx, 1, 1000, 20); err != nil {
			return counters{}, err
		}
		time.Sleep(300 * time.Millisecond)
		c, err := scrape()
		last = err
		if err == nil && c.OpenProcessed > 0 && c.ExecProcessed > 0 {
			if !checked {
				if err := checkRings(pid, ring); err != nil {
					return counters{}, err
				}
				checked = true
				continue
			}
			time.Sleep(time.Second)
			base, err := scrape()
			last = err
			if err == nil && base == c {
				return base, nil
			}
		}
	}
	if last != nil {
		return counters{}, fmt.Errorf("warmup: last metrics scrape failed: %w", last)
	}
	return counters{}, errors.New("warmup: rules never ready or counters still changing")
}

type trial struct {
	Mode                                               string
	RingBytes, Seconds, OpensPerSecond, ExecsPerSecond int
	GeneratorSeconds, DrainSeconds, CPUSeconds         float64
	PeakRSSKiB                                         int
	counters
}

func measure(ctx context.Context, pid, seconds, rate, ring int) (trial, error) {
	var t trial
	base, err := warmup(ctx, pid, ring)
	if err != nil {
		return t, err
	}
	cpu, err := cpuTime(pid)
	if err != nil {
		return t, err
	}
	start := time.Now()
	if err := workload(ctx, seconds, rate, execRate); err != nil {
		return t, err
	}
	end := time.Now()
	t.GeneratorSeconds = end.Sub(start).Seconds()
	if t.GeneratorSeconds > float64(seconds)*1.05 {
		return t, fmt.Errorf("producer too slow: %.3fs", t.GeneratorSeconds)
	}
	// The supervisor itself accounts for one additional exec. Wait for
	// delayed kernel loss reports as well as asynchronous event processing.
	for {
		time.Sleep(100 * time.Millisecond)
		c, err := scrape()
		if err != nil {
			return t, err
		}
		t.counters = c.since(base)
		if t.complete(int64(seconds*rate), int64(seconds*execRate+1)) {
			break
		}
		if time.Since(end) > 15*time.Second {
			return t, fmt.Errorf("unreconciled trial: %+v", t.counters)
		}
	}
	t.DrainSeconds = time.Since(end).Seconds()
	after, err := cpuTime(pid)
	if err != nil {
		return t, err
	}
	t.CPUSeconds = (after - cpu).Seconds()
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return t, err
	}
	for line := range strings.SplitSeq(string(status), "\n") {
		if strings.HasPrefix(line, "VmHWM:") {
			_, err = fmt.Sscanf(line, "VmHWM: %d kB", &t.PeakRSSKiB)
			if err != nil {
				return t, err
			}
		}
	}
	if t.PeakRSSKiB <= 0 {
		return t, fmt.Errorf("missing VmHWM")
	}
	t.Mode = os.Getenv("LOAD_MODE")
	t.RingBytes = ring
	t.Seconds, t.OpensPerSecond, t.ExecsPerSecond = seconds, rate, execRate
	return t, nil
}

// Linux MAKE_PROCESS_CPUCLOCK(pid, CPUCLOCK_SCHED). No file opens in the
// monitored namespace between the baseline and the last metrics scrape.
func cpuTime(pid int) (time.Duration, error) {
	var ts unix.Timespec
	err := unix.ClockGettime(int32(^pid<<3|2), &ts)
	return time.Duration(ts.Nano()), err
}
