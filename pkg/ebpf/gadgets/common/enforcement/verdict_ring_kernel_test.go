//go:build linux && verdict_kernel

// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package enforcement

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	filepolicy "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_file/policy"
	netpolicy "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_network/policy"
	privpolicy "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_privilege/policy"
)

// Run only in a disposable VM in a dedicated cgroup (see ../README.md).
// Leave the events unread. Check the budget first, then keep denying until
// the ring is full and check the loss independently of rate limiting.
func TestVerdictRing(t *testing.T) {
	for _, section := range []string{"file", "network", "privilege"} {
		t.Run(section, func(t *testing.T) {
			maps, deny, cgroupID := verdictHook(t, section)
			b := &Bindings{
				counters: maps["counters"], counterSlots: verdictCounterCount,
				summaries: maps["verdict_summaries"],
			}
			cpus, err := ebpf.PossibleCPU()
			if err != nil {
				t.Fatal(err)
			}
			// Clear only the test instance's per-CPU report windows between
			// bursts. This works on one CPU without sleeps or clock alignment.
			windows := make([][16]byte, cpus) // struct report_window
			send := func() VerdictCounters {
				t.Helper()
				for range 8 { // two windows of 100 reports on four CPUs
					if err := maps["report_windows"].Put(uint32(0), windows); err != nil {
						t.Fatal(err)
					}
					for range 100 {
						if err := deny(); err != unix.EPERM {
							t.Fatalf("expected EPERM, got %v", err)
						}
					}
				}
				v, err := b.VerdictCounters()
				if err != nil {
					t.Fatal(err)
				}
				t.Logf("%d bytes: %+v", maps["events"].MaxEntries(), v)
				return v
			}
			if got := send(); got != (VerdictCounters{Denied: 800, Submitted: 800}) {
				t.Errorf("two windows must fit: %+v", got)
			}
			v := send()
			if v.Denied != 1600 || v.Submitted < 800 || v.Submitted+v.Dropped != v.Denied ||
				v.Dropped == 0 || v.RateLimited != 0 || v.SummaryOverflow != 0 || v.SectionErrors != 0 {
				t.Fatalf("expected only ring drops: %+v", v)
			}
			summaries, err := b.DrainVerdictSummaries(summaryBatch)
			if err != nil {
				t.Fatal(err)
			}
			if len(summaries) != 1 || summaries[0].RateLimited || !summaries[0].Enforce || summaries[0].Count != v.Dropped {
				t.Fatalf("full ring: %+v, summaries %+v", v, summaries)
			}
			// All three fixtures deny by default (rule 1) in slot 0, generation 1.
			got := summaries[0]
			if got.CgroupID != cgroupID || got.Slot != 0 || got.RuleID != 1 || got.Generation != 1 {
				t.Errorf("full ring identity: got cgroup=%d slot=%d rule=%d generation=%d, want cgroup=%d slot=0 rule=1 generation=1",
					got.CgroupID, got.Slot, got.RuleID, got.Generation, cgroupID)
			}
		})
	}
}

// TestVerdictRingLoad measures the workload in ../README.md with the real
// report windows. Scheduling can change the rate, so only TestVerdictRing
// above asserts the exact number of reports that must fit.
func TestVerdictRingLoad(t *testing.T) {
	for _, section := range []string{"file", "network", "privilege"} {
		t.Run(section, func(t *testing.T) {
			maps, deny, _ := verdictHook(t, section)
			reader, err := ringbuf.NewReader(maps["events"])
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			// Start just inside a fresh bpf_ktime_get_ns() second.
			var ts unix.Timespec
			if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
				t.Fatal(err)
			}
			start := time.Now().Add(time.Second - time.Duration(ts.Nsec) + 10*time.Millisecond)
			var wg sync.WaitGroup
			for cpu := range 4 {
				wg.Go(func() {
					// Exit with the thread still locked to retire its affinity.
					runtime.LockOSThread()
					var mask unix.CPUSet
					mask.Set(cpu)
					if err := unix.SchedSetaffinity(0, &mask); err != nil {
						t.Error(err)
						return
					}
					for batch := range 20 {
						time.Sleep(time.Until(start.Add(time.Duration(batch) * 100 * time.Millisecond)))
						for range 1000 {
							if err := deny(); err != unix.EPERM {
								t.Errorf("expected EPERM, got %v", err)
								return
							}
						}
					}
				})
			}
			wg.Wait()
			time.Sleep(time.Until(start.Add(2 * time.Second)))
			elapsed := time.Since(start)
			b := &Bindings{counters: maps["counters"], counterSlots: verdictCounterCount}
			v, err := b.VerdictCounters()
			if err != nil {
				t.Fatal(err)
			}
			if v.Denied != 80000 || v.Submitted == 0 || v.Denied != v.Submitted+v.Dropped+v.RateLimited || v.SectionErrors != 0 {
				t.Fatalf("unexpected counters: %+v", v)
			}
			used := uint64(reader.AvailableBytes())
			if used == 0 || used%v.Submitted != 0 {
				t.Fatalf("%d bytes in the ring for %d submissions", used, v.Submitted)
			}
			t.Logf("%s, %d bytes per record, %.1f reports/s, %.1f drops/s: %+v",
				elapsed, used/v.Submitted, float64(v.Submitted+v.Dropped)/elapsed.Seconds(),
				float64(v.Dropped)/elapsed.Seconds(), v)
		})
	}
}

// Load just the selected production hook with fresh, unpinned maps. The
// test must be the only process in a non-root cgroup on a unified hierarchy.
func verdictHook(t *testing.T, section string) (map[string]*ebpf.Map, func() error, uint64) {
	t.Helper()
	dir := os.Getenv("VERDICT_OBJECT_DIR")
	if dir == "" {
		t.Fatal("set VERDICT_OBJECT_DIR to the directory of section objects")
	}
	membership, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	path, ok := strings.CutPrefix(strings.TrimSpace(string(membership)), "0::/")
	if !ok || !filepath.IsLocal(path) {
		t.Fatal("run in a dedicated cgroup v2 child")
	}
	cg := filepath.Join("/sys/fs/cgroup", path)
	pids, err := os.ReadFile(filepath.Join(cg, "cgroup.procs"))
	if err != nil || strings.TrimSpace(string(pids)) != fmt.Sprint(os.Getpid()) {
		t.Fatalf("run alone in %s: pids %q, error %v", cg, pids, err)
	}
	var st unix.Stat_t
	if err := unix.Stat(cg, &st); err != nil {
		t.Fatal(err)
	}
	spec, err := ebpf.LoadCollectionSpec(filepath.Join(dir, section+".o"))
	if err != nil {
		t.Fatal(err)
	}
	fixture := map[string]struct{ prefix, hook string }{
		"file":      {"sbx1_file_", "ig_file_open"},
		"network":   {"sbx1_net_", "ig_net_connect"},
		"privilege": {"sbx1_priv_", "ig_priv_setuid"},
	}[section]
	prefix, hook := fixture.prefix, fixture.hook
	if spec.Programs[hook] == nil {
		t.Fatalf("%s.o has no %s", section, hook)
	}
	spec.Programs = map[string]*ebpf.ProgramSpec{hook: spec.Programs[hook]}
	for _, m := range spec.Maps {
		m.Pinning = ebpf.PinNone
	}
	obj, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("load %s: %+v", hook, err)
	}
	t.Cleanup(obj.Close)
	for _, name := range []string{"events", "counters", "report_windows", "verdict_summaries"} {
		if obj.Maps[name] == nil {
			t.Fatalf("%s.o has no %s map", section, name)
		}
	}
	put := func(name string, key, value any) {
		t.Helper()
		m := obj.Maps[prefix+name]
		if m == nil {
			t.Fatalf("missing map %s%s", prefix, name)
		}
		if err := m.Put(key, value); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// Publish generation 1 in slot 0, buffer 0.
	put(SlotStateMap, uint32(0), slotState(0, 1))
	put("bindings", st.Ino, bindingValue{Flags: bindingStrict})
	if section != "network" {
		pidfd, err := unix.PidfdOpen(os.Getpid(), 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(pidfd)
		put("armed_tasks", uint32(pidfd), uint32(1))
	}
	var deny func() error
	switch section {
	case "file":
		defaults := map[string]filepolicy.Default{}
		for _, kind := range filepolicy.AccessKinds {
			defaults[kind] = filepolicy.Default{Action: "deny"}
		}
		policy, err := filepolicy.CompileKernel(filepolicy.Document{
			Version: 1, Policy: filepolicy.Policy{Mode: "enforce", File: filepolicy.Section{Defaults: defaults}},
		}, 1)
		if err != nil {
			t.Fatal(err)
		}
		put("file_slots", uint32(0), policy.Slots[0])
		path := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
		deny = func() error {
			fd, err := unix.Open(path, unix.O_RDONLY, 0)
			if err == nil {
				unix.Close(fd)
			}
			return err
		}
	case "network":
		policy, err := netpolicy.CompileKernel(netpolicy.Document{
			Version: 1, Policy: netpolicy.Policy{Mode: "enforce", Egress: netpolicy.Section{Default: "deny"}},
		}, 1)
		if err != nil {
			t.Fatal(err)
		}
		put("net_slots", uint32(0), policy.Slots[0])
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { unix.Close(fd) })
		deny = func() error {
			return unix.Connect(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}, Port: 80})
		}
	case "privilege":
		policy, err := privpolicy.CompileKernel(privpolicy.Document{
			Version: 1, Policy: privpolicy.Policy{Mode: "enforce", Privilege: privpolicy.Section{Default: "deny"}},
		}, 1)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range policy.Entries {
			put("policy", e.Key, e.Value)
		}
		deny = func() error {
			_, _, errno := unix.RawSyscall(unix.SYS_SETUID, uintptr(os.Getuid()), 0, 0)
			return errno
		}
	}
	l, err := link.AttachLSM(link.LSMOptions{Program: obj.Programs[hook]})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return obj.Maps, deny, st.Ino
}
