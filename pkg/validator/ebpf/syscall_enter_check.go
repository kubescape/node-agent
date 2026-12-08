package ebpf

import (
	"errors"
	"fmt"
	"runtime"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// SyscallEnterVerdict is the result of CheckSyscallEnterTracepoint.
type SyscallEnterVerdict int

const (
	// SyscallEnterUnknown: the check could not decide (one usable CPU, a load
	// or attach error, or counts that fit neither case).
	SyscallEnterUnknown SyscallEnterVerdict = iota
	// SyscallEnterOK: a sys_enter_execve program ran on a CPU without the perf event.
	SyscallEnterOK
	// SyscallEnterBroken: it did not, while sys_exit_execve did.
	SyscallEnterBroken
)

func (v SyscallEnterVerdict) String() string {
	switch v {
	case SyscallEnterOK:
		return "ok"
	case SyscallEnterBroken:
		return "broken"
	default:
		return "unknown"
	}
}

// ErrNoProbeCPU: the process may run only on CPU 0. The check needs a
// second CPU; with one CPU the kernel bug cannot drop events.
var ErrNoProbeCPU = errors.New("no CPU other than 0 is available")

// syscallEnterCheckCalls is the number of execve calls made on the probe CPU.
const syscallEnterCheckCalls = 20

// CheckSyscallEnterTracepoint tests whether a BPF program attached to
// syscalls/sys_enter_execve runs on every CPU.
//
// Some kernels run BPF programs on a syscall enter tracepoint only on CPUs
// where that tracepoint has a perf event: linux-7.1.y from v7.1.6 and Ubuntu 7.0
// kernels from 7.0.0-38, through the stable backport be94a3a77e7e (of mainline
// 2c2b322acdcc) without 57918341dd19. cilium/ebpf opens that perf event on
// CPU 0 only. Only syscalls whose enter event copies user memory are affected
// (execve, open, openat, link, symlink, init_module, write, ...). On such a
// kernel the exec, open, hardlink, symlink, kmod and HTTP (write) tracers and
// the IG container hook lose the events of every CPU but one.
//
// The check attaches a counter to sys_enter_execve and sys_exit_execve the
// way the gadgets attach (link.Tracepoint), then calls execve("/") on a thread
// pinned to a CPU other than 0. Executing a directory always fails with
// EACCES, so the process is never replaced. It needs the privileges that
// loading the gadgets needs.
func CheckSyscallEnterTracepoint() (SyscallEnterVerdict, error) {
	cpu, err := probeCPU()
	if err != nil {
		return SyscallEnterUnknown, err
	}

	enterCounts, enterProg, err := newCounterProgram("syscall_enter_check_enter")
	if err != nil {
		return SyscallEnterUnknown, err
	}
	defer enterCounts.Close()
	defer enterProg.Close()
	exitCounts, exitProg, err := newCounterProgram("syscall_enter_check_exit")
	if err != nil {
		return SyscallEnterUnknown, err
	}
	defer exitCounts.Close()
	defer exitProg.Close()

	enterLink, err := link.Tracepoint("syscalls", "sys_enter_execve", enterProg, nil)
	if err != nil {
		return SyscallEnterUnknown, fmt.Errorf("attaching sys_enter_execve: %w", err)
	}
	defer enterLink.Close()
	exitLink, err := link.Tracepoint("syscalls", "sys_exit_execve", exitProg, nil)
	if err != nil {
		return SyscallEnterUnknown, fmt.Errorf("attaching sys_exit_execve: %w", err)
	}
	defer exitLink.Close()

	enterBefore, err := perCPUCount(enterCounts, cpu)
	if err != nil {
		return SyscallEnterUnknown, err
	}
	exitBefore, err := perCPUCount(exitCounts, cpu)
	if err != nil {
		return SyscallEnterUnknown, err
	}
	if err := execveOnCPU(cpu, syscallEnterCheckCalls); err != nil {
		return SyscallEnterUnknown, err
	}
	enterAfter, err := perCPUCount(enterCounts, cpu)
	if err != nil {
		return SyscallEnterUnknown, err
	}
	exitAfter, err := perCPUCount(exitCounts, cpu)
	if err != nil {
		return SyscallEnterUnknown, err
	}
	return classifySyscallEnter(enterAfter-enterBefore, exitAfter-exitBefore, syscallEnterCheckCalls), nil
}

// classifySyscallEnter turns the counts seen on the probe CPU into a verdict.
// Other processes on that CPU can add to both counts, never subtract.
func classifySyscallEnter(enter, exit, calls uint64) SyscallEnterVerdict {
	switch {
	case exit < calls:
		// The exit program missed our own calls: the setup did not work.
		return SyscallEnterUnknown
	case enter >= calls:
		return SyscallEnterOK
	case enter == 0:
		return SyscallEnterBroken
	default:
		return SyscallEnterUnknown
	}
}

// probeCPU returns the highest CPU this process may run on, other than CPU 0.
func probeCPU() (int, error) {
	var set unix.CPUSet
	if err := unix.SchedGetaffinity(0, &set); err != nil {
		return 0, fmt.Errorf("reading CPU affinity: %w", err)
	}
	for cpu := len(set)*64 - 1; cpu > 0; cpu-- {
		if set.IsSet(cpu) {
			return cpu, nil
		}
	}
	return 0, ErrNoProbeCPU
}

// newCounterProgram returns a one-entry per-CPU array and a tracepoint
// program that increments it.
func newCounterProgram(name string) (*ebpf.Map, *ebpf.Program, error) {
	counts, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.PerCPUArray,
		KeySize:    4,
		ValueSize:  8,
		MaxEntries: 1,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("creating counter map: %w", err)
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:    name[:min(len(name), 15)],
		Type:    ebpf.TracePoint,
		License: "GPL",
		Instructions: asm.Instructions{
			// key = 0 on the stack; r0 = bpf_map_lookup_elem(&counts, &key)
			asm.StoreImm(asm.RFP, -4, 0, asm.Word),
			asm.LoadMapPtr(asm.R1, counts.FD()),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -4),
			asm.FnMapLookupElem.Call(),
			asm.JEq.Imm(asm.R0, 0, "out"),
			// (*r0)++: a per-CPU value has one writer at a time
			asm.LoadMem(asm.R1, asm.R0, 0, asm.DWord),
			asm.Add.Imm(asm.R1, 1),
			asm.StoreMem(asm.R0, 0, asm.R1, asm.DWord),
			asm.Mov.Imm(asm.R0, 0).WithSymbol("out"),
			asm.Return(),
		},
	})
	if err != nil {
		counts.Close()
		return nil, nil, fmt.Errorf("loading counter program: %w", err)
	}
	return counts, prog, nil
}

// perCPUCount reads the counter of one CPU.
func perCPUCount(counts *ebpf.Map, cpu int) (uint64, error) {
	var values []uint64
	if err := counts.Lookup(uint32(0), &values); err != nil {
		return 0, fmt.Errorf("reading counter: %w", err)
	}
	if cpu >= len(values) {
		return 0, fmt.Errorf("CPU %d has no counter (%d possible CPUs)", cpu, len(values))
	}
	return values[cpu], nil
}

// execveOnCPU calls execve("/") n times on a thread pinned to cpu. The thread
// is never unlocked: Go terminates it when the goroutine exits, so the
// narrowed affinity does not reach other goroutines.
func execveOnCPU(cpu, n int) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		var set unix.CPUSet
		set.Set(cpu)
		if err := unix.SchedSetaffinity(0, &set); err != nil {
			errc <- fmt.Errorf("pinning to CPU %d: %w", cpu, err)
			return
		}
		argv := []string{"/"}
		for range n {
			// A directory is never executable: execve fails with EACCES.
			if err := unix.Exec("/", argv, nil); !errors.Is(err, unix.EACCES) {
				errc <- fmt.Errorf("execve(\"/\") returned %v, want EACCES", err)
				return
			}
		}
		errc <- nil
	}()
	return <-errc
}
