// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

// Package kerneltest is an opt-in kernel test of the root barrier header and
// its Go attestation. Run it only in a disposable BPF-LSM-enabled VM, as root,
// with clang, bpftool, libbpf headers and util-linux:
//
//	IG_ROOT_BARRIER_KERNEL_TEST=1 ./kerneltest.test -test.v
//
// It compiles testdata/barrier.bpf.c and testdata/owner.bpf.c, attaches the
// barrier programs, and covers only one new cgroup.
package kerneltest

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/kubescape/node-agent/pkg/ebpf/gadgets/common/rootbarrier"
)

func compile(t *testing.T, source string, defines ...string) *ebpf.CollectionSpec {
	t.Helper()
	dir := t.TempDir()
	vmlinux, err := exec.Command("bpftool", "btf", "dump", "file", "/sys/kernel/btf/vmlinux", "format", "c").Output()
	if err != nil {
		t.Fatalf("bpftool: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "vmlinux.h"), vmlinux, 0o644); err != nil {
		t.Fatal(err)
	}
	arch := map[string]string{"amd64": "x86", "arm64": "arm64"}[runtime.GOARCH]
	object := filepath.Join(dir, "barrier.o")
	args := []string{"-g", "-O2", "-target", "bpf", "-D__TARGET_ARCH_" + arch, "-I", dir}
	for _, d := range defines {
		args = append(args, "-D"+d)
	}
	args = append(args, "-c", source, "-o", object)
	if out, err := exec.Command("clang", args...).CombinedOutput(); err != nil {
		t.Fatalf("clang: %v\n%s", err, out)
	}
	spec, err := ebpf.LoadCollectionSpec(object)
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

// inCgroup runs a shell command as a process that first moves itself into the
// cgroup.
func inCgroup(cgroup, command string) error {
	script := fmt.Sprintf("echo $$ > %s/cgroup.procs && exec %s", cgroup, command)
	out, err := exec.Command("sh", "-c", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func optIn(t *testing.T) {
	if os.Getenv("IG_ROOT_BARRIER_KERNEL_TEST") != "1" {
		t.Skip("explicit disposable kernel fixture opt-in required")
	}
}

func load(t *testing.T, spec *ebpf.CollectionSpec) *ebpf.Collection {
	t.Helper()
	collection, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{})
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			t.Fatalf("verifier: %+v", ve)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { collection.Close() })
	return collection
}

func attach(t *testing.T, collection *ebpf.Collection, programs ...string) {
	t.Helper()
	for _, name := range programs {
		l, err := link.AttachLSM(link.LSMOptions{Program: collection.Programs[name]})
		if err != nil {
			t.Fatalf("attaching %s: %v", name, err)
		}
		t.Cleanup(func() { l.Close() })
	}
}

func programs(hooks []rootbarrier.Hook) []string {
	var names []string
	for _, h := range hooks {
		names = append(names, h.Program)
	}
	return names
}

// coverCgroup creates a new cgroup and covers it (coverage 1).
func coverCgroup(t *testing.T, collection *ebpf.Collection) string {
	t.Helper()
	cgroup := filepath.Join("/sys/fs/cgroup", fmt.Sprintf("root-barrier-kerneltest-%d", os.Getpid()))
	if err := os.Mkdir(cgroup, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(cgroup) })
	var st unix.Stat_t
	if err := unix.Stat(cgroup, &st); err != nil {
		t.Fatal(err)
	}
	if err := collection.Maps["covered_cgroups"].Put(st.Ino, uint32(1)); err != nil {
		t.Fatal(err)
	}
	return cgroup
}

func TestRootBarrierKernel(t *testing.T) {
	optIn(t)
	collection := load(t, compile(t, "testdata/barrier.bpf.c"))
	counters := collection.Maps[rootbarrier.CountersMap]
	probe := collection.Maps[rootbarrier.ProbeMap]
	if err := rootbarrier.Attest(counters, rootbarrier.Hooks); err == nil {
		t.Fatal("attestation passed before any program was attached")
	}
	attach(t, collection, programs(rootbarrier.Hooks)...)
	if err := rootbarrier.VerifyMaps(counters, probe, rootbarrier.Hooks); err != nil {
		t.Fatalf("verify: %v", err)
	}
	// A gadget with only the instance's maps reads the program IDs once and
	// then attests by ID.
	byID, err := rootbarrier.ProgramIDs(counters, rootbarrier.Hooks)
	if err != nil {
		t.Fatalf("program IDs: %v", err)
	}
	if err := rootbarrier.Attest(counters, byID); err != nil {
		t.Fatalf("attest by program ID: %v", err)
	}
	cgroup := coverCgroup(t, collection)

	commands := map[rootbarrier.Op]string{
		rootbarrier.OpChroot:    "chroot / true",
		rootbarrier.OpUnshareNS: "unshare -m true",
		rootbarrier.OpUserns:    "unshare -U true",
		rootbarrier.OpSetns:     "nsenter -t 1 -m true",
	}
	for op, command := range commands {
		if err := exec.Command("sh", "-c", command).Run(); err != nil {
			t.Errorf("%s outside the covered cgroup: %v", command, err)
		}
		before, err := rootbarrier.Denials(counters)
		if err != nil {
			t.Fatal(err)
		}
		err = inCgroup(cgroup, command)
		if err == nil || !strings.Contains(err.Error(), "Operation not permitted") {
			t.Errorf("%s in the covered cgroup: %v", command, err)
		}
		after, err := rootbarrier.Denials(counters)
		if err != nil {
			t.Fatal(err)
		}
		if after[op] == before[op] {
			t.Errorf("%s: the barrier did not count %s", command, op)
		}
	}
	// Joining another namespace type stays allowed.
	if err := inCgroup(cgroup, "nsenter -t 1 -C true"); err != nil {
		t.Errorf("setns into a cgroup namespace: %v", err)
	}

	// A predicate fault denies under Strict and allows under Audit, and
	// each is counted.
	var st unix.Stat_t
	if err := unix.Stat(cgroup, &st); err != nil {
		t.Fatal(err)
	}
	faultsMap := collection.Maps[rootbarrier.FaultsMap]
	for _, tc := range []struct {
		coverage uint32
		fault    rootbarrier.Fault
		denied   bool
	}{{2, rootbarrier.FaultDenied, true}, {3, rootbarrier.FaultAllowed, false}} {
		if err := collection.Maps["covered_cgroups"].Put(st.Ino, tc.coverage); err != nil {
			t.Fatal(err)
		}
		before, err := rootbarrier.Faults(faultsMap)
		if err != nil {
			t.Fatal(err)
		}
		err = inCgroup(cgroup, "chroot / true")
		if denied := err != nil && strings.Contains(err.Error(), "Operation not permitted"); denied != tc.denied {
			t.Errorf("coverage %d: chroot result %v, want denied %v", tc.coverage, err, tc.denied)
		}
		after, err := rootbarrier.Faults(faultsMap)
		if err != nil {
			t.Fatal(err)
		}
		if after[tc.fault] == before[tc.fault] {
			t.Errorf("coverage %d: fault %d not counted", tc.coverage, tc.fault)
		}
	}

	// With kernel.ftrace_enabled=0 the links stay live, so Attest must
	// refuse on the sysctl itself, and pass again once it is restored.
	if err := collection.Maps["covered_cgroups"].Put(st.Ino, uint32(1)); err != nil {
		t.Fatal(err)
	}
	setFtrace(t, "0")
	if err := rootbarrier.Attest(counters, byID); err == nil || !strings.Contains(err.Error(), "ftrace") {
		t.Errorf("attest with ftrace off: %v", err)
	}
	t.Logf("chroot in the covered cgroup with ftrace off: %v", inCgroup(cgroup, "chroot / true"))
	setFtrace(t, "1")
	if err := rootbarrier.Attest(counters, byID); err != nil {
		t.Errorf("attest after ftrace is enabled again: %v", err)
	}
}

const ftraceSysctl = "/proc/sys/kernel/ftrace_enabled"

// setFtrace writes kernel.ftrace_enabled, and enables it again when the test
// ends.
func setFtrace(t *testing.T, value string) {
	t.Helper()
	t.Cleanup(func() {
		if err := os.WriteFile(ftraceSysctl, []byte("1"), 0); err != nil {
			t.Errorf("enable ftrace: %v", err)
		}
	})
	if err := os.WriteFile(ftraceSysctl, []byte(value), 0); err != nil {
		t.Fatalf("set kernel.ftrace_enabled=%s: %v", value, err)
	}
}

const cloneHelperEnv = "IG_ROOT_BARRIER_CLONE_HELPER"

// TestCloneNewNSHelper is run by TestTaskAllocComposition, as a process in
// the covered cgroup: clone(CLONE_NEWNS) must fail with EPERM.
func TestCloneNewNSHelper(t *testing.T) {
	if os.Getenv(cloneHelperEnv) != "1" {
		t.Skip("helper process of TestTaskAllocComposition")
	}
	_, err := syscall.ForkExec("/nonexistent-root-barrier-probe", nil, &syscall.ProcAttr{Sys: &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}})
	if !errors.Is(err, unix.EPERM) {
		t.Fatalf("clone(CLONE_NEWNS): %v, want EPERM", err)
	}
}

// A gadget that owns task_alloc and allocates per-task state there. Inline,
// it calls the barrier first and never allocates for a denied clone. With a
// separate rb_task_alloc, one link order runs the owner first: it allocates
// for the clone that the barrier then denies, and the kernel calls task_free
// for it, so no state is left. The other order denies before the owner runs.
func TestTaskAllocComposition(t *testing.T) {
	optIn(t)
	owner := []string{"own_task_alloc", "own_task_free"}
	inline := rootbarrier.WithProgram(rootbarrier.Hooks, "task_alloc", "own_task_alloc")
	cases := []struct {
		name    string
		defines []string
		hooks   []rootbarrier.Hook
		order   []string
	}{
		{"inline", []string{"OWNER_INLINE"}, inline, append(programs(inline), "own_task_free")},
		{"owner attached first", nil, rootbarrier.Hooks, append(slices.Clone(owner), programs(rootbarrier.Hooks)...)},
		{"rb attached first", nil, rootbarrier.Hooks, append(programs(rootbarrier.Hooks), owner...)},
	}
	allocated := map[string]bool{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			collection := load(t, compile(t, "testdata/owner.bpf.c", tc.defines...))
			counters := collection.Maps[rootbarrier.CountersMap]
			attach(t, collection, tc.order...)
			if err := rootbarrier.VerifyMaps(counters, collection.Maps[rootbarrier.ProbeMap], tc.hooks); err != nil {
				t.Fatalf("verify: %v", err)
			}
			if tc.name == "inline" {
				// The same program matched by its kernel ID; another
				// program's ID is refused.
				for _, c := range []struct {
					program string
					ok      bool
				}{{"own_task_alloc", true}, {"own_task_free", false}} {
					hooks, err := rootbarrier.WithProgramID(rootbarrier.Hooks, "task_alloc", collection.Programs[c.program])
					if err != nil {
						t.Fatal(err)
					}
					// The name of another hook's program: only the ID can match.
					hooks[3].Program = "rb_chroot"
					if err := rootbarrier.Attest(counters, hooks); (err == nil) != c.ok {
						t.Errorf("attest with the ID of %s: %v, want success %v", c.program, err, c.ok)
					}
				}
			}
			cgroup := coverCgroup(t, collection)
			before, err := rootbarrier.Denials(counters)
			if err != nil {
				t.Fatal(err)
			}
			helper := fmt.Sprintf("env %s=1 %s -test.run=^TestCloneNewNSHelper$", cloneHelperEnv, os.Args[0])
			if err := inCgroup(cgroup, helper); err != nil {
				t.Fatalf("helper: %v", err)
			}
			after, err := rootbarrier.Denials(counters)
			if err != nil {
				t.Fatal(err)
			}
			if after[rootbarrier.OpCloneNS] == before[rootbarrier.OpCloneNS] {
				t.Fatal("the barrier did not deny the clone")
			}
			var allocs uint64
			if err := collection.Maps["owner_newns_allocs"].Lookup(uint32(0), &allocs); err != nil {
				t.Fatal(err)
			}
			t.Logf("owner allocations for the denied clone: %d", allocs)
			allocated[tc.name] = allocs > 0
			if tc.name == "inline" && allocs != 0 {
				t.Errorf("inline: the owner allocated before the barrier denied")
			}
			// Every task of the covered cgroup has exited, so no state is
			// left once the kernel has freed them (after an RCU grace
			// period).
			left := 0
			for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(100 * time.Millisecond) {
				var key uint64
				var value uint32
				left = 0
				for it := collection.Maps["owner_tasks"].Iterate(); it.Next(&key, &value); {
					left++
				}
				if left == 0 || time.Now().After(deadline) {
					break
				}
			}
			if left != 0 {
				t.Errorf("%d owner task entries left, want 0 (task_free reclaim)", left)
			}
		})
	}
	// Both orders are tested: the owner allocates (and task_free reclaims)
	// in exactly one of them.
	if allocated[cases[1].name] == allocated[cases[2].name] {
		t.Errorf("separate programs: allocation in %q %v, in %q %v; want it in exactly one order",
			cases[1].name, allocated[cases[1].name], cases[2].name, allocated[cases[2].name])
	}
}

// ia32Unshare is a static i386 program: unshare(CLONE_NEWNS) through int 0x80,
// then exit with the error number (0 on success, 1 for EPERM).
func ia32Unshare() []byte {
	const base = 0x08048000
	code := []byte{
		0xb8, 0x36, 0x01, 0x00, 0x00, // mov eax, 310 (unshare on i386)
		0xbb, 0x00, 0x00, 0x02, 0x00, // mov ebx, CLONE_NEWNS
		0xcd, 0x80, // int 0x80
		0x89, 0xc3, // mov ebx, eax
		0xf7, 0xdb, // neg ebx
		0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1 (exit)
		0xcd, 0x80, // int 0x80
	}
	const headers = 52 + 32
	size := uint32(headers + len(code))
	var b bytes.Buffer
	b.Write([]byte{0x7f, 'E', 'L', 'F', 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	for _, v := range []any{
		uint16(2), uint16(3), uint32(1), // ET_EXEC, EM_386, EV_CURRENT
		uint32(base + headers), uint32(52), uint32(0), uint32(0), // entry, phoff, shoff, flags
		uint16(52), uint16(32), uint16(1), uint16(0), uint16(0), uint16(0), // ehsize, phentsize, phnum, sh*
		uint32(1), uint32(0), uint32(base), uint32(base), size, size, uint32(5), uint32(0x1000), // PT_LOAD R+X
	} {
		binary.Write(&b, binary.LittleEndian, v)
	}
	b.Write(code)
	return b.Bytes()
}

// A 32-bit task (TS_COMPAT) uses other syscall numbers, so the capable
// program fails closed for it: a covered ia32 task's unshare(CLONE_NEWNS) is
// denied and counted as compat. amd64 only.
func TestCompatTask(t *testing.T) {
	optIn(t)
	if runtime.GOARCH != "amd64" {
		t.Skip("ia32 compat tasks exist only on amd64")
	}
	collection := load(t, compile(t, "testdata/barrier.bpf.c"))
	counters := collection.Maps[rootbarrier.CountersMap]
	attach(t, collection, programs(rootbarrier.Hooks)...)
	program := filepath.Join(t.TempDir(), "unshare32")
	if err := os.WriteFile(program, ia32Unshare(), 0o755); err != nil {
		t.Fatal(err)
	}
	// Outside the covered cgroup the program unshares, so a denial below is
	// the barrier's.
	if err := exec.Command(program).Run(); errors.Is(err, unix.ENOEXEC) {
		t.Skip("the kernel does not run ia32 programs")
	} else if err != nil {
		t.Fatalf("ia32 unshare outside the covered cgroup: %v", err)
	}
	cgroup := coverCgroup(t, collection)
	before, err := rootbarrier.Denials(counters)
	if err != nil {
		t.Fatal(err)
	}
	err = inCgroup(cgroup, program)
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != int(unix.EPERM) {
		t.Fatalf("ia32 unshare in the covered cgroup: %v, want exit %d (EPERM)", err, unix.EPERM)
	}
	after, err := rootbarrier.Denials(counters)
	if err != nil {
		t.Fatal(err)
	}
	if after[rootbarrier.OpCompat] == before[rootbarrier.OpCompat] {
		t.Error("the barrier did not count a compat denial")
	}
	if after[rootbarrier.OpUnshareNS] != before[rootbarrier.OpUnshareNS] {
		t.Error("an ia32 unshare was judged with the x86_64 syscall numbers")
	}
}

const syscallHelperEnv = "IG_ROOT_BARRIER_SYSCALL_HELPER"

// syscallProbes are the calls the capable program judges by syscall number.
// A setup failure panics: its errno must not read as the verdict of the call.
var syscallProbes = map[string]struct {
	op   rootbarrier.Op
	call func(high uintptr) unix.Errno
}{
	"unshare": {rootbarrier.OpUnshareNS, func(high uintptr) unix.Errno {
		_, _, errno := unix.RawSyscall(unix.SYS_UNSHARE|high, unix.CLONE_NEWNS, 0, 0)
		return errno
	}},
	"setns": {rootbarrier.OpSetns, func(high uintptr) unix.Errno {
		fd, err := unix.Open("/proc/thread-self/ns/mnt", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			panic(err)
		}
		// setns refuses a mount namespace for a thread that shares its
		// fs_struct.
		if err := unix.Unshare(unix.CLONE_FS); err != nil {
			panic(err)
		}
		_, _, errno := unix.RawSyscall(unix.SYS_SETNS|high, uintptr(fd), unix.CLONE_NEWNS, 0)
		return errno
	}},
	"fsopen": {rootbarrier.OpNewMount, func(high uintptr) unix.Errno {
		name := []byte("tmpfs\x00")
		_, _, errno := unix.RawSyscall(unix.SYS_FSOPEN|high, uintptr(unsafe.Pointer(&name[0])), 0, 0)
		return errno
	}},
}

// The flags of Linux 7.1 that create an empty mount namespace.
const (
	unshareEmptyMntns = 0x00100000 // CLONE_PARENT_SETTID in clone and clone3
	cloneEmptyMntns   = 1 << 37    // clone3 only
)

// inheritedFsFd is a tmpfs superblock (fsopen) in the helper process.
const inheritedFsFd = 3

// tmpfsSuperblock is a new tmpfs superblock to pass to a helper.
func tmpfsSuperblock(t *testing.T) *os.File {
	t.Helper()
	fd, err := unix.Fsopen("tmpfs", unix.FSOPEN_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.FsconfigCreate(fd); err != nil {
		t.Fatal(err)
	}
	return os.NewFile(uintptr(fd), "tmpfs")
}

// rawClone returns the errno of one clone or clone3; the child exits at once.
//
//go:norace
//go:nosplit
func rawClone(nr, a, b, c uintptr) unix.Errno {
	pid, _, errno := unix.RawSyscall(nr, a, b, c)
	if pid == 0 && errno == 0 {
		for {
			unix.RawSyscall(unix.SYS_EXIT_GROUP, 0, 0, 0)
		}
	}
	return errno
}

// emptyMntnsProbes are the calls that create a mount namespace with flags of
// Linux 7.0 and 7.1, and a clone with the flag value that only unshare reads
// as one.
var emptyMntnsProbes = map[string]struct {
	op   rootbarrier.Op
	call func(high uintptr) unix.Errno
}{
	"unshare-empty": {rootbarrier.OpUnshareNS, func(uintptr) unix.Errno {
		_, _, errno := unix.RawSyscall(unix.SYS_UNSHARE, unshareEmptyMntns, 0, 0)
		return errno
	}},
	"unshare-empty-newuts": {rootbarrier.OpUnshareNS, func(uintptr) unix.Errno {
		_, _, errno := unix.RawSyscall(unix.SYS_UNSHARE, unshareEmptyMntns|unix.CLONE_NEWUTS, 0, 0)
		return errno
	}},
	"clone3-empty": {rootbarrier.OpCloneNS, func(uintptr) unix.Errno {
		// struct clone_args: flags first, exit_signal fifth.
		args := [8]uint64{0: cloneEmptyMntns, 4: uint64(unix.SIGCHLD)}
		return rawClone(unix.SYS_CLONE3, uintptr(unsafe.Pointer(&args)), unsafe.Sizeof(args), 0)
	}},
	// OPEN_TREE_NAMESPACE (Linux 7.0): the mount namespace comes as a file.
	"open-tree-namespace": {rootbarrier.OpNewMount, func(uintptr) unix.Errno {
		root := []byte("/\x00")
		_, _, errno := unix.RawSyscall(unix.SYS_OPEN_TREE, 0, uintptr(unsafe.Pointer(&root[0])), 2)
		return errno
	}},
	// FSMOUNT_NAMESPACE (Linux 7.1), on a superblock that another process
	// created: a covered task cannot call fsopen.
	"fsmount-namespace": {rootbarrier.OpNewMount, func(uintptr) unix.Errno {
		_, _, errno := unix.RawSyscall(unix.SYS_FSMOUNT, inheritedFsFd, 2, 0)
		return errno
	}},
	"clone-parent-settid": {rootbarrier.OpCloneNS, func(uintptr) unix.Errno {
		var tid int32
		return rawClone(unix.SYS_CLONE, unshareEmptyMntns|uintptr(unix.SIGCHLD), 0, uintptr(unsafe.Pointer(&tid)))
	}},
}

// kernelHas reports whether the running kernel is Linux major.minor or newer.
func kernelHas(t *testing.T, major, minor int) bool {
	t.Helper()
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		t.Fatal(err)
	}
	release := unix.ByteSliceToString(uts.Release[:])
	var maj, min int
	if _, err := fmt.Sscanf(release, "%d.%d", &maj, &min); err != nil {
		t.Fatalf("kernel release %q: %v", release, err)
	}
	return maj > major || maj == major && min >= minor
}

// TestSyscallHelper is run by TestSyscallNumberHighBits and TestEmptyMntns, as
// a process in the cgroup under test. It prints the errno of one probe.
func TestSyscallHelper(t *testing.T) {
	name, high, ok := strings.Cut(os.Getenv(syscallHelperEnv), ",")
	if !ok {
		t.Skip("helper process of TestSyscallNumberHighBits")
	}
	runtime.LockOSThread() // never unlocked: the thread ends with its namespaces
	var bits uintptr
	if high == "1" {
		bits = 1 << 32
	}
	probe, ok := syscallProbes[name]
	if !ok {
		probe = emptyMntnsProbes[name]
	}
	fmt.Printf("errno=%d\n", int(probe.call(bits)))
}

// The kernel ignores bits 32 to 63 of an x86_64 syscall number, so a call
// with such a bit set gets the same verdict as the plain call: denied for a
// covered task, and allowed and counted for an Audit fault.
func TestSyscallNumberHighBits(t *testing.T) {
	optIn(t)
	if runtime.GOARCH != "amd64" {
		t.Skip("only x86_64 keeps the upper half of the syscall number")
	}
	collection := load(t, compile(t, "testdata/barrier.bpf.c"))
	attach(t, collection, programs(rootbarrier.Hooks)...)
	cgroup := coverCgroup(t, collection)
	var st unix.Stat_t
	if err := unix.Stat(cgroup, &st); err != nil {
		t.Fatal(err)
	}
	denials := func(op rootbarrier.Op) uint64 {
		counts, err := rootbarrier.Denials(collection.Maps[rootbarrier.CountersMap])
		if err != nil {
			t.Fatal(err)
		}
		return counts[op]
	}
	allowedFaults := func(rootbarrier.Op) uint64 {
		counts, err := rootbarrier.Faults(collection.Maps[rootbarrier.FaultsMap])
		if err != nil {
			t.Fatal(err)
		}
		return counts[rootbarrier.FaultAllowed]
	}
	for _, mode := range []struct {
		name     string
		coverage uint32
		count    func(rootbarrier.Op) uint64
		errno    unix.Errno
	}{{"strict", 1, denials, unix.EPERM}, {"audit fault", 3, allowedFaults, 0}} {
		if err := collection.Maps["covered_cgroups"].Put(st.Ino, mode.coverage); err != nil {
			t.Fatal(err)
		}
		for name, probe := range syscallProbes {
			for _, high := range []int{0, 1} {
				t.Run(fmt.Sprintf("%s/%s/high=%d", mode.name, name, high), func(t *testing.T) {
					before := mode.count(probe.op)
					script := fmt.Sprintf("echo $$ > %s/cgroup.procs && exec env %s=%s,%d %s -test.run=^TestSyscallHelper$", cgroup, syscallHelperEnv, name, high, os.Args[0])
					out, err := exec.Command("sh", "-c", script).CombinedOutput()
					if err != nil {
						t.Fatalf("helper: %v: %s", err, out)
					}
					if want := fmt.Sprintf("errno=%d\n", int(mode.errno)); !strings.Contains(string(out), want) {
						t.Errorf("got %q, want %q", out, want)
					}
					if mode.count(probe.op) == before {
						t.Error("the barrier did not count the call")
					}
				})
			}
		}
	}
}

// An empty mount namespace (Linux 7.1) is a new mount namespace: denied for a
// covered task, and allowed and counted for an Audit fault. An older kernel
// refuses the flags before any hook runs, so the barrier counts nothing. A
// kernel whose release has a flag must accept it.
func TestEmptyMntns(t *testing.T) {
	optIn(t)
	collection := load(t, compile(t, "testdata/barrier.bpf.c"))
	attach(t, collection, programs(rootbarrier.Hooks)...)
	cgroup := coverCgroup(t, collection)
	var st unix.Stat_t
	if err := unix.Stat(cgroup, &st); err != nil {
		t.Fatal(err)
	}
	counts := func(op rootbarrier.Op) (denied, allowed uint64) {
		denials, err := rootbarrier.Denials(collection.Maps[rootbarrier.CountersMap])
		if err != nil {
			t.Fatal(err)
		}
		faults, err := rootbarrier.Faults(collection.Maps[rootbarrier.FaultsMap])
		if err != nil {
			t.Fatal(err)
		}
		return denials[op], faults[rootbarrier.FaultAllowed]
	}
	// probe returns the errno of one probe in the cgroup.
	probe := func(t *testing.T, cgroup, name string) unix.Errno {
		script := fmt.Sprintf("echo $$ > %s/cgroup.procs && exec env %s=%s,0 %s -test.run=^TestSyscallHelper$", cgroup, syscallHelperEnv, name, os.Args[0])
		cmd := exec.Command("sh", "-c", script)
		fs := tmpfsSuperblock(t)
		defer fs.Close()
		cmd.ExtraFiles = []*os.File{fs} // inheritedFsFd
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("helper: %v: %s", err, out)
		}
		var errno int
		if _, err := fmt.Sscanf(string(out), "errno=%d", &errno); err != nil {
			t.Fatalf("helper: %v: %s", err, out)
		}
		return unix.Errno(errno)
	}
	for _, mode := range []struct {
		name     string
		coverage uint32
	}{{"strict", 1}, {"audit fault", 3}} {
		if err := collection.Maps["covered_cgroups"].Put(st.Ino, mode.coverage); err != nil {
			t.Fatal(err)
		}
		for name, p := range emptyMntnsProbes {
			t.Run(mode.name+"/"+name, func(t *testing.T) {
				// The root cgroup is not covered: the kernel's own answer.
				want := probe(t, "/sys/fs/cgroup", name)
				since := 1 // Linux 7.1
				if name == "open-tree-namespace" {
					since = 0
				}
				if want != 0 && (want != unix.EINVAL || name == "clone-parent-settid" || kernelHas(t, 7, since)) {
					t.Fatalf("outside the covered cgroup: errno %d", want)
				}
				var wantDenied, wantAllowed uint64
				switch {
				case name == "clone-parent-settid":
				case want == unix.EINVAL && name != "fsmount-namespace":
					// No hook runs. (Before Linux 7.1 fsmount checks
					// CAP_SYS_ADMIN before its flags, so it is judged.)
					t.Log("the kernel does not know the flag (Linux 7.0 or 7.1)")
				case mode.coverage == 1:
					want, wantDenied = unix.EPERM, 1
				default:
					wantAllowed = 1
				}
				denied, allowed := counts(p.op)
				got := probe(t, cgroup, name)
				deniedAfter, allowedAfter := counts(p.op)
				if got != want || deniedAfter-denied != wantDenied || allowedAfter-allowed != wantAllowed {
					t.Errorf("errno %d, %d denied, %d allowed by a fault; want %d, %d, %d", got, deniedAfter-denied, allowedAfter-allowed, want, wantDenied, wantAllowed)
				}
			})
		}
	}
}
