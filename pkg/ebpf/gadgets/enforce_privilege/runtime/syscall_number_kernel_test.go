//go:build linux && privilege_kernel

// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"fmt"
	"os/exec"
	goruntime "runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/ebpf/gadgets/common/enforcement"
	privpolicy "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_privilege/policy"
)

// syscallNumberCalls are perl bodies that make one call whose rule, or whose
// event label, depends on the syscall number. $h is or-ed into the number of
// the call under test only; $r is its result. Perl refuses a string literal as
// an argument of syscall, so the paths are the variables of perlVars.
var syscallNumberCalls = []struct {
	name    string
	event   string // hook and syscall of the verdict; empty: no rule denies the call
	body    string
	minimal string // a call that says whether the kernel has the syscall
}{
	{name: "mknod device", event: "PRIV_HOOK_INODE_MKNOD PRIV_SC_MKNOD", body: `$r = syscall(133|$h, $new, 020600, 0x103); unlink $new if $r == 0;`},
	{name: "mknod fifo", event: "PRIV_HOOK_INODE_MKNOD PRIV_SC_MKNOD", body: `$r = syscall(133|$h, $new, 010600, 0); unlink $new if $r == 0;`},
	{name: "mknodat fifo", event: "PRIV_HOOK_INODE_MKNOD PRIV_SC_MKNOD", body: `$r = syscall(259|$h, -100, $new, 010600, 0); unlink $new if $r == 0;`},
	{name: "process_vm_readv", event: "PRIV_HOOK_PTRACE_ACCESS_CHECK PRIV_SC_PROCESS_VM_READV", body: vmCall(310)},
	{name: "process_vm_writev", event: "PRIV_HOOK_PTRACE_ACCESS_CHECK PRIV_SC_PROCESS_VM_WRITEV", body: vmCall(311)},
	{name: "clone3 NEWUTS", event: "PRIV_HOOK_TASK_ALLOC PRIV_SC_CLONE3", body: clone3Call("0x04000000")},
	{name: "clone3 NEWTIME", event: "PRIV_HOOK_TASK_ALLOC PRIV_SC_CLONE3", body: clone3Call("0x80")},
	{name: "mount_setattr", event: "PRIV_HOOK_CAPABLE PRIV_SC_MOUNT_SETATTR", body: `my $a = "\0" x 32; $r = syscall(442|$h, -100, $root, 0, $a, 32);`},
	{name: "open_tree", event: "PRIV_HOOK_CAPABLE PRIV_SC_OPEN_TREE", body: `$r = syscall(428|$h, -100, $root, 1);`},
	{name: "open_tree_attr", event: "PRIV_HOOK_CAPABLE PRIV_SC_OPEN_TREE", body: `my $a = "\0" x 32; $r = syscall(467|$h, -100, $root, 1, $a, 32);`, minimal: `$r = syscall(467, -1, 0, 0, 0, 0);`},
	{name: "fsopen", event: "PRIV_HOOK_CAPABLE PRIV_SC_FSOPEN", body: `$r = syscall(430|$h, $tmpfs, 0);`},
	{name: "fspick", event: "PRIV_HOOK_CAPABLE PRIV_SC_FSPICK", body: `$r = syscall(433|$h, -100, $root, 0);`},
	{name: "setns NEWNS", event: "PRIV_HOOK_CAPABLE PRIV_SC_SETNS", body: `open(my $f, "<", "/proc/self/ns/mnt") or die; $r = syscall(308|$h, fileno($f), 0x20000);`},
	{name: "unshare NEWNS", event: "PRIV_HOOK_CAPABLE PRIV_SC_UNSHARE", body: `$r = syscall(272|$h, 0x20000);`},
	// Only clone3 denies CLONE_NEWUSER here: an unmapped number would apply
	// that rule to this unshare too.
	{name: "unshare NEWUSER", body: `$r = syscall(272|$h, 0x10000000);`},
	// The rule is on the filesystem type; the number gives the event's syscall.
	{name: "mount tmpfs", event: "PRIV_HOOK_SB_KERN_MOUNT PRIV_SC_MOUNT", body: `$r = syscall(165|$h, $tmpfs, $tmp, $tmpfs, 0, 0); my $e = $!+0; syscall(166, $tmp, 2) if $r == 0; $! = $e;`},
}

const perlVars = `my ($new, $root, $tmp, $tmpfs) = ("/tmp/sc-node", "/", "/tmp", "tmpfs");`

func vmCall(nr int) string {
	return fmt.Sprintf(`my $b = "x" x 8; my $v = pack("PQ", $b, 8); my $p = fork(); if (!$p) { sleep 30; exit } `+
		`$r = syscall(%d|$h, $p, $v, 1, $v, 1, 0); my $e = $!+0; kill 9, $p; waitpid($p, 0); $! = $e;`, nr)
}

func clone3Call(flags string) string {
	return fmt.Sprintf(`my $a = pack("Q8", %s, 0, 0, 0, 17, 0, 0, 0); $r = syscall(435|$h, $a, 64); syscall(60, 0) if $r == 0; `+
		`my $e = $!+0; waitpid($r, 0) if $r > 0; $! = $e;`, flags)
}

// TestSyscallNumberHighBits: the kernel ignores bits 32 to 63 of an x86_64
// syscall number, so a call with such a bit set gets the verdict and the event
// of the plain call: denied under enforce, reported and allowed under audit.
func TestSyscallNumberHighBits(t *testing.T) {
	if goruntime.GOARCH != "amd64" {
		t.Skip("only x86_64 keeps the upper half of the syscall number")
	}
	rules := []privpolicy.Rule{
		{Name: "calls", Action: "deny", Target: privpolicy.Target{Syscall: []string{
			"mknod", "process_vm_readv", "process_vm_writev", "mount_setattr", "open_tree", "fsopen", "fspick", "setns"}}},
		{Name: "unshare-mntns", Action: "deny", Target: privpolicy.Target{Syscall: []string{"unshare"}, Flags: []string{"CLONE_NEWNS"}}},
		{Name: "clone3-only", Action: "deny", Target: privpolicy.Target{Syscall: []string{"clone3"}, Flags: []string{"CLONE_NEWUTS", "CLONE_NEWTIME", "CLONE_NEWUSER"}}},
		{Name: "no-tmpfs", Action: "deny", Target: privpolicy.Target{MountFSType: []string{"tmpfs"}}},
	}
	for _, mode := range []struct {
		name  string
		value int
		errno string
	}{{"enforce", 2, "errno=1\n"}, {"audit", 1, "errno=0\n"}} {
		t.Run(mode.name, func(t *testing.T) {
			f := newKernelFixture(t)
			doc := privpolicy.Document{Version: 1, Name: "sysnr-" + mode.name, Policy: privpolicy.Policy{Mode: mode.name, Privilege: privpolicy.Section{Default: "allow", Rules: rules}}}
			compiled, err := privpolicy.CompileKernel(doc, 1)
			if err != nil {
				t.Fatal(err)
			}
			f.start(t, "privilege-sysnr-"+mode.name, compiled, nil)
			if err := f.bindings.Bind(enforcement.Binding{Container: f.container}); err != nil {
				t.Fatal(err)
			}
			defer f.bindings.Unbind(f.container)
			perl := func(t *testing.T, high int, body string) string {
				t.Helper()
				// print after the call under test, with its errno.
				script := fmt.Sprintf(`%s my $h = %d << 32; my $r; %s printf("errno=%%d\n", $r == -1 ? $!+0 : 0);`, perlVars, high, body)
				out, err := exec.CommandContext(f.ctx, "docker", "exec", f.id, "perl", "-e", script).CombinedOutput()
				if err != nil {
					t.Fatalf("perl: %v: %s", err, out)
				}
				return string(out)
			}
			for _, c := range syscallNumberCalls {
				if c.minimal != "" && perl(t, 0, c.minimal) == "errno=38\n" {
					t.Logf("%s: not in this kernel", c.name)
					continue
				}
				for _, high := range []int{0, 1} {
					t.Run(fmt.Sprintf("%s/high=%d", c.name, high), func(t *testing.T) {
						f.mu.Lock()
						f.events = nil
						f.mu.Unlock()
						want := mode.errno
						if c.event == "" {
							want = "errno=0\n"
						}
						if got := perl(t, high, c.body); got != want {
							t.Errorf("got %q, want %q", got, want)
						}
						events := func() []string {
							f.mu.Lock()
							defer f.mu.Unlock()
							return slices.Clone(f.events)
						}
						if c.event == "" {
							time.Sleep(500 * time.Millisecond)
							if got := events(); len(got) != 0 {
								t.Errorf("verdicts of an allowed call: %v", got)
							}
							return
						}
						reported := func() bool {
							return slices.ContainsFunc(events(), func(e string) bool {
								return strings.HasPrefix(e, c.event+" ") && strings.Contains(e, fmt.Sprintf(" mode=%d ", mode.value))
							})
						}
						for deadline := time.Now().Add(3 * time.Second); !reported(); time.Sleep(50 * time.Millisecond) {
							if time.Now().After(deadline) {
								t.Errorf("no %q verdict: %v", c.event, events())
								break
							}
						}
					})
				}
			}
		})
	}
}
