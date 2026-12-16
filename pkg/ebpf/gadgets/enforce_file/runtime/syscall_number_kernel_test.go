//go:build linux && file_kernel

// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"fmt"
	"os/exec"
	goruntime "runtime"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/ebpf/gadgets/common/enforcement"
	"github.com/kubescape/node-agent/pkg/ebpf/gadgets/common/rootbarrier"
	filepolicy "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_file/policy"
)

// TestBarrierSyscallNumberHighBits: the kernel ignores bits 32 to 63 of an
// x86_64 syscall number, so the root barrier of a Strict file section denies
// and reports a call with such a bit set as it does the plain call. An Audit
// section has no barrier. "unshare empty" is UNSHARE_EMPTY_MNTNS (Linux 7.1),
// judged as CLONE_NEWNS. The bound container needs perl, CAP_SYS_ADMIN and
// no seccomp filter.
func TestBarrierSyscallNumberHighBits(t *testing.T) {
	if goruntime.GOARCH != "amd64" {
		t.Skip("only x86_64 keeps the upper half of the syscall number")
	}
	calls := []struct {
		name string
		op   rootbarrier.Op
		body string
	}{
		{"unshare", rootbarrier.OpUnshareNS, `$r = syscall(272|$h, 0x20000);`},
		{"unshare empty", rootbarrier.OpUnshareNS, `$r = syscall(272|$h, 0x100000);`},
		{"setns", rootbarrier.OpSetns, `open(my $f, "<", "/proc/self/ns/mnt") or die; $r = syscall(308|$h, fileno($f), 0);`},
		{"fsopen", rootbarrier.OpNewMount, `my $fs = "tmpfs"; $r = syscall(430|$h, $fs, 0);`},
		{"open_tree", rootbarrier.OpNewMount, `my $p = "/"; $r = syscall(428|$h, -100, $p, 1);`},
		{"mount_setattr", rootbarrier.OpNewMount, `my $p = "/"; my $a = "\0" x 32; $r = syscall(442|$h, -100, $p, 0, $a, 32);`},
	}
	for _, mode := range []string{"enforce", "audit"} {
		t.Run(mode, func(t *testing.T) {
			f := newKernelFixture(t)
			compiled, err := filepolicy.CompileSlots([][]filepolicy.Document{{labDocument("lab", mode)}}, 1)
			if err != nil {
				t.Fatal(err)
			}
			f.start(t, compiled)
			if err := f.bindings.Bind(enforcement.Binding{Container: f.container}); err != nil {
				t.Fatal(err)
			}
			defer f.bindings.Unbind(f.container)
			reports := func(op rootbarrier.Op) int {
				f.mu.Lock()
				defer f.mu.Unlock()
				n := 0
				for i, v := range f.verdicts {
					if f.hooks[i] == "FILE_HOOK_ROOT_BARRIER" && v.access == uint32(op) {
						n++
					}
				}
				return n
			}
			for _, c := range calls {
				for _, high := range []int{0, 1} {
					t.Run(fmt.Sprintf("%s/high=%d", c.name, high), func(t *testing.T) {
						before := reports(c.op)
						script := fmt.Sprintf(`my $h = %d << 32; my $r; %s printf("errno=%%d\n", $r == -1 ? $!+0 : 0);`, high, c.body)
						out, err := exec.CommandContext(f.ctx, "docker", "exec", f.id, "perl", "-e", script).CombinedOutput()
						if err != nil {
							t.Fatalf("perl: %v: %s", err, out)
						}
						want := "errno=0\n"
						if mode == "enforce" {
							want = "errno=1\n"
						}
						if c.name == "unshare empty" && string(out) == "errno=22\n" {
							// Before Linux 7.1 the kernel refuses the flag before
							// any hook: no verdict.
							time.Sleep(500 * time.Millisecond)
							if reports(c.op) != before {
								t.Error("a call that the kernel refused was reported")
							}
							return
						}
						if string(out) != want {
							t.Errorf("got %q, want %q", out, want)
						}
						if mode != "enforce" {
							return
						}
						for deadline := time.Now().Add(3 * time.Second); reports(c.op) == before; time.Sleep(50 * time.Millisecond) {
							if time.Now().After(deadline) {
								t.Error("the denial was not reported")
								break
							}
						}
					})
				}
			}
		})
	}
}
