package gadgets_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// faultableSyscalls are the syscalls whose syscalls:sys_enter_* tracepoint
// is affected by the kernel bug in docs/features/syscall-enter-ksyscall.md:
// on linux-7.1.y from v7.1.6 and Ubuntu 7.0 from 7.0.0-38, BPF on these
// enter tracepoints runs only on one CPU. The list is the one of
// check_faultable_syscall in kernel/trace/trace_syscalls.c.
var faultableSyscalls = map[string]bool{
	"write": true, "mq_timedsend": true, "pwrite64": true, "setdomainname": true,
	"sethostname": true, "kexec_file_load": true, "access": true, "acct": true,
	"chdir": true, "chown": true, "chmod": true, "chroot": true, "creat": true,
	"delete_module": true, "execve": true, "fsopen": true, "lchown": true,
	"open": true, "memfd_create": true, "mkdir": true, "mknod": true,
	"mq_open": true, "mq_unlink": true, "readlink": true, "rmdir": true,
	"shmdt": true, "statfs": true, "swapon": true, "swapoff": true,
	"truncate": true, "unlink": true, "umount2": true, "utime": true,
	"utimes": true, "execveat": true, "faccessat": true, "faccessat2": true,
	"finit_module": true, "fchmodat": true, "fchmodat2": true, "fchownat": true,
	"fgetxattr": true, "flistxattr": true, "fsetxattr": true, "fspick": true,
	"fremovexattr": true, "futimesat": true, "inotify_add_watch": true,
	"mkdirat": true, "mknodat": true, "mount_setattr": true,
	"name_to_handle_at": true, "newfstatat": true, "openat": true,
	"openat2": true, "open_tree": true, "open_tree_attr": true,
	"readlinkat": true, "quotactl": true, "syslog": true, "statx": true,
	"unlinkat": true, "utimensat": true, "init_module": true, "fsconfig": true,
	"fanotify_mark": true, "add_key": true, "getxattr": true, "lgetxattr": true,
	"lremovexattr": true, "link": true, "listxattr": true, "llistxattr": true,
	"lsetxattr": true, "pivot_root": true, "removexattr": true, "rename": true,
	"request_key": true, "setxattr": true, "symlink": true, "symlinkat": true,
	"getxattrat": true, "linkat": true, "listxattrat": true, "move_mount": true,
	"renameat": true, "renameat2": true, "removexattrat": true,
	"setxattrat": true, "mount": true,
}

var enterTracepoint = regexp.MustCompile(`SEC\("tracepoint/syscalls/sys_enter_(\w+)"\)`)

// TestNoFaultableSyscallEnterTracepoint fails when a gadget attaches to the
// enter tracepoint of an affected syscall. Use
// SEC("kprobe/sys_<name>") int BPF_KSYSCALL(...) instead.
func TestNoFaultableSyscallEnterTracepoint(t *testing.T) {
	files, err := filepath.Glob("*/program.bpf.c")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no gadget programs found")
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range enterTracepoint.FindAllSubmatch(b, -1) {
			if name := string(m[1]); faultableSyscalls[name] {
				t.Errorf("%s: sys_enter_%s tracepoint misses events on CPUs other than one on affected kernels; use SEC(\"kprobe/sys_%s\") with BPF_KSYSCALL (docs/features/syscall-enter-ksyscall.md)", f, name, name)
			}
		}
	}
}

// TestNoNestedModuleInGadgets fails when a gadget directory holds a go.mod.
// A nested module is left out of node-agent's module zip, and consumers such
// as armosec/private-node-agent build the gadgets from that module copy: the
// gadget's wasm source would be missing there. node-agent does not run wasm
// modules anyway (it does not register IG's wasm operator); decode in a Go
// operator instead, as NewExecOperator does for trace_exec's args.
func TestNoNestedModuleInGadgets(t *testing.T) {
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && d.Name() == "go.mod" {
			t.Errorf("%s: a nested module is missing from node-agent's module zip, so consumers cannot build this gadget", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
