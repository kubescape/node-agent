package integration

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"golang.org/x/sys/unix"
)

func TestExecCleanupGone(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "kubepods", "c1"), 0o755); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(root, "kubepods", "c1"))
	if err != nil {
		t.Fatal(err)
	}
	ino := info.Sys().(*syscall.Stat_t).Ino
	// The test directory is not cgroup v2: the magic is injected, and a
	// real root that is not cgroup v2 is no proof at all.
	cgroup2 := func(int) (int64, error) { return unix.CGROUP2_SUPER_MAGIC, nil }
	gone := execCleanupGone(root, cgroup2)
	for _, tc := range []struct {
		name string
		b    sandboxpolicy.Binding
		want bool
	}{
		{"live", sandboxpolicy.Binding{CgroupPath: "/kubepods/c1", CgroupID: ino}, false},
		{"missing", sandboxpolicy.Binding{CgroupPath: "/kubepods/c2", CgroupID: ino}, true},
		{"replaced", sandboxpolicy.Binding{CgroupPath: "/kubepods/c1", CgroupID: ino + 1}, true},
		{"no identity", sandboxpolicy.Binding{CgroupPath: "/kubepods/c2"}, false},
		{"relative path", sandboxpolicy.Binding{CgroupPath: "kubepods/c2", CgroupID: ino}, false},
		{"escape", sandboxpolicy.Binding{CgroupPath: "/../c2", CgroupID: ino}, false},
	} {
		if got := gone(tc.b); got != tc.want {
			t.Errorf("%s: gone %v, want %v", tc.name, got, tc.want)
		}
	}
	if execCleanupGone(filepath.Join(root, "absent"), cgroup2)(sandboxpolicy.Binding{CgroupPath: "/kubepods/c2", CgroupID: ino}) {
		t.Error("an unreadable root is proof of nothing")
	}
	// A root that is not the cgroup v2 mount (a v1 or hybrid tmpfs, an
	// empty hostPath) makes every path missing or mismatched: no proof.
	for name, fsType := range map[string]func(int) (int64, error){
		"real statfs (not cgroup v2)": fstatfsType,
		"tmpfs":                       func(int) (int64, error) { return unix.TMPFS_MAGIC, nil },
	} {
		notV2 := execCleanupGone(root, fsType)
		for _, b := range []sandboxpolicy.Binding{{CgroupPath: "/kubepods/c2", CgroupID: ino}, {CgroupPath: "/kubepods/c1", CgroupID: ino + 1}} {
			if notV2(b) {
				t.Errorf("%s: %s taken for gone", name, b.CgroupPath)
			}
		}
	}
	// The root is cgroup v2, the directory found is not: a mismatch there
	// is no proof.
	calls := 0
	mixed := execCleanupGone(root, func(int) (int64, error) {
		calls++
		if calls%2 == 1 {
			return unix.CGROUP2_SUPER_MAGIC, nil
		}
		return unix.TMPFS_MAGIC, nil
	})
	if mixed(sandboxpolicy.Binding{CgroupPath: "/kubepods/c1", CgroupID: ino + 1}) {
		t.Error("inode mismatch off cgroup v2 taken for gone")
	}
}
