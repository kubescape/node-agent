package integration

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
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
	gone := execCleanupGone(root)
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
	if execCleanupGone(filepath.Join(root, "absent"))(sandboxpolicy.Binding{CgroupPath: "/kubepods/c2", CgroupID: ino}) {
		t.Error("an unreadable root is proof of nothing")
	}
}
