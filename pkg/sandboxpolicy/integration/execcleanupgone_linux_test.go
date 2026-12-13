package integration

import (
	"errors"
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
	inode := func(p string) uint64 {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return info.Sys().(*syscall.Stat_t).Ino
	}
	ino, rootIno := inode(filepath.Join(root, "kubepods", "c1")), inode(root)
	// The test directory is not a cgroup v2 hierarchy: stat reports the
	// real inode with the type rootType gives the root and dirType every
	// other directory, and the root's inode as 1 when atRoot.
	fake := func(rootType, dirType int64, atRoot bool) func(int) (int64, uint64, error) {
		return func(fd int) (int64, uint64, error) {
			_, i, err := fdStat(fd)
			if err != nil {
				return 0, 0, err
			}
			if i == rootIno {
				if atRoot {
					i = cgroupRootIno
				}
				return rootType, i, nil
			}
			return dirType, i, nil
		}
	}
	const v2 = unix.CGROUP2_SUPER_MAGIC
	// goneID names no directory of the test tree.
	const goneID = uint64(1) << 62
	gone := execCleanupGone(root, fake(v2, v2, true), walkCgroupIDs)
	missing := sandboxpolicy.Binding{CgroupPath: "/kubepods/c2", CgroupID: goneID}
	replaced := sandboxpolicy.Binding{CgroupPath: "/kubepods/c1", CgroupID: goneID}
	for _, tc := range []struct {
		name string
		b    sandboxpolicy.Binding
		want bool
	}{
		{"live", sandboxpolicy.Binding{CgroupPath: "/kubepods/c1", CgroupID: ino}, false},
		{"missing", missing, true},
		{"replaced", replaced, true},
		// The path is gone but the ID lives under another name: no proof.
		{"missing path, live ID", sandboxpolicy.Binding{CgroupPath: "/kubepods/c2", CgroupID: ino}, false},
		{"other ID at path, live ID", sandboxpolicy.Binding{CgroupPath: "/kubepods", CgroupID: ino}, false},
		{"no identity", sandboxpolicy.Binding{CgroupPath: "/kubepods/c2"}, false},
		{"relative path", sandboxpolicy.Binding{CgroupPath: "kubepods/c2", CgroupID: goneID}, false},
		{"escape", sandboxpolicy.Binding{CgroupPath: "/../c2", CgroupID: goneID}, false},
	} {
		if got := gone(tc.b); got != tc.want {
			t.Errorf("%s: gone %v, want %v", tc.name, got, tc.want)
		}
	}
	failedWalk := func(string) (map[uint64]string, error) { return nil, errors.New("walk failed") }
	if execCleanupGone(root, fake(v2, v2, true), failedWalk)(missing) {
		t.Error("a failed search is proof of nothing")
	}
	if execCleanupGone(filepath.Join(root, "absent"), fake(v2, v2, true), walkCgroupIDs)(missing) {
		t.Error("an unreadable root is proof of nothing")
	}
	// A root that is not the host's cgroup v2 hierarchy root makes every
	// path missing or mismatched: no proof.
	for name, stat := range map[string]func(int) (int64, uint64, error){
		"real stat (not cgroup v2)":          fdStat,
		"tmpfs root":                         fake(unix.TMPFS_MAGIC, v2, true),
		"cgroup v2 below the hierarchy root": fake(v2, v2, false),
		"cgroup v2 root, directory not v2":   fake(v2, unix.TMPFS_MAGIC, true),
	} {
		notProof := execCleanupGone(root, stat, walkCgroupIDs)
		for _, b := range []sandboxpolicy.Binding{missing, replaced} {
			if name == "cgroup v2 root, directory not v2" && b.CgroupPath == missing.CgroupPath {
				continue // no directory to check: the root decides
			}
			if notProof(b) {
				t.Errorf("%s: %s taken for gone", name, b.CgroupPath)
			}
		}
	}
}
