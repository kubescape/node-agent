package integration

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"golang.org/x/sys/unix"
)

// TestExecCleanupGoneRealCgroupfs runs the exec cleanup gone proof
// (execCleanupGone with fdStat and walkCgroupIDs, as wired outside tests)
// on the host's cgroup v2 hierarchy, where TestExecCleanupGone fakes the
// file system type and the root inode. It creates cgroups under
// /sys/fs/cgroup/kt-gone-<pid>:
//
//   - live: the binding's path names its ID: no proof;
//   - elsewhere: the path is missing but the ID lives under another name
//     (cgroup v2 refuses rename: a path that never existed): no proof;
//   - missing: the cgroup was removed: proof;
//   - reused: the path names a new cgroup (another ID): proof for the old
//     ID, no proof for the new one.
//
// Opt-in (NODE_AGENT_CGROUP_KERNEL_TEST=1), root, cgroup v2: it changes the
// host's cgroup tree (removed at the end).
func TestExecCleanupGoneRealCgroupfs(t *testing.T) {
	if os.Getenv("NODE_AGENT_CGROUP_KERNEL_TEST") != "1" {
		t.Skip("opt-in: NODE_AGENT_CGROUP_KERNEL_TEST=1 (root, cgroup v2 host)")
	}
	const root = "/sys/fs/cgroup"
	var fs unix.Statfs_t
	if err := unix.Statfs(root, &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		t.Fatalf("%s is not a cgroup v2 mount (%v, %#x)", root, err, fs.Type)
	}
	rel := fmt.Sprintf("/kt-gone-%d", os.Getpid())
	// Each removal is registered only after its own Mkdir succeeded, so a
	// failed run never removes a directory it did not create.
	mk := func(name string) sandboxpolicy.Binding {
		p := filepath.Join(rel, name)
		if err := os.Mkdir(filepath.Join(root, p), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = unix.Rmdir(filepath.Join(root, p)) })
		id, err := cgroupID(root, p)
		if err != nil {
			t.Fatal(err)
		}
		return sandboxpolicy.Binding{CgroupPath: p, CgroupID: id}
	}
	if err := os.Mkdir(filepath.Join(root, rel), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Rmdir(filepath.Join(root, rel)) })
	gone := execCleanupGone(root, fdStat, walkCgroupIDs)
	check := func(label string, b sandboxpolicy.Binding, want bool) {
		if got := gone(b); got != want {
			t.Errorf("%s (%s, ID %d): gone %v, want %v", label, b.CgroupPath, b.CgroupID, got, want)
		}
	}

	live := mk("c1")
	check("live", live, false)

	check("missing path, ID alive as c1", sandboxpolicy.Binding{CgroupPath: rel + "/c2", CgroupID: live.CgroupID}, false)

	if err := unix.Rmdir(filepath.Join(root, live.CgroupPath)); err != nil {
		t.Fatal(err)
	}
	check("missing", live, true)
	reused := mk("c1")
	if reused.CgroupID == live.CgroupID {
		t.Fatalf("the kernel reused cgroup ID %d", live.CgroupID)
	}
	check("path reused, old ID", live, true)
	check("path reused, new ID", reused, false)
}
