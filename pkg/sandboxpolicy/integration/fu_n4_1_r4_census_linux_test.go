package integration

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/containerd/nri/pkg/api"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	"golang.org/x/sys/unix"
	"k8s.io/apimachinery/pkg/types"
)

// noTasksTree builds root/kubepods/<dir> with the given cgroup.procs
// contents by relative directory ("-": no cgroup.procs), and returns the
// temporary filesystem's type.
func noTasksTree(t *testing.T, root string, procs map[string]string) int64 {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, "kubepods"), 0o755); err != nil {
		t.Fatal(err)
	}
	for dir, data := range procs {
		d := filepath.Join(root, "kubepods", dir)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if data != "-" {
			if err := os.WriteFile(filepath.Join(d, "cgroup.procs"), []byte(data), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(root, &fs); err != nil {
		t.Fatal(err)
	}
	return fs.Type
}

func inode(t *testing.T, p string) uint64 {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil {
		t.Fatal(err)
	}
	return st.Ino
}

// noTasksOn is podCgroupCensusOn as a proof of no task: an error, or the
// tasks of the census.
func noTasksOn(root, rel string, id uint64, fsType int64) error {
	census, err := podCgroupCensusOn(root, rel, id, fsType)
	if err != nil {
		return err
	}
	if pids := censusPIDs(census); len(pids) > 0 {
		return fmt.Errorf("%s holds %d tasks: %v", rel, len(pids), pids)
	}
	return nil
}

// FU-N4-1 r4: a dead sandbox's pod cgroup is proven to run no task only
// when it is gone (its parent, on cgroup v2, has no such entry) or when it
// and every cgroup below it list no PID. Anything else is no proof.
func TestFUN41R4PodCgroupNoTasks(t *testing.T) {
	for _, tc := range []struct {
		name    string
		procs   map[string]string
		rel     string
		id      func(root string) uint64
		wantErr string
	}{
		{name: "gone", procs: nil, rel: "/kubepods/pod1"},
		{name: "empty", procs: map[string]string{"pod1": "", "pod1/pause": "", "pod1/ctr": ""}, rel: "/kubepods/pod1"},
		{name: "a PID in a container cgroup", procs: map[string]string{"pod1": "", "pod1/ctr": "200\n"}, rel: "/kubepods/pod1", wantErr: "holds 1 tasks"},
		{name: "a PID in the pod cgroup", procs: map[string]string{"pod1": "300\n"}, rel: "/kubepods/pod1", wantErr: "holds 1 tasks"},
		{name: "unreadable", procs: map[string]string{"pod1": "", "pod1/ctr": "-"}, rel: "/kubepods/pod1", wantErr: "cgroup.procs"},
		{name: "unparsable", procs: map[string]string{"pod1": "x\n"}, rel: "/kubepods/pod1", wantErr: "invalid syntax"},
		{name: "parent missing", procs: nil, rel: "/nope/pod1", wantErr: "parent of"},
		{name: "unclean path", procs: nil, rel: "/kubepods/../pod1", wantErr: "not a clean"},
		{name: "relative path", procs: nil, rel: "kubepods/pod1", wantErr: "not a clean"},
		{name: "known cgroup, still it", procs: map[string]string{"pod1": ""}, rel: "/kubepods/pod1", id: func(root string) uint64 { return inode(t, filepath.Join(root, "kubepods/pod1")) }},
		{name: "known cgroup, another at the path", procs: map[string]string{"pod1": ""}, rel: "/kubepods/pod1", id: func(root string) uint64 { return inode(t, filepath.Join(root, "kubepods/pod1")) + 1 }, wantErr: "now, not"},
		{name: "known cgroup, gone", procs: nil, rel: "/kubepods/pod1", id: func(string) uint64 { return 12345 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			fsType := noTasksTree(t, root, tc.procs)
			var id uint64
			if tc.id != nil {
				id = tc.id(root)
			}
			err := noTasksOn(root, tc.rel, id, fsType)
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
	// An unreadable cgroup.procs proves nothing. A directory in its place
	// opens but fails the read (EISDIR) for every uid, root included, so
	// the error path runs everywhere (no permission-based fixture).
	t.Run("unreadable cgroup.procs", func(t *testing.T) {
		root := t.TempDir()
		fsType := noTasksTree(t, root, map[string]string{"pod1": "", "pod1/ctr": "-"})
		if err := os.Mkdir(filepath.Join(root, "kubepods/pod1/ctr/cgroup.procs"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := noTasksOn(root, "/kubepods/pod1", 0, fsType); err == nil || !strings.Contains(err.Error(), "ctr/cgroup.procs") || !strings.Contains(err.Error(), "is a directory") {
			t.Fatalf("err = %v, want the cgroup.procs read error", err)
		}
	})
	// Not cgroup v2: a missing pod cgroup proves nothing either (a wrong
	// root would otherwise read as "gone").
	t.Run("not cgroup v2", func(t *testing.T) {
		root := t.TempDir()
		noTasksTree(t, root, map[string]string{"pod1": ""})
		for _, rel := range []string{"/kubepods/pod1", "/kubepods/pod2"} {
			if _, err := podCgroupCensus(root, rel, 0); err == nil || !strings.Contains(err.Error(), "cgroup v2") {
				t.Fatalf("%s: err = %v, want the cgroup v2 refusal", rel, err)
			}
		}
	})
	t.Run("symlinked pod cgroup", func(t *testing.T) {
		root := t.TempDir()
		fsType := noTasksTree(t, root, nil)
		if err := os.Symlink(t.TempDir(), filepath.Join(root, "kubepods/pod1")); err != nil {
			t.Fatal(err)
		}
		if err := noTasksOn(root, "/kubepods/pod1", 0, fsType); err == nil {
			t.Fatal("a symlinked pod cgroup was proven")
		}
	})
}

// FU-N4-1 r4: nriGate.NoLiveTasks derives the pod cgroup without the pause
// process: the one the gate knows for the sandbox (its join), else the
// payload's CgroupParent; a path it cannot derive, or no reader, is no
// proof.
func TestFUN41R4NoLiveTasks(t *testing.T) {
	const uid = "11111111-2222-3333-4444-555555555555"
	cgroupfs := "/kubepods/besteffort/pod" + uid
	pod := func(parent string) *api.PodSandbox {
		return &api.PodSandbox{Id: "sb1", Uid: uid, Pid: 0, Linux: &api.LinuxPodSandbox{CgroupParent: parent}}
	}
	for _, tc := range []struct {
		name    string
		procs   map[string]string
		parent  string
		wantErr string
	}{
		{name: "gone", procs: map[string]string{"besteffort": ""}, parent: cgroupfs},
		{name: "empty", procs: map[string]string{"besteffort/pod" + uid: "", "besteffort/pod" + uid + "/ctr": ""}, parent: cgroupfs},
		{name: "a task", procs: map[string]string{"besteffort/pod" + uid: "", "besteffort/pod" + uid + "/ctr": "200\n"}, parent: cgroupfs, wantErr: "holds tasks of no listed sandbox or container: [200 in /kubepods/besteffort/pod" + uid + "/ctr]"},
		{name: "unreadable", procs: map[string]string{"besteffort/pod" + uid: "", "besteffort/pod" + uid + "/ctr": "-"}, parent: cgroupfs, wantErr: "cgroup.procs"},
		{name: "no CgroupParent", parent: "", wantErr: "not derived"},
		{name: "another pod's CgroupParent", parent: "/kubepods/besteffort/podother", wantErr: "not derived"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			fsType := noTasksTree(t, root, tc.procs)
			n := &nriGate{cgroupCensus: func(path string, id uint64) ([]cgroupProcs, error) { return podCgroupCensusOn(root, path, id, fsType) }}
			err := n.NoLiveTasks(pod(tc.parent), startgate.TaskAllowance{})
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
	t.Run("systemd slice", func(t *testing.T) {
		var got string
		n := &nriGate{cgroupCensus: func(path string, id uint64) ([]cgroupProcs, error) { got = path; return nil, nil }}
		if err := n.NoLiveTasks(pod("kubepods-besteffort-pod"+strings.ReplaceAll(uid, "-", "_")+".slice"), startgate.TaskAllowance{}); err != nil {
			t.Fatal(err)
		}
		if want := "/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod" + strings.ReplaceAll(uid, "-", "_") + ".slice"; got != want {
			t.Fatalf("census of %s, want %s", got, want)
		}
	})
	t.Run("no reader", func(t *testing.T) {
		if err := (&nriGate{}).NoLiveTasks(pod(cgroupfs), startgate.TaskAllowance{}); err == nil {
			t.Fatal("no cgroup reader proved the census")
		}
	})
	t.Run("known cgroup", func(t *testing.T) {
		g := &podGate{pods: map[types.UID]*gatePod{uid: {sandbox: gateSandbox{CgroupID: 77, CgroupPath: "/known/pod"}, sandboxes: map[string]uint64{"sb1": 77}}}}
		var got string
		var gotID uint64
		n := &nriGate{gate: g, cgroupCensus: func(path string, id uint64) ([]cgroupProcs, error) { got, gotID = path, id; return nil, nil }}
		if err := n.NoLiveTasks(pod(cgroupfs), startgate.TaskAllowance{}); err != nil || got != "/known/pod" || gotID != 77 {
			t.Fatalf("NoLiveTasks = %v on %s:%d, want the known /known/pod:77", err, got, gotID)
		}
		// Known by ID, path unknown: no proof (never another path).
		g.pods[uid].sandbox = gateSandbox{CgroupID: 78}
		if err := n.NoLiveTasks(pod(cgroupfs), startgate.TaskAllowance{}); err == nil {
			t.Fatal("a known cgroup with no path was proven")
		}
	})
}
