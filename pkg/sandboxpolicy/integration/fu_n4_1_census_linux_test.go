package integration

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/containerd/nri/pkg/api"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	"golang.org/x/sys/unix"
)

// censusTree builds root/pod with the given cgroup.procs contents by
// relative directory ("" is the pod cgroup), and returns the pod cgroup's
// inode and the temporary filesystem's type.
func censusTree(t *testing.T, root string, procs map[string]string) (uint64, int64) {
	t.Helper()
	for dir, data := range procs {
		d := filepath.Join(root, "pod", dir)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if data != "-" {
			if err := os.WriteFile(filepath.Join(d, "cgroup.procs"), []byte(data), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	var st unix.Stat_t
	if err := unix.Stat(filepath.Join(root, "pod"), &st); err != nil {
		t.Fatal(err)
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(root, &fs); err != nil {
		t.Fatal(err)
	}
	return st.Ino, fs.Type
}

// censusPIDs is every PID of census.
func censusPIDs(census []cgroupProcs) []uint32 {
	var pids []uint32
	for _, c := range census {
		pids = append(pids, c.pids...)
	}
	return pids
}

// FU-N4-1 (CodeRabbit #1258 4847294101): the census walks the pod cgroup
// and every cgroup below it; anything it cannot read fails it.
func TestFUN41CgroupTasksWalk(t *testing.T) {
	for _, tc := range []struct {
		name    string
		procs   map[string]string
		want    []uint32
		wantErr string
	}{
		{name: "pause only", procs: map[string]string{"": "100\n", "pause": "", "ctr": ""}, want: []uint32{100}},
		{name: "a nested task", procs: map[string]string{"": "100\n", "ctr": "", "ctr/sub": "200\n201\n"}, want: []uint32{100, 200, 201}},
		{name: "no cgroup.procs below", procs: map[string]string{"": "100\n", "ctr": "-"}, wantErr: "cgroup.procs"},
		{name: "unparsable", procs: map[string]string{"": "100\nx\n"}, wantErr: "invalid syntax"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			id, fsType := censusTree(t, root, tc.procs)
			census, err := cgroupTasksOn(root, "/pod", id, fsType)
			pids := censusPIDs(census)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			slices.Sort(pids)
			if !slices.Equal(pids, tc.want) {
				t.Fatalf("pids = %v, want %v", pids, tc.want)
			}
		})
	}
	t.Run("another cgroup at the path", func(t *testing.T) {
		root := t.TempDir()
		id, fsType := censusTree(t, root, map[string]string{"": "100\n"})
		if _, err := cgroupTasksOn(root, "/pod", id+1, fsType); err == nil || !strings.Contains(err.Error(), "not") {
			t.Fatalf("err = %v, want the cgroup ID mismatch", err)
		}
	})
	t.Run("not cgroup v2", func(t *testing.T) {
		root := t.TempDir()
		id, _ := censusTree(t, root, map[string]string{"": "100\n"})
		if _, err := cgroupTasks(root, "/pod", id); err == nil || !strings.Contains(err.Error(), "cgroup v2") {
			t.Fatalf("err = %v, want the cgroup v2 refusal", err)
		}
	})
	t.Run("symlink", func(t *testing.T) {
		root := t.TempDir()
		id, fsType := censusTree(t, root, map[string]string{"": "100\n"})
		other := t.TempDir()
		if err := os.WriteFile(filepath.Join(other, "cgroup.procs"), []byte("300\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(other, filepath.Join(root, "pod", "ctr")); err != nil {
			t.Fatal(err)
		}
		if _, err := cgroupTasksOn(root, "/pod", id, fsType); err == nil {
			t.Fatal("a symlinked entry was walked or skipped")
		}
	})
	t.Run("outside the root", func(t *testing.T) {
		root := t.TempDir()
		id, fsType := censusTree(t, root, map[string]string{"": "100\n"})
		if _, err := cgroupTasksOn(filepath.Join(root, "pod"), "../pod", id, fsType); err == nil {
			t.Fatal("a path outside the root was read")
		}
	})
}

// FU-N4-1 (CodeRabbit #1258 4847294101): OnlyPauseTasks proves only a pod
// cgroup whose census lists the pause PID and nothing else. A task of a
// container the runtime does not list (an UNKNOWN one) is no proof.
func TestFUN41OnlyPauseTasks(t *testing.T) {
	for _, tc := range []struct {
		name    string
		procs   map[string]string
		pid     uint32
		noCg    bool
		wantErr string
	}{
		{name: "pause only", procs: map[string]string{"": "100\n", "ctr": ""}, pid: 100},
		{name: "pause in its own cgroup", procs: map[string]string{"": "", "pause": "100\n"}, pid: 100},
		{name: "an UNKNOWN container's task", procs: map[string]string{"": "100\n", "ctr": "200\n"}, pid: 100, wantErr: "other than the pause"},
		{name: "a task in the pod cgroup", procs: map[string]string{"": "100\n200\n"}, pid: 100, wantErr: "other than the pause"},
		{name: "a PID not visible here", procs: map[string]string{"": "100\n0\n"}, pid: 100, wantErr: "other than the pause"},
		{name: "no pause in it", procs: map[string]string{"": ""}, pid: 100, wantErr: "does not hold the pause"},
		{name: "no pause PID", procs: map[string]string{"": ""}, pid: 0, wantErr: "no pause PID"},
		{name: "unresolved cgroup", procs: map[string]string{"": "100\n"}, pid: 100, noCg: true, wantErr: "not resolved"},
		{name: "unreadable", procs: map[string]string{"": "100\n", "ctr": "-"}, pid: 100, wantErr: "cgroup.procs"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			id, fsType := censusTree(t, root, tc.procs)
			n := &nriGate{cgroupTasks: func(path string, id uint64) ([]cgroupProcs, error) { return cgroupTasksOn(root, path, id, fsType) }}
			sb := startgate.Sandbox{ID: "sb1", CgroupID: id, CgroupPath: "/pod"}
			if tc.noCg {
				sb.CgroupID = 0
			}
			err := n.OnlyPauseTasks(sb, &api.PodSandbox{Id: "sb1", Pid: tc.pid}, startgate.TaskAllowance{})
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
	if err := (&nriGate{}).OnlyPauseTasks(startgate.Sandbox{CgroupID: 1, CgroupPath: "/pod"}, &api.PodSandbox{Pid: 1}, startgate.TaskAllowance{}); err == nil {
		t.Fatal("no cgroup reader proved the census")
	}
}
