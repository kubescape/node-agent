package integration

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	nriapi "github.com/containerd/nri/pkg/api"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	"golang.org/x/sys/unix"
)

// r7Tree builds the cgroup.procs of each directory of procs (paths of the
// cgroup hierarchy) under root, and returns the temporary filesystem's
// type.
func r7Tree(t *testing.T, root string, procs map[string]string) int64 {
	t.Helper()
	for dir, data := range procs {
		d := filepath.Join(root, dir)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "cgroup.procs"), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(root, &fs); err != nil {
		t.Fatal(err)
	}
	return fs.Type
}

// r7Form is one of the two forms containerd's CRI gives a cgroups path
// (getCgroupsPath): the pod's CgroupParent, its pod cgroup, and the
// cgroups path and the cgroup of the container or sandbox id.
type r7Form struct {
	name, parent, pod string
	cgroupsPath       func(id string) string
	dir               func(id string) string
}

func r7Forms() []r7Form {
	return []r7Form{
		{
			name: "systemd", parent: "kubepods-besteffort-podpod_uid.slice", pod: nriTestPodPath,
			cgroupsPath: func(id string) string { return "kubepods-besteffort-podpod_uid.slice:cri-containerd:" + id },
			dir:         func(id string) string { return nriTestPodPath + "/cri-containerd-" + id + ".scope" },
		},
		{
			name: "cgroupfs", parent: "/kubepods/besteffort/podpod-uid", pod: "/kubepods/besteffort/podpod-uid",
			cgroupsPath: func(id string) string { return "/kubepods/besteffort/podpod-uid/" + id },
			dir:         func(id string) string { return "/kubepods/besteffort/podpod-uid/" + id },
		},
	}
}

// FU-N4-1 r7 (Alon #1258 4854073727), through the real nriGate, podGate
// and census on a temporary cgroup tree, in both cgroups path forms: after
// a node reboot or a pause death the pod's old sandbox (pause PID 0, no
// listed container: dead) shares its pod cgroup with the new one. The
// census of the old sandbox accounts for the new sandbox's pause process
// and pause cgroup and for its listed container's cgroup (and the cgroups
// below it), so Synchronize registers. A task in the pod cgroup itself, in
// an exited unlisted container's cgroup, or anywhere else, and a cgroups
// path that does not resolve or resolves outside the pod cgroup, fail it
// (D10a).
func TestFUN41R7RebootShapeThroughNRIGate(t *testing.T) {
	for _, form := range r7Forms() {
		healthy := func() map[string]string {
			return map[string]string{
				form.pod:                      "",
				form.dir("sb1"):               "42\n",
				form.dir("c-app"):             "200\n",
				form.dir("c-app") + "/nested": "201\n202\n",
				form.dir("sb-old"):            "",
				form.dir("c-exited"):          "",
			}
		}
		for _, tc := range []struct {
			name    string
			procs   func(map[string]string)
			sb1     func(*nriapi.PodSandbox)
			ctr     func(*nriapi.Container)
			wantErr string
		}{
			{name: "the new sandbox's tasks"},
			{name: "a task in the pod cgroup", procs: func(p map[string]string) { p[form.pod] = "300\n" }, wantErr: "[300 in " + form.pod + "]"},
			{name: "a task in another cgroup", procs: func(p map[string]string) { p[form.pod+"/other"] = "301\n" }, wantErr: "[301 in " + form.pod + "/other]"},
			{name: "a task of an exited unlisted container", procs: func(p map[string]string) { p[form.dir("c-exited")] = "400\n" }, wantErr: "[400 in " + form.dir("c-exited") + "]"},
			{name: "a second task in the new sandbox's pause cgroup is its", procs: func(p map[string]string) { p[form.dir("sb1")] = "42\n43\n" }},
			{name: "the new sandbox's cgroups path empty", sb1: func(p *nriapi.PodSandbox) { p.Linux.CgroupsPath = "" }, wantErr: "sandbox sb1: cgroups path"},
			{name: "the new sandbox's cgroups path garbled", sb1: func(p *nriapi.PodSandbox) { p.Linux.CgroupsPath = "a:b" }, wantErr: "sandbox sb1: cgroups path"},
			{name: "a container's cgroups path empty", ctr: func(c *nriapi.Container) { c.Linux.CgroupsPath = "" }, wantErr: "container c-app of sandbox sb1"},
			{name: "a container's cgroup outside the pod cgroup", ctr: func(c *nriapi.Container) {
				if form.name == "systemd" {
					c.Linux.CgroupsPath = "kubepods-besteffort-podother.slice:cri-containerd:c-app"
				} else {
					c.Linux.CgroupsPath = "/kubepods/besteffort/podother/c-app"
				}
			}, wantErr: "is not below the pod cgroup " + form.pod},
		} {
			t.Run(form.name+"/"+tc.name, func(t *testing.T) {
				procs := healthy()
				if tc.procs != nil {
					tc.procs(procs)
				}
				root := t.TempDir()
				fsType := r7Tree(t, root, procs)
				s, backend := nriTestService(t)
				n := readyNRIGate(t, s, backend)
				n.cgroupCensus = func(path string, id uint64) ([]cgroupProcs, error) { return podCgroupCensusOn(root, path, id, fsType) }
				p, err := startgate.NewPlugin(n, startgate.Options{})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := p.Configure(t.Context(), "", "containerd", "v2.3.7"); err != nil {
					t.Fatal(err)
				}
				pod := func(id string, pid uint32) *nriapi.PodSandbox {
					sb := nriTestPod(id, pid)
					sb.Linux.CgroupParent, sb.Linux.CgroupsPath = form.parent, form.cgroupsPath(id)
					return sb
				}
				sb1 := pod("sb1", 42)
				if tc.sb1 != nil {
					tc.sb1(sb1)
				}
				app := &nriapi.Container{Id: "c-app", PodSandboxId: "sb1", State: nriapi.ContainerState_CONTAINER_RUNNING, Linux: &nriapi.LinuxContainer{CgroupsPath: form.cgroupsPath("c-app")}}
				if tc.ctr != nil {
					tc.ctr(app)
				}
				_, err = p.Synchronize(t.Context(), []*nriapi.PodSandbox{sb1, pod("sb-old", 0)}, []*nriapi.Container{app})
				if tc.wantErr != "" {
					if err == nil || !strings.Contains(err.Error(), "D10a") || !strings.Contains(err.Error(), "sb-old") || !strings.Contains(err.Error(), tc.wantErr) {
						t.Fatalf("Synchronize = %v, want D10a on sb-old with %q", err, tc.wantErr)
					}
					if len(backend.synced) != 0 {
						t.Fatalf("a failed Synchronize synced: %v", backend.synced)
					}
					return
				}
				if err != nil {
					t.Fatalf("Synchronize = %v, want the reboot shape to register", err)
				}
				if len(backend.synced) != 1 {
					t.Fatalf("synced %v, want one", backend.synced)
				}
			})
		}
	}
}

// FU-N4-1 r7: nriGate.OnlyPauseTasks (a refused sandbox with no container)
// accounts for the tasks of the pod's other listed sandboxes the allowance
// names: their cgroups and the cgroups below them, and their pause PIDs
// wherever the census finds them; an allowed cgroup not below the pod
// cgroup, or the pod cgroup itself, is no proof.
func TestFUN41R7OnlyPauseTasksAllowance(t *testing.T) {
	procs := map[string]string{"/pod": "", "/pod/sb2": "100\n", "/pod/sb1": "101\n", "/pod/c-app": "200\n", "/pod/c-app/sub": "201\n", "/pod/elsewhere": "102\n"}
	root := t.TempDir()
	fsType := r7Tree(t, root, procs)
	var st unix.Stat_t
	if err := unix.Stat(filepath.Join(root, "pod"), &st); err != nil {
		t.Fatal(err)
	}
	n := &nriGate{cgroupTasks: func(path string, id uint64) ([]cgroupProcs, error) { return cgroupTasksOn(root, path, id, fsType) }}
	sb := startgate.Sandbox{ID: "sb2", CgroupID: st.Ino, CgroupPath: "/pod"}
	pod := &nriapi.PodSandbox{Id: "sb2", Pid: 100}
	for _, tc := range []struct {
		name    string
		allow   startgate.TaskAllowance
		wantErr string
	}{
		{name: "accounted for", allow: startgate.TaskAllowance{Dirs: []string{"/pod/c-app", "/pod/sb1", "/pod/elsewhere"}}},
		{name: "a task outside every allowed cgroup unaccounted", allow: startgate.TaskAllowance{Dirs: []string{"/pod/c-app", "/pod/sb1"}}, wantErr: "[102 in /pod/elsewhere]"},
		{name: "the container cgroup unaccounted", allow: startgate.TaskAllowance{Dirs: []string{"/pod/sb1", "/pod/elsewhere"}}, wantErr: "[200 in /pod/c-app 201 in /pod/c-app/sub]"},
		{name: "a name prefix is not a cgroup below", allow: startgate.TaskAllowance{Dirs: []string{"/pod/c-ap", "/pod/sb1", "/pod/elsewhere"}}, wantErr: "200 in /pod/c-app"},
		{name: "the pod cgroup itself", allow: startgate.TaskAllowance{Dirs: []string{"/pod"}}, wantErr: "not below the pod cgroup"},
		{name: "a cgroup outside the pod cgroup", allow: startgate.TaskAllowance{Dirs: []string{"/other/c-app"}}, wantErr: "not below the pod cgroup"},
		{name: "an unclean cgroup", allow: startgate.TaskAllowance{Dirs: []string{"/pod/../c-app"}}, wantErr: "not below the pod cgroup"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := n.OnlyPauseTasks(sb, pod, tc.allow)
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("OnlyPauseTasks = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

// FU-N4-1 r7 (Alon #1258 point 1): newNRIGate wires the service's census
// readers into the gate: cgroupTasks is Service.podCgroupTasks and
// cgroupCensus is Service.podCgroupCensus. Without them every refused or
// dead sandbox would fail with "no cgroup reader" (the original deadlock).
func TestFUN41R7NewNRIGateWiresTheCensus(t *testing.T) {
	s, backend := nriTestService(t)
	errTasks, errCensus := errors.New("tasks reader"), errors.New("census reader")
	var tasksAt, censusAt string
	s.podCgroupTasks = func(path string, _ uint64) ([]cgroupProcs, error) { tasksAt = path; return nil, errTasks }
	s.podCgroupCensus = func(path string, _ uint64) ([]cgroupProcs, error) { censusAt = path; return nil, errCensus }
	n := s.newNRIGate(backend, "/proc")
	if n.cgroupTasks == nil || n.cgroupCensus == nil {
		t.Fatalf("newNRIGate left a census reader unset: cgroupTasks %v, cgroupCensus %v", n.cgroupTasks != nil, n.cgroupCensus != nil)
	}
	if _, err := n.cgroupTasks("/a", 1); !errors.Is(err, errTasks) || tasksAt != "/a" {
		t.Fatalf("cgroupTasks is not Service.podCgroupTasks: %v at %q", err, tasksAt)
	}
	if _, err := n.cgroupCensus("/b", 2); !errors.Is(err, errCensus) || censusAt != "/b" {
		t.Fatalf("cgroupCensus is not Service.podCgroupCensus: %v at %q", err, censusAt)
	}
}

// FU-N4-1 r7 (Alon #1258 point 2): the census walk refuses a tree deeper
// than cgroupDepthLimit (exactly that deep passes) and an entry that is
// neither a regular file nor a directory (a FIFO, a symlink).
func TestFUN41R7WalkLimits(t *testing.T) {
	deep := func(levels int) map[string]string {
		procs := map[string]string{"/pod": ""}
		dir := "/pod"
		for i := range levels {
			dir += "/d" + string(rune('a'+i%26))
			procs[dir] = ""
		}
		return procs
	}
	walk := func(t *testing.T, root string, fsType int64) error {
		t.Helper()
		var st unix.Stat_t
		if err := unix.Stat(filepath.Join(root, "pod"), &st); err != nil {
			t.Fatal(err)
		}
		_, err := cgroupTasksOn(root, "/pod", st.Ino, fsType)
		return err
	}
	t.Run("at the depth limit", func(t *testing.T) {
		root := t.TempDir()
		if err := walk(t, root, r7Tree(t, root, deep(cgroupDepthLimit))); err != nil {
			t.Fatalf("a tree %d cgroups deep: %v", cgroupDepthLimit, err)
		}
	})
	t.Run("past the depth limit", func(t *testing.T) {
		root := t.TempDir()
		if err := walk(t, root, r7Tree(t, root, deep(cgroupDepthLimit+1))); err == nil || !strings.Contains(err.Error(), "deeper than 32 cgroups") {
			t.Fatalf("a tree %d cgroups deep: %v, want the depth refusal", cgroupDepthLimit+1, err)
		}
	})
	t.Run("a FIFO", func(t *testing.T) {
		root := t.TempDir()
		fsType := r7Tree(t, root, map[string]string{"/pod": "", "/pod/ctr": ""})
		if err := unix.Mkfifo(filepath.Join(root, "pod/ctr/fifo"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := walk(t, root, fsType); err == nil || !strings.Contains(err.Error(), "/pod/ctr/fifo is neither a file nor a cgroup") {
			t.Fatalf("a FIFO: %v, want the non-regular refusal", err)
		}
	})
	t.Run("a symlink", func(t *testing.T) {
		root := t.TempDir()
		fsType := r7Tree(t, root, map[string]string{"/pod": ""})
		if err := os.Symlink(t.TempDir(), filepath.Join(root, "pod/link")); err != nil {
			t.Fatal(err)
		}
		if err := walk(t, root, fsType); err == nil || !strings.Contains(err.Error(), "/pod/link is neither a file nor a cgroup") {
			t.Fatalf("a symlink: %v, want the non-regular refusal", err)
		}
	})
}
