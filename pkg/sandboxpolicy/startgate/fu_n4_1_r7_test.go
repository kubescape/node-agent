package startgate

import (
	"slices"
	"strings"
	"testing"

	"github.com/containerd/nri/pkg/api"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"k8s.io/apimachinery/pkg/types"
)

// r7PodSlice is the systemd expansion of testPod's CgroupParent.
const r7PodSlice = "/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-podpod_uid.slice"

// r7Scope is the cgroup of the container or sandbox id of testPod's pod
// (runc's systemd form: <slice>/cri-containerd-<id>.scope).
func r7Scope(id string) string {
	return r7PodSlice + "/cri-containerd-" + id + ".scope"
}

// FU-N4-1 r7: the OCI cgroups path containerd's CRI builds for a container
// or sandbox (getCgroupsPath) resolves as runc resolves it; anything else is
// refused, never guessed.
func TestFUN41R7OciCgroupDir(t *testing.T) {
	for _, tc := range []struct {
		name, path, id, want, wantErr string
	}{
		{name: "systemd", path: "kubepods-besteffort-podpod_uid.slice:cri-containerd:c1", id: "c1", want: r7PodSlice + "/cri-containerd-c1.scope"},
		{name: "cgroupfs", path: "/kubepods/besteffort/podpod-uid/c1", id: "c1", want: "/kubepods/besteffort/podpod-uid/c1"},
		{name: "empty", path: "", id: "c1", wantErr: "is not <slice>"},
		{name: "garbled", path: "garbled", id: "c1", wantErr: "is not <slice>"},
		{name: "another prefix", path: "kubepods-pod1.slice:crio:c1", id: "c1", wantErr: "is not <slice>"},
		{name: "another name", path: "kubepods-pod1.slice:cri-containerd:c2", id: "c1", wantErr: "is not <slice>"},
		{name: "four fields", path: "kubepods-pod1.slice:cri-containerd:c1:x", id: "c1", wantErr: "is not <slice>"},
		{name: "not a slice", path: "kubepods-pod1:cri-containerd:c1", id: "c1", wantErr: "not a systemd slice"},
		{name: "empty slice level", path: "kubepods--pod1.slice:cri-containerd:c1", id: "c1", wantErr: "not a systemd slice"},
		{name: "cgroupfs, another name", path: "/kubepods/pod1/c2", id: "c1", wantErr: "is not <parent>/c1"},
		{name: "cgroupfs, unclean", path: "/kubepods/pod1/../c1", id: "c1", wantErr: "is not <parent>/c1"},
		{name: "no ID", path: "/kubepods/pod1/", id: "", wantErr: "invalid ID"},
		{name: "ID with a slash", path: "/kubepods/pod1/a/b", id: "a/b", wantErr: "invalid ID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ociCgroupDir(tc.path, tc.id)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("ociCgroupDir = %q, %v, want %q", got, err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("ociCgroupDir = %q, %v, want %q", got, err, tc.want)
			}
		})
	}
}

// FU-N4-1 r7 (Alon #1258 4854073727): after a node reboot or a pause death
// a pod has its old sandbox (NotReady, pause PID 0, its exited containers
// not listed: dead) and a new one, in the same pod cgroup. The dead
// sandbox's census accounts for the new sandbox's tasks: the cgroups of the
// pod's listed containers, and the pause cgroup of its other listed
// sandboxes with a live pause process (by cgroup only: a live sibling's
// pause PID found in another cgroup is not accounted for). So Synchronize registers.
// Any other task (in the pod cgroup itself, in an exited unlisted
// container's cgroup, in a dead sibling's), or a cgroups path that does not
// resolve, leaves the dead sandbox unproven: D10a.
func TestFUN41R7RebootShape(t *testing.T) {
	healthy := func() map[string][]uint32 {
		return map[string][]uint32{
			r7PodSlice:                   nil,
			r7Scope("sb1-old"):           nil,
			r7Scope("c-old"):             nil,
			r7Scope("sb2"):               {100},
			r7Scope("c-app"):             {200},
			r7Scope("c-app") + "/nested": {201},
		}
	}
	for _, tc := range []struct {
		name    string
		census  func(map[string][]uint32)
		pods    func(old, cur *api.PodSandbox) []*api.PodSandbox
		ctr     func(*api.Container)
		wantErr string
	}{
		{name: "the new sandbox's tasks"},
		{name: "a task in the pod cgroup", census: func(c map[string][]uint32) { c[r7PodSlice] = []uint32{300} }, wantErr: "task 300"},
		{name: "a task in another cgroup", census: func(c map[string][]uint32) { c[r7PodSlice+"/other"] = []uint32{301} }, wantErr: "task 301"},
		{name: "a task of an exited unlisted container", census: func(c map[string][]uint32) { c[r7Scope("c-old")] = []uint32{400} }, wantErr: "task 400"},
		{name: "the live sibling's pause PID in another cgroup", census: func(c map[string][]uint32) { c[r7PodSlice+"/other"] = []uint32{100} }, wantErr: "task 100"},
		{name: "a task in the dead sandbox's own pause cgroup", census: func(c map[string][]uint32) { c[r7Scope("sb1-old")] = []uint32{401} }, wantErr: "task 401"},
		// sb3's pause PID 300 is gone (g.dead): it accounts for nothing.
		{name: "a dead sibling's task", census: func(c map[string][]uint32) { c[r7Scope("sb3")] = []uint32{500} },
			pods: func(old, cur *api.PodSandbox) []*api.PodSandbox {
				sib := testPod("sb3")
				sib.Pid = 300
				return []*api.PodSandbox{old, cur, sib}
			}, wantErr: "task 500"},
		{name: "the new sandbox's cgroups path empty", pods: func(old, cur *api.PodSandbox) []*api.PodSandbox {
			cur.Linux.CgroupsPath = ""
			return []*api.PodSandbox{old, cur}
		}, wantErr: `sandbox sb2: cgroups path ""`},
		{name: "a container's cgroups path garbled", ctr: func(c *api.Container) { c.Linux.CgroupsPath = "garbled" }, wantErr: `container c-app of sandbox sb2: cgroups path "garbled"`},
		{name: "a container's cgroups path of another prefix", ctr: func(c *api.Container) {
			c.Linux.CgroupsPath = "kubepods-besteffort-podpod_uid.slice:crio:c-app"
		}, wantErr: "container c-app of sandbox sb2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			census := healthy()
			if tc.census != nil {
				tc.census(census)
			}
			g := &classifyByID{fakeGate: fakeGate{marks: [][]sandboxpolicy.PodSectionResult{ok()}, census: map[types.UID]map[string][]uint32{"pod-uid": census}, dead: map[string]bool{"sb3": true}},
				byID: map[string]sandboxpolicy.PodClassification{"sb1-old": sel(true), "sb2": unselected, "sb3": unselected, "sbz": unselected}}
			var reports []string
			p := fuN41Plugin(t, g, &reports)
			var alerts []Alert
			p.opts.OnAlert = func(a Alert) { alerts = append(alerts, a) }
			old, cur := testPod("sb1-old"), testPod("sb2")
			old.Pid = 0
			pods := []*api.PodSandbox{old, cur}
			if tc.pods != nil {
				pods = tc.pods(old, cur)
			}
			app := containerIn("sb2", "app")
			if tc.ctr != nil {
				tc.ctr(app)
			}
			// Another pod's live sandbox and container account for nothing.
			pods = append(pods, fuN41Pod("sbz"))
			_, err := p.Synchronize(t.Context(), pods, []*api.Container{app, containerIn("sbz", "z")})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), "D10a") || !strings.Contains(err.Error(), "sb1-old") || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Synchronize = %v, want D10a on sb1-old with %q", err, tc.wantErr)
				}
				if p.registered.Load() || len(g.synced) != 0 || hasAlert(alerts, AlertDeadSandbox) {
					t.Fatalf("registered %v, synced %v, alerts %v without the proof", p.registered.Load(), g.synced, alerts)
				}
				return
			}
			if err != nil {
				t.Fatalf("Synchronize = %v, want the reboot shape to register", err)
			}
			want := TaskAllowance{Dirs: []string{r7Scope("c-app"), r7Scope("sb2")}}
			got := g.allowances["sb1-old"]
			if !slices.Equal(got.Dirs, want.Dirs) {
				t.Fatalf("allowance of sb1-old = %+v, want %+v", got, want)
			}
			if !p.registered.Load() || !hasAlert(alerts, AlertDeadSandbox) || g.count("JoinAndMark sb1-old") != 0 {
				t.Fatalf("registered %v, alerts %v, calls %v", p.registered.Load(), alerts, g.calls)
			}
		})
	}
}

// FU-N4-1 r7: a refused sandbox with no container (D2) next to a live
// sibling of the same pod: its census accounts for the sibling's pause
// process and containers, so it is recorded refused. A task of neither
// (one below its own pause cgroup included), or a sibling's cgroups path
// that does not resolve, still fails the Synchronize (D10a).
func TestFUN41R7RefusedSandboxNextToALiveSibling(t *testing.T) {
	for _, tc := range []struct {
		name    string
		extra   bool
		garbled bool
		wantErr string
	}{
		{name: "accounted for"},
		{name: "a task below its own pause cgroup", extra: true, wantErr: "task 600"},
		{name: "a sibling's container cgroups path garbled", garbled: true, wantErr: `container c-app of sandbox sb1: cgroups path "garbled"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			census := map[string][]uint32{r7PodSlice: nil, r7Scope("sb2"): {100}, r7Scope("sb1"): {101}, r7Scope("c-app"): {200}}
			if tc.extra {
				census[r7Scope("sb2")+"/x"] = []uint32{600}
			}
			g := &classifyByID{fakeGate: fakeGate{census: map[types.UID]map[string][]uint32{"pod-uid": census}},
				byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected, "sb2": withExec(sel(true))}}
			var reports []string
			p := fuN41Plugin(t, g, &reports)
			sib := testPod("sb1")
			sib.Pid = 101
			app := containerIn("sb1", "app")
			if tc.garbled {
				app.Linux.CgroupsPath = "garbled"
			}
			_, err := p.Synchronize(t.Context(), []*api.PodSandbox{sib, testPod("sb2")}, []*api.Container{app})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), "D10a") || !strings.Contains(err.Error(), "(D2)") || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Synchronize = %v, want D10a with %q", err, tc.wantErr)
				}
				if _, ok := p.syncRefusedReason("sb2"); ok || p.registered.Load() {
					t.Fatal("an unproven refused sandbox was recorded")
				}
				return
			}
			if err != nil {
				t.Fatalf("Synchronize = %v, want the refused sandbox recorded", err)
			}
			if _, ok := p.syncRefusedReason("sb2"); !ok {
				t.Fatal("the refused sandbox was not recorded")
			}
			want := TaskAllowance{Dirs: []string{r7Scope("c-app"), r7Scope("sb1")}}
			got := g.allowances["sb2"]
			if !slices.Equal(got.Dirs, want.Dirs) {
				t.Fatalf("allowance of sb2 = %+v, want %+v", got, want)
			}
		})
	}
}
