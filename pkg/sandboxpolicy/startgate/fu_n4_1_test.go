package startgate

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// fuN41Plugin is a configured plugin on epoch 5 over g, reporting into
// *reports.
func fuN41Plugin(t *testing.T, g Gate, reports *[]string) *Plugin {
	t.Helper()
	p := newPlugin(g, Options{OnError: func(err error) { *reports = append(*reports, err.Error()) }})
	read := func() time.Duration { return 2 * time.Second }
	p.readTimeout.Store(&read)
	if _, err := p.Configure(t.Context(), "", "containerd", "v2.3.7"); err != nil {
		t.Fatal(err)
	}
	p.epoch.Store(5)
	return p
}

// fuN41Pod is testPod with its own pod UID, so the pods' statuses are
// separate.
func fuN41Pod(id string) *api.PodSandbox {
	pod := testPod(id)
	pod.Uid = id + "-uid"
	return pod
}

func containerIn(sandbox, name string) *api.Container {
	c := testContainer(name)
	c.PodSandboxId = sandbox
	return c
}

// FU-N4-1 (EKS restart deadlock): while the plugin was away, the runtime
// created pause-only sandboxes for pods the gate refuses at create time
// (D2: Strict exec rules without the active exec fence; D1: a refused
// shape). At re-registration they must not fail the Synchronize (D10a would
// block registration, and every create on the node, forever). The sandbox
// is recorded refused, Faulted in the status, and reported once.
func TestFUN41ContainerlessRefusedSandboxRegisters(t *testing.T) {
	for _, tc := range []struct {
		name  string
		class sandboxpolicy.PodClassification
		want  string
	}{
		{name: "strict exec without fence (D2)", class: withExec(sel(true)), want: "(D2)"},
		{name: "strict sources (D1)", class: withShape(sel(true), sandboxpolicy.ShapeSources), want: "(D1)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &classifyByID{byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected, "sb2": tc.class}}
			var reports []string
			p := fuN41Plugin(t, g, &reports)
			pods := []*api.PodSandbox{fuN41Pod("sb1"), fuN41Pod("sb2")}
			ctrs := []*api.Container{containerIn("sb1", "app")}
			if _, err := p.Synchronize(t.Context(), pods, ctrs); err != nil {
				t.Fatalf("Synchronize failed on a container-less refused sandbox (the FU-N4-1 deadlock): %v", err)
			}
			if !p.registered.Load() || p.Connection().State == "" {
				t.Fatal("not registered")
			}
			// Only the Unselected sandbox's cgroup is proven; the refused
			// one's is held (unproven).
			if len(g.synced) != 1 || g.synced[0] != "5:[1]" {
				t.Fatalf("SetNRISynced = %v, want 5:[1] (the refused sandbox's cgroup 2 unproven)", g.synced)
			}
			p.heldMu.Lock()
			heldCgroup := p.held["sb2"]
			p.heldMu.Unlock()
			if heldCgroup != 2 {
				t.Fatalf("held[sb2] = %d, want its cgroup 2", heldCgroup)
			}
			reason, ok := p.syncRefusedReason("sb2")
			if !ok || !strings.Contains(reason, tc.want) {
				t.Fatalf("sb2 recorded %v %q, want the %s refusal", ok, reason, tc.want)
			}
			if _, ok := p.syncRefusedReason("sb1"); ok {
				t.Fatal("the Unselected sandbox was recorded refused")
			}
			faulted := false
			for _, st := range p.Status() {
				faulted = faulted || st.UID == "sb2-uid" && st.State == StateFaulted && strings.Contains(st.Reason, tc.want)
			}
			if !faulted {
				t.Fatalf("status %+v, want the refused pod Faulted", p.Status())
			}
			// Reported once, also across a second Synchronize.
			if _, err := p.Synchronize(t.Context(), pods, ctrs); err != nil {
				t.Fatal(err)
			}
			n := 0
			for _, r := range reports {
				if strings.Contains(r, "FU-N4-1") && strings.Contains(r, "sb2") {
					n++
				}
			}
			if n != 1 {
				t.Fatalf("%d reports of the recorded sandbox, want 1: %q", n, reports)
			}
		})
	}
}

// FU-N4-1: a refused sandbox that has a container (one admitted under an
// earlier configuration) still fails the Synchronize, as D10a requires; so
// does any other failure (an Unknown pod).
func TestFUN41RefusedSandboxWithContainerFailsSynchronize(t *testing.T) {
	for _, tc := range []struct {
		name string
		byID map[string]sandboxpolicy.PodClassification
		ctrs []*api.Container
	}{
		{name: "D2 with a container", byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected, "sb2": withExec(sel(true))}, ctrs: []*api.Container{containerIn("sb2", "app")}},
		{name: "D1 with a container", byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected, "sb2": withShape(sel(true), sandboxpolicy.ShapeSources)}, ctrs: []*api.Container{containerIn("sb2", "app")}},
		{name: "unknown without a container", byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected, "sb2": unknownCls}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &classifyByID{byID: tc.byID}
			var reports []string
			p := fuN41Plugin(t, g, &reports)
			_, err := p.Synchronize(t.Context(), []*api.PodSandbox{testPod("sb1"), testPod("sb2")}, tc.ctrs)
			if err == nil || !strings.Contains(err.Error(), "D10a") {
				t.Fatalf("Synchronize err = %v, want the D10a failure", err)
			}
			if p.registered.Load() || len(g.synced) != 0 {
				t.Fatalf("registered %v, SetNRISynced %v after a D10a failure", p.registered.Load(), g.synced)
			}
			if _, ok := p.syncRefusedReason("sb2"); ok {
				t.Fatal("a sandbox that failed the Synchronize was recorded as container-less refused")
			}
		})
	}
}

// FU-N4-1: every later CreateContainer and StartContainer in a recorded
// sandbox is refused with the recorded reason, even when the pod would now
// be admitted (the exec fence became active, or the pod is Unselected): the
// sandbox was never marked. RemovePodSandbox drops the record; a
// Synchronize that no longer lists the sandbox drops it too.
func TestFUN41RecordedSandboxCreateRefused(t *testing.T) {
	g := &classifyByID{byID: map[string]sandboxpolicy.PodClassification{"sb2": withExec(sel(true))}, fakeGate: fakeGate{marks: [][]sandboxpolicy.PodSectionResult{ok()}}}
	var reports []string
	p := fuN41Plugin(t, g, &reports)
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{testPod("sb2")}, nil); err != nil {
		t.Fatal(err)
	}
	refusedCreate := func(when string) {
		t.Helper()
		_, _, err := p.CreateContainer(t.Context(), testPod("sb2"), testContainer("app"))
		noFatal(t, err)
		if err == nil || !strings.Contains(err.Error(), "refused at Synchronize") || !strings.Contains(err.Error(), "(D2)") {
			t.Fatalf("%s: CreateContainer err = %v, want the recorded D2 refusal", when, err)
		}
		err = p.StartContainer(t.Context(), testPod("sb2"), testContainer("app"))
		if err == nil || !strings.Contains(err.Error(), "refused at Synchronize") {
			t.Fatalf("%s: StartContainer err = %v, want the recorded refusal", when, err)
		}
	}
	refusedCreate("as classified")
	// The fence became active: the classification alone would admit.
	g.mu.Lock()
	g.fenceActive = true
	g.mu.Unlock()
	refusedCreate("fence active")
	g.byID["sb2"] = unselected
	refusedCreate("now Unselected")
	if n := g.count("JoinAndMark sb2"); n != 0 {
		t.Fatalf("the recorded sandbox was marked %d times", n)
	}
	// Removed: the record goes.
	if err := p.RemovePodSandbox(t.Context(), testPod("sb2")); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.syncRefusedReason("sb2"); ok {
		t.Fatal("RemovePodSandbox kept the record")
	}
	// A Synchronize that no longer lists a recorded sandbox drops it.
	g.byID = map[string]sandboxpolicy.PodClassification{"sb3": withExec(sel(true)), "sb4": unselected}
	g.mu.Lock()
	g.fenceActive = false
	g.mu.Unlock()
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{testPod("sb3")}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{testPod("sb4")}, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.syncRefusedReason("sb3"); ok {
		t.Fatal("a Synchronize that does not list the sandbox kept its record")
	}
}

// FU-N4-1 review LOW: a Synchronize that fails for another sandbox (an
// Unknown pod) records and reports no container-less refused sandbox: only
// a registering Synchronize does, so the one report is not spent on a
// failed attempt.
func TestFUN41FailedSynchronizeRecordsNothing(t *testing.T) {
	g := &classifyByID{byID: map[string]sandboxpolicy.PodClassification{"sb1": unknownCls, "sb2": withExec(sel(true))}}
	var reports []string
	p := fuN41Plugin(t, g, &reports)
	pods := []*api.PodSandbox{fuN41Pod("sb1"), fuN41Pod("sb2")}
	if _, err := p.Synchronize(t.Context(), pods, nil); err == nil || !strings.Contains(err.Error(), "D10a") {
		t.Fatalf("Synchronize err = %v, want the D10a failure for the Unknown pod", err)
	}
	if _, ok := p.syncRefusedReason("sb2"); ok {
		t.Fatal("a failed Synchronize recorded the refused sandbox")
	}
	g.byID["sb1"] = unselected
	if _, err := p.Synchronize(t.Context(), pods, nil); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range reports {
		if strings.Contains(r, "FU-N4-1") {
			n++
		}
	}
	if _, ok := p.syncRefusedReason("sb2"); !ok || n != 1 {
		t.Fatalf("after the registering Synchronize: recorded %v, %d reports (want 1)", ok, n)
	}
}

// faultedWith reports whether the pod uid is listed Faulted with a reason
// that holds want.
func faultedWith(p *Plugin, uid, want string) bool {
	for _, st := range p.Status() {
		if string(st.UID) == uid && st.State == StateFaulted && strings.Contains(st.Reason, want) {
			return true
		}
	}
	return false
}

// FU-N4-1 r3 (CodeRabbit #1258 4847294101): the runtime's container list
// omits EXITED and UNKNOWN containers, and an UNKNOWN one's task may still
// run. A refused sandbox with no listed container is recorded only when its
// pod cgroup is proven to hold no task but the pause process; otherwise it
// still fails the Synchronize (D10a), with the census reason.
func TestFUN41UnprovenCensusFailsSynchronize(t *testing.T) {
	for _, tc := range []struct {
		name    string
		census  error
		pid     uint32
		noCg    bool
		wantErr string
	}{
		{name: "an UNKNOWN container's task", census: errors.New("pod cgroup /kubepods/pod holds tasks other than the pause process 100: [200]"), pid: 100, wantErr: "other than the pause process"},
		{name: "census unreadable", census: errors.New("cgroup.procs: permission denied"), pid: 100, wantErr: "permission denied"},
		// No pause PID: PauseAlive is false, so the sandbox takes the
		// dead-sandbox path (TestFUN41R4DeadSandboxNeedsNoLiveTasksProof).
		{name: "cgroup unresolved", pid: 100, noCg: true, wantErr: "not resolved"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &classifyByID{byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected, "sb2": withExec(sel(true))}, fakeGate: fakeGate{notOnlyPause: map[string]error{"sb2": tc.census}}}
			var reports []string
			p := fuN41Plugin(t, g, &reports)
			sb2 := fuN41Pod("sb2")
			sb2.Pid = tc.pid
			if tc.noCg {
				sb2.Id = "sbx"
				g.byID["sbx"] = withExec(sel(true))
				sb2.Annotations["sandbox"] = "sbx"
			}
			_, err := p.Synchronize(t.Context(), []*api.PodSandbox{fuN41Pod("sb1"), sb2}, []*api.Container{containerIn("sb1", "app")})
			if err == nil || !strings.Contains(err.Error(), "D10a") || !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), "(D2)") {
				t.Fatalf("Synchronize err = %v, want the D10a failure with the census reason %q", err, tc.wantErr)
			}
			if p.registered.Load() || len(g.synced) != 0 {
				t.Fatalf("registered %v, SetNRISynced %v without the census proof", p.registered.Load(), g.synced)
			}
			if _, ok := p.syncRefusedReason(sb2.Id); ok {
				t.Fatal("recorded without the census proof")
			}
		})
	}
}

// FU-N4-1 r3 (CodeRabbit #1258 4847294113): a recorded sandbox's cgroup is
// never proven while the record exists, even when its sandbox now
// classifies Unselected or not start-gated: it is held. Its removal (the
// last held sandbox on the cgroup) then asks for the cgroup's reproof.
func TestFUN41RecordedCgroupNeverProven(t *testing.T) {
	for _, tc := range []struct {
		name string
		now  sandboxpolicy.PodClassification
	}{
		{name: "now Unselected", now: unselected},
		{name: "now not start-gated", now: noSections(sel(false))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &classifyByID{byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected, "sb2": withExec(sel(true))}}
			var reports []string
			p := fuN41Plugin(t, g, &reports)
			pods := []*api.PodSandbox{fuN41Pod("sb1"), fuN41Pod("sb2")}
			ctrs := []*api.Container{containerIn("sb1", "app")}
			if _, err := p.Synchronize(t.Context(), pods, ctrs); err != nil {
				t.Fatal(err)
			}
			g.byID["sb2"] = tc.now
			if _, err := p.Synchronize(t.Context(), pods, ctrs); err != nil {
				t.Fatal(err)
			}
			if len(g.synced) != 2 || g.synced[1] != "5:[1]" {
				t.Fatalf("SetNRISynced = %v, want 5:[1] again (the recorded sandbox's cgroup 2 unproven)", g.synced)
			}
			p.heldMu.Lock()
			heldCgroup := p.held["sb2"]
			p.heldMu.Unlock()
			if heldCgroup != 2 {
				t.Fatalf("held[sb2] = %d, want its cgroup 2", heldCgroup)
			}
			if err := p.RemovePodSandbox(t.Context(), fuN41Pod("sb2")); err != nil {
				t.Fatal(err)
			}
			if n := g.count("Reprove 5 sb2 2"); n != 1 {
				t.Fatalf("%d reproofs of cgroup 2 after the recorded sandbox's removal, want 1: %v", n, g.calls)
			}
		})
	}
}

// FU-N4-1 r3 (CodeRabbit #1258 4847294122): a stale Synchronize (an older
// connection's handler that resumed late) fails and does not prune the
// newer connection's records or replace its held sandboxes; one of the
// current epoch still prunes.
func TestFUN41StaleSynchronizeKeepsRecords(t *testing.T) {
	g := &classifyByID{byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected, "sb2": withExec(sel(true))}}
	var reports []string
	p := fuN41Plugin(t, g, &reports)
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{fuN41Pod("sb1"), fuN41Pod("sb2")}, nil); err != nil {
		t.Fatal(err)
	}
	if err := p.synchronize(t.Context(), 4, []*api.PodSandbox{fuN41Pod("sb1")}, nil); err == nil || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("stale Synchronize err = %v, want the stale refusal", err)
	}
	if _, ok := p.syncRefusedReason("sb2"); !ok {
		t.Fatal("a stale Synchronize (epoch 4 after 5) pruned the newer connection's record")
	}
	p.heldMu.Lock()
	heldCgroup, heldEpoch := p.held["sb2"], p.heldEpoch
	p.heldMu.Unlock()
	if heldCgroup != 2 || heldEpoch != 5 {
		t.Fatalf("held[sb2] = %d on epoch %d after a stale Synchronize, want 2 on 5", heldCgroup, heldEpoch)
	}
	if _, _, err := p.CreateContainer(t.Context(), fuN41Pod("sb2"), testContainer("app")); err == nil || !strings.Contains(err.Error(), "refused at Synchronize") {
		t.Fatalf("CreateContainer err = %v, want the recorded refusal", err)
	}
	p.epoch.Store(6)
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{fuN41Pod("sb1")}, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.syncRefusedReason("sb2"); ok {
		t.Fatal("a current Synchronize that does not list the sandbox kept its record")
	}
}

// FU-N4-1 r3 (CodeRabbit #1258 4847294131): the pod stays Faulted while its
// record exists: a later Synchronize that marks it (the fence became
// active) or finds it Unselected does not clear the status, and a refused
// create lists it Faulted again.
func TestFUN41RecordedPodStaysFaulted(t *testing.T) {
	for _, tc := range []struct {
		name  string
		now   sandboxpolicy.PodClassification
		fence bool
	}{
		{name: "fence active (marked)", now: withExec(sel(true)), fence: true},
		{name: "now Unselected", now: unselected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &classifyByID{byID: map[string]sandboxpolicy.PodClassification{"sb2": withExec(sel(true))}, fakeGate: fakeGate{marks: [][]sandboxpolicy.PodSectionResult{ok()}}}
			var reports []string
			p := fuN41Plugin(t, g, &reports)
			pods := []*api.PodSandbox{fuN41Pod("sb2")}
			if _, err := p.Synchronize(t.Context(), pods, nil); err != nil {
				t.Fatal(err)
			}
			g.mu.Lock()
			g.fenceActive = tc.fence
			g.mu.Unlock()
			g.byID["sb2"] = tc.now
			if _, err := p.Synchronize(t.Context(), pods, nil); err != nil {
				t.Fatal(err)
			}
			if !faultedWith(p, "sb2-uid", "(D2)") {
				t.Fatalf("status %+v after a later Synchronize, want the recorded pod Faulted", p.Status())
			}
			// A failed Synchronize keeps it Faulted too.
			g.byID["sb1"] = unknownCls
			if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{fuN41Pod("sb1"), fuN41Pod("sb2")}, nil); err == nil {
				t.Fatal("Synchronize with an Unknown pod succeeded")
			}
			if !faultedWith(p, "sb2-uid", "(D2)") {
				t.Fatalf("status %+v after a failed Synchronize, want the recorded pod Faulted", p.Status())
			}
			p.forget("sb2-uid")
			if _, _, err := p.CreateContainer(t.Context(), fuN41Pod("sb2"), testContainer("app")); err == nil {
				t.Fatal("CreateContainer in a recorded sandbox admitted")
			}
			if !faultedWith(p, "sb2-uid", "refused at Synchronize") {
				t.Fatalf("status %+v after a refused create, want the recorded pod Faulted", p.Status())
			}
			// Removed: the status goes with the record (the pod's last
			// sandbox).
			if err := p.RemovePodSandbox(t.Context(), fuN41Pod("sb2")); err != nil {
				t.Fatal(err)
			}
			if faultedWith(p, "sb2-uid", "") {
				t.Fatal("the removed pod is still listed")
			}
		})
	}
}
