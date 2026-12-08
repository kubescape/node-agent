package startgate

import (
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/containerd/nri/pkg/api"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// FU-N4-1 r4 (CodeRabbit #1258): a sandbox with no live pause process and
// no listed container is dead (F1: joined Unselected, alerted, not a
// failure) only once the gate proves it runs no task (NoLiveTasks): the
// runtime does not list UNKNOWN containers, whose task may still run.
// PauseAlive here answers as nriGate's does: PID 0 is not alive. Unproven,
// the sandbox is neither dead nor classified: Synchronize fails (D10a),
// naming the sandbox and the census error.
func TestFUN41R4DeadSandboxNeedsNoLiveTasksProof(t *testing.T) {
	for _, class := range []sandboxpolicy.PodClassification{sel(true), withExec(sel(true)), unselected} {
		g := &classifyByID{fakeGate: fakeGate{realPauseAlive: true, marks: [][]sandboxpolicy.PodSectionResult{ok()},
			notNoLive: map[string]error{"sb2": errors.New("cgroup.procs: permission denied")}},
			byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected, "sb2": class}}
		var reports []string
		p := fuN41Plugin(t, g, &reports)
		var alerts []Alert
		p.opts.OnAlert = func(a Alert) { alerts = append(alerts, a) }
		dead := fuN41Pod("sb2")
		dead.Pid = 0
		pods := []*api.PodSandbox{fuN41Pod("sb1"), dead}
		ctrs := []*api.Container{containerIn("sb1", "app")}
		_, err := p.Synchronize(t.Context(), pods, ctrs)
		if err == nil || !strings.Contains(err.Error(), "D10a") || !strings.Contains(err.Error(), "sb2") || !strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("%v: a PID-0 container-less sandbox with an unproven census: Synchronize = %v", class.Class, err)
		}
		if len(g.synced) != 0 || hasAlert(alerts, AlertDeadSandbox) || p.registered.Load() {
			t.Fatalf("%v: synced %v, alerts %v after the unproven census", class.Class, g.synced, alerts)
		}
		if _, ok := p.syncRefusedReason("sb2"); ok {
			t.Fatalf("%v: an unjudged sandbox was recorded refused", class.Class)
		}
		// Proven empty or gone: dead (F1), its cgroup held, unproven.
		g.mu.Lock()
		g.notNoLive = nil
		g.mu.Unlock()
		if _, err := p.Synchronize(t.Context(), pods, ctrs); err != nil {
			t.Fatalf("%v: a proven dead sandbox failed Synchronize: %v", class.Class, err)
		}
		if len(g.synced) != 1 || g.synced[0] != "5:[1]" || !hasAlert(alerts, AlertDeadSandbox) || g.count("JoinAndMark sb2") != 0 {
			t.Fatalf("%v: synced %v, alerts %v, calls %v", class.Class, g.synced, alerts, g.calls)
		}
		p.heldMu.Lock()
		heldCgroup := p.held["sb2"]
		p.heldMu.Unlock()
		if heldCgroup != 2 {
			t.Fatalf("%v: held[sb2] = %d, want 2", class.Class, heldCgroup)
		}
	}
}

// FU-N4-1 r4 (CodeRabbit #1258 4847735586): the records are reconciled with
// the proof at commit time. A record an older epoch's handler inserted
// after this Synchronize's snapshot (listedSyncRefused) is not proven, and
// its sandbox is held.
func TestFUN41R4CommitReconcilesInsertedRecord(t *testing.T) {
	var reports []string
	p := fuN41Plugin(t, &fakeGate{}, &reports)
	// Inserted between the snapshot and the commit.
	p.heldMu.Lock()
	p.syncRefused = map[string]syncRefusal{"sb2": {reason: "refused (D2)", cgroup: 2}}
	p.heldMu.Unlock()
	proven := map[uint64]bool{1: true, 2: true}
	p.commitSynchronize(5, map[string]bool{"sb1": true, "sb2": true}, nil, map[string]uint64{}, proven)
	if !maps.Equal(proven, map[uint64]bool{1: true}) {
		t.Fatalf("proven = %v after the commit, want only 1 (the recorded sandbox's cgroup 2 unproven)", proven)
	}
	p.heldMu.Lock()
	heldCgroup := p.held["sb2"]
	p.heldMu.Unlock()
	if heldCgroup != 2 {
		t.Fatalf("held[sb2] = %d, want 2", heldCgroup)
	}
}

// FU-N4-1 r4/r5: a stale Synchronize (epoch 4 after 5) fails: it does not
// prune the newer connection's record of sb2, and another sandbox of the
// same pod cgroup (2) that classifies Unselected does not prove that cgroup
// (no SetNRISynced at all).
func TestFUN41R4StaleSynchronizeDoesNotProveRecordedCgroup(t *testing.T) {
	g := &classifyByID{byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected, "sb2": withExec(sel(true)), "sb2x": unselected}}
	var reports []string
	p := fuN41Plugin(t, g, &reports)
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{fuN41Pod("sb1"), fuN41Pod("sb2")}, nil); err != nil {
		t.Fatal(err)
	}
	if err := p.synchronize(t.Context(), 4, []*api.PodSandbox{fuN41Pod("sb1"), fuN41Pod("sb2x")}, nil); err == nil || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("stale Synchronize err = %v, want the stale refusal", err)
	}
	if len(g.synced) != 1 {
		t.Fatalf("SetNRISynced = %v, want only the current epoch's (a stale Synchronize proves nothing)", g.synced)
	}
}

// syncHookGate runs hook inside SetNRISynced, before recording the call: the
// window between a Synchronize's commit and its proof's publication.
type syncHookGate struct {
	classifyByID
	hook func()
}

func (g *syncHookGate) SetNRISynced(epoch uint64, proven map[uint64]bool) {
	if g.hook != nil {
		h := g.hook
		g.hook = nil
		h()
	}
	g.classifyByID.SetNRISynced(epoch, proven)
}

// FU-N4-1 r5 (CodeRabbit #1258 4847735586), late insertion after a newer
// commit: the newer epoch (5) proved sb2's cgroup 2 (Unselected then); an
// older connection's handler that resumes afterwards with sb2 refused and
// container-less must not record it (its record would sit next to a proof
// that may retire an inherited Strict pending mark). It fails, records and
// proves nothing.
func TestFUN41R5StaleInsertAfterNewerCommit(t *testing.T) {
	g := &classifyByID{byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected, "sb2": unselected}}
	var reports []string
	p := fuN41Plugin(t, g, &reports)
	pods := []*api.PodSandbox{fuN41Pod("sb1"), fuN41Pod("sb2")}
	if _, err := p.Synchronize(t.Context(), pods, nil); err != nil {
		t.Fatal(err)
	}
	g.byID["sb2"] = withExec(sel(true))
	err := p.synchronize(t.Context(), 4, pods, nil)
	if err == nil || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("stale Synchronize err = %v, want the stale refusal", err)
	}
	if _, ok := p.syncRefusedReason("sb2"); ok {
		t.Fatal("a stale Synchronize recorded a refusal after a newer epoch proved its cgroup")
	}
	if len(g.synced) != 1 || g.synced[0] != "5:[1 2]" {
		t.Fatalf("SetNRISynced = %v, want only 5:[1 2]", g.synced)
	}
}

// FU-N4-1 r5, the window between a commit and SetNRISynced: a stale
// handler that runs after the newer Synchronize committed but before it
// published its proof inserts nothing, so the published proof never sits
// next to a record of the same cgroup.
func TestFUN41R5StaleInsertBeforeSetNRISynced(t *testing.T) {
	g := &syncHookGate{classifyByID: classifyByID{byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected, "sb2": unselected}}}
	var reports []string
	p := fuN41Plugin(t, g, &reports)
	pods := []*api.PodSandbox{fuN41Pod("sb1"), fuN41Pod("sb2")}
	var staleErr error
	g.hook = func() {
		g.byID["sb2"] = withExec(sel(true))
		staleErr = p.synchronize(t.Context(), 4, pods, nil)
	}
	if _, err := p.Synchronize(t.Context(), pods, nil); err != nil {
		t.Fatal(err)
	}
	if staleErr == nil || !strings.Contains(staleErr.Error(), "stale") {
		t.Fatalf("stale Synchronize in the window: err = %v, want the stale refusal", staleErr)
	}
	if _, ok := p.syncRefusedReason("sb2"); ok {
		t.Fatal("a stale handler recorded a refusal between the commit and the proof's publication")
	}
	if len(g.synced) != 1 || g.synced[0] != "5:[1 2]" {
		t.Fatalf("SetNRISynced = %v, want only 5:[1 2]", g.synced)
	}
}

// FU-N4-1 r5 review LOW: a stale Synchronize's error does not become the
// healthy current connection's last error.
func TestFUN41R5StaleErrorKeepsLastError(t *testing.T) {
	g := &classifyByID{byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected}}
	var reports []string
	p := fuN41Plugin(t, g, &reports)
	pods := []*api.PodSandbox{fuN41Pod("sb1")}
	if _, err := p.Synchronize(t.Context(), pods, nil); err != nil {
		t.Fatal(err)
	}
	before := p.Connection().LastError
	p.epoch.Store(4)
	_, err := p.Synchronize(t.Context(), pods, nil)
	noFatal(t, err)
	if err == nil || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("stale Synchronize err = %v, want the stale refusal", err)
	}
	if got := p.Connection().LastError; got != before {
		t.Fatalf("last error %q after a stale Synchronize, want it unchanged (%q)", got, before)
	}
	n := 0
	for _, r := range reports {
		if strings.Contains(r, "is stale") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d reports of the stale Synchronize, want 1 (it is logged): %q", n, reports)
	}
}
