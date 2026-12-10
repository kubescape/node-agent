package startgate

import (
	"errors"
	"testing"

	"github.com/containerd/nri/pkg/api"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// firstLookupFails fails the first Sandbox lookup of failID, then resolves
// it to cgroup.
type firstLookupFails struct {
	classifyByID
	failID string
	cgroup uint64
	looked bool
}

func (g *firstLookupFails) Sandbox(pod *api.PodSandbox) (Sandbox, error) {
	sb, err := g.classifyByID.Sandbox(pod)
	if pod.GetId() != g.failID {
		return sb, err
	}
	g.mu.Lock()
	first := !g.looked
	g.looked = true
	g.mu.Unlock()
	if first {
		sb.CgroupID = 0
		return sb, errors.New("pod cgroup not resolved yet")
	}
	sb.CgroupID = g.cgroup
	return sb, err
}

// FU-N4-1 r6 (CodeRabbit #1258): when reportSandbox's own lookup failed
// (cgroup 0) and the census resolved and proved the cgroup (77), the
// record stores 77 and the sandbox is held by it; its removal reproves 77.
func TestFUN41R6RecordKeepsCensusCgroup(t *testing.T) {
	g := &firstLookupFails{classifyByID: classifyByID{byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected, "sb2": withExec(sel(true))}}, failID: "sb2", cgroup: 77}
	var reports []string
	p := fuN41Plugin(t, g, &reports)
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{fuN41Pod("sb1"), fuN41Pod("sb2")}, nil); err != nil {
		t.Fatal(err)
	}
	r, ok := p.syncRefusedFor("sb2")
	if !ok || r.cgroup != 77 {
		t.Fatalf("record %+v (%v), want cgroup 77 from the census", r, ok)
	}
	p.heldMu.Lock()
	held := p.held["sb2"]
	p.heldMu.Unlock()
	if held != 77 {
		t.Fatalf("held[sb2] = %d, want 77", held)
	}
	if len(g.synced) != 1 || g.synced[0] != "5:[1]" {
		t.Fatalf("SetNRISynced = %v, want 5:[1] (77 unproven)", g.synced)
	}
	if err := p.removePodSandbox(t.Context(), fuN41Pod("sb2")); err != nil {
		t.Fatal(err)
	}
	if n := g.count("Reprove 5 sb2 77"); n != 1 {
		t.Fatalf("%d reproves of cgroup 77 after the removal, want 1: %v", n, g.calls)
	}
}

// FU-N4-1 r6: a census that resolves a different cgroup than the walk did
// is not a proof: Synchronize fails (D10a).
type censusMoves struct {
	classifyByID
	calls int
}

func (g *censusMoves) Sandbox(pod *api.PodSandbox) (Sandbox, error) {
	sb, err := g.classifyByID.Sandbox(pod)
	if pod.GetId() == "sb2" {
		g.mu.Lock()
		g.calls++
		if g.calls > 1 {
			sb.CgroupID = 88
		}
		g.mu.Unlock()
	}
	return sb, err
}

func TestFUN41R6CensusCgroupMismatchFails(t *testing.T) {
	g := &censusMoves{classifyByID: classifyByID{byID: map[string]sandboxpolicy.PodClassification{"sb2": withExec(sel(true))}}}
	var reports []string
	p := fuN41Plugin(t, g, &reports)
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{fuN41Pod("sb2")}, nil); err == nil {
		t.Fatal("Synchronize registered with a census on another cgroup")
	}
	if _, ok := p.syncRefusedFor("sb2"); ok {
		t.Fatal("recorded on a mismatched census")
	}
}

// FU-N4-1 r6 (CodeRabbit #1258): an older Synchronize (epoch 4) that
// committed, then paused before its status prune while a newer one (5)
// recorded sb3 and listed it Faulted, does not delete that status: its
// listing predates the entry. An entry older than its walk for a pod it
// does not list is still removed.
func TestFUN41R6OlderPruneKeepsNewerStatus(t *testing.T) {
	g := &syncHookGate{classifyByID: classifyByID{byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected, "sb3": withExec(sel(true)), "old": withExec(sel(true))}}}
	var reports []string
	p := fuN41Plugin(t, g, &reports)
	// A status entry older than both walks, for a pod neither lists.
	p.setStatus(fuN41Pod("old"), withExec(sel(true)), StateFaulted, "old")
	var newerErr error
	g.hook = func() {
		newerErr = p.synchronize(t.Context(), 5, []*api.PodSandbox{fuN41Pod("sb1"), fuN41Pod("sb3")}, nil)
	}
	if err := p.synchronize(t.Context(), 4, []*api.PodSandbox{fuN41Pod("sb1")}, nil); err != nil {
		t.Fatal(err)
	}
	if newerErr != nil {
		t.Fatal(newerErr)
	}
	faulted, old := false, false
	for _, st := range p.Status() {
		faulted = faulted || st.UID == "sb3-uid" && st.State == StateFaulted
		old = old || st.UID == "old-uid"
	}
	if !faulted {
		t.Fatalf("status %+v: the newer Synchronize's Faulted sb3 was pruned by the older listing", p.Status())
	}
	if old {
		t.Fatalf("status %+v: an entry older than the walk for an unlisted pod was kept", p.Status())
	}
}
