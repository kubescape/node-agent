package startgate

import (
	"strings"
	"testing"

	"github.com/containerd/nri/pkg/api"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"k8s.io/apimachinery/pkg/types"
)

// censusHookGate is classifyByID that runs hook once, at the first census
// (OnlyPauseTasks): after the walk, before the Synchronize commits.
type censusHookGate struct {
	classifyByID
	hook func()
}

func (g *censusHookGate) OnlyPauseTasks(sb Sandbox, pod *api.PodSandbox, allow TaskAllowance) error {
	if h := g.hook; h != nil {
		g.hook = nil
		h()
	}
	return g.classifyByID.OnlyPauseTasks(sb, pod, allow)
}

// FU-N4-1 r9 (CodeRabbit #1258 review of 249755e7): an older connection's
// Synchronize (epoch 5) pauses after its walk; a newer one (epoch 6) lists
// nothing, registers and prunes the pod's status. The older one resumes,
// and its commit is stale: it records nothing and writes no status (no
// phantom Faulted pod).
func TestFUN41R9StaleSynchronizeWritesNoStatus(t *testing.T) {
	g := &censusHookGate{classifyByID: classifyByID{byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected, "sb2": withExec(sel(true))}}}
	var reports []string
	p := fuN41Plugin(t, g, &reports)
	g.hook = func() {
		if err := p.synchronize(t.Context(), 6, nil, nil); err != nil {
			t.Errorf("newer Synchronize = %v", err)
		}
		if st := p.Status(); len(st) != 0 {
			t.Errorf("Status after the newer Synchronize = %+v, want it pruned", st)
		}
	}
	err := p.synchronize(t.Context(), 5, []*api.PodSandbox{fuN41Pod("sb1"), fuN41Pod("sb2")}, nil)
	if err == nil || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("older Synchronize = %v, want the stale refusal", err)
	}
	if _, ok := p.syncRefusedReason("sb2"); ok {
		t.Fatal("a stale Synchronize recorded the refused sandbox")
	}
	if st := p.Status(); len(st) != 0 {
		t.Fatalf("Status = %+v, want no entry from the stale Synchronize", st)
	}
}

// FU-N4-1 r9 (the r8 review LOW): a Synchronize that fails (an Unknown pod)
// records no container-less refused sandbox, so its pod keeps the walk's
// own refusal reason, not the record's "delete the pod to retry".
func TestFUN41R9FailedSynchronizeKeepsTheWalkReason(t *testing.T) {
	g := &classifyByID{byID: map[string]sandboxpolicy.PodClassification{"sb1": unknownCls, "sb2": withExec(sel(true))}}
	var reports []string
	p := fuN41Plugin(t, g, &reports)
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{fuN41Pod("sb1"), fuN41Pod("sb2")}, nil); err == nil || !strings.Contains(err.Error(), "D10a") {
		t.Fatalf("Synchronize = %v, want the D10a failure for the Unknown pod", err)
	}
	for _, st := range p.Status() {
		if st.UID != types.UID("sb2-uid") {
			continue
		}
		if st.State != StateFaulted || !strings.Contains(st.Reason, "(D2)") || strings.Contains(st.Reason, "refused at Synchronize") {
			t.Fatalf("status of sb2's pod = %+v, want Faulted with the walk's D2 reason", st)
		}
		return
	}
	t.Fatalf("Status = %+v, want sb2's pod Faulted", p.Status())
}
