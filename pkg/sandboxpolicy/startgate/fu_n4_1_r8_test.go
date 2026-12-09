package startgate

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"k8s.io/apimachinery/pkg/types"
)

// unmarkAfterFaulted is classifyByID whose Unmark of sandbox after waits
// until the plugin's status lists the pod (at most 2 s): the walk then
// drops the pod's status (an Unselected sibling) after the refused sandbox
// wrote it.
type unmarkAfterFaulted struct {
	classifyByID
	after string
	p     *Plugin
}

func (g *unmarkAfterFaulted) Unmark(ctx context.Context, sb Sandbox, seq sandboxpolicy.Seq, deadline time.Time) error {
	if sb.ID == g.after {
		for end := time.Now().Add(2 * time.Second); time.Now().Before(end) && len(g.p.Status()) == 0; {
			time.Sleep(time.Millisecond)
		}
	}
	return g.classifyByID.Unmark(ctx, sb, seq, deadline)
}

// FU-N4-1 r8 (CodeRabbit #1258 4856128588): two live sandboxes of one pod
// classify from different snapshots: sb2 is refused (D2) and writes the
// pod Faulted, then sb1 is Unselected and drops the pod's status. sb2 is
// recorded refused (its census accounts for sb1's tasks), so the pod's
// creates stay refused: Synchronize restores its Faulted status, as it
// does for a kept record.
func TestFUN41R8NewRecordStaysFaulted(t *testing.T) {
	census := map[string][]uint32{r7PodSlice: nil, r7Scope("sb2"): {100}, r7Scope("sb1"): {101}, r7Scope("c-app"): {200}}
	g := &unmarkAfterFaulted{classifyByID: classifyByID{fakeGate: fakeGate{census: map[types.UID]map[string][]uint32{"pod-uid": census}},
		byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected, "sb2": withExec(sel(true))}}, after: "sb1"}
	var reports []string
	p := fuN41Plugin(t, g, &reports)
	g.p = p
	sib := testPod("sb1")
	sib.Pid = 101
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{sib, testPod("sb2")}, []*api.Container{containerIn("sb1", "app")}); err != nil {
		t.Fatalf("Synchronize = %v, want the refused sandbox recorded", err)
	}
	if _, ok := p.syncRefusedReason("sb2"); !ok {
		t.Fatal("the refused sandbox was not recorded")
	}
	if g.count("Unmark sb1") != 1 {
		t.Fatalf("calls %v, want sb1 unmarked", g.calls)
	}
	st := p.Status()
	if len(st) != 1 || st[0].State != StateFaulted || !strings.Contains(st[0].Reason, "its sandbox was refused at Synchronize") || !strings.Contains(st[0].Reason, "(D2)") {
		t.Fatalf("Status = %+v, want the recorded pod Faulted", st)
	}
}
