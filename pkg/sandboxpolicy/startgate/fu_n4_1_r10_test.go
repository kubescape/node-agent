package startgate

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// FU-N4-1 r10 (CodeRabbit #1258 4857263509): a committed record leaves its
// pod Faulted at every exit of a Synchronize that walked: committed,
// stale, or failed. Epoch 6 records sb2 (D2, no container); each case's
// walk then classifies sb2, or its sibling sb1 of the same pod, Unselected
// (another snapshot), which drops the pod's status. When the Synchronize
// returns, the pod is Faulted with the record's reason, and creates in sb2
// stay refused.
func TestFUN41R10RecordKeepsPodFaultedAtEveryExit(t *testing.T) {
	for _, tc := range []struct {
		name    string
		epoch   uint64
		pods    []string
		byID    map[string]sandboxpolicy.PodClassification
		wantErr string
	}{
		{name: "committed, sb2 now Unselected", epoch: 7, pods: []string{"sb2"}, byID: map[string]sandboxpolicy.PodClassification{"sb2": unselected}},
		{name: "stale, sb2 now Unselected", epoch: 5, pods: []string{"sb2"}, byID: map[string]sandboxpolicy.PodClassification{"sb2": unselected}, wantErr: "stale"},
		{name: "stale, a sibling Unselected and sb2 not listed", epoch: 5, pods: []string{"sb1"}, byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected}, wantErr: "stale"},
		{name: "failed, sb2 now Unselected", epoch: 7, pods: []string{"sb2", "sbu"}, byID: map[string]sandboxpolicy.PodClassification{"sb2": unselected, "sbu": unknownCls}, wantErr: "D10a"},
		{name: "failed, a sibling Unselected and sb2 not listed", epoch: 7, pods: []string{"sb1", "sbu"}, byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected, "sbu": unknownCls}, wantErr: "D10a"},
		{name: "failed and stale, sb2 now Unselected", epoch: 5, pods: []string{"sb2", "sbu"}, byID: map[string]sandboxpolicy.PodClassification{"sb2": unselected, "sbu": unknownCls}, wantErr: "D10a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &classifyByID{byID: map[string]sandboxpolicy.PodClassification{"sb2": withExec(sel(true))}}
			var reports []string
			p := fuN41Plugin(t, g, &reports)
			if err := p.synchronize(t.Context(), 6, []*api.PodSandbox{testPod("sb2")}, nil); err != nil {
				t.Fatal(err)
			}
			rec, ok := p.syncRefusedFor("sb2")
			if !ok {
				t.Fatal("sb2 was not recorded")
			}
			g.byID = tc.byID
			var pods []*api.PodSandbox
			for _, id := range tc.pods {
				pod := testPod(id)
				if id == "sbu" {
					pod = fuN41Pod(id)
				}
				pods = append(pods, pod)
			}
			err := p.synchronize(t.Context(), tc.epoch, pods, nil)
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("Synchronize = %v, want %q", err, tc.wantErr)
			}
			if _, ok := p.syncRefusedFor("sb2"); !ok {
				t.Fatal("the record of sb2 is gone")
			}
			var found bool
			for _, st := range p.Status() {
				if st.UID == "pod-uid" {
					found = st.State == StateFaulted && st.Reason == syncRefusedStatus(rec.reason)
				}
			}
			if !found {
				t.Fatalf("Status = %+v, want pod-uid Faulted with %q", p.Status(), syncRefusedStatus(rec.reason))
			}
			if _, _, err := p.CreateContainer(t.Context(), testPod("sb2"), testContainer("app")); err == nil || !strings.Contains(err.Error(), "refused at Synchronize") {
				t.Fatalf("CreateContainer in sb2 = %v, want the record's refusal", err)
			}
		})
	}
}

// FU-N4-1 r10, the last exit: a Synchronize whose walk outlives its work
// deadline (here: a census that returns after it) also leaves the
// recorded sb2's pod Faulted, after its walk classified sb2 Unselected
// and dropped the pod's status.
func TestFUN41R10RecordKeepsPodFaultedPastTheDeadline(t *testing.T) {
	g := &censusHookGate{classifyByID: classifyByID{byID: map[string]sandboxpolicy.PodClassification{"sb2": withExec(sel(true))}}}
	var reports []string
	p := fuN41Plugin(t, g, &reports)
	if err := p.synchronize(t.Context(), 6, []*api.PodSandbox{testPod("sb2")}, nil); err != nil {
		t.Fatal(err)
	}
	rec, _ := p.syncRefusedFor("sb2")
	// sb3 (another pod) is refused with no container: its census runs
	// after the walk, and returns past the deadline.
	g.byID = map[string]sandboxpolicy.PodClassification{"sb2": unselected, "sb3": withExec(sel(true))}
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	g.hook = func() { <-ctx.Done() }
	err := p.synchronize(ctx, 7, []*api.PodSandbox{testPod("sb2"), fuN41Pod("sb3")}, nil)
	if err == nil || !strings.Contains(err.Error(), "deadline") {
		t.Fatalf("Synchronize = %v, want the work deadline", err)
	}
	for _, st := range p.Status() {
		if st.UID == "pod-uid" && st.State == StateFaulted && st.Reason == syncRefusedStatus(rec.reason) {
			return
		}
	}
	t.Fatalf("Status = %+v, want pod-uid Faulted with the record's reason", p.Status())
}
