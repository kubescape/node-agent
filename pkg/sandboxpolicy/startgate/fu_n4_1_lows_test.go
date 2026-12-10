package startgate

import (
	"strings"
	"testing"

	"github.com/containerd/nri/pkg/api"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// FU-N4-1 follow-up (r10 LOW 1): outside Synchronize, a handler of a
// sibling sandbox of the same pod (a create in it while the pod is
// Unselected, its RunPodSandbox, or its removal) drops or rewrites the
// pod's status while sb2's record still refuses every create in sb2.
// Status() lists the pod Faulted with the record's reason as long as the
// record exists.
func TestFUN41LowsRecordFaultedAfterASiblingHandler(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(t *testing.T, p *Plugin)
	}{
		{name: "a create in the sibling, Unselected", run: func(t *testing.T, p *Plugin) {
			if _, _, err := p.CreateContainer(t.Context(), testPod("sb1"), testContainer("side")); err != nil {
				t.Fatalf("CreateContainer in sb1 = %v", err)
			}
		}},
		{name: "the sibling's RunPodSandbox, Unselected", run: func(t *testing.T, p *Plugin) {
			if err := p.RunPodSandbox(t.Context(), testPod("sb3")); err != nil {
				t.Fatalf("RunPodSandbox sb3 = %v", err)
			}
		}},
		{name: "the sibling's removal", run: func(t *testing.T, p *Plugin) {
			if err := p.removePodSandbox(t.Context(), testPod("sb1")); err != nil {
				t.Fatalf("RemovePodSandbox sb1 = %v", err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &classifyByID{byID: map[string]sandboxpolicy.PodClassification{"sb1": unselected, "sb2": withExec(sel(true)), "sb3": unselected}}
			var reports []string
			p := fuN41Plugin(t, g, &reports)
			sib := testPod("sb1")
			sib.Pid = 101
			if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{sib, testPod("sb2")}, []*api.Container{containerIn("sb1", "app")}); err != nil {
				t.Fatal(err)
			}
			rec, ok := p.syncRefusedFor("sb2")
			if !ok {
				t.Fatal("sb2 was not recorded")
			}
			// The pod's status entry as an earlier walk or handler may
			// have left it: not Faulted.
			p.setStatus(testPod("sb1"), unselected, StateNotStartGated, "an earlier decision")
			tc.run(t, p)
			st := p.Status()
			if len(st) != 1 || st[0].UID != "pod-uid" || st[0].State != StateFaulted || st[0].Reason != syncRefusedStatus(rec.reason) {
				t.Fatalf("Status = %+v, want pod-uid Faulted with the record's reason", st)
			}
		})
	}
}

// FU-N4-1 follow-up: the Faulted listing lasts as long as the record. Once
// RemovePodSandbox drops sb2's record, Status() no longer lists the pod
// with the record's reason.
func TestFUN41LowsFaultedListingEndsWithTheRecord(t *testing.T) {
	g := &classifyByID{byID: map[string]sandboxpolicy.PodClassification{"sb2": withExec(sel(true))}}
	var reports []string
	p := fuN41Plugin(t, g, &reports)
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{testPod("sb2")}, nil); err != nil {
		t.Fatal(err)
	}
	if st := p.Status(); len(st) != 1 || st[0].State != StateFaulted {
		t.Fatalf("Status = %+v, want the recorded pod Faulted", st)
	}
	if err := p.removePodSandbox(t.Context(), testPod("sb2")); err != nil {
		t.Fatal(err)
	}
	for _, st := range p.Status() {
		if strings.Contains(st.Reason, "refused at Synchronize") {
			t.Fatalf("Status = %+v after the record was dropped", p.Status())
		}
	}
}
