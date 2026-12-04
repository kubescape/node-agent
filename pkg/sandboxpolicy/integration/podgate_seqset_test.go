package integration

import (
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// Owner batch 16 (Copilot #1165 4799124574): an NRI handler binds the newer
// Strict set at Seq N; the refresh then classifies at the same Seq N from an
// older informer read (another Strict set) and is refused; the next epoch's
// refresh converges.
func TestEqualSeqSetChangeWaitsForTheNextEpoch(t *testing.T) {
	b := newFakeGateBackend()
	s := gateTestService(t, b)
	s.inputEpoch.Store(5)
	if err := s.enableStartGate(t.Context(), startGateSyscalls()); err != nil {
		t.Fatal(err)
	}
	g := s.gate.Load()
	_, configSeq, ok := s.Controller.PodPlansAt(nil)
	if !ok {
		t.Fatal("no snapshot")
	}
	n := sandboxpolicy.Seq{Config: configSeq, Input: 5}
	newer := selected(n, gatePolicy("p7", api.ModeEnforce))
	if _, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), newer, soon()); err != nil {
		t.Fatal(err)
	}
	newerKey := planKeyOf(newer.Sections[sandboxpolicy.SectionPrivilege].Plan)
	var reported []error
	s.options.OnError = func(err error) { reported = append(reported, err) }
	s.bindPods(t.Context()) // the refresh at N: the policy "priv" (the older read)
	g.wait()
	if r := b.rec("pod-uid"); r == nil || r.plan != newerKey || r.seq != n {
		t.Fatalf("an equal-sequence refresh replaced the newer set: %+v", r)
	}
	if len(reported) == 0 {
		t.Fatal("the refused write must be reported (stale), to be retried")
	}
	s.inputEpoch.Add(1) // the hint: the next epoch
	s.bindPods(t.Context())
	g.wait()
	if r := b.rec("pod-uid"); r == nil || r.plan == newerKey || r.seq != (sandboxpolicy.Seq{Config: configSeq, Input: 6}) {
		t.Fatalf("the next epoch's refresh did not converge: %+v", r)
	}
}
