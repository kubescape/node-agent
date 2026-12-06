package integration

import (
	"context"
	"errors"
	"strings"
	"testing"

	nriapi "github.com/containerd/nri/pkg/api"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	"k8s.io/apimachinery/pkg/types"
)

// c3cUnmarkFailBackend fails every UnmarkPod.
type c3cUnmarkFailBackend struct {
	*nriTestBackend
}

func (b *c3cUnmarkFailBackend) UnmarkPod(context.Context, types.UID, uint64, sandboxpolicy.Seq) error {
	b.record("UnmarkPod")
	return errors.New("privilege: instance not ready")
}

// TestCopilot3cGateStrictHeldUnmarkFailureRefuses (round 3c), through the
// plugin and the real nriGate and pod gate: a pod holding a Strict mark
// from an Audit policy with an enforce override (GateStrict) becomes
// http-only (Selected, not Strict, no section). Its unmark fails, so the
// container is refused: the held mark may still deny. Under an Audit mark
// with no override the same failure admits (D9(a)).
func TestCopilot3cGateStrictHeldUnmarkFailureRefuses(t *testing.T) {
	requireStartGateBuildable(t)
	for _, gateStrict := range []bool{true, false} {
		s, inner := nriTestService(t)
		s.backend = &c3cUnmarkFailBackend{nriTestBackend: inner}
		n := readyNRIGate(t, s, inner)
		sb, err := n.Sandbox(nriTestPod("sb1", 42))
		if err != nil {
			t.Fatal(err)
		}
		c := auditWithEnforceFileRule(sandboxpolicy.Seq{Config: 1, Input: 1})
		if !gateStrict {
			plan := c.Sections[sandboxpolicy.SectionFile].Plan
			plan.GateStrict = nil
			c.Strict = false
			c.Sections = map[string]sandboxpolicy.SectionPlan{sandboxpolicy.SectionFile: {Plan: plan, Digest: planKeyOf(plan), Strict: false}}
		}
		if _, err := n.JoinAndMark(t.Context(), sb, c, soon()); err != nil {
			t.Fatal(err)
		}
		if r := inner.rec("pod-uid"); r == nil || r.strict != gateStrict {
			t.Fatalf("gateStrict=%v: setup mark %+v", gateStrict, r)
		}
		useHTTPOnlyPolicy(t, s, inner.fakeGateBackend)
		s.inputEpoch.Add(100)
		p, err := startgate.NewPlugin(n, startgate.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Configure(t.Context(), "", "containerd", "v2.3.7"); err != nil {
			t.Fatal(err)
		}
		_, _, err = p.CreateContainer(t.Context(), nriTestPod("sb1", 42), &nriapi.Container{Id: "c-app", Name: "app", PodSandboxId: "sb1", Linux: &nriapi.LinuxContainer{CgroupsPath: "kubepods-besteffort-podpod_uid.slice:cri-containerd:c-app"}})
		if inner.count("UnmarkPod") != 1 {
			t.Fatalf("gateStrict=%v: the unmark was not tried: %v", gateStrict, inner.calls)
		}
		if gateStrict && (err == nil || !strings.Contains(err.Error(), "holds a Strict mark")) {
			t.Fatalf("a failed unmark of a GateStrict-held mark admitted the container: %v", err)
		}
		if !gateStrict && err != nil {
			t.Fatalf("a failed unmark of an Audit mark refused the container (D9(a)): %v", err)
		}
	}
}

// TestCopilot3dStrictMarkInForceRefuses (round 3d, rev-a NEW MEDIUM),
// through the plugin and the real nriGate and pod gate: a Strict-marked pod
// gets an Audit plan the backend did not take (refused as stale at the
// same sequence, or not ready), so its Strict record is still in force.
// The pod then becomes http-only and its unmark fails: the container is
// refused. When the backend took the Audit plan, the same failure admits
// (D9(a)).
func TestCopilot3dStrictMarkInForceRefuses(t *testing.T) {
	requireStartGateBuildable(t)
	same := func(seq sandboxpolicy.Seq) sandboxpolicy.Seq { return seq }
	newer := func(seq sandboxpolicy.Seq) sandboxpolicy.Seq {
		return sandboxpolicy.Seq{Config: seq.Config, Input: seq.Input + 1}
	}
	for _, tc := range []struct {
		name    string
		audit   func(sandboxpolicy.Seq) sandboxpolicy.Seq
		markErr error
		refuse  bool
	}{
		{name: "Audit refused as stale at the same sequence", audit: same, refuse: true},
		{name: "Audit mark not ready", audit: newer, markErr: errors.New("privilege: instance not ready"), refuse: true},
		{name: "Audit mark accepted", audit: newer, refuse: false},
	} {
		s, inner := nriTestService(t)
		s.backend = &c3cUnmarkFailBackend{nriTestBackend: inner}
		n, _ := strictThenAudit(t, s, inner, tc.audit, tc.markErr)
		useHTTPOnlyPolicy(t, s, inner.fakeGateBackend)
		s.inputEpoch.Add(100)
		p, err := startgate.NewPlugin(n, startgate.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Configure(t.Context(), "", "containerd", "v2.3.7"); err != nil {
			t.Fatal(err)
		}
		_, _, err = p.CreateContainer(t.Context(), nriTestPod("sb1", 42), &nriapi.Container{Id: "c-app", Name: "app", PodSandboxId: "sb1", Linux: &nriapi.LinuxContainer{CgroupsPath: "kubepods-besteffort-podpod_uid.slice:cri-containerd:c-app"}})
		if inner.count("UnmarkPod") != 1 {
			t.Fatalf("%s: the unmark was not tried: %v", tc.name, inner.calls)
		}
		if tc.refuse && (err == nil || !strings.Contains(err.Error(), "holds a Strict mark")) {
			t.Fatalf("%s: a pod whose Strict mark is in force was admitted: %v", tc.name, err)
		}
		if !tc.refuse && err != nil {
			t.Fatalf("%s: an Audit-held pod was refused (D9(a)): %v", tc.name, err)
		}
	}
}

// TestCopilot7cMissedStrictBindingRefusesAfterJoin (rev-a round 7b
// residual LOW), through the plugin and the real nriGate and pod gate: the
// pod is bound Strict by a refresh before it joins, the next refresh
// misses it (informer miss) while the backend keeps the binding, the pod
// then joins with an Audit mark, its policy becomes http-only and its
// unmark fails: the container is refused (D9(a)).
func TestCopilot7cMissedStrictBindingRefusesAfterJoin(t *testing.T) {
	requireStartGateBuildable(t)
	s, inner, n, strictPlan, audit := c7Setup(t)
	s.backend = &c3cUnmarkFailBackend{nriTestBackend: inner}
	n.gate.backend = s.backend.(gateBackend)
	sb, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	c7cStrictBoundThenMissed(t, s, n, strictPlan, audit, sb)
	if _, err := n.JoinAndMark(t.Context(), sb, audit, soon()); err != nil {
		t.Fatal(err)
	}
	useHTTPOnlyPolicy(t, s, inner.fakeGateBackend)
	s.inputEpoch.Add(100)
	p, err := startgate.NewPlugin(n, startgate.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Configure(t.Context(), "", "containerd", "v2.3.7"); err != nil {
		t.Fatal(err)
	}
	_, _, err = p.CreateContainer(t.Context(), nriTestPod("sb1", 42), &nriapi.Container{Id: "c-app", Name: "app", PodSandboxId: "sb1", Linux: &nriapi.LinuxContainer{CgroupsPath: "kubepods-besteffort-podpod_uid.slice:cri-containerd:c-app"}})
	if inner.count("UnmarkPod") != 1 {
		t.Fatalf("the unmark was not tried: %v", inner.calls)
	}
	if err == nil || !strings.Contains(err.Error(), "holds a Strict mark") {
		t.Fatalf("a pod whose refresh Strict binding is retained was admitted: %v", err)
	}
}
