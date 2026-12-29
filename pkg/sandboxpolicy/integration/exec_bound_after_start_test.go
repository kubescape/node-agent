package integration

import (
	"context"
	"strings"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// TestExecBoundAfterStartDegraded (SUB-10285, owner decision 3): with the
// start gate off, a policy that is Strict for exec is Degraded
// ExecBoundAfterStart, naming the start gate, and its Ready is unchanged.
// An Audit exec policy, a Strict policy with no Strict exec, an Off policy
// and every report on a node whose gate is on (connected, or configured but
// unavailable) get no such reason.
func TestExecBoundAfterStartDegraded(t *testing.T) {
	report := func() *api.SandboxPolicyNodeStatus {
		return &api.SandboxPolicyNodeStatus{Spec: api.SandboxPolicyNodeStatusSpec{PolicyRef: api.SandboxPolicyReference{Kind: "SandboxPolicy", Name: "p", UID: "p"}},
			Status: &api.NodeStatus{Conditions: []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Ready"}, {Type: "Degraded", Status: metav1.ConditionFalse, Reason: "NotDegraded"}}}}
	}
	ctxOf := func(strict bool, class sandboxpolicy.PolicyGateClass) context.Context {
		return sandboxpolicy.WithPolicyGate(sandboxpolicy.WithPolicyExecStrict(sandboxpolicy.WithPolicyExec(t.Context(), true), strict), class)
	}
	connected := func() (startgate.ConnStatus, bool) { return startgate.ConnStatus{State: startgate.ConnConnected}, true }
	unavailable := func() (startgate.ConnStatus, bool) { return startgate.ConnStatus{State: startgate.ConnUnavailable, LastError: "x"}, true }
	for _, tc := range []struct {
		name string
		w    startGateStatusWriter
		ctx  context.Context
		want bool
	}{
		{"gate off, Strict exec", startGateStatusWriter{gateOff: true}, ctxOf(true, sandboxpolicy.PolicyGateStrict), true},
		{"gate off, caller did not say", startGateStatusWriter{gateOff: true}, t.Context(), true},
		{"gate off, Audit exec", startGateStatusWriter{gateOff: true}, ctxOf(false, sandboxpolicy.PolicyGateAudit), false},
		{"gate off, Strict network, Audit exec", startGateStatusWriter{gateOff: true}, ctxOf(false, sandboxpolicy.PolicyGateStrict), false},
		{"gate off, policy off", startGateStatusWriter{gateOff: true}, ctxOf(true, sandboxpolicy.PolicyGateOff), false},
		{"gate on, connected", startGateStatusWriter{conn: connected}, ctxOf(true, sandboxpolicy.PolicyGateStrict), false},
		{"gate on, unavailable", startGateStatusWriter{conn: unavailable}, ctxOf(true, sandboxpolicy.PolicyGateStrict), false},
	} {
		inner := &captureStatus{}
		tc.w.inner = inner
		if err := tc.w.WriteStatus(tc.ctx, report()); err != nil {
			t.Fatal(err)
		}
		var ready, degraded metav1.Condition
		for _, c := range inner.got[0].Status.Conditions {
			switch c.Type {
			case "Ready":
				ready = c
			case "Degraded":
				degraded = c
			}
		}
		got := strings.Contains(degraded.Reason, ExecBoundAfterStartReason)
		if got != tc.want {
			t.Errorf("%s: Degraded %+v, want ExecBoundAfterStart %v", tc.name, degraded, tc.want)
		}
		if got && (degraded.Status != metav1.ConditionTrue || !strings.Contains(degraded.Message, "sandboxPolicyStartGateEnabled") || ready.Status != metav1.ConditionTrue) {
			t.Errorf("%s: Ready %+v Degraded %+v", tc.name, ready, degraded)
		}
	}
	// The service: off unless the gate is built and configured.
	if w := (&Service{}).startGateWriter(nil); !w.gateOff {
		t.Error("a service without StartGate is not gate off")
	}
	if w := (&Service{options: ServiceOptions{StartGate: true}}).startGateWriter(nil); w.gateOff != !startgate.Buildable() {
		t.Errorf("a service with StartGate: gateOff %v, Buildable %v", w.gateOff, startgate.Buildable())
	}
}
