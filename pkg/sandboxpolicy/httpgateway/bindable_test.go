// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"net/netip"
	"reflect"
	"testing"
)

// A policy without an http section binds a prepared pod for observation, with posture allow, once the gateway says
// it accepts such a pod. It never binds a pod on the host network, or against an older gateway.
func TestBindablePods(t *testing.T) {
	kernel := policy("p-kernel", 1)
	kernel.NoHTTP = true
	kernelOff := kernel
	kernelOff.Off = true
	withHTTP := policy("p-http", 2)
	accepts := GateStatus{RootFingerprint: rootA, PolicyWithoutHTTP: true}
	ip := []netip.Addr{netip.MustParseAddr("10.0.0.5")}
	older := GateStatus{RootFingerprint: rootA}
	for _, tc := range []struct {
		name     string
		pod      Pod
		gate     GateStatus
		bound    bool
		reason   string
		policies []PolicyRef
	}{
		{"no http section, the gateway accepts it", Pod{Prepared: rootA, IPs: ip, Policies: []Policy{kernel}}, accepts, true, "", []PolicyRef{kernel.Ref}},
		{"no http section, an older gateway", Pod{Prepared: rootA, IPs: ip, Policies: []Policy{kernel}}, older, false, ReasonNoPolicy, nil},
		{"no http section, no address yet", Pod{Prepared: rootA, Policies: []Policy{kernel}}, accepts, false, ReasonNoPolicy, nil},
		{"both kinds, no address yet: the http policy binds", Pod{Prepared: rootA, Policies: []Policy{withHTTP, kernel}}, accepts, true, "", []PolicyRef{withHTTP.Ref}},
		{"no http section, host network", Pod{Prepared: rootA, IPs: ip, HostNetwork: true, Policies: []Policy{kernel}}, accepts, false, ReasonNoPolicy, nil},
		{"no http section, mode off", Pod{Prepared: rootA, IPs: ip, Policies: []Policy{kernelOff}}, accepts, false, ReasonNoPolicy, nil},
		{"no http section, not prepared", Pod{IPs: ip, Policies: []Policy{kernel}}, accepts, false, ReasonNotPrepared, []PolicyRef{kernel.Ref}},
		{"no http section, before the gateway's first answer", Pod{Prepared: rootA, IPs: ip, Policies: []Policy{kernel}}, GateStatus{}, false, ReasonRootUnknown, []PolicyRef{kernel.Ref}},
		{"both kinds, an older gateway: the http policy binds", Pod{Prepared: rootA, IPs: ip, Policies: []Policy{withHTTP, kernel}}, older, true, "", []PolicyRef{withHTTP.Ref}},
		{"both kinds, the gateway accepts it", Pod{Prepared: rootA, IPs: ip, Policies: []Policy{withHTTP, kernel}}, accepts, true, "", []PolicyRef{withHTTP.Ref, kernel.Ref}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := []Pod{tc.pod}
			before := append([]Policy(nil), tc.pod.Policies...)
			out := BindablePods(in, tc.gate)
			if !reflect.DeepEqual(in[0].Policies, before) {
				t.Errorf("the input pod changed: %+v", in[0].Policies)
			}
			d := Decide(out[0], tc.gate.RootFingerprint, Rotation{}, now)
			if d.Bound != tc.bound || d.Reason != tc.reason || !reflect.DeepEqual(d.Policies, tc.policies) {
				t.Errorf("got %+v, want bound %v, reason %q, policies %v", d, tc.bound, tc.reason, tc.policies)
			}
			if d.Bound && d.Posture != PostureAllow {
				t.Errorf("posture %v, want allow", d.Posture)
			}
		})
	}
}

// The gate keeps the last policyWithoutHTTP the gateway reported, as it keeps its root.
func TestGateReportsPolicyWithoutHTTP(t *testing.T) {
	f := newGateFixture(t)
	h := f.healthy()
	h.PolicyWithoutHTTP = true
	f.step(0, h)
	if !f.gate.Status().PolicyWithoutHTTP {
		t.Fatal("the gateway's answer is not reported")
	}
	f.step(tick, Health{Envoy: true, Processor: true})
	if !f.gate.Status().PolicyWithoutHTTP {
		t.Error("a round with no certificate answer dropped the last value")
	}
	// Back to a full answer first, so that only policyWithoutHTTP changes in the last round.
	h = f.healthy()
	h.PolicyWithoutHTTP = true
	f.step(tick, h)
	changes := 0
	f.gate.OnChange = func() { changes++ }
	f.step(tick, f.healthy())
	if f.gate.Status().PolicyWithoutHTTP {
		t.Error("an older gateway's answer kept the value")
	}
	if changes != 1 {
		t.Errorf("OnChange called %d times when only policyWithoutHTTP changed, want 1: a rollback must reconcile at once", changes)
	}
}

// The lookup socket knows a newly bound cgroup's owner before its row goes live: the gateway may look a redirected
// connection up at once, and an unknown cgroup gives a record with lookup_error and no pod name.
func TestReconcilerPublishesTheOwnerBeforeTheRow(t *testing.T) {
	m := newFakeMaps()
	r := NewReconciler(m)
	if _, err := r.Apply([]Pod{pod("a", rootA, 100, policy("p", 1))}, rootA, Rotation{}, now); err != nil {
		t.Fatal(err)
	}
	missing := map[uint64]bool{}
	m.failWhen = func(cgroup uint64, _ Binding) bool {
		if _, ok := r.Owner(cgroup); !ok {
			missing[cgroup] = true
		}
		return false
	}
	states, err := r.Apply([]Pod{pod("a", rootA, 100, policy("p", 1)), pod("b", rootA, 200, policy("p", 1))}, rootA, Rotation{}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(states) != 2 || !states[1].Decision.Bound {
		t.Fatalf("states %+v", states)
	}
	if len(missing) != 0 {
		t.Errorf("rows written before the lookup knew their owner: %v", missing)
	}
	for _, c := range []uint64{200, 201, 202} {
		if w, ok := r.Owner(c); !ok || w.Pod != "pod-b" {
			t.Errorf("owner of %d after Apply: %+v %v", c, w, ok)
		}
	}
}
