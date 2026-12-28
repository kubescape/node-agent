// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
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
	older := GateStatus{RootFingerprint: rootA}
	for _, tc := range []struct {
		name     string
		pod      Pod
		gate     GateStatus
		bound    bool
		reason   string
		policies []PolicyRef
	}{
		{"no http section, the gateway accepts it", Pod{Prepared: rootA, Policies: []Policy{kernel}}, accepts, true, "", []PolicyRef{kernel.Ref}},
		{"no http section, an older gateway", Pod{Prepared: rootA, Policies: []Policy{kernel}}, older, false, ReasonNoPolicy, nil},
		{"no http section, host network", Pod{Prepared: rootA, HostNetwork: true, Policies: []Policy{kernel}}, accepts, false, ReasonNoPolicy, nil},
		{"no http section, mode off", Pod{Prepared: rootA, Policies: []Policy{kernelOff}}, accepts, false, ReasonNoPolicy, nil},
		{"no http section, not prepared", Pod{Policies: []Policy{kernel}}, accepts, false, ReasonNotPrepared, []PolicyRef{kernel.Ref}},
		{"no http section, before the gateway's first answer", Pod{Prepared: rootA, Policies: []Policy{kernel}}, GateStatus{}, false, ReasonRootUnknown, []PolicyRef{kernel.Ref}},
		{"both kinds, an older gateway: the http policy binds", Pod{Prepared: rootA, Policies: []Policy{withHTTP, kernel}}, older, true, "", []PolicyRef{withHTTP.Ref}},
		{"both kinds, the gateway accepts it", Pod{Prepared: rootA, Policies: []Policy{withHTTP, kernel}}, accepts, true, "", []PolicyRef{withHTTP.Ref, kernel.Ref}},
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
	f.step(tick, f.healthy())
	if f.gate.Status().PolicyWithoutHTTP {
		t.Error("an older gateway's answer kept the value")
	}
}
