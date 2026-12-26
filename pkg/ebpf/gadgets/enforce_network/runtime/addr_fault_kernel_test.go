//go:build linux && network_kernel

// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/ebpf/gadgets/common/enforcement"
	netpolicy "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_network/policy"
)

// TestAddressReadFaultIsNotAllowed makes every read of a bind, connect or
// send address fail, under allow defaults: the address is not decided, so a
// Strict slot denies and counts a fault, and an Audit slot allows and counts
// an unevaluated judgement. Both report a fault verdict. Neither takes the
// allow default.
func TestAddressReadFaultIsNotAllowed(t *testing.T) {
	f := newKernelFixture(t)
	open := func(mode string) netpolicy.Document {
		return netpolicy.Document{Version: 1, Policy: netpolicy.Policy{Mode: mode,
			Egress: netpolicy.Section{Default: "allow"},
			Listen: netpolicy.Section{Default: "allow", Rules: []netpolicy.Rule{
				{Name: "no-test-net", Action: "deny", CIDRs: []string{"192.0.2.0/24"}}}}}}
	}
	compiled, err := netpolicy.CompileSlots([][]netpolicy.Document{{open("enforce")}, {open("audit")}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.startWith(t, compiled, map[string]string{"net-fail-addr-reads": "1"}); err != nil {
		t.Fatal(err)
	}
	checkLoaded(t)
	defer f.checkHooks(t)
	defer f.bindings.Unbind(f.container)
	faultEvents := func() int {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.hooks[netHookFault]
	}
	probes := []probeCase{
		{"udp4-bind", "0.0.0.0", 5353},
		{"tcp4-bind", "0.0.0.0", 18080},
		{"udp4-sendto", "127.0.0.1", 9},
		{"tcp4", "127.0.0.1", 9},
	}
	for _, c := range []struct {
		slot   uint32
		strict bool
	}{{0, true}, {1, false}} {
		if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: c.slot}); err != nil {
			t.Fatal(err)
		}
		for _, p := range probes {
			before, err := f.bindings.Counters(c.slot)
			if err != nil {
				t.Fatal(err)
			}
			events := faultEvents()
			got := f.call(t, f.id, p.kind, p.host, p.port)
			after, err := f.bindings.Counters(c.slot)
			if err != nil {
				t.Fatal(err)
			}
			if c.strict {
				if got != "EPERM" || after.Faults <= before.Faults {
					t.Errorf("Strict %s %s:%d with an unreadable address = %s, faults %d -> %d; want EPERM and a fault",
						p.kind, p.host, p.port, got, before.Faults, after.Faults)
				}
			} else if got == "EPERM" || after.Faults != before.Faults || after.Unevaluated <= before.Unevaluated {
				t.Errorf("Audit %s %s:%d with an unreadable address = %s, counters %+v -> %+v; want allowed and unevaluated",
					p.kind, p.host, p.port, got, before, after)
			}
			deadline := time.Now().Add(2 * time.Second)
			for faultEvents() <= events && time.Now().Before(deadline) {
				time.Sleep(50 * time.Millisecond)
			}
			if faultEvents() <= events {
				t.Errorf("slot %d %s: no fault verdict", c.slot, p.kind)
			}
		}
	}
}
