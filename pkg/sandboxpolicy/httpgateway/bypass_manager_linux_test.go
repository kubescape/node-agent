// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/dnscache"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// newBypassManager is a Manager with only its bypass parts, over a fake map.
func newBypassManager(api func(context.Context) ([]netip.AddrPort, error)) (*Manager, *fakeBypassMaps, *[]error) {
	var reported []error
	m := &Manager{annotations: map[string]parsedBypass{}, opts: ManagerOptions{KubernetesAPI: api}}
	maps := newFakeBypassMaps()
	m.names = NewBypassDNS(BypassDNSOptions{OnChange: func(id uint32) {
		if err := m.bypass.Refresh(id); err != nil {
			reported = append(reported, err)
		}
	}})
	m.bypass = NewBypassWriter(maps, m.names.Cache())
	return m, maps, &reported
}

func boundState(id uint32, uid string, mutate func(*Pod)) PodState {
	p := Pod{UID: uid, Namespace: "ns", Name: "pod-" + uid, NetNSID: 4026532000 + uint64(id), DNSServers: []netip.Addr{clusterDNS}}
	if mutate != nil {
		mutate(&p)
	}
	return PodState{Pod: p, BindingID: id, Decision: Decision{Bound: true}}
}

func TestManagerApplyBypass(t *testing.T) {
	ctx := context.Background()
	apiCalls := 0
	m, maps, _ := newBypassManager(func(context.Context) ([]netip.AddrPort, error) {
		apiCalls++
		return testKubeAPI, nil
	})
	agent := boundState(1, "a", func(p *Pod) { p.Bypass = "db.example.com, 10.0.0.0/8:5432, *.com" })
	unbound := boundState(3, "c", func(p *Pod) { p.Bypass = "198.51.100.1" })
	unbound.Decision.Bound = false
	err := m.applyBypass(ctx, []PodState{agent, unbound})
	if err == nil || !strings.Contains(err.Error(), "pod ns/pod-a") || !strings.Contains(err.Error(), `"*.com"`) {
		t.Errorf("err %v, want the bad entry reported with its pod", err)
	}
	if apiCalls != 0 {
		t.Error("the API server's addresses were read with no kubernetes-api entry")
	}
	if !maps.bypassed(1, "10.1.1.1:5432", 0) || maps.bypassed(3, "198.51.100.1:1", 0) {
		t.Error("the bound pod's entry is missing, or an unbound pod got one")
	}
	// The same annotation again: its errors are not reported again.
	if err := m.applyBypass(ctx, []PodState{agent}); err != nil {
		t.Errorf("unchanged annotation reported again: %v", err)
	}
	// The pod's own answer from its nameserver resolves its name, through the hook path.
	m.names.Answer(dnscache.Answer{IsQuery: true, Name: "db.example.com", NetNS: agent.Pod.NetNSID, ID: 1, LocalPort: 5000, Server: clusterDNS})
	m.names.Answer(dnscache.Answer{Name: "db.example.com", NetNS: agent.Pod.NetNSID, ID: 1, LocalPort: 5000, Server: clusterDNS, Inbound: true,
		Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}, TTL: 60e9, HasTTL: true})
	if !maps.bypassed(1, "192.0.2.1:443", m.names.Cache().Now()) {
		t.Error("the pod's answer did not reach the map")
	}
	c := m.BypassCounts()["a"]
	if c.Entries != 2 || c.Invalid != 1 || c.Names != 1 || c.NamesResolved != 1 || c.Destinations != 2 {
		t.Errorf("counts %+v", c)
	}
	// kubernetes-api added: the addresses are read; then the read fails and the last ones stay.
	agent.Pod.Bypass = "kubernetes-api"
	_ = m.applyBypass(ctx, []PodState{agent})
	if apiCalls != 1 || !maps.bypassed(1, "10.96.0.1:443", 0) || maps.bypassed(1, "10.1.1.1:5432", 0) {
		t.Error("the keyword did not follow the annotation change")
	}
	m.opts.KubernetesAPI = func(context.Context) ([]netip.AddrPort, error) { return nil, errors.New("down") }
	if err := m.applyBypass(ctx, []PodState{agent}); err == nil || !maps.bypassed(1, "10.96.0.1:443", 0) {
		t.Errorf("a failed read: %v; the last addresses must stay", err)
	}
	plain := boundState(2, "b", nil)
	agent.Decision.Policies, plain.Decision.Policies = []PolicyRef{{UID: "p"}}, []PolicyRef{{UID: "p"}}
	_ = m.applyBypass(ctx, []PodState{agent, plain})
	if list, dropped := PolicyBypass("p", []PodState{agent, plain}, m.BypassCounts()); len(list) != 1 || list[0].Pod != "pod-a" || list[0].Entries != 1 || list[0].Destinations != int64(len(testKubeAPI)) || dropped != 0 {
		t.Errorf("status list %+v dropped %d, want only the annotated pod", list, dropped)
	}
	// The pod goes: its entries, parsed annotation and status entry go.
	_ = m.applyBypass(ctx, []PodState{plain})
	if list, _ := PolicyBypass("p", []PodState{agent, plain}, m.BypassCounts()); list != nil {
		t.Errorf("status list %+v after the pod went", list)
	}
	_ = m.applyBypass(ctx, nil)
	if len(maps.entries) != 0 || len(m.annotations) != 0 {
		t.Errorf("entries %v annotations %v after the pod went", maps.entries, m.annotations)
	}
}

func TestBypassNamesOff(t *testing.T) {
	base := Pod{NetNSID: 1, DNSServers: []netip.Addr{clusterDNS}}
	if off := bypassNamesOff(base); off != "" {
		t.Errorf("a plain pod: %q", off)
	}
	for name, mutate := range map[string]func(*Pod){
		"host network":   func(p *Pod) { p.HostNetwork = true },
		"can forge":      func(p *Pod) { p.ForgeDNS = "container may send raw packets (NET_RAW not dropped)" },
		"no namespace":   func(p *Pod) { p.NetNSID = 0 },
		"no nameservers": func(p *Pod) { p.DNSServers = nil },
	} {
		p := base
		mutate(&p)
		if bypassNamesOff(p) == "" {
			t.Errorf("%s: names are on", name)
		}
	}
	// A pod with names off keeps its address entries but takes no answer.
	m, maps, _ := newBypassManager(nil)
	st := boundState(1, "a", func(p *Pod) { p.Bypass = "db.example.com, 10.0.0.1"; p.ForgeDNS = "raw" })
	_ = m.applyBypass(context.Background(), []PodState{st})
	m.names.Answer(dnscache.Answer{IsQuery: true, Name: "db.example.com", NetNS: st.Pod.NetNSID, ID: 1, LocalPort: 5000, Server: clusterDNS})
	m.names.Answer(dnscache.Answer{Name: "db.example.com", NetNS: st.Pod.NetNSID, ID: 1, LocalPort: 5000, Server: clusterDNS, Inbound: true,
		Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}})
	if maps.bypassed(1, "192.0.2.1:443", 0) || !maps.bypassed(1, "10.0.0.1:1", 0) {
		t.Error("a pod that can forge answers had its name resolved, or lost its address entry")
	}
	if c := m.BypassCounts()["a"]; c.NamesOff != "raw" {
		t.Errorf("counts %+v", c)
	}
}

// Manager.PolicyStatus carries the policy's bypass list; dropped pods leave truncated alone.
func TestManagerPolicyStatusBypass(t *testing.T) {
	m, _, _ := newBypassManager(nil)
	m.rec, m.gate = NewReconciler(nil), NewHealthGate(GateConfig{}, nil, nil, nil, nil)
	var states []PodState
	for i := range api.MaxStatusBypassPods + 2 {
		st := boundState(uint32(i+1), fmt.Sprintf("u%03d", i), func(p *Pod) { p.Bypass = "10.0.0.1" })
		st.Decision.Policies = []PolicyRef{{UID: "p"}}
		states = append(states, st)
	}
	plain := boundState(1000, "plain", nil)
	plain.Decision.Policies = []PolicyRef{{UID: "p"}}
	apply := func(states []PodState) {
		t.Helper()
		if err := m.applyBypass(context.Background(), states); err != nil {
			t.Fatal(err)
		}
		m.rec.states = states
	}
	apply([]PodState{states[0], plain})
	st, truncated := m.PolicyStatus("p")
	if len(st.Bypass) != 1 || st.Bypass[0].Pod != "pod-u000" || st.Bypass[0].Destinations != 1 || st.BypassDropped != 0 || truncated || st.BoundPods != 2 {
		t.Errorf("status %+v truncated %v", st, truncated)
	}
	if st, _ := m.PolicyStatus("other"); st.Bypass != nil {
		t.Errorf("another policy got %+v", st.Bypass)
	}
	apply(states)
	if st, truncated := m.PolicyStatus("p"); len(st.Bypass) != api.MaxStatusBypassPods || st.BypassDropped != 2 || truncated {
		t.Errorf("%d pods, dropped %d, truncated %v", len(st.Bypass), st.BypassDropped, truncated)
	}
	apply([]PodState{plain})
	if st, truncated := m.PolicyStatus("p"); st.Bypass != nil || st.BypassDropped != 0 || truncated {
		t.Errorf("after the pods went: %+v truncated %v", st, truncated)
	}
}
