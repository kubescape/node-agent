// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/dnscache"
)

// pendingQueries returns the queries kept per namespace.
func (f *BypassDNS) pendingQueries() map[uint64]int {
	f.qmu.Lock()
	defer f.qmu.Unlock()
	out := map[uint64]int{}
	for ns, t := range f.queries {
		out[ns] = len(t)
	}
	return out
}

const (
	nsA, nsB uint64 = 4026531001, 4026531002
	bindA    uint32 = 1
	bindB    uint32 = 2
)

var (
	clusterDNS = netip.MustParseAddr("10.96.0.10")
	rogueDNS   = netip.MustParseAddr("10.244.1.66")
)

type dnsEnv struct {
	feed    *BypassDNS
	clock   *time.Time
	mono    *uint64
	changed []uint32
	errs    []error
	maps    *fakeBypassMaps
	writer  *BypassWriter
}

func newDNSEnv(t *testing.T) *dnsEnv {
	t.Helper()
	now := time.Unix(1_000_000, 0)
	mono := uint64(1_000_000_000)
	e := &dnsEnv{clock: &now, mono: &mono, maps: newFakeBypassMaps()}
	cache := dnscache.New(dnscache.Options{Now: func() uint64 { return *e.mono }})
	e.writer = NewBypassWriter(e.maps, cache)
	e.feed = NewBypassDNS(BypassDNSOptions{Cache: cache, Now: func() time.Time { return *e.clock },
		OnChange: func(id uint32) {
			e.changed = append(e.changed, id)
			if err := e.writer.Refresh(id); err != nil {
				t.Error(err)
			}
		},
		Report: func(err error) { e.errs = append(e.errs, err) }})
	pods := []BypassPod{bypassPod(bindA, "*.mongodb.net:27017, db.example.com"), bypassPod(bindB, "*.mongodb.net:27017")}
	e.feed.SetPods([]BypassDNSPod{
		{BindingID: bindA, NetNS: nsA, Servers: []netip.Addr{clusterDNS}, Patterns: pods[0].Spec.Patterns()},
		{BindingID: bindB, NetNS: nsB, Servers: []netip.Addr{clusterDNS}, Patterns: pods[1].Spec.Patterns()},
	})
	if err := e.writer.Apply(pods, nil); err != nil {
		t.Fatal(err)
	}
	return e
}

// exchange is one query the pod sends and the response it receives.
func (e *dnsEnv) exchange(netns uint64, name string, server netip.Addr, addrs ...string) {
	e.query(netns, name, server, 40000, 7)
	e.response(netns, name, server, 40000, 7, true, addrs...)
}

func (e *dnsEnv) query(netns uint64, name string, server netip.Addr, port, id uint16) {
	e.feed.Answer(dnscache.Answer{IsQuery: true, Name: name, NetNS: netns, ID: id, LocalPort: port, Server: server})
}

func (e *dnsEnv) response(netns uint64, name string, server netip.Addr, port, id uint16, inbound bool, addrs ...string) {
	a := dnscache.Answer{Name: name, NetNS: netns, ID: id, LocalPort: port, Server: server, Inbound: inbound, TTL: 30 * time.Second, HasTTL: true}
	for _, s := range addrs {
		a.Addrs = append(a.Addrs, netip.MustParseAddr(s))
	}
	e.feed.Answer(a)
}

func (e *dnsEnv) bypassed(binding uint32, dst string) bool {
	return e.maps.bypassed(binding, dst, *e.mono)
}

func TestBypassDNSFeedsThePodThatAsked(t *testing.T) {
	t.Parallel()
	e := newDNSEnv(t)
	e.exchange(nsA, "Shard0.MongoDB.net.", clusterDNS, "52.1.1.1")
	if !e.bypassed(bindA, "52.1.1.1:27017") {
		t.Error("the pod's own answer did not reach its bypass entries")
	}
	if e.bypassed(bindA, "52.1.1.1:443") {
		t.Error("the wildcard's port was not kept")
	}
	// Pod B asked for the same wildcard but did not resolve the name itself.
	if e.bypassed(bindB, "52.1.1.1:27017") {
		t.Error("pod A's answer reached pod B")
	}
	if !slices.Equal(e.changed, []uint32{bindA}) {
		t.Errorf("changed %v", e.changed)
	}
}

// A wildcard covers names at any depth under its suffix, as Atlas shard hosts are.
func TestBypassDNSWildcardAnyDepth(t *testing.T) {
	t.Parallel()
	e := newDNSEnv(t)
	e.exchange(nsA, "cluster0-shard-00-00.abcde.mongodb.net", clusterDNS, "52.1.1.1")
	e.exchange(nsA, "mongodb.net", clusterDNS, "52.9.9.9")
	if !e.bypassed(bindA, "52.1.1.1:27017") {
		t.Error("an Atlas shard host under the wildcard was not bypassed")
	}
	if e.bypassed(bindA, "52.9.9.9:27017") {
		t.Error("the bare suffix matched its own wildcard")
	}
}

// Negative control for the nameserver check: the same exchange from another server counts for nothing.
func TestBypassDNSOnlyThePodsNameservers(t *testing.T) {
	t.Parallel()
	e := newDNSEnv(t)
	e.exchange(nsA, "db.example.com", rogueDNS, "6.6.6.6")
	if e.bypassed(bindA, "6.6.6.6:443") || len(e.changed) != 0 {
		t.Error("an answer from a server the pod is not configured with was used")
	}
	// A query to the right server answered from another one.
	e.query(nsA, "db.example.com", clusterDNS, 40001, 8)
	e.response(nsA, "db.example.com", rogueDNS, 40001, 8, true, "6.6.6.6")
	if e.bypassed(bindA, "6.6.6.6:443") {
		t.Error("a response from another source paired with a query to the nameserver")
	}
	if got := e.feed.DropCounts()["not-the-pods-nameserver"]; got != 2 {
		t.Errorf("dropped as not the pod's nameserver: %d, want 2", got)
	}
	// The positive control: the pod's own nameserver.
	e.exchange(nsA, "db.example.com", clusterDNS, "192.0.2.1")
	if !e.bypassed(bindA, "192.0.2.1:443") {
		t.Error("the pod's own nameserver's answer was not used")
	}
}

func TestBypassDNSNeedsAPairedQuery(t *testing.T) {
	t.Parallel()
	e := newDNSEnv(t)
	// A response with no query, a wrong transaction id, a wrong port, another name.
	e.response(nsA, "db.example.com", clusterDNS, 40000, 7, true, "6.6.6.6")
	e.query(nsA, "db.example.com", clusterDNS, 40000, 7)
	e.response(nsA, "db.example.com", clusterDNS, 40000, 8, true, "6.6.6.6")
	e.response(nsA, "db.example.com", clusterDNS, 40001, 7, true, "6.6.6.6")
	e.response(nsA, "x.mongodb.net", clusterDNS, 40000, 7, true, "6.6.6.6")
	if e.bypassed(bindA, "6.6.6.6:27017") || e.bypassed(bindA, "6.6.6.6:443") {
		t.Error("an unpaired response was used")
	}
	// A query in pod B's namespace does not pair a response in pod A's.
	e.query(nsB, "a.mongodb.net", clusterDNS, 40002, 9)
	e.response(nsA, "a.mongodb.net", clusterDNS, 40002, 9, true, "6.6.6.6")
	if e.bypassed(bindA, "6.6.6.6:27017") {
		t.Error("pod B's query paired pod A's response")
	}
	// A response is used once, and not after the query's TTL.
	e.query(nsA, "db.example.com", clusterDNS, 40003, 10)
	*e.clock = e.clock.Add(DefaultBypassQueryTTL + time.Second)
	e.response(nsA, "db.example.com", clusterDNS, 40003, 10, true, "6.6.6.6")
	if e.bypassed(bindA, "6.6.6.6:443") {
		t.Error("a response after the query's TTL was used")
	}
	// The real query and answer still works.
	e.exchange(nsA, "db.example.com", clusterDNS, "192.0.2.1")
	if !e.bypassed(bindA, "192.0.2.1:443") {
		t.Error("a paired answer was not used")
	}
}

func TestBypassDNSIgnoresOtherNamesAndNamespaces(t *testing.T) {
	t.Parallel()
	e := newDNSEnv(t)
	e.exchange(nsA, "pypi.org", clusterDNS, "1.1.1.1")
	e.exchange(nsA, "mongodb.net", clusterDNS, "1.1.1.1") // the bare suffix
	e.exchange(nsA, "evilmongodb.net", clusterDNS, "1.1.1.1")
	if len(e.maps.entries) != 0 {
		t.Errorf("entries %v from names no annotation lists", e.maps.entries)
	}
	if n := e.feed.DropCounts()["no-bound-pod"]; n != 0 {
		t.Errorf("names nobody wants were counted (%d)", n)
	}
	// A wanted name from a namespace of no bound pod, or none at all.
	e.exchange(4026539999, "db.example.com", clusterDNS, "1.1.1.1")
	e.exchange(0, "db.example.com", clusterDNS, "1.1.1.1")
	if n := e.feed.DropCounts()["no-bound-pod"]; n != 4 || len(e.maps.entries) != 0 {
		t.Errorf("no-bound-pod drops %d, entries %v", n, e.maps.entries)
	}
}

// A response that leaves the pod carrying its nameserver's address is a forgery: the pod's names go and its answers are ignored.
func TestBypassDNSQuarantinesAForgingPod(t *testing.T) {
	t.Parallel()
	e := newDNSEnv(t)
	e.exchange(nsA, "db.example.com", clusterDNS, "192.0.2.1")
	e.exchange(nsB, "a.mongodb.net", clusterDNS, "52.1.1.1")
	// The forged packet loops back: first seen leaving, then arriving.
	e.query(nsA, "x.mongodb.net", clusterDNS, 40010, 11)
	e.response(nsA, "x.mongodb.net", clusterDNS, 40010, 11, false, "6.6.6.6")
	e.response(nsA, "x.mongodb.net", clusterDNS, 40010, 11, true, "6.6.6.6")
	if e.bypassed(bindA, "6.6.6.6:27017") || e.bypassed(bindA, "192.0.2.1:443") {
		t.Error("the forging pod kept or gained bypass entries")
	}
	if !e.bypassed(bindB, "52.1.1.1:27017") {
		t.Error("another pod lost its entries")
	}
	if e.feed.Forged()[bindA] != 1 || len(e.errs) != 1 || !strings.Contains(e.errs[0].Error(), "left network namespace") {
		t.Errorf("forged %v errs %v", e.feed.Forged(), e.errs)
	}
	// During the quarantine even real answers are ignored; after it they count again.
	e.exchange(nsA, "db.example.com", clusterDNS, "192.0.2.1")
	if e.bypassed(bindA, "192.0.2.1:443") {
		t.Error("an answer was used during the quarantine")
	}
	*e.clock = e.clock.Add(DefaultBypassQuarantine)
	e.feed.Sweep()
	e.exchange(nsA, "db.example.com", clusterDNS, "192.0.2.1")
	if !e.bypassed(bindA, "192.0.2.1:443") {
		t.Error("answers still ignored after the quarantine")
	}
	// A pod that answers DNS itself, from its own address, is not forging.
	e.response(nsA, "db.example.com", netip.MustParseAddr("10.244.1.5"), 53, 12, false, "1.2.3.4")
	if e.feed.Forged()[bindA] != 1 {
		t.Error("an outbound response from the pod's own address was taken for a forgery")
	}
}

// The forged packet may arrive before its outbound copy is seen: the taint still removes what it added.
func TestBypassDNSForgeryCaughtAfterTheFact(t *testing.T) {
	t.Parallel()
	e := newDNSEnv(t)
	e.query(nsA, "x.mongodb.net", clusterDNS, 40010, 11)
	e.response(nsA, "x.mongodb.net", clusterDNS, 40010, 11, true, "6.6.6.6")
	if !e.bypassed(bindA, "6.6.6.6:27017") {
		t.Fatal("setup: the inbound copy was not used")
	}
	e.response(nsA, "x.mongodb.net", clusterDNS, 40010, 11, false, "6.6.6.6")
	if e.bypassed(bindA, "6.6.6.6:27017") {
		t.Error("the forged address stayed after its outbound copy was seen")
	}
}

func TestBypassDNSQueryTableIsBoundedPerNamespace(t *testing.T) {
	t.Parallel()
	e := newDNSEnv(t)
	for i := range 2000 {
		e.query(nsA, "db.example.com", clusterDNS, uint16(1024+i), uint16(i))
	}
	// Queries to a server the pod does not use are not even kept.
	for i := range 100 {
		e.query(nsB, "a.mongodb.net", rogueDNS, uint16(1024+i), uint16(i))
	}
	got := e.feed.pendingQueries()
	if got[nsA] != DefaultBypassQueriesPerNS || got[nsB] != 0 {
		t.Errorf("pending queries %v, want %d in pod A's namespace and none in pod B's", got, DefaultBypassQueriesPerNS)
	}
	// Pod A's flood does not cost pod B its query.
	e.exchange(nsB, "a.mongodb.net", clusterDNS, "52.1.1.1")
	if !e.bypassed(bindB, "52.1.1.1:27017") {
		t.Error("pod B's answer lost to pod A's query flood")
	}
	*e.clock = e.clock.Add(time.Minute)
	e.feed.Sweep()
	if got := e.feed.pendingQueries(); len(got) != 0 {
		t.Errorf("pending queries after the sweep %v", got)
	}
}

func TestBypassDNSExpiry(t *testing.T) {
	t.Parallel()
	e := newDNSEnv(t)
	now := *e.mono
	for _, c := range []struct {
		ttl   time.Duration
		known bool
		want  time.Duration
	}{
		{0, true, DefaultBypassMinTTL},
		{5 * time.Second, true, DefaultBypassMinTTL},
		{10 * time.Minute, true, 10 * time.Minute},
		{24 * time.Hour, true, DefaultBypassMaxTTL},
		{0, false, DefaultBypassFixedTTL},
	} {
		if got := e.feed.expiry(c.ttl, c.known); got != now+uint64(c.want) {
			t.Errorf("expiry(%s, %v) = +%s, want +%s", c.ttl, c.known, time.Duration(got-now), c.want)
		}
	}
	// The address leaves the map's live set at its expiry, and the sweep removes it.
	e.exchange(nsA, "db.example.com", clusterDNS, "192.0.2.1")
	*e.mono += uint64(DefaultBypassMinTTL)
	if e.bypassed(bindA, "192.0.2.1:443") {
		t.Error("an expired address is still bypassed")
	}
	e.feed.Sweep()
	if len(e.maps.entries) != 0 {
		t.Errorf("entries %v after the sweep", e.maps.entries)
	}
}

func TestBypassDNSSetPodsDropsGonePods(t *testing.T) {
	t.Parallel()
	e := newDNSEnv(t)
	e.exchange(nsA, "db.example.com", clusterDNS, "192.0.2.1")
	e.query(nsA, "db.example.com", clusterDNS, 40020, 20)
	e.feed.SetPods([]BypassDNSPod{{BindingID: bindB, NetNS: nsB, Servers: []netip.Addr{clusterDNS}, Patterns: []string{"*.mongodb.net"}}})
	if names := e.feed.Cache().Names(uint64(bindA)); len(names) != 0 {
		t.Errorf("a gone pod's names %v stayed", names)
	}
	if _, ok := e.feed.pendingQueries()[nsA]; ok {
		t.Error("a gone pod's queries stayed")
	}
	// The annotation drops a name: its addresses go.
	e.exchange(nsB, "a.mongodb.net", clusterDNS, "52.1.1.1")
	e.feed.SetPods([]BypassDNSPod{{BindingID: bindB, NetNS: nsB, Servers: []netip.Addr{clusterDNS}}})
	if e.bypassed(bindB, "52.1.1.1:27017") {
		t.Error("an address stayed after its name left the annotation")
	}
	// A pod with no trusted nameserver or no namespace gets no answers.
	e.feed.SetPods([]BypassDNSPod{{BindingID: bindB, NetNS: nsB, Patterns: []string{"*.mongodb.net"}}})
	e.exchange(nsB, "a.mongodb.net", clusterDNS, "52.1.1.1")
	if e.bypassed(bindB, "52.1.1.1:27017") {
		t.Error("a pod with no trusted nameserver took an answer")
	}
}

// A pod resolving random names under its wildcard fills only its own share of the cache and of the map.
func TestBypassDNSWildcardFlood(t *testing.T) {
	t.Parallel()
	e := newDNSEnv(t)
	for i := range 500 {
		e.exchange(nsB, fmt.Sprintf("r%d.mongodb.net", i), clusterDNS, fmt.Sprintf("52.1.%d.%d", i/250, i%250+1))
	}
	if n := len(e.feed.Cache().Names(uint64(bindB))); n != dnscache.DefaultMaxNamesPerScope {
		t.Errorf("pod B holds %d names, want its cap %d", n, dnscache.DefaultMaxNamesPerScope)
	}
	e.exchange(nsA, "db.example.com", clusterDNS, "192.0.2.1")
	if !e.bypassed(bindA, "192.0.2.1:443") {
		t.Error("pod A starved by pod B's flood")
	}
}
