// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/dnscache"
)

// Defaults of the bypass name feed.
const (
	DefaultBypassMinTTL   = time.Minute
	DefaultBypassMaxTTL   = 15 * time.Minute
	DefaultBypassFixedTTL = 5 * time.Minute
	// Queries waiting for their response: how long, and how many per network namespace.
	DefaultBypassQueryTTL     = 10 * time.Second
	DefaultBypassQueriesPerNS = 256
	// DefaultBypassQuarantine is how long a pod's answers are ignored after it was seen forging one.
	DefaultBypassQuarantine = 10 * time.Minute
	bypassSweepEvery        = 10 * time.Second
)

// BypassDNSOptions configure a BypassDNS.
type BypassDNSOptions struct {
	// Cache holds each pod's names (nil: a new one).
	Cache *dnscache.Cache
	// OnChange is called with a binding whose live addresses changed, on the caller's goroutine.
	OnChange func(binding uint32)
	// An answer's addresses expire after its TTL, raised to MinTTL and capped at MaxTTL; FixedTTL when the TTL is unknown (0: defaults).
	MinTTL, MaxTTL, FixedTTL time.Duration
	// QueryTTL and QueriesPerNS bound the queries kept for pairing (0: defaults).
	QueryTTL     time.Duration
	QueriesPerNS int
	// Quarantine is how long a namespace's answers are ignored after a forged one (0: default).
	Quarantine time.Duration
	// Report receives errors that do not stop the feed (nil drops them).
	Report func(error)
	// Now replaces the wall clock (tests).
	Now func() time.Time
}

// BypassDNSPod is what the feed needs of one bound pod.
type BypassDNSPod struct {
	BindingID uint32
	// NetNS is the inode of the pod's network namespace (0: not known; no answer is attributed to it).
	NetNS uint64
	// Servers are the nameservers the pod is configured with; answers from any other source are dropped.
	Servers []netip.Addr
	// Patterns are the names and wildcards of the pod's annotation.
	Patterns []string
}

// bypassNS is one bound network namespace.
type bypassNS struct {
	bindings []uint32
	servers  map[netip.Addr]bool
}

type bypassQueryKey struct {
	port, id uint16
	name     string
	server   netip.Addr
}

// Why an answer was not applied.
const (
	bypassDropNoPod = iota
	bypassDropOutbound
	bypassDropServer
	bypassDropUnpaired
	bypassDropQuarantine
	bypassDropCache
	bypassDropQueryCap
	bypassDropReasons
)

var bypassDropNames = [bypassDropReasons]string{"no-bound-pod", "sent-not-received", "not-the-pods-nameserver", "no-matching-query",
	"quarantined", "cache-cap", "query-table-cap"}

// BypassDNS feeds each bound pod's name cache with the answers to its own queries, from its own nameservers.
type BypassDNS struct {
	opts  BypassDNSOptions
	cache *dnscache.Cache
	// byNS is read on the tracer's hot path without a lock.
	byNS  atomic.Pointer[map[uint64]bypassNS]
	drops [bypassDropReasons]atomic.Uint64

	qmu     sync.Mutex
	queries map[uint64]map[bypassQueryKey]time.Time

	tmu     sync.Mutex
	tainted map[uint64]time.Time
	forged  map[uint32]uint64
}

// NewBypassDNS returns a feed; it calls OnChange whenever a binding's cached addresses change.
func NewBypassDNS(opts BypassDNSOptions) *BypassDNS {
	if opts.Cache == nil {
		opts.Cache = dnscache.New(dnscache.Options{})
	}
	for _, d := range []struct {
		v *time.Duration
		d time.Duration
	}{{&opts.MinTTL, DefaultBypassMinTTL}, {&opts.MaxTTL, DefaultBypassMaxTTL}, {&opts.FixedTTL, DefaultBypassFixedTTL},
		{&opts.QueryTTL, DefaultBypassQueryTTL}, {&opts.Quarantine, DefaultBypassQuarantine}} {
		if *d.v <= 0 {
			*d.v = d.d
		}
	}
	if opts.QueriesPerNS <= 0 {
		opts.QueriesPerNS = DefaultBypassQueriesPerNS
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	f := &BypassDNS{opts: opts, cache: opts.Cache, queries: map[uint64]map[bypassQueryKey]time.Time{}, tainted: map[uint64]time.Time{}, forged: map[uint32]uint64{}}
	f.byNS.Store(&map[uint64]bypassNS{})
	if opts.OnChange != nil {
		f.cache.Subscribe(func(k dnscache.Key) { opts.OnChange(uint32(k.Scope)) })
	}
	return f
}

// Cache returns the feed's name cache.
func (f *BypassDNS) Cache() *dnscache.Cache { return f.cache }

func (f *BypassDNS) report(err error) {
	if err != nil && f.opts.Report != nil {
		f.opts.Report(err)
	}
}

// SetPods replaces the bound pods: their namespaces, nameservers and patterns. A pod no longer listed loses its names.
func (f *BypassDNS) SetPods(pods []BypassDNSPod) {
	byNS := map[uint64]bypassNS{}
	keep := map[uint64]bool{}
	for _, p := range pods {
		keep[uint64(p.BindingID)] = true
		if p.NetNS == 0 || len(p.Servers) == 0 {
			continue
		}
		ns := byNS[p.NetNS]
		if ns.servers == nil {
			ns.servers = map[netip.Addr]bool{}
		}
		ns.bindings = append(ns.bindings, p.BindingID)
		for _, s := range p.Servers {
			ns.servers[s.Unmap()] = true
		}
		byNS[p.NetNS] = ns
	}
	f.byNS.Store(&byNS)
	for _, p := range pods {
		f.cache.SetInterest(uint64(p.BindingID), p.Patterns)
	}
	for _, s := range f.cache.Scopes() {
		if !keep[s] {
			f.cache.SetInterest(s, nil)
		}
	}
	f.qmu.Lock()
	for ns := range f.queries {
		if _, ok := byNS[ns]; !ok {
			delete(f.queries, ns)
		}
	}
	f.qmu.Unlock()
	// Quarantines are kept until Sweep expires them, so a pod that drops out for one pass is not cleared early.
	f.tmu.Lock()
	for id := range f.forged {
		if !keep[uint64(id)] {
			delete(f.forged, id)
		}
	}
	f.tmu.Unlock()
}

func (f *BypassDNS) drop(reason int) { f.drops[reason].Add(1) }

// DropCounts returns the answers dropped since start, by reason.
func (f *BypassDNS) DropCounts() map[string]uint64 {
	out := map[string]uint64{}
	for i := range f.drops {
		out[bypassDropNames[i]] = f.drops[i].Load()
	}
	return out
}

// Forged returns, per binding, the responses seen leaving its pod with its nameserver's source address.
func (f *BypassDNS) Forged() map[uint32]uint64 {
	f.tmu.Lock()
	defer f.tmu.Unlock()
	out := make(map[uint32]uint64, len(f.forged))
	for id, n := range f.forged {
		out[id] = n
	}
	return out
}

// expiry returns the cache-clock expiry of an answer with the given TTL.
func (f *BypassDNS) expiry(ttl time.Duration, known bool) uint64 {
	if !known {
		ttl = f.opts.FixedTTL
	}
	ttl = min(max(ttl, f.opts.MinTTL), max(f.opts.MaxTTL, f.opts.MinTTL))
	return f.cache.Now() + uint64(ttl)
}

// Answer takes one DNS query or response from the tracer, on its goroutine.
func (f *BypassDNS) Answer(a dnscache.Answer) {
	// Most DNS traffic is for names no annotation lists: neither counted nor locked.
	name := dnscache.Normalize(a.Name)
	if !f.cache.WantedAnywhere(name) {
		return
	}
	ns, ok := (*f.byNS.Load())[a.NetNS]
	if a.NetNS == 0 || !ok {
		f.drop(bypassDropNoPod)
		return
	}
	server := a.Server.Unmap()
	if a.IsQuery {
		// A query to another server cannot pair with an answer that counts.
		if !a.Inbound && ns.servers[server] {
			f.rememberQuery(a.NetNS, bypassQueryKey{port: a.LocalPort, id: a.ID, name: name, server: server})
		}
		return
	}
	if !a.Inbound {
		if ns.servers[server] {
			// A response leaving the pod with its nameserver's source address: the pod forges answers.
			f.taint(a.NetNS, ns, server)
		} else {
			f.drop(bypassDropOutbound)
		}
		return
	}
	switch {
	case !ns.servers[server]:
		f.drop(bypassDropServer)
		return
	case f.quarantined(a.NetNS):
		f.drop(bypassDropQuarantine)
		return
	case !f.takeQuery(a.NetNS, bypassQueryKey{port: a.LocalPort, id: a.ID, name: name, server: server}):
		f.drop(bypassDropUnpaired)
		return
	}
	expiry := f.expiry(a.TTL, a.HasTTL)
	for _, id := range ns.bindings {
		if _, err := f.cache.Add(uint64(id), name, a.Addrs, expiry); err != nil {
			f.drop(bypassDropCache)
		}
	}
}

// rememberQuery keeps a query a bound namespace sent to its nameserver, so its response can be paired.
func (f *BypassDNS) rememberQuery(netns uint64, k bypassQueryKey) {
	now := f.opts.Now()
	f.qmu.Lock()
	defer f.qmu.Unlock()
	table := f.queries[netns]
	if table == nil {
		table = map[bypassQueryKey]time.Time{}
		f.queries[netns] = table
	}
	if _, ok := table[k]; !ok && len(table) >= f.opts.QueriesPerNS {
		// The namespace's own table is full (its own flood): its oldest query makes room.
		f.drop(bypassDropQueryCap)
		var oldest bypassQueryKey
		var at time.Time
		for q, t := range table {
			if at.IsZero() || t.Before(at) {
				oldest, at = q, t
			}
		}
		delete(table, oldest)
	}
	table[k] = now
}

// takeQuery removes and reports the live query a response answers.
func (f *BypassDNS) takeQuery(netns uint64, k bypassQueryKey) bool {
	f.qmu.Lock()
	defer f.qmu.Unlock()
	at, ok := f.queries[netns][k]
	if !ok {
		return false
	}
	delete(f.queries[netns], k)
	return f.opts.Now().Sub(at) <= f.opts.QueryTTL
}

func (f *BypassDNS) quarantined(netns uint64) bool {
	f.tmu.Lock()
	defer f.tmu.Unlock()
	return f.opts.Now().Before(f.tainted[netns])
}

// taint ignores a namespace's answers for the quarantine and drops what its pods learned.
func (f *BypassDNS) taint(netns uint64, ns bypassNS, server netip.Addr) {
	now := f.opts.Now()
	f.tmu.Lock()
	first := !now.Before(f.tainted[netns]) // not already quarantined
	f.tainted[netns] = now.Add(f.opts.Quarantine)
	for _, id := range ns.bindings {
		f.forged[id]++
	}
	f.tmu.Unlock()
	for _, id := range ns.bindings {
		f.cache.Clear(uint64(id))
	}
	if first {
		f.report(fmt.Errorf("httpgateway: a DNS response with the source address of nameserver %s left network namespace %d (bindings %v): its pods' bypass names are dropped and their answers ignored for %s",
			server, netns, ns.bindings, f.opts.Quarantine))
	}
}

// Sweep drops expired queries, quarantines and addresses.
func (f *BypassDNS) Sweep() {
	now := f.opts.Now()
	f.qmu.Lock()
	for ns, table := range f.queries {
		for k, at := range table {
			if now.Sub(at) > f.opts.QueryTTL {
				delete(table, k)
			}
		}
		if len(table) == 0 {
			delete(f.queries, ns)
		}
	}
	f.qmu.Unlock()
	f.tmu.Lock()
	for ns, until := range f.tainted {
		if !now.Before(until) {
			delete(f.tainted, ns)
		}
	}
	f.tmu.Unlock()
	f.cache.Expire()
}

// Run sweeps until ctx ends.
func (f *BypassDNS) Run(ctx context.Context) {
	ticker := time.NewTicker(bypassSweepEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			f.Sweep()
		}
	}
}
