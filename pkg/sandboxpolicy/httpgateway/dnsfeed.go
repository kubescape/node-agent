// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/dnscache"
)

// Defaults of the DNS feed.
const (
	DefaultDNSMinTTL       = 30 * time.Second
	DefaultDNSFixedTTL     = 5 * time.Minute
	DefaultDNSResolveEvery = time.Minute
	feedSweepEvery         = 10 * time.Second
	feedResolveTimeout     = 2 * time.Second
	feedInterestOwner      = "http"
)

// FeedMaps is what the DNS feed needs from the pinned maps. *Redirect implements it.
type FeedMaps interface {
	SetAIDst(binding uint32, addr netip.Addr, expiry uint64) error
	DeleteAIDst(binding uint32, addr netip.Addr) error
	AIDsts() (map[AIDst]uint64, error)
	Conns() (map[ConnKey]Conn, error)
}

// Sighting is the body of the node controller's POST /v1/sightings.
type Sighting struct {
	Name       string   `json:"name"`
	Addresses  []string `json:"addresses"`
	BindingIDs []uint32 `json:"bindingIds"`
}

// FeedOptions configure a Feed.
type FeedOptions struct {
	Maps FeedMaps
	// Cache is the node's name cache (nil: a new one).
	Cache *dnscache.Cache
	// Post sends a sighting to the node controller (nil: none are sent).
	Post func(context.Context, Sighting) error
	// Resolve looks a host up for pre-resolution (nil: the system resolver).
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// MinTTL floors every expiry, FixedTTL is the expiry without a TTL, ResolveEvery re-resolves exact hosts (0: defaults).
	MinTTL, FixedTTL, ResolveEvery time.Duration
	// Static are the reconciler's addresses with no expiry; the feed never writes or removes them.
	Static []netip.Addr
	// Report receives errors that do not stop the feed (nil drops them).
	Report func(error)
}

// hostLists are the decrypt lists of the policies that cover one binding.
type hostLists struct {
	exact        map[string]bool
	patterns     []string
	passExact    map[string]bool
	passPatterns []string
}

// listsOf merges the decrypt lists of a pod's active policies; a pattern failing the width rule is dropped.
func listsOf(pod Pod) hostLists {
	l := hostLists{exact: map[string]bool{}, passExact: map[string]bool{}}
	for _, p := range pod.Policies {
		if p.Off {
			continue
		}
		for _, h := range p.ExactHosts {
			if h = dnscache.Normalize(h); h != "" && !strings.Contains(h, "*") {
				l.exact[h] = true
			}
		}
		for _, raw := range p.HostPatterns {
			if CheckWidth(raw) == nil && !slices.Contains(l.patterns, raw) {
				l.patterns = append(l.patterns, raw)
			}
		}
		for _, raw := range p.Passthrough {
			if strings.Contains(raw, "*") {
				l.passPatterns = append(l.passPatterns, raw)
			} else if h := dnscache.Normalize(raw); h != "" {
				l.passExact[h] = true
			}
		}
	}
	slices.Sort(l.patterns)
	return l
}

// covers reports whether the lists decrypt name, and whether a pattern does.
func (l hostLists) covers(name string) (covered, byPattern bool) {
	if l.passExact[name] || slices.ContainsFunc(l.passPatterns, func(p string) bool { return dnscache.Match(p, name) }) {
		return false, false
	}
	byPattern = slices.ContainsFunc(l.patterns, func(p string) bool { return dnscache.Match(p, name) })
	return byPattern || l.exact[name], byPattern
}

func (l hostLists) equal(o hostLists) bool {
	return mapsEqual(l.exact, o.exact) && slices.Equal(l.patterns, o.patterns) && mapsEqual(l.passExact, o.passExact) && slices.Equal(l.passPatterns, o.passPatterns)
}

func mapsEqual(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

// Feed fills each binding's AI set from DNS answers and pre-resolved exact hosts, and reports pattern names.
type Feed struct {
	opts   FeedOptions
	cache  *dnscache.Cache
	wake   chan struct{}
	static map[netip.Addr]bool

	mu       sync.Mutex
	closed   bool // Stop ran: the maps may be gone
	ready    bool // SetBindings ran once; the sweep may remove entries
	bindings map[uint32]hostLists
	// newExact are exact hosts of pods not bound yet, kept in the cache's interest for ResolveNew.
	newExact map[string]bool
	// written is the expiry this process wrote for each entry.
	written map[AIDst]uint64
	// posted is the bindings a name was last sighted with; pending names wait for a post.
	posted  map[string]string
	pending map[string]bool
	// tried is when each exact host was last resolved.
	tried map[string]time.Time
}

// NewFeed returns a feed over maps.
func NewFeed(opts FeedOptions) *Feed {
	if opts.Cache == nil {
		opts.Cache = dnscache.New(dnscache.Options{})
	}
	if opts.MinTTL <= 0 {
		opts.MinTTL = DefaultDNSMinTTL
	}
	if opts.FixedTTL <= 0 {
		opts.FixedTTL = DefaultDNSFixedTTL
	}
	if opts.ResolveEvery <= 0 {
		opts.ResolveEvery = DefaultDNSResolveEvery
	}
	if opts.Resolve == nil {
		opts.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	static := map[netip.Addr]bool{}
	for _, a := range opts.Static {
		static[a.Unmap()] = true
	}
	return &Feed{opts: opts, cache: opts.Cache, wake: make(chan struct{}, 1), static: static, bindings: map[uint32]hostLists{},
		newExact: map[string]bool{}, written: map[AIDst]uint64{}, posted: map[string]string{}, pending: map[string]bool{}, tried: map[string]time.Time{}}
}

func (f *Feed) report(err error) {
	if err != nil && f.opts.Report != nil {
		f.opts.Report(err)
	}
}

// expiry returns the expiry of an address with the given TTL.
func (f *Feed) expiry(ttl time.Duration, known bool) uint64 {
	if !known {
		ttl = f.opts.FixedTTL
	}
	// Capped too: an address can move to another owner long before a day-long TTL ends.
	ttl = min(ttl, max(f.opts.FixedTTL, f.opts.MinTTL))
	return f.cache.Now() + uint64(max(ttl, f.opts.MinTTL))
}

// Answer takes one DNS answer from the tracer. It runs on the tracer's goroutine.
func (f *Feed) Answer(a dnscache.Answer) {
	f.report(f.add(a.Name, a.Addrs, f.expiry(a.TTL, a.HasTTL), true))
}

// add records a name's addresses and writes them to every binding that covers it.
func (f *Feed) add(name string, addrs []netip.Addr, expiry uint64, sighted bool) error {
	name = dnscache.Normalize(name)
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.cache.Entries(name)) == 0 {
		// Live again after expiring, maybe before a sweep saw it: a change for the node controller.
		delete(f.posted, name)
	}
	f.cache.Add(name, addrs, expiry)
	// Only what the cache took: the sweep removes entries it does not hold.
	live := f.cache.Entries(name)
	var errs []error
	for id, l := range f.bindings {
		if covered, _ := l.covers(name); covered {
			for _, a := range addrs {
				if exp, ok := live[a.Unmap()]; ok {
					errs = append(errs, f.writeLocked(id, a, exp))
				}
			}
		}
	}
	if sighted {
		f.checkSightingLocked(name)
	}
	return errors.Join(errs...)
}

// writeLocked writes one entry unless an equal or later expiry is already there.
func (f *Feed) writeLocked(binding uint32, addr netip.Addr, expiry uint64) error {
	k := AIDst{Binding: binding, Addr: addr.Unmap()}
	if f.closed || f.static[k.Addr] || f.written[k] >= expiry {
		return nil
	}
	if err := f.opts.Maps.SetAIDst(binding, k.Addr, expiry); err != nil {
		return fmt.Errorf("httpgateway: dns feed: add %s to the AI set of binding %d: %w", k.Addr, binding, err)
	}
	f.written[k] = expiry
	return nil
}

// patternBindingsLocked returns the bindings whose own patterns cover name, sorted.
func (f *Feed) patternBindingsLocked(name string) []uint32 {
	var out []uint32
	for id, l := range f.bindings {
		if _, byPattern := l.covers(name); byPattern {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// checkSightingLocked queues a sighting when a live name's pattern bindings differ from the last post.
func (f *Feed) checkSightingLocked(name string) {
	ids := f.patternBindingsLocked(name)
	if len(ids) == 0 || len(f.cache.Entries(name)) == 0 {
		return
	}
	if f.posted[name] == fmt.Sprint(ids) {
		return
	}
	f.pending[name] = true
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

// Prime writes the cached addresses a pod's lists cover; the reconciler calls it before the binding entries.
func (f *Feed) Prime(binding uint32, pod Pod) error {
	l := listsOf(pod)
	f.mu.Lock()
	defer f.mu.Unlock()
	if old, ok := f.bindings[binding]; !ok || !old.equal(l) {
		f.bindings[binding] = l
		f.setInterestLocked()
	}
	var errs []error
	for _, name := range f.cache.Names() {
		if covered, _ := l.covers(name); !covered {
			continue
		}
		for a, exp := range f.cache.Entries(name) {
			errs = append(errs, f.writeLocked(binding, a, exp))
		}
	}
	return errors.Join(errs...)
}

// SetBindings takes the bound pods after a reconcile.
func (f *Feed) SetBindings(states []PodState) {
	bindings := map[uint32]hostLists{}
	for _, st := range states {
		if st.Decision.Bound && st.BindingID != 0 {
			bindings[st.BindingID] = listsOf(st.Pod)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for k := range f.written {
		if _, ok := bindings[k.Binding]; !ok {
			delete(f.written, k)
		}
	}
	f.bindings, f.ready = bindings, true
	f.setInterestLocked()
	names := f.cache.Names()
	for name := range f.posted {
		if !slices.Contains(names, name) {
			delete(f.posted, name)
		}
	}
	for _, name := range names {
		f.checkSightingLocked(name)
	}
}

func (f *Feed) setInterestLocked() {
	var globs []string
	for h := range f.newExact {
		globs = append(globs, h)
	}
	for _, l := range f.bindings {
		for h := range l.exact {
			globs = append(globs, h)
		}
		globs = append(globs, l.patterns...)
	}
	f.cache.SetInterest(feedInterestOwner, globs)
}

// exactHostsLocked returns every exact host the bindings list, sorted.
func (f *Feed) exactHostsLocked() []string {
	set := map[string]bool{}
	for _, l := range f.bindings {
		for h := range l.exact {
			set[h] = true
		}
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	slices.Sort(out)
	return out
}

// ResolveNew resolves, within two seconds, the exact hosts never tried, so they are cached before their pods bind.
func (f *Feed) ResolveNew(ctx context.Context, pods []Pod) error {
	var hosts []string
	f.mu.Lock()
	// Every candidate pod's exact hosts stay wanted, also while a pod waits to be bound.
	clear(f.newExact)
	for _, pod := range pods {
		for h := range listsOf(pod).exact {
			f.newExact[h] = true
			if _, ok := f.tried[h]; !ok && !slices.Contains(hosts, h) {
				hosts = append(hosts, h)
			}
		}
	}
	f.setInterestLocked()
	f.mu.Unlock()
	return f.resolve(ctx, hosts)
}

// resolve looks the hosts up in parallel and adds what it finds.
func (f *Feed) resolve(ctx context.Context, hosts []string) error {
	if len(hosts) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, feedResolveTimeout)
	defer cancel()
	errs := make([]error, len(hosts))
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			addrs, err := f.opts.Resolve(ctx, h)
			f.mu.Lock()
			f.tried[h] = time.Now()
			f.mu.Unlock()
			if err != nil {
				errs[i] = fmt.Errorf("httpgateway: dns feed: resolve %s: %w", h, err)
				return
			}
			errs[i] = f.add(h, addrs, f.expiry(0, false), false)
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

// Sweep removes expired entries and ones written for names no longer covered, keeping any with a live connection.
func (f *Feed) Sweep() error {
	gone := f.cache.Expire()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	for _, name := range gone {
		delete(f.posted, name)
		delete(f.pending, name)
	}
	if !f.ready {
		return nil
	}
	ai, err := f.opts.Maps.AIDsts()
	if err != nil {
		return fmt.Errorf("httpgateway: dns feed: read ai_dsts: %w", err)
	}
	conns, err := f.opts.Maps.Conns()
	if err != nil {
		return fmt.Errorf("httpgateway: dns feed: read conns: %w", err)
	}
	busy := map[AIDst]bool{}
	for _, c := range conns {
		busy[AIDst{Binding: c.BindingID, Addr: c.OrigDst.Addr().Unmap()}] = true
	}
	wanted := map[AIDst]bool{}
	for _, name := range f.cache.Names() {
		for id, l := range f.bindings {
			if covered, _ := l.covers(name); covered {
				for a := range f.cache.Entries(name) {
					wanted[AIDst{Binding: id, Addr: a}] = true
				}
			}
		}
	}
	now := f.cache.Now()
	var errs []error
	for k, exp := range ai {
		if exp == 0 || f.static[k.Addr] {
			continue // the static set's
		}
		if _, bound := f.bindings[k.Binding]; !bound {
			continue // the reconciler removes a gone binding's set
		}
		_, ours := f.written[k]
		if (exp > now && (wanted[k] || !ours)) || busy[k] {
			continue
		}
		if err := f.opts.Maps.DeleteAIDst(k.Binding, k.Addr); err != nil {
			errs = append(errs, fmt.Errorf("httpgateway: dns feed: remove %s from the AI set of binding %d: %w", k.Addr, k.Binding, err))
			continue
		}
		delete(f.written, k)
	}
	if len(f.pending) > 0 {
		select {
		case f.wake <- struct{}{}:
		default:
		}
	}
	return errors.Join(errs...)
}

// Stop makes the feed write and remove nothing more; call it before the maps close.
func (f *Feed) Stop() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
}

// postPending sends the waiting sightings. A failed one stays pending.
func (f *Feed) postPending(ctx context.Context) error {
	if f.opts.Post == nil {
		f.mu.Lock()
		clear(f.pending)
		f.mu.Unlock()
		return nil
	}
	f.mu.Lock()
	names := make([]string, 0, len(f.pending))
	for name := range f.pending {
		names = append(names, name)
	}
	f.mu.Unlock()
	slices.Sort(names)
	var errs []error
	for _, name := range names {
		f.mu.Lock()
		ids := f.patternBindingsLocked(name)
		addrs := f.cache.Addrs(name)
		if len(ids) == 0 || len(addrs) == 0 {
			delete(f.pending, name)
			f.mu.Unlock()
			continue
		}
		f.mu.Unlock()
		s := Sighting{Name: name, BindingIDs: ids, Addresses: make([]string, 0, len(addrs))}
		for _, a := range addrs {
			s.Addresses = append(s.Addresses, a.String())
		}
		if err := f.opts.Post(ctx, s); err != nil {
			errs = append(errs, fmt.Errorf("httpgateway: dns feed: sighting %s (retried on the next sweep): %w", name, err))
			continue
		}
		f.mu.Lock()
		f.posted[name] = fmt.Sprint(ids)
		if f.posted[name] == fmt.Sprint(f.patternBindingsLocked(name)) {
			delete(f.pending, name)
		}
		f.mu.Unlock()
	}
	return errors.Join(errs...)
}

// Run sweeps, re-resolves the exact hosts and posts sightings until ctx ends.
func (f *Feed) Run(ctx context.Context) {
	sweep := time.NewTicker(feedSweepEvery)
	defer sweep.Stop()
	resolve := time.NewTicker(f.opts.ResolveEvery)
	defer resolve.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-sweep.C:
			f.report(f.Sweep())
		case <-resolve.C:
			f.mu.Lock()
			hosts := f.exactHostsLocked()
			f.mu.Unlock()
			f.report(f.resolve(ctx, hosts))
		case <-f.wake:
			f.report(f.postPending(ctx))
		}
	}
}
