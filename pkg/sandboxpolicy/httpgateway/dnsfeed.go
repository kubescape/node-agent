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
	"sync/atomic"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/dnscache"
)

// Defaults of the DNS feed.
const (
	DefaultDNSMinTTL       = 30 * time.Second
	DefaultDNSFixedTTL     = 5 * time.Minute
	DefaultDNSResolveEvery = time.Minute
	// DefaultMaxLearnedPerBinding is the most one pod's share of entries from its own answers can be.
	DefaultMaxLearnedPerBinding = 256
	// minLearnedShare floors a binding's share when many bindings divide the node total.
	minLearnedShare = 16
	// DefaultMaxLearned keeps all pods' learned entries well below ai_dsts' 65,536.
	DefaultMaxLearned    = 32768
	DefaultSightingBurst = 20
	DefaultSightingEvery = 3 * time.Second
	DefaultRepostEvery   = 5 * time.Minute
	// Queries waiting for their response: how long, and how many per namespace.
	DefaultQueryTTL     = 10 * time.Second
	DefaultQueriesPerNS = 256
	feedSweepEvery      = 10 * time.Second
	feedResolveTimeout  = 2 * time.Second
	feedRetryAfter      = 30 * time.Second
	feedInterestOwner   = "http"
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
	// MinTTL floors every expiry, FixedTTL is the expiry without a TTL and the cap, ResolveEvery re-resolves exact hosts (0: defaults).
	MinTTL, FixedTTL, ResolveEvery time.Duration
	// Static are the reconciler's addresses with no expiry; the feed never writes or removes them.
	Static []netip.Addr
	// MaxLearned caps entries written from pods' own answers in all; each binding gets MaxLearned / bindings, at most MaxLearnedPerBinding (0: defaults).
	MaxLearnedPerBinding, MaxLearned int
	// Lost returns the samples the tracer lost since the last call (nil: none known).
	Lost func() uint64
	// Each binding may post SightingBurst sightings at once and one more every SightingEvery (0: defaults).
	SightingBurst int
	SightingEvery time.Duration
	// RepostEvery posts every live learned name again, for a node controller that restarted (0: DefaultRepostEvery).
	RepostEvery time.Duration
	// QueryTTL and QueriesPerNS bound the queries kept for pairing (0: defaults).
	QueryTTL     time.Duration
	QueriesPerNS int
	// Report receives errors that do not stop the feed (nil drops them).
	Report func(error)
	// Notice gets the dropped-answer summary at most once per NoticeEvery; warn: unpaired or unattributed drops (nil drops it).
	Notice      func(msg string, warn bool)
	NoticeEvery time.Duration
	// Now replaces the wall clock (tests).
	Now func() time.Time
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
				if !slices.Contains(l.passPatterns, raw) {
					l.passPatterns = append(l.passPatterns, raw)
				}
			} else if h := dnscache.Normalize(raw); h != "" {
				l.passExact[h] = true
			}
		}
	}
	slices.Sort(l.patterns)
	slices.Sort(l.passPatterns)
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

// feedBinding is what the feed keeps per binding. Its cache scope is its binding id, which is never reused.
type feedBinding struct {
	pod   string // UID: a reused namespace inode with another pod is another binding
	lists hostLists
	// netns is the pod's network namespace (0: none known, so no answer is attributed to it).
	netns uint64
	// servers are the nameservers the pod is configured with; answers from others are dropped.
	servers map[netip.Addr]bool
	// learned counts the entries written from this binding's own answers.
	learned int
	// pending are names this binding learned and has not sighted; tokens and refilled rate-limit its posts.
	pending  map[string]bool
	tokens   float64
	refilled time.Time
}

// queryKey pairs a response with the query it answers, within one namespace.
type queryKey struct {
	port, id uint16
	name     string
	server   netip.Addr
}

// Why an answer, or part of it, was not applied.
const (
	dropOutbound = iota
	dropUnmatched
	dropNoPod
	dropServer
	dropCache
	dropLearnedCap
	dropSightingRate
	dropQueryCap
	dropLostSamples
	dropReasons
)

var dropNames = [dropReasons]string{"sent-not-received", "no-matching-query", "no-bound-pod", "not-the-pods-nameserver", "cache-cap", "learned-entry-cap", "sighting-rate", "query-table-cap", "tracer-lost-samples"}

type resolveTry struct {
	at time.Time
	ok bool
}

// Feed fills each binding's AI set from its own pod's DNS answers and pre-resolved exact hosts, and reports pattern names.
type Feed struct {
	opts   FeedOptions
	cache  *dnscache.Cache
	wake   chan struct{}
	static map[netip.Addr]bool
	// drops counts since the last notice; dropTotals since start, for metrics.
	drops      [dropReasons]atomic.Uint64
	dropTotals [dropReasons]atomic.Uint64
	noticedAt  atomic.Int64
	// boundNS is the set of bound namespaces, read without a lock on the hot path.
	boundNS atomic.Pointer[map[uint64]bool]

	// qmu guards the queries waiting for a response, per namespace.
	qmu     sync.Mutex
	queries map[uint64]map[queryKey]time.Time

	mu       sync.Mutex
	closed   bool // Stop ran: the maps may be gone
	bindings map[uint32]*feedBinding
	byNetNS  map[uint64][]uint32
	// nsPod is the pod UID each bound namespace inode was last seen with.
	nsPod map[uint64]string
	// newExact are exact hosts of pods not bound yet, kept in the cache's interest for ResolveNew.
	newExact map[string]bool
	// written is the expiry this process wrote for each entry; learned marks those only a pod's own answer backs.
	written map[AIDst]uint64
	learned map[AIDst]bool
	// posted is the bindings a name was last sighted with.
	posted map[string]string
	tried  map[string]resolveTry
}

// NewFeed returns a feed over maps.
func NewFeed(opts FeedOptions) *Feed {
	if opts.Cache == nil {
		opts.Cache = dnscache.New(dnscache.Options{})
	}
	defaults := []struct {
		v *time.Duration
		d time.Duration
	}{{&opts.MinTTL, DefaultDNSMinTTL}, {&opts.FixedTTL, DefaultDNSFixedTTL}, {&opts.ResolveEvery, DefaultDNSResolveEvery},
		{&opts.SightingEvery, DefaultSightingEvery}, {&opts.RepostEvery, DefaultRepostEvery}, {&opts.QueryTTL, DefaultQueryTTL}, {&opts.NoticeEvery, time.Minute}}
	for _, d := range defaults {
		if *d.v <= 0 {
			*d.v = d.d
		}
	}
	for _, d := range []struct{ v, d *int }{{&opts.MaxLearnedPerBinding, ptrInt(DefaultMaxLearnedPerBinding)}, {&opts.MaxLearned, ptrInt(DefaultMaxLearned)},
		{&opts.SightingBurst, ptrInt(DefaultSightingBurst)}, {&opts.QueriesPerNS, ptrInt(DefaultQueriesPerNS)}} {
		if *d.v <= 0 {
			*d.v = *d.d
		}
	}
	if opts.Now == nil {
		opts.Now = time.Now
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
	f := &Feed{opts: opts, cache: opts.Cache, wake: make(chan struct{}, 1), static: static, queries: map[uint64]map[queryKey]time.Time{},
		bindings: map[uint32]*feedBinding{}, byNetNS: map[uint64][]uint32{}, nsPod: map[uint64]string{}, newExact: map[string]bool{}, written: map[AIDst]uint64{},
		learned: map[AIDst]bool{}, posted: map[string]string{}, tried: map[string]resolveTry{}}
	f.boundNS.Store(&map[uint64]bool{})
	return f
}

func ptrInt(v int) *int { return &v }

func (f *Feed) report(err error) {
	if err != nil && f.opts.Report != nil {
		f.opts.Report(err)
	}
}

func (f *Feed) drop(reason int) {
	f.drops[reason].Add(1)
	f.dropTotals[reason].Add(1)
}

// DropCounts returns the answers dropped since start, by reason.
func (f *Feed) DropCounts() map[string]uint64 {
	out := map[string]uint64{}
	for i := range f.dropTotals {
		out[dropNames[i]] = f.dropTotals[i].Load()
	}
	return out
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

// Answer takes a DNS query or response on the tracer's goroutine; a response counts only for the pod that asked.
func (f *Feed) Answer(a dnscache.Answer) {
	// Most of the node's DNS traffic is for names no policy asks for: neither counted nor locked.
	name := dnscache.Normalize(a.Name)
	if !f.cache.Wanted(name) {
		return
	}
	if a.IsQuery {
		f.rememberQuery(a, name)
		return
	}
	switch {
	case !a.Inbound:
		f.drop(dropOutbound)
		return
	case a.NetNS == 0 || !(*f.boundNS.Load())[a.NetNS]:
		f.drop(dropNoPod)
		return
	case !f.takeQuery(a, name):
		f.drop(dropUnmatched)
		return
	}
	expiry := f.expiry(a.TTL, a.HasTTL)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return
	}
	ids := f.byNetNS[a.NetNS]
	if len(ids) == 0 {
		f.drop(dropNoPod)
		return
	}
	if !f.bindings[ids[0]].servers[a.Server.Unmap()] {
		f.drop(dropServer)
		return
	}
	var errs []error
	for _, id := range ids {
		b := f.bindings[id]
		if covered, _ := b.lists.covers(name); !covered {
			continue
		}
		wasLive := f.liveLocked(name)
		held, _, err := f.cache.Add(uint64(id), name, a.Addrs, expiry)
		if err != nil {
			f.drop(dropCache)
		}
		if !wasLive {
			// Live again after expiring, maybe before a sweep saw it: a change for the node controller.
			delete(f.posted, name)
		}
		live := f.cache.Entries(uint64(id), name)
		for _, addr := range held {
			errs = append(errs, f.writeLocked(id, addr, live[addr], true))
		}
		if _, byPattern := b.lists.covers(name); byPattern {
			f.queueSightingLocked(id, name)
		}
	}
	f.report(errors.Join(errs...))
}

// rememberQuery keeps a query a bound namespace sent, so its response can be paired.
func (f *Feed) rememberQuery(a dnscache.Answer, name string) {
	if a.Inbound || a.NetNS == 0 || !(*f.boundNS.Load())[a.NetNS] {
		return
	}
	now := f.opts.Now()
	f.qmu.Lock()
	defer f.qmu.Unlock()
	table := f.queries[a.NetNS]
	if table == nil {
		table = map[queryKey]time.Time{}
		f.queries[a.NetNS] = table
	}
	if len(table) >= f.opts.QueriesPerNS {
		// The namespace's own table is full (its own flood): its oldest query makes room.
		f.drop(dropQueryCap)
		var oldest queryKey
		var at time.Time
		for k, t := range table {
			if at.IsZero() || t.Before(at) {
				oldest, at = k, t
			}
		}
		delete(table, oldest)
	}
	table[queryKey{port: a.LocalPort, id: a.ID, name: name, server: a.Server.Unmap()}] = now
}

// takeQuery removes and reports the live query a response answers.
func (f *Feed) takeQuery(a dnscache.Answer, name string) bool {
	k := queryKey{port: a.LocalPort, id: a.ID, name: name, server: a.Server.Unmap()}
	f.qmu.Lock()
	defer f.qmu.Unlock()
	at, ok := f.queries[a.NetNS][k]
	if !ok {
		return false
	}
	delete(f.queries[a.NetNS], k)
	return f.opts.Now().Sub(at) <= f.opts.QueryTTL
}

// pruneQueries drops queries past their TTL and the tables of namespaces no longer bound.
func (f *Feed) pruneQueries() {
	now := f.opts.Now()
	bound := *f.boundNS.Load()
	f.qmu.Lock()
	defer f.qmu.Unlock()
	for ns, table := range f.queries {
		if !bound[ns] {
			delete(f.queries, ns)
			continue
		}
		for k, at := range table {
			if now.Sub(at) > f.opts.QueryTTL {
				delete(table, k)
			}
		}
	}
}

// liveLocked reports whether name has a live address in a binding's scope.
func (f *Feed) liveLocked(name string) bool {
	for id := range f.bindings {
		if len(f.cache.Entries(uint64(id), name)) > 0 {
			return true
		}
	}
	return false
}

// writeLocked writes one entry unless a later expiry is there; a learned entry counts against its binding's share.
func (f *Feed) writeLocked(binding uint32, addr netip.Addr, expiry uint64, learned bool) error {
	k := AIDst{Binding: binding, Addr: addr.Unmap()}
	if f.closed || f.static[k.Addr] || expiry == 0 {
		return nil
	}
	b := f.bindings[binding]
	old, had := f.written[k]
	switch {
	case !learned:
		f.unlearnLocked(k)
	case !had && b != nil && b.learned >= f.shareLocked(), !had && len(f.learned) >= f.opts.MaxLearned:
		f.drop(dropLearnedCap)
		return nil
	}
	if had && old >= expiry {
		return nil
	}
	if err := f.opts.Maps.SetAIDst(binding, k.Addr, expiry); err != nil {
		return fmt.Errorf("httpgateway: dns feed: add %s to the AI set of binding %d: %w", k.Addr, binding, err)
	}
	f.written[k] = expiry
	if learned && !had {
		f.learned[k] = true
		if b != nil {
			b.learned++
		}
	}
	return nil
}

// shareLocked is one binding's share of learned entries: the node total divided by the bindings, within [16, MaxLearnedPerBinding].
func (f *Feed) shareLocked() int {
	share := f.opts.MaxLearned / max(1, len(f.bindings))
	return max(min(share, f.opts.MaxLearnedPerBinding), min(minLearnedShare, f.opts.MaxLearnedPerBinding))
}

func (f *Feed) unlearnLocked(k AIDst) {
	if f.learned[k] {
		delete(f.learned, k)
		if b := f.bindings[k.Binding]; b != nil {
			b.learned--
		}
	}
}

// patternBindingsLocked returns the bindings whose own scope holds name live and whose own patterns cover it, sorted.
func (f *Feed) patternBindingsLocked(name string) []uint32 {
	var out []uint32
	for id, b := range f.bindings {
		if _, byPattern := b.lists.covers(name); byPattern && len(f.cache.Entries(uint64(id), name)) > 0 {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// queueSightingLocked queues a binding's name when its pattern bindings differ from the last post.
func (f *Feed) queueSightingLocked(id uint32, name string) {
	b := f.bindings[id]
	if b == nil || f.posted[name] == fmt.Sprint(f.patternBindingsLocked(name)) {
		return
	}
	b.pending[name] = true
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

// Prime writes the cached addresses a pod's lists cover; the reconciler calls it before the binding entries.
func (f *Feed) Prime(binding uint32, pod Pod) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setBindingLocked(binding, pod)
	f.indexLocked()
	f.setInterestLocked()
	return f.writeCachedLocked(binding)
}

// setBindingLocked records a bound pod, keeping its counters and sighting state.
func (f *Feed) setBindingLocked(id uint32, pod Pod) {
	b := f.bindings[id]
	if b == nil {
		b = &feedBinding{pending: map[string]bool{}, tokens: float64(f.opts.SightingBurst), refilled: f.opts.Now()}
		f.bindings[id] = b
	}
	b.pod = pod.UID
	b.lists = listsOf(pod)
	b.netns = 0
	if !pod.HostNetwork {
		// A host-network pod shares the node's namespace: no answer there is the pod's own.
		b.netns = pod.NetNSID
	}
	b.servers = map[netip.Addr]bool{}
	for _, a := range pod.DNSServers {
		if a = a.Unmap(); !a.IsLoopback() {
			b.servers[a] = true
		}
	}
}

func (f *Feed) indexLocked() {
	f.byNetNS = map[uint64][]uint32{}
	bound := map[uint64]bool{}
	for id, b := range f.bindings {
		if b.netns != 0 {
			f.byNetNS[b.netns] = append(f.byNetNS[b.netns], id)
			bound[b.netns] = true
		}
	}
	for ns, ids := range f.byNetNS {
		slices.Sort(ids)
		if pod := f.bindings[ids[0]].pod; f.nsPod[ns] != pod {
			// The inode now names another pod's namespace: queries kept for the old one are void.
			f.qmu.Lock()
			delete(f.queries, ns)
			f.qmu.Unlock()
			f.nsPod[ns] = pod
		}
	}
	for ns := range f.nsPod {
		if !bound[ns] {
			delete(f.nsPod, ns)
		}
	}
	f.boundNS.Store(&bound)
}

// writeCachedLocked writes the node's and the binding's own cached addresses its lists cover.
func (f *Feed) writeCachedLocked(id uint32) error {
	b := f.bindings[id]
	var errs []error
	for _, scope := range []uint64{dnscache.NodeScope, uint64(id)} {
		for _, name := range f.cache.Names(scope) {
			if covered, _ := b.lists.covers(name); !covered {
				continue
			}
			for a, exp := range f.cache.Entries(scope, name) {
				errs = append(errs, f.writeLocked(id, a, exp, scope != dnscache.NodeScope))
			}
		}
	}
	return errors.Join(errs...)
}

// SetBindings takes the bound pods after a reconcile.
func (f *Feed) SetBindings(states []PodState) {
	f.mu.Lock()
	defer f.mu.Unlock()
	old := f.bindings
	f.bindings = map[uint32]*feedBinding{}
	for _, st := range states {
		if st.Decision.Bound && st.BindingID != 0 {
			if b, ok := old[st.BindingID]; ok {
				f.bindings[st.BindingID] = b
			}
			f.setBindingLocked(st.BindingID, st.Pod)
		}
	}
	f.indexLocked()
	for k := range f.written {
		if _, ok := f.bindings[k.Binding]; !ok {
			delete(f.written, k)
			delete(f.learned, k)
		}
	}
	for _, scope := range f.cache.Scopes() {
		if _, ok := f.bindings[uint32(scope)]; !ok && scope != dnscache.NodeScope {
			f.cache.DropScope(scope)
		}
	}
	f.setInterestLocked()
	live := map[string]bool{}
	for id, b := range f.bindings {
		for _, name := range f.cache.Names(uint64(id)) {
			live[name] = true
			if _, byPattern := b.lists.covers(name); byPattern {
				f.queueSightingLocked(id, name)
			}
		}
	}
	for name := range f.posted {
		if !live[name] {
			delete(f.posted, name)
		}
	}
}

func (f *Feed) setInterestLocked() {
	var globs []string
	for h := range f.newExact {
		globs = append(globs, h)
	}
	for _, b := range f.bindings {
		for h := range b.lists.exact {
			globs = append(globs, h)
		}
		globs = append(globs, b.lists.patterns...)
	}
	f.cache.SetInterest(feedInterestOwner, globs)
}

// exactHostsLocked returns every exact host the bindings list, sorted.
func (f *Feed) exactHostsLocked() []string {
	set := map[string]bool{}
	for _, b := range f.bindings {
		for h := range b.lists.exact {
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

// ResolveNew resolves, within two seconds, the exact hosts not cached yet, so they are there before their pods bind.
func (f *Feed) ResolveNew(ctx context.Context, pods []Pod) error {
	var hosts []string
	now := f.opts.Now()
	f.mu.Lock()
	// Every candidate pod's exact hosts stay wanted, also while a pod waits to be bound.
	clear(f.newExact)
	for _, pod := range pods {
		for h := range listsOf(pod).exact {
			f.newExact[h] = true
			// Again after a failure, or once its addresses expired while its pod waited; never more than every 30 s.
			t, ok := f.tried[h]
			again := !t.ok || len(f.cache.Entries(dnscache.NodeScope, h)) == 0
			if (!ok || again && now.Sub(t.at) >= feedRetryAfter) && !slices.Contains(hosts, h) {
				hosts = append(hosts, h)
			}
		}
	}
	bound := f.exactHostsLocked()
	for h := range f.tried {
		if !f.newExact[h] && !slices.Contains(bound, h) {
			delete(f.tried, h)
		}
	}
	f.setInterestLocked()
	f.mu.Unlock()
	return f.resolve(ctx, hosts)
}

// resolve looks the hosts up in parallel and adds what it finds to the node scope.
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
			// Fully qualified: the resolver's search domains do not apply.
			addrs, err := f.opts.Resolve(ctx, h+".")
			f.mu.Lock()
			f.tried[h] = resolveTry{at: f.opts.Now(), ok: err == nil}
			f.mu.Unlock()
			if err != nil {
				errs[i] = fmt.Errorf("httpgateway: dns feed: resolve %s: %w", h, err)
				return
			}
			errs[i] = f.addResolved(h, addrs)
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

// addResolved records a pre-resolved host in the node scope and writes it to every binding that covers it.
func (f *Feed) addResolved(name string, addrs []netip.Addr) error {
	expiry := f.expiry(0, false)
	f.mu.Lock()
	defer f.mu.Unlock()
	var errs []error
	held, _, err := f.cache.Add(dnscache.NodeScope, name, addrs, expiry)
	if err != nil {
		// The node scope has its own room, so this is a policy listing more exact hosts than it holds.
		errs = append(errs, fmt.Errorf("httpgateway: dns feed: pre-resolved %s not kept: %w", name, err))
	}
	live := f.cache.Entries(dnscache.NodeScope, name)
	for id, b := range f.bindings {
		if covered, _ := b.lists.covers(name); covered {
			for _, a := range held {
				errs = append(errs, f.writeLocked(id, a, live[a], false))
			}
		}
	}
	return errors.Join(errs...)
}

// Sweep removes expired and uncovered entries, keeping any with a live connection; it reads the maps unlocked.
func (f *Feed) Sweep() error {
	gone := f.cache.Expire()
	f.pruneQueries()
	if f.opts.Lost != nil {
		if n := f.opts.Lost(); n > 0 {
			f.drops[dropLostSamples].Add(n)
			f.dropTotals[dropLostSamples].Add(n)
		}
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
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	for _, k := range gone {
		if !f.liveLocked(k.Name) {
			delete(f.posted, k.Name)
		}
	}
	f.reportDrops()
	wanted := map[AIDst]bool{}
	for id, b := range f.bindings {
		for _, scope := range []uint64{dnscache.NodeScope, uint64(id)} {
			for _, name := range f.cache.Names(scope) {
				if covered, _ := b.lists.covers(name); covered {
					for a := range f.cache.Entries(scope, name) {
						wanted[AIDst{Binding: id, Addr: a}] = true
					}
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
		w, ours := f.written[k]
		if ours && w != exp {
			continue // rewritten since the maps were read
		}
		if (exp > now && (wanted[k] || !ours)) || busy[k] {
			continue
		}
		if err := f.opts.Maps.DeleteAIDst(k.Binding, k.Addr); err != nil {
			errs = append(errs, fmt.Errorf("httpgateway: dns feed: remove %s from the AI set of binding %d: %w", k.Addr, k.Binding, err))
			continue
		}
		delete(f.written, k)
		f.unlearnLocked(k)
	}
	for _, b := range f.bindings {
		if len(b.pending) > 0 {
			select {
			case f.wake <- struct{}{}:
			default:
			}
			break
		}
	}
	return errors.Join(errs...)
}

// reportDrops sends, and resets, what was dropped since the last notice, at most once per NoticeEvery.
func (f *Feed) reportDrops() {
	now := f.opts.Now()
	if f.opts.Notice == nil || now.Sub(time.Unix(0, f.noticedAt.Load())) < f.opts.NoticeEvery {
		return
	}
	var parts []string
	warn := false
	for i := range f.drops {
		if n := f.drops[i].Swap(0); n > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", dropNames[i], n))
			warn = warn || i == dropUnmatched || i == dropNoPod || i == dropServer || i == dropLostSamples
		}
	}
	if len(parts) == 0 {
		return
	}
	f.noticedAt.Store(now.UnixNano())
	msg := "dns feed: answers for policy hosts dropped: " + strings.Join(parts, " ")
	if warn {
		msg += " (dropped or lost answers send pattern hosts direct; exact hosts stay covered by pre-resolution)"
	}
	f.opts.Notice(msg, warn)
}

// Stop makes the feed write and remove nothing more; call it before the maps close.
func (f *Feed) Stop() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
}

// takeTokenLocked spends one of a binding's own sighting tokens, refilling them first.
func (f *Feed) takeTokenLocked(b *feedBinding) bool {
	now := f.opts.Now()
	b.tokens = min(float64(f.opts.SightingBurst), b.tokens+now.Sub(b.refilled).Seconds()/f.opts.SightingEvery.Seconds())
	b.refilled = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// postPending sends each binding's waiting sightings on its own tokens; a failed or rate-limited one stays pending.
func (f *Feed) postPending(ctx context.Context) error {
	type item struct {
		id   uint32
		name string
	}
	f.mu.Lock()
	var items []item
	for id, b := range f.bindings {
		if f.opts.Post == nil {
			clear(b.pending)
			continue
		}
		for name := range b.pending {
			items = append(items, item{id, name})
		}
	}
	f.mu.Unlock()
	slices.SortFunc(items, func(a, b item) int {
		if a.id != b.id {
			return int(a.id) - int(b.id)
		}
		return strings.Compare(a.name, b.name)
	})
	var errs []error
	for _, it := range items {
		if ctx.Err() != nil {
			break // shutting down; the names stay pending
		}
		f.mu.Lock()
		b := f.bindings[it.id]
		ids := f.patternBindingsLocked(it.name)
		switch {
		case b == nil:
			f.mu.Unlock()
			continue
		case !slices.Contains(ids, it.id) || f.posted[it.name] == fmt.Sprint(ids):
			delete(b.pending, it.name)
			f.mu.Unlock()
			continue
		case !f.takeTokenLocked(b):
			f.drop(dropSightingRate)
			f.mu.Unlock()
			continue
		}
		var addrs []netip.Addr
		for _, id := range ids {
			addrs = append(addrs, f.cache.Addrs(uint64(id), it.name)...)
		}
		f.mu.Unlock()
		slices.SortFunc(addrs, func(a, b netip.Addr) int { return a.Compare(b) })
		addrs = slices.Compact(addrs)
		s := Sighting{Name: it.name, BindingIDs: ids, Addresses: make([]string, 0, len(addrs))}
		for _, a := range addrs {
			s.Addresses = append(s.Addresses, a.String())
		}
		if err := f.opts.Post(ctx, s); err != nil {
			errs = append(errs, fmt.Errorf("httpgateway: dns feed: sighting %s (retried on the next sweep): %w", it.name, err))
			continue
		}
		f.mu.Lock()
		f.posted[it.name] = fmt.Sprint(ids)
		delete(b.pending, it.name)
		f.mu.Unlock()
	}
	return errors.Join(errs...)
}

// Repost queues every live learned name again; the node controller's endpoint is idempotent.
func (f *Feed) Repost() {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.posted)
	for id, b := range f.bindings {
		for _, name := range f.cache.Names(uint64(id)) {
			if _, byPattern := b.lists.covers(name); byPattern {
				f.queueSightingLocked(id, name)
			}
		}
	}
}

// Run sweeps, re-resolves the exact hosts, reposts and posts sightings until ctx ends.
func (f *Feed) Run(ctx context.Context) {
	sweep := time.NewTicker(feedSweepEvery)
	defer sweep.Stop()
	resolve := time.NewTicker(f.opts.ResolveEvery)
	defer resolve.Stop()
	repost := time.NewTicker(f.opts.RepostEvery)
	defer repost.Stop()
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
		case <-repost.C:
			f.Repost()
		case <-f.wake:
			f.report(f.postPending(ctx))
		}
	}
}
