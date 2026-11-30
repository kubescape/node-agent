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
	// DefaultMaxLearned keeps the entries written from pods' own answers well below ai_dsts' 65,536.
	DefaultMaxLearned    = 16384
	DefaultSightingBurst = 20
	DefaultSightingEvery = 3 * time.Second
	DefaultRepostEvery   = 5 * time.Minute
	feedSweepEvery       = 10 * time.Second
	feedResolveTimeout   = 2 * time.Second
	feedRetryFailedAfter = 30 * time.Second
	feedInterestOwner    = "http"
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
	// MaxLearned caps the entries written from pods' own answers, all bindings together (0: DefaultMaxLearned).
	MaxLearned int
	// Each binding may post SightingBurst sightings at once and one more every SightingEvery (0: defaults).
	SightingBurst int
	SightingEvery time.Duration
	// RepostEvery posts every live learned name again, for a node controller that restarted (0: DefaultRepostEvery).
	RepostEvery time.Duration
	// Report receives errors that do not stop the feed (nil drops them).
	Report func(error)
	// Notice receives the dropped-answer summary, at most once per NoticeEvery (nil drops it).
	Notice      func(string)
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

// feedBinding is what the feed keeps per binding.
type feedBinding struct {
	lists hostLists
	// netns is the pod's network namespace (0: none known, so no answer is attributed to it).
	netns uint64
	// servers are the nameservers the pod is configured with; answers from others are dropped.
	servers map[netip.Addr]bool
	// tokens and refilled are the sighting rate limit.
	tokens   float64
	refilled time.Time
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
	dropReasons
)

var dropNames = [dropReasons]string{"sent-not-received", "no-matching-query", "no-bound-pod", "not-the-pods-nameserver", "cache-cap", "learned-entry-cap", "sighting-rate"}

type resolveTry struct {
	at time.Time
	ok bool
}

// Feed fills each binding's AI set from its own pod's DNS answers and from
// pre-resolved exact hosts, and reports names learned under a pattern.
type Feed struct {
	opts   FeedOptions
	cache  *dnscache.Cache
	wake   chan struct{}
	static map[netip.Addr]bool
	// drops counts since the last notice; dropTotals since start, for metrics.
	drops      [dropReasons]atomic.Uint64
	dropTotals [dropReasons]atomic.Uint64
	noticedAt  atomic.Int64

	mu       sync.Mutex
	closed   bool // Stop ran: the maps may be gone
	bindings map[uint32]*feedBinding
	byNetNS  map[uint64][]uint32
	// newExact are exact hosts of pods not bound yet, kept in the cache's interest for ResolveNew.
	newExact map[string]bool
	// written is the expiry this process wrote for each entry; learned marks those only a pod's own answer backs.
	written map[AIDst]uint64
	learned map[AIDst]bool
	// posted is the bindings a name was last sighted with; pending names wait for a post.
	posted  map[string]string
	pending map[string]bool
	tried   map[string]resolveTry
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
	if opts.MaxLearned <= 0 {
		opts.MaxLearned = DefaultMaxLearned
	}
	if opts.SightingBurst <= 0 {
		opts.SightingBurst = DefaultSightingBurst
	}
	if opts.SightingEvery <= 0 {
		opts.SightingEvery = DefaultSightingEvery
	}
	if opts.RepostEvery <= 0 {
		opts.RepostEvery = DefaultRepostEvery
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.NoticeEvery <= 0 {
		opts.NoticeEvery = time.Minute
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
	return &Feed{opts: opts, cache: opts.Cache, wake: make(chan struct{}, 1), static: static, bindings: map[uint32]*feedBinding{}, byNetNS: map[uint64][]uint32{},
		newExact: map[string]bool{}, written: map[AIDst]uint64{}, learned: map[AIDst]bool{}, posted: map[string]string{}, pending: map[string]bool{}, tried: map[string]resolveTry{}}
}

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

// Answer takes one DNS answer from the tracer, on the tracer's goroutine. It
// applies only a response its pod received from one of its own nameservers,
// for a query the same thread sent, and only to that pod's binding.
func (f *Feed) Answer(a dnscache.Answer) {
	// Most of the node's DNS traffic is for names no policy asks for: neither counted nor locked.
	name := dnscache.Normalize(a.Name)
	if !f.cache.Wanted(name) {
		return
	}
	switch {
	case !a.Inbound:
		f.drop(dropOutbound)
		return
	case !a.Matched:
		f.drop(dropUnmatched)
		return
	case a.NetNS == 0:
		f.drop(dropNoPod)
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
	var covering []uint32
	for _, id := range ids {
		if covered, _ := f.bindings[id].lists.covers(name); covered {
			covering = append(covering, id)
		}
	}
	if len(covering) == 0 {
		return
	}
	if !f.liveLocked(name) {
		// Live again after expiring, maybe before a sweep saw it: a change for the node controller.
		delete(f.posted, name)
	}
	held, _, err := f.cache.Add(a.NetNS, name, a.Addrs, expiry)
	if err != nil {
		f.drop(dropCache)
	}
	live := f.cache.Entries(a.NetNS, name)
	var errs []error
	for _, id := range covering {
		for _, addr := range held {
			if exp, ok := live[addr]; ok {
				errs = append(errs, f.writeLocked(id, addr, exp, true))
			}
		}
	}
	f.checkSightingLocked(name)
	f.report(errors.Join(errs...))
}

// liveLocked reports whether name has a live address in a bound pod's scope.
func (f *Feed) liveLocked(name string) bool {
	for netns := range f.byNetNS {
		if len(f.cache.Entries(netns, name)) > 0 {
			return true
		}
	}
	return false
}

// writeLocked writes one entry unless an equal or later expiry is already there.
// A learned entry (backed only by a pod's own answer) counts against MaxLearned.
func (f *Feed) writeLocked(binding uint32, addr netip.Addr, expiry uint64, learned bool) error {
	k := AIDst{Binding: binding, Addr: addr.Unmap()}
	if f.closed || f.static[k.Addr] {
		return nil
	}
	old, had := f.written[k]
	switch {
	case !learned:
		delete(f.learned, k)
	case !had && len(f.learned) >= f.opts.MaxLearned:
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
	}
	return nil
}

// patternBindingsLocked returns the bindings whose own scope holds name live and whose own patterns cover it, sorted.
func (f *Feed) patternBindingsLocked(name string) []uint32 {
	var out []uint32
	for id, b := range f.bindings {
		if b.netns == 0 {
			continue
		}
		if _, byPattern := b.lists.covers(name); byPattern && len(f.cache.Entries(b.netns, name)) > 0 {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// checkSightingLocked queues a sighting when a live name's pattern bindings differ from the last post.
func (f *Feed) checkSightingLocked(name string) {
	ids := f.patternBindingsLocked(name)
	if len(ids) == 0 || f.posted[name] == fmt.Sprint(ids) {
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
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setBindingLocked(binding, pod)
	f.indexLocked()
	f.setInterestLocked()
	return f.writeCachedLocked(binding)
}

// setBindingLocked records a bound pod, keeping its sighting tokens.
func (f *Feed) setBindingLocked(id uint32, pod Pod) {
	b := f.bindings[id]
	if b == nil {
		b = &feedBinding{tokens: float64(f.opts.SightingBurst), refilled: f.opts.Now()}
		f.bindings[id] = b
	}
	b.lists = listsOf(pod)
	b.netns = 0
	if !pod.HostNetwork {
		// A host-network pod shares the node's namespace: no answer there is the pod's own.
		b.netns = pod.NetNSID
	}
	b.servers = map[netip.Addr]bool{}
	for _, a := range pod.DNSServers {
		b.servers[a.Unmap()] = true
	}
}

func (f *Feed) indexLocked() {
	f.byNetNS = map[uint64][]uint32{}
	for id, b := range f.bindings {
		if b.netns != 0 {
			f.byNetNS[b.netns] = append(f.byNetNS[b.netns], id)
		}
	}
	for _, ids := range f.byNetNS {
		slices.Sort(ids)
	}
}

// writeCachedLocked writes the node's and the pod's own cached addresses its lists cover.
func (f *Feed) writeCachedLocked(id uint32) error {
	b := f.bindings[id]
	var errs []error
	scopes := []uint64{dnscache.NodeScope}
	if b.netns != 0 {
		scopes = append(scopes, b.netns)
	}
	for _, scope := range scopes {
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
		if _, ok := f.byNetNS[scope]; !ok && scope != dnscache.NodeScope {
			f.cache.DropScope(scope)
		}
	}
	f.setInterestLocked()
	var names []string
	for netns := range f.byNetNS {
		names = append(names, f.cache.Names(netns)...)
	}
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

// ResolveNew resolves, within two seconds, the exact hosts never tried or that
// failed a while ago, so they are cached before their pods bind.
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
			if (!ok || again && now.Sub(t.at) >= feedRetryFailedAfter) && !slices.Contains(hosts, h) {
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
	held, _, err := f.cache.Add(dnscache.NodeScope, name, addrs, expiry)
	if err != nil {
		f.drop(dropCache)
	}
	live := f.cache.Entries(dnscache.NodeScope, name)
	var errs []error
	for id, b := range f.bindings {
		if covered, _ := b.lists.covers(name); covered {
			for _, a := range held {
				if exp, ok := live[a]; ok {
					errs = append(errs, f.writeLocked(id, a, exp, false))
				}
			}
		}
	}
	return errors.Join(errs...)
}

// Sweep removes expired entries and ones written for names no longer
// covered, keeping any with a live connection. It reads the maps without
// holding the feed's lock.
func (f *Feed) Sweep() error {
	gone := f.cache.Expire()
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
			delete(f.pending, k.Name)
		}
	}
	f.reportDrops()
	wanted := map[AIDst]bool{}
	for id, b := range f.bindings {
		scopes := []uint64{dnscache.NodeScope}
		if b.netns != 0 {
			scopes = append(scopes, b.netns)
		}
		for _, scope := range scopes {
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
		delete(f.learned, k)
	}
	if len(f.pending) > 0 {
		select {
		case f.wake <- struct{}{}:
		default:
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
	for i := range f.drops {
		if n := f.drops[i].Swap(0); n > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", dropNames[i], n))
		}
	}
	if len(parts) > 0 {
		f.noticedAt.Store(now.UnixNano())
		f.opts.Notice("dns feed: answers for policy hosts dropped: " + strings.Join(parts, " "))
	}
}

// Stop makes the feed write and remove nothing more; call it before the maps close.
func (f *Feed) Stop() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
}

// takeTokenLocked spends one sighting token of one of ids, refilling them first.
func (f *Feed) takeTokenLocked(ids []uint32) bool {
	now := f.opts.Now()
	for _, id := range ids {
		b := f.bindings[id]
		if b == nil {
			continue
		}
		b.tokens = min(float64(f.opts.SightingBurst), b.tokens+now.Sub(b.refilled).Seconds()/f.opts.SightingEvery.Seconds())
		b.refilled = now
		if b.tokens >= 1 {
			b.tokens--
			return true
		}
	}
	return false
}

// postPending sends the waiting sightings. A failed or rate-limited one stays pending.
func (f *Feed) postPending(ctx context.Context) error {
	f.mu.Lock()
	if f.opts.Post == nil {
		clear(f.pending)
		f.mu.Unlock()
		return nil
	}
	names := make([]string, 0, len(f.pending))
	for name := range f.pending {
		names = append(names, name)
	}
	f.mu.Unlock()
	slices.Sort(names)
	var errs []error
	for _, name := range names {
		if ctx.Err() != nil {
			break // shutting down; the names stay pending
		}
		f.mu.Lock()
		ids := f.patternBindingsLocked(name)
		if len(ids) == 0 {
			delete(f.pending, name)
			f.mu.Unlock()
			continue
		}
		if !f.takeTokenLocked(ids) {
			f.drop(dropSightingRate)
			f.mu.Unlock()
			continue
		}
		var addrs []netip.Addr
		for _, id := range ids {
			addrs = append(addrs, f.cache.Addrs(f.bindings[id].netns, name)...)
		}
		f.mu.Unlock()
		slices.SortFunc(addrs, func(a, b netip.Addr) int { return a.Compare(b) })
		addrs = slices.Compact(addrs)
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

// Repost queues every live learned name again; the node controller's endpoint is idempotent.
func (f *Feed) Repost() {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.posted)
	for netns := range f.byNetNS {
		for _, name := range f.cache.Names(netns) {
			f.checkSightingLocked(name)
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
