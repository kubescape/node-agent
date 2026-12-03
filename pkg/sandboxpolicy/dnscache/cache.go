// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

// Package dnscache keeps, per pod, the addresses its own DNS answers gave for the names that pod asked to watch.
package dnscache

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Answer is one DNS query sent, or one response with A or AAAA records, as the DNS tracer saw it.
type Answer struct {
	// IsQuery: a query; Addrs and TTL are empty.
	IsQuery bool
	// Name is the question name.
	Name  string
	Addrs []netip.Addr
	// TTL is the lowest TTL of the A and AAAA records; HasTTL is false when it could not be read.
	TTL    time.Duration
	HasTTL bool
	// NetNS is the network namespace the packet was seen in (0: unknown).
	NetNS uint64
	// Inbound: the packet was received in NetNS, not sent from it.
	Inbound bool
	// ID is the DNS transaction id.
	ID uint16
	// LocalPort is the namespace's own port: the source of what it sends, the destination of what it receives.
	LocalPort uint16
	// Server is a query's destination, or a response's source.
	Server netip.Addr
}

// Default caps.
const (
	DefaultMaxNames         = 16384
	DefaultMaxNamesPerScope = 64
	DefaultMaxAddrs         = 16
)

// Why Add dropped addresses.
var (
	ErrNodeFull  = errors.New("the name cache is full")
	ErrScopeFull = errors.New("the pod's share of the name cache is full")
	ErrAddrsFull = errors.New("the name holds the most addresses it may")
)

// Options configure a Cache.
type Options struct {
	// MaxNames caps the names held in all scopes together (0: DefaultMaxNames).
	MaxNames int
	// MaxNamesPerScope caps one scope's names (0: DefaultMaxNamesPerScope); a wildcard can match many.
	MaxNamesPerScope int
	// MaxAddrs caps the addresses held per name and scope (0: DefaultMaxAddrs).
	MaxAddrs int
	// Now returns the time on the clock of the expiries (nil: MonoNow).
	Now func() uint64
}

// Key names one cache entry.
type Key struct {
	Scope uint64
	Name  string
}

// scope is one pod's patterns and the addresses of the names they matched.
type scope struct {
	patterns []string
	names    map[string]map[netip.Addr]uint64
}

// wantedSet is every scope's patterns, for the lock-free check on the tracer's hot path.
type wantedSet struct {
	exact    map[string]bool
	suffixes map[string]bool
}

func (w *wantedSet) has(name string) bool {
	if w == nil {
		return false
	}
	if w.exact[name] {
		return true
	}
	// Every parent domain of name, never name itself: "*" is at least one label.
	for _, rest, ok := strings.Cut(name, "."); ok; _, rest, ok = strings.Cut(rest, ".") {
		if w.suffixes[rest] {
			return true
		}
	}
	return false
}

// Cache maps each scope's wanted names to addresses, each expiring on the kernel's monotonic clock (ns).
// A scope exists only while it has patterns: no answer is kept for a scope that asked for nothing.
type Cache struct {
	opts   Options
	wanted atomic.Pointer[wantedSet]

	mu     sync.Mutex
	scopes map[uint64]*scope
	total  int
	subs   []func(Key)
}

// New returns an empty cache.
func New(opts Options) *Cache {
	if opts.MaxNames <= 0 {
		opts.MaxNames = DefaultMaxNames
	}
	if opts.MaxNamesPerScope <= 0 {
		opts.MaxNamesPerScope = DefaultMaxNamesPerScope
	}
	if opts.MaxAddrs <= 0 {
		opts.MaxAddrs = DefaultMaxAddrs
	}
	if opts.Now == nil {
		opts.Now = MonoNow
	}
	c := &Cache{opts: opts, scopes: map[uint64]*scope{}}
	c.wanted.Store(&wantedSet{})
	return c
}

// Now returns the current time on the cache's clock.
func (c *Cache) Now() uint64 { return c.opts.Now() }

// SetInterest replaces one scope's patterns and drops its names they no longer match; no patterns removes the scope.
func (c *Cache) SetInterest(id uint64, patterns []string) {
	norm := make([]string, 0, len(patterns))
	for _, p := range patterns {
		if p = Normalize(p); p != "" {
			norm = append(norm, p)
		}
	}
	slices.Sort(norm)
	norm = slices.Compact(norm)
	var dropped []Key
	c.mu.Lock()
	s := c.scopes[id]
	switch {
	case len(norm) == 0 && s != nil:
		dropped = c.dropScopeLocked(id)
	case len(norm) > 0 && s == nil:
		c.scopes[id] = &scope{patterns: norm, names: map[string]map[netip.Addr]uint64{}}
	case len(norm) > 0:
		s.patterns = norm
		for name := range s.names {
			if !matchesAny(norm, name) {
				dropped = append(dropped, Key{id, name})
			}
		}
		for _, k := range dropped {
			c.deleteLocked(k.Scope, k.Name)
		}
	}
	c.rebuildWantedLocked()
	subs := slices.Clone(c.subs)
	c.mu.Unlock()
	notify(subs, dropped)
}

func matchesAny(patterns []string, name string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool { return Match(p, name) })
}

func (c *Cache) rebuildWantedLocked() {
	w := &wantedSet{exact: map[string]bool{}, suffixes: map[string]bool{}}
	for _, s := range c.scopes {
		for _, p := range s.patterns {
			if suffix, ok := strings.CutPrefix(p, "*."); ok {
				w.suffixes[suffix] = true
			} else {
				w.exact[p] = true
			}
		}
	}
	c.wanted.Store(w)
}

// WantedAnywhere reports, without a lock, whether some scope's pattern could match name.
func (c *Cache) WantedAnywhere(name string) bool { return c.wanted.Load().has(Normalize(name)) }

// Wanted reports whether one scope's patterns match name.
func (c *Cache) Wanted(id uint64, name string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.scopes[id]
	return s != nil && matchesAny(s.patterns, Normalize(name))
}

func (c *Cache) deleteLocked(id uint64, name string) {
	s := c.scopes[id]
	if s == nil {
		return
	}
	if _, ok := s.names[name]; !ok {
		return
	}
	delete(s.names, name)
	c.total--
}

func (c *Cache) dropScopeLocked(id uint64) []Key {
	s := c.scopes[id]
	if s == nil {
		return nil
	}
	dropped := make([]Key, 0, len(s.names))
	for name := range s.names {
		dropped = append(dropped, Key{id, name})
	}
	c.total -= len(s.names)
	delete(c.scopes, id)
	return dropped
}

// Add records a wanted name's addresses in a scope; it reports whether an address became live, and any drop.
func (c *Cache) Add(id uint64, name string, addrs []netip.Addr, expiry uint64) (changed bool, err error) {
	name = Normalize(name)
	now := c.opts.Now()
	if !ValidHostname(name) || len(addrs) == 0 || expiry <= now {
		return false, nil
	}
	c.mu.Lock()
	changed, touched, err := c.addLocked(id, name, addrs, expiry, now)
	subs := slices.Clone(c.subs)
	c.mu.Unlock()
	if changed {
		touched = append(touched, Key{id, name})
	}
	sortKeys(touched)
	notify(subs, slices.Compact(touched))
	return changed, err
}

// addLocked is Add under the lock; touched are the entries whose addresses pruning removed.
func (c *Cache) addLocked(id uint64, name string, addrs []netip.Addr, expiry, now uint64) (changed bool, touched []Key, err error) {
	s := c.scopes[id]
	if s == nil || !matchesAny(s.patterns, name) {
		return false, nil, nil
	}
	entry, ok := s.names[name]
	if !ok {
		// Expired names still count until Expire runs: drop them before refusing a new one.
		if c.total >= c.opts.MaxNames {
			touched = c.pruneLocked(now, nil)
		} else if len(s.names) >= c.opts.MaxNamesPerScope {
			touched = c.pruneLocked(now, &id)
		}
		switch {
		case c.total >= c.opts.MaxNames:
			return false, touched, fmt.Errorf("%s: %w", name, ErrNodeFull)
		case len(s.names) >= c.opts.MaxNamesPerScope:
			return false, touched, fmt.Errorf("%s: %w", name, ErrScopeFull)
		}
		entry = map[netip.Addr]uint64{}
		s.names[name] = entry
		c.total++
	}
	if len(entry)+len(addrs) > c.opts.MaxAddrs {
		n := len(entry)
		maps.DeleteFunc(entry, func(_ netip.Addr, exp uint64) bool { return exp <= now })
		if len(entry) < n {
			touched = append(touched, Key{id, name})
		}
	}
	dropped := 0
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		a = a.Unmap()
		old, had := entry[a]
		if !had && len(entry) >= c.opts.MaxAddrs {
			dropped++
			continue
		}
		if !had || old <= now {
			changed = true
		}
		if expiry > old {
			entry[a] = expiry
		}
	}
	if len(entry) == 0 {
		c.deleteLocked(id, name)
	}
	if dropped > 0 {
		err = fmt.Errorf("%s: %d address(es): %w", name, dropped, ErrAddrsFull)
	}
	return changed, touched, err
}

// pruneLocked drops expired addresses, and names left with none, in one scope or all of them.
func (c *Cache) pruneLocked(now uint64, only *uint64) (touched []Key) {
	for id, s := range c.scopes {
		if only != nil && id != *only {
			continue
		}
		for name, entry := range s.names {
			n := len(entry)
			maps.DeleteFunc(entry, func(_ netip.Addr, exp uint64) bool { return exp <= now })
			if len(entry) < n {
				touched = append(touched, Key{id, name})
			}
			if len(entry) == 0 {
				c.deleteLocked(id, name)
			}
		}
	}
	return touched
}

// Resolve returns the live addresses, with their expiries, of the names pattern matches in one scope.
func (c *Cache) Resolve(id uint64, pattern string) map[netip.Addr]uint64 {
	pattern = Normalize(pattern)
	now := c.opts.Now()
	out := map[netip.Addr]uint64{}
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.scopes[id]
	if s == nil {
		return out
	}
	for name, entry := range s.names {
		if !Match(pattern, name) {
			continue
		}
		for a, exp := range entry {
			if exp > now && exp > out[a] {
				out[a] = exp
			}
		}
	}
	return out
}

// Addrs returns the live addresses of one name in one scope, sorted.
func (c *Cache) Addrs(id uint64, name string) []netip.Addr {
	name = Normalize(name)
	if strings.Contains(name, "*") {
		return nil
	}
	out := slices.Collect(maps.Keys(c.Resolve(id, name)))
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

// Names returns the names one scope holds, sorted.
func (c *Cache) Names(id uint64) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.scopes[id]; s != nil {
		return slices.Sorted(maps.Keys(s.names))
	}
	return nil
}

// Len returns the names held in all scopes.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.total
}

// Scopes returns the scopes that have patterns, sorted.
func (c *Cache) Scopes() []uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Sorted(maps.Keys(c.scopes))
}

// Clear drops a scope's names but keeps its patterns.
func (c *Cache) Clear(id uint64) {
	var dropped []Key
	c.mu.Lock()
	if s := c.scopes[id]; s != nil {
		for name := range s.names {
			dropped = append(dropped, Key{id, name})
		}
		for _, k := range dropped {
			c.deleteLocked(k.Scope, k.Name)
		}
	}
	subs := slices.Clone(c.subs)
	c.mu.Unlock()
	notify(subs, dropped)
}

// Expire drops expired addresses and returns the entries left with none, which are dropped too.
func (c *Cache) Expire() (gone []Key) {
	now := c.opts.Now()
	var touched []Key
	c.mu.Lock()
	for id, s := range c.scopes {
		for name, entry := range s.names {
			n := len(entry)
			maps.DeleteFunc(entry, func(_ netip.Addr, exp uint64) bool { return exp <= now })
			if len(entry) == n {
				continue
			}
			touched = append(touched, Key{id, name})
			if len(entry) == 0 {
				gone = append(gone, Key{id, name})
			}
		}
	}
	for _, k := range gone {
		c.deleteLocked(k.Scope, k.Name)
	}
	subs := slices.Clone(c.subs)
	c.mu.Unlock()
	notify(subs, touched)
	sortKeys(gone)
	return gone
}

// Subscribe calls fn, outside the lock, with each entry whose live addresses changed.
func (c *Cache) Subscribe(fn func(Key)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.subs = append(c.subs, fn)
}

func notify(subs []func(Key), keys []Key) {
	sortKeys(keys)
	for _, k := range keys {
		for _, fn := range subs {
			fn(k)
		}
	}
}

func sortKeys(keys []Key) {
	slices.SortFunc(keys, func(a, b Key) int {
		return cmp.Or(cmp.Compare(a.Scope, b.Scope), cmp.Compare(a.Name, b.Name))
	})
}
