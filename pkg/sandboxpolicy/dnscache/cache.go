// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

// Package dnscache maps the names sandbox policies care about to the addresses DNS answers gave, per network namespace.
package dnscache

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Answer is one DNS query sent, or one response with A or AAAA records, as the DNS tracer saw it.
type Answer struct {
	// IsQuery: a query the namespace sent; Addrs and TTL are empty.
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
	// LocalPort is the namespace's own port: the source of a query, the destination of a response.
	LocalPort uint16
	// Server is the query's destination, or the address the response came from.
	Server netip.Addr
}

// NodeScope holds names the node resolved itself; every scope's lookups see them.
const NodeScope uint64 = 0

// Default caps.
const (
	DefaultMaxNames         = 16384
	DefaultMaxNodeNames     = 4096
	DefaultMaxNamesPerScope = 64
	DefaultMaxAddrs         = 16
)

// Why Add dropped addresses.
var (
	ErrNodeFull      = errors.New("the name cache's room for namespaces is full")
	ErrNodeScopeFull = errors.New("the name cache's room for the node's own names is full")
	ErrScopeFull     = errors.New("the namespace's share of the name cache is full")
	ErrAddrsFull     = errors.New("the name holds the most addresses it may")
)

// Options configure a Cache.
type Options struct {
	// MaxNames caps the names held in all namespace scopes together (0: DefaultMaxNames).
	MaxNames int
	// MaxNodeNames caps NodeScope on its own, so namespaces never take its room (0: DefaultMaxNodeNames).
	MaxNodeNames int
	// MaxNamesPerScope caps one namespace scope's names (0: DefaultMaxNamesPerScope); NodeScope has only MaxNames.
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

// Cache maps wanted names to addresses per scope, each expiring on the kernel's monotonic clock (ns).
type Cache struct {
	opts Options

	mu       sync.Mutex
	interest map[string][]string
	scopes   map[uint64]map[string]map[netip.Addr]uint64
	// total counts the names of namespace scopes, not NodeScope's.
	total int
	subs  []func(Key)
}

// New returns an empty cache.
func New(opts Options) *Cache {
	if opts.MaxNames <= 0 {
		opts.MaxNames = DefaultMaxNames
	}
	if opts.MaxNodeNames <= 0 {
		opts.MaxNodeNames = DefaultMaxNodeNames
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
	return &Cache{opts: opts, interest: map[string][]string{}, scopes: map[uint64]map[string]map[netip.Addr]uint64{}}
}

// Now returns the current time on the cache's clock.
func (c *Cache) Now() uint64 { return c.opts.Now() }

// SetInterest replaces one owner's globs and drops names nobody wants any more.
func (c *Cache) SetInterest(owner string, globs []string) {
	norm := make([]string, 0, len(globs))
	for _, g := range globs {
		if g = Normalize(g); g != "" {
			norm = append(norm, g)
		}
	}
	slices.Sort(norm)
	norm = slices.Compact(norm)
	var dropped []Key
	c.mu.Lock()
	if len(norm) == 0 {
		delete(c.interest, owner)
	} else {
		c.interest[owner] = norm
	}
	for scope, names := range c.scopes {
		for name := range names {
			if !c.wantedLocked(name) {
				dropped = append(dropped, Key{scope, name})
			}
		}
	}
	for _, k := range dropped {
		c.deleteLocked(k.Scope, k.Name)
	}
	subs := slices.Clone(c.subs)
	c.mu.Unlock()
	notify(subs, dropped)
}

// Wanted reports whether some owner's glob matches name.
func (c *Cache) Wanted(name string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wantedLocked(Normalize(name))
}

func (c *Cache) wantedLocked(name string) bool {
	for _, globs := range c.interest {
		for _, g := range globs {
			if Match(g, name) {
				return true
			}
		}
	}
	return false
}

func (c *Cache) deleteLocked(scope uint64, name string) {
	names := c.scopes[scope]
	if _, ok := names[name]; !ok {
		return
	}
	delete(names, name)
	if scope != NodeScope {
		c.total--
	}
	if len(names) == 0 {
		delete(c.scopes, scope)
	}
}

// Add records a wanted name's addresses in a scope; it returns all its live addresses there, whether one became live, and any drop.
func (c *Cache) Add(scope uint64, name string, addrs []netip.Addr, expiry uint64) (held []netip.Addr, changed bool, err error) {
	name = Normalize(name)
	now := c.opts.Now()
	if name == "" || len(addrs) == 0 || expiry <= now {
		return nil, false, nil
	}
	c.mu.Lock()
	held, changed, touched, err := c.addLocked(scope, name, addrs, expiry, now)
	subs := slices.Clone(c.subs)
	c.mu.Unlock()
	if changed {
		touched = append(touched, Key{scope, name})
	}
	notify(subs, slices.Compact(touched))
	return held, changed, err
}

// addLocked is Add under the lock; touched are the entries whose addresses pruning removed.
func (c *Cache) addLocked(scope uint64, name string, addrs []netip.Addr, expiry, now uint64) (held []netip.Addr, changed bool, touched []Key, err error) {
	if !c.wantedLocked(name) {
		return nil, false, nil, nil
	}
	names := c.scopes[scope]
	entry, ok := names[name]
	if !ok {
		// Expired names still count until Expire runs: drop them before refusing a new one.
		switch {
		case scope == NodeScope && len(names) >= c.opts.MaxNodeNames:
			touched = c.pruneLocked(now, &scope)
		case scope != NodeScope && c.total >= c.opts.MaxNames:
			touched = c.pruneLocked(now, nil)
		case scope != NodeScope && len(names) >= c.opts.MaxNamesPerScope:
			touched = c.pruneLocked(now, &scope)
		}
		names = c.scopes[scope]
		switch {
		case scope == NodeScope && len(names) >= c.opts.MaxNodeNames:
			return nil, false, touched, fmt.Errorf("%s: %w", name, ErrNodeScopeFull)
		case scope != NodeScope && c.total >= c.opts.MaxNames:
			return nil, false, touched, fmt.Errorf("%s: %w", name, ErrNodeFull)
		case scope != NodeScope && len(names) >= c.opts.MaxNamesPerScope:
			return nil, false, touched, fmt.Errorf("%s: %w", name, ErrScopeFull)
		}
		if names == nil {
			names = map[string]map[netip.Addr]uint64{}
			c.scopes[scope] = names
		}
		entry = map[netip.Addr]uint64{}
		names[name] = entry
		if scope != NodeScope {
			c.total++
		}
	}
	if len(entry)+len(addrs) > c.opts.MaxAddrs {
		n := len(entry)
		maps.DeleteFunc(entry, func(_ netip.Addr, exp uint64) bool { return exp <= now })
		if len(entry) < n {
			touched = append(touched, Key{scope, name})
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
	for a, exp := range entry {
		if exp > now {
			held = append(held, a)
		}
	}
	slices.SortFunc(held, func(a, b netip.Addr) int { return a.Compare(b) })
	if len(entry) == 0 {
		c.deleteLocked(scope, name)
	}
	if dropped > 0 {
		err = fmt.Errorf("%s: %d address(es): %w", name, dropped, ErrAddrsFull)
	}
	return held, changed, touched, err
}

// pruneLocked drops expired addresses, and names left with none, in one scope or all of them.
func (c *Cache) pruneLocked(now uint64, only *uint64) (touched []Key) {
	for scope, names := range c.scopes {
		if only != nil && scope != *only {
			continue
		}
		for name, entry := range names {
			n := len(entry)
			maps.DeleteFunc(entry, func(_ netip.Addr, exp uint64) bool { return exp <= now })
			if len(entry) < n {
				touched = append(touched, Key{scope, name})
			}
			if len(entry) == 0 {
				c.deleteLocked(scope, name)
			}
		}
	}
	return touched
}

// Entries returns the live addresses of name in one scope, with their expiries.
func (c *Cache) Entries(scope uint64, name string) map[netip.Addr]uint64 {
	name = Normalize(name)
	now := c.opts.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[netip.Addr]uint64{}
	for a, exp := range c.scopes[scope][name] {
		if exp > now {
			out[a] = exp
		}
	}
	return out
}

// Addrs returns the live addresses of name in one scope, sorted.
func (c *Cache) Addrs(scope uint64, name string) []netip.Addr {
	out := slices.Collect(maps.Keys(c.Entries(scope, name)))
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

// Resolve returns the live addresses of every name glob matches in scope or NodeScope, sorted.
func (c *Cache) Resolve(scope uint64, glob string) []netip.Addr {
	now := c.opts.Now()
	set := map[netip.Addr]bool{}
	c.mu.Lock()
	for _, s := range []uint64{scope, NodeScope} {
		for name, entry := range c.scopes[s] {
			if !Match(glob, name) {
				continue
			}
			for a, exp := range entry {
				if exp > now {
					set[a] = true
				}
			}
		}
	}
	c.mu.Unlock()
	out := slices.Collect(maps.Keys(set))
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

// Names returns the names one scope holds, sorted.
func (c *Cache) Names(scope uint64) []string {
	c.mu.Lock()
	out := slices.Collect(maps.Keys(c.scopes[scope]))
	c.mu.Unlock()
	slices.Sort(out)
	return out
}

// Scopes returns the scopes that hold names, sorted.
func (c *Cache) Scopes() []uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Sorted(maps.Keys(c.scopes))
}

// DropScope removes every name of a scope, for a namespace that is gone.
func (c *Cache) DropScope(scope uint64) {
	var dropped []Key
	c.mu.Lock()
	for name := range c.scopes[scope] {
		dropped = append(dropped, Key{scope, name})
	}
	for _, k := range dropped {
		c.deleteLocked(k.Scope, k.Name)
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
	for scope, names := range c.scopes {
		for name, entry := range names {
			n := len(entry)
			maps.DeleteFunc(entry, func(_ netip.Addr, exp uint64) bool { return exp <= now })
			if len(entry) == n {
				continue
			}
			touched = append(touched, Key{scope, name})
			if len(entry) == 0 {
				gone = append(gone, Key{scope, name})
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
