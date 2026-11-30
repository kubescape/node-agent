// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

// Package dnscache maps the names sandbox policies care about to the addresses DNS answers on the node gave.
package dnscache

import (
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Answer is one DNS response with A or AAAA records, as the DNS tracer saw it.
type Answer struct {
	// Name is the question name.
	Name  string
	Addrs []netip.Addr
	// TTL is the lowest TTL of the A and AAAA records; HasTTL is false when
	// the tracer could not read it.
	TTL    time.Duration
	HasTTL bool
}

// Default caps.
const (
	DefaultMaxNames = 4096
	DefaultMaxAddrs = 32
)

// Options configure a Cache.
type Options struct {
	// MaxNames caps the names held (0: DefaultMaxNames); a new name past it is dropped.
	MaxNames int
	// MaxAddrs caps the addresses held per name (0: DefaultMaxAddrs).
	MaxAddrs int
	// Now returns the time on the clock of the expiries (nil: MonoNow).
	Now func() uint64
}

// Cache maps wanted names to addresses, each expiring on the kernel's monotonic clock (ns).
type Cache struct {
	opts Options

	mu       sync.Mutex
	interest map[string][]string
	names    map[string]map[netip.Addr]uint64
	subs     []func(name string)
}

// New returns an empty cache.
func New(opts Options) *Cache {
	if opts.MaxNames <= 0 {
		opts.MaxNames = DefaultMaxNames
	}
	if opts.MaxAddrs <= 0 {
		opts.MaxAddrs = DefaultMaxAddrs
	}
	if opts.Now == nil {
		opts.Now = MonoNow
	}
	return &Cache{opts: opts, interest: map[string][]string{}, names: map[string]map[netip.Addr]uint64{}}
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
	var dropped []string
	c.mu.Lock()
	if len(norm) == 0 {
		delete(c.interest, owner)
	} else {
		c.interest[owner] = norm
	}
	for name := range c.names {
		if !c.wantedLocked(name) {
			delete(c.names, name)
			dropped = append(dropped, name)
		}
	}
	subs := slices.Clone(c.subs)
	c.mu.Unlock()
	slices.Sort(dropped)
	for _, name := range dropped {
		for _, fn := range subs {
			fn(name)
		}
	}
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

// Add records addresses for a wanted name; changed means an address became live.
func (c *Cache) Add(name string, addrs []netip.Addr, expiry uint64) (changed bool) {
	name = Normalize(name)
	now := c.opts.Now()
	if name == "" || len(addrs) == 0 || expiry <= now {
		return false
	}
	c.mu.Lock()
	if !c.wantedLocked(name) {
		c.mu.Unlock()
		return false
	}
	entry, ok := c.names[name]
	if !ok {
		if len(c.names) >= c.opts.MaxNames {
			c.mu.Unlock()
			return false
		}
		entry = map[netip.Addr]uint64{}
		c.names[name] = entry
	}
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		a = a.Unmap()
		old, had := entry[a]
		if !had && len(entry) >= c.opts.MaxAddrs {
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
		delete(c.names, name)
	}
	subs := slices.Clone(c.subs)
	c.mu.Unlock()
	if changed {
		for _, fn := range subs {
			fn(name)
		}
	}
	return changed
}

// Entries returns the live addresses of name with their expiries.
func (c *Cache) Entries(name string) map[netip.Addr]uint64 {
	name = Normalize(name)
	now := c.opts.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[netip.Addr]uint64{}
	for a, exp := range c.names[name] {
		if exp > now {
			out[a] = exp
		}
	}
	return out
}

// Addrs returns the live addresses of name, sorted.
func (c *Cache) Addrs(name string) []netip.Addr {
	out := slices.Collect(maps.Keys(c.Entries(name)))
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

// Resolve returns the live addresses of every name that glob matches, sorted.
func (c *Cache) Resolve(glob string) []netip.Addr {
	now := c.opts.Now()
	set := map[netip.Addr]bool{}
	c.mu.Lock()
	for name, entry := range c.names {
		if !Match(glob, name) {
			continue
		}
		for a, exp := range entry {
			if exp > now {
				set[a] = true
			}
		}
	}
	c.mu.Unlock()
	out := slices.Collect(maps.Keys(set))
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

// Names returns the names held, sorted.
func (c *Cache) Names() []string {
	c.mu.Lock()
	out := slices.Collect(maps.Keys(c.names))
	c.mu.Unlock()
	slices.Sort(out)
	return out
}

// Expire drops expired addresses and returns the names left with none, which are dropped too.
func (c *Cache) Expire() (gone []string) {
	now := c.opts.Now()
	var touched []string
	c.mu.Lock()
	for name, entry := range c.names {
		n := len(entry)
		maps.DeleteFunc(entry, func(_ netip.Addr, exp uint64) bool { return exp <= now })
		if len(entry) == n {
			continue
		}
		touched = append(touched, name)
		if len(entry) == 0 {
			delete(c.names, name)
			gone = append(gone, name)
		}
	}
	subs := slices.Clone(c.subs)
	c.mu.Unlock()
	slices.Sort(touched)
	slices.Sort(gone)
	for _, name := range touched {
		for _, fn := range subs {
			fn(name)
		}
	}
	return gone
}

// Subscribe calls fn, outside the lock, with each name whose live addresses changed.
func (c *Cache) Subscribe(fn func(name string)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.subs = append(c.subs, fn)
}
