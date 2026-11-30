// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package dnscache

import (
	"net/netip"
	"slices"
	"testing"
)

type fakeClock struct{ now uint64 }

func (f *fakeClock) Now() uint64 { return f.now }

func addrs(s ...string) []netip.Addr {
	out := make([]netip.Addr, 0, len(s))
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

func newTestCache(opts Options) (*Cache, *fakeClock) {
	clock := &fakeClock{now: 1000}
	opts.Now = clock.Now
	c := New(opts)
	c.SetInterest("http", []string{"api.anthropic.com", "*.openai.azure.com"})
	return c, clock
}

func TestCacheStoresOnlyWantedNames(t *testing.T) {
	t.Parallel()
	c, _ := newTestCache(Options{})
	if c.Add("pypi.org", addrs("1.1.1.1"), 5000) {
		t.Error("a name nobody asked for reported a change")
	}
	if got := c.Names(); len(got) != 0 {
		t.Errorf("names %v, want none", got)
	}
	if !c.Add("API.anthropic.com.", addrs("1.1.1.1", "::ffff:2.2.2.2"), 5000) {
		t.Error("a first answer reported no change")
	}
	if got, want := c.Addrs("api.anthropic.com"), addrs("1.1.1.1", "2.2.2.2"); !slices.Equal(got, want) {
		t.Errorf("addrs %v, want %v (v4-mapped stored unmapped)", got, want)
	}
}

func TestCacheChangeOnlyOnNewAddress(t *testing.T) {
	t.Parallel()
	c, clock := newTestCache(Options{})
	var notified []string
	c.Subscribe(func(name string) { notified = append(notified, name) })
	c.Add("api.anthropic.com", addrs("1.1.1.1"), 5000)
	if c.Add("api.anthropic.com", addrs("1.1.1.1"), 6000) {
		t.Error("the same address again reported a change")
	}
	if got := c.Entries("api.anthropic.com")[netip.MustParseAddr("1.1.1.1")]; got != 6000 {
		t.Errorf("expiry %d, want the later 6000", got)
	}
	if c.Add("api.anthropic.com", addrs("1.1.1.1"), 2000); c.Entries("api.anthropic.com")[netip.MustParseAddr("1.1.1.1")] != 6000 {
		t.Error("an earlier expiry replaced a later one")
	}
	if !c.Add("api.anthropic.com", addrs("1.1.1.1", "3.3.3.3"), 6000) {
		t.Error("a new address reported no change")
	}
	clock.now = 7000
	if !c.Add("api.anthropic.com", addrs("1.1.1.1"), 9000) {
		t.Error("an address answered again after it expired reported no change")
	}
	if want := []string{"api.anthropic.com", "api.anthropic.com", "api.anthropic.com"}; !slices.Equal(notified, want) {
		t.Errorf("notified %v, want %v", notified, want)
	}
}

func TestCacheExpire(t *testing.T) {
	t.Parallel()
	c, clock := newTestCache(Options{})
	c.Add("api.anthropic.com", addrs("1.1.1.1"), 5000)
	c.Add("api.anthropic.com", addrs("2.2.2.2"), 9000)
	c.Add("a.openai.azure.com", addrs("3.3.3.3"), 5000)
	clock.now = 5000
	if got := c.Addrs("api.anthropic.com"); !slices.Equal(got, addrs("2.2.2.2")) {
		t.Errorf("before the sweep, live addrs %v, want only 2.2.2.2", got)
	}
	gone := c.Expire()
	if !slices.Equal(gone, []string{"a.openai.azure.com"}) {
		t.Errorf("gone %v", gone)
	}
	if got := c.Names(); !slices.Equal(got, []string{"api.anthropic.com"}) {
		t.Errorf("names %v", got)
	}
}

func TestCacheResolve(t *testing.T) {
	t.Parallel()
	c, _ := newTestCache(Options{})
	c.Add("a.openai.azure.com", addrs("3.3.3.3"), 5000)
	c.Add("b.openai.azure.com", addrs("4.4.4.4", "3.3.3.3"), 5000)
	c.Add("api.anthropic.com", addrs("1.1.1.1"), 5000)
	if got, want := c.Resolve("*.openai.azure.com"), addrs("3.3.3.3", "4.4.4.4"); !slices.Equal(got, want) {
		t.Errorf("Resolve(glob) = %v, want %v", got, want)
	}
	if got, want := c.Resolve("api.anthropic.com"), addrs("1.1.1.1"); !slices.Equal(got, want) {
		t.Errorf("Resolve(exact) = %v, want %v", got, want)
	}
}

func TestCacheCapsAndInterest(t *testing.T) {
	t.Parallel()
	c, _ := newTestCache(Options{MaxNames: 2, MaxAddrs: 2})
	c.Add("a.openai.azure.com", addrs("1.1.1.1", "2.2.2.2", "3.3.3.3"), 5000)
	if got := len(c.Addrs("a.openai.azure.com")); got != 2 {
		t.Errorf("%d addresses held, want the cap 2", got)
	}
	c.Add("b.openai.azure.com", addrs("1.1.1.1"), 5000)
	if c.Add("c.openai.azure.com", addrs("1.1.1.1"), 5000) || len(c.Names()) != 2 {
		t.Errorf("names %v, want the cap 2", c.Names())
	}
	var notified []string
	c.Subscribe(func(name string) { notified = append(notified, name) })
	c.SetInterest("http", []string{"b.openai.azure.com"})
	if !slices.Equal(notified, []string{"a.openai.azure.com"}) {
		t.Errorf("notified %v, want the dropped name", notified)
	}
	if got := c.Names(); !slices.Equal(got, []string{"b.openai.azure.com"}) {
		t.Errorf("after the interest narrowed: %v", got)
	}
	c.SetInterest("http", nil)
	if c.Wanted("b.openai.azure.com") || len(c.Names()) != 0 {
		t.Error("an owner with no globs still holds names")
	}
}

func TestHook(t *testing.T) {
	t.Parallel()
	var h Hook
	h.Deliver(Answer{Name: "x"}) // no consumer: nothing happens
	var got []string
	h.Set(func(a Answer) { got = append(got, a.Name) })
	if !h.Active() {
		t.Error("not active after Set")
	}
	h.Deliver(Answer{Name: "x"})
	h.Set(nil)
	h.Deliver(Answer{Name: "y"})
	if !slices.Equal(got, []string{"x"}) {
		t.Errorf("delivered %v", got)
	}
	var nilHook *Hook
	nilHook.Deliver(Answer{})
}
