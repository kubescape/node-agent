// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package dnscache

import (
	"errors"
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

const podA, podB uint64 = 11, 22

func TestCacheStoresOnlyWantedNames(t *testing.T) {
	t.Parallel()
	c, _ := newTestCache(Options{})
	if _, changed, _ := c.Add(podA, "pypi.org", addrs("1.1.1.1"), 5000); changed {
		t.Error("a name nobody asked for reported a change")
	}
	if got := c.Names(podA); len(got) != 0 {
		t.Errorf("names %v, want none", got)
	}
	held, changed, err := c.Add(podA, "API.anthropic.com.", addrs("1.1.1.1", "::ffff:2.2.2.2"), 5000)
	if !changed || err != nil || len(held) != 2 {
		t.Errorf("first answer: held %v changed %v err %v", held, changed, err)
	}
	if got, want := c.Addrs(podA, "api.anthropic.com"), addrs("1.1.1.1", "2.2.2.2"); !slices.Equal(got, want) {
		t.Errorf("addrs %v, want %v (v4-mapped stored unmapped)", got, want)
	}
}

func TestCacheScopesAreSeparate(t *testing.T) {
	t.Parallel()
	c, _ := newTestCache(Options{})
	_, _, _ = c.Add(podA, "api.anthropic.com", addrs("6.6.6.6"), 5000)
	_, _, _ = c.Add(NodeScope, "api.anthropic.com", addrs("1.1.1.1"), 5000)
	if got := c.Addrs(podB, "api.anthropic.com"); len(got) != 0 {
		t.Errorf("pod B's scope holds %v, want nothing from pod A's answer", got)
	}
	if got, want := c.Resolve(podB, "api.anthropic.com"), addrs("1.1.1.1"); !slices.Equal(got, want) {
		t.Errorf("Resolve in pod B's scope = %v, want only the node's %v", got, want)
	}
	if got, want := c.Resolve(podA, "api.anthropic.com"), addrs("1.1.1.1", "6.6.6.6"); !slices.Equal(got, want) {
		t.Errorf("Resolve in pod A's scope = %v, want its own and the node's %v", got, want)
	}
	c.DropScope(podA)
	if got := c.Scopes(); !slices.Equal(got, []uint64{NodeScope}) {
		t.Errorf("scopes after DropScope %v", got)
	}
}

func TestCacheChangeOnlyOnNewAddress(t *testing.T) {
	t.Parallel()
	c, clock := newTestCache(Options{})
	var notified []Key
	c.Subscribe(func(k Key) { notified = append(notified, k) })
	_, _, _ = c.Add(podA, "api.anthropic.com", addrs("1.1.1.1"), 5000)
	if _, changed, _ := c.Add(podA, "api.anthropic.com", addrs("1.1.1.1"), 6000); changed {
		t.Error("the same address again reported a change")
	}
	if got := c.Entries(podA, "api.anthropic.com")[netip.MustParseAddr("1.1.1.1")]; got != 6000 {
		t.Errorf("expiry %d, want the later 6000", got)
	}
	if _, _, _ = c.Add(podA, "api.anthropic.com", addrs("1.1.1.1"), 2000); c.Entries(podA, "api.anthropic.com")[netip.MustParseAddr("1.1.1.1")] != 6000 {
		t.Error("an earlier expiry replaced a later one")
	}
	if _, changed, _ := c.Add(podA, "api.anthropic.com", addrs("1.1.1.1", "3.3.3.3"), 6000); !changed {
		t.Error("a new address reported no change")
	}
	clock.now = 7000
	if _, changed, _ := c.Add(podA, "api.anthropic.com", addrs("1.1.1.1"), 9000); !changed {
		t.Error("an address answered again after it expired reported no change")
	}
	k := Key{podA, "api.anthropic.com"}
	if want := []Key{k, k, k}; !slices.Equal(notified, want) {
		t.Errorf("notified %v, want %v", notified, want)
	}
}

func TestCacheExpire(t *testing.T) {
	t.Parallel()
	c, clock := newTestCache(Options{})
	_, _, _ = c.Add(podA, "api.anthropic.com", addrs("1.1.1.1"), 5000)
	_, _, _ = c.Add(podA, "api.anthropic.com", addrs("2.2.2.2"), 9000)
	_, _, _ = c.Add(podA, "a.openai.azure.com", addrs("3.3.3.3"), 5000)
	clock.now = 5000
	if got := c.Addrs(podA, "api.anthropic.com"); !slices.Equal(got, addrs("2.2.2.2")) {
		t.Errorf("before the sweep, live addrs %v, want only 2.2.2.2", got)
	}
	if gone := c.Expire(); !slices.Equal(gone, []Key{{podA, "a.openai.azure.com"}}) {
		t.Errorf("gone %v", gone)
	}
	if got := c.Names(podA); !slices.Equal(got, []string{"api.anthropic.com"}) {
		t.Errorf("names %v", got)
	}
}

func TestCacheResolveGlob(t *testing.T) {
	t.Parallel()
	c, _ := newTestCache(Options{})
	_, _, _ = c.Add(podA, "a.openai.azure.com", addrs("3.3.3.3"), 5000)
	_, _, _ = c.Add(podA, "b.openai.azure.com", addrs("4.4.4.4", "3.3.3.3"), 5000)
	if got, want := c.Resolve(podA, "*.openai.azure.com"), addrs("3.3.3.3", "4.4.4.4"); !slices.Equal(got, want) {
		t.Errorf("Resolve(glob) = %v, want %v", got, want)
	}
}

func TestCacheCapsReportDrops(t *testing.T) {
	t.Parallel()
	c, _ := newTestCache(Options{MaxNames: 3, MaxNodeNames: 1, MaxNamesPerScope: 2, MaxAddrs: 2})
	held, _, err := c.Add(podA, "a.openai.azure.com", addrs("1.1.1.1", "2.2.2.2", "3.3.3.3"), 5000)
	if len(held) != 2 || !errors.Is(err, ErrAddrsFull) {
		t.Errorf("held %v err %v, want 2 held and ErrAddrsFull", held, err)
	}
	_, _, _ = c.Add(podA, "b.openai.azure.com", addrs("1.1.1.1"), 5000)
	if _, _, err := c.Add(podA, "c.openai.azure.com", addrs("1.1.1.1"), 5000); !errors.Is(err, ErrScopeFull) {
		t.Errorf("err %v, want ErrScopeFull past the per-scope cap", err)
	}
	_, _, _ = c.Add(podB, "d.openai.azure.com", addrs("1.1.1.1"), 5000)
	if _, _, err := c.Add(podB, "f.openai.azure.com", addrs("1.1.1.1"), 5000); !errors.Is(err, ErrNodeFull) {
		t.Errorf("err %v, want ErrNodeFull once namespaces hold MaxNames", err)
	}
	// The node's own names have their own room: full namespaces never refuse them.
	if _, _, err := c.Add(NodeScope, "api.anthropic.com", addrs("1.1.1.1"), 5000); err != nil {
		t.Errorf("node scope refused while namespaces are full: %v", err)
	}
	if _, _, err := c.Add(NodeScope, "e.openai.azure.com", addrs("1.1.1.1"), 5000); !errors.Is(err, ErrNodeScopeFull) {
		t.Errorf("err %v, want ErrNodeScopeFull past the node scope's own cap", err)
	}
}

func TestCacheInterest(t *testing.T) {
	t.Parallel()
	c, _ := newTestCache(Options{})
	_, _, _ = c.Add(podA, "a.openai.azure.com", addrs("1.1.1.1"), 5000)
	_, _, _ = c.Add(podA, "b.openai.azure.com", addrs("1.1.1.1"), 5000)
	var notified []Key
	c.Subscribe(func(k Key) { notified = append(notified, k) })
	c.SetInterest("http", []string{"b.openai.azure.com"})
	if !slices.Equal(notified, []Key{{podA, "a.openai.azure.com"}}) {
		t.Errorf("notified %v, want the dropped name", notified)
	}
	if got := c.Names(podA); !slices.Equal(got, []string{"b.openai.azure.com"}) {
		t.Errorf("after the interest narrowed: %v", got)
	}
	c.SetInterest("http", nil)
	if c.Wanted("b.openai.azure.com") || len(c.Names(podA)) != 0 || c.total != 0 {
		t.Errorf("an owner with no globs still holds names (total %d)", c.total)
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

func TestCacheAddReturnsTheMergedSet(t *testing.T) {
	t.Parallel()
	c, _ := newTestCache(Options{})
	_, _, _ = c.Add(podA, "api.anthropic.com", addrs("1.1.1.1"), 5000)
	held, _, _ := c.Add(podA, "api.anthropic.com", addrs("2.2.2.2", "2.2.2.2"), 5000)
	if want := addrs("1.1.1.1", "2.2.2.2"); !slices.Equal(held, want) {
		t.Errorf("held %v, want every address the name holds, once: %v", held, want)
	}
}

func TestCacheCapsIgnoreExpiredEntries(t *testing.T) {
	t.Parallel()
	c, clock := newTestCache(Options{MaxNames: 2, MaxNamesPerScope: 1, MaxAddrs: 1})
	_, _, _ = c.Add(podA, "a.openai.azure.com", addrs("1.1.1.1"), 2000)
	_, _, _ = c.Add(podB, "b.openai.azure.com", addrs("1.1.1.1"), 2000)
	clock.now = 3000 // both expired, no Expire ran
	if held, _, err := c.Add(podA, "a.openai.azure.com", addrs("2.2.2.2"), 9000); err != nil || !slices.Equal(held, addrs("2.2.2.2")) {
		t.Errorf("held %v err %v: an expired address took the name's only slot", held, err)
	}
	if _, _, err := c.Add(podA, "c.openai.azure.com", addrs("3.3.3.3"), 9000); !errors.Is(err, ErrScopeFull) {
		t.Errorf("err %v, want the live name to keep the scope full", err)
	}
	clock.now = 10000
	if _, _, err := c.Add(podA, "c.openai.azure.com", addrs("3.3.3.3"), 19000); err != nil {
		t.Errorf("err %v: an expired name took the scope's only slot", err)
	}
	if _, _, err := c.Add(podB, "d.openai.azure.com", addrs("4.4.4.4"), 19000); err != nil {
		t.Errorf("err %v: expired names filled the node cap", err)
	}
}

func TestCachePruningNotifies(t *testing.T) {
	t.Parallel()
	c, clock := newTestCache(Options{MaxNames: 1, MaxAddrs: 1})
	var notified []Key
	c.Subscribe(func(k Key) { notified = append(notified, k) })
	_, _, _ = c.Add(podA, "a.openai.azure.com", addrs("1.1.1.1"), 2000)
	clock.now = 3000
	notified = nil
	_, _, _ = c.Add(podA, "b.openai.azure.com", addrs("2.2.2.2"), 9000)
	if !slices.Equal(notified, []Key{{podA, "a.openai.azure.com"}, {podA, "b.openai.azure.com"}}) {
		t.Errorf("notified %v, want the pruned name and the new one", notified)
	}
	// Refreshing a live address while an expired one is pruned is still a change to report.
	c2, clock2 := newTestCache(Options{MaxAddrs: 2})
	var notified2 []Key
	c2.Subscribe(func(k Key) { notified2 = append(notified2, k) })
	_, _, _ = c2.Add(podA, "b.openai.azure.com", addrs("1.1.1.1"), 2000)
	_, _, _ = c2.Add(podA, "b.openai.azure.com", addrs("2.2.2.2"), 9000)
	clock2.now = 3000
	notified2 = nil
	_, _, _ = c2.Add(podA, "b.openai.azure.com", addrs("2.2.2.2"), 9500)
	if !slices.Equal(notified2, []Key{{podA, "b.openai.azure.com"}}) {
		t.Errorf("notified %v, want the name whose expired address was pruned", notified2)
	}
}
