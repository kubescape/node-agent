// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package dnscache

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"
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

const podA, podB uint64 = 11, 22

func newTestCache(opts Options) (*Cache, *fakeClock) {
	clock := &fakeClock{now: 1000}
	opts.Now = clock.Now
	c := New(opts)
	c.SetInterest(podA, []string{"db.example.com", "*.mongodb.net"})
	c.SetInterest(podB, []string{"*.mongodb.net"})
	return c, clock
}

func TestCacheStoresOnlyTheScopesOwnNames(t *testing.T) {
	t.Parallel()
	c, _ := newTestCache(Options{})
	if changed, _ := c.Add(podA, "pypi.org", addrs("1.1.1.1"), 5000); changed {
		t.Error("a name the pod did not ask for reported a change")
	}
	// Pod B asked only for the wildcard: pod A's exact name is not kept for it.
	if changed, _ := c.Add(podB, "db.example.com", addrs("1.1.1.1"), 5000); changed || len(c.Names(podB)) != 0 {
		t.Error("a name another pod asked for was kept in pod B's scope")
	}
	// A scope that asked for nothing does not exist and keeps nothing.
	if changed, _ := c.Add(99, "a.mongodb.net", addrs("1.1.1.1"), 5000); changed || slices.Contains(c.Scopes(), 99) {
		t.Error("an answer was kept for a scope with no patterns")
	}
	changed, err := c.Add(podA, "DB.example.com.", addrs("1.1.1.1", "::ffff:2.2.2.2"), 5000)
	if !changed || err != nil {
		t.Errorf("first answer: changed %v err %v", changed, err)
	}
	if got, want := c.Addrs(podA, "db.example.com"), addrs("1.1.1.1", "2.2.2.2"); !slices.Equal(got, want) {
		t.Errorf("addrs %v, want %v (v4-mapped stored unmapped)", got, want)
	}
}

func TestCacheScopesAreSeparate(t *testing.T) {
	t.Parallel()
	c, _ := newTestCache(Options{})
	_, _ = c.Add(podA, "a.mongodb.net", addrs("6.6.6.6"), 5000)
	if got := c.Resolve(podB, "*.mongodb.net"); len(got) != 0 {
		t.Errorf("pod B resolves %v from pod A's answer", got)
	}
	if got := c.Resolve(podA, "*.mongodb.net"); len(got) != 1 {
		t.Errorf("pod A resolves %v", got)
	}
}

func TestCacheWantedAnywhere(t *testing.T) {
	t.Parallel()
	c, _ := newTestCache(Options{})
	for name, want := range map[string]bool{
		"db.example.com": true, "DB.EXAMPLE.COM.": true, "a.mongodb.net": true,
		"a.b.mongodb.net": true, "cluster0-shard-00-00.abcde.mongodb.net": true,
		"mongodb.net": false, "net": false, "evilmongodb.net": false, "pypi.org": false, "x.db.example.com": false,
	} {
		if got := c.WantedAnywhere(name); got != want {
			t.Errorf("WantedAnywhere(%q) = %v, want %v", name, got, want)
		}
	}
	c.SetInterest(podA, nil)
	c.SetInterest(podB, nil)
	if c.WantedAnywhere("a.mongodb.net") || len(c.Scopes()) != 0 {
		t.Error("names still wanted after every scope dropped its patterns")
	}
}

func TestCacheChangeOnlyOnNewAddress(t *testing.T) {
	t.Parallel()
	c, clock := newTestCache(Options{})
	var notified []Key
	c.Subscribe(func(k Key) { notified = append(notified, k) })
	_, _ = c.Add(podA, "db.example.com", addrs("1.1.1.1"), 5000)
	if changed, _ := c.Add(podA, "db.example.com", addrs("1.1.1.1"), 6000); changed {
		t.Error("the same address again reported a change")
	}
	if got := c.Resolve(podA, "db.example.com")[netip.MustParseAddr("1.1.1.1")]; got != 6000 {
		t.Errorf("expiry %d, want the later 6000", got)
	}
	if _, _ = c.Add(podA, "db.example.com", addrs("1.1.1.1"), 2000); c.Resolve(podA, "db.example.com")[netip.MustParseAddr("1.1.1.1")] != 6000 {
		t.Error("an earlier expiry replaced a later one")
	}
	if changed, _ := c.Add(podA, "db.example.com", addrs("1.1.1.1", "3.3.3.3"), 6000); !changed {
		t.Error("a new address reported no change")
	}
	clock.now = 7000
	if changed, _ := c.Add(podA, "db.example.com", addrs("1.1.1.1"), 9000); !changed {
		t.Error("an address answered again after it expired reported no change")
	}
	k := Key{podA, "db.example.com"}
	if want := []Key{k, k, k}; !slices.Equal(notified, want) {
		t.Errorf("notified %v, want %v", notified, want)
	}
}

func TestCacheRefusesExpiredOrInvalid(t *testing.T) {
	t.Parallel()
	c, _ := newTestCache(Options{})
	if changed, _ := c.Add(podA, "db.example.com", addrs("1.1.1.1"), 1000); changed {
		t.Error("an answer already expired was kept")
	}
	if changed, _ := c.Add(podA, "db.example.com", []netip.Addr{{}}, 5000); changed || len(c.Names(podA)) != 0 {
		t.Error("an invalid address was kept")
	}
	if changed, _ := c.Add(podA, "a_b.mongodb.net", addrs("1.1.1.1"), 5000); changed {
		t.Error("a name that is not a hostname was kept")
	}
}

func TestCacheExpire(t *testing.T) {
	t.Parallel()
	c, clock := newTestCache(Options{})
	_, _ = c.Add(podA, "db.example.com", addrs("1.1.1.1"), 5000)
	_, _ = c.Add(podA, "db.example.com", addrs("2.2.2.2"), 9000)
	_, _ = c.Add(podA, "a.mongodb.net", addrs("3.3.3.3"), 5000)
	clock.now = 5000
	if got := c.Addrs(podA, "db.example.com"); !slices.Equal(got, addrs("2.2.2.2")) {
		t.Errorf("before the sweep, live addrs %v, want only 2.2.2.2", got)
	}
	if gone := c.Expire(); !slices.Equal(gone, []Key{{podA, "a.mongodb.net"}}) {
		t.Errorf("gone %v", gone)
	}
	if got := c.Names(podA); !slices.Equal(got, []string{"db.example.com"}) {
		t.Errorf("names %v", got)
	}
	if c.Len() != 1 {
		t.Errorf("Len %d, want 1", c.Len())
	}
}

func TestCacheResolveWildcard(t *testing.T) {
	t.Parallel()
	c, _ := newTestCache(Options{})
	_, _ = c.Add(podA, "a.mongodb.net", addrs("3.3.3.3"), 5000)
	_, _ = c.Add(podA, "b.mongodb.net", addrs("4.4.4.4", "3.3.3.3"), 6000)
	got := c.Resolve(podA, "*.mongodb.net")
	if len(got) != 2 || got[netip.MustParseAddr("3.3.3.3")] != 6000 {
		t.Errorf("Resolve(wildcard) = %v, want both addresses, the shared one with the later expiry", got)
	}
	if c.Addrs(podA, "*.mongodb.net") != nil {
		t.Error("Addrs took a wildcard")
	}
}

func TestCacheCapsReportDrops(t *testing.T) {
	t.Parallel()
	c, _ := newTestCache(Options{MaxNames: 3, MaxNamesPerScope: 2, MaxAddrs: 2})
	changed, err := c.Add(podA, "a.mongodb.net", addrs("1.1.1.1", "2.2.2.2", "3.3.3.3"), 5000)
	if !changed || !errors.Is(err, ErrAddrsFull) || len(c.Addrs(podA, "a.mongodb.net")) != 2 {
		t.Errorf("changed %v err %v, want 2 held and ErrAddrsFull", changed, err)
	}
	_, _ = c.Add(podA, "b.mongodb.net", addrs("1.1.1.1"), 5000)
	if _, err := c.Add(podA, "c.mongodb.net", addrs("1.1.1.1"), 5000); !errors.Is(err, ErrScopeFull) {
		t.Errorf("err %v, want ErrScopeFull past the per-scope cap", err)
	}
	_, _ = c.Add(podB, "d.mongodb.net", addrs("1.1.1.1"), 5000)
	if _, err := c.Add(podB, "f.mongodb.net", addrs("1.1.1.1"), 5000); !errors.Is(err, ErrNodeFull) {
		t.Errorf("err %v, want ErrNodeFull once the scopes hold MaxNames", err)
	}
}

// One pod resolving random names under its wildcard fills only its own share.
func TestCacheWildcardFloodStaysInItsScope(t *testing.T) {
	t.Parallel()
	c, _ := newTestCache(Options{MaxNamesPerScope: 8})
	for i := range 1000 {
		_, _ = c.Add(podB, fmt.Sprintf("r%d.mongodb.net", i), addrs("6.6.6.6"), 5000)
	}
	if n := len(c.Names(podB)); n != 8 {
		t.Errorf("pod B holds %d names, want its cap of 8", n)
	}
	if changed, err := c.Add(podA, "db.example.com", addrs("1.1.1.1"), 5000); !changed || err != nil {
		t.Errorf("pod A refused after pod B's flood: %v", err)
	}
}

func TestCacheInterest(t *testing.T) {
	t.Parallel()
	c, _ := newTestCache(Options{})
	_, _ = c.Add(podA, "a.mongodb.net", addrs("1.1.1.1"), 5000)
	_, _ = c.Add(podA, "db.example.com", addrs("1.1.1.1"), 5000)
	var notified []Key
	c.Subscribe(func(k Key) { notified = append(notified, k) })
	c.SetInterest(podA, []string{"db.example.com"})
	if !slices.Equal(notified, []Key{{podA, "a.mongodb.net"}}) {
		t.Errorf("notified %v, want the dropped name", notified)
	}
	if got := c.Names(podA); !slices.Equal(got, []string{"db.example.com"}) {
		t.Errorf("after the interest narrowed: %v", got)
	}
	notified = nil
	c.SetInterest(podA, nil)
	if c.Wanted(podA, "db.example.com") || len(c.Names(podA)) != 0 || c.Len() != 0 {
		t.Errorf("a scope with no patterns still holds names (total %d)", c.Len())
	}
	if !slices.Equal(notified, []Key{{podA, "db.example.com"}}) {
		t.Errorf("notified %v, want the names of the dropped scope", notified)
	}
}

func TestCacheClearKeepsPatterns(t *testing.T) {
	t.Parallel()
	c, _ := newTestCache(Options{})
	_, _ = c.Add(podA, "a.mongodb.net", addrs("1.1.1.1"), 5000)
	var notified []Key
	c.Subscribe(func(k Key) { notified = append(notified, k) })
	c.Clear(podA)
	if len(c.Names(podA)) != 0 || !c.Wanted(podA, "a.mongodb.net") || len(notified) != 1 {
		t.Errorf("after Clear: names %v wanted %v notified %v", c.Names(podA), c.Wanted(podA, "a.mongodb.net"), notified)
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

// Set(nil) returns only after a running consumer call has returned, so Close can release what the consumer writes to.
func TestHookSetWaitsForRunningCall(t *testing.T) {
	t.Parallel()
	var h Hook
	entered, release := make(chan struct{}), make(chan struct{})
	h.Set(func(Answer) { close(entered); <-release })
	go h.Deliver(Answer{})
	<-entered
	done := make(chan struct{})
	go func() { h.Set(nil); close(done) }()
	select {
	case <-done:
		t.Fatal("Set(nil) returned while the consumer was still running")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Set(nil) did not return after the consumer did")
	}
}

func TestCacheCapsIgnoreExpiredEntries(t *testing.T) {
	t.Parallel()
	c, clock := newTestCache(Options{MaxNames: 2, MaxNamesPerScope: 1, MaxAddrs: 1})
	_, _ = c.Add(podA, "a.mongodb.net", addrs("1.1.1.1"), 2000)
	_, _ = c.Add(podB, "b.mongodb.net", addrs("1.1.1.1"), 2000)
	clock.now = 3000 // both expired, no Expire ran
	if _, err := c.Add(podA, "a.mongodb.net", addrs("2.2.2.2"), 9000); err != nil || !slices.Equal(c.Addrs(podA, "a.mongodb.net"), addrs("2.2.2.2")) {
		t.Errorf("err %v: an expired address took the name's only slot", err)
	}
	if _, err := c.Add(podA, "c.mongodb.net", addrs("3.3.3.3"), 9000); !errors.Is(err, ErrScopeFull) {
		t.Errorf("err %v, want the live name to keep the scope full", err)
	}
	clock.now = 10000
	if _, err := c.Add(podA, "c.mongodb.net", addrs("3.3.3.3"), 19000); err != nil {
		t.Errorf("err %v: an expired name took the scope's only slot", err)
	}
	if _, err := c.Add(podB, "d.mongodb.net", addrs("4.4.4.4"), 19000); err != nil {
		t.Errorf("err %v: expired names filled the node cap", err)
	}
}

func TestCachePruningNotifies(t *testing.T) {
	t.Parallel()
	c, clock := newTestCache(Options{MaxNames: 1, MaxAddrs: 1})
	var notified []Key
	c.Subscribe(func(k Key) { notified = append(notified, k) })
	_, _ = c.Add(podA, "a.mongodb.net", addrs("1.1.1.1"), 2000)
	clock.now = 3000
	notified = nil
	_, _ = c.Add(podA, "b.mongodb.net", addrs("2.2.2.2"), 9000)
	if !slices.Equal(notified, []Key{{podA, "a.mongodb.net"}, {podA, "b.mongodb.net"}}) {
		t.Errorf("notified %v, want the pruned name and the new one", notified)
	}
}
