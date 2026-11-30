// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/dnscache"
)

// set returns one binding's AI set.
func (m *fakeMaps) set(b uint32) map[netip.Addr]uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[netip.Addr]uint64{}
	for k, v := range m.ai {
		if k.Binding == b {
			out[k.Addr] = v
		}
	}
	return out
}

type feedEnv struct {
	t     *testing.T
	maps  *fakeMaps
	clock uint64
	feed  *Feed
	posts []Sighting
	fail  bool
	dns   map[string][]netip.Addr
}

const sec = uint64(time.Second)

func newFeedEnv(t *testing.T) *feedEnv {
	t.Helper()
	e := &feedEnv{t: t, maps: newFakeMaps(), clock: 1000 * sec, dns: map[string][]netip.Addr{}}
	cache := dnscache.New(dnscache.Options{Now: func() uint64 { return e.clock }})
	e.feed = NewFeed(FeedOptions{
		Maps: e.maps, Cache: cache, MinTTL: 30 * time.Second, FixedTTL: 5 * time.Minute,
		Post: func(_ context.Context, s Sighting) error {
			if e.fail {
				return errors.New("node controller down")
			}
			e.posts = append(e.posts, s)
			return nil
		},
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			if a, ok := e.dns[host]; ok {
				return a, nil
			}
			return nil, errors.New("no such host")
		},
	})
	return e
}

func feedPod(uid string, exact, patterns, passthrough []string) Pod {
	return Pod{UID: uid, Namespace: "ns", Name: uid, Prepared: "aa11", PodCgroup: 1,
		Policies: []Policy{{Ref: PolicyRef{UID: "p-" + uid, Generation: 1}, ExactHosts: exact, HostPatterns: patterns, Passthrough: passthrough}}}
}

// bind makes the feed see pods as bound under the given ids, as Apply and Refresh do.
func (e *feedEnv) bind(pods map[uint32]Pod) {
	e.t.Helper()
	var states []PodState
	for id, pod := range pods {
		if err := e.feed.Prime(id, pod); err != nil {
			e.t.Fatal(err)
		}
		states = append(states, PodState{Pod: pod, BindingID: id, Decision: Decision{Bound: true}})
	}
	e.feed.SetBindings(states)
}

func (e *feedEnv) answer(name string, ttl time.Duration, addrs ...string) {
	a := dnscache.Answer{Name: name, TTL: ttl, HasTTL: true}
	for _, s := range addrs {
		a.Addrs = append(a.Addrs, netip.MustParseAddr(s))
	}
	e.feed.Answer(a)
}

func (e *feedEnv) post() {
	e.t.Helper()
	_ = e.feed.postPending(context.Background())
}

func addrSet(m map[netip.Addr]uint64) []string {
	var out []string
	for a := range m {
		out = append(out, a.String())
	}
	slices.Sort(out)
	return out
}

func TestFeedAnswerLandsInTheCoveringBindingOnly(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.bind(map[uint32]Pod{
		1: feedPod("anthropic", []string{"api.anthropic.com"}, nil, nil),
		2: feedPod("azure", nil, []string{"*.openai.azure.com"}, nil),
	})
	e.answer("API.Anthropic.com.", 120*time.Second, "1.2.3.4", "2001:db8::1")
	if got := addrSet(e.maps.set(1)); !slices.Equal(got, []string{"1.2.3.4", "2001:db8::1"}) {
		t.Errorf("binding 1 holds %v, want the A and the AAAA address", got)
	}
	if got := e.maps.set(1)[netip.MustParseAddr("1.2.3.4")]; got != e.clock+120*sec {
		t.Errorf("expiry %d, want now plus the answer's TTL (%d)", got, e.clock+120*sec)
	}
	if got := e.maps.set(2); len(got) != 0 {
		t.Errorf("binding 2 holds %v, want nothing: its lists do not cover the name", got)
	}
	e.answer("myres.openai.azure.com", 2*time.Second, "5.6.7.8")
	if got := e.maps.set(2)[netip.MustParseAddr("5.6.7.8")]; got != e.clock+30*sec {
		t.Errorf("expiry %d, want the 30 s floor over a 2 s TTL", got)
	}
	if got := addrSet(e.maps.set(1)); len(got) != 2 {
		t.Errorf("binding 1 holds %v after another binding's name", got)
	}
	e.answer("api.anthropic.com", 300*time.Second, "1.2.3.4")
	if got := e.maps.set(1)[netip.MustParseAddr("1.2.3.4")]; got != e.clock+300*sec {
		t.Errorf("expiry %d after a later answer, want it extended to %d", got, e.clock+300*sec)
	}
	e.answer("api.anthropic.com", 60*time.Second, "1.2.3.4")
	if got := e.maps.set(1)[netip.MustParseAddr("1.2.3.4")]; got != e.clock+300*sec {
		t.Errorf("expiry %d after a shorter answer, want the later %d kept", got, e.clock+300*sec)
	}
}

func TestFeedNonMatchingNameChangesNothing(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.bind(map[uint32]Pod{
		1: feedPod("a", []string{"api.anthropic.com"}, []string{"*.amazonaws.com", "*.openai.azure.com"}, []string{"skip.openai.azure.com"}),
	})
	e.answer("pypi.org", time.Minute, "9.9.9.9")
	e.answer("s3.amazonaws.com", time.Minute, "9.9.9.8")      // under a pattern that fails the width rule
	e.answer("skip.openai.azure.com", time.Minute, "9.9.9.7") // in the passthrough list
	e.post()
	if len(e.maps.order) != 0 || len(e.posts) != 0 {
		t.Errorf("writes %v, posts %v: want none", e.maps.order, e.posts)
	}
}

func TestFeedSightingOncePerChange(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.bind(map[uint32]Pod{
		1: feedPod("a", []string{"api.anthropic.com"}, []string{"*.openai.azure.com"}, nil),
		2: feedPod("b", nil, nil, nil),
	})
	e.answer("api.anthropic.com", time.Minute, "1.1.1.1")
	for range 3 {
		e.answer("myres.openai.azure.com", time.Minute, "5.6.7.8")
	}
	e.post()
	e.answer("myres.openai.azure.com", time.Minute, "5.6.7.9") // a rotated address is no change for the node controller
	e.post()
	want := []Sighting{{Name: "myres.openai.azure.com", Addresses: []string{"5.6.7.8"}, BindingIDs: []uint32{1}}}
	if !slices.EqualFunc(e.posts, want, sightingEqual) {
		t.Fatalf("posts %+v, want one sighting of the pattern name and none of the exact name", e.posts)
	}

	// Another binding whose pattern covers the name is a change.
	e.bind(map[uint32]Pod{
		1: feedPod("a", []string{"api.anthropic.com"}, []string{"*.openai.azure.com"}, nil),
		2: feedPod("b", nil, []string{"*.openai.azure.com"}, nil),
	})
	e.post()
	if len(e.posts) != 2 || !slices.Equal(e.posts[1].BindingIDs, []uint32{1, 2}) {
		t.Fatalf("posts %+v, want a second sighting naming both bindings", e.posts)
	}

	// A failed post is retried.
	e.clock += 61 * sec
	if err := e.feed.Sweep(); err != nil {
		t.Fatal(err)
	}
	e.fail = true
	e.answer("myres.openai.azure.com", time.Minute, "5.6.7.8")
	if err := e.feed.postPending(context.Background()); err == nil {
		t.Error("a failed post reported no error")
	}
	e.fail = false
	e.post()
	if len(e.posts) != 3 || e.posts[2].Name != "myres.openai.azure.com" {
		t.Fatalf("posts %+v, want the name sighted again after it expired, once the post works", e.posts)
	}
	e.post()
	if len(e.posts) != 3 {
		t.Errorf("posts %+v, want no repeat", e.posts)
	}
}

func sightingEqual(a, b Sighting) bool {
	return a.Name == b.Name && slices.Equal(a.Addresses, b.Addresses) && slices.Equal(a.BindingIDs, b.BindingIDs)
}

func TestFeedSweepExpiresButKeepsLiveConnections(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.bind(map[uint32]Pod{1: feedPod("a", []string{"api.anthropic.com"}, nil, nil)})
	e.answer("api.anthropic.com", time.Minute, "1.1.1.1", "2.2.2.2")
	_ = e.maps.SetAIDst(1, netip.MustParseAddr("3.3.3.3"), 0) // the static set
	e.maps.conns[ConnKey{Addr: netip.MustParseAddr("10.0.0.5"), Port: 40000}] = Conn{BindingID: 1, OrigDst: netip.MustParseAddrPort("[::ffff:2.2.2.2]:443")}
	if err := e.feed.Sweep(); err != nil {
		t.Fatal(err)
	}
	if got := addrSet(e.maps.set(1)); len(got) != 3 {
		t.Fatalf("before expiry: %v", got)
	}
	e.clock += 61 * sec
	if err := e.feed.Sweep(); err != nil {
		t.Fatal(err)
	}
	if got := addrSet(e.maps.set(1)); !slices.Equal(got, []string{"2.2.2.2", "3.3.3.3"}) {
		t.Errorf("after expiry: %v, want the address with a live connection and the static one", got)
	}
	clear(e.maps.conns)
	if err := e.feed.Sweep(); err != nil {
		t.Fatal(err)
	}
	if got := addrSet(e.maps.set(1)); !slices.Equal(got, []string{"3.3.3.3"}) {
		t.Errorf("after the connection closed: %v", got)
	}
}

func TestFeedSweepRemovesNamesNoLongerCovered(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.bind(map[uint32]Pod{1: feedPod("a", []string{"api.anthropic.com"}, nil, nil)})
	e.answer("api.anthropic.com", time.Minute, "1.1.1.1")
	_ = e.maps.SetAIDst(1, netip.MustParseAddr("4.4.4.4"), e.clock+60*sec) // an earlier process's entry
	e.bind(map[uint32]Pod{1: feedPod("a", nil, nil, nil)})
	if err := e.feed.Sweep(); err != nil {
		t.Fatal(err)
	}
	if got := addrSet(e.maps.set(1)); !slices.Equal(got, []string{"4.4.4.4"}) {
		t.Errorf("%v, want the uncovered name's address gone and the unknown live entry left to expire", got)
	}
}

func TestFeedPreResolvedAtBind(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.dns["api.anthropic.com"] = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	pod := feedPod("a", []string{"api.anthropic.com"}, nil, nil)
	pod.Containers = map[string]uint64{"ctr": 2}
	if err := e.feed.ResolveNew(context.Background(), []Pod{pod}); err != nil {
		t.Fatal(err)
	}
	rec := NewReconciler(e.maps)
	rec.Prime = e.feed.Prime
	states, err := rec.Apply([]Pod{pod}, "aa11", Rotation{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	want := AIDst{Binding: states[0].BindingID, Addr: netip.MustParseAddr("1.1.1.1")}
	if got := e.maps.set(want.Binding)[want.Addr]; got != e.clock+300*sec {
		t.Errorf("AI set %v, want %v with the fixed expiry", e.maps.set(want.Binding), want)
	}
	if first := slices.Index(e.maps.order, "binding"); first < 1 || e.maps.order[0] != "ai" {
		t.Errorf("writes %v, want the AI set before the first binding entry", e.maps.order)
	}
	// A host already tried is not resolved again on the next refresh.
	delete(e.dns, "api.anthropic.com")
	if err := e.feed.ResolveNew(context.Background(), []Pod{pod}); err != nil {
		t.Fatal(err)
	}
}

func TestFeedWritesOnlyWhatTheCacheHolds(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.feed.cache = dnscache.New(dnscache.Options{MaxNames: 1, Now: func() uint64 { return e.clock }})
	e.bind(map[uint32]Pod{1: feedPod("a", nil, []string{"*.openai.azure.com"}, nil)})
	e.answer("a.openai.azure.com", time.Minute, "1.1.1.1")
	e.answer("b.openai.azure.com", time.Minute, "2.2.2.2") // past the cap
	if got := addrSet(e.maps.set(1)); !slices.Equal(got, []string{"1.1.1.1"}) {
		t.Errorf("%v, want only the cached name's address: the sweep would remove the other one while its TTL is live", got)
	}
}

func TestFeedTTLCeilingAndStaticSet(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.feed.static = map[netip.Addr]bool{netip.MustParseAddr("9.9.9.9"): true}
	e.bind(map[uint32]Pod{1: feedPod("a", []string{"api.anthropic.com"}, nil, nil)})
	_ = e.maps.SetAIDst(1, netip.MustParseAddr("9.9.9.9"), 0)
	e.answer("api.anthropic.com", 48*time.Hour, "1.1.1.1", "9.9.9.9")
	if got := e.maps.set(1)[netip.MustParseAddr("1.1.1.1")]; got != e.clock+300*sec {
		t.Errorf("expiry %d, want a two-day TTL capped at the fixed 5 minutes (%d)", got, e.clock+300*sec)
	}
	if got := e.maps.set(1)[netip.MustParseAddr("9.9.9.9")]; got != 0 {
		t.Errorf("static address got expiry %d, want it left at 0", got)
	}
}

func TestFeedResightsWithoutASweep(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.bind(map[uint32]Pod{1: feedPod("a", nil, []string{"*.openai.azure.com"}, nil)})
	e.answer("myres.openai.azure.com", time.Minute, "5.6.7.8")
	e.post()
	e.clock += 61 * sec // expired, no sweep ran
	e.answer("myres.openai.azure.com", time.Minute, "5.6.7.8")
	e.post()
	if len(e.posts) != 2 {
		t.Errorf("posts %+v, want the name sighted again once it is live again", e.posts)
	}
}

func TestFeedKeepsNewExactHostsUntilBound(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.dns["api.anthropic.com"] = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	pod := feedPod("a", []string{"api.anthropic.com"}, nil, nil)
	if err := e.feed.ResolveNew(context.Background(), []Pod{pod}); err != nil {
		t.Fatal(err)
	}
	e.feed.SetBindings(nil) // the pod is not bound yet (the gateway's root is unknown)
	if err := e.feed.ResolveNew(context.Background(), []Pod{pod}); err != nil {
		t.Fatal(err)
	}
	e.bind(map[uint32]Pod{1: pod})
	if got := addrSet(e.maps.set(1)); !slices.Equal(got, []string{"1.1.1.1"}) {
		t.Errorf("%v, want the pre-resolved address at bind", got)
	}
}

func TestFeedStop(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.bind(map[uint32]Pod{1: feedPod("a", []string{"api.anthropic.com"}, nil, nil)})
	e.feed.Stop()
	e.answer("api.anthropic.com", time.Minute, "1.1.1.1")
	if len(e.maps.order) != 0 {
		t.Errorf("writes %v after Stop", e.maps.order)
	}
}
