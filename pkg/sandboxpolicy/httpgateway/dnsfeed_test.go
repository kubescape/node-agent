// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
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
	t        *testing.T
	maps     *fakeMaps
	clock    uint64
	wall     time.Time
	feed     *Feed
	posts    []Sighting
	fail     bool
	dns      map[string][]netip.Addr
	asked    []string
	reported []string
	errors   []string
}

const sec = uint64(time.Second)

var clusterDNS = netip.MustParseAddr("10.96.0.10")

func newFeedEnv(t *testing.T, opts ...func(*FeedOptions)) *feedEnv {
	t.Helper()
	e := &feedEnv{t: t, maps: newFakeMaps(), clock: 1000 * sec, wall: time.Unix(1000, 0), dns: map[string][]netip.Addr{}}
	o := FeedOptions{
		Maps: e.maps, Cache: dnscache.New(dnscache.Options{Now: func() uint64 { return e.clock }}), MinTTL: 30 * time.Second, FixedTTL: 5 * time.Minute,
		Now: func() time.Time { return e.wall },
		Post: func(_ context.Context, s Sighting) error {
			if e.fail {
				return errors.New("node controller down")
			}
			e.posts = append(e.posts, s)
			return nil
		},
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			e.asked = append(e.asked, host)
			if a, ok := e.dns[strings.TrimSuffix(host, ".")]; ok {
				return a, nil
			}
			return nil, errors.New("no such host")
		},
		Report: func(err error) { e.errors = append(e.errors, err.Error()) },
		Notice: func(msg string) { e.reported = append(e.reported, msg) },
	}
	for _, fn := range opts {
		fn(&o)
	}
	e.feed = NewFeed(o)
	return e
}

// feedPod is a pod in network namespace 1000+uid's first byte, using the cluster DNS.
func feedPod(uid string, exact, patterns, passthrough []string) Pod {
	return Pod{UID: uid, Namespace: "ns", Name: uid, Prepared: "aa11", PodCgroup: 1, NetNSID: netnsOf(uid), DNSServers: []netip.Addr{clusterDNS},
		Policies: []Policy{{Ref: PolicyRef{UID: "p-" + uid, Generation: 1}, ExactHosts: exact, HostPatterns: patterns, Passthrough: passthrough}}}
}

func netnsOf(uid string) uint64 { return 4026531000 + uint64(uid[0]) }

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

// answer delivers a response pod uid received from the cluster DNS for a query it sent.
func (e *feedEnv) answer(uid, name string, ttl time.Duration, addrs ...string) {
	e.deliver(dnscache.Answer{Name: name, TTL: ttl, HasTTL: true, NetNS: netnsOf(uid), Inbound: true, Matched: true, Server: clusterDNS}, addrs...)
}

func (e *feedEnv) deliver(a dnscache.Answer, addrs ...string) {
	for _, s := range addrs {
		a.Addrs = append(a.Addrs, netip.MustParseAddr(s))
	}
	e.feed.Answer(a)
}

func (e *feedEnv) post() {
	e.t.Helper()
	_ = e.feed.postPending(context.Background())
}

func (e *feedEnv) sweep() {
	e.t.Helper()
	if err := e.feed.Sweep(); err != nil {
		e.t.Fatal(err)
	}
}

func addrSet(m map[netip.Addr]uint64) []string {
	var out []string
	for a := range m {
		out = append(out, a.String())
	}
	slices.Sort(out)
	return out
}

func TestFeedAnswerLandsInTheAnsweredPodsBindingOnly(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.bind(map[uint32]Pod{
		1: feedPod("a", []string{"api.anthropic.com"}, nil, nil),
		2: feedPod("b", []string{"api.anthropic.com"}, []string{"*.openai.azure.com"}, nil),
	})
	e.answer("a", "API.Anthropic.com.", 120*time.Second, "1.2.3.4", "2001:db8::1")
	if got := addrSet(e.maps.set(1)); !slices.Equal(got, []string{"1.2.3.4", "2001:db8::1"}) {
		t.Errorf("binding 1 holds %v, want the A and the AAAA address", got)
	}
	if got := e.maps.set(1)[netip.MustParseAddr("1.2.3.4")]; got != e.clock+120*sec {
		t.Errorf("expiry %d, want now plus the answer's TTL (%d)", got, e.clock+120*sec)
	}
	if got := e.maps.set(2); len(got) != 0 {
		t.Errorf("binding 2 holds %v: pod a's answer reached pod b, whose policy names the same host", got)
	}
	e.answer("b", "myres.openai.azure.com", 2*time.Second, "5.6.7.8")
	if got := e.maps.set(2)[netip.MustParseAddr("5.6.7.8")]; got != e.clock+30*sec {
		t.Errorf("expiry %d, want the 30 s floor over a 2 s TTL", got)
	}
	e.answer("a", "api.anthropic.com", 300*time.Second, "1.2.3.4")
	if got := e.maps.set(1)[netip.MustParseAddr("1.2.3.4")]; got != e.clock+300*sec {
		t.Errorf("expiry %d after a later answer, want it extended to %d", got, e.clock+300*sec)
	}
	e.answer("a", "api.anthropic.com", 60*time.Second, "1.2.3.4")
	if got := e.maps.set(1)[netip.MustParseAddr("1.2.3.4")]; got != e.clock+300*sec {
		t.Errorf("expiry %d after a shorter answer, want the later %d kept", got, e.clock+300*sec)
	}
	e.answer("a", "api.anthropic.com", 48*time.Hour, "1.2.3.5")
	if got := e.maps.set(1)[netip.MustParseAddr("1.2.3.5")]; got != e.clock+300*sec {
		t.Errorf("expiry %d, want a two-day TTL capped at the fixed 5 minutes", got)
	}
}

// The reviewer's scenario: pod a forges answers for pod b's host.
func TestFeedForgedAnswerDoesNotReachAnotherPod(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.bind(map[uint32]Pod{
		1: feedPod("a", nil, []string{"*.openai.azure.com"}, nil),
		2: feedPod("b", nil, []string{"*.openai.azure.com"}, nil),
	})
	forged := dnscache.Answer{Name: "myres.openai.azure.com", TTL: time.Minute, HasTTL: true, NetNS: netnsOf("a"), Inbound: true, Matched: true, Server: clusterDNS}
	e.deliver(forged, "6.6.6.6")
	if got := e.maps.set(2); len(got) != 0 {
		t.Errorf("binding 2 holds %v after pod a's answer", got)
	}
	for name, a := range map[string]dnscache.Answer{
		"sent by pod a, seen in pod b": {Inbound: false, Matched: true, NetNS: netnsOf("b"), Server: clusterDNS},
		"no query paired with it":      {Inbound: true, Matched: false, NetNS: netnsOf("b"), Server: clusterDNS},
		"not from b's nameserver":      {Inbound: true, Matched: true, NetNS: netnsOf("b"), Server: netip.MustParseAddr("10.0.0.66")},
		"unknown namespace":            {Inbound: true, Matched: true, NetNS: 77, Server: clusterDNS},
		"no namespace":                 {Inbound: true, Matched: true, Server: clusterDNS},
	} {
		a.Name, a.TTL, a.HasTTL = "myres.openai.azure.com", time.Minute, true
		e.deliver(a, "6.6.6.7")
		if got := e.maps.set(2); len(got) != 0 {
			t.Errorf("%s: binding 2 holds %v", name, got)
		}
	}
	e.sweep()
	want := []string{"no-bound-pod=2", "not-the-pods-nameserver=1", "no-matching-query=1", "sent-not-received=1"}
	for _, w := range want {
		if len(e.reported) == 0 || !strings.Contains(e.reported[len(e.reported)-1], w) {
			t.Errorf("reported %v, want %s counted", e.reported, w)
		}
	}
}

func TestFeedHostNetworkPodGetsNoAnswers(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	pod := feedPod("h", []string{"api.anthropic.com"}, nil, nil)
	pod.HostNetwork = true
	e.bind(map[uint32]Pod{1: pod})
	e.answer("h", "api.anthropic.com", time.Minute, "1.1.1.1")
	if got := e.maps.set(1); len(got) != 0 {
		t.Errorf("a host-network pod got %v from an answer in the node's namespace", got)
	}
}

func TestFeedNonMatchingNameChangesNothing(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.bind(map[uint32]Pod{
		1: feedPod("a", []string{"api.anthropic.com"}, []string{"*.amazonaws.com", "*.openai.azure.com"}, []string{"skip.openai.azure.com"}),
	})
	e.answer("a", "pypi.org", time.Minute, "9.9.9.9")
	e.answer("a", "s3.amazonaws.com", time.Minute, "9.9.9.8")      // under a pattern that fails the width rule
	e.answer("a", "skip.openai.azure.com", time.Minute, "9.9.9.7") // in the passthrough list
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
	e.answer("a", "api.anthropic.com", time.Minute, "1.1.1.1")
	for range 3 {
		e.answer("a", "myres.openai.azure.com", time.Minute, "5.6.7.8")
	}
	e.post()
	e.answer("a", "myres.openai.azure.com", time.Minute, "5.6.7.9") // a rotated address is no change for the node controller
	e.post()
	want := []Sighting{{Name: "myres.openai.azure.com", Addresses: []string{"5.6.7.8"}, BindingIDs: []uint32{1}}}
	if !slices.EqualFunc(e.posts, want, sightingEqual) {
		t.Fatalf("posts %+v, want one sighting of the pattern name and none of the exact name", e.posts)
	}

	// Pod b's own answer under its own new pattern is a change.
	e.bind(map[uint32]Pod{
		1: feedPod("a", []string{"api.anthropic.com"}, []string{"*.openai.azure.com"}, nil),
		2: feedPod("b", nil, []string{"*.openai.azure.com"}, nil),
	})
	e.answer("b", "myres.openai.azure.com", time.Minute, "5.6.7.8")
	e.post()
	if len(e.posts) != 2 || !slices.Equal(e.posts[1].BindingIDs, []uint32{1, 2}) {
		t.Fatalf("posts %+v, want a second sighting naming both bindings", e.posts)
	}

	// A failed post is retried.
	e.clock += 61 * sec
	e.sweep()
	e.fail = true
	e.answer("a", "myres.openai.azure.com", time.Minute, "5.6.7.8")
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
	// A repost (a node controller that restarted) sends the live name again.
	e.feed.Repost()
	e.post()
	if len(e.posts) != 4 {
		t.Errorf("posts %+v, want the live name reposted", e.posts)
	}
}

func sightingEqual(a, b Sighting) bool {
	return a.Name == b.Name && slices.Equal(a.Addresses, b.Addresses) && slices.Equal(a.BindingIDs, b.BindingIDs)
}

func TestFeedResightsWithoutASweep(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.bind(map[uint32]Pod{1: feedPod("a", nil, []string{"*.openai.azure.com"}, nil)})
	e.answer("a", "myres.openai.azure.com", time.Minute, "5.6.7.8")
	e.post()
	e.clock += 61 * sec // expired, no sweep ran
	e.answer("a", "myres.openai.azure.com", time.Minute, "5.6.7.8")
	e.post()
	if len(e.posts) != 2 {
		t.Errorf("posts %+v, want the name sighted again once it is live again", e.posts)
	}
}

// The reviewer's scenario: 300 forged names under a pattern stay within the binding's caps.
func TestFeedForgedNamesStayWithinTheBindingsCaps(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.bind(map[uint32]Pod{1: feedPod("a", nil, []string{"*.openai.azure.com"}, nil)})
	for i := range 300 {
		e.answer("a", fmt.Sprintf("junk%d.openai.azure.com", i), time.Minute, fmt.Sprintf("10.1.%d.%d", i/256, i%256))
	}
	e.post()
	if len(e.posts) > DefaultSightingBurst {
		t.Errorf("%d sightings, want at most the binding's burst of %d", len(e.posts), DefaultSightingBurst)
	}
	if got := len(e.maps.set(1)); got > dnscache.DefaultMaxNamesPerScope {
		t.Errorf("%d entries, want at most the namespace's %d names", got, dnscache.DefaultMaxNamesPerScope)
	}
	before := len(e.posts)
	e.wall = e.wall.Add(10 * DefaultSightingEvery)
	e.post()
	if got := len(e.posts) - before; got != 10 {
		t.Errorf("%d sightings after ten refill periods, want 10", got)
	}
	e.sweep()
	if r := strings.Join(e.reported, ";"); !strings.Contains(r, "cache-cap=") || !strings.Contains(r, "sighting-rate=") {
		t.Errorf("reported %q, want the cache cap and the rate limit counted", r)
	}
}

// The reviewer's scenario: junk addresses must not push out a pre-resolved one.
func TestFeedJunkAddressesKeepThePreResolvedOne(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.dns["api.anthropic.com"] = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	pod := feedPod("a", []string{"api.anthropic.com"}, nil, nil)
	if err := e.feed.ResolveNew(context.Background(), []Pod{pod}); err != nil {
		t.Fatal(err)
	}
	e.bind(map[uint32]Pod{1: pod})
	var junk []string
	for i := range 32 {
		junk = append(junk, fmt.Sprintf("10.2.0.%d", i))
	}
	e.answer("a", "api.anthropic.com", time.Minute, junk...)
	if _, ok := e.maps.set(1)[netip.MustParseAddr("1.1.1.1")]; !ok {
		t.Errorf("the pre-resolved address is gone after 32 junk addresses: %v", addrSet(e.maps.set(1)))
	}
	if got := len(e.maps.set(1)); got != 1+dnscache.DefaultMaxAddrs {
		t.Errorf("%d entries, want the pre-resolved one plus %d learned", got, dnscache.DefaultMaxAddrs)
	}
}

func TestFeedLearnedEntryCap(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t, func(o *FeedOptions) { o.MaxLearned = 2 })
	e.dns["api.anthropic.com"] = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	pod := feedPod("a", []string{"api.anthropic.com"}, []string{"*.openai.azure.com"}, nil)
	e.bind(map[uint32]Pod{1: pod})
	e.answer("a", "x.openai.azure.com", time.Minute, "5.5.5.1", "5.5.5.2", "5.5.5.3")
	if got := len(e.maps.set(1)); got != 2 {
		t.Errorf("%d learned entries, want the cap of 2", got)
	}
	if err := e.feed.ResolveNew(context.Background(), []Pod{pod}); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.maps.set(1)[netip.MustParseAddr("1.1.1.1")]; !ok {
		t.Error("a pre-resolved address was refused by the learned-entry cap")
	}
	e.sweep()
	if r := strings.Join(e.reported, ";"); !strings.Contains(r, "learned-entry-cap=1") {
		t.Errorf("reported %q, want the dropped address counted", r)
	}
}

func TestFeedSweepExpiresButKeepsLiveConnections(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.bind(map[uint32]Pod{1: feedPod("a", []string{"api.anthropic.com"}, nil, nil)})
	e.answer("a", "api.anthropic.com", time.Minute, "1.1.1.1", "2.2.2.2")
	_ = e.maps.SetAIDst(1, netip.MustParseAddr("3.3.3.3"), 0) // the static set
	e.maps.conns[ConnKey{Addr: netip.MustParseAddr("10.0.0.5"), Port: 40000}] = Conn{BindingID: 1, OrigDst: netip.MustParseAddrPort("[::ffff:2.2.2.2]:443")}
	e.sweep()
	if got := addrSet(e.maps.set(1)); len(got) != 3 {
		t.Fatalf("before expiry: %v", got)
	}
	e.clock += 61 * sec
	e.sweep()
	if got := addrSet(e.maps.set(1)); !slices.Equal(got, []string{"2.2.2.2", "3.3.3.3"}) {
		t.Errorf("after expiry: %v, want the address with a live connection and the static one", got)
	}
	clear(e.maps.conns)
	e.sweep()
	if got := addrSet(e.maps.set(1)); !slices.Equal(got, []string{"3.3.3.3"}) {
		t.Errorf("after the connection closed: %v", got)
	}
}

func TestFeedSweepLeavesWhatIsNotItsOwn(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.feed.static = map[netip.Addr]bool{netip.MustParseAddr("9.9.9.9"): true}
	past := e.clock - sec
	_ = e.maps.SetAIDst(1, netip.MustParseAddr("4.4.4.4"), past) // an earlier process's entry
	e.sweep()
	if got := addrSet(e.maps.set(1)); len(got) != 1 {
		t.Fatalf("%v: a sweep removed an entry of a binding it does not know yet", got)
	}
	e.bind(map[uint32]Pod{1: feedPod("a", []string{"api.anthropic.com"}, nil, nil)})
	_ = e.maps.SetAIDst(1, netip.MustParseAddr("9.9.9.9"), past) // a static address with an expiry
	_ = e.maps.SetAIDst(7, netip.MustParseAddr("8.8.8.8"), past) // a binding that is gone
	e.sweep()
	if got := addrSet(e.maps.set(1)); !slices.Equal(got, []string{"9.9.9.9"}) {
		t.Errorf("binding 1: %v, want the expired entry removed and the static address kept", got)
	}
	if got := addrSet(e.maps.set(7)); len(got) != 1 {
		t.Errorf("gone binding: %v, want it left to the reconciler", got)
	}
}

func TestFeedSweepRemovesNamesNoLongerCovered(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.bind(map[uint32]Pod{1: feedPod("a", []string{"api.anthropic.com"}, nil, nil)})
	e.answer("a", "api.anthropic.com", time.Minute, "1.1.1.1")
	_ = e.maps.SetAIDst(1, netip.MustParseAddr("4.4.4.4"), e.clock+60*sec) // an earlier process's entry
	e.bind(map[uint32]Pod{1: feedPod("a", nil, nil, nil)})
	e.sweep()
	if got := addrSet(e.maps.set(1)); !slices.Equal(got, []string{"4.4.4.4"}) {
		t.Errorf("%v, want the uncovered name's address gone and the unknown live entry left to expire", got)
	}
}

func TestFeedSweepDoesNotHoldTheLockWhileReadingMaps(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.bind(map[uint32]Pod{1: feedPod("a", []string{"api.anthropic.com"}, nil, nil)})
	held := false
	e.maps.onAIDsts = func() {
		if e.feed.mu.TryLock() {
			e.feed.mu.Unlock()
		} else {
			held = true
		}
	}
	e.sweep()
	if held {
		t.Error("the feed's lock was held while ai_dsts was read")
	}
}

func TestFeedUnwantedAnswerSkipsTheLock(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.bind(map[uint32]Pod{1: feedPod("a", []string{"api.anthropic.com"}, nil, nil)})
	e.feed.mu.Lock()
	done := make(chan struct{})
	go func() {
		e.answer("a", "pypi.org", time.Minute, "9.9.9.9")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Error("an answer for a name nobody wants waited for the feed's lock")
	}
	e.feed.mu.Unlock()
	<-done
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
	if !slices.Equal(e.asked, []string{"api.anthropic.com."}) {
		t.Errorf("asked %v, want the fully qualified name", e.asked)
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
	if err := e.feed.ResolveNew(context.Background(), []Pod{pod}); err != nil || len(e.asked) != 1 {
		t.Errorf("asked %v err %v: a host already resolved is not resolved again on the next refresh", e.asked, err)
	}
}

func TestFeedRetriesAFailedPreResolve(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	pod := feedPod("a", []string{"api.anthropic.com"}, nil, nil)
	if err := e.feed.ResolveNew(context.Background(), []Pod{pod}); err == nil {
		t.Fatal("no error for a host that does not resolve")
	}
	e.dns["api.anthropic.com"] = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	_ = e.feed.ResolveNew(context.Background(), []Pod{pod})
	if len(e.asked) != 1 {
		t.Errorf("asked %v: retried before the back-off", e.asked)
	}
	e.wall = e.wall.Add(feedRetryFailedAfter)
	if err := e.feed.ResolveNew(context.Background(), []Pod{pod}); err != nil || len(e.asked) != 2 {
		t.Errorf("asked %v err %v, want a retry after the back-off", e.asked, err)
	}
	e.bind(map[uint32]Pod{1: pod})
	if got := addrSet(e.maps.set(1)); !slices.Equal(got, []string{"1.1.1.1"}) {
		t.Errorf("%v, want the retried address at bind", got)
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

func TestFeedWritesOnlyWhatTheCacheHolds(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.feed.cache = dnscache.New(dnscache.Options{MaxNames: 1, Now: func() uint64 { return e.clock }})
	e.bind(map[uint32]Pod{1: feedPod("a", nil, []string{"*.openai.azure.com"}, nil)})
	e.answer("a", "a.openai.azure.com", time.Minute, "1.1.1.1")
	e.answer("a", "b.openai.azure.com", time.Minute, "2.2.2.2") // past the cap
	if got := addrSet(e.maps.set(1)); !slices.Equal(got, []string{"1.1.1.1"}) {
		t.Errorf("%v, want only the cached name's address: the sweep would remove the other one while its TTL is live", got)
	}
}

func TestFeedNeverWritesTheStaticSet(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.feed.static = map[netip.Addr]bool{netip.MustParseAddr("9.9.9.9"): true}
	e.bind(map[uint32]Pod{1: feedPod("a", []string{"api.anthropic.com"}, nil, nil)})
	_ = e.maps.SetAIDst(1, netip.MustParseAddr("9.9.9.9"), 0)
	e.answer("a", "api.anthropic.com", time.Minute, "9.9.9.9")
	if got := e.maps.set(1)[netip.MustParseAddr("9.9.9.9")]; got != 0 {
		t.Errorf("static address got expiry %d, want it left at 0", got)
	}
}

func TestFeedStop(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.bind(map[uint32]Pod{1: feedPod("a", []string{"api.anthropic.com"}, nil, nil)})
	e.feed.Stop()
	e.answer("a", "api.anthropic.com", time.Minute, "1.1.1.1")
	e.dns["api.anthropic.com"] = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	_ = e.feed.ResolveNew(context.Background(), []Pod{feedPod("a", []string{"api.anthropic.com"}, nil, nil)})
	if len(e.maps.order) != 0 {
		t.Errorf("writes %v after Stop", e.maps.order)
	}
}

func TestFeedPrimeFailureKeepsTheBindingInactive(t *testing.T) {
	t.Parallel()
	maps := newFakeMaps()
	rec := NewReconciler(maps)
	rec.Prime = func(uint32, Pod) error { return errors.New("ai_dsts is full") }
	pod := feedPod("a", []string{"api.anthropic.com"}, nil, nil)
	states, err := rec.Apply([]Pod{pod}, "aa11", Rotation{}, time.Now())
	if err == nil {
		t.Error("no error from a failed Prime")
	}
	if len(states) != 1 || states[0].Decision.Bound {
		t.Errorf("states %+v, want the pod not bound", states)
	}
	if b, _ := maps.Bindings(); len(b) != 0 {
		t.Errorf("bindings %v written although the AI set was not", b)
	}
}

func TestListsOfSortsAndDedupesPassthroughPatterns(t *testing.T) {
	t.Parallel()
	pod := Pod{Policies: []Policy{
		{Passthrough: []string{"*.b.example.com", "*.a.example.com"}},
		{Passthrough: []string{"*.a.example.com"}},
	}}
	if got := listsOf(pod).passPatterns; !slices.Equal(got, []string{"*.a.example.com", "*.b.example.com"}) {
		t.Errorf("passPatterns %v, want sorted and once each", got)
	}
}

func TestFeedSightingsStopOnCancel(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.bind(map[uint32]Pod{1: feedPod("a", nil, []string{"*.openai.azure.com"}, nil)})
	e.answer("a", "x.openai.azure.com", time.Minute, "5.5.5.5")
	e.answer("a", "y.openai.azure.com", time.Minute, "5.5.5.6")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := e.feed.postPending(ctx); err != nil || len(e.posts) != 0 {
		t.Errorf("err %v posts %v, want a clean stop with nothing posted", err, e.posts)
	}
	e.post()
	if len(e.posts) != 2 {
		t.Errorf("posts %v, want both names still pending after the stop", e.posts)
	}
}

func TestFeedDropNoticeIsForPolicyHostsAndRateLimited(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.bind(map[uint32]Pod{1: feedPod("a", []string{"api.anthropic.com"}, nil, nil)})
	unrelated := dnscache.Answer{Name: "pypi.org", Addrs: []netip.Addr{netip.MustParseAddr("9.9.9.9")}, Inbound: false}
	for range 5 {
		e.feed.Answer(unrelated)
	}
	e.sweep()
	if len(e.reported) != 0 || len(e.errors) != 0 {
		t.Errorf("notices %v errors %v for DNS traffic no policy asks for", e.reported, e.errors)
	}
	e.deliver(dnscache.Answer{Name: "api.anthropic.com", Inbound: false, Matched: true, NetNS: netnsOf("a"), Server: clusterDNS}, "6.6.6.6")
	e.sweep()
	e.deliver(dnscache.Answer{Name: "api.anthropic.com", Inbound: false, Matched: true, NetNS: netnsOf("a"), Server: clusterDNS}, "6.6.6.6")
	e.sweep()
	if len(e.reported) != 1 || !strings.Contains(e.reported[0], "sent-not-received=1") || len(e.errors) != 0 {
		t.Errorf("notices %v errors %v, want one notice, not an error", e.reported, e.errors)
	}
	e.wall = e.wall.Add(time.Minute)
	e.sweep()
	if len(e.reported) != 2 || !strings.Contains(e.reported[1], "sent-not-received=1") {
		t.Errorf("notices %v, want the held-back count a minute later", e.reported)
	}
	if got := e.feed.DropCounts()["sent-not-received"]; got != 2 {
		t.Errorf("total %d, want 2 kept for metrics", got)
	}
}

func TestFeedResolvesAWaitingPodsHostAgainAndPrunes(t *testing.T) {
	t.Parallel()
	e := newFeedEnv(t)
	e.dns["api.anthropic.com"] = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	pod := feedPod("a", []string{"api.anthropic.com"}, nil, nil)
	_ = e.feed.ResolveNew(context.Background(), []Pod{pod})
	e.clock += 301 * sec // the pod waited past the fixed expiry
	e.wall = e.wall.Add(301 * time.Second)
	_ = e.feed.ResolveNew(context.Background(), []Pod{pod})
	if len(e.asked) != 2 {
		t.Errorf("asked %v, want the expired host resolved again", e.asked)
	}
	_ = e.feed.ResolveNew(context.Background(), nil)
	if len(e.feed.tried) != 0 {
		t.Errorf("tried %v, want hosts no pod lists pruned", e.feed.tried)
	}
}
