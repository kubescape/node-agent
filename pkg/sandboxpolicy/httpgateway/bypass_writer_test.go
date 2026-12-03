// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"testing"
)

// fakeBypassMaps is the bypass map with the kernel's longest-prefix lookup.
type fakeBypassMaps struct {
	entries map[BypassKey]BypassValue
	failSet map[netip.Prefix]bool
	failDel bool
	sets    int
}

func newFakeBypassMaps() *fakeBypassMaps {
	return &fakeBypassMaps{entries: map[BypassKey]BypassValue{}, failSet: map[netip.Prefix]bool{}}
}

func (f *fakeBypassMaps) BypassEntries() (map[BypassKey]BypassValue, error) {
	return maps.Clone(f.entries), nil
}

func (f *fakeBypassMaps) SetBypass(k BypassKey, v BypassValue) error {
	if f.failSet[k.Prefix] {
		return errors.New("map full")
	}
	f.sets++
	f.entries[k] = v
	return nil
}

func (f *fakeBypassMaps) DeleteBypass(k BypassKey) error {
	if f.failDel {
		return errors.New("delete failed")
	}
	delete(f.entries, k)
	return nil
}

// lookup is one LPM lookup of a full-length key: the longest prefix with the same binding and port.
func (f *fakeBypassMaps) lookup(binding uint32, port uint16, addr netip.Addr) (BypassValue, bool) {
	best, found := -1, BypassValue{}
	for k, v := range f.entries {
		if k.Binding == binding && k.Port == port && k.Prefix.Contains(addr) && k.Prefix.Bits() > best {
			best, found = k.Prefix.Bits(), v
		}
	}
	return found, best >= 0
}

// bypassed is the connect hook's decision as the map contract states it.
func (f *fakeBypassMaps) bypassed(binding uint32, dst string, now uint64) bool {
	ap := netip.MustParseAddrPort(dst)
	for _, port := range []uint16{ap.Port(), 0} {
		if v, ok := f.lookup(binding, port, ap.Addr().Unmap()); ok && (v.Expiry == 0 || v.Expiry > now) {
			return true
		}
	}
	return false
}

// fakeNames is a name cache: pattern to address to expiry, per scope.
type fakeNames map[uint64]map[string]map[netip.Addr]uint64

func (f fakeNames) Resolve(scope uint64, pattern string) map[netip.Addr]uint64 {
	return maps.Clone(f[scope][pattern])
}

func bypassPod(id uint32, annotation string) BypassPod {
	return BypassPod{BindingID: id, UID: fmt.Sprintf("uid-%d", id), Spec: ParseBypass(annotation)}
}

var testKubeAPI = []netip.AddrPort{netip.MustParseAddrPort("10.96.0.1:443"), netip.MustParseAddrPort("172.18.0.2:6443")}

func TestBypassWriterStaticEntries(t *testing.T) {
	t.Parallel()
	m := newFakeBypassMaps()
	w := NewBypassWriter(m, nil)
	if err := w.Apply([]BypassPod{bypassPod(1, "kubernetes-api, 10.0.0.0/8:5432, [2001:db8::1]:22, 203.0.113.7")}, testKubeAPI); err != nil {
		t.Fatal(err)
	}
	for dst, want := range map[string]bool{
		"10.96.0.1:443": true, "10.96.0.1:80": false, "172.18.0.2:6443": true, "172.18.0.2:443": false,
		"10.1.2.3:5432": true, "10.1.2.3:5433": false, "11.0.0.1:5432": false,
		"[2001:db8::1]:22": true, "[2001:db8::1]:23": false,
		"203.0.113.7:1": true, "203.0.113.7:65535": true, "[::ffff:203.0.113.7]:443": true,
	} {
		if got := m.bypassed(1, dst, 0); got != want {
			t.Errorf("binding 1 to %s: bypassed %v, want %v", dst, got, want)
		}
	}
	// Another binding gets nothing from binding 1's annotation.
	if m.bypassed(2, "10.1.2.3:5432", 0) {
		t.Error("binding 2 bypassed by binding 1's entry")
	}
	c := w.Counts(nil)["uid-1"]
	if c.Entries != 4 || c.Destinations != 5 || c.Names != 0 || c.Dropped != 0 {
		t.Errorf("counts %+v", c)
	}
}

func TestBypassWriterNames(t *testing.T) {
	t.Parallel()
	m := newFakeBypassMaps()
	names := fakeNames{1: {"*.mongodb.net": {netip.MustParseAddr("52.1.1.1"): 5000}}}
	w := NewBypassWriter(m, names)
	if err := w.Apply([]BypassPod{bypassPod(1, "*.mongodb.net:27017, db.example.com"), bypassPod(2, "*.mongodb.net:27017")}, nil); err != nil {
		t.Fatal(err)
	}
	if !m.bypassed(1, "52.1.1.1:27017", 1000) || m.bypassed(1, "52.1.1.1:443", 1000) {
		t.Error("the wildcard's address is not bypassed on its port alone")
	}
	if m.bypassed(1, "52.1.1.1:27017", 5000) {
		t.Error("an expired address is still bypassed")
	}
	// Names are per pod: pod 2's scope resolved nothing.
	if m.bypassed(2, "52.1.1.1:27017", 1000) {
		t.Error("pod 2 bypassed by pod 1's answer")
	}
	c := w.Counts(nil)["uid-1"]
	if c.Names != 2 || c.NamesResolved != 1 || c.Destinations != 1 {
		t.Errorf("counts %+v", c)
	}
	// A new answer arrives: Refresh writes it without a full Apply.
	names[1]["db.example.com"] = map[netip.Addr]uint64{netip.MustParseAddr("198.51.100.4"): 9000}
	if err := w.Refresh(1); err != nil {
		t.Fatal(err)
	}
	if !m.bypassed(1, "198.51.100.4:5432", 1000) || w.Counts(nil)["uid-1"].NamesResolved != 2 {
		t.Error("Refresh did not write the new name's address")
	}
	// The address goes from the cache: Refresh removes it.
	delete(names[1], "*.mongodb.net")
	if err := w.Refresh(1); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.lookup(1, 27017, netip.MustParseAddr("52.1.1.1")); ok {
		t.Error("an address gone from the cache is still in the map")
	}
	if err := w.Refresh(77); err != nil || len(m.entries) != 1 {
		t.Errorf("Refresh of an unknown binding: %v, %d entries", err, len(m.entries))
	}
}

// An expiring name entry inside a static range must not hide the range once it expires.
func TestBypassWriterNameNeverShadowsAStaticRange(t *testing.T) {
	t.Parallel()
	m := newFakeBypassMaps()
	names := fakeNames{1: {"db.example.com": {netip.MustParseAddr("10.1.2.3"): 5000, netip.MustParseAddr("192.0.2.1"): 5000}}}
	w := NewBypassWriter(m, names)
	if err := w.Apply([]BypassPod{bypassPod(1, "10.0.0.0/8:5432, db.example.com:5432")}, nil); err != nil {
		t.Fatal(err)
	}
	if !m.bypassed(1, "10.1.2.3:5432", 6000) {
		t.Error("after the name's address expired, the static range no longer bypasses it")
	}
	if !m.bypassed(1, "192.0.2.1:5432", 1000) {
		t.Error("the name's address outside the range is not bypassed")
	}
	// The same address as a static entry: the static value wins whatever the order.
	m2 := newFakeBypassMaps()
	w2 := NewBypassWriter(m2, fakeNames{1: {"db.example.com": {netip.MustParseAddr("192.0.2.1"): 5000}}})
	if err := w2.Apply([]BypassPod{bypassPod(1, "db.example.com, 192.0.2.1")}, nil); err != nil {
		t.Fatal(err)
	}
	if !m2.bypassed(1, "192.0.2.1:80", 6000) {
		t.Error("an expired name value replaced the static entry of the same address")
	}
}

func TestBypassWriterRemovesStaleEntries(t *testing.T) {
	t.Parallel()
	m := newFakeBypassMaps()
	// An earlier process left entries for a binding that is gone and one that changed.
	m.entries[BypassKey{Binding: 9, Prefix: netip.MustParsePrefix("1.1.1.1/32")}] = BypassValue{Source: BypassFromAddress}
	m.entries[BypassKey{Binding: 1, Prefix: netip.MustParsePrefix("2.2.2.2/32")}] = BypassValue{Source: BypassFromAddress}
	w := NewBypassWriter(m, nil)
	if err := w.Apply([]BypassPod{bypassPod(1, "3.3.3.3")}, nil); err != nil {
		t.Fatal(err)
	}
	if len(m.entries) != 1 || !m.bypassed(1, "3.3.3.3:1", 0) {
		t.Errorf("entries %v, want only 3.3.3.3 of binding 1", m.entries)
	}
	// The annotation changes, then the pod goes.
	_ = w.Apply([]BypassPod{bypassPod(1, "4.4.4.4")}, nil)
	if m.bypassed(1, "3.3.3.3:1", 0) || !m.bypassed(1, "4.4.4.4:1", 0) {
		t.Error("the old entry stayed after the annotation changed")
	}
	_ = w.Apply(nil, nil)
	if len(m.entries) != 0 || len(w.Counts(nil)) != 0 {
		t.Errorf("entries %v after the pod went", m.entries)
	}
	// An unchanged pass writes nothing.
	_ = w.Apply([]BypassPod{bypassPod(1, "4.4.4.4")}, nil)
	before := m.sets
	_ = w.Apply([]BypassPod{bypassPod(1, "4.4.4.4")}, nil)
	if m.sets != before {
		t.Error("an unchanged pass rewrote entries")
	}
}

func TestBypassWriterKubernetesAPIFollowsTheAddresses(t *testing.T) {
	t.Parallel()
	m := newFakeBypassMaps()
	w := NewBypassWriter(m, nil)
	_ = w.Apply([]BypassPod{bypassPod(1, "kubernetes-api")}, testKubeAPI)
	_ = w.Apply([]BypassPod{bypassPod(1, "kubernetes-api")}, []netip.AddrPort{netip.MustParseAddrPort("10.96.0.1:443"), netip.MustParseAddrPort("172.18.0.9:6443")})
	if m.bypassed(1, "172.18.0.2:6443", 0) || !m.bypassed(1, "172.18.0.9:6443", 0) {
		t.Error("the API server's old endpoint stayed, or the new one is missing")
	}
	// No addresses known: the keyword writes nothing and is still counted as an entry.
	_ = w.Apply([]BypassPod{bypassPod(1, "kubernetes-api")}, nil)
	if c := w.Counts(nil)["uid-1"]; len(m.entries) != 0 || c.Entries != 1 || c.Destinations != 0 {
		t.Errorf("entries %v counts %+v", m.entries, c)
	}
}

func TestBypassWriterCapsAndFailures(t *testing.T) {
	t.Parallel()
	m := newFakeBypassMaps()
	big := map[netip.Addr]uint64{}
	for i := range 40 {
		big[netip.AddrFrom4([4]byte{198, 51, 100, byte(i)})] = 5000
	}
	w := NewBypassWriter(m, fakeNames{1: {"*.cdn.example": big}})
	w.MaxPerPod = 10
	_ = w.Apply([]BypassPod{bypassPod(1, "10.0.0.1, 10.0.0.2, *.cdn.example")}, nil)
	c := w.Counts(nil)["uid-1"]
	if len(m.entries) != 10 || c.Destinations != 10 || c.Dropped != 32 {
		t.Errorf("%d entries, counts %+v; want the cap of 10 and 32 dropped", len(m.entries), c)
	}
	// Static entries come first, so a name flood never pushes them out.
	if !m.bypassed(1, "10.0.0.1:1", 0) || !m.bypassed(1, "10.0.0.2:1", 0) {
		t.Error("a static entry was pushed out by name addresses")
	}
	// A failed write is counted and retried on the next pass.
	m2 := newFakeBypassMaps()
	m2.failSet[netip.MustParsePrefix("10.0.0.2/32")] = true
	w2 := NewBypassWriter(m2, nil)
	if err := w2.Apply([]BypassPod{bypassPod(1, "10.0.0.1, 10.0.0.2")}, nil); err == nil {
		t.Error("a failed write returned no error")
	}
	if c := w2.Counts(nil)["uid-1"]; c.Dropped != 1 || c.Destinations != 1 {
		t.Errorf("counts %+v", c)
	}
	delete(m2.failSet, netip.MustParsePrefix("10.0.0.2/32"))
	if err := w2.Refresh(1); err != nil || !m2.bypassed(1, "10.0.0.2:1", 0) {
		t.Errorf("the retry did not write the entry: %v", err)
	}
	// A failed delete keeps the entry on record so the next pass retries it.
	m2.failDel = true
	if err := w2.Apply([]BypassPod{bypassPod(1, "10.0.0.1")}, nil); err == nil {
		t.Error("a failed delete returned no error")
	}
	m2.failDel = false
	_ = w2.Apply([]BypassPod{bypassPod(1, "10.0.0.1")}, nil)
	if m2.bypassed(1, "10.0.0.2:1", 0) {
		t.Error("the entry whose delete failed was never removed")
	}
}

func TestBypassWriterNamesOff(t *testing.T) {
	t.Parallel()
	m := newFakeBypassMaps()
	w := NewBypassWriter(m, fakeNames{1: {"db.example.com": {netip.MustParseAddr("192.0.2.1"): 5000}}})
	pod := bypassPod(1, "db.example.com, 10.0.0.1")
	pod.NamesOff = "the pod shares the node's network namespace"
	_ = w.Apply([]BypassPod{pod}, nil)
	if m.bypassed(1, "192.0.2.1:1", 0) || !m.bypassed(1, "10.0.0.1:1", 0) {
		t.Error("a pod with names off had its name resolved, or lost its address entry")
	}
	if c := w.Counts(nil)["uid-1"]; c.Names != 1 || c.NamesResolved != 0 || c.NamesOff == "" {
		t.Errorf("counts %+v", c)
	}
}
