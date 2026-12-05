// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

type denyKey = [ProxyDenyKeySize]byte

// fakeLPM is a deny map that refuses a write when full, as an LPM trie does, and checks coverage after each change.
type fakeLPM struct {
	t       *testing.T
	max     int
	keys    map[denyKey]uint8
	keep    []netip.Addr // denied before and after the replacement
	gapOpen bool         // the previous change was a delete that left a kept address uncovered
	gaps    int
	ops     []string
}

func (f *fakeLPM) covered(a netip.Addr) bool {
	for k := range f.keys {
		p, _ := decodePrefixKey(k[:])
		if kernelPrefix(p).Contains(netip.AddrFrom16(a.As16())) {
			return true
		}
	}
	return false
}

func (f *fakeLPM) uncovered() []netip.Addr {
	var out []netip.Addr
	for _, a := range f.keep {
		if !f.covered(a) {
			out = append(out, a)
		}
	}
	return out
}

func (f *fakeLPM) Put(key, value any) error {
	k, v := key.(denyKey), value.(uint8)
	if _, ok := f.keys[k]; !ok && len(f.keys) >= f.max {
		return fmt.Errorf("update: %w", unix.ENOSPC)
	}
	f.keys[k] = v
	p, _ := decodePrefixKey(k[:])
	f.ops = append(f.ops, "put "+p.String())
	if f.gapOpen && len(f.uncovered()) > 0 {
		f.t.Errorf("after %v: %v still uncovered one write after the delete", f.ops, f.uncovered())
	}
	f.gapOpen = false
	return nil
}

func (f *fakeLPM) Delete(key any) error {
	k := key.(denyKey)
	if _, ok := f.keys[k]; !ok {
		return ebpf.ErrKeyNotExist
	}
	delete(f.keys, k)
	p, _ := decodePrefixKey(k[:])
	f.ops = append(f.ops, "delete "+p.String())
	if gap := f.uncovered(); len(gap) > 0 {
		if f.gapOpen {
			f.t.Errorf("after %v: two deletes in a row left %v uncovered", f.ops, gap)
		}
		f.gapOpen = true
		f.gaps++
	}
	return nil
}

func (f *fakeLPM) MaxEntries() uint32 { return uint32(f.max) }
func (f *fakeLPM) String() string     { return "fake_deny" }

func prefixes(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func denyKeys(ps []netip.Prefix) map[denyKey]uint8 {
	out := map[denyKey]uint8{}
	for _, p := range ps {
		out[encodePrefixKey(p)] = 1
	}
	return out
}

// TestReplaceKeysFullMapEveryOldEntryOverlaps: a full deny map whose every
// obsolete entry overlaps a new prefix still takes a spec that fits. Each new
// prefix is written right after the one delete that made its room, so a kept
// range is uncovered for one write at most.
func TestReplaceKeysFullMapEveryOldEntryOverlaps(t *testing.T) {
	for name, tc := range map[string]struct {
		old, want []netip.Prefix
		keep      []netip.Addr // addresses denied by both old and want
		maxGaps   int
	}{
		"narrow entries under each new prefix": {
			old:  prefixes("203.0.113.1/32", "203.0.113.2/32", "198.51.100.1/32", "198.51.100.2/32", "192.0.2.0/24"),
			want: prefixes("203.0.113.0/24", "198.51.100.0/24", "192.0.2.0/24"),
			keep: []netip.Addr{netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("203.0.113.2"), netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("198.51.100.2"), netip.MustParseAddr("192.0.2.9")},
			// One swap per new prefix; the other entries under it go once it is written.
			maxGaps: 2,
		},
		"IPv6 and IPv4 entries": {
			old:     prefixes("2001:db8::1/128", "2001:db8::2/128", "10.1.2.3/32", "10.1.2.4/32"),
			want:    prefixes("2001:db8::/64", "10.1.0.0/16"),
			keep:    []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), netip.MustParseAddr("10.1.2.3"), netip.MustParseAddr("10.1.2.4")},
			maxGaps: 2,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeLPM{t: t, max: len(tc.old), keys: denyKeys(tc.old), keep: tc.keep}
			have := denyKeys(tc.old)
			if err := replaceKeysIn(f, have, denyKeys(tc.want), true, denyRelation); err != nil {
				t.Fatalf("replace: %v (ops %v)", err, f.ops)
			}
			if !mapsEqual(f.keys, denyKeys(tc.want)) {
				t.Errorf("map holds %v, want the spec %v", decodedKeys(f.keys), tc.want)
			}
			if f.gaps == 0 || f.gaps > tc.maxGaps {
				t.Errorf("%d deletes uncovered a kept address, want 1 to %d (ops %v)", f.gaps, tc.maxGaps, f.ops)
			}
		})
	}
}

// TestReplaceKeysFullMapWiderOldEntry: when the only obsolete entry is wider
// than the new prefixes, it is swapped too; the spec is written in the same call.
func TestReplaceKeysFullMapWiderOldEntry(t *testing.T) {
	old := prefixes("203.0.0.0/8", "192.0.2.0/24")
	want := prefixes("203.0.113.0/24", "192.0.2.0/24")
	f := &fakeLPM{t: t, max: len(old), keys: denyKeys(old), keep: []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("192.0.2.1")}}
	if err := replaceKeysIn(f, denyKeys(old), denyKeys(want), true, denyRelation); err != nil {
		t.Fatalf("replace: %v (ops %v)", err, f.ops)
	}
	if !mapsEqual(f.keys, denyKeys(want)) {
		t.Errorf("map holds %v, want %v", decodedKeys(f.keys), want)
	}
	if !slices.Equal(f.ops, []string{"delete 203.0.0.0/8", "put 203.0.113.0/24"}) {
		t.Errorf("ops %v, want the wide entry swapped for the new prefix", f.ops)
	}
}

// TestReplaceKeysFailedSwapPutsTheOldEntryBack: a swap whose write fails for
// another reason than room puts the deleted entry back and reports the error.
func TestReplaceKeysFailedSwapPutsTheOldEntryBack(t *testing.T) {
	old := prefixes("203.0.113.1/32", "192.0.2.0/24")
	want := prefixes("203.0.113.0/24", "192.0.2.0/24")
	f := &refusing{fakeLPM: fakeLPM{t: t, max: len(old), keys: denyKeys(old)}, refuse: encodePrefixKey(want[0])}
	err := replaceKeysIn(f, denyKeys(old), denyKeys(want), true, denyRelation)
	if err == nil {
		t.Fatal("no error for a prefix that cannot be written")
	}
	if !mapsEqual(f.keys, denyKeys(old)) {
		t.Errorf("map holds %v, want the old entries kept", decodedKeys(f.keys))
	}
}

// TestReplaceKeysFailedWriteAfterWideSwapRestoresCoverage: a wide entry
// swapped for one new prefix comes back when another new prefix it covered
// cannot be written, so every range denied before the call is still denied.
func TestReplaceKeysFailedWriteAfterWideSwapRestoresCoverage(t *testing.T) {
	old := prefixes("10.0.0.0/8", "10.1.0.0/16")
	want := prefixes("10.1.1.0/24", "10.3.1.0/24")
	probes := []netip.Addr{netip.MustParseAddr("10.1.1.5"), netip.MustParseAddr("10.3.1.5"), netip.MustParseAddr("10.200.0.1"), netip.MustParseAddr("10.1.200.1")}
	// The swap order follows map iteration: repeat so the /8 is swapped first in some runs.
	for range 100 {
		f := &refusing{fakeLPM: fakeLPM{t: t, max: len(old), keys: denyKeys(old)}, refuse: encodePrefixKey(want[1])}
		if err := replaceKeysIn(f, denyKeys(old), denyKeys(want), true, denyRelation); err == nil {
			t.Fatal("no error for a prefix that cannot be written")
		}
		for _, a := range probes {
			if !f.covered(a) {
				t.Fatalf("%s denied before the call is not denied after it: map %v (ops %v)", a, decodedKeys(f.keys), f.ops)
			}
		}
	}
}

// TestReplaceKeysFailedRestoreKeepsWrittenKeys: when the wide entry cannot be
// put back (ENOMEM), the keys written inside it stay, so their ranges stay denied.
func TestReplaceKeysFailedRestoreKeepsWrittenKeys(t *testing.T) {
	old := prefixes("10.0.0.0/8", "10.1.0.0/16")
	want := prefixes("10.1.1.0/24", "10.3.1.0/24")
	for range 100 {
		f := &refusing{fakeLPM: fakeLPM{t: t, max: len(old), keys: denyKeys(old)}, refuse: encodePrefixKey(want[1])}
		r := &refusingRestore{refusing: f, wide: encodePrefixKey(old[0])}
		if err := replaceKeysIn(r, denyKeys(old), denyKeys(want), true, denyRelation); err == nil {
			t.Fatal("no error for a prefix that cannot be written")
		}
		if a := netip.MustParseAddr("10.1.1.5"); !f.covered(a) {
			t.Fatalf("%s denied before the call is not denied after it: map %v (ops %v)", a, decodedKeys(f.keys), f.ops)
		}
	}
}

// refusingRestore fails, with ENOMEM, every write of the wide key after it was deleted once.
type refusingRestore struct {
	*refusing
	wide    denyKey
	deleted bool
}

func (r *refusingRestore) Delete(key any) error {
	if key.(denyKey) == r.wide {
		r.deleted = true
	}
	return r.refusing.Delete(key)
}

func (r *refusingRestore) Put(key, value any) error {
	if r.deleted && key.(denyKey) == r.wide {
		return unix.ENOMEM
	}
	return r.refusing.Put(key, value)
}

// refusing fails every write of one key with EPERM once the map has room.
type refusing struct {
	fakeLPM
	refuse denyKey
}

func (r *refusing) Put(key, value any) error {
	if key.(denyKey) == r.refuse && len(r.keys) < r.max {
		return unix.EPERM
	}
	return r.fakeLPM.Put(key, value)
}

// TestReplaceKeysKernelLPMFull: the same deadlock on a real, full LPM trie.
func TestReplaceKeysKernelLPMFull(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	_ = rlimit.RemoveMemlock()
	old := prefixes("10.0.0.1/32", "10.1.0.1/32", "10.2.0.1/32", "2001:db8::1/128")
	want := prefixes("10.0.0.0/16", "10.1.0.0/16", "10.2.0.0/16", "2001:db8::/64")
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.LPMTrie, KeySize: ProxyDenyKeySize, ValueSize: 1, MaxEntries: uint32(len(old)), Flags: unix.BPF_F_NO_PREALLOC})
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = m.Close() }()
	for k, v := range denyKeys(old) {
		if err := m.Put(k, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Put(encodePrefixKey(want[0]), uint8(1)); !errors.Is(err, unix.ENOSPC) {
		t.Fatalf("a write into the full trie: %v, want ENOSPC", err)
	}
	if err := replaceKeys(m, denyKeys(want), true, denyRelation); err != nil {
		t.Fatal(err)
	}
	got := map[denyKey]uint8{}
	var k denyKey
	var v uint8
	for it := m.Iterate(); it.Next(&k, &v); {
		got[k] = v
	}
	if !mapsEqual(got, denyKeys(want)) {
		t.Errorf("trie holds %v, want %v", decodedKeys(got), want)
	}
}

func mapsEqual(a, b map[denyKey]uint8) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func decodedKeys(m map[denyKey]uint8) []netip.Prefix {
	var out []netip.Prefix
	for k := range m {
		p, _ := decodePrefixKey(k[:])
		out = append(out, p)
	}
	return out
}
