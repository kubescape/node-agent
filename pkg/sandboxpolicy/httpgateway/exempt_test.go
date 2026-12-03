// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// fakeExempt is the exempt map in memory, with writes that can fail.
type fakeExempt struct {
	set        map[netip.Prefix]bool
	failAdd    bool
	adds, dels int
}

func (f *fakeExempt) AddExempt(p netip.Prefix) error {
	if f.failAdd {
		return errInjected
	}
	f.adds++
	f.set[p] = true
	return nil
}

func (f *fakeExempt) DeleteExempt(p netip.Prefix) error {
	f.dels++
	delete(f.set, p)
	return nil
}

func (f *fakeExempt) Exempt() ([]netip.Prefix, error) {
	var out []netip.Prefix
	for p := range f.set {
		out = append(out, p)
	}
	return out, nil
}

func (f *fakeExempt) sorted() []netip.Prefix {
	out, _ := f.Exempt()
	slices.SortFunc(out, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return out
}

func pfx(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, v := range s {
		out = append(out, netip.MustParsePrefix(v))
	}
	return out
}

func TestExemptTableSources(t *testing.T) {
	m := &fakeExempt{set: map[netip.Prefix]bool{}}
	table := NewExemptTable()
	// Before the attach, nothing is written.
	if err := table.Set("pod/ns/a", pfx("10.0.0.5/32", "::ffff:10.0.0.6/128", "10.0.0.5/32")); err != nil {
		t.Fatal(err)
	}
	if len(m.set) != 0 {
		t.Fatal("written before the attach")
	}
	m.set[netip.MustParsePrefix("192.0.2.1/32")] = true // left by an earlier process
	if err := table.Attach(m, true); err != nil {
		t.Fatal(err)
	}
	if got := m.sorted(); !slices.Equal(got, pfx("10.0.0.5/32", "10.0.0.6/32")) {
		t.Errorf("after the attach %v: the mapped form is stored as IPv4, duplicates once, stale entries gone", got)
	}
	// Two sources of one address: it stays until both drop it.
	if err := table.Set("node/n1", pfx("10.0.0.5/32")); err != nil {
		t.Fatal(err)
	}
	adds := m.adds
	if err := table.Set("pod/ns/a", pfx("10.0.0.6/32")); err != nil {
		t.Fatal(err)
	}
	if !m.set[netip.MustParsePrefix("10.0.0.5/32")] || m.adds != adds {
		t.Errorf("an address another source still gives was removed: %v", m.sorted())
	}
	if err := table.Set("node/n1", nil); err != nil {
		t.Fatal(err)
	}
	if got := m.sorted(); !slices.Equal(got, pfx("10.0.0.6/32")) {
		t.Errorf("after both dropped it: %v", got)
	}
	if got := table.Prefixes(); !slices.Equal(got, pfx("10.0.0.6/32")) {
		t.Errorf("table %v", got)
	}
	// Masked on the way in; an IPv4-mapped prefix shorter than the mapping is dropped.
	if err := table.Set("ranges", pfx("10.96.1.1/12", "::ffff:0:0/80")); err != nil {
		t.Fatal(err)
	}
	if got := table.Prefixes(); !slices.Equal(got, pfx("10.0.0.6/32", "10.96.0.0/12")) {
		t.Errorf("table %v", got)
	}
}

func TestExemptTableAttachWithoutPrune(t *testing.T) {
	m := &fakeExempt{set: map[netip.Prefix]bool{netip.MustParsePrefix("10.96.0.0/12"): true}}
	clock := time.Unix(1000, 0)
	table := NewExemptTable()
	table.now = func() time.Time { return clock }
	if err := table.Set("pod/ns/a", pfx("10.0.0.5/32")); err != nil {
		t.Fatal(err)
	}
	if err := table.Attach(m, false); err != nil {
		t.Fatal(err)
	}
	if got := m.sorted(); !slices.Equal(got, pfx("10.0.0.5/32", "10.96.0.0/12")) {
		t.Errorf("without prune %v: the adopted range must stay", got)
	}
	if err := table.Sync(true); err != nil || len(m.set) != 2 {
		t.Errorf("a sync inside the backoff touched the map: %v %v", m.sorted(), err)
	}
	clock = clock.Add(exemptResyncBackoff)
	if err := table.Sync(true); err != nil {
		t.Fatal(err)
	}
	if got := m.sorted(); !slices.Equal(got, pfx("10.0.0.5/32")) {
		t.Errorf("after the backoff %v", got)
	}
}

func TestExemptTableFailedWriteIsRetried(t *testing.T) {
	m := &fakeExempt{set: map[netip.Prefix]bool{}}
	clock := time.Unix(1000, 0)
	table := NewExemptTable()
	table.now = func() time.Time { return clock }
	if err := table.Attach(m, true); err != nil {
		t.Fatal(err)
	}
	m.failAdd = true
	if err := table.Set("pod/ns/a", pfx("10.0.0.5/32")); !errors.Is(err, errInjected) {
		t.Fatalf("error %v", err)
	}
	m.failAdd = false
	clock = clock.Add(exemptResyncBackoff)
	if err := table.Sync(true); err != nil {
		t.Fatal(err)
	}
	if !m.set[netip.MustParsePrefix("10.0.0.5/32")] {
		t.Error("the failed write was not retried")
	}
	adds := m.adds
	clock = clock.Add(exemptResyncBackoff)
	if err := table.Sync(true); err != nil || m.adds != adds {
		t.Errorf("a clean table rewrote the map: %d adds, %v", m.adds-adds, err)
	}
}

// Without prune, a sync only adds: adopted entries stay while the ranges are unknown.
func TestExemptTableSyncWithoutPrune(t *testing.T) {
	m := &fakeExempt{set: map[netip.Prefix]bool{netip.MustParsePrefix("10.96.0.0/12"): true}}
	clock := time.Unix(1000, 0)
	table := NewExemptTable()
	table.now = func() time.Time { return clock }
	if err := table.Attach(m, false); err != nil {
		t.Fatal(err)
	}
	if err := table.Set("pod/ns/a", pfx("10.0.0.5/32")); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		clock = clock.Add(exemptResyncBackoff)
		if err := table.Sync(false); err != nil {
			t.Fatal(err)
		}
	}
	if got := m.sorted(); !slices.Equal(got, pfx("10.0.0.5/32", "10.96.0.0/12")) {
		t.Errorf("after syncs without prune: %v", got)
	}
	clock = clock.Add(exemptResyncBackoff)
	if err := table.Sync(true); err != nil {
		t.Fatal(err)
	}
	if got := m.sorted(); !slices.Equal(got, pfx("10.0.0.5/32")) {
		t.Errorf("after a sync with prune: %v", got)
	}
}
