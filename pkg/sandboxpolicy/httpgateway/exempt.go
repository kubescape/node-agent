// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// ExemptMap is what the exempt table writes to. *Redirect implements it.
type ExemptMap interface {
	AddExempt(netip.Prefix) error
	DeleteExempt(netip.Prefix) error
	Exempt() ([]netip.Prefix, error)
}

// exemptResyncBackoff is the shortest time between two full rewrites after a failed write.
const exemptResyncBackoff = 30 * time.Second

// ExemptTable holds the in-cluster destinations by source (a pod, a node, the
// service ranges) and writes each change to the map as it comes. A prefix
// that two sources give stays until both drop it.
type ExemptTable struct {
	mu       sync.Mutex
	bySource map[string][]netip.Prefix
	refs     map[netip.Prefix]int
	sink     ExemptMap
	// dirty: a write failed, so the map may differ from the table.
	dirty    bool
	lastSync time.Time
	now      func() time.Time
}

// NewExemptTable returns an empty table with no map attached.
func NewExemptTable() *ExemptTable {
	return &ExemptTable{bySource: map[string][]netip.Prefix{}, refs: map[netip.Prefix]int{}, now: time.Now}
}

// normalizeExempt masks each prefix, stores IPv4-mapped forms as IPv4, and drops invalid and duplicate ones.
func normalizeExempt(in []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if !p.IsValid() {
			continue
		}
		if a := p.Addr(); a.Is4In6() {
			if p.Bits() < 96 {
				continue
			}
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		p = p.Masked()
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// Set replaces one source's prefixes; nil removes the source. Prefixes are
// added to the map before others are removed.
func (t *ExemptTable) Set(source string, prefixes []netip.Prefix) error {
	want := normalizeExempt(prefixes)
	t.mu.Lock()
	defer t.mu.Unlock()
	old := t.bySource[source]
	var added, removed []netip.Prefix
	for _, p := range want {
		if !slices.Contains(old, p) {
			if t.refs[p]++; t.refs[p] == 1 {
				added = append(added, p)
			}
		}
	}
	for _, p := range old {
		if !slices.Contains(want, p) {
			if t.refs[p]--; t.refs[p] <= 0 {
				delete(t.refs, p)
				removed = append(removed, p)
			}
		}
	}
	if len(want) == 0 {
		delete(t.bySource, source)
	} else {
		t.bySource[source] = want
	}
	if t.sink == nil {
		return nil
	}
	var errs []error
	for _, p := range added {
		if err := t.sink.AddExempt(p); err != nil {
			errs = append(errs, fmt.Errorf("httpgateway: exempt %s: %w", p, err))
		}
	}
	for _, p := range removed {
		if err := t.sink.DeleteExempt(p); err != nil {
			errs = append(errs, fmt.Errorf("httpgateway: remove exempt %s: %w", p, err))
		}
	}
	if len(errs) > 0 {
		t.dirty = true
	}
	return errors.Join(errs...)
}

// Attach sets the map and rewrites it to equal the table. Without prune,
// entries the table lacks stay until the next Sync after the backoff.
func (t *ExemptTable) Attach(m ExemptMap, prune bool) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sink = m
	err := t.syncLocked(prune)
	if !prune {
		t.dirty = true
	}
	return err
}

// Detach drops the map; later changes stay in the table only.
func (t *ExemptTable) Detach() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sink = nil
}

// Sync rewrites the map after a failed write, at most once per backoff.
// Without prune it only adds, and stays dirty for a later Sync that may.
func (t *ExemptTable) Sync(prune bool) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sink == nil || !t.dirty || t.now().Sub(t.lastSync) < exemptResyncBackoff {
		return nil
	}
	err := t.syncLocked(prune)
	if !prune {
		t.dirty = true
	}
	return err
}

func (t *ExemptTable) syncLocked(prune bool) error {
	t.lastSync = t.now()
	have, err := t.sink.Exempt()
	if err != nil {
		t.dirty = true
		return fmt.Errorf("httpgateway: read exempt: %w", err)
	}
	inMap := make(map[netip.Prefix]bool, len(have))
	for _, p := range have {
		inMap[p] = true
	}
	var errs []error
	for p := range t.refs {
		if !inMap[p] {
			if err := t.sink.AddExempt(p); err != nil {
				errs = append(errs, fmt.Errorf("httpgateway: exempt %s: %w", p, err))
			}
		}
	}
	for _, p := range have {
		if _, ok := t.refs[p]; !ok && prune {
			if err := t.sink.DeleteExempt(p); err != nil {
				errs = append(errs, fmt.Errorf("httpgateway: remove exempt %s: %w", p, err))
			}
		}
	}
	t.dirty = len(errs) > 0
	return errors.Join(errs...)
}

// Prefixes returns every prefix in the table, sorted.
func (t *ExemptTable) Prefixes() []netip.Prefix {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]netip.Prefix, 0, len(t.refs))
	for p := range t.refs {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return out
}
