// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
)

// DefaultMaxBypassPerPod caps one pod's entries in the bypass map, so a few pods cannot fill it.
const DefaultMaxBypassPerPod = 512

// BypassNames gives the live addresses, with their expiries, that a pattern has in one pod's name cache scope.
type BypassNames interface {
	Resolve(scope uint64, pattern string) map[netip.Addr]uint64
}

// BypassPod is a bound pod and its parsed annotation.
type BypassPod struct {
	BindingID uint32
	UID       string
	Spec      BypassSpec
	// NamesOff says why the pod's name entries are not resolved ("" when they are).
	NamesOff string
}

// BypassCounts are a pod's bypass numbers for status.
type BypassCounts struct {
	// Entries are the valid annotation entries, Invalid the rejected ones.
	Entries, Invalid int
	// Names are the name and wildcard entries; NamesResolved have at least one live address.
	Names, NamesResolved int
	// Destinations are the pod's entries in the bypass map.
	Destinations int
	// Dropped are destinations not written: past the per-pod cap, or a failed write.
	Dropped int
	// NamesOff says why names are not resolved ("" when they are).
	NamesOff string
	// Forged counts DNS responses seen leaving the pod with its nameserver's address.
	Forged uint64
}

// BypassWriter keeps the bypass map equal to the bound pods' annotations.
type BypassWriter struct {
	maps  BypassMaps
	names BypassNames
	// MaxPerPod caps one pod's entries (0: DefaultMaxBypassPerPod).
	MaxPerPod int

	mu      sync.Mutex
	pods    map[uint32]BypassPod
	kubeAPI []netip.AddrPort
	written map[uint32]map[BypassKey]BypassValue
	counts  map[uint32]BypassCounts
}

// NewBypassWriter returns a writer over maps; names may be nil (no name entry resolves).
func NewBypassWriter(maps BypassMaps, names BypassNames) *BypassWriter {
	return &BypassWriter{maps: maps, names: names, pods: map[uint32]BypassPod{}, written: map[uint32]map[BypassKey]BypassValue{}, counts: map[uint32]BypassCounts{}}
}

// Apply takes the bound pods and the API server's addresses, and makes the whole map match.
// Entries of bindings not in pods, including those an earlier process wrote, are removed.
func (w *BypassWriter) Apply(pods []BypassPod, kubeAPI []netip.AddrPort) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.pods = make(map[uint32]BypassPod, len(pods))
	for _, p := range pods {
		w.pods[p.BindingID] = p
	}
	w.kubeAPI = slices.Clone(kubeAPI)
	have, err := w.maps.BypassEntries()
	if err != nil {
		return fmt.Errorf("httpgateway: read the bypass map: %w", err)
	}
	var errs []error
	written := map[uint32]map[BypassKey]BypassValue{}
	counts := map[uint32]BypassCounts{}
	for id, pod := range w.pods {
		want, c := w.desiredLocked(pod)
		for k, v := range want {
			if old, ok := have[k]; ok && old == v {
				continue
			}
			if err := w.maps.SetBypass(k, v); err != nil {
				delete(want, k)
				c.Dropped++
				errs = append(errs, fmt.Errorf("httpgateway: bypass %s for binding %d: %w", k.Prefix, id, err))
			}
		}
		c.Destinations = len(want)
		written[id], counts[id] = want, c
	}
	for k := range have {
		if _, ok := written[k.Binding][k]; ok {
			continue
		}
		if err := w.maps.DeleteBypass(k); err != nil {
			errs = append(errs, fmt.Errorf("httpgateway: remove bypass %s of binding %d: %w", k.Prefix, k.Binding, err))
		}
	}
	w.written, w.counts = written, counts
	return errors.Join(errs...)
}

// Refresh rewrites one binding's entries after its names changed. An unknown binding is left alone.
func (w *BypassWriter) Refresh(binding uint32) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	pod, ok := w.pods[binding]
	if !ok {
		return nil
	}
	want, c := w.desiredLocked(pod)
	old := w.written[binding]
	var errs []error
	for k, v := range want {
		if prev, ok := old[k]; ok && prev == v {
			continue
		}
		if err := w.maps.SetBypass(k, v); err != nil {
			delete(want, k)
			c.Dropped++
			errs = append(errs, fmt.Errorf("httpgateway: bypass %s for binding %d: %w", k.Prefix, binding, err))
		}
	}
	for k := range old {
		if _, ok := want[k]; ok {
			continue
		}
		if err := w.maps.DeleteBypass(k); err != nil {
			want[k] = old[k] // still in the map: the next pass retries
			errs = append(errs, fmt.Errorf("httpgateway: remove bypass %s of binding %d: %w", k.Prefix, binding, err))
		}
	}
	c.Destinations = len(want)
	w.written[binding], w.counts[binding] = want, c
	return errors.Join(errs...)
}

// Counts returns each bound pod's counts by pod UID, as of the last write, with its forged answers by binding.
func (w *BypassWriter) Counts(forged map[uint32]uint64) map[string]BypassCounts {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make(map[string]BypassCounts, len(w.pods))
	for id, pod := range w.pods {
		c := w.counts[id]
		c.Forged = forged[id]
		out[pod.UID] = c
	}
	return out
}

func hostPrefix(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen())
}

// desiredLocked returns a pod's entries: addresses and the API server first, then its names' live addresses.
func (w *BypassWriter) desiredLocked(pod BypassPod) (map[BypassKey]BypassValue, BypassCounts) {
	id := pod.BindingID
	c := BypassCounts{Entries: len(pod.Spec.Entries), Invalid: len(pod.Spec.Errors), NamesOff: pod.NamesOff}
	limit := w.MaxPerPod
	if limit <= 0 {
		limit = DefaultMaxBypassPerPod
	}
	out := map[BypassKey]BypassValue{}
	add := func(k BypassKey, v BypassValue) {
		if old, ok := out[k]; ok {
			// A static entry never expires; of two expiring ones the later wins.
			if old.Expiry != 0 && (v.Expiry == 0 || v.Expiry > old.Expiry) {
				out[k] = v
			}
			return
		}
		if len(out) >= limit {
			c.Dropped++
			return
		}
		out[k] = v
	}
	for _, e := range pod.Spec.Entries {
		switch e.Kind {
		case BypassAddress:
			add(BypassKey{Binding: id, Port: e.Port, Prefix: e.Prefix}, BypassValue{Source: BypassFromAddress})
		case BypassKubernetesAPI:
			for _, ap := range w.kubeAPI {
				if ap.Addr().IsValid() {
					add(BypassKey{Binding: id, Port: ap.Port(), Prefix: hostPrefix(ap.Addr())}, BypassValue{Source: BypassFromKubernetesAPI})
				}
			}
		}
	}
	static := slices.Collect(maps.Keys(out))
	for _, e := range pod.Spec.Entries {
		pattern := e.Pattern()
		if pattern == "" {
			continue
		}
		c.Names++
		if pod.NamesOff != "" || w.names == nil {
			continue
		}
		live := w.names.Resolve(uint64(id), pattern)
		if len(live) > 0 {
			c.NamesResolved++
		}
		addrs := slices.SortedFunc(maps.Keys(live), func(a, b netip.Addr) int { return a.Compare(b) })
		for _, a := range addrs {
			k := BypassKey{Binding: id, Port: e.Port, Prefix: hostPrefix(a)}
			if coveredByStatic(static, k) {
				continue
			}
			add(k, BypassValue{Expiry: live[a], Source: BypassFromName})
		}
	}
	return out, c
}

// coveredByStatic reports whether a wider static entry already bypasses k: an expiring k must not hide it from the lookup.
func coveredByStatic(static []BypassKey, k BypassKey) bool {
	for _, s := range static {
		if (s.Port == k.Port || s.Port == 0) && s.Prefix.Bits() < k.Prefix.Bits() && s.Prefix.Contains(k.Prefix.Addr()) {
			return true
		}
	}
	return false
}
