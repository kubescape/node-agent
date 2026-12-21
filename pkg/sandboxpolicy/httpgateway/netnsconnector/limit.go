// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package netnsconnector

import (
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Limits bound how many sockets the gateway gets: per pod address, and per redirected connection
// (an HTTP pool may open several upstream connections for one downstream connection).
type Limits struct {
	PodRate, ConnRate   rate.Limit
	PodBurst, ConnBurst int
}

// DefaultLimits allow a burst of concurrent HTTP streams and refuse a flood.
var DefaultLimits = Limits{PodRate: 200, PodBurst: 400, ConnRate: 20, ConnBurst: 64}

// maxBuckets caps the remembered keys; idle ones are dropped first.
const maxBuckets = 8192

type bucket struct {
	l    *rate.Limiter
	used time.Time
}

// limiter holds one token bucket per pod address and per pod address and port.
type limiter struct {
	mu    sync.Mutex
	cfg   Limits
	pods  map[netip.Addr]*bucket
	conns map[netip.AddrPort]*bucket
}

func newLimiter(cfg Limits) *limiter {
	return &limiter{cfg: cfg, pods: map[netip.Addr]*bucket{}, conns: map[netip.AddrPort]*bucket{}}
}

// allow takes one token for src's pod and one for src itself.
func (l *limiter) allow(src netip.AddrPort, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	pod := take(l.pods, src.Addr(), l.cfg.PodRate, l.cfg.PodBurst, now)
	conn := take(l.conns, src, l.cfg.ConnRate, l.cfg.ConnBurst, now)
	// A refusal by one bucket gives back the other's token.
	rp := pod.ReserveN(now, 1)
	if !rp.OK() || rp.DelayFrom(now) > 0 {
		rp.CancelAt(now)
		return false
	}
	if !conn.AllowN(now, 1) {
		rp.CancelAt(now)
		return false
	}
	return true
}

func take[K comparable](m map[K]*bucket, k K, r rate.Limit, burst int, now time.Time) *rate.Limiter {
	if b, ok := m[k]; ok {
		b.used = now
		return b.l
	}
	if len(m) >= maxBuckets {
		evictIdle(m, now)
	}
	b := &bucket{l: rate.NewLimiter(r, burst), used: now}
	m[k] = b
	return b.l
}

// evictIdle drops buckets that have refilled (idle long enough to be full again), then the oldest
// until half the cap is left.
func evictIdle[K comparable](m map[K]*bucket, now time.Time) {
	for k, b := range m {
		if b.l.TokensAt(now) >= float64(b.l.Burst()) {
			delete(m, k)
		}
	}
	if len(m) < maxBuckets {
		return
	}
	keys := slices.Collect(maps.Keys(m))
	slices.SortFunc(keys, func(a, b K) int { return m[a].used.Compare(m[b].used) })
	for _, k := range keys[:len(keys)-maxBuckets/2] {
		delete(m, k)
	}
}
