package detection

import (
	"hash/maphash"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// Logical charge for the entry, window header, map slot, expiry links
	// and allocator headroom. Arrays and variable key bytes are additional.
	// This is an accounting ceiling, not a bound on process RSS.
	entryOverhead = 512
	sampleSize    = 8
	sweepSize     = 64
)

// The handles intern the full rule generation, declaration and scope.
// Map equality compares the actual key, even if shard hashes collide.
type key struct {
	detector *Detector
	scope    *Scope
	group    Group
}

type entry struct {
	key    key
	window interface {
		Observe(Observation) Result
		reset()
	}
	last       time.Time
	count      int64
	charge     int64
	prev, next *entry
}

type shard struct {
	mu      sync.Mutex
	entries map[key]*entry
	// Circular list for bounded sampling even if the map is nearly empty.
	hand *entry
}

func (e *Engine) shardFor(k key) *shard {
	return &e.shards[maphash.Comparable(e.seed, k)%uint64(len(e.shards))]
}

// Observe updates one key and returns its snapshot under the same lock.
// Logical expiry uses event time. The monotonic clock only reclaims idle keys.
func (d *Detector) Observe(scope *Scope, group Group, obs Observation) (Result, error) {
	e := d.rule.engine
	if scope == nil || scope.engine != e || group.kind == 0 {
		return Result{}, ErrInvalidKey
	}
	fixed := len(d.rule.id) + len(d.def.Name)
	if len(scope.id) > e.limits.MaxKeyBytes-fixed || len(group.text) > e.limits.MaxKeyBytes-fixed-len(scope.id) {
		return Result{}, ErrInvalidKey
	}
	k := key{d, scope, group}
	s := e.shardFor(k)
	s.mu.Lock()
	defer s.mu.Unlock()
	if d.rule.retired.Load() || scope.retired.Load() {
		return Result{}, ErrRetired
	}
	if obs.Timestamp < 0 {
		return Result{}, nil
	}

	now := time.Now()
	v := s.entries[k]
	if v == nil {
		keyBytes := int64(len(scope.id) + len(group.text))
		if keyBytes > e.limits.MaxBytes-d.baseCharge {
			e.rejections.Add(1)
			return Result{}, ErrByteLimit
		}
		var err error
		v, err = s.admit(e, k, d.baseCharge+keyBytes, now)
		if err != nil {
			e.rejections.Add(1)
			return Result{}, err
		}
	} else if v.idle(now, e.limits.IdleGrace) {
		// The same key already owns the exact reservation. Keep it
		// throughout the reset so another shard cannot take its slot.
		v.window.reset()
		e.expirations.Add(1)
	}
	result := v.window.Observe(obs)
	if result.CappedCount == 0 {
		e.late.Add(1)
		return result, nil
	}
	v.last = now
	v.count = result.CappedCount
	return result, nil
}

func (v *entry) idle(now time.Time, grace time.Duration) bool {
	return now.Sub(v.last) >= v.key.detector.def.Window+grace
}

// Reserve incremental usage. A replacement can transfer its victim's
// reservations because the shard lock pins the victim until commit.
func (e *Engine) reserve(k key, charge int64, victim *entry) error {
	rule, scope := k.detector.rule, k.scope
	needRule := victim == nil || victim.key.detector.rule != rule
	needScope := victim == nil || victim.key.scope != scope
	if victim != nil {
		charge -= victim.charge
	}
	if needRule && !take(&rule.keys, 1, e.limits.MaxKeysPerRule) {
		return ErrRuleLimit
	}
	if needScope && !take(&scope.keys, 1, e.limits.MaxKeysPerScope) {
		if needRule {
			rule.keys.Add(-1)
		}
		return ErrScopeLimit
	}
	if charge > 0 && !take(&e.bytes, charge, e.limits.MaxBytes) {
		if needRule {
			rule.keys.Add(-1)
		}
		if needScope {
			scope.keys.Add(-1)
		}
		return ErrByteLimit
	}
	return nil
}

func take(counter *atomic.Int64, n, limit int64) bool {
	for {
		current := counter.Load()
		if n > limit-current {
			return false
		}
		if counter.CompareAndSwap(current, current+n) {
			return true
		}
	}
}

func (s *shard) admit(e *Engine, k key, charge int64, now time.Time) (*entry, error) {
	v, err := s.makeRoom(e, k, charge, now)
	if err != nil {
		return nil, err
	}
	if v == nil {
		v = &entry{}
		if s.hand == nil {
			s.entries = make(map[key]*entry)
			s.hand = v
			v.next, v.prev = v, v
		} else {
			v.next, v.prev = s.hand, s.hand.prev
			v.prev.next, v.next.prev = v, v
		}
	}
	// A replacement stays in the sampling list. Only reuse the array
	// when the immutable detector (including N and width) is identical.
	def := k.detector.def
	switch {
	case v.key.detector == k.detector:
		v.window.reset()
	case def.Kind == CountDistinct:
		v.window = newDistinct(def.Threshold, def.Window)
	default:
		v.window = newThreshold(def.Threshold, def.Window)
	}
	// Do not retain the event's backing string beyond this call.
	k.group.text = strings.Clone(k.group.text)
	v.key, v.charge = k, charge
	s.entries[k] = v
	return v, nil
}

// makeRoom reserves a new slot or returns the evicted slot for reuse.
// A failed reservation never removes a live key.
func (s *shard) makeRoom(e *Engine, k key, charge int64, now time.Time) (*entry, error) {
	err := e.reserve(k, charge, nil)
	if err == nil {
		return nil, nil
	}
	// Reclaim the whole sample before testing eligibility. A later
	// expiry may make an earlier live entry large enough to pay for k.
	var live [sampleSize]*entry
	n := min(sampleSize, len(s.entries))
	count := 0
	for range n {
		v := s.hand
		s.hand = v.next
		if v.idle(now, e.limits.IdleGrace) {
			s.expire(e, v)
			continue
		}
		live[count] = v
		count++
	}
	if count < n {
		if err = e.reserve(k, charge, nil); err == nil {
			return nil, nil
		}
	}
	victim := e.chooseVictim(k, charge, live[:count])
	if victim == nil {
		return nil, err
	}
	if err := e.reserve(k, charge, victim); err != nil {
		return nil, err
	}
	delete(s.entries, victim.key)
	if victim.key.detector.rule != k.detector.rule {
		victim.key.detector.rule.keys.Add(-1)
	}
	if victim.key.scope != k.scope {
		victim.key.scope.keys.Add(-1)
	}
	if victim.charge > charge {
		e.bytes.Add(charge - victim.charge)
	}
	e.evictions.Add(1)
	return victim, nil
}

func (s *shard) unlink(v *entry) {
	delete(s.entries, v.key)
	if v.next == v {
		s.hand = nil
		s.entries = nil
		return
	}
	if s.hand == v {
		s.hand = v.next
	}
	v.prev.next, v.next.prev = v.next, v.prev
}

func (s *shard) remove(e *Engine, v *entry) {
	s.unlink(v)
	v.key.detector.rule.keys.Add(-1)
	v.key.scope.keys.Add(-1)
	e.bytes.Add(-v.charge)
}

func (s *shard) expire(e *Engine, v *entry) {
	s.remove(e, v)
	e.expirations.Add(1)
}

// Prefer the smallest fraction of evidence toward a crossing, then the
// longest idle time. Never evict a live entry that cannot pay for admission.
func (e *Engine) chooseVictim(k key, charge int64, live []*entry) *entry {
	var best *entry
	score := math.Inf(1)
	for _, v := range live {
		if k.detector.rule != v.key.detector.rule && k.detector.rule.keys.Load() >= e.limits.MaxKeysPerRule {
			continue
		}
		if k.scope != v.key.scope && k.scope.keys.Load() >= e.limits.MaxKeysPerScope {
			continue
		}
		if charge-v.charge > e.limits.MaxBytes-e.bytes.Load() {
			continue
		}
		progress := float64(v.count) / float64(v.key.detector.def.Threshold)
		if progress < score || progress == score && v.last.Before(best.last) {
			score, best = progress, v
		}
	}
	return best
}

// Sweep advances each shard's cursor by at most sweepSize entries.
func (e *Engine) Sweep() {
	now := time.Now()
	for i := range e.shards {
		s := &e.shards[i]
		s.mu.Lock()
		for range min(sweepSize, len(s.entries)) {
			v := s.hand
			s.hand = v.next
			if v.idle(now, e.limits.IdleGrace) {
				s.expire(e, v)
			}
		}
		s.mu.Unlock()
	}
}
