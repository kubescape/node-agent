package detection

import (
	"context"
	"errors"
	"hash/maphash"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Limits bounds active detection state. MaxKeyBytes applies to the combined
// variable length strings in a key. IdleGrace allows for queue lag after a
// full window of inactivity. The caller owns rule and scope lifetimes.
type Limits struct {
	Shards          int
	MaxThreshold    int
	MaxWindow       time.Duration
	MaxKeyBytes     int
	MaxKeysPerRule  int64
	MaxKeysPerScope int64
	MaxBytes        int64
	IdleGrace       time.Duration
}

type Kind string

const (
	CountEvents   Kind = "threshold"
	CountDistinct Kind = "distinct"
)

// Definition describes one declaration within a rule generation.
type Definition struct {
	Name      string
	Kind      Kind
	Threshold int
	Window    time.Duration
	// PlanFingerprint participates in the same-generation equality check.
	// Direct window users without an observation plan leave it zero.
	PlanFingerprint [32]byte
}

// Group preserves type as well as value. The zero value is invalid.
type Group struct {
	kind byte
	bits uint64
	text string
}

func StringGroup(s string) Group { return Group{kind: 's', text: s} }
func UintGroup(n uint64) Group   { return Group{kind: 'u', bits: n} }
func IntGroup(n int64) Group     { return Group{kind: 'i', bits: uint64(n)} }
func BoolGroup(b bool) Group {
	if b {
		return Group{kind: 'b', bits: 1}
	}
	return Group{kind: 'b'}
}

var (
	ErrInvalidKey = errors.New("detection: missing or oversized key")
	ErrRetired    = errors.New("detection: retired rule or scope")
	ErrGeneration = errors.New("detection: stale or conflicting rule generation")
	ErrRuleLimit  = errors.New("detection: rule key budget exhausted")
	ErrScopeLimit = errors.New("detection: scope key budget exhausted")
	ErrByteLimit  = errors.New("detection: byte budget exhausted")
)

// Engine manages concurrent observations. Its registry mutex serializes
// lifecycle operations only. Observe acquires just the target shard lock.
type Engine struct {
	limits                                   Limits
	seed                                     maphash.Seed
	shards                                   []shard
	mu                                       sync.Mutex
	rules                                    map[string]*Rule
	scopes                                   map[string]*Scope
	bytes                                    atomic.Int64
	evictions, rejections, expirations, late atomic.Uint64
}

// Rule and Scope handles are lifetime tokens. Keep the original pointers
// when processing delayed observations. Do not copy handles.
type Rule struct {
	engine     *Engine
	id         string
	generation uint64
	detectors  map[string]*Detector
	retired    atomic.Bool
	keys       atomic.Int64
}

type Scope struct {
	engine  *Engine
	id      string
	retired atomic.Bool
	keys    atomic.Int64
}

// Detector is immutable once published by ApplyRule. Its pointer identifies
// the declaration within this generation. Do not copy detectors.
type Detector struct {
	rule       *Rule
	def        Definition
	baseCharge int64
}

func NewEngine(l Limits) (*Engine, error) {
	if l.Shards <= 0 || l.MaxThreshold <= 0 || l.MaxWindow <= 0 || l.MaxKeyBytes <= 0 ||
		l.MaxKeysPerRule <= 0 || l.MaxKeysPerScope <= 0 || l.MaxBytes <= 0 ||
		l.IdleGrace < 0 || l.MaxWindow > math.MaxInt64-l.IdleGrace {
		return nil, errors.New("detection: invalid limits")
	}
	return &Engine{
		limits: l, seed: maphash.MakeSeed(),
		shards: make([]shard, l.Shards),
		rules:  make(map[string]*Rule),
		scopes: make(map[string]*Scope),
	}, nil
}

// ApplyRule runs at rule load. Reuse a generation on an identical refresh.
// Advance it when any part of the compiled plan changes, including filters.
// Validate the whole replacement before retiring the old plan.
func (e *Engine) ApplyRule(id string, generation uint64, defs []Definition) (*Rule, error) {
	if id == "" || len(id) > e.limits.MaxKeyBytes || len(defs) == 0 {
		return nil, ErrInvalidKey
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	old := e.rules[id]
	if old != nil && generation < old.generation {
		return nil, ErrGeneration
	}
	id = strings.Clone(id)
	r := &Rule{engine: e, id: id, generation: generation, detectors: make(map[string]*Detector, len(defs))}
	for _, def := range defs {
		// Leave at least one byte for the nonempty scope identity.
		if def.Name == "" || len(def.Name) >= e.limits.MaxKeyBytes-len(id) {
			return nil, ErrInvalidKey
		}
		if _, ok := r.detectors[def.Name]; ok {
			return nil, errors.New("detection: duplicate declaration name")
		}
		if err := validate(def.Threshold, def.Window); err != nil {
			return nil, err
		}
		if def.Threshold > e.limits.MaxThreshold || def.Window > e.limits.MaxWindow {
			return nil, errors.New("detection: threshold or window exceeds limit")
		}
		var size int64
		switch def.Kind {
		case CountEvents:
			size = 8
		case CountDistinct:
			size = 16
		default:
			return nil, errors.New("detection: unknown kind")
		}
		// Fixed overhead alone can underestimate larger windows when Go
		// rounds the array up to an allocation size class.
		size += size / 4
		base := entryOverhead + int64(len(id)+len(def.Name))
		if int64(def.Threshold) > (e.limits.MaxBytes-base-1)/size {
			return nil, ErrByteLimit
		}
		def.Name = strings.Clone(def.Name)
		r.detectors[def.Name] = &Detector{rule: r, def: def, baseCharge: base + int64(def.Threshold)*size}
	}
	if old != nil {
		if generation == old.generation {
			if len(old.detectors) != len(defs) {
				return nil, ErrGeneration
			}
			for _, def := range defs {
				if d := old.detectors[def.Name]; d == nil || d.def != def {
					return nil, ErrGeneration
				}
			}
			return old, nil
		}
		old.retire()
	}
	e.rules[id] = r
	return r, nil
}

// Detector returns nil for undeclared names.
func (r *Rule) Detector(name string) *Detector { return r.detectors[name] }

// OpenScope registers a stable, kind-qualified identity (e.g. a container
// ID or pod UID). Call Close on removal. Registration is outside Observe.
func (e *Engine) OpenScope(id string) (*Scope, error) {
	if id == "" || len(id) > e.limits.MaxKeyBytes {
		return nil, ErrInvalidKey
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if s := e.scopes[id]; s != nil {
		return s, nil
	}
	s := &Scope{engine: e, id: strings.Clone(id)}
	e.scopes[s.id] = s
	return s, nil
}

func (s *Scope) Close() {
	e := s.engine
	e.mu.Lock()
	defer e.mu.Unlock()
	if !s.retired.Swap(true) {
		delete(e.scopes, s.id)
		e.purge(func(k key) bool { return k.scope == s })
	}
}

func (r *Rule) Close() {
	r.engine.mu.Lock()
	defer r.engine.mu.Unlock()
	r.retire()
}

func (r *Rule) retire() {
	if !r.retired.Swap(true) {
		delete(r.engine.rules, r.id)
		r.engine.purge(func(k key) bool { return k.detector.rule == r })
	}
}

// Purging is a lifecycle operation. Mark the handle retired first, then
// visit one shard at a time so an old worker cannot resurrect a purged key.
func (e *Engine) purge(match func(key) bool) {
	for i := range e.shards {
		s := &e.shards[i]
		s.mu.Lock()
		for k, v := range s.entries {
			if match(k) {
				s.remove(e, v)
			}
		}
		s.mu.Unlock()
	}
}

// Stats contains cumulative outcomes and the current logical byte charge.
// Each field is sampled independently.
type Stats struct {
	Bytes                                    int64
	Evictions, Rejections, Expirations, Late uint64
}

func (e *Engine) Stats() Stats {
	return Stats{
		Bytes:       e.bytes.Load(),
		Evictions:   e.evictions.Load(),
		Rejections:  e.rejections.Load(),
		Expirations: e.expirations.Load(),
		Late:        e.late.Load(),
	}
}

func (r *Rule) Keys() int64  { return r.keys.Load() }
func (s *Scope) Keys() int64 { return s.keys.Load() }

// Run performs bounded idle cleanup until cancellation. The caller owns
// the goroutine. Manual Sweep calls are also safe alongside observations.
func (e *Engine) Run(ctx context.Context, interval time.Duration) error {
	if interval <= 0 {
		return errors.New("detection: invalid sweep interval")
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			e.Sweep()
		}
	}
}
