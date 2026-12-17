package detection

import (
	"context"
	"errors"
	"math"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func testLimits() Limits {
	return Limits{
		Shards: 1, MaxThreshold: 512, MaxWindow: time.Hour, MaxKeyBytes: 256,
		MaxKeysPerRule: 1024, MaxKeysPerScope: 1024, MaxBytes: 16 << 20, IdleGrace: 2 * time.Second,
	}
}

func testEngine(t testing.TB, limits Limits) *Engine {
	t.Helper()
	e, err := NewEngine(limits)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func testScope(t testing.TB, e *Engine, id string) *Scope {
	t.Helper()
	s, err := e.OpenScope(id)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func testRule(t testing.TB, e *Engine, id string, gen uint64, defs ...Definition) *Rule {
	t.Helper()
	r, err := e.ApplyRule(id, gen, defs)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func testDetector(t testing.TB, e *Engine, id string) *Detector {
	t.Helper()
	return testRule(t, e, id, 1, Definition{Name: "a", Kind: CountEvents, Threshold: 2, Window: time.Minute}).Detector("a")
}

func observe(t testing.TB, d *Detector, s *Scope, g Group, obs Observation) Result {
	t.Helper()
	result, err := d.Observe(s, g, obs)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestEngineValidation(t *testing.T) {
	for _, change := range []func(*Limits){
		func(l *Limits) { l.Shards = 0 },
		func(l *Limits) { l.MaxThreshold = 0 },
		func(l *Limits) { l.MaxWindow = 0 },
		func(l *Limits) { l.MaxKeyBytes = 0 },
		func(l *Limits) { l.MaxKeysPerScope = 0 },
		func(l *Limits) { l.MaxKeysPerRule = 0 },
		func(l *Limits) { l.MaxBytes = 0 },
		func(l *Limits) { l.IdleGrace = -1 },
		func(l *Limits) { l.IdleGrace = math.MaxInt64 },
	} {
		l := testLimits()
		change(&l)
		if _, err := NewEngine(l); err == nil {
			t.Errorf("accepted %+v", l)
		}
	}
	l := testLimits()
	l.MaxKeyBytes = 4
	e := testEngine(t, l)
	def := Definition{Name: "a", Kind: CountEvents, Threshold: 2, Window: time.Minute}
	for _, tc := range []struct {
		id   string
		defs []Definition
	}{
		{"", []Definition{def}},
		{"abcd", []Definition{def}},
		{"x", nil},
		{"x", []Definition{def, def}},
		{"x", []Definition{{Name: "", Kind: CountEvents, Threshold: 1, Window: time.Second}}},
		{"x", []Definition{{Name: "a", Kind: "unknown", Threshold: 1, Window: time.Second}}},
		{"x", []Definition{{Name: "a", Kind: CountDistinct, Threshold: 0, Window: time.Second}}},
		{"x", []Definition{{Name: "a", Kind: CountDistinct, Threshold: l.MaxThreshold + 1, Window: time.Second}}},
		{"x", []Definition{{Name: "a", Kind: CountEvents, Threshold: 1, Window: l.MaxWindow + 1}}},
	} {
		if _, err := e.ApplyRule(tc.id, 0, tc.defs); err == nil {
			t.Errorf("accepted %+v", tc)
		}
	}
	if err := e.Run(t.Context(), 0); err == nil {
		t.Error("accepted invalid ticker interval")
	}
	for _, id := range []string{"", "abcde"} {
		if _, err := e.OpenScope(id); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("scope %q: %v", id, err)
		}
	}
	d := testDetector(t, e, "r")
	s := testScope(t, e, "s")
	foreign := testScope(t, testEngine(t, l), "s")
	for _, tc := range []struct {
		scope *Scope
		group Group
	}{
		{nil, BoolGroup(false)},
		{foreign, IntGroup(0)},
		{s, Group{}},
		{s, StringGroup("ab")},
		{testScope(t, e, "abc"), UintGroup(0)},
	} {
		if result, err := d.Observe(tc.scope, tc.group, Observation{}); !errors.Is(err, ErrInvalidKey) || result != (Result{}) {
			t.Errorf("invalid key: %+v, %v", result, err)
		}
	}
	if got := observe(t, d, s, IntGroup(1), Observation{Timestamp: -1}); got != (Result{}) || e.Stats() != (Stats{}) || s.Keys() != 0 {
		t.Fatal("negative timestamp created state")
	}
	observe(t, d, s, StringGroup("x"), Observation{})
	l.MaxThreshold = math.MaxInt
	l.MaxBytes = math.MaxInt64
	def.Threshold = math.MaxInt
	if _, err := testEngine(t, l).ApplyRule("r", 1, []Definition{def}); !errors.Is(err, ErrByteLimit) {
		t.Errorf("oversized threshold: %v", err)
	}
}

func TestKeyIdentityAndRetirement(t *testing.T) {
	e := testEngine(t, testLimits())
	s := testScope(t, e, "s")
	other := testScope(t, e, "other")
	a := Definition{Name: "a", Kind: CountEvents, Threshold: 2, Window: time.Minute}
	b := Definition{Name: "b", Kind: CountDistinct, Threshold: 2, Window: time.Minute}
	r := testRule(t, e, "r", 3, a, b)
	d := r.Detector("a")
	if testScope(t, e, "s") != s || r.Detector("absent") != nil {
		t.Fatal("inconsistent handle lookup")
	}
	groups := []Group{BoolGroup(false), BoolGroup(true), IntGroup(0), UintGroup(0), StringGroup("0"), StringGroup("")}
	for _, g := range groups {
		if got := observe(t, d, s, g, Observation{}); got != (Result{1, false}) {
			t.Errorf("group %+v shared state: %+v", g, got)
		}
	}
	g := groups[0]
	observe(t, r.Detector("b"), s, g, Observation{})
	observe(t, d, other, g, Observation{})
	otherRule := testDetector(t, e, "other")
	observe(t, otherRule, s, g, Observation{})
	if r.Keys() != int64(len(groups)+2) || s.Keys() != int64(len(groups)+2) || other.Keys() != 1 {
		t.Fatalf("rule %d, scopes %d and %d", r.Keys(), s.Keys(), other.Keys())
	}
	if testRule(t, e, "r", 3, b, a) != r {
		t.Fatal("identical refresh replaced the rule")
	}
	for _, tc := range []struct {
		gen  uint64
		defs []Definition
		want error
	}{
		{2, []Definition{a, b}, ErrGeneration},
		{3, []Definition{b}, ErrGeneration},
		{3, []Definition{a, {Name: "b", Kind: CountEvents, Threshold: 2, Window: time.Minute}}, ErrGeneration},
		{4, []Definition{a, {}}, ErrInvalidKey},
	} {
		if _, err := e.ApplyRule("r", tc.gen, tc.defs); !errors.Is(err, tc.want) {
			t.Errorf("got %v, want %v", err, tc.want)
		}
	}
	if got := observe(t, d, s, g, Observation{}); got != (Result{2, true}) {
		t.Fatalf("lost state after refresh: %+v", got)
	}
	// The labels may be unchanged when an upstream filter changes.
	next := testRule(t, e, "r", 4, a, b)
	r.Close()
	if _, err := d.Observe(s, g, Observation{}); !errors.Is(err, ErrRetired) || r.Keys() != 0 || other.Keys() != 0 || s.Keys() != 1 {
		t.Fatalf("old generation survived: %v, %+v", err, e.Stats())
	}
	d = next.Detector("a")
	if got := observe(t, d, s, g, Observation{}); got != (Result{1, false}) {
		t.Fatalf("reused old generation: %+v", got)
	}
	s.Close()
	reopened := testScope(t, e, "s")
	s.Close()
	if _, err := d.Observe(s, g, Observation{}); !errors.Is(err, ErrRetired) || e.Stats().Bytes != 0 || next.Keys() != 0 || otherRule.rule.Keys() != 0 {
		t.Fatalf("old scope survived: %v, %+v", err, e.Stats())
	}
	if got := observe(t, d, reopened, g, Observation{}); got != (Result{1, false}) || testScope(t, e, "s") != reopened {
		t.Fatalf("scope reused old state: %+v", got)
	}
}

func TestEngineClocks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := testEngine(t, testLimits())
		d := testDetector(t, e, "r")
		s := testScope(t, e, "s")
		g := IntGroup(1)
		observe(t, d, s, g, Observation{})
		observe(t, d, s, IntGroup(2), Observation{Timestamp: math.MaxInt64})
		synctest.Sleep(time.Minute + time.Second)
		e.Sweep()
		if got := observe(t, d, s, g, Observation{Timestamp: 1}); got != (Result{2, true}) {
			t.Fatalf("delayed crossing inside idle grace: %+v", got)
		}
		if got := observe(t, d, s, IntGroup(2), Observation{}); got != (Result{}) {
			t.Fatalf("accepted expired observation: %+v", got)
		}
		synctest.Sleep(time.Second)
		e.Sweep()
		if stats := e.Stats(); stats.Expirations != 1 || stats.Late != 1 || s.Keys() != 1 {
			t.Fatalf("late observation refreshed idle time: %+v", stats)
		}
		if got := observe(t, d, s, g, Observation{Timestamp: int64(time.Minute) + 1}); got != (Result{1, false}) {
			t.Fatal("event-time expiry depended on processing time")
		}
		synctest.Sleep(time.Minute + e.limits.IdleGrace)
		if got := observe(t, d, s, g, Observation{Timestamp: int64(time.Minute) + 2}); got != (Result{1, false}) || e.Stats().Expirations != 2 {
			t.Fatal("lookup failed to reclaim idle key")
		}
	})
}

func TestBoundedSweepAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := testEngine(t, testLimits())
		d := testDetector(t, e, "r")
		s := testScope(t, e, "s")
		for i := range sweepSize + 2 {
			observe(t, d, s, IntGroup(int64(i)), Observation{})
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- e.Run(ctx, time.Minute) }()
		synctest.Wait()
		synctest.Sleep(2 * time.Minute)
		if s.Keys() != 2 || e.Stats().Expirations != sweepSize {
			t.Fatalf("unbounded sweep: %+v", e.Stats())
		}
		synctest.Sleep(time.Minute)
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) || e.Stats() != (Stats{Expirations: sweepSize + 2}) || s.Keys() != 0 || d.rule.Keys() != 0 {
			t.Fatalf("cleanup: %v, %+v", err, e.Stats())
		}
	})
}

func TestConcurrentCrossings(t *testing.T) {
	const n = 64
	e := testEngine(t, testLimits())
	s := testScope(t, e, "s")
	r := testRule(t, e, "r", 1, Definition{Name: "a", Kind: CountEvents, Threshold: n, Window: time.Minute}, Definition{Name: "b", Kind: CountDistinct, Threshold: n, Window: time.Minute})
	for _, tc := range []struct {
		name    string
		repeats bool
	}{
		{"a", false}, {"b", false}, {"b", true},
	} {
		d := r.Detector(tc.name)
		start := make(chan struct{})
		out := make(chan Result, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() {
				<-start
				id := uint64(i)
				if tc.repeats {
					id = 0
				}
				result, err := d.Observe(s, BoolGroup(tc.repeats), Observation{Member: id})
				if err != nil {
					t.Error(err)
				}
				out <- result
			})
		}
		close(start)
		wg.Wait()
		close(out)
		seen := map[Result]int{}
		for result := range out {
			seen[result]++
		}
		if tc.repeats {
			if seen[Result{1, false}] != n {
				t.Errorf("concurrent repeats: %v", seen)
			}
			continue
		}
		for i := 1; i <= n; i++ {
			if seen[Result{int64(i), i == n}] != 1 {
				t.Fatalf("%s snapshots: %v", tc.name, seen)
			}
		}
	}
}

func TestEngineSteadyAllocs(t *testing.T) {
	e := testEngine(t, testLimits())
	s := testScope(t, e, "s")
	g := StringGroup(strings.Repeat("x", 100))
	for _, kind := range []Kind{CountEvents, CountDistinct} {
		d := testRule(t, e, string(kind), 1, Definition{Name: "a", Kind: kind, Threshold: 100, Window: time.Minute}).Detector("a")
		var obs Observation
		if allocs := testing.AllocsPerRun(1000, func() {
			obs.Timestamp++
			obs.Member++
			if _, err := d.Observe(s, g, obs); err != nil {
				t.Fatal(err)
			}
		}); allocs != 0 {
			t.Errorf("%s: %v allocations on steady updates", kind, allocs)
		}
	}
}
