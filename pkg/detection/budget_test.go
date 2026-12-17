package detection

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestBudgetIntersection(t *testing.T) {
	l := testLimits()
	l.MaxKeysPerRule, l.MaxKeysPerScope = 1, 1
	e := testEngine(t, l)
	a, b := testDetector(t, e, "a"), testDetector(t, e, "b")
	x, y := testScope(t, e, "x"), testScope(t, e, "y")
	g := IntGroup(1)
	observe(t, a, x, g, Observation{})
	observe(t, b, y, g, Observation{})
	before := e.Stats()
	// No single victim can satisfy both limits. Preserve both keys.
	if allocs := testing.AllocsPerRun(100, func() {
		if got, err := a.Observe(y, g, Observation{}); !errors.Is(err, ErrRuleLimit) || got != (Result{}) {
			t.Fatalf("expected rejection: %+v, %v", got, err)
		}
	}); allocs != 0 {
		t.Errorf("rejection allocated %v times", allocs)
	}
	if got := e.Stats(); got.Bytes != before.Bytes || got.Rejections == 0 || got.Evictions != 0 {
		t.Fatalf("failed transfer changed reservations: %+v", got)
	}
	if !observe(t, a, x, g, Observation{}).Triggered || !observe(t, b, y, g, Observation{}).Triggered {
		t.Fatal("rejection reset existing evidence")
	}
	// Scope pressure transfers the scope slot and releases the old rule.
	c := testDetector(t, e, "c")
	observe(t, c, x, g, Observation{})
	if a.rule.Keys() != 0 || c.rule.Keys() != 1 || x.Keys() != 1 {
		t.Fatal("failed to transfer scope slot")
	}
	// Rule pressure transfers the rule slot and releases the old scope.
	z := testScope(t, e, "z")
	observe(t, c, z, g, Observation{})
	if x.Keys() != 0 || z.Keys() != 1 || c.rule.Keys() != 1 || e.Stats().Evictions != 2 || e.Stats().Bytes != before.Bytes {
		t.Fatalf("failed to transfer rule slot: %+v", e.Stats())
	}
}

func TestByteBudget(t *testing.T) {
	l := testLimits()
	// Two threshold keys, including one byte each for rule, name and scope.
	const small = entryOverhead + 2*10 + 3
	l.MaxBytes = 2*small + 4
	e := testEngine(t, l)
	a := testDetector(t, e, "a")
	s := testScope(t, e, "s")
	observe(t, a, s, IntGroup(1), Observation{})
	observe(t, a, s, IntGroup(2), Observation{})
	b := testRule(t, e, "b", 1, Definition{Name: "d", Kind: CountDistinct, Threshold: 2, Window: time.Minute}).Detector("d")
	other := testScope(t, e, "x")
	for _, tc := range []struct {
		d *Detector
		g Group
	}{
		{b, IntGroup(1)}, {a, StringGroup("12345")},
	} {
		if _, err := tc.d.Observe(other, tc.g, Observation{}); !errors.Is(err, ErrByteLimit) {
			t.Fatalf("admitted key larger than available credit: %v", err)
		}
	}
	if stats := e.Stats(); stats != (Stats{Bytes: 2 * small, Rejections: 2}) || a.rule.Keys() != 2 || b.rule.Keys() != 0 || other.Keys() != 0 {
		t.Fatalf("failed byte reservation leaked: %+v", stats)
	}
	observe(t, a, other, StringGroup("1234"), Observation{})
	if e.Stats().Bytes != l.MaxBytes || s.Keys() != 1 || other.Keys() != 1 {
		t.Fatal("failed to reserve positive difference")
	}
	s.Close()
	observe(t, b, other, IntGroup(1), Observation{})
	if stats := e.Stats(); stats.Bytes != small+20 || stats.Evictions != 2 || a.rule.Keys() != 0 {
		t.Fatalf("distinct charge: %+v", stats)
	}
	observe(t, a, other, IntGroup(1), Observation{})
	if stats := e.Stats(); stats.Bytes != small || stats.Evictions != 3 || b.rule.Keys() != 0 {
		t.Fatalf("failed to refund negative difference: %+v", stats)
	}
	other.Close()
	if e.Stats().Bytes != 0 {
		t.Fatal("scope close leaked bytes")
	}

	l.MaxBytes = small
	e = testEngine(t, l)
	a = testDetector(t, e, "a")
	s = testScope(t, e, "s")
	if _, err := a.Observe(s, StringGroup("x"), Observation{}); !errors.Is(err, ErrByteLimit) || e.Stats() != (Stats{Rejections: 1}) {
		t.Fatalf("individually oversized key: %v, %+v", err, e.Stats())
	}
}

func TestEvictionPrefersWeakThenOld(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := testLimits()
		l.MaxKeysPerScope = 3
		e := testEngine(t, l)
		s := testScope(t, e, "s")
		a := testRule(t, e, "a", 1, Definition{Name: "a", Kind: CountEvents, Threshold: 3, Window: time.Minute}).Detector("a")
		b := testRule(t, e, "b", 1, Definition{Name: "b", Kind: CountEvents, Threshold: 10, Window: time.Minute}).Detector("b")
		for _, k := range []key{{a, s, IntGroup(1)}, {b, s, IntGroup(2)}, {b, s, IntGroup(3)}} {
			observe(t, k.detector, s, k.group, Observation{})
			observe(t, k.detector, s, k.group, Observation{})
			synctest.Sleep(time.Second)
		}
		observe(t, a, s, IntGroup(4), Observation{})
		if !observe(t, a, s, IntGroup(1), Observation{}).Triggered || observe(t, b, s, IntGroup(3), Observation{}).CappedCount != 3 || e.Stats().Evictions != 1 {
			t.Fatalf("wrong victim: %+v", e.Stats())
		}
		synctest.Sleep(time.Minute + l.IdleGrace)
		observe(t, a, s, IntGroup(5), Observation{})
		if stats := e.Stats(); stats.Evictions != 1 || stats.Expirations != 3 || s.Keys() != 1 {
			t.Fatalf("failed to reclaim idle slots first: %+v", stats)
		}
	})
}

func TestRejectionAdvancesBoundedSample(t *testing.T) {
	l := testLimits()
	l.MaxKeysPerRule = 1
	e := testEngine(t, l)
	s := testScope(t, e, "s")
	for i := range sampleSize {
		observe(t, testDetector(t, e, strings.Repeat("x", i+1)), s, IntGroup(1), Observation{})
	}
	d := testDetector(t, e, "r")
	observe(t, d, s, IntGroup(1), Observation{})
	// The only eligible victim lies just beyond the first sample.
	if _, err := d.Observe(s, IntGroup(2), Observation{}); !errors.Is(err, ErrRuleLimit) {
		t.Fatalf("expected a bounded rejection, got %v", err)
	}
	observe(t, d, s, IntGroup(2), Observation{})
	if stats := e.Stats(); stats.Evictions != 1 || stats.Rejections != 1 || s.Keys() != sampleSize+1 {
		t.Fatalf("cursor did not advance: %+v", stats)
	}
}

func TestAdmissionStaysOnOneShard(t *testing.T) {
	l := testLimits()
	l.Shards = 2
	l.MaxKeysPerScope = 1
	e := testEngine(t, l)
	d := testDetector(t, e, "r")
	s := testScope(t, e, "s")
	g := IntGroup(0)
	observe(t, d, s, g, Observation{})
	for i := range 1024 {
		other := IntGroup(int64(i + 1))
		if e.shardFor(key{d, s, other}) == e.shardFor(key{d, s, g}) {
			continue
		}
		if _, err := d.Observe(s, other, Observation{}); !errors.Is(err, ErrScopeLimit) || d.rule.Keys() != 1 || !observe(t, d, s, g, Observation{}).Triggered {
			t.Fatalf("cross-shard admission: %v", err)
		}
		return
	}
	t.Fatal("no group hashed to second shard")
}

// Call only after all workers have stopped.
func checkAccounting(t *testing.T, e *Engine, rules []*Rule, scopes []*Scope) {
	t.Helper()
	var bytes int64
	perRule, perScope := map[*Rule]int64{}, map[*Scope]int64{}
	for i := range e.shards {
		s := &e.shards[i]
		v := s.hand
		for j := range len(s.entries) {
			if v == nil || v.next.prev != v || s.entries[v.key] != v || j > 0 && v == s.hand {
				t.Fatalf("broken sampling list in shard %d", i)
			}
			perRule[v.key.detector.rule]++
			perScope[v.key.scope]++
			bytes += v.charge
			v = v.next
		}
		if v != s.hand || (len(s.entries) == 0 && v != nil) {
			t.Fatalf("orphaned list in shard %d", i)
		}
	}
	if bytes != e.Stats().Bytes || bytes > e.limits.MaxBytes {
		t.Fatalf("charged %d for %d bytes", e.Stats().Bytes, bytes)
	}
	for _, r := range rules {
		if r.Keys() != perRule[r] || r.Keys() > e.limits.MaxKeysPerRule {
			t.Fatalf("rule %s: %d slots for %d keys", r.id, r.Keys(), perRule[r])
		}
	}
	for _, s := range scopes {
		if s.Keys() != perScope[s] || s.Keys() > e.limits.MaxKeysPerScope {
			t.Fatalf("scope %s: %d slots for %d keys", s.id, s.Keys(), perScope[s])
		}
	}
}

func TestConcurrentPressureAndRetirement(t *testing.T) {
	l := testLimits()
	l.Shards, l.MaxKeysPerRule, l.MaxKeysPerScope, l.MaxBytes = 8, 24, 20, 24<<10
	e := testEngine(t, l)
	rules := []*Rule{testDetector(t, e, "a").rule, testDetector(t, e, "b").rule, testDetector(t, e, "c").rule}
	scopes := []*Scope{testScope(t, e, "x"), testScope(t, e, "y"), testScope(t, e, "z")}
	var wg sync.WaitGroup
	start := make(chan struct{})
	loaded := make(chan struct{})
	for worker := range 12 {
		wg.Go(func() {
			<-start
			for i := range 1000 {
				if worker == 0 && i == 100 {
					close(loaded)
				}
				r := rules[(worker+i)%len(rules)]
				s := scopes[(worker+i/3)%len(scopes)]
				g := UintGroup(uint64(worker*1000 + i))
				if i%4 == 0 {
					g = UintGroup(0)
				}
				_, err := r.Detector("a").Observe(s, g, Observation{})
				switch err {
				case nil, ErrRetired, ErrRuleLimit, ErrScopeLimit, ErrByteLimit:
				default:
					t.Error(err)
				}
				if bytes := e.Stats().Bytes; bytes < 0 || bytes > l.MaxBytes || s.Keys() > l.MaxKeysPerScope || r.Keys() > l.MaxKeysPerRule {
					t.Errorf("budget exceeded: %d bytes", bytes)
				}
			}
		})
	}
	close(start)
	<-loaded
	for range 10 {
		e.Sweep()
	}
	scopes[0].Close()
	next := testRule(t, e, "a", 2, Definition{Name: "a", Kind: CountDistinct, Threshold: 2, Window: time.Minute})
	// Reopen the retired identity. Workers still target the old handle.
	// The two remaining scopes can consume at most 40 of the 44 slots
	// that fit in the byte budget.
	reopened := testScope(t, e, "x")
	observe(t, next.Detector("a"), reopened, IntGroup(0), Observation{})
	wg.Wait()
	scopes = append(scopes, reopened)
	rules = append(rules, next)
	checkAccounting(t, e, rules, scopes)
	if rules[0].Keys() != 0 || scopes[0].Keys() != 0 {
		t.Fatal("in-flight update resurrected retired state")
	}
	if next.Keys() != 1 || reopened.Keys() != 1 {
		t.Fatal("workers corrupted replacement state")
	}
	for _, s := range scopes {
		s.Close()
	}
	checkAccounting(t, e, rules, scopes)
	if e.Stats().Bytes != 0 {
		t.Fatal("teardown leaked reservations")
	}
}

func TestReuseAfterEviction(t *testing.T) {
	for _, kind := range []Kind{CountEvents, CountDistinct} {
		l := testLimits()
		l.MaxKeysPerScope = 1
		e := testEngine(t, l)
		s := testScope(t, e, "s")
		d := testRule(t, e, "r", 1, Definition{Name: "a", Kind: kind, Threshold: 2, Window: time.Minute}).Detector("a")
		for i := range 10 {
			// A new group starts earlier than the previous group's cutoff.
			g := IntGroup(int64(i))
			at := int64(10-i) * int64(time.Hour)
			if got := observe(t, d, s, g, Observation{Timestamp: at}); got != (Result{1, false}) {
				t.Fatalf("%s inherited old evidence: %+v", kind, got)
			}
			if got := observe(t, d, s, g, Observation{Timestamp: at + 1, Member: 1}); got != (Result{2, true}) {
				t.Fatalf("%s failed to cross after reuse: %+v", kind, got)
			}
			observe(t, d, s, g, Observation{Timestamp: at + 2, Member: 2})
		}
		if e.Stats().Evictions != 9 {
			t.Fatalf("expected nine replacements: %+v", e.Stats())
		}
	}
}

func TestIdleKeyKeepsReservation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := testLimits()
		l.MaxKeysPerRule, l.MaxKeysPerScope = 1, 1
		e := testEngine(t, l)
		d := testDetector(t, e, "r")
		s := testScope(t, e, "s")
		k := key{d, s, StringGroup("group")}
		observe(t, d, s, k.group, Observation{Timestamp: int64(time.Hour)})
		slot := e.shardFor(k).entries[k]
		before := e.Stats()
		synctest.Sleep(time.Minute + l.IdleGrace)
		// The first observation after idle expiry can have an earlier clock.
		if got := observe(t, d, s, k.group, Observation{}); got != (Result{1, false}) {
			t.Fatalf("idle key retained old evidence: %+v", got)
		}
		if e.shardFor(k).entries[k] != slot {
			t.Fatal("idle lookup replaced an already reserved slot")
		}
		before.Expirations++
		if e.Stats() != before || d.rule.Keys() != 1 || s.Keys() != 1 || !observe(t, d, s, k.group, Observation{}).Triggered {
			t.Fatalf("unexpected state after idle reset: %+v", e.Stats())
		}
	})
}

func TestSampleCombinesExpiryAndEviction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := testLimits()
		const small = entryOverhead + 2*10 + 3
		l.MaxBytes = 2 * small
		e := testEngine(t, l)
		d := testDetector(t, e, "r")
		s := testScope(t, e, "s")
		// The sample visits the live entry first. Neither entry alone
		// frees enough bytes for a group with a string key.
		observe(t, d, s, IntGroup(1), Observation{})
		observe(t, d, s, IntGroup(2), Observation{})
		synctest.Sleep(time.Minute)
		observe(t, d, s, IntGroup(1), Observation{})
		synctest.Sleep(l.IdleGrace)
		observe(t, d, s, StringGroup("new"), Observation{})
		want := Stats{Bytes: small + 3, Expirations: 1, Evictions: 1}
		if e.Stats() != want || d.rule.Keys() != 1 || s.Keys() != 1 {
			t.Fatalf("after mixed sample: %+v, want %+v", e.Stats(), want)
		}
	})
}
