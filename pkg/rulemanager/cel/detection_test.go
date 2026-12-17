package cel

import (
	"sync"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/detection"
	"github.com/kubescape/node-agent/pkg/detection/plan"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/objectcache"
	typesv1 "github.com/kubescape/node-agent/pkg/rulemanager/types/v1"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/require"
)

func detectionSetup(t testing.TB) (*CEL, *detection.Engine, map[string]*detection.Scope) {
	t.Helper()
	c, err := NewCEL(objectcache.NewObjectCacheMock(), config.Config{})
	require.NoError(t, err)
	e, err := detection.NewEngine(detection.Limits{
		Shards: 16, MaxThreshold: 128, MaxWindow: time.Hour, MaxKeyBytes: 128,
		MaxKeysPerRule: 1024, MaxKeysPerScope: 1024, MaxBytes: 1 << 22, IdleGrace: time.Second,
	})
	require.NoError(t, err)
	scope, err := e.OpenScope("container:one")
	require.NoError(t, err)
	return c, e, map[string]*detection.Scope{"container": scope}
}

func openDeclarations() []plan.Declaration {
	return []plan.Declaration{
		{Name: "opens", Type: detection.CountEvents, EventType: utils.OpenEventType, Scope: "container", GroupBy: "event.pid", Threshold: 3, Window: time.Minute},
		{Name: "paths", Type: detection.CountDistinct, EventType: utils.OpenEventType, Scope: "container", GroupBy: "event.pid", DistinctBy: "event.path", Threshold: 5, Window: time.Minute},
	}
}

func openExpressions(predicate string) typesv1.RuleExpressions {
	return typesv1.RuleExpressions{
		RuleExpression: []typesv1.RuleExpression{{EventType: utils.OpenEventType, Expression: predicate}},
	}
}

func openEvent(path string) *events.EnrichedEvent {
	return &events.EnrichedEvent{Event: &utils.StructEvent{EventType: utils.OpenEventType, Pid: 42, Path: path}}
}

func TestDetectionSnapshot(t *testing.T) {
	c, e, scopes := detectionSetup(t)
	expr := openExpressions(`detection.triggered("opens") && detection.triggered("opens") && detection.cappedCount("paths") > 0 && detection.cappedCount("paths") < 5`)
	expr.Message = `string(detection.cappedCount("paths")) + " distinct paths for " + string(event.pid)`
	expr.UniqueID = `string(detection.triggered("opens")) + ":" + string(detection.cappedCount("opens"))`
	r, err := c.ApplyDetectionRule(e, "r", 1, openDeclarations(), expr)
	require.NoError(t, err)
	defer r.Close()
	var snapshots []DetectionSnapshot
	for i, path := range []string{"/a", "/a", "/b", "/c", "/d", "/e"} {
		s, err := r.Observe(openEvent(path), int64(i), scopes)
		require.NoError(t, err)
		require.Equal(t, i == 2 || i == 5, s.Triggered())
		snapshots = append(snapshots, s)
	}
	// Evaluate after later observations have changed both windows.
	for range 2 {
		for i, s := range snapshots {
			alert, matched, err := s.Evaluate()
			require.NoError(t, err)
			require.Equal(t, i == 2, matched)
			if matched {
				require.Equal(t, DetectionAlert{Message: "2 distinct paths for 42", UniqueID: "true:3"}, alert)
			}
		}
	}
	require.Empty(t, c.programCache)
}

func TestDetectionSSH(t *testing.T) {
	c, e, scopes := detectionSetup(t)
	decls := []plan.Declaration{{
		Name: "ssh_burst", Type: detection.CountEvents, EventType: utils.SSHEventType, Scope: "container",
		When:    []plan.Condition{{Field: "event.dstPort", Op: "==", Value: 22}},
		GroupBy: "event.srcIp", Threshold: 10, Window: time.Minute,
	}}
	expr := typesv1.RuleExpressions{
		RuleExpression: []typesv1.RuleExpression{{EventType: utils.SSHEventType, Expression: `detection.triggered("ssh_burst")`}},
		Message:        `"At least 10 SSH banners from " + event.srcIp`, UniqueID: "event.srcIp",
	}
	r, err := c.ApplyDetectionRule(e, "r", 1, decls, expr)
	require.NoError(t, err)
	event := &events.EnrichedEvent{Event: &utils.StructEvent{EventType: utils.SSHEventType, DstPort: 22, SrcIP: "192.0.2.1"}}
	for i := range 11 {
		s, err := r.Observe(event, int64(i), scopes)
		require.NoError(t, err)
		alert, matched, err := s.Evaluate()
		require.NoError(t, err)
		require.Equal(t, i == 9, matched)
		if matched {
			require.Equal(t, DetectionAlert{"At least 10 SSH banners from 192.0.2.1", "192.0.2.1"}, alert)
		}
	}
	for _, tc := range []struct {
		event *events.EnrichedEvent
		want  string
	}{
		{event, "192.0.2.1"},
		{openEvent("/a"), "missing"},
		{&events.EnrichedEvent{Event: &utils.StructEvent{EventType: utils.SSHEventType}}, "missing"},
	} {
		got, err := c.EvaluateExpression(tc.event, `has(event.srcIp) ? event.srcIp : "missing"`)
		require.NoError(t, err)
		require.Equal(t, tc.want, got)
	}
}

func TestDetectionValidation(t *testing.T) {
	c, e, scopes := detectionSetup(t)
	decls := openDeclarations()
	valid := openExpressions(`detection.triggered("opens")`)
	r, err := c.ApplyDetectionRule(e, "r", 1, decls, valid)
	require.NoError(t, err)
	_, err = r.Observe(openEvent("/a"), 0, scopes)
	require.NoError(t, err)
	for _, tc := range []struct{ source, problem string }{
		{`detection.triggered("missing")`, "undeclared detection"},
		{`false && detection.triggered("missing")`, "undeclared detection"},
		{`detection.cappedCount(event.comm) > 0`, "literal detection name"},
		{`detection.triggered("op" + "ens")`, "literal detection name"},
		{`detection.triggered(123)`, "literal detection name"},
		{`detection.triggered("opens", "paths")`, "undeclared reference"},
		{`detection.count("paths") > 0`, "undeclared reference"},
		{`other.triggered("opens")`, "undeclared reference"},
		{`detection.cappedCount("opens")`, "expected bool"},
		{`detection.triggered("opens") > 0`, "overload"},
		{`@triggered0`, "Syntax error"},
	} {
		_, err := c.ApplyDetectionRule(e, "r", 2, decls, openExpressions(tc.source))
		require.ErrorContains(t, err, tc.problem, tc.source)
	}
	bad := valid
	bad.Message = `string(detection.cappedCount("unknown"))`
	_, err = c.ApplyDetectionRule(e, "r", 2, decls, bad)
	require.ErrorContains(t, err, "message: ")
	bad = valid
	bad.UniqueID = `detection.triggered("opens")`
	_, err = c.ApplyDetectionRule(e, "r", 2, decls, bad)
	require.ErrorContains(t, err, "uniqueId: expected string")
	_, err = c.ApplyDetectionRule(e, "r", 2, nil, valid)
	require.Error(t, err)
	_, err = c.ApplyDetectionRule(e, "r", 2, decls, typesv1.RuleExpressions{})
	require.Error(t, err)
	_, err = c.ApplyDetectionRule(e, "r", 2, append(decls, decls[0]), valid)
	require.Error(t, err)
	// Invalid replacements leave the first generation and its history live.
	for i := range 2 {
		s, err := r.Observe(openEvent("/a"), int64(i+1), scopes)
		require.NoError(t, err)
		require.Equal(t, i == 1, s.Triggered())
	}
}

func TestDetectionSkippedAndRejected(t *testing.T) {
	c, e, scopes := detectionSetup(t)
	decls := openDeclarations()
	decls[0].When = []plan.Condition{{Field: "event.path", Op: "prefix", Value: "/etc/"}}
	decls[1].Scope = "pod"
	third := decls[0]
	third.Name, third.When, third.Threshold = "unfiltered", nil, 1
	expr := openExpressions(`!detection.triggered("paths") && detection.cappedCount("paths") == 0 &&
		detection.cappedCount("opens") == 0 && detection.triggered("unfiltered")`)
	expr.Message = `string(detection.cappedCount("unfiltered"))`
	r, err := c.ApplyDetectionRule(e, "r", 1, append(decls, third), expr)
	require.NoError(t, err)
	// The first declaration misses, the second has no scope and the third
	// crosses. Each snapshot must remain in its own position.
	s, err := r.Observe(openEvent("/data/file"), 1, scopes)
	require.ErrorIs(t, err, detection.ErrInvalidKey)
	require.ErrorContains(t, err, "paths")
	require.True(t, s.Triggered())
	alert, matched, err := s.Evaluate()
	require.NoError(t, err)
	require.True(t, matched)
	require.Equal(t, "1", alert.Message)
	unrelated, err := r.Observe(&events.EnrichedEvent{Event: &utils.StructEvent{EventType: utils.ExecveEventType}}, 2, scopes)
	require.NoError(t, err)
	require.False(t, unrelated.Triggered())
	_, matched, err = unrelated.Evaluate()
	require.NoError(t, err)
	require.False(t, matched)
}

func TestDetectionSuppressionDoesNotUndoCrossing(t *testing.T) {
	const divideByZero = `1 / (int(event.pid) - 42)`
	for _, phase := range []string{"false predicate", "predicate", "message", "uniqueId"} {
		t.Run(phase, func(t *testing.T) {
			c, e, scopes := detectionSetup(t)
			decls := openDeclarations()[:1]
			decls[0].Threshold = 1
			expr := openExpressions(`detection.triggered("opens")`)
			switch phase {
			case "false predicate":
				expr.RuleExpression = append(expr.RuleExpression, typesv1.RuleExpression{EventType: utils.OpenEventType, Expression: "false"})
				expr.Message = "string(" + divideByZero + ")"
			case "predicate":
				expr.RuleExpression[0].Expression += " && " + divideByZero + " > 0"
			case "message":
				expr.Message = "string(" + divideByZero + ")"
			case "uniqueId":
				expr.UniqueID = "string(" + divideByZero + ")"
			}
			r, err := c.ApplyDetectionRule(e, "r", 1, decls, expr)
			require.NoError(t, err)
			s, err := r.Observe(openEvent("/a"), 1, scopes)
			require.NoError(t, err)
			require.True(t, s.Triggered())
			_, matched, err := s.Evaluate()
			require.False(t, matched)
			if phase == "false predicate" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
			next, err := r.Observe(openEvent("/b"), 2, scopes)
			require.NoError(t, err)
			require.False(t, next.Triggered())
			_, matched, err = next.Evaluate()
			require.NoError(t, err)
			require.False(t, matched)
		})
	}
}

func TestDetectionIsolation(t *testing.T) {
	c, e, scopes := detectionSetup(t)
	expr := openExpressions(`detection.triggered("opens")`)
	decls := openDeclarations()
	first, err := c.ApplyDetectionRule(e, "first", 1, decls, expr)
	require.NoError(t, err)
	// The same source has different slots in the second rule.
	second, err := c.ApplyDetectionRule(e, "second", 1, []plan.Declaration{decls[1], decls[0]}, expr)
	require.NoError(t, err)
	_, err = c.ApplyDetectionRule(e, "third", 1, decls[1:], expr)
	require.ErrorContains(t, err, "undeclared detection")
	ev := openEvent("/a")
	for i := range 2 {
		_, err := first.Observe(ev, int64(i), scopes)
		require.NoError(t, err)
	}
	for i := range 3 {
		for _, rule := range []*DetectionRule{first, second} {
			s, err := rule.Observe(ev, int64(i+2), scopes)
			require.NoError(t, err)
			_, matched, err := s.Evaluate()
			require.NoError(t, err)
			require.Equal(t, rule == first && i == 0 || rule == second && i == 2, matched)
		}
	}
	// The regular environment still knows nothing about detection names.
	require.Error(t, c.registerExpression(expr.RuleExpression[0].Expression))
	reloaded, err := c.ApplyDetectionRule(e, "first", 2, decls, expr)
	require.NoError(t, err)
	_, err = first.Observe(ev, 6, scopes)
	require.ErrorIs(t, err, detection.ErrRetired)
	s, err := reloaded.Observe(ev, 6, scopes)
	require.NoError(t, err)
	require.False(t, s.Triggered())
}

func TestDetectionConcurrentEvaluation(t *testing.T) {
	c, e, scopes := detectionSetup(t)
	expr := openExpressions(`detection.triggered("opens") && detection.cappedCount("opens") == 3`)
	expr.Message = `string(detection.cappedCount("opens"))`
	r, err := c.ApplyDetectionRule(e, "r", 1, openDeclarations(), expr)
	require.NoError(t, err)
	const workers = 64
	var wg sync.WaitGroup
	snapshots := make(chan DetectionSnapshot, workers)
	for range workers {
		wg.Go(func() {
			s, err := r.Observe(openEvent("/a"), 1, scopes)
			if err != nil {
				t.Error(err)
				return
			}
			snapshots <- s
			alert, matched, err := s.Evaluate()
			if err != nil || matched != s.Triggered() || matched && alert.Message != "3" {
				t.Errorf("inconsistent observation: %+v, %t, %v", alert, matched, err)
			}
		})
	}
	wg.Wait()
	close(snapshots)
	crossings := 0
	for s := range snapshots {
		if s.Triggered() {
			crossings++
		}
	}
	require.Equal(t, 1, crossings)
}

func TestDetectionObserveAllocs(t *testing.T) {
	c, e, scopes := detectionSetup(t)
	r, err := c.ApplyDetectionRule(e, "r", 1, openDeclarations(), openExpressions(`detection.triggered("opens")`))
	require.NoError(t, err)
	event := openEvent("/a")
	allocs := testing.AllocsPerRun(1000, func() {
		if _, err := r.Observe(event, 1, scopes); err != nil {
			t.Fatal(err)
		}
	})
	require.Zero(t, allocs)
}

func BenchmarkDetectionSnapshot(b *testing.B) {
	c, e, scopes := detectionSetup(b)
	expr := openExpressions(`detection.triggered("opens") && detection.cappedCount("paths") < 5`)
	expr.Message = `string(detection.cappedCount("paths")) + " paths"`
	expr.UniqueID = `string(event.pid)`
	r, err := c.ApplyDetectionRule(e, "r", 1, openDeclarations(), expr)
	require.NoError(b, err)
	ev := openEvent("/a")
	var snapshots []DetectionSnapshot
	for i := range 3 {
		s, err := r.Observe(ev, int64(i), scopes)
		require.NoError(b, err)
		snapshots = append(snapshots, s)
	}
	b.Run("observe", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := r.Observe(ev, 3, scopes); err != nil {
				b.Fatal(err)
			}
		}
	})
	for _, s := range []DetectionSnapshot{snapshots[0], snapshots[2]} {
		name := "evaluate_miss"
		if s.Triggered() {
			name = "evaluate_and_render"
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, matched, err := s.Evaluate(); err != nil || matched != s.Triggered() {
					b.Fatalf("got %t, %v", matched, err)
				}
			}
		})
	}
}

func TestDetectionExpressionGeneration(t *testing.T) {
	c, e, scopes := detectionSetup(t)
	decls := openDeclarations()
	expr := openExpressions(`detection.triggered("opens")`)
	r, err := c.ApplyDetectionRule(e, "r", 1, decls, expr)
	require.NoError(t, err)
	_, err = r.Observe(openEvent("/a"), 1, scopes)
	require.NoError(t, err)
	for _, change := range []func(*typesv1.RuleExpressions){
		func(x *typesv1.RuleExpressions) { *x = openExpressions(`detection.triggered("paths")`) },
		func(x *typesv1.RuleExpressions) { x.Message = `"changed"` },
		func(x *typesv1.RuleExpressions) { x.UniqueID = "event.path" },
	} {
		changed := expr
		change(&changed)
		_, err = c.ApplyDetectionRule(e, "r", 1, decls, changed)
		require.ErrorIs(t, err, detection.ErrGeneration)
	}
	same, err := c.ApplyDetectionRule(e, "r", 1, decls, expr)
	require.NoError(t, err)
	for i := range 2 {
		s, err := same.Observe(openEvent("/b"), int64(i+2), scopes)
		require.NoError(t, err)
		require.Equal(t, i == 1, s.Triggered())
	}
	expr.Message = `"changed"`
	next, err := c.ApplyDetectionRule(e, "r", 2, decls, expr)
	require.NoError(t, err)
	s, err := next.Observe(openEvent("/a"), 4, scopes)
	require.NoError(t, err)
	require.False(t, s.Triggered())
}
