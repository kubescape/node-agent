package rulemanager

import (
	"context"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/hashicorp/golang-lru/v2/expirable"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/contextdetection"
	"github.com/kubescape/node-agent/pkg/detection"
	"github.com/kubescape/node-agent/pkg/detection/plan"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/metricsmanager"
	"github.com/kubescape/node-agent/pkg/objectcache"
	"github.com/kubescape/node-agent/pkg/rulemanager/cel"
	"github.com/kubescape/node-agent/pkg/rulemanager/prefilter"
	"github.com/kubescape/node-agent/pkg/rulemanager/rulecooldown"
	"github.com/kubescape/node-agent/pkg/rulemanager/rulecreator"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"
	typesv1 "github.com/kubescape/node-agent/pkg/rulemanager/types/v1"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

type dispatchMetrics struct {
	profileGateMetrics
	evaluations []string
}

func (m *dispatchMetrics) ReportRuleEvaluationTime(_ context.Context, id string, _ utils.EventType, _ time.Duration) {
	m.evaluations = append(m.evaluations, id)
}

type dispatchAlerts struct {
	message, uniqueID string
}

func (a *dispatchAlerts) CreateRuleFailure(_ typesv1.Rule, _ *events.EnrichedEvent, _ objectcache.ObjectCache, message, uniqueID, _ string, _ map[string]any) types.RuleFailure {
	a.message, a.uniqueID = message, uniqueID
	return &types.GenericRuleFailure{}
}

func openRule() typesv1.Rule {
	return typesv1.Rule{
		ID: "burst", Enabled: true, ProfileDependency: armotypes.NotRequired,
		Detections: []typesv1.Detection{{
			Name: "opens", Type: detection.CountEvents, EventType: utils.OpenEventType, Scope: "container",
			When:    []plan.Condition{{Field: "event.flags", Op: "in", Value: []any{"O_WRONLY", "O_RDWR"}}},
			GroupBy: "event.pid", Threshold: 2, Window: "10s",
		}},
		Expressions: typesv1.RuleExpressions{
			RuleExpression: []typesv1.RuleExpression{{EventType: utils.OpenEventType, Expression: `detection.triggered("opens")`}},
			Message:        `"count " + string(detection.cappedCount("opens"))`,
			UniqueID:       `string(event.pid)`,
		},
	}
}

func detectionConfig() config.DetectionWindowsConfig {
	return config.DetectionWindowsConfig{Enabled: true, SweepInterval: time.Second, Limits: detection.Limits{
		Shards: 8, MaxThreshold: 128, MaxWindow: time.Hour, MaxKeyBytes: 256,
		MaxKeysPerRule: 100, MaxKeysPerScope: 100, MaxBytes: 1 << 20,
	}}
}

type dispatchFixture struct {
	rm       *RuleManager
	creator  *rulecreator.RuleCreatorImpl
	bindings *profileGateBindings
	metrics  *dispatchMetrics
	alerts   *dispatchAlerts
	exporter *profileGateExporter
	profile  *profileGateCache
}

func newDispatchFixture(t testing.TB, rules ...typesv1.Rule) *dispatchFixture {
	t.Helper()
	c, err := cel.NewCEL(objectcache.NewObjectCacheMock(), config.Config{})
	require.NoError(t, err)
	d, err := newDetectionDispatch(detectionConfig(), c)
	require.NoError(t, err)
	f := &dispatchFixture{
		creator: rulecreator.NewRuleCreator(), bindings: &profileGateBindings{},
		metrics: &dispatchMetrics{}, alerts: &dispatchAlerts{}, exporter: &profileGateExporter{}, profile: &profileGateCache{},
	}
	f.creator.SetDetectionCompiler(d.compile)
	f.load(rules...)
	cache := &stateObjectCacheFake{cpc: f.profile}
	f.rm = &RuleManager{
		ctx: t.Context(), objectCache: cache, ruleBindingCache: f.bindings,
		rulePolicyValidator: NewRulePolicyValidator(cache), metrics: f.metrics, exporter: f.exporter,
		celEvaluator: c, detections: d, ruleFailureCreator: f.alerts,
		ruleCooldown:  rulecooldown.NewRuleCooldown(rulecooldown.RuleCooldownConfig{Disabled: true, MaxSize: 1}),
		alertLogDedup: expirable.NewLRU[string, struct{}](1, nil, 0),
	}
	f.rm.podToWorkload.Set("test/pod", &podWorkloadBinding{wlid: "workload"})
	d.register("c1", "uid", nil)
	return f
}

func (f *dispatchFixture) load(rules ...typesv1.Rule) {
	f.creator.SyncRules(rules)
	f.bindings.rules = f.creator.CreateAllRules()
}

func dispatchOpen(path string, second int64, duplicate bool) *events.EnrichedEvent {
	return &events.EnrichedEvent{
		ContainerID: "c1", Duplicate: duplicate,
		Event: &utils.StructEvent{
			EventType: utils.OpenEventType, Namespace: "test", Pod: "pod",
			ContainerID: "c1", Path: path, Pid: 42, Flags: []string{"O_RDWR"}, Timestamp: (100 + second) * int64(time.Second),
		},
	}
}

func TestDetectionDocumentedRule(t *testing.T) {
	doc, err := os.ReadFile("../../docs/experiments/detection-windows.md")
	require.NoError(t, err)
	_, tail, ok := strings.Cut(string(doc), "```yaml\n")
	require.True(t, ok)
	block, _, ok := strings.Cut(tail, "```")
	require.True(t, ok)
	var rule typesv1.Rule
	require.NoError(t, yaml.UnmarshalStrict([]byte(block), &rule))
	f := newDispatchFixture(t, rule)
	for i := range 100 {
		read := dispatchOpen("/read/"+strconv.Itoa(i), 0, true)
		read.Event.(*utils.StructEvent).Flags = []string{"O_RDONLY"}
		f.rm.ReportEnrichedEvent(read)
	}
	for i := range 99 {
		for range 2 {
			f.rm.ReportEnrichedEvent(dispatchOpen("/write/"+strconv.Itoa(i), 1, true))
		}
	}
	require.Empty(t, f.metrics.evaluations)
	f.rm.ReportEnrichedEvent(dispatchOpen("/write/99", 2, true))
	require.Equal(t, []string{rule.ID}, f.metrics.evaluations)
	require.Equal(t, 1, f.exporter.alerts)
}

func TestDetectionDispatch(t *testing.T) {
	rule := openRule()
	other := openRule()
	other.ID, other.Detections[0].Threshold = "slow", 10
	ordinary := typesv1.Rule{Enabled: true, ID: "ordinary", ProfileDependency: armotypes.NotRequired, Expressions: typesv1.RuleExpressions{
		RuleExpression: []typesv1.RuleExpression{{EventType: utils.OpenEventType, Expression: "false"}},
	}}
	f := newDispatchFixture(t, rule, ordinary, other)
	// Multiple bindings for a single rule cannot accelerate the threshold.
	f.bindings.rules = append(f.bindings.rules, f.creator.CreateRuleByID(rule.ID))
	miss := dispatchOpen("A", 0, true)
	miss.Event.(*utils.StructEvent).Flags = []string{"O_RDONLY"}
	f.rm.ReportEnrichedEvent(miss)
	require.Zero(t, f.rm.detections.engine.Stats().Bytes)
	require.Empty(t, f.metrics.evaluations)

	f.rm.ReportEnrichedEvent(dispatchOpen("A", 1, false))
	require.ElementsMatch(t, []string{"ordinary", "burst", "slow"}, f.metrics.evaluations)
	require.Zero(t, f.exporter.alerts)
	f.metrics.evaluations = nil
	f.rm.ReportEnrichedEvent(dispatchOpen("A", 2, true))
	require.Equal(t, []string{"burst"}, f.metrics.evaluations)
	require.Equal(t, 1, f.exporter.alerts)
	require.Equal(t, "count 2", f.alerts.message)
	require.Equal(t, hashStringToMD5("42"), f.alerts.uniqueID)
	f.rm.ReportEnrichedEvent(dispatchOpen("A", 3, true))
	require.Len(t, f.metrics.evaluations, 1, "sustained duplicates must not enter CEL")
	f.rm.ReportEnrichedEvent(miss)
	require.Len(t, f.metrics.evaluations, 1)
	miss.Duplicate = false
	f.rm.ReportEnrichedEvent(miss)
	require.Len(t, f.metrics.evaluations, 4, "admitted filter misses still run predicates")
}

func TestDetectionDispatchTwoCrossingsOneEvaluationAndCooldown(t *testing.T) {
	rule := openRule()
	paths := rule.Detections[0]
	paths.Name, paths.Type, paths.DistinctBy = "paths", detection.CountDistinct, "event.path"
	rule.Detections = append(rule.Detections, paths)
	rule.Expressions.RuleExpression[0].Expression = `detection.triggered("opens") && detection.triggered("paths")`
	f := newDispatchFixture(t, rule)
	f.rm.ruleCooldown = rulecooldown.NewRuleCooldown(rulecooldown.RuleCooldownConfig{
		OnProfileFailure: true, //nolint:staticcheck // The legacy cooldown guard still requires this flag.
		MaxSize:          10, CooldownAfterCount: 1, CooldownDuration: time.Minute,
	})
	for _, second := range []int64{0, 20} {
		f.rm.ReportEnrichedEvent(dispatchOpen("A", second, true))
		f.rm.ReportEnrichedEvent(dispatchOpen("B", second+1, true))
	}
	require.Equal(t, []string{"burst", "burst"}, f.metrics.evaluations)
	require.Equal(t, 1, f.exporter.alerts)
	require.Equal(t, []string{"burst:cooldown"}, f.metrics.suppressed)
}

func TestDetectionDispatchDistinctRefresh(t *testing.T) {
	rule := openRule()
	rule.Detections[0].Type, rule.Detections[0].DistinctBy = detection.CountDistinct, "event.path"
	for _, duplicate := range []bool{false, true} {
		f := newDispatchFixture(t, rule)
		f.rm.ReportEnrichedEvent(dispatchOpen("A", 0, false))
		f.rm.ReportEnrichedEvent(dispatchOpen("A", 9, duplicate))
		require.Zero(t, f.exporter.alerts)
		f.rm.ReportEnrichedEvent(dispatchOpen("B", 11, false))
		require.Equal(t, 1, f.exporter.alerts)
	}
}

func TestDetectionDispatchGates(t *testing.T) {
	rule := openRule()
	rule.ProfileDependency = armotypes.Required
	rule.SupportPolicy = true
	f := newDispatchFixture(t, rule)
	event := dispatchOpen("/tmp/test", 0, true)
	f.rm.ReportEnrichedEvent(event)
	profile := &objectcache.ProjectedContainerProfile{PolicyByRuleId: map[string]v1beta1.RulePolicy{"burst": {AllowedContainer: true}}}
	f.profile.profile = profile
	f.rm.ReportEnrichedEvent(event)
	require.Equal(t, []string{"burst:profile_incomplete", "burst:policy"}, f.metrics.suppressed)
	profile.PolicyByRuleId = nil
	blocked := f.bindings.rules[0]
	blocked.Prefilter = &prefilter.Params{IgnorePrefixes: []string{"/tmp"}}
	f.bindings.rules = []typesv1.Rule{blocked}
	f.rm.ReportEnrichedEvent(event)
	require.Zero(t, f.rm.detections.engine.Stats().Bytes)
	f.bindings.rules = append(f.bindings.rules, f.creator.CreateRuleByID(rule.ID))
	f.rm.ReportEnrichedEvent(event)
	require.Empty(t, f.metrics.evaluations)
	f.rm.ReportEnrichedEvent(event)
	require.Equal(t, 1, f.exporter.alerts, "the second binding admits the event")
}

func TestDetectionDispatchReload(t *testing.T) {
	f := newDispatchFixture(t, openRule())
	event := dispatchOpen("A", 0, true)
	f.rm.ReportEnrichedEvent(event)
	first := f.bindings.rules
	f.load(openRule())
	require.Equal(t, first[0].DetectionGeneration, f.bindings.rules[0].DetectionGeneration)
	f.rm.ReportEnrichedEvent(event)
	require.Equal(t, 1, f.exporter.alerts)
	changed := openRule()
	changed.Expressions.Message = `"changed"`
	f.load(changed)
	require.Zero(t, f.rm.detections.engine.Stats().Bytes)
	current := f.bindings.rules
	f.bindings.rules = first
	f.rm.ReportEnrichedEvent(event)
	require.Zero(t, f.rm.detections.engine.Stats().Bytes, "stale binding cannot feed the new program")
	f.bindings.rules = current
	f.rm.ReportEnrichedEvent(event)
	f.rm.ReportEnrichedEvent(event)
	require.Equal(t, "changed", f.alerts.message)
	invalid := openRule()
	invalid.Detections[0].Window = "bad"
	f.load(invalid)
	require.Zero(t, f.rm.detections.engine.Stats().Bytes)
	f.rm.ReportEnrichedEvent(dispatchOpen("A", 1, false))
	require.Len(t, f.metrics.evaluations, 2, "invalid rules cannot fall back to ordinary CEL")
	f.load(openRule())
	f.rm.ReportEnrichedEvent(event)
	require.Positive(t, f.rm.detections.engine.Stats().Bytes)
	f.load()
	require.Zero(t, f.rm.detections.engine.Stats().Bytes)
	require.Empty(t, f.rm.detections.active.Load().events)
}

func TestDetectionContextAndDisabledRules(t *testing.T) {
	rule := openRule()
	rule.Tags = []string{"context:host"}
	f := newDispatchFixture(t, rule)
	event := dispatchOpen("/A", 0, true)
	f.rm.ReportEnrichedEvent(event)
	event.SourceContext = profileGateContext(contextdetection.Host)
	f.rm.ReportEnrichedEvent(event)
	require.Zero(t, f.rm.detections.engine.Stats().Bytes)
	f.rm.cfg.HostMonitoringEnabled = true
	f.rm.ReportEnrichedEvent(event)
	require.Positive(t, f.rm.detections.engine.Stats().Bytes)
	rule.Enabled = false
	f.load(rule)
	require.Zero(t, f.rm.detections.engine.Stats().Bytes)
	f.rm.ReportEnrichedEvent(event)
	require.Empty(t, f.metrics.evaluations)
}

func TestDetectionDispatchClockAndEmptyIndex(t *testing.T) {
	event := dispatchOpen("A", 0, true)
	// No routing dependencies are installed. Any work past the early exit fails.
	rm := &RuleManager{}
	rm.ReportEnrichedEvent(event)
	f := newDispatchFixture(t)
	rm.detections = f.rm.detections
	rm.ReportEnrichedEvent(event)
	f.load(openRule())
	rm.ReportEnrichedEvent(&events.EnrichedEvent{Duplicate: true, Event: &utils.StructEvent{EventType: utils.ExecveEventType}})

	for _, ts := range []int64{0, -1, time.Now().Add(time.Hour).UnixNano()} {
		event.Event.(*utils.StructEvent).Timestamp = ts
		event.Timestamp = time.Now()
		f.rm.ReportEnrichedEvent(event)
	}
	d := f.rm.detections
	require.Equal(t, uint64(3), d.invalidTime.Load())
	require.Zero(t, d.engine.Stats().Bytes)
	f.rm.ReportEnrichedEvent(dispatchOpen("A", 20, true))
	f.rm.ReportEnrichedEvent(dispatchOpen("A", 10, true))
	require.Equal(t, uint64(1), d.engine.Stats().Late)
	f.rm.ReportEnrichedEvent(dispatchOpen("A", 19, true))
	require.Equal(t, 1, f.exporter.alerts)
}

func TestDetectionDispatchScopes(t *testing.T) {
	for _, scope := range []string{"container", "pod", "node"} {
		t.Run(scope, func(t *testing.T) {
			rule := openRule()
			rule.Detections[0].Scope = scope
			f := newDispatchFixture(t, rule)
			d := f.rm.detections
			d.register("c2", "uid", nil)
			d.register("c3", "replacement-uid", nil)
			send := func(id string) {
				e := dispatchOpen("A", 0, true)
				e.ContainerID, e.Event.(*utils.StructEvent).ContainerID = id, id
				f.rm.ReportEnrichedEvent(e)
			}
			send("c1")
			d.remove("c1")
			send("c3")
			if scope == "node" {
				require.Equal(t, 1, f.exporter.alerts)
			} else {
				require.Zero(t, f.exporter.alerts)
			}
			send("c2")
			if scope == "container" {
				require.Zero(t, f.exporter.alerts)
			} else {
				require.Equal(t, 1, f.exporter.alerts)
			}
			d.remove("c2")
			d.remove("c3")
			if scope != "node" {
				require.Zero(t, d.engine.Stats().Bytes)
			}
			done := make(chan struct{})
			close(done)
			d.register("c1", "uid", done)
			_, ok := d.containers.Load("c1")
			require.False(t, ok)
		})
	}
}

func TestDetectionConcurrentDispatch(t *testing.T) {
	f := newDispatchFixture(t, openRule())
	f.rm.metrics = &metricsmanager.MetricsNoop{}
	var wg sync.WaitGroup
	for range 64 {
		wg.Go(func() { f.rm.ReportEnrichedEvent(dispatchOpen("A", 0, true)) })
	}
	wg.Wait()
	require.Equal(t, 1, f.exporter.alerts)
}

func BenchmarkDetectionDispatch(b *testing.B) {
	for _, name := range []string{"disabled", "empty", "unrelated", "filterMiss", "threshold", "distinct", "mixed", "admittedDisabled", "admittedEmpty"} {
		b.Run(name, func(b *testing.B) {
			rule := openRule()
			event := dispatchOpen("/A", 0, true)
			if name == "distinct" {
				rule.Detections[0].Type, rule.Detections[0].DistinctBy = detection.CountDistinct, "event.path"
			}
			if name == "mixed" {
				paths := rule.Detections[0]
				paths.Name, paths.Type, paths.DistinctBy = "paths", detection.CountDistinct, "event.path"
				rule.Detections = append(rule.Detections, paths)
			}
			f := newDispatchFixture(b, rule)
			f.rm.metrics = &metricsmanager.MetricsNoop{}
			ordinary := typesv1.Rule{
				ID: "ordinary", Enabled: true, ProfileDependency: armotypes.NotRequired,
				Expressions: typesv1.RuleExpressions{RuleExpression: []typesv1.RuleExpression{{EventType: utils.OpenEventType, Expression: "false"}}},
			}
			switch name {
			case "disabled":
				f.rm.detections = nil
			case "empty":
				f.load()
			case "unrelated":
				event.Event.(*utils.StructEvent).EventType = utils.ExecveEventType
			case "filterMiss":
				event.Event.(*utils.StructEvent).Flags = []string{"O_RDONLY"}
			case "mixed":
				for i := range 100 {
					ordinary.ID = strconv.Itoa(i)
					f.bindings.rules = append(f.bindings.rules, ordinary)
				}
			case "admittedDisabled", "admittedEmpty":
				f.load(ordinary)
				event.Duplicate = false
				if name == "admittedDisabled" {
					f.rm.detections = nil
				}
			}
			b.ReportAllocs()
			for b.Loop() {
				f.rm.ReportEnrichedEvent(event)
			}
		})
	}
}

type detectionOutcomes struct {
	metricsmanager.MetricsNoop
	totals map[string]uint64
}

func (m *detectionOutcomes) ReportDetectionOutcome(outcome string, delta uint64) {
	m.totals[outcome] += delta
}

func TestDetectionSweeper(t *testing.T) {
	f := newDispatchFixture(t, openRule())
	synctest.Test(t, func(t *testing.T) {
		d := f.rm.detections
		metrics := &detectionOutcomes{totals: make(map[string]uint64)}
		go d.run(t.Context(), time.Second, metrics)
		synctest.Wait()
		f.rm.ReportEnrichedEvent(dispatchOpen("/A", 10, true))
		f.rm.ReportEnrichedEvent(dispatchOpen("/A", 0, true))
		f.rm.ReportEnrichedEvent(dispatchOpen("/A", -100, true))
		synctest.Sleep(12 * time.Second)
		require.Zero(t, d.engine.Stats().Bytes)
		for _, label := range []string{"late", "invalid_time", "expired"} {
			require.Equal(t, uint64(1), metrics.totals[label], label)
		}
	})
}

type liveDetectionBindings struct {
	profileGateBindings
	creator *rulecreator.RuleCreatorImpl
}

func (b *liveDetectionBindings) GetRuleCreator() rulecreator.RuleCreator { return b.creator }
func (b *liveDetectionBindings) ListRulesForPod(string, string) []typesv1.Rule {
	return b.creator.CreateAllRules()
}

func TestDetectionManagerLifecycle(t *testing.T) {
	cfg := config.Config{DetectionWindows: detectionConfig()}
	cache := newSharedDataCache()
	cache.SetSharedContainerData("c1", &objectcache.WatchedContainerData{PodUID: "uid", Wlid: "workload"})
	c, err := cel.NewCEL(cache, cfg)
	require.NoError(t, err)
	bindings := &liveDetectionBindings{creator: rulecreator.NewRuleCreator()}
	rule := openRule()
	rule.Detections[0].Scope = "pod"
	rule.Expressions.RuleExpression[0].Expression = "false"
	bindings.creator.RegisterRule(rule)
	rm, err := CreateRuleManager(t.Context(), cfg, nil, bindings, cache, nil, &metricsmanager.MetricsNoop{}, nil, nil, nil, nil, nil, c, nil, "")
	require.NoError(t, err)
	container := podContainer("test", "pod", "c1")
	rm.ContainerCallback(containercollection.PubSubEvent{Container: container, Type: containercollection.EventTypeAddContainer})
	require.Eventually(t, func() bool { return rm.IsPodMonitored("test", "pod") }, time.Second, time.Millisecond)
	rm.ReportEnrichedEvent(dispatchOpen("/A", 0, true))
	require.Positive(t, rm.detections.engine.Stats().Bytes)

	var wg sync.WaitGroup
	wg.Go(func() {
		for range 200 {
			rm.ReportEnrichedEvent(dispatchOpen("/A", 1, true))
		}
	})
	for i := range 10 {
		updated := openRule()
		updated.Detections[0].Scope = "pod"
		updated.Detections[0].Threshold += i
		updated.Expressions.RuleExpression[0].Expression = "false"
		bindings.creator.SyncRules([]typesv1.Rule{updated})
	}
	wg.Wait()
	rm.ReportEnrichedEvent(dispatchOpen("/A", 2, true))
	require.Positive(t, rm.detections.engine.Stats().Bytes)
	rm.ContainerCallback(containercollection.PubSubEvent{Container: container, Type: containercollection.EventTypeRemoveContainer})
	require.Zero(t, rm.detections.engine.Stats().Bytes)
	rm.ReportEnrichedEvent(dispatchOpen("/A", 3, true))
	require.Zero(t, rm.detections.engine.Stats().Bytes, "a queued event cannot reopen a retired scope")
}

func TestDetectionPartialRejection(t *testing.T) {
	rule := openRule()
	other := rule.Detections[0]
	other.Name, other.Scope = "podOpens", "pod"
	rule.Detections = append(rule.Detections, other)
	rule.Expressions.RuleExpression[0].Expression = `detection.triggered("opens") && detection.cappedCount("podOpens") == 0`
	f := newDispatchFixture(t, rule)
	d := f.rm.detections
	d.remove("c1")
	d.register("c1", "", nil)
	for range 2 {
		f.rm.ReportEnrichedEvent(dispatchOpen("/A", 1, true))
	}
	require.Equal(t, uint64(2), d.rejected.Load())
	require.Equal(t, 1, f.exporter.alerts)
}

func TestDetectionPredicateOnlyClock(t *testing.T) {
	rule := openRule()
	rule.Expressions.RuleExpression = append(rule.Expressions.RuleExpression, typesv1.RuleExpression{
		EventType: utils.ExecveEventType, Expression: `detection.cappedCount("opens") == 0`,
	})
	f := newDispatchFixture(t, rule)
	exec := dispatchOpen("/A", 0, false)
	raw := exec.Event.(*utils.StructEvent)
	raw.EventType, raw.Timestamp = utils.ExecveEventType, 0
	f.rm.ReportEnrichedEvent(exec)
	require.Equal(t, 1, f.exporter.alerts)
	require.Zero(t, f.rm.detections.invalidTime.Load(), "a predicate alone does not need a clock")

	// The first bound rule has no exec observation. A later rule still
	// needs the correct clock and scope for its own observation.
	second := openRule()
	second.ID = "exec"
	second.Expressions.RuleExpression[0].EventType = utils.ExecveEventType
	second.Detections[0].EventType = utils.ExecveEventType
	second.Detections[0].When = nil
	f.load(rule, second)
	f.rm.ReportEnrichedEvent(exec)
	require.Equal(t, uint64(1), f.rm.detections.invalidTime.Load())
	raw.Timestamp = int64(time.Second)
	f.rm.ReportEnrichedEvent(exec)
	require.Positive(t, f.rm.detections.engine.Stats().Bytes)
	require.Zero(t, f.rm.detections.rejected.Load())
}

func TestDetectionNodeBeforeContainerRegistration(t *testing.T) {
	rule := openRule()
	rule.Detections[0].Scope = "node"
	f := newDispatchFixture(t, rule)
	// c1 has bound the workload. c2 is waiting for shared metadata.
	pending := dispatchOpen("/A", 0, true)
	pending.ContainerID = "c2"
	pending.Event.(*utils.StructEvent).ContainerID = "c2"
	f.rm.ReportEnrichedEvent(pending)
	f.rm.ReportEnrichedEvent(dispatchOpen("/A", 1, true))
	require.Equal(t, 1, f.exporter.alerts)
	require.Zero(t, f.rm.detections.rejected.Load())
	_, registered := f.rm.detections.containers.Load("c2")
	require.False(t, registered)
}

func TestDetectionAdmittedWithoutPodScope(t *testing.T) {
	rule := openRule()
	rule.Tags = []string{"context:host"}
	rule.Detections[0].Scope = "pod"
	rule.Expressions.RuleExpression[0].Expression = `!detection.triggered("opens") && detection.cappedCount("opens") == 0`
	f := newDispatchFixture(t, rule)
	f.rm.cfg.HostMonitoringEnabled = true
	d := f.rm.detections
	d.remove("c1")
	d.register("c1", "", nil)
	event := dispatchOpen("/A", 0, false)
	event.SourceContext = profileGateContext(contextdetection.Host)
	f.rm.ReportEnrichedEvent(event)
	require.Equal(t, 1, f.exporter.alerts)
	event.Duplicate = true
	f.rm.ReportEnrichedEvent(event)
	require.Equal(t, []string{rule.ID}, f.metrics.evaluations)
	require.Zero(t, d.engine.Stats().Bytes)
}
