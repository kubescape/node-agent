package rulemanager

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/detection"
	"github.com/kubescape/node-agent/pkg/detection/plan"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/metricsmanager"
	"github.com/kubescape/node-agent/pkg/rulemanager/cel"
	typesv1 "github.com/kubescape/node-agent/pkg/rulemanager/types/v1"
	"github.com/kubescape/node-agent/pkg/utils"
)

// Rule publication is serialized by the creator. Event workers read one
// immutable index and never take the loader or scope registration locks.
type detectionDispatch struct {
	engine     *detection.Engine
	compiler   *cel.CEL
	generation uint64
	active     atomic.Pointer[detectionIndex]

	mu          sync.Mutex
	nodeOnly    map[string]*detection.Scope // immutable, available before container registration
	containers  sync.Map                    // runtime ID -> *detectionRegistration
	pods        map[string]int              // pod UID -> live containers
	invalidTime atomic.Uint64
	rejected    atomic.Uint64
}

type detectionIndex struct {
	rules  map[string]*compiledDetection
	events map[utils.EventType]bool
}

type compiledDetection struct {
	generation  uint64
	fingerprint [32]byte
	program     *cel.DetectionRule
	// Each predicate type can run on admitted events. Only declaration
	// types (true) are candidates for duplicate observations.
	events map[utils.EventType]bool
}

func (c *compiledDetection) matches(eventType utils.EventType, duplicate bool) bool {
	observes, present := c.events[eventType]
	return present && (!duplicate || observes)
}

func newDetectionDispatch(cfg config.DetectionWindowsConfig, evaluator cel.RuleEvaluator) (*detectionDispatch, error) {
	compiler, ok := evaluator.(*cel.CEL)
	if !ok || compiler == nil {
		return nil, errors.New("detection windows require the CEL evaluator")
	}
	if cfg.SweepInterval <= 0 {
		return nil, errors.New("detection windows require a positive sweep interval")
	}
	engine, err := detection.NewEngine(cfg.Limits)
	if err != nil {
		return nil, err
	}
	node, err := engine.OpenScope("node")
	if err != nil {
		return nil, err
	}
	return &detectionDispatch{
		engine: engine, compiler: compiler,
		nodeOnly: map[string]*detection.Scope{"node": node}, pods: make(map[string]int),
	}, nil
}

func (d *detectionDispatch) compile(rules []typesv1.Rule) {
	old := d.active.Load()
	next := &detectionIndex{rules: make(map[string]*compiledDetection), events: make(map[utils.EventType]bool)}
	for i := range rules {
		rule := &rules[i]
		rule.DetectionGeneration = 0
		if !rule.Enabled || len(rule.Detections) == 0 {
			continue
		}
		// Fingerprint the wire rule, excluding the binding's prefilter and
		// local generation. Do not retain aliases to caller-owned inputs.
		source, err := json.Marshal(rule, json.Deterministic(true))
		if err != nil {
			logger.L().Warning("RuleManager - failed to fingerprint detection rule", helpers.String("ruleID", rule.ID), helpers.Error(err))
			continue
		}
		fingerprint := sha256.Sum256(source)
		var entry *compiledDetection
		if old != nil {
			entry = old.rules[rule.ID]
		}
		if entry == nil || entry.fingerprint != fingerprint {
			d.generation++
			program, err := d.compileRule(*rule, d.generation)
			if err != nil {
				logger.L().Warning("RuleManager - skipping invalid detection rule", helpers.String("ruleID", rule.ID), helpers.Error(err))
				continue
			}
			entry = &compiledDetection{fingerprint: fingerprint, program: program, generation: d.generation, events: make(map[utils.EventType]bool)}
			for _, expr := range rule.Expressions.RuleExpression {
				entry.events[expr.EventType] = false
			}
			for _, decl := range rule.Detections {
				entry.events[decl.EventType] = true
			}
		}
		rule.DetectionGeneration = entry.generation
		next.rules[rule.ID] = entry
		for _, decl := range rule.Detections {
			next.events[decl.EventType] = true
		}
	}
	d.active.Store(next)
	if old != nil {
		for id, entry := range old.rules {
			if next.rules[id] == nil {
				entry.program.Close()
			}
		}
	}
}

func (d *detectionDispatch) compileRule(rule typesv1.Rule, generation uint64) (*cel.DetectionRule, error) {
	declarations := make([]plan.Declaration, len(rule.Detections))
	for i, decl := range rule.Detections {
		window, err := time.ParseDuration(decl.Window)
		if err != nil {
			return nil, fmt.Errorf("detection %q: %w", decl.Name, err)
		}
		if !slices.ContainsFunc(rule.Expressions.RuleExpression, func(expr typesv1.RuleExpression) bool {
			return expr.EventType == decl.EventType
		}) {
			return nil, fmt.Errorf("detection %q: no predicate for %q", decl.Name, decl.EventType)
		}
		declarations[i] = plan.Declaration{
			Name: decl.Name, Type: decl.Type, EventType: decl.EventType, Scope: decl.Scope,
			When: decl.When, GroupBy: decl.GroupBy, DistinctBy: decl.DistinctBy,
			Threshold: decl.Threshold, Window: window,
		}
	}
	return d.compiler.ApplyDetectionRule(d.engine, rule.ID, generation, declarations, rule.Expressions)
}

// Avoid fetching a profile for a duplicate if only other pods have a
// detection of this type. Generation checks also exclude stale bindings.
func (i *detectionIndex) interested(rules []typesv1.Rule, eventType utils.EventType) bool {
	for j := range rules {
		rule := &rules[j]
		if rule.Enabled && rule.DetectionGeneration != 0 {
			entry := i.rules[rule.ID]
			if entry != nil && entry.generation == rule.DetectionGeneration && entry.events[eventType] {
				return true
			}
		}
	}
	return false
}

// Different bindings can have different prefilters. Observe only after
// the first eligible binding for each rule. Share the clock and scopes
// across rules but keep their snapshots independent.
type detectionEvent struct {
	observed  map[*compiledDetection]bool
	timestamp int64
	scopes    map[string]*detection.Scope
}

func (d *detectionDispatch) observe(e *detectionEvent, entry *compiledDetection, event *events.EnrichedEvent) (cel.DetectionSnapshot, bool) {
	// A predicate-only rule can run first. Wait for the first actual
	// declaration of this type before validating the clock and scopes.
	if e.scopes == nil && entry.events[event.Event.GetEventType()] {
		e.timestamp = detectionTimestamp(event.Event)
		if e.timestamp < 0 {
			d.invalidTime.Add(1)
		}
		// A sibling can bind the pod while this container is still waiting
		// for metadata. Node observations require no container registration.
		e.scopes = d.nodeOnly
		if reg, ok := d.containers.Load(event.ContainerID); ok {
			e.scopes = reg.(*detectionRegistration).scopes
		}
	}
	e.observed[entry] = true
	snapshot, err := entry.program.Observe(event, e.timestamp, e.scopes)
	if err != nil {
		d.rejected.Add(1)
		// A rejected sibling must not discard a successful crossing.
		if errors.Is(err, detection.ErrRetired) && !snapshot.Triggered() {
			return snapshot, false
		}
	}
	return snapshot, !event.Duplicate || snapshot.Triggered()
}

// Publish fixed outcome labels in batches, outside the event and shard paths.
func (d *detectionDispatch) run(ctx context.Context, interval time.Duration, metrics metricsmanager.MetricsManager) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var last detection.Stats
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.engine.Sweep()
			stats := d.engine.Stats()
			metrics.ReportDetectionOutcome("late", stats.Late-last.Late)
			metrics.ReportDetectionOutcome("evicted", stats.Evictions-last.Evictions)
			metrics.ReportDetectionOutcome("expired", stats.Expirations-last.Expirations)
			metrics.ReportDetectionOutcome("invalid_time", d.invalidTime.Swap(0))
			metrics.ReportDetectionOutcome("rejected", d.rejected.Swap(0))
			last = stats
		}
	}
}

// A missing timestamp must never fall back to queue or evaluation time.
// A small tolerance accommodates the gadget's boot-to-wall clock conversion.
func detectionTimestamp(event utils.K8sEvent) int64 {
	var timestamp int64
	switch e := event.(type) {
	case *utils.DatasourceEvent:
		timestamp = e.KernelTimestamp()
	case *utils.StructEvent:
		timestamp = e.Timestamp
	}
	if timestamp <= 0 || timestamp > time.Now().Add(time.Second).UnixNano() {
		return -1
	}
	return timestamp
}

// A registration and its map are immutable. Only the last container leaving
// a pod retires its shared window. A replacement pod has a different UID.
type detectionRegistration struct {
	podUID string
	scopes map[string]*detection.Scope
}

func (d *detectionDispatch) register(containerID, podUID string, done <-chan struct{}) {
	d.mu.Lock()
	defer d.mu.Unlock()
	// Shared metadata may complete after removal or even a fresh add.
	select {
	case <-done:
		return
	default:
	}
	if containerID == "" {
		return
	}
	if _, found := d.containers.Load(containerID); found {
		return
	}
	container, err := d.engine.OpenScope("container:" + containerID)
	if err != nil {
		d.rejected.Add(1)
		return
	}
	scopes := map[string]*detection.Scope{"container": container, "node": d.nodeOnly["node"]}
	if podUID != "" {
		pod, err := d.engine.OpenScope("pod:" + podUID)
		if err == nil {
			scopes["pod"] = pod
			d.pods[podUID]++
		} else {
			d.rejected.Add(1)
		}
	}
	d.containers.Store(containerID, &detectionRegistration{podUID: podUID, scopes: scopes})
}

func (d *detectionDispatch) remove(containerID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	value, ok := d.containers.LoadAndDelete(containerID)
	if !ok {
		return
	}
	reg := value.(*detectionRegistration)
	reg.scopes["container"].Close()
	if pod := reg.scopes["pod"]; pod != nil {
		d.pods[reg.podUID]--
		if d.pods[reg.podUID] == 0 {
			delete(d.pods, reg.podUID)
			pod.Close()
		}
	}
}
