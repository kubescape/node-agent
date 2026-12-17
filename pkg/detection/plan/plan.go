// Package plan compiles declarative detection filters and keys into Go
// functions. Plans run on workers after event eligibility and clock checks.
package plan

import (
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"time"

	"github.com/kubescape/node-agent/pkg/detection"
	"github.com/kubescape/node-agent/pkg/utils"
)

// Declaration is the agent's input to compilation. The rule loader supplies
// typed literals and a parsed window duration.
type Declaration struct {
	Name       string          `yaml:"name"`
	Type       detection.Kind  `yaml:"type"`
	EventType  utils.EventType `yaml:"eventType"`
	Scope      string          `yaml:"scope"`
	When       []Condition     `yaml:"when,omitempty"`
	GroupBy    string          `yaml:"groupBy"`
	DistinctBy string          `yaml:"distinctBy,omitempty"`
	Threshold  int             `yaml:"threshold"`
	Window     time.Duration   `yaml:"window"`
}

// Condition compares one registered field with a scalar or a list of literals.
type Condition struct {
	Field string `json:"field" yaml:"field"`
	Op    string `json:"op" yaml:"op"`
	Value any    `json:"value" yaml:"value"`
}

// Rule holds the bound detectors of a single immutable rule generation.
type Rule struct {
	state     *detection.Rule
	detectors map[string]*Detector
}

func (r *Rule) Close()                         { r.state.Close() }
func (r *Rule) Detector(name string) *Detector { return r.detectors[name] }

// Detector holds resolved getters and an ordered conjunction. The caller
// selects the scope handle for each event using Scope and its lifetime.
type Detector struct {
	state     *detection.Detector
	eventType utils.EventType
	scope     string
	when      []predicate
	group     func(event) (detection.Group, bool)
	member    func(event) (uint64, bool)
}

func (d *Detector) EventType() utils.EventType { return d.eventType }
func (d *Detector) Scope() string              { return d.scope }

// ApplyRule compiles all declarations before installing any state. As with
// Engine.ApplyRule, the loader must advance generation when any input changes,
// including filters, field paths and scopes.
func ApplyRule(engine *detection.Engine, id string, generation uint64, declarations []Declaration) (*Rule, error) {
	return ApplyRuleWithFingerprint(engine, id, generation, declarations, [32]byte{})
}

// ApplyRuleWithFingerprint includes the caller's expression fingerprint in
// the same generation check as the observation inputs.
func ApplyRuleWithFingerprint(engine *detection.Engine, id string, generation uint64, declarations []Declaration, expressions [32]byte) (*Rule, error) {
	defs := make([]detection.Definition, len(declarations))
	detectors := make(map[string]*Detector, len(declarations))
	for i, decl := range declarations {
		d, err := compile(decl)
		if err != nil {
			return nil, fmt.Errorf("detection %q: %w", decl.Name, err)
		}
		// The engine already compares name, kind, threshold and window.
		// Bind the remaining observation inputs to the same generation,
		// independently of the order of declarations within a rule.
		inputs, err := json.Marshal(struct {
			EventType                  utils.EventType
			Scope, GroupBy, DistinctBy string
			When                       []Condition `json:",omitempty"`
			Expressions                [32]byte
		}{decl.EventType, decl.Scope, decl.GroupBy, decl.DistinctBy, decl.When, expressions})
		if err != nil {
			return nil, fmt.Errorf("detection %q: fingerprint: %w", decl.Name, err)
		}
		defs[i] = detection.Definition{
			Name: decl.Name, Kind: decl.Type, Threshold: decl.Threshold, Window: decl.Window,
			PlanFingerprint: sha256.Sum256(inputs),
		}
		detectors[decl.Name] = d
	}
	state, err := engine.ApplyRule(id, generation, defs)
	if err != nil {
		return nil, err
	}
	for name, d := range detectors {
		d.state = state.Detector(name)
	}
	return &Rule{state: state, detectors: detectors}, nil
}

func compile(decl Declaration) (*Detector, error) {
	switch decl.Scope {
	case "container", "pod", "node":
	default:
		return nil, fmt.Errorf("invalid scope %q", decl.Scope)
	}
	fields, ok := registry[decl.EventType]
	if !ok {
		return nil, fmt.Errorf("unsupported event type %q", decl.EventType)
	}
	d := &Detector{eventType: decl.EventType, scope: decl.Scope, group: fields[decl.GroupBy].group}
	if d.group == nil {
		return nil, fmt.Errorf("groupBy requires a registered scalar field, got %q", decl.GroupBy)
	}
	switch decl.Type {
	case detection.CountDistinct:
		d.member = fields[decl.DistinctBy].member
		if d.member == nil {
			return nil, fmt.Errorf("distinctBy requires a registered scalar field, got %q", decl.DistinctBy)
		}
	case detection.CountEvents:
		if decl.DistinctBy != "" {
			return nil, fmt.Errorf("threshold does not accept distinctBy")
		}
	default:
		return nil, fmt.Errorf("unsupported type %q", decl.Type)
	}
	for i, c := range decl.When {
		f, ok := fields[c.Field]
		if !ok {
			return nil, fmt.Errorf("when[%d]: unsupported field %q", i, c.Field)
		}
		match, err := f.compile(c)
		if err != nil {
			return nil, fmt.Errorf("when[%d] %s: %w", i, c.Field, err)
		}
		d.when = append(d.when, match)
	}
	return d, nil
}

// Observe skips mismatched event types, failed conditions and missing keys
// without touching engine state. Timestamp is validated event time in ns.
func (d *Detector) Observe(scope *detection.Scope, raw utils.K8sEvent, timestamp int64) (detection.Result, error) {
	e, ok := raw.(event)
	if !ok || timestamp < 0 || e.GetEventType() != d.eventType {
		return detection.Result{}, nil
	}
	for _, match := range d.when {
		if !match(e) {
			return detection.Result{}, nil
		}
	}
	group, ok := d.group(e)
	if !ok {
		return detection.Result{}, nil
	}
	obs := detection.Observation{Timestamp: timestamp}
	if d.member != nil {
		obs.Member, ok = d.member(e)
		if !ok {
			return detection.Result{}, nil
		}
	}
	return d.state.Observe(scope, group, obs)
}
