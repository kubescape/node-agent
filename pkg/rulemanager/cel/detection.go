package cel

import (
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common"
	"github.com/google/cel-go/common/ast"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/parser"
	"github.com/kubescape/node-agent/pkg/detection"
	"github.com/kubescape/node-agent/pkg/detection/plan"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	typesv1 "github.com/kubescape/node-agent/pkg/rulemanager/types/v1"
	"github.com/kubescape/node-agent/pkg/utils"
)

// DetectionRule owns one generation of compiled observations and CEL programs.
// Identical expression text in another rule may refer to different declarations,
// so these programs live with the rule, outside the shared expression cache.
type DetectionRule struct {
	evaluator         *CEL
	plan              *plan.Rule
	bindings          []detectionBinding
	predicates        map[utils.EventType][]cel.Program
	message, uniqueID cel.Program
}

type detectionBinding struct {
	detector         *plan.Detector
	name             string
	triggered, count string
}

// Expand only the two read accessors. The receiver and name must be literal
// so validation happens before optimization, even in an unreachable branch.
// The generated identifiers cannot be spelled in user CEL source.
func detectionAccessor(method string, variables map[string]string) cel.Macro {
	return cel.ReceiverMacro(method, 1, func(h parser.ExprHelper, target ast.Expr, args []ast.Expr) (ast.Expr, *common.Error) {
		if target.Kind() != ast.IdentKind || target.AsIdent() != "detection" {
			return nil, nil
		}
		arg := args[0]
		name, ok := arg.AsLiteral().(types.String)
		if !ok {
			return nil, h.NewError(arg.ID(), "detection."+method+" requires a literal detection name")
		}
		variable, ok := variables[string(name)]
		if !ok {
			return nil, h.NewError(arg.ID(), fmt.Sprintf("undeclared detection %q", name))
		}
		return h.NewIdent(variable), nil
	})
}

// ApplyDetectionRule validates all expressions before installing a new plan.
// The loader must advance generation when any part of the rule changes.
func (c *CEL) ApplyDetectionRule(engine *detection.Engine, id string, generation uint64, declarations []plan.Declaration, expressions typesv1.RuleExpressions) (*DetectionRule, error) {
	r, err := c.compileDetectionRule(declarations, expressions)
	if err != nil {
		return nil, err
	}
	source, err := json.Marshal(expressions)
	if err != nil {
		return nil, fmt.Errorf("fingerprint rule expressions: %w", err)
	}
	r.plan, err = plan.ApplyRuleWithFingerprint(engine, id, generation, declarations, sha256.Sum256(source))
	if err != nil {
		return nil, err
	}
	for i, decl := range declarations {
		r.bindings[i].detector = r.plan.Detector(decl.Name)
	}
	return r, nil
}

func (c *CEL) compileDetectionRule(declarations []plan.Declaration, expressions typesv1.RuleExpressions) (*DetectionRule, error) {
	c.typeMutex.RLock()
	defer c.typeMutex.RUnlock()
	if len(declarations) == 0 || len(expressions.RuleExpression) == 0 {
		return nil, errors.New("detection rule requires declarations and a predicate")
	}
	r := &DetectionRule{
		evaluator:  c,
		bindings:   make([]detectionBinding, len(declarations)),
		predicates: make(map[utils.EventType][]cel.Program),
	}
	triggered, counts := make(map[string]string), make(map[string]string)
	var opts []cel.EnvOption
	for i, decl := range declarations {
		b := &r.bindings[i]
		b.name = decl.Name
		b.triggered, b.count = fmt.Sprintf("@triggered%d", i), fmt.Sprintf("@cappedCount%d", i)
		triggered[decl.Name], counts[decl.Name] = b.triggered, b.count
		opts = append(opts, cel.Variable(b.triggered, cel.BoolType), cel.Variable(b.count, cel.IntType))
	}
	opts = append(opts, cel.Macros(detectionAccessor("triggered", triggered), detectionAccessor("cappedCount", counts)))
	env, err := c.env.Extend(opts...)
	if err != nil {
		return nil, err
	}
	compile := func(source string, want *cel.Type) (cel.Program, error) {
		tree, issues := env.Compile(source)
		if issues.Err() != nil {
			return nil, issues.Err()
		}
		if !want.IsAssignableType(tree.OutputType()) {
			return nil, fmt.Errorf("expected %s, got %s", want, tree.OutputType())
		}
		return c.buildProgram(env, tree, source)
	}
	for i, expr := range expressions.RuleExpression {
		program, err := compile(expr.Expression, cel.BoolType)
		if err != nil {
			return nil, fmt.Errorf("ruleExpression[%d]: %w", i, err)
		}
		r.predicates[expr.EventType] = append(r.predicates[expr.EventType], program)
	}
	if expressions.Message != "" {
		r.message, err = compile(expressions.Message, cel.StringType)
		if err != nil {
			return nil, fmt.Errorf("message: %w", err)
		}
	}
	if expressions.UniqueID != "" {
		r.uniqueID, err = compile(expressions.UniqueID, cel.StringType)
		if err != nil {
			return nil, fmt.Errorf("uniqueId: %w", err)
		}
	}
	return r, nil
}

// Close retires this rule generation. Identical refreshes share its lifetime.
func (r *DetectionRule) Close() { r.plan.Close() }

// DetectionSnapshot belongs to a single rule and event. Consume it before
// releasing the event. The common single detector and paired threshold
// and distinct cases need no separate allocation for the result array.
type DetectionSnapshot struct {
	rule      *DetectionRule
	event     *events.EnrichedEvent
	inline    [2]detection.Result
	rest      []detection.Result
	triggered bool
}

// Triggered reports whether any declaration crossed, without evaluating CEL.
func (s DetectionSnapshot) Triggered() bool { return s.triggered }

// Observe updates each matching declaration once, without building a CEL
// activation. Scopes are already-open lifetime handles keyed by scope kind.
// Rejections contribute a zero result. Successful siblings remain available
// to the caller even when another detector reports an error.
func (r *DetectionRule) Observe(event *events.EnrichedEvent, timestamp int64, scopes map[string]*detection.Scope) (DetectionSnapshot, error) {
	s := DetectionSnapshot{rule: r, event: event}
	eventType := event.Event.GetEventType()
	var failures error
	for i, b := range r.bindings {
		d := b.detector
		if d.EventType() != eventType {
			continue
		}
		result, err := d.Observe(scopes[d.Scope()], event.Event, timestamp)
		if err != nil {
			failures = errors.Join(failures, fmt.Errorf("detection %q: %w", b.name, err))
			continue
		}
		s.triggered = s.triggered || result.Triggered
		if i < len(s.inline) {
			s.inline[i] = result
		} else if result != (detection.Result{}) {
			if s.rest == nil {
				s.rest = make([]detection.Result, len(r.bindings)-len(s.inline))
			}
			s.rest[i-len(s.inline)] = result
		}
	}
	return s, failures
}

// DetectionAlert contains the rendered strings before the rule manager
// hashes the unique ID and applies cooldown.
type DetectionAlert struct {
	Message, UniqueID string
}

// Evaluate tests all predicates for the event type and renders a matching
// alert from the very same values. No engine state is read or changed here.
func (s DetectionSnapshot) Evaluate() (DetectionAlert, bool, error) {
	r := s.rule
	predicates := r.predicates[utils.RuleEventType(s.event.Event)]
	if len(predicates) == 0 {
		return DetectionAlert{}, false, nil
	}
	ctx := r.evaluator.CreateEvalContext(s.event)
	for i, b := range r.bindings {
		var result detection.Result
		if i < len(s.inline) {
			result = s.inline[i]
		} else if s.rest != nil {
			result = s.rest[i-len(s.inline)]
		}
		ctx[b.triggered], ctx[b.count] = result.Triggered, result.CappedCount
	}
	for _, p := range predicates {
		matched, err := evalDetection[bool](p, ctx)
		if err != nil || !matched {
			return DetectionAlert{}, false, err
		}
	}
	message, err := evalDetection[string](r.message, ctx)
	if err != nil {
		return DetectionAlert{}, false, fmt.Errorf("message: %w", err)
	}
	id, err := evalDetection[string](r.uniqueID, ctx)
	if err != nil {
		return DetectionAlert{}, false, fmt.Errorf("uniqueId: %w", err)
	}
	return DetectionAlert{Message: message, UniqueID: id}, true, nil
}

func evalDetection[T bool | string](program cel.Program, ctx map[string]any) (T, error) {
	var zero T
	if program == nil {
		return zero, nil
	}
	out, _, err := program.Eval(ctx)
	if err != nil {
		return zero, err
	}
	value, ok := out.Value().(T)
	if !ok {
		return zero, fmt.Errorf("expected %T, got %T", zero, out.Value())
	}
	return value, nil
}
