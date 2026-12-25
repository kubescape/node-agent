package igbackend

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// invGuard models the exec restart fence behind FullBackend for the live
// switch invariants (docs/features/sandbox-policy.md, "Live switch
// invariants"): it records each guard call against the publications IG
// compiled so far, and the route class the fence would hold (R1).
type invGuard struct {
	inputs func() int
	// keep: the class-change guard keeps the handover (the census prepared
	// the switch); false drops it (refence). classErr refuses instead.
	keep     bool
	classErr error
	events   []invEvent
	// routeAudit, unknownAudit: the fence's custody (NativeCommitted Audit,
	// NativeOutcomeUnknown) while the child is Strict: the route may be
	// Audit (R1).
	routeAudit, unknownAudit bool
	committed                []bool
	violations               []string
	// noCustody: a guard that keeps no route custody (refences freely), so
	// R2 is checked without the fence's R1 refusal behind it.
	noCustody bool
}

type invEvent struct {
	kind   string // "change" (refence), "class" (class-change guard)
	kept   bool
	inputs int // publications compiled before the call
}

// skewInstance reports a wrong committed generation: IG committed, but
// node-agent sees a protocol fault (publication's generation check).
type skewInstance struct{ *sharedInstance }

func (s skewInstance) Generation() uint64 { return s.sharedInstance.Generation() + 1000 }

// skewEngine starts skewInstances: a first publication IG commits, then
// node-agent sees a protocol fault.
type skewEngine struct{ *SharedEngine }

func (e skewEngine) Start(ctx context.Context, name string, config FullStartConfig, emit func(RawFullVerdict)) (FullInstance, error) {
	instance, err := e.SharedEngine.Start(ctx, name, config, emit)
	if shared, ok := instance.(*sharedInstance); ok {
		return skewInstance{shared}, err
	}
	return instance, err
}

func (g *invGuard) mayBeAudit() bool { return !g.noCustody && (g.routeAudit || g.unknownAudit) }

func (g *invGuard) BeforeNativeChange(context.Context, sandboxpolicy.Binding) error {
	if g.mayBeAudit() {
		g.violations = append(g.violations, "R1: refence while the route may be Audit")
	}
	g.events = append(g.events, invEvent{kind: "change", inputs: g.inputs()})
	return nil
}

// BeforeNativeUpdate is the fence's contract for an update (R1): no
// refence while the route may be Audit, a refusal instead.
func (g *invGuard) BeforeNativeUpdate(ctx context.Context, b sandboxpolicy.Binding) error {
	if g.mayBeAudit() {
		g.events = append(g.events, invEvent{kind: "refused", inputs: g.inputs()})
		return errors.New("refence refused: the route may be Audit")
	}
	return g.BeforeNativeChange(ctx, b)
}

func (g *invGuard) BeforeNativeClassChange(ctx context.Context, b sandboxpolicy.Binding, _ string) (bool, error) {
	if g.classErr != nil {
		g.events = append(g.events, invEvent{kind: "refused", inputs: g.inputs()})
		return false, g.classErr
	}
	if !g.keep {
		return false, g.BeforeNativeUpdate(ctx, b)
	}
	g.events = append(g.events, invEvent{kind: "class", kept: true, inputs: g.inputs()})
	return true, nil
}

func (g *invGuard) NativeCommitted(_ sandboxpolicy.Binding, audit bool) {
	g.routeAudit, g.unknownAudit = audit, false
	g.committed = append(g.committed, audit)
}

func (g *invGuard) NativeOutcomeUnknown(sandboxpolicy.Binding) { g.unknownAudit = true }

// TestPublicationInvariants drives every cell of the publication table
// (sharedengine.go, publishLocked) through FullBackend and the shared
// engine, and checks on each cell the rules this layer owns:
//
//   - R1: no refence while the fence's custody says the route may be Audit.
//   - R2: a publication asks AllowClassChange only after the class-change
//     guard kept the handover in the same Replace, with no refence since.
//   - R5: NativeCommitted reports the class of the plan that committed,
//     and only on a commit.
//   - R6: a definite refusal leaves IG's route, the engine's live
//     generation and its pending publication as before the attempt (a
//     first publication refused as retryable stays pending by design); an unknown outcome
//     stays pending.
func TestPublicationInvariants(t *testing.T) {
	definite := fmt.Errorf("revise: stage: %w: no free policy object", fullruntime.ErrSharedRetryableRefusal)
	unknown := fmt.Errorf("revise: %w", context.DeadlineExceeded)
	outcomes := []struct {
		name string
		err  error
	}{{"committed", nil}, {"definite", definite}, {"drain", fmt.Errorf("%w (%w)", errFakeDraining, fullruntime.ErrSharedRevisionDraining)}, {"unknown", unknown}}
	type cell struct {
		context   string // first, update, resume, abort
		switching bool
		outcome   string
		err       error
		keep      bool  // the class-change guard keeps the handover
		classErr  error // the class-change guard refuses
		// noIntent: the resumed plan (same revision) lacks the intent its
		// pending publication carries; the guard keeps no custody.
		noIntent bool
		// fault: IG commits, then node-agent sees a protocol fault.
		fault bool
		// stale: every attempt is refused as stale (SharedPublishAttempts).
		stale bool
	}
	var cells []cell
	for _, o := range outcomes {
		cells = append(cells, cell{"first", false, o.name, o.err, true, nil, false, false, false})
		for _, ctxName := range []string{"update", "resume", "abort"} {
			for _, sw := range []bool{false, true} {
				if ctxName == "abort" && !sw {
					continue // a superseded switch is aborted by a newer switch revision
				}
				cells = append(cells, cell{ctxName, sw, o.name, o.err, true, nil, false, false, false})
			}
		}
		// The census did not prepare the switch: the guard drops the
		// handover (a refence), or refuses (no prepared classification).
		cells = append(cells, cell{"update", true, o.name + "/guard-dropped", o.err, false, nil, false, false, false},
			cell{"resume", true, o.name + "/guard-dropped", o.err, false, nil, false, false, false},
			cell{"update", true, o.name + "/guard-refused", o.err, false, errors.New("no prepared classification"), false, false, false},
			cell{"resume", true, o.name + "/guard-dropped, plan without intent", o.err, false, nil, true, false, false})
	}
	// IG commits, node-agent sees a protocol fault (a row of the table).
	cells = append(cells, cell{"update", false, "committed/protocol-fault", nil, true, nil, false, true, false},
		cell{"update", true, "committed/protocol-fault", nil, true, nil, false, true, false},
		// A first publication: the record is kept, never stopped (R6).
		cell{"first", false, "committed/protocol-fault", nil, true, nil, false, true, false},
		// Owner decision: a first publication still stale after every
		// attempt stays pending like a retryable refusal.
		cell{"first", false, "stale after SharedPublishAttempts", nil, true, nil, false, false, true})
	// Every switch cell again toward Strict (SUB-10616): an Audit route
	// switched to Strict, plus IG's census refusal (a definite refusal).
	type dirCell struct {
		cell
		toStrict bool
	}
	var all []dirCell
	for _, c := range cells {
		all = append(all, dirCell{c, false})
		if c.switching {
			all = append(all, dirCell{c, true})
		}
	}
	tainted := &fullruntime.SharedClassChangeTaintedError{Slot: 1, Census: fullruntime.SharedClassChangeCensus{Stamped: true, Tainted: 1}}
	for _, ctxName := range []string{"update", "resume", "abort"} {
		all = append(all, dirCell{cell{ctxName, true, "tainted", tainted, true, nil, false, false, false}, true})
	}
	for _, c := range all {
		t.Run(fmt.Sprintf("%s/switch=%v/to_strict=%v/%s", c.context, c.switching, c.toStrict, c.outcome), func(t *testing.T) {
			ctx := context.Background()
			f, _ := switchFixture(t, true)
			g := &invGuard{keep: true, inputs: func() int {
				if len(f.node.sessions) == 0 {
					return 0
				}
				return len(f.node.sessions[0].inputs)
			}}
			if err := f.backend.SetNativeChangeGuard(g); err != nil {
				t.Fatal(err)
			}
			plan, base := singlePlan(), singlePlan()
			if c.toStrict {
				base = auditPlan()
			}
			if c.context == "first" {
				attach := f.node.onBind
				f.node.onBind = func(s *fakeSharedSession) {
					attach(s)
					s.publishErr = c.err
					if c.stale {
						s.stale = SharedPublishAttempts
					}
				}
			} else {
				if r, err := f.backend.Replace(ctx, f.binding, base); err != nil || !r.Committed {
					t.Fatalf("first publication: %+v %v", r, err)
				}
				plan = base
				plan.Revision += "-next"
				switch {
				case c.switching && c.toStrict:
					plan = intent(singlePlan())
					plan.Revision = base.Revision + "-strict"
				case c.switching:
					plan = intent(auditPlan())
				}
				if c.context == "resume" || c.context == "abort" {
					f.node.sessions[0].publishErr = unknown
					if _, err := f.backend.Replace(ctx, f.binding, plan); !errors.Is(err, sandboxpolicy.ErrPublicationPending) {
						t.Fatalf("setup unknown outcome: %v", err)
					}
					if c.context == "abort" {
						plan.Revision += "-newer"
					}
					if c.noIntent {
						plan.ExecClassChange = false
					}
				}
				f.node.sessions[0].publishErr = c.err
			}
			g.keep, g.classErr, g.noCustody = c.keep, c.classErr, c.noIntent
			g.events, g.committed, g.violations = nil, nil, nil
			var routeBefore, genBefore, pendBefore uint64
			startInputs := g.inputs()
			rec := f.backend.records[key(f.binding)]
			if rec != nil {
				routeBefore, genBefore, pendBefore = f.node.sessions[0].route, rec.instance.Generation(), rec.instance.PendingGeneration()
			}

			if c.fault && rec != nil {
				rec.instance = skewInstance{rec.instance.(*sharedInstance)}
			} else if c.fault {
				f.backend.engine = skewEngine{f.engine}
			}

			r, err := f.backend.Replace(ctx, f.binding, plan)
			// Every cell: a later publication on the same record can stage
			// (nothing left pending in the verdict catalog for good).
			defer func() {
				f.node.sessions[0].publishErr = nil
				next := plan
				next.Revision += "-follow"
				if _, err := f.backend.Replace(ctx, f.binding, next); err != nil && strings.Contains(err.Error(), "still pending") {
					t.Errorf("follow-up publication cannot stage: %v", err)
				}
			}()

			rec = f.backend.records[key(f.binding)]
			s := f.node.sessions[0]
			// R1, custody: IG running a route that may be Audit is known to
			// the fence, whatever node-agent's own bookkeeping says.
			if !g.noCustody && s.route != routeBefore && sandboxpolicy.ExecPlanAuditOnly(plan) && !g.mayBeAudit() {
				t.Errorf("R1: IG committed an Audit route, the fence's custody does not say so (err %v)", err)
			}
			if c.stale {
				if rec == nil || rec.instance == nil || rec.instance.PendingGeneration() == 0 || !errors.Is(err, sandboxpolicy.ErrPublicationPending) || !errors.Is(err, fullruntime.ErrSharedCompiledStale) {
					t.Fatalf("stale first publication: stopped or not pending (record %v, err %v)", rec != nil && rec.instance != nil, err)
				}
				// After the checks below (deferred): the next refresh resumes it.
				defer func() {
					if r, err := f.backend.Replace(ctx, f.binding, plan); err != nil || !r.Committed {
						t.Errorf("stale first publication not resumed at the next refresh: %+v %v", r, err)
					}
				}()
			}
			if c.fault {
				if r.Committed || err == nil {
					t.Errorf("protocol fault: committed %v err %v", r.Committed, err)
				}
				if _, again := f.backend.Replace(ctx, f.binding, plan); again != nil && strings.Contains(again.Error(), "nothing pending") {
					t.Errorf("protocol fault: a later Replace resumes nothing: %v", again)
				}
				// R6: a first publication IG committed is never withdrawn:
				// the record stays, also after a later refresh.
				if again := f.backend.records[key(f.binding)]; c.context == "first" && (again == nil || again.instance == nil || again.retiring) {
					t.Errorf("R6: first publication committed in IG, then the record was stopped (IG withdraws the route)")
				}
			}
			// Toward Strict: a clean update asks IG for the class change and
			// commits; IG's census refusal is definite, never pending.
			if c.toStrict && c.context == "update" && c.keep && c.classErr == nil {
				switch c.outcome {
				case "committed":
					if !r.Committed || len(s.inputs) == startInputs || !s.inputs[len(s.inputs)-1].AllowClassChange {
						t.Errorf("to Strict: committed %v err %v, want a committed class change", r.Committed, err)
					}
				case "tainted":
					if !errors.As(err, new(*sandboxpolicy.ExecModeSwitchTaintedError)) || errors.Is(err, sandboxpolicy.ErrPublicationPending) {
						t.Errorf("to Strict census refusal: %v, want a definite tainted refusal", err)
					}
				}
			}
			// R1 (the guard model records violations).
			for _, v := range g.violations {
				t.Errorf("%s (err %v)", v, err)
			}
			// R2.
			for j := startInputs; j < len(s.inputs); j++ {
				if !s.inputs[j].AllowClassChange {
					continue
				}
				var last *invEvent
				for i := range g.events {
					if g.events[i].inputs <= j {
						last = &g.events[i]
					}
				}
				if last == nil || last.kind != "class" || !last.kept {
					t.Errorf("R2: publication %d asked AllowClassChange after guard event %+v", j, last)
				}
			}
			// R5.
			if r.Committed {
				audit := sandboxpolicy.ExecPlanAuditOnly(plan)
				if len(g.committed) != 1 || g.committed[0] != audit {
					t.Errorf("R5: committed %v, NativeCommitted %v, want [%v]", r.Committed, g.committed, audit)
				}
			} else if len(g.committed) != 0 {
				t.Errorf("R5: NativeCommitted %v without a commit", g.committed)
			}
			// R6.
			if rec == nil {
				return
			}
			pending := rec.instance.PendingGeneration()
			switch {
			case r.Committed, c.fault:
				// A commit (in IG, for a protocol fault): not a refusal.
			case len(s.inputs) == startInputs:
				// Nothing was published (the guard refused): nothing moved.
				if s.route != routeBefore || pending != pendBefore {
					t.Errorf("R6: refused before publishing, state moved: route %d->%d pending %d->%d", routeBefore, s.route, pendBefore, pending)
				}
			case c.err == unknown:
				if pending == 0 {
					t.Errorf("R6: unknown outcome not pending (err %v)", err)
				}
			case c.context == "first":
				// By design: a refused first publication stays pending so
				// the binding is kept (IG refuses the cgroup's rebind).
			case c.context == "abort":
				// The superseded unknown was aborted (its outcome stays
				// unknown to the fence); the refused newer attempt leaves
				// IG's route as it was.
				if s.route != routeBefore || pending != 0 {
					t.Errorf("R6: abort then refusal: route %d->%d pending %d", routeBefore, s.route, pending)
				}
			default:
				if s.route != routeBefore || rec.instance.Generation() != genBefore || pending != pendBefore {
					t.Errorf("R6: refusal moved state: route %d->%d generation %d->%d pending %d->%d (err %v)",
						routeBefore, s.route, genBefore, rec.instance.Generation(), pendBefore, pending, err)
				}
			}
		})
	}
}
