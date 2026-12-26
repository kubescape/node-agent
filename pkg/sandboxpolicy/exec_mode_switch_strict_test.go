// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
)

// strictRoutes is switchRoutes whose exec engine also switches a live Audit
// route to Strict when the plan carries the intent (SUB-10616), after IG's
// census (census, censusErr; ExecStrictEligibilityReader). tainted, drains
// and refuse are its refusals of that publication, in this order; unknown
// answers it with an undecidable outcome (ErrPublicationLatched).
type strictRoutes struct {
	*switchRoutes
	census      ExecStrictCensus
	censusErr   error
	censusReads int
	readsOf     map[string]int // census reads by binding key
	// censusHangs: the census read blocks until its context ends (at most
	// 2s, the hung IG of the test).
	censusHangs bool
	// slow: how long the census read of a binding key takes (until its
	// context ends at most).
	slow map[string]time.Duration
	// censusOf replaces census for a binding key.
	censusOf map[string]ExecStrictCensus
	// errOf: the census read of a binding key fails.
	errOf map[string]error
	// censusStarted, when set, is closed by the first census read.
	censusStarted chan struct{}
	// onCensus runs at each census read (outside c.mu).
	onCensus func()
	// drainTakes: a drain refusal comes after this long (IG's drain wait).
	drainTakes time.Duration
	tainted    *ExecStrictCensus
	refuse     error
	unknown    bool
	// uncommitted: the switch publication returns no error and commits
	// nothing.
	uncommitted bool
	toStrict    int
	// onStrengthen: the fence's guard strengthened the child before this
	// publication (the fake fence's Strict child).
	onStrengthen func(key string)
}

func (r *strictRoutes) ExecStrictEligibility(ctx context.Context, b Binding) (ExecStrictCensus, error) {
	r.censusReads++
	if r.readsOf != nil {
		r.readsOf[bindingKey(b)]++
	}
	if r.onCensus != nil {
		r.onCensus()
	}
	if r.censusStarted != nil {
		close(r.censusStarted)
		r.censusStarted = nil
	}
	if r.censusHangs {
		select {
		case <-ctx.Done():
			return ExecStrictCensus{}, ctx.Err()
		case <-time.After(2 * time.Second):
			return ExecStrictCensus{}, errors.New("hung census not bounded")
		}
	}
	select {
	case <-ctx.Done():
		return ExecStrictCensus{}, ctx.Err()
	case <-time.After(r.slow[bindingKey(b)]):
	}
	if r.class[bindingKey(b)] != "audit" {
		return ExecStrictCensus{}, errors.New("the route is not Audit")
	}
	if err := r.errOf[bindingKey(b)]; err != nil {
		return ExecStrictCensus{}, err
	}
	if census, ok := r.censusOf[bindingKey(b)]; ok {
		return census, r.censusErr
	}
	return r.census, r.censusErr
}

func (r *strictRoutes) Replace(ctx context.Context, b Binding, plan Plan) (ReplaceResult, error) {
	key := bindingKey(b)
	class := probeExecClass(Plan{Policies: execPolicies(plan)})
	if r.class[key] == "audit" && class == "strict" && plan.ExecClassChange && r.supported {
		r.intents = append(r.intents, true)
		r.toStrict++
		if r.onStrengthen != nil {
			r.onStrengthen(key)
		}
		if !errors.As(r.refuse, new(*ExecKeepsAuditError)) {
			// A keeps-Audit refusal comes before IG is asked: an earlier
			// unknown outcome stays unknown.
			r.lastUnknown = r.unknown || errors.Is(r.refuse, ErrPublicationPending)
		}
		switch {
		case r.tainted != nil:
			return ReplaceResult{}, &ExecModeSwitchTaintedError{Census: *r.tainted, Err: errors.New("fake census refusal")}
		case r.drains > 0:
			r.drains--
			time.Sleep(r.drainTakes)
			return ReplaceResult{}, &ExecModeSwitchDrainingError{Err: errSwitchDraining}
		case r.unknown:
			return ReplaceResult{}, &PublicationLatchedError{Generation: 9}
		case r.refuse != nil:
			return ReplaceResult{}, r.refuse
		case r.uncommitted:
			return ReplaceResult{}, nil
		}
		r.class[key] = "strict" // IG accepts the class change
		return r.igRoutes.Replace(ctx, b, plan)
	}
	return r.switchRoutes.Replace(ctx, b, plan)
}

// strictFence is switchFence that can strengthen a live Audit child and roll
// it back (RollbackClassStrengthen; rollbackFails failures first).
type strictFence struct {
	*switchFence
	strengthen    bool
	rollbacks     int
	rollbackFails int
	// rollbackErr replaces the default failure of a failing rollback.
	rollbackErr error
	// rollbackHangs: the rollback blocks until its context ends (at most
	// 2s, a hung attestation).
	rollbackHangs bool
	// notStrictNil: a child that is not Strict is nil before the context
	// is read, as the fence's nothing-to-roll-back paths.
	notStrictNil bool
	// c, whileUnknown: rollbacks and releases asked while the binding's
	// switch to Strict had an unknown outcome (R1: never).
	c            *Controller
	whileUnknown int
}

func (f *strictFence) noteUnknown(b Binding) {
	if f.c != nil && f.c.execSwitches[bindingKey(b)].unknown {
		f.whileUnknown++
	}
}

func (f *strictFence) ClassStrengthenSupported() bool { return f.strengthen }

func (f *strictFence) RollbackClassStrengthen(ctx context.Context, b Binding) error {
	f.noteUnknown(b)
	f.rollbacks++
	if f.notStrictNil && !f.strict[bindingKey(b)] {
		return nil // as the fence: nothing strengthened, ctx never read
	}
	if err := ctx.Err(); err != nil {
		return err // the fence's lease and attestation read ctx
	}
	if f.rollbackHangs {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
			return errors.New("hung rollback not bounded")
		}
	}
	if f.rollbackFails > 0 {
		f.rollbackFails--
		if f.rollbackErr != nil {
			return f.rollbackErr
		}
		return errors.New("fence row busy")
	}
	f.strict[bindingKey(b)] = false
	return nil
}

type strictCase struct {
	*switchCase
	routes *strictRoutes
	fence  *strictFence
}

// strictSetup runs an Audit exec policy on one running container, then edits
// it to Strict, on a node that can switch it (capable engine and fence).
func strictSetup(t *testing.T, extra ...Binding) *strictCase {
	t.Helper()
	s := strictAuditRunning(t, extra...)
	updatePolicy(t, s.client, execPolicy("exec", api.ModeEnforce))
	return s
}

// strictAuditRunning is strictSetup before the edit: the Audit exec policy
// "exec" runs on the containers.
func strictAuditRunning(t *testing.T, extra ...Binding) *strictCase {
	t.Helper()
	c, routes, writer, client, _ := holdSetup(t, time.Minute, execPolicy("exec", api.ModeAudit))
	sr := &strictRoutes{switchRoutes: &switchRoutes{igRoutes: routes, supported: true}}
	c.backend = sr
	sf := &switchFence{reconcileFenceProbe: &reconcileFenceProbe{backend: routes.fakeBackend}, weaken: true, strict: map[string]bool{}}
	fence := &strictFence{switchFence: sf, strengthen: true, c: c}
	sr.onStrengthen = func(key string) { sf.strict[key] = true }
	c.options.ExecFence = fence
	metrics := &switchMetrics{}
	c.options.ExecModeSwitchMetrics = metrics
	b := binding()
	if err := c.Refresh(t.Context(), discover(append([]Binding{b}, extra...)...)); err != nil {
		t.Fatal(err)
	}
	for _, x := range append([]Binding{b}, extra...) {
		if routes.class[bindingKey(x)] != "audit" {
			t.Fatal("Audit route not committed")
		}
	}
	return &strictCase{&switchCase{c, sr.switchRoutes, sf, writer, metrics, c.bindings[bindingKey(b)], client}, sr, fence}
}

func (s *strictCase) condition(typ string) (metav1.Condition, bool) {
	for _, c := range s.writer.reports["exec"].Status.Conditions {
		if c.Type == typ {
			return c, true
		}
	}
	return metav1.Condition{}, false
}

// A clean Audit container edited to Strict switches in place: IG's census
// reads eligible before the fence census, the plan carries the intent (the
// fence candidate too), the route commits Strict, the policy is Ready and
// nothing is rolled back. Before (release A) the edit was refused
// ExecModeSwitchRestartRequired and the route stayed Audit.
func TestExecModeSwitchAuditToStrict(t *testing.T) {
	s := strictSetup(t)
	key := bindingKey(s.b)
	if got, ok := s.condition(ExecStrictEligible); !ok || got.Status != metav1.ConditionUnknown {
		// The first refresh read no census before it (the route was new).
		t.Logf("eligibility before the edit: %+v %v", got, ok)
	}
	if err := s.c.Refresh(t.Context(), discover(s.b)); err != nil {
		t.Fatal(err)
	}
	if s.routes.class[key] != "strict" || s.routes.toStrict != 1 || s.fence.rollbacks != 0 || s.routes.withdrawals != 0 {
		t.Fatalf("class %q switches %d rollbacks %d withdrawals %d", s.routes.class[key], s.routes.toStrict, s.fence.rollbacks, s.routes.withdrawals)
	}
	if got := lastCandidate(s.fence.reconcileFenceProbe, key); got == nil || !got.Plan.ExecClassChange {
		t.Fatalf("fence candidate without the intent: %+v", got)
	}
	if got := s.ready(); got.Status != metav1.ConditionTrue {
		t.Fatalf("Ready %+v", got)
	}
	if !slices.Equal(s.metrics.results, []string{"to_strict/committed"}) {
		t.Fatalf("metrics %v", s.metrics.results)
	}
	if _, kept := s.c.execSwitches[key]; kept {
		t.Fatal("switch state kept after the commit")
	}
	// The route is Strict now: no condition (no Audit exec binding).
	if got, ok := s.condition(ExecStrictEligible); ok {
		t.Fatalf("eligibility condition on a Strict route: %+v", got)
	}
}

// A container with Audit history (here a live untracked task) is refused
// before the fence census: no intent, nothing strengthened or rolled back,
// ExecModeSwitchRestartRequired with the counts, and the eligibility
// condition False. Once the task exits the next refresh switches.
func TestExecModeSwitchAuditToStrictIneligibleThenClears(t *testing.T) {
	s := strictSetup(t)
	key := bindingKey(s.b)
	s.routes.census = ExecStrictCensus{Untracked: 1, Tainted: 2}
	for pass := 0; pass < 2; pass++ {
		_ = s.c.Refresh(t.Context(), discover(s.b))
		if s.routes.toStrict != 0 || s.fence.rollbacks != 0 || s.routes.class[key] != "audit" {
			t.Fatalf("pass %d: switches %d rollbacks %d class %q", pass, s.routes.toStrict, s.fence.rollbacks, s.routes.class[key])
		}
		if got := lastCandidate(s.fence.reconcileFenceProbe, key); got == nil || got.Plan.ExecClassChange {
			t.Fatalf("pass %d: fence candidate %+v carries the intent", pass, got)
		}
		got := s.ready()
		if got.Status != metav1.ConditionFalse || got.Reason != ExecModeSwitchRestartRequired || !strings.Contains(got.Message, "2 live processes") || !strings.Contains(got.Message, "1 untracked tasks") || strings.Contains(got.Message, "cannot change class") {
			t.Fatalf("pass %d: Ready %+v", pass, got)
		}
		if cond, ok := s.condition(ExecStrictEligible); !ok || cond.Status != metav1.ConditionFalse || !strings.Contains(cond.Message, "1 of 1") {
			t.Fatalf("pass %d: eligibility %+v %v", pass, cond, ok)
		}
	}
	if !slices.Equal(s.metrics.results, []string{"to_strict/tainted", "to_strict/tainted"}) {
		t.Fatalf("metrics %v", s.metrics.results)
	}
	s.routes.census = ExecStrictCensus{}
	if err := s.c.Refresh(t.Context(), discover(s.b)); err != nil {
		t.Fatal(err)
	}
	if s.routes.class[key] != "strict" || s.ready().Status != metav1.ConditionTrue {
		t.Fatalf("after the taint cleared: class %q Ready %+v", s.routes.class[key], s.ready())
	}
}

// A census that cannot be read is never eligible: no intent, the refusal
// says the history could not be read (retried, no restart), and the
// eligibility condition is Unknown (never True on an error).
func TestExecModeSwitchAuditToStrictCensusUnreadable(t *testing.T) {
	s := strictSetup(t)
	s.routes.censusErr = errors.New("census: route not readable")
	_ = s.c.Refresh(t.Context(), discover(s.b))
	if s.routes.toStrict != 0 {
		t.Fatal("switched on an unreadable census")
	}
	// Review round 21 #3: a read error is ExecModeSwitching, retried,
	// never a restart (no history was read).
	if got := s.ready(); got.Reason != ExecModeSwitching || !strings.Contains(got.Message, "could not be read") || strings.Contains(got.Message, "restart") {
		t.Fatalf("Ready %+v", got)
	}
	if cond, ok := s.condition(ExecStrictEligible); !ok || cond.Status != metav1.ConditionUnknown {
		t.Fatalf("eligibility %+v %v", cond, ok)
	}
}

// IG's own census refuses at the publication (a taint after the advisory
// read): the fence's strengthened child is rolled back to the Audit route,
// nothing is kept for a later refresh, and the status names the counts.
func TestExecModeSwitchAuditToStrictTaintedAtPublish(t *testing.T) {
	s := strictSetup(t)
	key := bindingKey(s.b)
	s.routes.tainted = &ExecStrictCensus{Sticky: true}
	metrics := &gaugeMetrics{switchMetrics: s.metrics}
	s.c.options.ExecModeSwitchMetrics = metrics
	_ = s.c.Refresh(t.Context(), discover(s.b))
	// Review round 5: the read before the publish was eligible; IG's
	// census at the commit refused. The condition and the gauge follow the
	// commit's census, never "can switch" next to the refusal.
	if cond, ok := s.condition(ExecStrictEligible); !ok || cond.Status != metav1.ConditionFalse {
		t.Fatalf("ExecStrictEligible %+v (ok %v), want False", cond, ok)
	}
	if metrics.last() != [2]int{1, 0} {
		t.Fatalf("gauge %v, want [1 0]", metrics.last())
	}
	if s.fence.rollbacks != 1 || s.routes.class[key] != "audit" {
		t.Fatalf("rollbacks %d class %q", s.fence.rollbacks, s.routes.class[key])
	}
	got := s.ready()
	if got.Status != metav1.ConditionFalse || got.Reason != ExecModeSwitchRestartRequired || !strings.Contains(got.Message, "lasting Audit history (a root or mount change, a mapping-gate would-deny or an unchecked birth): yes") || !strings.Contains(got.Message, "last-good Audit exec policy enforced") {
		t.Fatalf("Ready %+v", got)
	}
	if _, kept := s.c.execSwitches[key]; kept {
		t.Fatal("state kept after a clean rollback")
	}
	if !slices.Equal(metrics.results, []string{"to_strict/tainted"}) {
		t.Fatalf("metrics %v", metrics.results)
	}
}

// A drain timeout keeps the Audit route, rolls the child back, and is
// ExecModeSwitchDraining with the Audit to Strict wording; the next refresh
// switches.
func TestExecModeSwitchAuditToStrictDraining(t *testing.T) {
	s := strictSetup(t)
	key := bindingKey(s.b)
	s.routes.drains = 1
	_ = s.c.Refresh(t.Context(), discover(s.b))
	if got := s.ready(); got.Reason != ExecModeSwitchDraining || !strings.Contains(got.Message, "from Audit to Strict") || strings.Contains(got.Message, "Strict exec policy enforced") {
		t.Fatalf("Ready %+v", got)
	}
	if s.fence.rollbacks != 1 {
		t.Fatalf("rollbacks %d", s.fence.rollbacks)
	}
	if err := s.c.Refresh(t.Context(), discover(s.b)); err != nil || s.routes.class[key] != "strict" {
		t.Fatalf("retry: %v class %q", err, s.routes.class[key])
	}
}

// A rollback that fails keeps the child Strict (fail-closed) and says so;
// it is retried at each refresh, also after the policy goes back to Audit,
// until it succeeds.
func TestExecModeSwitchAuditToStrictRollbackRetried(t *testing.T) {
	s := strictSetup(t)
	key := bindingKey(s.b)
	s.routes.refuse = errors.New("no free policy object")
	s.fence.rollbackFails = 2
	_ = s.c.Refresh(t.Context(), discover(s.b))
	got := s.ready()
	if got.Status != metav1.ConditionFalse || !strings.Contains(got.Message, execSwitchRollbackTail) || strings.Contains(got.Message, "Audit exec policy enforced") {
		t.Fatalf("Ready %+v", got)
	}
	if !s.c.execSwitches[key].rollbackPending {
		t.Fatal("rollback not kept pending")
	}
	updatePolicy(t, s.client, execPolicy("exec", api.ModeAudit))
	_ = s.c.Refresh(t.Context(), discover(s.b))
	if s.fence.rollbacks != 2 || !s.c.execSwitches[key].rollbackPending || !strings.Contains(s.ready().Message, execSwitchRollbackTail) {
		t.Fatalf("second refresh: rollbacks %d state %+v Ready %+v", s.fence.rollbacks, s.c.execSwitches[key], s.ready())
	}
	if err := s.c.Refresh(t.Context(), discover(s.b)); err != nil {
		t.Fatal(err)
	}
	if _, kept := s.c.execSwitches[key]; kept || s.fence.rollbacks != 3 || s.ready().Status != metav1.ConditionTrue {
		t.Fatalf("after the rollback: state kept %v rollbacks %d Ready %+v", kept, s.fence.rollbacks, s.ready())
	}
}

// An undecidable switch to Strict (IG latched the binding): no rollback (the
// route may be Strict), no claim of either class, restart required.
func TestExecModeSwitchAuditToStrictUnknown(t *testing.T) {
	s := strictSetup(t)
	s.routes.unknown = true
	_ = s.c.Refresh(t.Context(), discover(s.b))
	got := s.ready()
	if got.Reason != ExecModeSwitchRestartRequired || !strings.Contains(got.Message, execSwitchToStrictUnknownMessage) || strings.Contains(got.Message, "Audit exec policy enforced") {
		t.Fatalf("Ready %+v", got)
	}
	if s.fence.rollbacks != 0 {
		t.Fatal("rolled back an undecided switch")
	}
	if !slices.Equal(s.metrics.results, []string{"to_strict/unknown"}) {
		t.Fatalf("metrics %v", s.metrics.results)
	}
}

// Without the fence's strengthen (an older fence) the Audit to Strict edit
// keeps release A's refusal: no census, no intent.
func TestExecModeSwitchAuditToStrictUnsupportedFence(t *testing.T) {
	s := strictSetup(t)
	s.fence.strengthen = false
	s.routes.censusReads = 0
	_ = s.c.Refresh(t.Context(), discover(s.b))
	if s.routes.censusReads != 0 || s.routes.toStrict != 0 {
		t.Fatalf("census reads %d switches %d", s.routes.censusReads, s.routes.toStrict)
	}
	if got := s.ready(); got.Reason != ExecModeSwitchRestartRequired || !strings.Contains(got.Message, "cannot change class") {
		t.Fatalf("Ready %+v", got)
	}
	if cond, ok := s.condition(ExecStrictEligible); ok {
		t.Fatalf("eligibility written with no census read: %+v", cond)
	}
}

// gaugeMetrics is switchMetrics with the ineligible-bindings gauge.
type gaugeMetrics struct {
	*switchMetrics
	gauge [][2]int // (ineligible, unknown) per report
}

func (m *gaugeMetrics) ReportSandboxPolicyExecModeSwitchIneligible(ineligible, unknown int) {
	m.gauge = append(m.gauge, [2]int{ineligible, unknown})
}

func (m *gaugeMetrics) last() [2]int { return m.gauge[len(m.gauge)-1] }

// ExecStrictEligible and the gauge come only from this refresh's census
// reads, made only for a binding whose policy moved toward Strict, once per
// binding: never True or zero on a failed census, and never carried over to
// a refresh that read none (a binding that ended, a binding discovery
// failure, a stopping agent, a restarted agent). Before, the condition was
// rebuilt only by reconcile from a census of every Audit binding, and the
// failure and stop reports reused the last one (review round 1, findings 1
// to 3).
func TestExecStrictEligibleNeverStale(t *testing.T) {
	s := strictSetup(t)
	metrics := &gaugeMetrics{switchMetrics: s.metrics}
	s.c.options.ExecModeSwitchMetrics = metrics
	refresh := func(label string) {
		t.Helper()
		s.routes.censusReads = 0
		_ = s.c.Refresh(t.Context(), discover(s.b))
		if s.routes.censusReads > 1 {
			t.Fatalf("%s: %d census reads for one binding in one refresh", label, s.routes.censusReads)
		}
	}
	want := func(label string, status metav1.ConditionStatus, gauge [2]int) {
		t.Helper()
		got, ok := s.condition(ExecStrictEligible)
		if status == "" && ok || status != "" && (!ok || got.Status != status) {
			t.Fatalf("%s: condition %+v (present %v), want %q", label, got, ok, status)
		}
		if metrics.last() != gauge {
			t.Fatalf("%s: gauge %v, want %v", label, metrics.last(), gauge)
		}
	}
	// Before the Strict edit no census is read: no condition.
	updatePolicy(t, s.client, execPolicy("exec", api.ModeAudit))
	refresh("audit")
	if s.routes.censusReads != 0 {
		t.Fatal("census read for a policy that did not move toward Strict")
	}
	want("audit", "", [2]int{0, 0})
	updatePolicy(t, s.client, execPolicy("exec", api.ModeEnforce))

	s.routes.census = ExecStrictCensus{Tainted: 1}
	refresh("ineligible")
	want("ineligible", metav1.ConditionFalse, [2]int{1, 0})
	s.routes.census, s.routes.censusErr = ExecStrictCensus{}, errors.New("census failed")
	refresh("census failed")
	want("census failed", metav1.ConditionUnknown, [2]int{0, 1})
	// Eligible, the switch drains: True (the container could switch).
	s.routes.censusErr, s.routes.drains = nil, 1
	refresh("eligible, draining")
	want("eligible, draining", metav1.ConditionTrue, [2]int{0, 0})

	// A refresh whose binding discovery fails writes no census.
	s.routes.drains = 1
	refresh("eligible, draining again")
	want("eligible, draining again", metav1.ConditionTrue, [2]int{0, 0})
	s.routes.census = ExecStrictCensus{Tainted: 1}
	refresh("ineligible again")
	_ = s.c.Refresh(t.Context(), func(context.Context, func(Binding) bool) ([]Binding, error) {
		return nil, errors.New("discovery failed")
	})
	// Review round 22 #2: the census is not read, the ineligible binding
	// is still live: unknown, never a 0.
	want("binding failure", "", [2]int{0, 1})

	// Stopping: the stop report carries no census.
	refresh("ineligible before the stop")
	want("ineligible before the stop", metav1.ConditionFalse, [2]int{1, 0})
	written := len(metrics.gauge)
	if err := s.c.StopReporting(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Review round 22 #2: stopping writes nothing (no 0 over live history).
	if len(metrics.gauge) != written {
		t.Fatalf("stopping: gauge written %v", metrics.gauge[written:])
	}
	want("stopping", "", [2]int{1, 0})

	// A new agent process has read no census: no condition.
	c2, routes2, writer2, _, _ := holdSetup(t, time.Minute, execPolicy("exec", api.ModeEnforce))
	routes2.withdrawn[bindingKey(s.b)] = true // IG refuses the rebind
	c2.backend = &strictRoutes{switchRoutes: &switchRoutes{igRoutes: routes2, supported: true}}
	_ = c2.Refresh(t.Context(), discover(s.b))
	for _, x := range writer2.reports["exec"].Status.Conditions {
		if x.Type == ExecStrictEligible {
			t.Fatalf("restarted agent writes eligibility: %+v", x)
		}
	}

	// The binding ends: no condition, the gauge back to zero.
	e := strictSetup(t)
	em := &gaugeMetrics{switchMetrics: e.metrics}
	e.c.options.ExecModeSwitchMetrics = em
	e.routes.census = ExecStrictCensus{Tainted: 1}
	_ = e.c.Refresh(t.Context(), discover(e.b))
	if got, ok := e.condition(ExecStrictEligible); !ok || got.Status != metav1.ConditionFalse || em.last() != [2]int{1, 0} {
		t.Fatalf("before the end: %+v %v gauge %v", got, ok, em.last())
	}
	_ = e.c.Refresh(t.Context(), discover())
	if got, ok := e.condition(ExecStrictEligible); ok || em.last() != [2]int{0, 0} {
		t.Fatalf("ended: %+v gauge %v", got, em.last())
	}
}

// A held Audit binding whose Strict policy came back reads IG's census once
// per refresh (holdExec and markStrictward share it), so a census that
// changes between the two reads can never report the held binding as
// keeping a last-good Audit policy (review round 1, finding 5).
func TestExecModeSwitchHeldAuditStrictBackOneCensus(t *testing.T) {
	c, routes, _, writer, _, b := heldAuditSetup(t)
	flaky := &flakyCensus{strictRoutes: routes}
	c.backend = flaky
	_ = c.Refresh(t.Context(), discover(b))
	if flaky.reads != 1 {
		t.Fatalf("census reads %d, want 1", flaky.reads)
	}
	if got := writer.reports["exec-2"].Status.Conditions[0]; got.Status != metav1.ConditionTrue || strings.Contains(got.Message, "last-good Audit") {
		t.Fatalf("Ready %+v", got)
	}
}

// flakyCensus reads eligible first, then Audit history.
type flakyCensus struct {
	*strictRoutes
	reads int
}

func (f *flakyCensus) ExecStrictEligibility(ctx context.Context, b Binding) (ExecStrictCensus, error) {
	f.reads++
	if f.reads > 1 {
		return ExecStrictCensus{Tainted: 1}, nil
	}
	return f.strictRoutes.ExecStrictEligibility(ctx, b)
}

// A switch to Strict whose outcome is pending but not latched keeps its
// intent: the next refresh resumes it with the intent (the fence keeps the
// child, no refence) and it commits. It reports ExecModeSwitching with the
// unknown outcome meanwhile, never a restart. Before, it was ended like a
// latched outcome ("restart the container") and never finalized (review
// round 1, finding 6).
func TestExecModeSwitchAuditToStrictPendingResumed(t *testing.T) {
	s := strictSetup(t)
	key := bindingKey(s.b)
	s.routes.refuse = fmt.Errorf("publication 2 pending: %w", ErrPublicationPending)
	_ = s.c.Refresh(t.Context(), discover(s.b))
	got := s.ready()
	if got.Reason != ExecModeSwitching || !strings.Contains(got.Message, "outcome is unknown") || strings.Contains(got.Message, "restart the container") || strings.Contains(got.Message, "Audit exec policy enforced") {
		t.Fatalf("pending: Ready %+v", got)
	}
	if sw := s.c.execSwitches[key]; !sw.unknown || sw.ended || s.fence.rollbacks != 0 {
		t.Fatalf("pending: switch %+v rollbacks %d", sw, s.fence.rollbacks)
	}
	s.routes.refuse = nil
	if err := s.c.Refresh(t.Context(), discover(s.b)); err != nil {
		t.Fatal(err)
	}
	// The resume asks for no census (the round outside c.mu at the start
	// of the refresh may read the one the pending pass asked for).
	if s.routes.class[key] != "strict" || s.ready().Status != metav1.ConditionTrue || s.routes.toStrict != 2 || len(s.c.censusWanted) != 0 {
		t.Fatalf("resume: class %q Ready %+v switches %d census wanted %v", s.routes.class[key], s.ready(), s.routes.toStrict, s.c.censusWanted)
	}
	if got := lastCandidate(s.fence.reconcileFenceProbe, key); got == nil || !got.Plan.ExecClassChange {
		t.Fatalf("resume without the intent: %+v", got)
	}
	if _, kept := s.c.execSwitches[key]; kept {
		t.Fatal("switch state kept after the resumed commit")
	}
}

// heldAuditSetup holds an Audit binding (its policy removed) on a node that
// can switch it, then creates a Strict policy for it within the hold.
func heldAuditSetup(t *testing.T) (*Controller, *strictRoutes, *strictFence, *fakeWriter, *holdClock, Binding) {
	t.Helper()
	c, routes, writer, client, clock := holdSetup(t, time.Minute, execPolicy("exec", api.ModeAudit))
	sr := &strictRoutes{switchRoutes: &switchRoutes{igRoutes: routes, supported: true}}
	c.backend = sr
	fence := &strictFence{switchFence: &switchFence{reconcileFenceProbe: &reconcileFenceProbe{backend: routes.fakeBackend, inherited: true}, weaken: true, strict: map[string]bool{}}, strengthen: true}
	sr.onStrengthen = func(key string) { fence.strict[key] = true }
	c.options.ExecFence = fence
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	deletePolicy(t, client, "exec")
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	heldPlanOf(t, routes.plans[key])
	createPolicy(t, client, execPolicy("exec", api.ModeEnforce), "exec-2")
	return c, sr, fence, writer, clock, b
}

// A held Audit binding whose policy comes back Strict within the hold and is
// eligible switches in place under the route's native ID; the hold ends.
// Before, it was withdrawn (ExecHoldModeChange).
func TestExecModeSwitchHeldAuditStrictBackEligible(t *testing.T) {
	c, routes, _, writer, _, b := heldAuditSetup(t)
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	if routes.withdrawals != 0 || routes.withdrawn[key] || routes.class[key] != "strict" {
		t.Fatalf("withdrawals %d class %q", routes.withdrawals, routes.class[key])
	}
	exec := execPolicies(routes.plans[key])
	if len(exec) != 1 || exec[0].Identity.UID != "exec-2" || nativeOf(exec[0]) == "exec-2" {
		t.Fatalf("Strict policy not published under the route's native ID: %+v", exec)
	}
	if _, held := c.execHolds[key]; held {
		t.Fatal("hold not ended by the committed switch")
	}
	if got := writer.reports["exec"].Status.Conditions[0]; got.Status != metav1.ConditionTrue {
		t.Fatalf("Ready %+v", got)
	}
}

// Ineligible: the allow-all Audit hold stays and the switch is retried at
// each refresh (ExecModeSwitchRestartRequired with the counts), never
// withdrawn; at the deadline the hold ends as ExecHoldExpired.
func TestExecModeSwitchHeldAuditStrictBackIneligible(t *testing.T) {
	c, routes, _, writer, clock, b := heldAuditSetup(t)
	key := bindingKey(b)
	routes.census = ExecStrictCensus{Untracked: 1}
	for pass := 0; pass < 2; pass++ {
		_ = c.Refresh(t.Context(), discover(b))
		if routes.withdrawals != 0 || routes.toStrict != 0 || routes.class[key] != "audit" {
			t.Fatalf("pass %d: withdrawals %d switches %d class %q", pass, routes.withdrawals, routes.toStrict, routes.class[key])
		}
		heldPlanOf(t, routes.plans[key])
		got := writer.reports["exec-2"].Status.Conditions[0]
		if got.Status != metav1.ConditionFalse || got.Reason != ExecModeSwitchRestartRequired || !strings.Contains(got.Message, "1 untracked tasks") || !strings.Contains(got.Message, "held allow-all") {
			t.Fatalf("pass %d: Ready %+v", pass, got)
		}
	}
	clock.now = clock.now.Add(2 * time.Minute)
	err := c.Refresh(t.Context(), discover(b))
	var refused *BindingRefusedError
	if !errors.As(err, &refused) || refused.Reason != ExecHoldExpired {
		t.Fatalf("at the deadline: %v", err)
	}
}

// An edit back to Audit while a switch to Strict is of unknown outcome: the
// fence keeps the strengthened child Strict and refuses the Audit plan, and
// the status says the switch is unresolved, never Ready, never an Audit or
// Strict claim; an edit back to Strict resumes and commits it.
func TestExecModeSwitchAuditToStrictPendingThenAuditEdit(t *testing.T) {
	s := strictSetup(t)
	key := bindingKey(s.b)
	s.routes.refuse = fmt.Errorf("publication 2 pending: %w", ErrPublicationPending)
	_ = s.c.Refresh(t.Context(), discover(s.b))
	s.routes.refuse = nil
	updatePolicy(t, s.client, execPolicy("exec", api.ModeAudit))
	_ = s.c.Refresh(t.Context(), discover(s.b))
	got := s.ready()
	if got.Status == metav1.ConditionTrue || got.Reason != ExecModeSwitching || !strings.Contains(got.Message, execSwitchToStrictPendingEditMessage) ||
		strings.Contains(got.Message, "Audit exec policy enforced") || strings.Contains(got.Message, "last-good Strict") {
		t.Fatalf("Audit edit: Ready %+v", got)
	}
	updatePolicy(t, s.client, execPolicy("exec", api.ModeEnforce))
	if err := s.c.Refresh(t.Context(), discover(s.b)); err != nil {
		t.Fatal(err)
	}
	if s.routes.class[key] != "strict" || s.ready().Status != metav1.ConditionTrue {
		t.Fatalf("back to Strict: class %q Ready %+v", s.routes.class[key], s.ready())
	}
}

// Review round 5: a held Audit binding whose switch to Strict has an
// unknown outcome is resumed. The census fails while the publication is
// pending (IG has no committed route to read), so holdExec must not ask it:
// the Strict plan resumes, also past the hold's deadline (the publication
// is in flight; its outcome decides). Before, the held plan replaced the
// Strict one, the status asked to edit back to Strict, and at the deadline
// the hold was withdrawn.
func TestExecModeSwitchHeldAuditStrictBackPendingResumed(t *testing.T) {
	for _, pastDeadline := range []bool{false, true} {
		c, routes, _, writer, clock, b := heldAuditSetup(t)
		key := bindingKey(b)
		routes.refuse = fmt.Errorf("publication 2 pending: %w", ErrPublicationPending)
		_ = c.Refresh(t.Context(), discover(b))
		if sw := c.execSwitches[key]; !sw.toStrict || !sw.unknown {
			t.Fatalf("past deadline %v: switch %+v, want unknown toward Strict", pastDeadline, sw)
		}
		routes.refuse, routes.censusErr = nil, errors.New("no committed exec route to census")
		if pastDeadline {
			// Past the deadline, within one more grace (round 16 #3).
			clock.now = clock.now.Add(90 * time.Second)
		}
		if err := c.Refresh(t.Context(), discover(b)); err != nil {
			t.Fatalf("past deadline %v: resume: %v", pastDeadline, err)
		}
		if routes.withdrawals != 0 || routes.class[key] != "strict" {
			t.Fatalf("past deadline %v: withdrawals %d class %q", pastDeadline, routes.withdrawals, routes.class[key])
		}
		if _, held := c.execHolds[key]; held {
			t.Fatalf("past deadline %v: hold not ended by the resumed switch", pastDeadline)
		}
		if got := writer.reports["exec"].Status.Conditions[0]; got.Status != metav1.ConditionTrue {
			t.Fatalf("past deadline %v: Ready %+v", pastDeadline, got)
		}
	}
}

// Review round 6 #1: the fence census holds the pod in the refresh of an
// eligible edit toward Strict: exec is held, nothing is published or
// strengthened. No rollback is asked (the real fence would refuse it: "not
// prepared"), no switch outcome is counted, and the status claims no Strict
// child. The next refresh switches.
func TestExecModeSwitchAuditToStrictFenceHeld(t *testing.T) {
	s := strictSetup(t)
	key := bindingKey(s.b)
	s.fence.held = map[types.UID]error{s.b.PodUID: errors.New("cgroup busy")}
	s.fence.rollbackFails = 10
	_ = s.c.Refresh(t.Context(), discover(s.b))
	if s.fence.rollbacks != 0 || s.c.execSwitches[key].rollbackPending {
		t.Fatalf("rollbacks %d, state %+v: want no rollback of a held publication", s.fence.rollbacks, s.c.execSwitches[key])
	}
	if slices.Contains(s.metrics.results, "to_strict/failed") {
		t.Fatalf("metrics %v: a held publication counted as a failed switch", s.metrics.results)
	}
	if got := s.ready(); strings.Contains(got.Message, execSwitchRollbackTail) {
		t.Fatalf("Ready %+v: claims the fence keeps the child Strict", got)
	}
	s.fence.held = nil
	if err := s.c.Refresh(t.Context(), discover(s.b)); err != nil || s.routes.class[key] != "strict" {
		t.Fatalf("next refresh: %v class %q", err, s.routes.class[key])
	}
}

// Review round 6 #3: a failed rollback over a refenced (unbound) Strict
// child says every exec is denied now, not only after an agent outage.
func TestExecModeSwitchAuditToStrictRollbackUnbound(t *testing.T) {
	s := strictSetup(t)
	key := bindingKey(s.b)
	s.routes.refuse = errors.New("no free policy object")
	s.fence.rollbackFails, s.fence.rollbackErr = 10, fmt.Errorf("%w: route not protected", ErrExecFenceChildUnbound)
	_ = s.c.Refresh(t.Context(), discover(s.b))
	got := s.ready()
	if sw := s.c.execSwitches[key]; !sw.rollbackPending || !sw.rollbackUnbound {
		t.Fatalf("state %+v", sw)
	}
	if got.Status != metav1.ConditionFalse || !strings.Contains(got.Message, execSwitchRollbackUnboundTail) || strings.Contains(got.Message, execSwitchRollbackTail) {
		t.Fatalf("Ready %+v, want the unbound wording", got)
	}
	// The retry at the next refresh keeps it.
	_ = s.c.Refresh(t.Context(), discover(s.b))
	if got := s.ready(); !strings.Contains(got.Message, execSwitchRollbackUnboundTail) {
		t.Fatalf("after the retry: Ready %+v", got)
	}
}

// Review round 7 #1: a resume of a pending switch meets a held fence
// census. The unknown state is kept (the route may be Strict): Switching,
// outcome unknown, never a last-good Audit claim; the next refresh resumes
// the publication.
func TestExecModeSwitchAuditToStrictPendingThenHeld(t *testing.T) {
	s := strictSetup(t)
	key := bindingKey(s.b)
	s.routes.refuse = fmt.Errorf("publication 2 pending: %w", ErrPublicationPending)
	_ = s.c.Refresh(t.Context(), discover(s.b))
	s.routes.refuse = nil
	s.fence.held = map[types.UID]error{s.b.PodUID: errors.New("cgroup busy")}
	_ = s.c.Refresh(t.Context(), discover(s.b))
	if sw := s.c.execSwitches[key]; !sw.toStrict || !sw.unknown {
		t.Fatalf("held: switch %+v, want unknown kept", sw)
	}
	if got := s.ready(); got.Status == metav1.ConditionTrue || !strings.Contains(got.Message, "outcome is unknown") || strings.Contains(got.Message, "last-good Audit exec polic") {
		t.Fatalf("held: Ready %+v", got)
	}
	s.fence.held = nil
	s.routes.censusErr = errors.New("no committed exec route to census")
	if err := s.c.Refresh(t.Context(), discover(s.b)); err != nil || s.routes.class[key] != "strict" || s.ready().Status != metav1.ConditionTrue {
		t.Fatalf("resume: %v class %q Ready %+v", err, s.routes.class[key], s.ready())
	}
}

// Review round 7 #3: the ineligible gauge keeps its last counts through a
// reconcile: no (0,0) is written at its start before the new counts, so a
// scrape in between never reads a false zero. The stop path writes nothing
// (review round 22 #2).
func TestExecStrictIneligibleGaugeNoZeroMidReconcile(t *testing.T) {
	s := strictSetup(t)
	metrics := &gaugeMetrics{switchMetrics: s.metrics}
	s.c.options.ExecModeSwitchMetrics = metrics
	s.routes.census = ExecStrictCensus{Tainted: 1}
	_ = s.c.Refresh(t.Context(), discover(s.b))
	if metrics.last() != [2]int{1, 0} {
		t.Fatalf("gauge %v, want [1 0]", metrics.last())
	}
	before := len(metrics.gauge)
	_ = s.c.Refresh(t.Context(), discover(s.b))
	for _, g := range metrics.gauge[before:] {
		if g != [2]int{1, 0} {
			t.Fatalf("gauge reports during the second reconcile %v, want only [1 0]", metrics.gauge[before:])
		}
	}
	if err := s.c.StopReporting(t.Context()); err != nil {
		t.Fatal(err)
	}
	if metrics.last() != [2]int{1, 0} {
		t.Fatalf("after stop: gauge %v, want the last counts kept (no 0 written)", metrics.last())
	}
}

// Review round 8 #1: a pending switch to Strict, then a definite refusal of
// the next publication (FullBackend aborted the superseded one, which may
// have committed Strict). The unknown outcome stays: no rollback, no
// tainted count, no last-good Audit claim.
func TestExecModeSwitchAuditToStrictUnknownThenRefused(t *testing.T) {
	s := strictSetup(t)
	key := bindingKey(s.b)
	s.routes.refuse = fmt.Errorf("publication 2 pending: %w", ErrPublicationPending)
	_ = s.c.Refresh(t.Context(), discover(s.b))
	s.routes.refuse = nil
	s.routes.tainted = &ExecStrictCensus{Untracked: 1}
	_ = s.c.Refresh(t.Context(), discover(s.b))
	if sw := s.c.execSwitches[key]; !sw.unknown || sw.rollbackPending || s.fence.rollbacks != 0 {
		t.Fatalf("switch %+v rollbacks %d, want the unknown outcome kept and no rollback", sw, s.fence.rollbacks)
	}
	if slices.Contains(s.metrics.results, "to_strict/tainted") {
		t.Fatalf("metrics %v", s.metrics.results)
	}
	if got := s.ready(); !strings.Contains(got.Message, "outcome is unknown") || strings.Contains(got.Message, "last-good Audit exec polic") {
		t.Fatalf("Ready %+v", got)
	}
}

// Review round 8 #2: a keeps-Audit refusal of the Strict plan whose rollback
// fails in the same refresh is marked as covered by the rollback.
func TestExecModeSwitchAuditToStrictKeepsAuditRollbackSameRefresh(t *testing.T) {
	s := strictSetup(t)
	key := bindingKey(s.b)
	s.fence.rollbackFails = 1
	if s.c.execSwitches == nil {
		s.c.execSwitches = map[string]execSwitch{}
	}
	keeps := &ExecKeepsAuditError{Err: errors.New("class change refused")}
	s.c.mu.Lock()
	_ = s.c.execSwitchOutcome(t.Context(), key, preparedExecBinding{toStrict: true}, ExecSectionResult{}, keeps)
	s.c.mu.Unlock()
	if !s.c.execSwitches[key].rollbackPending || !keeps.rollback {
		t.Fatalf("rollback pending %v, keeps-Audit marked %v", s.c.execSwitches[key].rollbackPending, keeps.rollback)
	}
}

// Review round 8 #3: another plan while a switch to Strict is of unknown
// outcome: its keeps-Audit refusal claims no confirmed Audit route.
func TestExecModeSwitchAuditToStrictUnknownAuditEditDisowns(t *testing.T) {
	s := strictSetup(t)
	key := bindingKey(s.b)
	s.c.execSwitches = map[string]execSwitch{key: {toStrict: true, unknown: true}}
	keeps := &ExecKeepsAuditError{Err: errors.New("no intent")}
	s.c.mu.Lock()
	_ = s.c.execSwitchOutcome(t.Context(), key, preparedExecBinding{}, ExecSectionResult{}, keeps)
	s.c.mu.Unlock()
	if !keeps.unconfirmed {
		t.Fatal("keeps-Audit refusal counted as a confirmed Audit route while IG may run Strict")
	}
}

// Review round 8 #4: the kernel's refusal (K3: the census passed, the token
// moved) is never read as eligible, and the status names the kernel's view
// instead of zero counts.
func TestExecModeSwitchAuditToStrictKernelRefusal(t *testing.T) {
	s := strictSetup(t)
	s.routes.tainted = &ExecStrictCensus{KernelMoved: true}
	_ = s.c.Refresh(t.Context(), discover(s.b))
	if cond, ok := s.condition(ExecStrictEligible); !ok || cond.Status == metav1.ConditionTrue {
		t.Fatalf("ExecStrictEligible %+v next to the kernel's refusal", cond)
	}
	if got := s.ready(); got.Reason != ExecModeSwitchRestartRequired || !strings.Contains(got.Message, "the kernel saw new Audit activity during the switch") || strings.Contains(got.Message, "0 live processes") {
		t.Fatalf("Ready %+v", got)
	}
}

// Review round 9: another plan while a switch to Strict is of unknown
// outcome, refused because IG latched or withdrew the binding: nothing can
// resume or finalize the switch, so it ends (RestartRequired), never
// "resumed at the next refresh".
func TestExecModeSwitchAuditToStrictUnknownAuditEditEnded(t *testing.T) {
	for name, backendErr := range map[string]error{
		"latched":  &PublicationLatchedError{Generation: 9},
		"terminal": &ExecBindingTerminalError{Err: errors.New("withdrawn")},
	} {
		t.Run(name, func(t *testing.T) {
			s := strictSetup(t)
			key := bindingKey(s.b)
			s.c.execSwitches = map[string]execSwitch{key: {toStrict: true, unknown: true}}
			s.c.mu.Lock()
			err := s.c.execSwitchOutcome(t.Context(), key, preparedExecBinding{}, ExecSectionResult{}, backendErr)
			s.c.mu.Unlock()
			var state *execModeSwitchState
			if sw := s.c.execSwitches[key]; !sw.ended || !sw.unknown || !errors.As(err, &state) || state.reason != ExecModeSwitchRestartRequired || state.route != routeEndedUnknown {
				t.Fatalf("switch %+v, outcome %v", sw, err)
			}
		})
	}
}

// Review round 11: the switch publication returns no error and commits
// nothing, and the rollback of the strengthened child fails: the status
// states the pending rollback (the fence keeps the child Strict), never
// nothing. Through Refresh, replaceExec already turns a nil-error,
// uncommitted result into an error (pinned below); the outcome itself must
// not depend on that.
func TestExecModeSwitchAuditToStrictUncommittedRollbackFailed(t *testing.T) {
	s := strictSetup(t)
	key := bindingKey(s.b)
	s.c.execSwitches = map[string]execSwitch{}
	s.fence.rollbackFails = 10
	s.c.mu.Lock()
	err := s.c.execSwitchOutcome(t.Context(), key, preparedExecBinding{toStrict: true}, ExecSectionResult{}, nil)
	s.c.mu.Unlock()
	var state *execModeSwitchState
	if !s.c.execSwitches[key].rollbackPending || !errors.As(err, &state) || state.route != routeRollback {
		t.Fatalf("switch %+v, outcome %v: want the rollback state", s.c.execSwitches[key], err)
	}
	// End to end (pinning): rollback status, not Ready.
	s = strictSetup(t)
	s.routes.uncommitted, s.fence.rollbackFails = true, 10
	_ = s.c.Refresh(t.Context(), discover(s.b))
	if got := s.ready(); got.Status == metav1.ConditionTrue || !strings.Contains(got.Message, execSwitchRollbackTail) {
		t.Fatalf("Ready %+v, want the rollback wording", got)
	}
}

// Review round 12 #2: the binding ends (IG withdrew it) while a rollback of
// the strengthened child is pending: the rollback state stays and is
// reported, for the Strict plan and for any other plan. Round 13: as ended
// (the Strict child denies every exec until the restart).
func TestExecModeSwitchAuditToStrictRollbackPendingTerminal(t *testing.T) {
	for _, toStrict := range []bool{false, true} {
		s := strictSetup(t)
		key := bindingKey(s.b)
		s.c.execSwitches = map[string]execSwitch{key: {toStrict: true, rollbackPending: true, rollbackCause: "fence row busy"}}
		terminal := &ExecBindingTerminalError{Err: errors.New("withdrawn")}
		s.c.mu.Lock()
		err := s.c.execSwitchOutcome(t.Context(), key, preparedExecBinding{toStrict: toStrict}, ExecSectionResult{}, terminal)
		s.c.mu.Unlock()
		var state *execModeSwitchState
		if sw, ok := s.c.execSwitches[key]; !ok || !sw.rollbackPending || !errors.As(err, &state) || state.route != routeRollbackEnded || state.reason != ExecModeSwitchRestartRequired || !sw.rollbackEnded {
			t.Fatalf("toStrict %v: switch %+v (kept %v), outcome %v", toStrict, sw, ok, err)
		}
		if !strings.Contains(err.Error(), execSwitchRollbackEndedMessage) {
			t.Fatalf("toStrict %v: %v, want the ended (deny-all) wording", toStrict, err)
		}
	}
}

// Review round 13 #1: the switch strengthened the child, then IG withdrew
// the binding (terminal). The withdrawn route cannot attest Audit, so the
// rollback fails and the Strict child denies every exec: the switch state
// stays and says so (RestartRequired, deny-all), never silently deleted. A
// later edit back to Audit keeps saying it.
func TestExecModeSwitchAuditToStrictStrengthenedThenTerminal(t *testing.T) {
	s := strictSetup(t)
	key := bindingKey(s.b)
	s.routes.refuse = &ExecBindingTerminalError{Err: errors.New("route withdrawn")}
	s.fence.rollbackFails = 100
	_ = s.c.Refresh(t.Context(), discover(s.b))
	if s.fence.rollbacks == 0 {
		t.Fatal("no rollback tried for the strengthened child")
	}
	sw, ok := s.c.execSwitches[key]
	if !ok || !sw.rollbackPending || !sw.rollbackEnded {
		t.Fatalf("switch %+v (kept %v), want the ended rollback state", sw, ok)
	}
	if got := s.ready(); got.Status == metav1.ConditionTrue || got.Reason != ExecModeSwitchRestartRequired || !strings.Contains(got.Message, execSwitchRollbackEndedMessage) {
		t.Fatalf("Ready %+v", got)
	}
	updatePolicy(t, s.client, execPolicy("exec", api.ModeAudit))
	_ = s.c.Refresh(t.Context(), discover(s.b))
	if got := s.ready(); got.Status == metav1.ConditionTrue || !strings.Contains(got.Message, execSwitchRollbackEndedMessage) {
		t.Fatalf("after the edit back to Audit: Ready %+v", got)
	}
}

// Review round 13 #2(b), round 22 #3: one budget bounds a round of census
// reads, which run outside c.mu: a hung IG census ends at the budget
// (unknown, never eligible), and strictCensus under c.mu never reads IG
// (a binding with no read of its own is unknown for the pass).
func TestExecStrictCensusBudget(t *testing.T) {
	s := strictSetup(t)
	s.c.strictCensusBudget = 50 * time.Millisecond
	s.routes.censusHangs = true
	start := time.Now()
	_ = s.c.Refresh(t.Context(), discover(s.b))
	if took := time.Since(start); took > time.Second {
		t.Fatalf("refresh held c.mu %v with a hung census, budget 50ms", took)
	}
	if cond, ok := s.condition(ExecStrictEligible); !ok || cond.Status != metav1.ConditionUnknown {
		t.Fatalf("ExecStrictEligible %+v, want Unknown", cond)
	}
	if s.routes.class[bindingKey(s.b)] != "audit" {
		t.Fatal("switched on an unread census")
	}
	// Under c.mu, no read is tried: a policy with no read is unknown.
	s.c.mu.Lock()
	s.c.strictCensusReads = nil
	reads := s.routes.censusReads
	_, err := s.c.strictCensus(t.Context(), bindingKey(s.b), "another-policy")
	s.c.mu.Unlock()
	if !errors.Is(err, errCensusNotRead) || s.routes.censusReads != reads {
		t.Fatalf("under c.mu: %v, reads %d", err, s.routes.censusReads-reads)
	}
}

// Review round 14 #1: a pending switch to Strict, then the resume is refused
// as keeps-Audit (the strengthened child was refenced meanwhile). IG may
// run Strict: no kept last-good Audit route is claimed (switchState
// disowns it for every state that names no confirmed Audit route).
func TestExecModeSwitchAuditToStrictUnknownKeepsAuditDisowned(t *testing.T) {
	s := strictSetup(t)
	s.routes.refuse = fmt.Errorf("publication 2 pending: %w", ErrPublicationPending)
	_ = s.c.Refresh(t.Context(), discover(s.b))
	s.routes.refuse = &ExecKeepsAuditError{Err: errors.New("child refenced")}
	_ = s.c.Refresh(t.Context(), discover(s.b))
	got := s.ready()
	if !s.c.execSwitches[bindingKey(s.b)].unknown || !strings.Contains(got.Message, "outcome is unknown") || strings.Contains(got.Message, "last-good Audit exec polic") {
		t.Fatalf("Ready %+v", got)
	}
}

// Review round 14 #2, round 22 #3: rollback retries run under c.mu, so the
// reconcile's rollback cap bounds them: N hung rollbacks end at the cap
// (the first ones tried, the rest past it), all still pending.
func TestExecModeSwitchRollbackRetryBudget(t *testing.T) {
	s := strictSetup(t)
	s.c.rollbackCap = 100 * time.Millisecond
	s.fence.rollbackHangs = true
	keys := []string{"a", "b", "c", "d", "e"}
	s.c.execSwitches = map[string]execSwitch{}
	for _, k := range keys {
		s.c.execSwitches[k] = execSwitch{toStrict: true, execRollback: execRollback{rollbackPending: true, rollbackCause: "earlier"}}
	}
	start := time.Now()
	s.c.mu.Lock()
	s.c.resetStrictEligibility(gaugeKeep)
	for _, k := range keys {
		s.c.retryRollback(t.Context(), k, preparedExecBinding{err: errors.New("test: no plan")})
	}
	s.c.mu.Unlock()
	if took := time.Since(start); took > time.Second {
		t.Fatalf("%d hung rollbacks held c.mu %v, cap 100ms", len(keys), took)
	}
	for _, k := range keys {
		if !s.c.execSwitches[k].rollbackPending {
			t.Fatalf("%s: rollback no longer pending", k)
		}
	}
	if cause := s.c.execSwitches["a"].rollbackCause; strings.Contains(cause, errSwitchBudget.Error()) {
		t.Fatalf("first rollback cause %q, want it tried", cause)
	}
	if cause := s.c.execSwitches["e"].rollbackCause; !strings.Contains(cause, errSwitchBudget.Error()) {
		t.Fatalf("cause %q, want the cap", cause)
	}
}

// Review round 14 #2: an ended rollback (IG withdrew the binding) mostly
// cannot succeed until the container is gone: its retries back off,
// doubling from 10s up to 5 minutes; it stays pending meanwhile.
func TestExecModeSwitchRollbackEndedBackoff(t *testing.T) {
	s := strictSetup(t)
	now := time.Unix(1000, 0)
	s.c.options.Now = func() time.Time { return now }
	s.fence.rollbackFails = 1000
	key := "k"
	s.c.execSwitches = map[string]execSwitch{key: {toStrict: true, rollbackPending: true, rollbackEnded: true}}
	retry := func() int {
		before := s.fence.rollbacks
		s.c.mu.Lock()
		s.c.resetStrictEligibility(gaugeKeep)
		s.c.retryRollback(t.Context(), key, preparedExecBinding{err: errors.New("test: no plan")})
		s.c.mu.Unlock()
		return s.fence.rollbacks - before
	}
	// Ended without a schedule: tried now, then 10s, 20s, 40s ... 5m.
	if retry() != 1 {
		t.Fatal("first retry not tried")
	}
	for _, delay := range []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second, 160 * time.Second, 5 * time.Minute, 5 * time.Minute} {
		now = now.Add(delay - time.Second)
		if retry() != 0 {
			t.Fatalf("retried before the %v backoff", delay)
		}
		now = now.Add(time.Second)
		if retry() != 1 {
			t.Fatalf("not retried after the %v backoff", delay)
		}
		if !s.c.execSwitches[key].rollbackPending {
			t.Fatal("rollback no longer pending")
		}
	}
}

// Review round 15 #1: the switch budget runs from the first census read,
// across the publications (IG's drain wait included). The rollback right
// after this refresh's own refused publication undoes this refresh's
// strengthen: it runs in the same refresh with its own timeout, never
// skipped for the shared budget, so the status is Draining over the
// last-good Audit route, not a pending rollback.
func TestExecModeSwitchOwnRollbackPastBudget(t *testing.T) {
	s := strictSetup(t)
	s.c.strictCensusBudget = 20 * time.Millisecond
	s.routes.drains, s.routes.drainTakes = 1, 60*time.Millisecond
	_ = s.c.Refresh(t.Context(), discover(s.b))
	sw := s.c.execSwitches[bindingKey(s.b)]
	if s.fence.rollbacks != 1 || sw.rollbackPending {
		t.Fatalf("rollbacks %d, switch %+v: want the own rollback run in the refresh", s.fence.rollbacks, sw)
	}
	if got := s.ready(); got.Reason != ExecModeSwitchDraining || !strings.Contains(got.Message, "last-good Audit exec policy enforced") {
		t.Fatalf("Ready %+v", got)
	}
}

// Review round 15 #2: a failure that did not read the fence child (here a
// retry skipped for the budget) keeps the last known unbound state: the
// status still says every exec is denied now.
func TestExecModeSwitchRollbackUnboundKeptOnUnreadFailure(t *testing.T) {
	s := strictSetup(t)
	key := bindingKey(s.b)
	s.c.execSwitches = map[string]execSwitch{key: {toStrict: true, rollbackPending: true, rollbackUnbound: true, rollbackCause: "unbound"}}
	s.c.mu.Lock()
	s.c.rollbackSpent = execRollbackLockCap
	s.c.retryRollback(t.Context(), key, preparedExecBinding{err: errors.New("test: no plan")})
	s.c.mu.Unlock()
	if sw := s.c.execSwitches[key]; !sw.rollbackUnbound || !strings.Contains(sw.rollbackCause, errSwitchBudget.Error()) {
		t.Fatalf("switch %+v: want the unbound state kept", sw)
	}
	// A failure that read the child bound clears it.
	s.fence.rollbackFails, s.fence.rollbackErr = 1, fmt.Errorf("%w: attestation failed", ErrExecFenceChildBound)
	s.c.mu.Lock()
	s.c.rollbackSpent, s.c.rollbackRetried = 0, nil // the next reconcile
	s.c.retryRollback(t.Context(), key, preparedExecBinding{err: errors.New("test: no plan")})
	s.c.mu.Unlock()
	if sw := s.c.execSwitches[key]; sw.rollbackUnbound {
		t.Fatalf("switch %+v: a read bound child not cleared", sw)
	}
}

// Review round 16 #1 (interim, until the fence can weaken a child without an
// attested Audit route): a Strict child the rollback cannot bind back
// (unbound, or its binding withdrawn) denies every exec, also after the
// policy is reverted to Audit. The status says so and names the restart,
// never Ready.
func TestExecModeSwitchAuditRevertDeniedChildNamesRestart(t *testing.T) {
	for _, ended := range []bool{false, true} {
		s := strictSetup(t)
		key := bindingKey(s.b)
		s.c.execSwitches = map[string]execSwitch{key: {toStrict: true, rollbackPending: true, rollbackUnbound: !ended, rollbackEnded: ended, rollbackNext: time.Now().Add(time.Hour), rollbackCause: "cannot attest"}}
		s.fence.rollbackFails, s.fence.rollbackErr = 100, fmt.Errorf("%w: route not protected", ErrExecFenceChildUnbound)
		updatePolicy(t, s.client, execPolicy("exec", api.ModeAudit))
		// Round 17: also at the next refresh (the Audit commit dropped the
		// pending rollback, so the second refresh claimed nothing).
		for refresh := range 2 {
			_ = s.c.Refresh(t.Context(), discover(s.b))
			got := s.ready()
			if got.Status == metav1.ConditionTrue || !strings.Contains(got.Message, "every exec in it is denied now") || !strings.Contains(got.Message, "restart the container") {
				t.Fatalf("ended %v refresh %d: Ready %+v", ended, refresh, got)
			}
		}
	}
}

// Review round 16 #3: the held unknown-outcome resume is bounded: still
// unknown one grace past the hold's deadline, the switch ends unknown
// (RestartRequired, the route may be Audit or Strict: no claim either way,
// never Ready, never allow-all) and the hold is withdrawn.
func TestExecModeSwitchHeldAuditStrictBackPendingCapped(t *testing.T) {
	c, routes, _, writer, clock, b := heldAuditSetup(t)
	key := bindingKey(b)
	routes.refuse = fmt.Errorf("publication 2 pending: %w", ErrPublicationPending)
	_ = c.Refresh(t.Context(), discover(b))
	clock.now = clock.now.Add(90 * time.Second)
	_ = c.Refresh(t.Context(), discover(b))
	if sw := c.execSwitches[key]; !sw.unknown || sw.ended {
		t.Fatalf("within the cap: switch %+v, want resumed, still unknown", sw)
	}
	clock.now = clock.now.Add(time.Minute)
	_ = c.Refresh(t.Context(), discover(b))
	if sw := c.execSwitches[key]; !sw.unknown || !sw.ended {
		t.Fatalf("past the cap: switch %+v, want ended unknown", sw)
	}
	if h, held := c.execHolds[key]; held && h.end == execHoldActive {
		t.Fatalf("past the cap: hold still active %+v", h)
	}
	got := writer.reports["exec-2"].Status.Conditions[0]
	if got.Status == metav1.ConditionTrue || !strings.Contains(got.Message, execEndedMayBeAuditPhrase) {
		t.Fatalf("past the cap: Ready %+v", got)
	}
}

// releaseFence is a strictFence that can release a Strict child whose
// rollback cannot attest (execStrictReleaseFence).
type releaseFence struct {
	*strictFence
	releases   int
	releaseErr error
	off        map[string]bool // released, not republished yet
	released   map[string]bool // republished by a census after the release
	routeLost  bool            // the Audit route is gone
}

// Prepare republishes a released child in its candidate's class, as the
// fence's census does for an Off child.
func (f *releaseFence) Prepare(ctx context.Context, all []ExecFenceCandidate) (map[types.UID]error, error) {
	held, err := f.strictFence.Prepare(ctx, all)
	if err != nil {
		return held, err
	}
	for _, c := range all {
		if key := bindingKey(c.Binding); f.off[key] {
			delete(f.off, key)
			strict := len(execPolicies(c.Plan)) > 0 && !ExecPlanAuditOnly(Plan{Policies: execPolicies(c.Plan)})
			f.released[key], f.strict[key] = !strict, strict
		}
	}
	return held, nil
}

func (f *releaseFence) ReleaseStrictChild(_ context.Context, b Binding) error {
	f.noteUnknown(b)
	f.releases++
	if f.releaseErr != nil {
		return f.releaseErr
	}
	f.strict[bindingKey(b)] = false
	f.off[bindingKey(b)] = true
	return nil
}

func (f *releaseFence) StrictChildReleased(_ context.Context, b Binding) bool {
	return f.released[bindingKey(b)]
}

// ReleasedChildKeepsAudit: republished Audit over an Audit route of this
// agent (routeLost: its custody ended).
func (f *releaseFence) ReleasedChildKeepsAudit(_ context.Context, b Binding) bool {
	return f.released[bindingKey(b)] && !f.routeLost
}

// releaseSetup is strictSetup with a pending rollback that can never attest
// (unbound, or ended) on a fence that can release the child.
func releaseSetup(t *testing.T, ended bool) (*strictCase, *releaseFence, string) {
	t.Helper()
	s := strictSetup(t)
	key := bindingKey(s.b)
	f := &releaseFence{strictFence: s.fence, off: map[string]bool{}, released: map[string]bool{}}
	s.c.options.ExecFence = f
	s.fence.strict[key] = true
	s.c.execSwitches = map[string]execSwitch{key: {toStrict: true, rollbackPending: true, rollbackUnbound: !ended, rollbackEnded: ended, rollbackNext: time.Now().Add(time.Hour), rollbackCause: "cannot attest"}}
	s.fence.rollbackFails, s.fence.rollbackErr = 100, fmt.Errorf("%w: route not protected", ErrExecFenceChildUnbound)
	return s, f, key
}

// Round 17 (option a): a Strict child whose rollback can never attest
// (unbound, or its binding withdrawn) is released for an Audit revert: the
// status says the republish is pending (never Ready, never Audit claimed),
// then, once a census republished the child, the switch state ends and the
// container's exec is allowed (no Strict child). Before, the child stayed
// Strict (every exec denied) until the container restarted.
func TestExecModeSwitchAuditRevertReleasesStrictChild(t *testing.T) {
	for _, ended := range []bool{false, true} {
		s, f, key := releaseSetup(t, ended)
		updatePolicy(t, s.client, execPolicy("exec", api.ModeAudit))
		_ = s.c.Refresh(t.Context(), discover(s.b))
		if f.releases != 1 || s.fence.strict[key] {
			t.Fatalf("ended %v: releases %d strict %v, want released", ended, f.releases, s.fence.strict[key])
		}
		got := s.ready()
		if got.Status == metav1.ConditionTrue || !strings.Contains(got.Message, "released; Audit exec policy pending republish") || !s.c.execSwitches[key].released {
			t.Fatalf("ended %v: Ready after the release %+v state %+v", ended, got, s.c.execSwitches[key])
		}
		_ = s.c.Refresh(t.Context(), discover(s.b))
		if sw, has := s.c.execSwitches[key]; has && sw.rollbackPending {
			t.Fatalf("ended %v: switch %+v after the republish, want cleared", ended, sw)
		}
		if got := s.ready(); strings.Contains(got.Message, "denied") || strings.Contains(got.Message, "pending republish") {
			t.Fatalf("ended %v: Ready after the republish %+v", ended, got)
		}
		if f.releases != 1 {
			t.Fatalf("ended %v: releases %d, want 1", ended, f.releases)
		}
	}
}

// Round 17: the release is refused under any doubt: an Audit to Strict
// outcome still unknown (the route may be Strict), a plan still Strict, or
// a failed release (the deny-all wording stays).
func TestExecModeSwitchStrictChildNotReleased(t *testing.T) {
	t.Run("unknown toStrict outcome", func(t *testing.T) {
		s, f, key := releaseSetup(t, false)
		sw := s.c.execSwitches[key]
		sw.unknown = true
		s.c.execSwitches[key] = sw
		updatePolicy(t, s.client, execPolicy("exec", api.ModeAudit))
		_ = s.c.Refresh(t.Context(), discover(s.b))
		if f.releases != 0 || !s.fence.strict[key] {
			t.Fatalf("releases %d strict %v, want kept Strict", f.releases, s.fence.strict[key])
		}
	})
	t.Run("plan still Strict", func(t *testing.T) {
		s, f, key := releaseSetup(t, false)
		_ = s.c.Refresh(t.Context(), discover(s.b))
		if f.releases != 0 || !s.fence.strict[key] {
			t.Fatalf("releases %d strict %v, want kept Strict", f.releases, s.fence.strict[key])
		}
	})
	for _, ended := range []bool{false, true} {
		// PR 1297 review: an Audit hold's allow-all plan, with a Strict
		// policy selected and waiting.
		t.Run(fmt.Sprintf("Strict selected over an Audit hold ended=%v", ended), func(t *testing.T) {
			c, routes, fence, _, _, b := heldAuditSetup(t)
			key := bindingKey(b)
			f := &releaseFence{strictFence: fence, off: map[string]bool{}, released: map[string]bool{}}
			c.options.ExecFence = f
			fence.strict[key] = true
			fence.rollbackFails, fence.rollbackErr = 100, fmt.Errorf("%w: route not protected", ErrExecFenceChildUnbound)
			c.execSwitches = map[string]execSwitch{key: {toStrict: true, rollbackPending: true, rollbackUnbound: !ended, rollbackEnded: ended, rollbackNext: time.Now().Add(time.Hour), rollbackCause: "cannot attest"}}
			routes.census = ExecStrictCensus{Untracked: 1}
			for range 3 {
				_ = c.Refresh(t.Context(), discover(b))
			}
			if f.releases != 0 || !fence.strict[key] || !c.execSwitches[key].rollbackPending {
				t.Fatalf("releases %d strict %v state %+v, want kept Strict", f.releases, fence.strict[key], c.execSwitches[key])
			}
		})
		t.Run(fmt.Sprintf("release fails ended=%v", ended), func(t *testing.T) {
			s, f, key := releaseSetup(t, ended)
			f.releaseErr = errors.New("fence row busy")
			updatePolicy(t, s.client, execPolicy("exec", api.ModeAudit))
			_ = s.c.Refresh(t.Context(), discover(s.b))
			if f.releases != 1 || !s.fence.strict[key] || s.c.execSwitches[key].released {
				t.Fatalf("releases %d strict %v state %+v", f.releases, s.fence.strict[key], s.c.execSwitches[key])
			}
			got := s.ready()
			if got.Status == metav1.ConditionTrue || !strings.Contains(got.Message, "every exec in it is denied now") || !strings.Contains(got.Message, "restart the container") {
				t.Fatalf("Ready %+v", got)
			}
		})
	}
}

// Round 17: the fence reports the route gone with the child strengthened
// (ErrExecFenceRouteGone; before, its rollback returned nil and the state
// was dropped with the child Strict). The rollback is ended, and an Audit
// plan releases the child (stated, never Ready, until the republish).
func TestExecModeSwitchRollbackRouteGone(t *testing.T) {
	for _, audit := range []bool{true} {
		s, f, key := releaseSetup(t, false)
		sw := s.c.execSwitches[key]
		sw.rollbackUnbound = false
		s.c.execSwitches[key] = sw
		s.fence.rollbackErr = fmt.Errorf("rollback: %w", ErrExecFenceRouteGone)
		if audit {
			updatePolicy(t, s.client, execPolicy("exec", api.ModeAudit))
		}
		_ = s.c.Refresh(t.Context(), discover(s.b))
		sw = s.c.execSwitches[key]
		if !sw.rollbackPending || !sw.rollbackEnded || sw.released != audit || f.releases != map[bool]int{false: 0, true: 1}[audit] {
			t.Fatalf("audit %v: state %+v releases %d", audit, sw, f.releases)
		}
		if got := s.ready(); got.Status == metav1.ConditionTrue {
			t.Fatalf("audit %v: Ready %+v", audit, got)
		}
	}
}

// Review round 17 #2: own rollbacks (each right after a refused
// publication) share a per-reconcile cap of twice the switch budget, apart
// from it: with every rollback hanging, c.mu is held about the cap, not one
// budget per binding; the rest stay pending with the budget cause.
func TestExecModeSwitchOwnRollbackCap(t *testing.T) {
	s := strictSetup(t)
	s.c.rollbackCap = 100 * time.Millisecond
	s.fence.rollbackHangs = true
	keys := []string{}
	for i := range 6 {
		b := s.b
		b.ContainerID = fmt.Sprintf("c-%d", i)
		keys = append(keys, bindingKey(b))
		s.c.bindings[bindingKey(b)] = b
		s.fence.strict[bindingKey(b)] = true
	}
	s.fence.notStrictNil = true
	s.c.mu.Lock()
	s.c.resetStrictEligibility(gaugeKeep)
	start := time.Now()
	errs := []error{}
	for _, k := range keys {
		errs = append(errs, s.c.rollbackStrengthen(t.Context(), k))
	}
	took := time.Since(start)
	s.c.mu.Unlock()
	if took > 500*time.Millisecond {
		t.Fatalf("own rollbacks held c.mu %v, want about the cap (100ms)", took)
	}
	if errors.Is(errs[0], errSwitchBudget) || errors.Is(errs[1], errSwitchBudget) {
		t.Fatalf("own rollbacks %v, want the first two run (the cap is two budgets of rollback time)", errs)
	}
	if !errors.Is(errs[len(errs)-1], errSwitchBudget) {
		t.Fatalf("last own rollback: %v, want pending past the cap", errs[len(errs)-1])
	}
}

// Review round 18 #1: a released child, then the policy goes back to Strict
// before an Audit census republished it. The census makes the Off child
// Strict with no route of this agent bound (every exec denied): the status
// never says released or "no exec in it is denied" again, and a refused
// switch's nil rollback (the fence no longer holds the strengthened child)
// does not clear the state into a last-good Audit claim.
func TestExecModeSwitchReleasedThenStrict(t *testing.T) {
	s, f, key := releaseSetup(t, false)
	updatePolicy(t, s.client, execPolicy("exec", api.ModeAudit))
	s.fence.prepareError = errors.New("census not committed") // no republish
	_ = s.c.Refresh(t.Context(), discover(s.b))
	if !s.c.execSwitches[key].released || !f.off[key] {
		t.Fatalf("state %+v, want released, not republished", s.c.execSwitches[key])
	}
	s.fence.prepareError = nil
	// Back to Strict; IG refuses the switch, and the fence's rollback has
	// nothing to roll back (nil).
	updatePolicy(t, s.client, execPolicy("exec", api.ModeEnforce))
	s.fence.rollbackFails = 0
	s.routes.refuse = errors.New("revision refused")
	for refresh := range 2 {
		_ = s.c.Refresh(t.Context(), discover(s.b))
		sw := s.c.execSwitches[key]
		if !sw.rollbackPending || !sw.releaseLost {
			t.Fatalf("refresh %d: state %+v, want the release lost, still pending", refresh, sw)
		}
		got := s.ready()
		if got.Status == metav1.ConditionTrue || strings.Contains(got.Message, "no exec in it is denied") || strings.Contains(got.Message, "last-good Audit") || !strings.Contains(got.Message, "restart the container") {
			t.Fatalf("refresh %d: Ready %+v", refresh, got)
		}
	}
	if f.releases != 1 {
		t.Fatalf("releases %d, want 1", f.releases)
	}
}

// Review round 19 #1: clearRollback ends the whole rollback state, the lost
// release included, so a switch with nothing else left goes away (before,
// {toStrict, releaseLost} survived and a later refused switch reported the
// lost release's cause and remedy).
func TestExecModeSwitchClearRollbackWhole(t *testing.T) {
	s := strictSetup(t)
	key := bindingKey(s.b)
	s.c.execSwitches = map[string]execSwitch{}
	s.c.clearRollback(key, execSwitch{toStrict: true, execRollback: execRollback{rollbackPending: true, rollbackUnbound: true, released: true, releaseLost: true, rollbackCause: "unbound"}})
	if sw, has := s.c.execSwitches[key]; has {
		t.Fatalf("switch %+v left after clearRollback", sw)
	}
}

// Review round 20 #1: every pending rollback is retried at the start of the
// refresh, before any class-change census: a held binding whose census
// hangs past the switch budget does not keep the other bindings' Strict
// children (here unbound: every exec denied) for another refresh. Before,
// a rollback whose binding came after the held one in the loop found the
// budget spent.
func TestExecModeSwitchPendingRollbacksBeforeCensus(t *testing.T) {
	c, routes, fence, _, _, b := heldAuditSetup(t)
	c.strictCensusBudget = 30 * time.Millisecond
	routes.censusHangs = true
	bindings := []Binding{b}
	for i := range 8 {
		o := b
		o.ContainerID, o.ContainerName, o.CgroupID = fmt.Sprintf("other-%d", i), fmt.Sprintf("other-%d", i), uint64(100+i)
		bindings = append(bindings, o)
	}
	_ = c.Refresh(t.Context(), discover(bindings...))
	if c.execSwitches == nil {
		c.execSwitches = map[string]execSwitch{}
	}
	for _, o := range bindings[1:] {
		c.execSwitches[bindingKey(o)] = execSwitch{toStrict: true, execRollback: execRollback{rollbackPending: true, rollbackUnbound: true, rollbackCause: "unbound"}}
	}
	fence.rollbacks, fence.rollbackFails = 0, 0
	_ = c.Refresh(t.Context(), discover(bindings...))
	if routes.censusReads == 0 {
		t.Fatal("the held binding's census was not read: the test does not spend the budget")
	}
	for _, o := range bindings[1:] {
		if sw := c.execSwitches[bindingKey(o)]; sw.rollbackPending {
			t.Fatalf("%s: rollback still pending (%s) after the refresh, want rolled back before the census", o.ContainerID, sw.rollbackCause)
		}
	}
}

// Round 20 follow-up: IG refuses the class change at its publication only
// because its census is unstamped (its history cell is another
// incarnation's). No Audit history is known: ExecModeSwitching, retried,
// never RestartRequired, no history claimed, no restart asked for; the
// route state is that of any refused switch (this refresh's strengthen
// rolled back, the last-good Audit wording).
func TestExecModeSwitchUnstampedRefusalRetried(t *testing.T) {
	s := strictSetup(t)
	s.routes.tainted = &ExecStrictCensus{Unstamped: true}
	_ = s.c.Refresh(t.Context(), discover(s.b))
	got := s.ready()
	if got.Reason != ExecModeSwitching || got.Status == metav1.ConditionTrue {
		t.Fatalf("Ready %+v, want ExecModeSwitching", got)
	}
	for _, claim := range []string{"has Audit history", "restart the container", "lasting Audit history"} {
		if strings.Contains(got.Message, claim) || strings.Contains(s.writer.reports["exec"].Status.Error, claim) {
			t.Fatalf("status claims %q: %+v / %q", claim, got, s.writer.reports["exec"].Status.Error)
		}
	}
	if !strings.Contains(got.Message, "Audit history could not be read") || !strings.Contains(got.Message, "last-good Audit exec policy enforced") {
		t.Fatalf("Ready %+v", got)
	}
	if s.fence.rollbacks != 1 || s.c.execSwitches[bindingKey(s.b)].rollbackPending {
		t.Fatalf("rollbacks %d state %+v, want this refresh's strengthen rolled back", s.fence.rollbacks, s.c.execSwitches[bindingKey(s.b)])
	}
}

// The pre-publish census (markStrictward, holdExec) refused only for being
// unstamped: no history read. The plain binding keeps its last-good Audit
// route, stated as ExecModeSwitching with the could-not-be-read cause,
// never a history claim or a restart; the held binding keeps its hold
// (not eligible this refresh), likewise. A later stamped clean census
// switches.
func TestExecModeSwitchUnstampedCensusBeforePublish(t *testing.T) {
	noClaims := func(t *testing.T, label string, got metav1.Condition, statusErr string) {
		t.Helper()
		for _, claim := range []string{"has Audit history", "with Audit history", "restart the container", "restart them", "until it restarts", "lasting Audit history"} {
			if strings.Contains(got.Message, claim) || strings.Contains(statusErr, claim) {
				t.Fatalf("%s: status claims %q: %+v / %q", label, claim, got, statusErr)
			}
		}
		if got.Status == metav1.ConditionTrue || got.Reason != ExecModeSwitching || !strings.Contains(got.Message, "Audit history could not be read") {
			t.Fatalf("%s: Ready %+v", label, got)
		}
	}
	t.Run("plain", func(t *testing.T) {
		s := strictSetup(t)
		metrics := &gaugeMetrics{switchMetrics: s.metrics}
		s.c.options.ExecModeSwitchMetrics = metrics
		s.routes.census = ExecStrictCensus{Unstamped: true}
		_ = s.c.Refresh(t.Context(), discover(s.b))
		got := s.ready()
		// Review round 21 #5: no history read is unknown, never ineligible.
		if cond, ok := s.condition(ExecStrictEligible); !ok || cond.Status != metav1.ConditionUnknown || cond.Reason != "CensusUnavailable" || metrics.last() != [2]int{0, 1} {
			t.Fatalf("ExecStrictEligible %+v %v, gauge %v: want Unknown/CensusUnavailable, (0, 1)", cond, ok, metrics.last())
		}
		noClaims(t, "unstamped", got, s.writer.reports["exec"].Status.Error)
		if !strings.Contains(got.Message, "last-good Audit exec polic") || s.routes.class[bindingKey(s.b)] != "audit" {
			t.Fatalf("Ready %+v, route %q: want the last-good Audit route kept", got, s.routes.class[bindingKey(s.b)])
		}
		s.routes.census = ExecStrictCensus{}
		_ = s.c.Refresh(t.Context(), discover(s.b))
		if s.routes.class[bindingKey(s.b)] != "strict" {
			t.Fatalf("stamped clean census: route %q, want switched", s.routes.class[bindingKey(s.b)])
		}
	})
	t.Run("held", func(t *testing.T) {
		c, routes, _, writer, _, b := heldAuditSetup(t)
		routes.census = ExecStrictCensus{Unstamped: true}
		_ = c.Refresh(t.Context(), discover(b))
		if h, held := c.execHolds[bindingKey(b)]; !held || h.end != execHoldActive {
			t.Fatalf("hold %+v %v, want kept", h, held)
		}
		got := writer.reports["exec-2"].Status.Conditions[0]
		noClaims(t, "held unstamped", got, writer.reports["exec-2"].Status.Error)
		if !strings.Contains(got.Message, "held allow-all") {
			t.Fatalf("Ready %+v, want the hold named", got)
		}
	})
}

// Review round 21 #3: a census read error on a held binding (holdExec) is
// ExecModeSwitching with the could-not-be-read cause, the hold kept, never
// a restart. Before, it was ExecModeSwitchRestartRequired.
func TestExecModeSwitchHeldCensusReadError(t *testing.T) {
	c, routes, _, writer, _, b := heldAuditSetup(t)
	routes.censusErr = errors.New("census: IG timeout")
	_ = c.Refresh(t.Context(), discover(b))
	if h, held := c.execHolds[bindingKey(b)]; !held || h.end != execHoldActive {
		t.Fatalf("hold %+v %v, want kept", h, held)
	}
	got := writer.reports["exec-2"].Status.Conditions[0]
	if got.Reason != ExecModeSwitching || !strings.Contains(got.Message, "could not be read") || strings.Contains(got.Message, "restart") || !strings.Contains(got.Message, "held allow-all") {
		t.Fatalf("Ready %+v", got)
	}
}

// Review round 21 #2: past the own-rollback cap, a binding whose child was
// never strengthened (refused before BeforeNativeClassChange) is nil, not
// errSwitchBudget: it is not marked pending and keeps its true kept-Audit
// claim. The cap counts rollback time, not the wall clock between them.
func TestExecModeSwitchOwnRollbackCapNotStrengthened(t *testing.T) {
	s := strictSetup(t)
	s.c.rollbackCap = 100 * time.Millisecond
	s.fence.notStrictNil = true
	key := func(id string) string {
		b := s.b
		b.ContainerID = id
		s.c.bindings[bindingKey(b)] = b
		return bindingKey(b)
	}
	hung, plain := []string{key("h-0"), key("h-1")}, key("plain")
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	s.c.resetStrictEligibility(gaugeKeep)
	s.fence.rollbackHangs = true
	for _, k := range hung { // two hung rollbacks spend the cap
		s.fence.strict[k] = true
		_ = s.c.rollbackStrengthen(t.Context(), k)
	}
	s.fence.rollbackHangs = false
	if err := s.c.rollbackStrengthen(t.Context(), plain); err != nil {
		t.Fatalf("not strengthened, past the cap: %v, want nil", err)
	}
	s.fence.strict[plain] = true
	if err := s.c.rollbackStrengthen(t.Context(), plain); !errors.Is(err, errSwitchBudget) || !s.fence.strict[plain] {
		t.Fatalf("strengthened, past the cap: %v, want errSwitchBudget, kept Strict", err)
	}
	// Wall clock that is not rollback time does not spend the cap.
	s.c.resetStrictEligibility(gaugeKeep)
	if err := s.c.rollbackStrengthen(t.Context(), plain); err != nil {
		t.Fatalf("first own rollback: %v", err)
	}
	s.fence.strict[plain] = true
	time.Sleep(3 * s.c.rollbackCap) // publications between rollbacks
	if err := s.c.rollbackStrengthen(t.Context(), plain); err != nil || s.fence.strict[plain] {
		t.Fatalf("after idle wall clock: %v strict %v, want rolled back", err, s.fence.strict[plain])
	}
}

// Review round 22 #1: with a rollback pending, a census that read no
// history (unstamped) is counted failed, never tainted; also without one.
// Before, the pending-rollback path skipped the unread block and counted
// it tainted.
func TestExecModeSwitchUnreadCensusNotCountedTainted(t *testing.T) {
	for _, pending := range []bool{true, false} {
		s := strictSetup(t)
		key := bindingKey(s.b)
		if pending {
			s.c.execSwitches = map[string]execSwitch{key: {toStrict: true, execRollback: execRollback{rollbackPending: true, rollbackUnbound: true, rollbackCause: "unbound"}}}
			s.fence.strict[key] = true
			s.fence.rollbackFails, s.fence.rollbackErr = 100, fmt.Errorf("%w: route not protected", ErrExecFenceChildUnbound)
		}
		s.routes.census = ExecStrictCensus{Unstamped: true}
		s.metrics.results = nil
		_ = s.c.Refresh(t.Context(), discover(s.b))
		if slices.Contains(s.metrics.results, "to_strict/tainted") || !slices.Contains(s.metrics.results, "to_strict/failed") {
			t.Fatalf("pending %v: metrics %v, want to_strict/failed, never tainted", pending, s.metrics.results)
		}
	}
}

// Review round 22 #2: a configuration failure reads no census; a binding
// whose census read Audit history at the last refresh and that is still
// live is reported unknown, never 0. Before, the failure path wrote (0, 0).
func TestExecStrictIneligibleGaugeConfigFailureUnknown(t *testing.T) {
	s := strictSetup(t)
	metrics := &gaugeMetrics{switchMetrics: s.metrics}
	s.c.options.ExecModeSwitchMetrics = metrics
	s.routes.census = ExecStrictCensus{Tainted: 1}
	_ = s.c.Refresh(t.Context(), discover(s.b))
	if metrics.last() != [2]int{1, 0} {
		t.Fatalf("gauge %v, want [1 0]", metrics.last())
	}
	s.c.mu.Lock()
	s.c.configError = errors.New("policy list failed")
	_ = s.c.reconcile(t.Context())
	s.c.mu.Unlock()
	if metrics.last() != [2]int{0, 1} {
		t.Fatalf("config failure: gauge %v, want [0 1] (unknown, never 0)", metrics.last())
	}
}

// Review round 22 #3: a census that hangs for the whole switch budget does
// not hold c.mu: a BindStarting meanwhile takes the lock within its work
// deadline. Before, the census ran under c.mu and BindStarting gave up
// ("controller lock not taken by the work deadline").
func TestExecStrictCensusOutsideLock(t *testing.T) {
	s := strictSetup(t)
	s.c.strictCensusBudget = time.Second
	s.routes.censusHangs = true
	started := make(chan struct{})
	s.routes.censusStarted = started
	done := make(chan error, 1)
	go func() { done <- s.c.Refresh(t.Context(), discover(s.b)) }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("no census read")
	}
	starting := prestartBinding()
	begin := time.Now()
	_, err := s.c.BindStarting(context.Background(), starting, classOf(s.c, starting), begin.Add(300*time.Millisecond))
	if err != nil && strings.Contains(err.Error(), "controller lock not taken") {
		t.Fatalf("BindStarting waited on a census: %v after %v", err, time.Since(begin))
	}
	if took := time.Since(begin); took > 300*time.Millisecond {
		t.Fatalf("BindStarting took %v, deadline 300ms", took)
	}
	<-done
	if cond, ok := s.condition(ExecStrictEligible); !ok || cond.Status != metav1.ConditionUnknown {
		t.Fatalf("ExecStrictEligible %+v, want Unknown after the hung census", cond)
	}
}

// Review round 22 #3: a census read outside c.mu is used only for the
// binding it was read for: when the identity changed during the read (here
// a reused container ID with a new PID), it is dropped and the census
// stays unknown, never the old container's history.
func TestExecStrictCensusIdentityChanged(t *testing.T) {
	s := strictSetup(t)
	key := bindingKey(s.b)
	s.c.mu.Lock()
	_, err := s.c.strictCensus(t.Context(), key, "exec-uid")
	s.c.mu.Unlock()
	if !errors.Is(err, errCensusNotRead) {
		t.Fatalf("first use: %v, want not read yet", err)
	}
	s.routes.onCensus = func() {
		s.c.mu.Lock()
		b := s.c.bindings[key]
		b.PID++
		s.c.bindings[key] = b
		s.c.mu.Unlock()
	}
	if !s.c.readWantedCensuses(t.Context(), false) {
		t.Fatal("no census read")
	}
	if _, ok := s.c.censusCache[key]; ok {
		t.Fatal("a census read for the old identity was kept")
	}
	// Unchanged identity: kept and used.
	s.routes.onCensus = nil
	s.c.mu.Lock()
	s.c.bindings[key] = s.b
	s.c.strictCensusReads = nil
	_, _ = s.c.strictCensus(t.Context(), key, "exec-uid")
	s.c.mu.Unlock()
	s.c.readWantedCensuses(t.Context(), false)
	s.c.mu.Lock()
	s.c.strictCensusReads = nil
	census, err := s.c.strictCensus(t.Context(), key, "exec-uid")
	s.c.mu.Unlock()
	if err != nil || census == nil {
		t.Fatalf("unchanged identity: %v %v", census, err)
	}
}

// Review round 23 #1: a failed release of an ended rollback's Strict child
// sets its cause (never one more "release: ..." segment per refresh) and
// backs off like the ended rollback. Before, every refresh retried the
// release and joined its error onto the cause, for the container's life.
func TestExecModeSwitchReleaseFailureBounded(t *testing.T) {
	s, f, key := releaseSetup(t, true)
	now := time.Now()
	s.c.options.Now = func() time.Time { return now }
	f.releaseErr = errors.New("fence row busy")
	updatePolicy(t, s.client, execPolicy("exec", api.ModeAudit))
	for range 3 {
		_ = s.c.Refresh(t.Context(), discover(s.b))
	}
	sw := s.c.execSwitches[key]
	if f.releases != 1 {
		t.Fatalf("releases %d in three refreshes, want 1 (backing off)", f.releases)
	}
	if got := strings.Count(sw.rollbackCause, "release: "); got != 1 || strings.Contains(sw.rollbackCause, "cannot attest") {
		t.Fatalf("cause %q, want the last release error alone", sw.rollbackCause)
	}
	// Past the backoff the release is tried again; the cause is still one
	// segment, and the next delay doubled.
	delay := sw.releaseDelay
	now = now.Add(delay)
	_ = s.c.Refresh(t.Context(), discover(s.b))
	sw = s.c.execSwitches[key]
	if f.releases != 2 || strings.Count(sw.rollbackCause, "release: ") != 1 || sw.releaseDelay != 2*delay {
		t.Fatalf("after the backoff: releases %d cause %q delay %v", f.releases, sw.rollbackCause, sw.releaseDelay)
	}
	// Then it succeeds: released, no stale release error kept as the state.
	f.releaseErr = nil
	now = now.Add(sw.releaseDelay)
	_ = s.c.Refresh(t.Context(), discover(s.b))
	if !s.c.execSwitches[key].released || f.releases != 3 {
		t.Fatalf("release: state %+v releases %d", s.c.execSwitches[key], f.releases)
	}
	if got := s.ready(); strings.Contains(got.Message, "fence row busy") || !strings.Contains(got.Message, "released") {
		t.Fatalf("Ready after the release %+v: a stale release error, or no released wording", got)
	}
}

// Review round 23 #2: when one binding missed its census, the refresh's
// second read reads only that binding, and each binding's switch result
// is counted once per refresh. Before, the second pass read every wanted
// census again and counted the cached binding's tainted refusal twice.
func TestExecStrictCensusSecondPassOnlyMissed(t *testing.T) {
	other := binding()
	other.ContainerID, other.ContainerName, other.CgroupID = "other", "other", 4242
	s := strictSetup(t, other)
	a, b := bindingKey(s.b), bindingKey(other)
	s.routes.census = ExecStrictCensus{Tainted: 1}
	bindings := discover(s.b, other)
	_ = s.c.Refresh(t.Context(), bindings) // both read, both refused
	// The next refresh: a's read is wanted (cached at its start), b's is
	// not (as a binding that just moved toward Strict): b misses.
	s.c.mu.Lock()
	delete(s.c.censusWanted, b)
	delete(s.c.censusCache, b)
	s.c.mu.Unlock()
	s.routes.readsOf = map[string]int{}
	s.metrics.results = nil
	_ = s.c.Refresh(t.Context(), bindings)
	if s.routes.readsOf[a] != 1 || s.routes.readsOf[b] != 1 {
		t.Fatalf("census reads %v, want one per binding", s.routes.readsOf)
	}
	tainted := 0
	for _, r := range s.metrics.results {
		if r == "to_strict/tainted" {
			tainted++
		}
	}
	if tainted != 2 {
		t.Fatalf("results %v, want one tainted per binding", s.metrics.results)
	}
}

// extraBinding is another container of binding()'s pod; its key sorts by id.
func extraBinding(id string, cgroup uint64) Binding {
	b := binding()
	b.ContainerID, b.ContainerName, b.CgroupID = id, id, cgroup
	return b
}

// PR 1297 review: bindings whose census read uses up the shared budget at
// each refresh do not keep a healthy one from being read: the next round
// starts with the first one skipped, or cut short by the budget. Before,
// every round started with the first key, so the healthy binding was never
// read (or never to the end) and stayed Audit.
func TestExecStrictCensusHungBindingsDoNotStarve(t *testing.T) {
	const budget = 100 * time.Millisecond
	for name, tc := range map[string]struct {
		first []time.Duration // read times of the bindings before the healthy one
		own   time.Duration
	}{
		"one hung":                 {first: []time.Duration{time.Hour}},
		"two hung":                 {first: []time.Duration{time.Hour, time.Hour}},
		"cut short by a slow read": {first: []time.Duration{budget * 3 / 4}, own: budget / 2},
	} {
		t.Run(name, func(t *testing.T) {
			bindings := []Binding{binding(), extraBinding("zz-1", 4242), extraBinding("zz-2", 4243)}[:len(tc.first)+1]
			s := strictSetup(t, bindings[1:]...)
			s.c.strictCensusBudget = budget
			keys := make([]string, 0, len(bindings))
			for _, b := range bindings {
				keys = append(keys, bindingKey(b))
			}
			slices.Sort(keys)
			healthy := keys[len(keys)-1]
			s.routes.slow = map[string]time.Duration{healthy: tc.own}
			s.routes.censusOf = map[string]ExecStrictCensus{}
			for i, d := range tc.first {
				s.routes.slow[keys[i]] = d
				s.routes.censusOf[keys[i]] = ExecStrictCensus{Tainted: 1} // stays Audit, read at each refresh
			}
			s.routes.readsOf = map[string]int{}
			for range 4 {
				_ = s.c.Refresh(t.Context(), discover(bindings...))
			}
			if s.routes.class[healthy] != "strict" {
				t.Fatalf("healthy binding still %q after 4 refreshes, census reads %v", s.routes.class[healthy], s.routes.readsOf)
			}
			for i := range tc.first {
				if s.routes.class[keys[i]] != "audit" {
					t.Fatalf("binding %d switched", i)
				}
			}
		})
	}
}

// The order of waiting bindings survives one of them going away, and its
// state goes with the binding.
func TestExecStrictCensusTurnPruned(t *testing.T) {
	b1, b2 := extraBinding("zz-1", 4242), extraBinding("zz-2", 4243)
	s := strictSetup(t, b1, b2)
	s.c.strictCensusBudget = 20 * time.Millisecond
	s.routes.slow = map[string]time.Duration{bindingKey(s.b): time.Hour, bindingKey(b1): time.Hour, bindingKey(b2): time.Hour}
	_ = s.c.Refresh(t.Context(), discover(s.b, b1, b2))
	// The next in turn goes away; the one after it is healthy.
	var waiting []string
	for key := range s.c.censusTurn {
		if s.c.censusTurn[key] == 0 {
			waiting = append(waiting, key)
		}
	}
	slices.Sort(waiting)
	if len(waiting) != 2 {
		t.Fatalf("turns %v, want two bindings waiting", s.c.censusTurn)
	}
	gone, healthy := waiting[0], waiting[1]
	delete(s.routes.slow, healthy)
	left := slices.DeleteFunc([]Binding{s.b, b1, b2}, func(b Binding) bool { return bindingKey(b) == gone })
	for range 3 {
		_ = s.c.Refresh(t.Context(), discover(left...))
	}
	if s.routes.class[healthy] != "strict" {
		t.Fatalf("healthy binding %q, turns %v", s.routes.class[healthy], s.c.censusTurn)
	}
	if _, kept := s.c.censusTurn[gone]; kept {
		t.Fatal("turn of a gone binding kept")
	}
}

// PR 1297 review: IG's census at a refused commit replaces the cached clean
// read. Before, the next reconcile read the older clean census again: it
// tried the switch again on a container known ineligible (strengthen,
// refusal, rollback), and with another outcome (a drain timeout) reported
// ExecStrictEligible True ("without a restart") and counted 0 ineligible.
func TestExecStrictCommitCensusReplacesCachedRead(t *testing.T) {
	for name, tc := range map[string]struct {
		census ExecStrictCensus
		status metav1.ConditionStatus
		gauge  [2]int
	}{
		"sticky":      {ExecStrictCensus{Sticky: true}, metav1.ConditionFalse, [2]int{1, 0}},
		"unread only": {ExecStrictCensus{Unstamped: true}, metav1.ConditionUnknown, [2]int{0, 1}},
	} {
		t.Run(name, func(t *testing.T) {
			s := strictSetup(t)
			metrics := &gaugeMetrics{switchMetrics: s.metrics}
			s.c.options.ExecModeSwitchMetrics = metrics
			s.routes.tainted = &tc.census
			_ = s.c.Refresh(t.Context(), discover(s.b))
			if s.routes.toStrict != 1 || s.fence.rollbacks != 1 {
				t.Fatalf("refused commit: switches %d rollbacks %d", s.routes.toStrict, s.fence.rollbacks)
			}
			s.routes.tainted, s.routes.drains = nil, 1
			_ = s.c.Reconcile(t.Context())
			if s.routes.toStrict != 1 || s.fence.rollbacks != 1 {
				t.Fatalf("reconcile after the refusal: switches %d rollbacks %d, want no new attempt", s.routes.toStrict, s.fence.rollbacks)
			}
			if cond, ok := s.condition(ExecStrictEligible); !ok || cond.Status != tc.status {
				t.Fatalf("ExecStrictEligible %+v, want %s", cond, tc.status)
			}
			if metrics.last() != tc.gauge {
				t.Fatalf("gauge %v, want %v", metrics.last(), tc.gauge)
			}
			// The next refresh reads IG again: clean now, so it switches.
			s.routes.drains = 0
			_ = s.c.Refresh(t.Context(), discover(s.b))
			if s.routes.class[bindingKey(s.b)] != "strict" {
				t.Fatalf("after a clean read: class %q", s.routes.class[bindingKey(s.b)])
			}
		})
	}
}

// A commit census is kept only for the binding it was for, and an advisory
// read that was running when it arrived (older) does not replace it.
func TestExecStrictCommitCensusCacheMatch(t *testing.T) {
	s := strictSetup(t)
	key := bindingKey(s.b)
	ask := func() *ExecStrictCensus {
		s.c.mu.Lock()
		defer s.c.mu.Unlock()
		s.c.strictCensusReads = nil
		census, _ := s.c.strictCensus(t.Context(), key, "exec-uid")
		return census
	}
	ask()
	s.c.readWantedCensuses(t.Context(), false)
	if census := ask(); census == nil || !census.Eligible() {
		t.Fatalf("clean read: %v", census)
	}
	sticky := &ExecStrictCensus{Sticky: true}
	s.routes.onCensus = func() {
		s.c.mu.Lock()
		defer s.c.mu.Unlock()
		s.c.recordCommitCensus(key, sticky)
	}
	s.c.readWantedCensuses(t.Context(), false)
	if census := ask(); census == nil || !census.Sticky {
		t.Fatalf("an older clean read replaced the commit census: %v", census)
	}
	// Another identity: dropped, never kept for the new one.
	s.c.mu.Lock()
	b := s.c.bindings[key]
	b.PID++
	s.c.bindings[key] = b
	s.c.recordCommitCensus(key, sticky)
	_, kept := s.c.censusCache[key]
	s.c.mu.Unlock()
	if kept {
		t.Fatal("a cached read of another identity kept")
	}
}

// PR 1297 review: a Strict policy back over a held Audit binding that the
// census refuses counts like any other refused switch: once per refresh
// (the not-read-yet pass does not count). Before, only the status said so.
func TestExecModeSwitchHeldRefusalCounted(t *testing.T) {
	for name, tc := range map[string]struct {
		census ExecStrictCensus
		err    error
		want   string
	}{
		"history":    {census: ExecStrictCensus{Untracked: 1}, want: "to_strict/tainted"},
		"read error": {err: errors.New("IG timeout"), want: "to_strict/failed"},
		"unstamped":  {census: ExecStrictCensus{Unstamped: true}, want: "to_strict/failed"},
	} {
		t.Run(name, func(t *testing.T) {
			c, routes, _, _, _, b := heldAuditSetup(t)
			metrics := &switchMetrics{}
			c.options.ExecModeSwitchMetrics = metrics
			routes.census, routes.censusErr = tc.census, tc.err
			for range 2 {
				metrics.results = nil
				_ = c.Refresh(t.Context(), discover(b))
				if !slices.Equal(metrics.results, []string{tc.want}) {
					t.Fatalf("metrics %v, want one %s", metrics.results, tc.want)
				}
			}
		})
	}
}

// Review round 25 #3: a released child that a census already republished
// Audit, then the policy goes back to Strict before the next refresh: the
// release is over, and the switch is like any other. Before, it was marked
// releaseLost (a false "every exec may be denied"), and a refused commit
// never rolled the newly strengthened child back.
func TestExecModeSwitchReleasedRepublishedThenStrict(t *testing.T) {
	setup := func(t *testing.T) (*strictCase, *releaseFence, string) {
		s, f, key := releaseSetup(t, false)
		updatePolicy(t, s.client, execPolicy("exec", api.ModeAudit))
		_ = s.c.Refresh(t.Context(), discover(s.b))
		if !s.c.execSwitches[key].released || !f.released[key] {
			t.Fatalf("state %+v, want released and republished Audit", s.c.execSwitches[key])
		}
		s.fence.rollbacks, s.fence.rollbackFails = 0, 0
		updatePolicy(t, s.client, execPolicy("exec", api.ModeEnforce))
		return s, f, key
	}
	check := func(t *testing.T, s *strictCase, key string) {
		t.Helper()
		if sw := s.c.execSwitches[key]; sw.rollbackPending || sw.releaseLost {
			t.Fatalf("state %+v, want no release or rollback left", sw)
		}
		got := s.ready()
		if got.Reason != ExecModeSwitchRestartRequired || strings.Contains(got.Message, "denied") || !strings.Contains(got.Message, "last-good Audit") {
			t.Fatalf("Ready %+v, want the Audit history and the kept Audit route", got)
		}
		if s.fence.strict[key] || s.routes.class[key] != "audit" {
			t.Fatalf("child Strict %v over route %q", s.fence.strict[key], s.routes.class[key])
		}
	}
	t.Run("ineligible census", func(t *testing.T) {
		s, _, key := setup(t)
		s.routes.census = ExecStrictCensus{Tainted: 1}
		_ = s.c.Refresh(t.Context(), discover(s.b))
		if s.routes.toStrict != 0 {
			t.Fatalf("switches %d", s.routes.toStrict)
		}
		check(t, s, key)
	})
	t.Run("refused at commit", func(t *testing.T) {
		s, _, key := setup(t)
		s.routes.tainted = &ExecStrictCensus{Sticky: true}
		_ = s.c.Refresh(t.Context(), discover(s.b))
		if s.routes.toStrict != 1 || s.fence.rollbacks != 1 {
			t.Fatalf("switches %d rollbacks %d, want the strengthened child rolled back", s.routes.toStrict, s.fence.rollbacks)
		}
		check(t, s, key)
	})
}

// withNetwork is p with a network section.
func withNetwork(p *api.SandboxPolicy) *api.SandboxPolicy {
	p.Spec.Network = netSpec(api.ActionDeny).Network
	return p
}

// useSections puts s's exec backend behind a SectionBackend with a network
// section.
func (s *strictCase) useSections(t *testing.T) {
	t.Helper()
	sections, err := NewSectionBackend(s.routes, &fakeBackend{plans: map[string]Plan{}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.c.backend = sections.WithNetwork(&fakeBackend{plans: map[string]Plan{}}, nil)
}

// Review round 25 #2: an Audit to Strict edit of a policy that also has a
// network section switches in the refresh that saw it. Before, the first
// pass committed the network section, which changed the plan's revision, so
// the census read for the second pass was dropped ("not read yet").
func TestExecModeSwitchToStrictWithNetworkFirstRefresh(t *testing.T) {
	c, routes, writer, client, _ := holdSetup(t, time.Minute, withNetwork(execPolicy("exec", api.ModeAudit)))
	sr := &strictRoutes{switchRoutes: &switchRoutes{igRoutes: routes, supported: true}}
	fence := &strictFence{switchFence: &switchFence{reconcileFenceProbe: &reconcileFenceProbe{backend: routes.fakeBackend}, weaken: true, strict: map[string]bool{}}, strengthen: true, c: c}
	c.options.ExecFence = fence
	metrics := &switchMetrics{}
	c.options.ExecModeSwitchMetrics = metrics
	b := binding()
	s := &strictCase{&switchCase{c: c, writer: writer, client: client, b: b}, sr, fence}
	s.useSections(t)
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	updatePolicy(t, client, withNetwork(execPolicy("exec", api.ModeEnforce)))
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	if routes.class[bindingKey(b)] != "strict" || s.ready().Status != metav1.ConditionTrue || !slices.Equal(metrics.results, []string{"to_strict/committed"}) {
		t.Fatalf("class %q Ready %+v metrics %v", routes.class[bindingKey(b)], s.ready(), metrics.results)
	}
}

// The exec route's incarnation (installed.execRoute, the census key): kept
// by a commit of another section and by a re-attestation, new after an exec
// edit and after a withdrawal and republish of the same plan.
func TestExecRouteIncarnation(t *testing.T) {
	for _, fenced := range []bool{false, true} {
		t.Run(fmt.Sprintf("fence=%v", fenced), func(t *testing.T) {
			c, probe, _, _, _, _, client := sectionFenceSetup(t, withNetwork(execPolicy("exec", api.ModeAudit)))
			if !fenced {
				c.options.ExecFence = nil
			}
			b := binding()
			key := bindingKey(b)
			refresh := func() uint64 {
				t.Helper()
				if err := c.Refresh(t.Context(), discover(b)); err != nil {
					t.Fatal(err)
				}
				return c.active[key].execRoute
			}
			first := refresh()
			if first == 0 || refresh() != first {
				t.Fatalf("route %d, then %d after a re-attestation", first, c.active[key].execRoute)
			}
			c.mu.Lock()
			plan := c.active[key].plan
			network := plan
			network.Policies = slices.Clone(plan.Policies)
			network.Policies[0].Network = nil
			network.Revision = "other-section"
			// A held exec section: only the other section commits.
			err := c.replace(t.Context(), b, network, errors.New("census held"))
			held := c.active[key]
			c.mu.Unlock()
			if fenced && (held.execRoute != first || !held.execSplit) {
				t.Fatalf("another section's commit: route %d split %v (%v), want %d", held.execRoute, held.execSplit, err, first)
			}
			if fenced {
				probe.inherited = true
				c.mu.Lock()
				err := c.withdrawManagedFence(t.Context(), b, c.active[key], true)
				gone := c.active[key].execRoute
				c.mu.Unlock()
				if err != nil || gone != 0 {
					t.Fatalf("withdrawn exec: route %d %v", gone, err)
				}
			} else {
				c.mu.Lock()
				err := c.withdraw(t.Context(), c.active[key])
				c.mu.Unlock()
				if err != nil {
					t.Fatal(err)
				}
			}
			again := refresh()
			if again == 0 || again == first {
				t.Fatalf("republished the same plan: route %d, first %d, want a new one", again, first)
			}
			edited := withNetwork(execPolicy("exec", api.ModeAudit))
			edited.Spec.Exec.Rules = append(edited.Spec.Exec.Rules, edited.Spec.Exec.Rules[0])
			edited.Spec.Exec.Rules[1].Name += "-2"
			updatePolicy(t, client, edited)
			if got := refresh(); got == again || got == 0 {
				t.Fatalf("exec edit: route %d, want a new one after %d", got, again)
			}
		})
	}
}

// A read dropped because its binding changed uses up no turn; one that
// spent the whole budget does (else it would lead every round).
func TestExecStrictCensusDroppedReadKeepsTurn(t *testing.T) {
	for _, hung := range []bool{false, true} {
		s := strictSetup(t)
		s.c.strictCensusBudget = 20 * time.Millisecond
		key := bindingKey(s.b)
		s.c.mu.Lock()
		_, _ = s.c.strictCensus(t.Context(), key, "exec-uid")
		s.c.mu.Unlock()
		if hung {
			s.routes.slow = map[string]time.Duration{key: time.Hour}
		}
		s.routes.onCensus = func() {
			s.c.mu.Lock()
			old := s.c.active[key]
			old.execRoute++
			s.c.active[key] = old
			s.c.mu.Unlock()
		}
		s.c.readWantedCensuses(t.Context(), false)
		if _, cached := s.c.censusCache[key]; cached {
			t.Fatal("read of another route kept")
		}
		if used := s.c.censusTurn[key] != 0; used != hung {
			t.Fatalf("hung %v: turn used %v", hung, used)
		}
	}
}

// A skipped binding keeps a last read that is not eligible, never an
// eligible one.
func TestExecStrictCensusSkippedKeepsIneligible(t *testing.T) {
	for name, tc := range map[string]struct {
		census ExecStrictCensus
		err    error
		kept   bool
	}{
		"sticky":     {census: ExecStrictCensus{Sticky: true}, kept: true},
		"live only":  {census: ExecStrictCensus{Tainted: 2}, kept: true},
		"unread":     {census: ExecStrictCensus{Unstamped: true}, kept: true},
		"read error": {err: errors.New("IG error"), kept: true},
		"eligible":   {},
	} {
		t.Run(name, func(t *testing.T) {
			hung := extraBinding("zz-1", 4242)
			s := strictSetup(t, hung)
			s.c.strictCensusBudget = 20 * time.Millisecond
			key, hungKey := bindingKey(s.b), bindingKey(hung)
			s.c.mu.Lock()
			for _, k := range []string{key, hungKey} {
				_, _ = s.c.strictCensus(t.Context(), k, "exec-uid")
			}
			last := censusCacheEntry{want: s.c.censusWantOf(key, "exec-uid"), err: tc.err}
			if tc.err == nil {
				last.census = &tc.census
			}
			s.c.censusCache = map[string]censusCacheEntry{key: last}
			s.c.censusTurn = map[string]uint64{key: 2, hungKey: 1} // the hung one leads
			s.c.censusSeq = 2
			s.c.mu.Unlock()
			s.routes.slow = map[string]time.Duration{hungKey: time.Hour}
			s.c.readWantedCensuses(t.Context(), false)
			got := s.c.censusCache[key]
			if tc.kept && got != last {
				t.Fatalf("entry %+v, want the last read kept", got)
			}
			if !tc.kept && !errors.Is(got.err, errSwitchBudget) {
				t.Fatalf("entry %+v, want unknown", got)
			}
		})
	}
}

// Review round 25 #1: nothing changes, so no status, counter or gauge
// changes, whoever's turn it is: hung, slow, sticky, live-tainted,
// unstamped and failing censuses next to a healthy binding, under one
// policy or one each, exec only and exec with network. Before, a binding
// skipped in a round that a hung one led went Unknown and back at each turn.
func TestExecStrictCensusStableWhenNothingChanges(t *testing.T) {
	const budget = 200 * time.Millisecond
	for _, network := range []bool{false, true} {
		for _, each := range []bool{false, true} {
			t.Run(fmt.Sprintf("network=%v policyEach=%v", network, each), func(t *testing.T) {
				t.Parallel()
				kinds := []string{"error", "healthy", "hung-1", "hung-2", "slow", "sticky", "tainted", "unstamped"}
				make1 := func(name, container string, mode api.PolicyMode) *api.SandboxPolicy {
					p := execPolicy(name, mode)
					if container != "" {
						p.Spec.Containers = []string{container}
					}
					if network {
						p = withNetwork(p)
					}
					return p
				}
				policies := func(mode api.PolicyMode) (out []*api.SandboxPolicy) {
					if !each {
						return []*api.SandboxPolicy{make1("exec", "", mode)}
					}
					for _, k := range kinds {
						out = append(out, make1(k, k, mode))
					}
					return out
				}
				var objects []runtime.Object
				for _, p := range policies(api.ModeAudit) {
					objects = append(objects, p)
				}
				c, routes, writer, client, _ := holdSetup(t, time.Minute, objects...)
				sr := &strictRoutes{switchRoutes: &switchRoutes{igRoutes: routes, supported: true}, slow: map[string]time.Duration{}, censusOf: map[string]ExecStrictCensus{}, errOf: map[string]error{}}
				c.backend = sr
				fence := &strictFence{switchFence: &switchFence{reconcileFenceProbe: &reconcileFenceProbe{backend: routes.fakeBackend}, weaken: true, strict: map[string]bool{}}, strengthen: true, c: c}
				sr.onStrengthen = func(key string) { fence.strict[key] = true }
				c.options.ExecFence = fence
				metrics := &gaugeMetrics{switchMetrics: &switchMetrics{}}
				c.options.ExecModeSwitchMetrics = metrics
				c.strictCensusBudget = budget
				if network {
					(&strictCase{&switchCase{c: c}, sr, fence}).useSections(t)
				}
				var bindings []Binding
				for i, k := range kinds {
					b := extraBinding(k, uint64(5000+i))
					bindings = append(bindings, b)
					key := bindingKey(b)
					switch k {
					case "hung-1", "hung-2":
						sr.slow[key] = time.Hour
					case "slow":
						sr.slow[key], sr.censusOf[key] = budget/4, ExecStrictCensus{Tainted: 1}
					case "sticky":
						sr.censusOf[key] = ExecStrictCensus{Sticky: true}
					case "tainted":
						sr.censusOf[key] = ExecStrictCensus{Tainted: 3}
					case "unstamped":
						sr.censusOf[key] = ExecStrictCensus{Unstamped: true}
					case "error":
						sr.errOf[key] = errors.New("IG read failed")
					}
				}
				if err := c.Refresh(t.Context(), discover(bindings...)); err != nil {
					t.Fatal(err)
				}
				for _, p := range policies(api.ModeEnforce) {
					updatePolicy(t, client, p)
				}
				snapshot := func() string {
					metrics.results = nil
					_ = c.Refresh(t.Context(), discover(bindings...))
					slices.Sort(metrics.results)
					out := fmt.Sprintf("metrics %v gauge %v\n", metrics.results, metrics.last())
					for _, name := range slices.Sorted(maps.Keys(writer.reports)) {
						for _, cond := range writer.reports[name].Status.Conditions {
							out += fmt.Sprintf("%s %s=%s %s %s\n", name, cond.Type, cond.Status, cond.Reason, cond.Message)
						}
					}
					return out
				}
				for range len(kinds) { // each has had its first turn
					_ = snapshot()
				}
				want := snapshot()
				for i := range 2 * len(kinds) {
					if got := snapshot(); got != want {
						t.Fatalf("refresh %d changed with nothing changed:\n%s\nwas:\n%s", i, got, want)
					}
				}
				if routes.class[bindingKey(bindings[1])] != "strict" {
					t.Fatal("healthy binding not switched")
				}
				if got := metrics.last(); got != [2]int{3, 4} {
					t.Fatalf("gauge %v, want 3 ineligible, 4 unknown", got)
				}
			})
		}
	}
}

// Review round 29 #1: a switch of unknown outcome is never eligible from the
// clean census read before it, in its refresh and in the next one.
func TestExecStrictEligibleUnknownOutcome(t *testing.T) {
	for name, refusal := range map[string]error{
		"pending": fmt.Errorf("publication 2 pending: %w", ErrPublicationPending),
		"latched": errors.Join(fmt.Errorf("revise: publication outcome unknown: %w", ErrPublicationLatched), &PublicationLatchedError{Generation: 2}),
	} {
		t.Run(name, func(t *testing.T) {
			s := strictSetup(t)
			metrics := &gaugeMetrics{switchMetrics: s.metrics}
			s.c.options.ExecModeSwitchMetrics = metrics
			s.routes.refuse = refusal
			for _, label := range []string{"the switch", "the refresh after"} {
				_ = s.c.Refresh(t.Context(), discover(s.b))
				if sw := s.c.execSwitches[bindingKey(s.b)]; !sw.unknown {
					t.Fatalf("%s: the outcome is not unknown: %+v", label, sw)
				}
				cond, ok := s.condition(ExecStrictEligible)
				if !ok || cond.Status != metav1.ConditionUnknown || !strings.Contains(cond.Message, errSwitchOutcomeUnknown.Error()) || metrics.last() != [2]int{0, 1} {
					t.Fatalf("%s: ExecStrictEligible %+v (ok %v), gauge %v, want Unknown and [0 1]", label, cond, ok, metrics.last())
				}
			}
		})
	}
}
