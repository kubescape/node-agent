// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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
	tainted     *ExecStrictCensus
	refuse      error
	unknown     bool
	toStrict    int
}

func (r *strictRoutes) ExecStrictEligibility(_ context.Context, b Binding) (ExecStrictCensus, error) {
	r.censusReads++
	if r.class[bindingKey(b)] != "audit" {
		return ExecStrictCensus{}, errors.New("the route is not Audit")
	}
	return r.census, r.censusErr
}

func (r *strictRoutes) Replace(ctx context.Context, b Binding, plan Plan) (ReplaceResult, error) {
	key := bindingKey(b)
	class := probeExecClass(Plan{Policies: execPolicies(plan)})
	if r.class[key] == "audit" && class == "strict" && plan.ExecClassChange && r.supported {
		r.intents = append(r.intents, true)
		r.toStrict++
		r.lastUnknown = r.unknown || errors.Is(r.refuse, ErrPublicationPending)
		switch {
		case r.tainted != nil:
			return ReplaceResult{}, &ExecModeSwitchTaintedError{Census: *r.tainted, Err: errors.New("fake census refusal")}
		case r.drains > 0:
			r.drains--
			return ReplaceResult{}, &ExecModeSwitchDrainingError{Err: errSwitchDraining}
		case r.unknown:
			return ReplaceResult{}, &PublicationLatchedError{Generation: 9}
		case r.refuse != nil:
			return ReplaceResult{}, r.refuse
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
}

func (f *strictFence) ClassStrengthenSupported() bool { return f.strengthen }

func (f *strictFence) RollbackClassStrengthen(context.Context, Binding) error {
	f.rollbacks++
	if f.rollbackFails > 0 {
		f.rollbackFails--
		return errors.New("fence row busy")
	}
	return nil
}

type strictCase struct {
	*switchCase
	routes *strictRoutes
	fence  *strictFence
}

// strictSetup runs an Audit exec policy on one running container, then edits
// it to Strict, on a node that can switch it (capable engine and fence).
func strictSetup(t *testing.T) *strictCase {
	t.Helper()
	c, routes, writer, client, _ := holdSetup(t, time.Minute, execPolicy("exec", api.ModeAudit))
	sr := &strictRoutes{switchRoutes: &switchRoutes{igRoutes: routes, supported: true}}
	c.backend = sr
	sf := &switchFence{reconcileFenceProbe: &reconcileFenceProbe{backend: routes.fakeBackend}, weaken: true, strict: map[string]bool{}}
	fence := &strictFence{switchFence: sf, strengthen: true}
	c.options.ExecFence = fence
	metrics := &switchMetrics{}
	c.options.ExecModeSwitchMetrics = metrics
	b := binding()
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	if routes.class[bindingKey(b)] != "audit" {
		t.Fatal("Audit route not committed")
	}
	updatePolicy(t, client, execPolicy("exec", api.ModeEnforce))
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

// A census that cannot be read is never eligible: no intent, the
// restart-required refusal says the history could not be read, and the
// eligibility condition is Unknown (never True on an error).
func TestExecModeSwitchAuditToStrictCensusUnreadable(t *testing.T) {
	s := strictSetup(t)
	s.routes.censusErr = errors.New("census: route not readable")
	_ = s.c.Refresh(t.Context(), discover(s.b))
	if s.routes.toStrict != 0 {
		t.Fatal("switched on an unreadable census")
	}
	if got := s.ready(); got.Reason != ExecModeSwitchRestartRequired || !strings.Contains(got.Message, "could not be read") {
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
	_ = s.c.Refresh(t.Context(), discover(s.b))
	if s.fence.rollbacks != 1 || s.routes.class[key] != "audit" {
		t.Fatalf("rollbacks %d class %q", s.fence.rollbacks, s.routes.class[key])
	}
	got := s.ready()
	if got.Status != metav1.ConditionFalse || got.Reason != ExecModeSwitchRestartRequired || !strings.Contains(got.Message, "root or mount changes under Audit: yes") || !strings.Contains(got.Message, "last-good Audit exec policy enforced") {
		t.Fatalf("Ready %+v", got)
	}
	if _, kept := s.c.execSwitches[key]; kept {
		t.Fatal("state kept after a clean rollback")
	}
	if !slices.Equal(s.metrics.results, []string{"to_strict/tainted"}) {
		t.Fatalf("metrics %v", s.metrics.results)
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
	if cond, ok := s.condition(ExecStrictEligible); !ok || cond.Status != metav1.ConditionUnknown {
		t.Fatalf("eligibility %+v %v", cond, ok)
	}
}

// gaugeMetrics is switchMetrics with the ineligible-bindings gauge.
type gaugeMetrics struct {
	*switchMetrics
	ineligible []int
}

func (m *gaugeMetrics) ReportSandboxPolicyExecModeSwitchIneligible(n int) {
	m.ineligible = append(m.ineligible, n)
}

// The ExecStrictEligible condition and the gauge come only from this
// reconcile's censuses: a True never outlives a census that fails, a
// binding that ends, or the agent process (a new controller has read
// nothing, so it writes no True).
func TestExecStrictEligibleNeverStale(t *testing.T) {
	c, routes, writer, _, _ := holdSetup(t, time.Minute, execPolicy("exec", api.ModeAudit))
	sr := &strictRoutes{switchRoutes: &switchRoutes{igRoutes: routes, supported: true}}
	c.backend = sr
	c.options.ExecFence = &strictFence{switchFence: &switchFence{reconcileFenceProbe: &reconcileFenceProbe{backend: routes.fakeBackend}, weaken: true, strict: map[string]bool{}}, strengthen: true}
	metrics := &gaugeMetrics{switchMetrics: &switchMetrics{}}
	c.options.ExecModeSwitchMetrics = metrics
	b := binding()
	cond := func() (metav1.Condition, bool) {
		for _, x := range writer.reports["exec"].Status.Conditions {
			if x.Type == ExecStrictEligible {
				return x, true
			}
		}
		return metav1.Condition{}, false
	}
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	if got, ok := cond(); !ok || got.Status != metav1.ConditionTrue {
		t.Fatalf("clean census: %+v %v", got, ok)
	}
	sr.census = ExecStrictCensus{Sticky: true}
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	if got, ok := cond(); !ok || got.Status != metav1.ConditionFalse || !strings.Contains(got.Message, "root or mount changes under Audit: yes") {
		t.Fatalf("sticky history: %+v %v", got, ok)
	}
	sr.census, sr.censusErr = ExecStrictCensus{}, errors.New("census failed")
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	if got, ok := cond(); !ok || got.Status != metav1.ConditionUnknown {
		t.Fatalf("failed census: %+v %v", got, ok)
	}
	if !slices.Equal(metrics.ineligible, []int{0, 1, 0}) {
		t.Fatalf("gauge %v", metrics.ineligible)
	}
	sr.censusErr = nil
	if err := c.Refresh(t.Context(), discover()); err != nil {
		t.Fatal(err)
	}
	if got, ok := cond(); ok {
		t.Fatalf("condition after the binding ended: %+v", got)
	}
	// A new agent process: its controller owns no route of the container
	// until it commits one, so it writes no True for it.
	c2, routes2, writer2, _, _ := holdSetup(t, time.Minute, execPolicy("exec", api.ModeAudit))
	sr2 := &strictRoutes{switchRoutes: &switchRoutes{igRoutes: routes2, supported: true}, census: ExecStrictCensus{}}
	routes2.withdrawn[bindingKey(b)] = true // IG refuses the rebind
	c2.backend = sr2
	_ = c2.Refresh(t.Context(), discover(b))
	for _, x := range writer2.reports["exec"].Status.Conditions {
		if x.Type == ExecStrictEligible && x.Status == metav1.ConditionTrue {
			t.Fatalf("restarted agent claims eligibility: %+v", x)
		}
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
