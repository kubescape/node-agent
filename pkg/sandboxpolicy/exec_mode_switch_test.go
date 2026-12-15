// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/dynamic/fake"
)

var errSwitchDraining = errors.New("revision drain timed out")

// switchRoutes is igRoutes whose exec engine can switch a live route from
// Strict to Audit (ExecModeSwitcher) when the plan carries the intent, as
// IG with a capable product object: drains refusals first answer
// ExecModeSwitchDrainingError.
type switchRoutes struct {
	*igRoutes
	supported bool
	drains    int
	// intents records each Replace's intent, in order.
	intents []bool
	// refuse, when set, refuses a switch publication before any commit
	// (a retryable IG refusal that is not a drain).
	refuse error
	// refuseUnconfirmed: the refusal also reports the binding unconfirmed
	// (the backend's guard dropped the handover, a lock timeout).
	refuseUnconfirmed bool
	// commitUnconfirmed: a switch publication commits but the backend's
	// check fails (ProtectionUnconfirmed: a lost reply, a protocol fault).
	commitUnconfirmed bool
	// terminal, when set, ends every publication (IG withdrew the route).
	terminal error
	// lastUnknown: a switch publication's outcome is unknown (its refusal
	// wraps ErrPublicationPending) and no commit followed.
	lastUnknown bool
}

func (r *switchRoutes) ExecModeSwitchSupported() bool { return r.supported }

func (r *switchRoutes) Replace(ctx context.Context, b Binding, plan Plan) (ReplaceResult, error) {
	r.intents = append(r.intents, plan.ExecClassChange)
	if r.terminal != nil {
		return ReplaceResult{}, r.terminal
	}
	key := bindingKey(b)
	class := probeExecClass(Plan{Policies: execPolicies(plan)})
	if live, ok := r.class[key]; ok && live == "strict" && class == "audit" && plan.ExecClassChange && r.supported {
		if r.refuse != nil {
			// Only a commit resolves an unknown outcome (R6).
			r.lastUnknown = r.lastUnknown || errors.Is(r.refuse, ErrPublicationPending)
			return ReplaceResult{ProtectionUnconfirmed: r.refuseUnconfirmed}, r.refuse
		}
		if r.drains > 0 {
			r.drains--
			return ReplaceResult{}, &ExecModeSwitchDrainingError{Err: errSwitchDraining}
		}
		r.class[key] = class // IG accepts the class change
	}
	if live, ok := r.class[key]; ok && live == "audit" && class == "strict" {
		// The engine's Audit to Strict refusal (release A never asks IG).
		return ReplaceResult{}, &ExecKeepsAuditError{Err: errRouteClassChange}
	}
	result, err := r.igRoutes.Replace(ctx, b, plan)
	if result.Committed {
		r.lastUnknown = false
		if r.commitUnconfirmed && plan.ExecClassChange {
			result.ProtectionUnconfirmed = true
		}
	}
	return result, err
}

// switchFence is reconcileFenceProbe with the fence's class rules: a child
// handed over Strict stays Strict for an Audit plan (ErrExecFenceKeepsStrict)
// unless the plan carries the switch intent and the fence can weaken
// (weaken); VerifyAndMove then weakens it (weakenFails failures first,
// ExecFenceWeakenPendingError).
type switchFence struct {
	*reconcileFenceProbe
	weaken      bool
	weakenFails int
	// attestFails: the switch's attestation fails first (a plain error,
	// the child kept Strict, not refenced).
	attestFails int
	strict      map[string]bool
	weakened    []string
	// unowned: the Strict child is not bound to a route of this agent (a
	// previous agent's, after a restart).
	unowned bool
	// notSwitchable: the fence refuses the intent although this agent's
	// Strict route is bound (custody without a census child yet).
	notSwitchable bool
	// unknown: the fence could not read the child (Snapshot or ReadPod
	// failed): its refusal is ExecFenceKeepsStrictError{Unknown: true}.
	unknown bool
	// lastMove: each binding's last VerifyAndMove result (R3).
	lastMove map[string]error
	// refusesRefence, when set, is the fence's R1 contract: Refence refuses
	// (no refence) while it says the route may be Audit over a Strict child.
	refusesRefence func(key string) bool
}

func (f *switchFence) Refence(ctx context.Context, b Binding) error {
	if f.refusesRefence != nil && f.refusesRefence(bindingKey(b)) {
		return errors.New("refence refused: the route may be Audit")
	}
	return f.reconcileFenceProbe.Refence(ctx, b)
}

func (f *switchFence) ClassWeakenSupported() bool { return f.weaken }

func (f *switchFence) candidate(b Binding, revision string) *ExecFenceCandidate {
	for i := len(f.prepared) - 1; i >= 0; i-- {
		c := &f.prepared[i]
		if bindingKey(c.Binding) == bindingKey(b) && c.Plan.Revision == revision {
			return c
		}
	}
	return nil
}

func (f *switchFence) switching(b Binding, revision string) (bool, bool) {
	c := f.candidate(b, revision)
	if c == nil || !f.strict[bindingKey(b)] || !ExecPlanAuditOnly(Plan{Policies: execPolicies(c.Plan)}) {
		return false, false
	}
	return f.weaken && c.Plan.ExecClassChange && !f.unowned && !f.notSwitchable && !f.unknown, true
}

func (f *switchFence) BeforeReplace(ctx context.Context, b Binding, revision string) error {
	if switching, weakening := f.switching(b, revision); weakening && !switching {
		f.beforeReplaced = append(f.beforeReplaced, b.ContainerID)
		return &ExecFenceKeepsStrictError{Bound: !f.unowned, Unknown: f.unknown}
	}
	return f.reconcileFenceProbe.BeforeReplace(ctx, b, revision)
}

func (f *switchFence) VerifyAndMove(ctx context.Context, b Binding, revision string) error {
	err := f.verifyAndMove(ctx, b, revision)
	if f.lastMove == nil {
		f.lastMove = map[string]error{}
	}
	f.lastMove[bindingKey(b)] = err
	return err
}

func (f *switchFence) verifyAndMove(ctx context.Context, b Binding, revision string) error {
	switching, _ := f.switching(b, revision)
	if err := f.reconcileFenceProbe.VerifyAndMove(ctx, b, revision); err != nil {
		return err
	}
	key := bindingKey(b)
	if switching {
		if f.attestFails > 0 {
			f.attestFails--
			return errors.New("committed route failed attestation")
		}
		if f.weakenFails > 0 {
			f.weakenFails--
			return &ExecFenceWeakenPendingError{Err: errors.New("fence row busy")}
		}
		f.weakened = append(f.weakened, key)
		f.strict[key] = false
		return nil
	}
	if c := f.candidate(b, revision); c != nil && !ExecPlanAuditOnly(Plan{Policies: execPolicies(c.Plan)}) {
		f.strict[key] = true
	}
	return nil
}

// switchMetrics records the switch metrics.
type switchMetrics struct {
	results      []string
	drains       int
	drainSeconds []float64
}

func (m *switchMetrics) ReportSandboxPolicyExecModeSwitch(direction, result string) {
	m.results = append(m.results, direction+"/"+result)
}
func (m *switchMetrics) ReportSandboxPolicyExecModeSwitchDrain(seconds float64) {
	m.drains++
	m.drainSeconds = append(m.drainSeconds, seconds)
}

// slowBackend is a section backend whose Replace takes step on the test
// clock.
type slowBackend struct {
	Backend
	clk  *time.Time
	step time.Duration
}

func (b *slowBackend) Replace(ctx context.Context, binding Binding, plan Plan) (ReplaceResult, error) {
	*b.clk = b.clk.Add(b.step)
	return b.Backend.Replace(ctx, binding, plan)
}

// exec_mode_switch.drain_seconds times the exec backend call only: a slow
// network section moved in the same SectionBackend call is not in it
// (#1283 review). Before, the controller timed the whole ReplaceExec.
func TestExecModeSwitchDrainTimesOnlyExec(t *testing.T) {
	both := execPolicy("exec", api.ModeEnforce)
	both.Spec.Network = netSpec(api.ActionDeny).Network
	c, routes, _, client, _ := holdSetup(t, time.Minute, both)
	clk := time.Unix(1_000_000, 0)
	now := func() time.Time { return clk }
	c.options.Now = now
	sr := &switchRoutes{igRoutes: routes, supported: true}
	sections, err := NewSectionBackend(sr, &fakeBackend{plans: map[string]Plan{}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sections.now = now
	c.backend = sections.WithNetwork(&slowBackend{Backend: &fakeBackend{plans: map[string]Plan{}}, clk: &clk, step: 10 * time.Second}, nil)
	c.options.ExecFence = &switchFence{reconcileFenceProbe: &reconcileFenceProbe{backend: routes.fakeBackend}, weaken: true, strict: map[string]bool{}}
	metrics := &switchMetrics{}
	c.options.ExecModeSwitchMetrics = metrics
	b := binding()
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	audit := execPolicy("exec", api.ModeAudit)
	audit.Spec.Network = netSpec(api.ActionAllow).Network // the network section moves too
	updatePolicy(t, client, audit)
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(metrics.results, execSwitchStrictToAudit+"/committed") || !slices.Equal(metrics.drainSeconds, []float64{0}) {
		t.Fatalf("results %v drain seconds %v, want one committed switch timed without the 10s network section", metrics.results, metrics.drainSeconds)
	}
}

type switchCase struct {
	c       *Controller
	routes  *switchRoutes
	fence   *switchFence
	writer  *fakeWriter
	metrics *switchMetrics
	b       Binding
	client  *fake.FakeDynamicClient
}

// switchSetup runs a Strict exec policy on one running container, on a node
// whose exec engine (supported) and fence (weaken) can or cannot switch it.
func switchSetup(t *testing.T, supported, weaken bool) *switchCase {
	t.Helper()
	c, routes, writer, client, _ := holdSetup(t, time.Minute, execPolicy("exec", api.ModeEnforce))
	sr := &switchRoutes{igRoutes: routes, supported: supported}
	c.backend = sr
	fence := &switchFence{reconcileFenceProbe: &reconcileFenceProbe{backend: routes.fakeBackend}, weaken: weaken, strict: map[string]bool{}}
	c.options.ExecFence = fence
	metrics := &switchMetrics{}
	c.options.ExecModeSwitchMetrics = metrics
	b := binding()
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	if !fence.strict[bindingKey(b)] {
		t.Fatal("Strict route not handed over")
	}
	updatePolicy(t, client, execPolicy("exec", api.ModeAudit))
	return &switchCase{c, sr, fence, writer, metrics, b, client}
}

func (s *switchCase) ready() metav1.Condition { return s.writer.reports["exec"].Status.Conditions[0] }

// A clean Strict to Audit switch of a running container: the Audit plan is
// published with the intent on the live route (no withdrawal), the fence
// child is weakened after the commit, the policy is Ready with its
// generation applied, and the next refresh carries no intent. Before the
// change the edit was refused (ErrExecFenceKeepsStrict) and the route
// stayed Strict.
func TestExecModeSwitchStrictToAudit(t *testing.T) {
	s := switchSetup(t, true, true)
	key := bindingKey(s.b)
	if err := s.c.Refresh(t.Context(), discover(s.b)); err != nil {
		t.Fatal(err)
	}
	if s.routes.class[key] != "audit" || s.routes.withdrawals != 0 || !slices.Equal(s.fence.weakened, []string{key}) {
		t.Fatalf("route class %q withdrawals %d weakened %v", s.routes.class[key], s.routes.withdrawals, s.fence.weakened)
	}
	if got := s.ready(); got.Status != metav1.ConditionTrue || s.writer.reports["exec"].Status.AppliedGeneration != 2 {
		t.Fatalf("Ready %+v applied %d", got, s.writer.reports["exec"].Status.AppliedGeneration)
	}
	if !slices.Equal(s.metrics.results, []string{"strict_to_audit/committed"}) || s.metrics.drains != 1 {
		t.Fatalf("metrics %v drains %d", s.metrics.results, s.metrics.drains)
	}
	if _, pending := s.c.execSwitches[key]; pending {
		t.Fatal("switch record kept after the fence step")
	}
	s.routes.intents = nil
	if err := s.c.Refresh(t.Context(), discover(s.b)); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(s.routes.intents, true) {
		t.Fatalf("intent after the switch: %v", s.routes.intents)
	}
}

// A drain refusal keeps the last-good Strict route and reports
// ExecModeSwitchDraining (Ready False); the next refresh retries and
// commits.
func TestExecModeSwitchDrainingThenCommits(t *testing.T) {
	s := switchSetup(t, true, true)
	key := bindingKey(s.b)
	s.routes.drains = 1
	if err := s.c.Refresh(t.Context(), discover(s.b)); !errors.As(err, new(*ExecModeSwitchDrainingError)) {
		t.Fatalf("drain refusal: %v", err)
	}
	if got := s.ready(); got.Status != metav1.ConditionFalse || got.Reason != ExecModeSwitchDraining || !strings.Contains(got.Message, execSwitchDrainingMessage) {
		t.Fatalf("Ready %+v", got)
	}
	if s.routes.class[key] != "strict" || len(s.fence.weakened) != 0 || len(s.fence.refenced) != 0 {
		t.Fatalf("last-good not kept: class %q weakened %v refenced %v", s.routes.class[key], s.fence.weakened, s.fence.refenced)
	}
	if err := s.c.Refresh(t.Context(), discover(s.b)); err != nil {
		t.Fatal(err)
	}
	if got := s.ready(); got.Status != metav1.ConditionTrue || s.routes.class[key] != "audit" {
		t.Fatalf("retry: Ready %+v class %q", got, s.routes.class[key])
	}
	if !slices.Equal(s.metrics.results, []string{"strict_to_audit/draining", "strict_to_audit/committed"}) || s.metrics.drains != 2 {
		t.Fatalf("metrics %v drains %d", s.metrics.results, s.metrics.drains)
	}
}

// An old product object (no capability in the exec engine, or no weaken in
// the fence): no intent, today's refusal (the route stays Strict, the
// keeps-Strict message), and the reason is ExecModeSwitchUnsupported.
func TestExecModeSwitchUnsupported(t *testing.T) {
	for _, tc := range []struct {
		name              string
		supported, weaken bool
	}{{"old object", false, true}, {"fence without weaken", true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			s := switchSetup(t, tc.supported, tc.weaken)
			for pass := 0; pass < 2; pass++ {
				if err := s.c.Refresh(t.Context(), discover(s.b)); !errors.Is(err, ErrExecFenceKeepsStrict) {
					t.Fatalf("pass %d: %v", pass, err)
				}
				if got := s.ready(); got.Status != metav1.ConditionFalse || got.Reason != ExecModeSwitchUnsupported || !strings.Contains(got.Message, keepsStrictOwnedMessage) {
					t.Fatalf("pass %d: Ready %+v", pass, got)
				}
				if slices.Contains(s.routes.intents, true) || s.routes.class[bindingKey(s.b)] != "strict" {
					t.Fatalf("pass %d: intents %v class %q", pass, s.routes.intents, s.routes.class[bindingKey(s.b)])
				}
			}
		})
	}
}

// The fence weaken step fails after the Audit route committed and attested:
// the policy stays Ready (the Audit route enforces) with the weaken note and
// no appliedGeneration; the next refresh retries the fence step alone (the
// intent is kept, nothing new is published) and then reports the
// generation.
func TestExecModeSwitchWeakenPendingThenRetried(t *testing.T) {
	s := switchSetup(t, true, true)
	key := bindingKey(s.b)
	s.fence.weakenFails = 1
	if err := s.c.Refresh(t.Context(), discover(s.b)); err != nil {
		t.Fatal(err)
	}
	report := s.writer.reports["exec"].Status
	if got := s.ready(); got.Status != metav1.ConditionTrue || !strings.Contains(got.Message, "exec restart fence still Strict for 1 container(s)") || !strings.Contains(got.Message, "fence row busy") || report.AppliedGeneration != 0 {
		t.Fatalf("weaken pending: Ready %+v applied %d", got, report.AppliedGeneration)
	}
	if s.routes.class[key] != "audit" || len(s.fence.refenced) != 0 || !s.c.execSwitches[key].weakenPending {
		t.Fatalf("class %q refenced %v switch %+v", s.routes.class[key], s.fence.refenced, s.c.execSwitches[key])
	}
	published := len(s.routes.published)
	s.routes.intents = nil
	if err := s.c.Refresh(t.Context(), discover(s.b)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(s.routes.intents, []bool{true}) || len(s.routes.published) != published+1 && s.routes.plans[key].Revision == "" {
		t.Fatalf("retry intents %v", s.routes.intents)
	}
	report = s.writer.reports["exec"].Status
	if got := s.ready(); got.Status != metav1.ConditionTrue || strings.Contains(got.Message, "still Strict") || report.AppliedGeneration != 2 || !slices.Equal(s.fence.weakened, []string{key}) {
		t.Fatalf("after the retry: Ready %+v applied %d weakened %v", got, report.AppliedGeneration, s.fence.weakened)
	}
	if !slices.Equal(s.metrics.results, []string{"strict_to_audit/committed", "strict_to_audit/weaken_pending"}) {
		t.Fatalf("metrics %v", s.metrics.results)
	}
	if _, pending := s.c.execSwitches[key]; pending {
		t.Fatal("switch record kept after the retried fence step")
	}
}

// A fence step that fails for another cause (the route failed attestation)
// is never Ready: the binding is unconfirmed, and the intent is kept so the
// next refresh retries.
func TestExecModeSwitchFenceStepFailureNotReady(t *testing.T) {
	s := switchSetup(t, true, true)
	s.fence.moveError = errors.New("route not protected")
	if err := s.c.Refresh(t.Context(), discover(s.b)); err == nil {
		t.Fatal("failed fence step not reported")
	}
	if got := s.ready(); got.Status == metav1.ConditionTrue || got.Reason != "ProtectionUnconfirmed" {
		t.Fatalf("Ready %+v", got)
	}
	if !s.c.execSwitches[bindingKey(s.b)].weakenPending {
		t.Fatal("intent not kept after a failed fence step")
	}
	s.fence.moveError = nil
	if err := s.c.Refresh(t.Context(), discover(s.b)); err != nil {
		t.Fatal(err)
	}
	if got := s.ready(); got.Status != metav1.ConditionTrue {
		t.Fatalf("after the retry: Ready %+v", got)
	}
}

// A held Strict binding whose policy comes back Audit within the hold is
// switched in place (holdRestore with the intent): the held route is never
// withdrawn, it runs the Audit policy under the route's native ID, the fence
// child is weakened, and the hold ends. Before the change it was withdrawn
// (ExecHoldModeChange).
func TestExecModeSwitchHeldStrictAuditBack(t *testing.T) {
	c, routes, writer, client, _ := holdSetup(t, time.Minute, execPolicy("exec", api.ModeEnforce))
	sr := &switchRoutes{igRoutes: routes, supported: true}
	c.backend = sr
	fence := &switchFence{reconcileFenceProbe: &reconcileFenceProbe{backend: routes.fakeBackend, inherited: true}, weaken: true, strict: map[string]bool{}}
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
	createPolicy(t, client, execPolicy("exec", api.ModeAudit), "exec-2")
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	if routes.withdrawals != 0 || routes.withdrawn[key] || routes.class[key] != "audit" || !slices.Equal(fence.weakened, []string{key}) {
		t.Fatalf("withdrawals %d class %q weakened %v", routes.withdrawals, routes.class[key], fence.weakened)
	}
	exec := execPolicies(routes.plans[key])
	if len(exec) != 1 || exec[0].Identity.UID != "exec-2" || nativeOf(exec[0]) == "exec-2" {
		t.Fatalf("Audit policy not published under the route's native ID: %+v", exec)
	}
	if _, held := c.execHolds[key]; held {
		t.Fatal("hold not ended by the committed switch")
	}
	if got := writer.reports["exec"].Status.Conditions[0]; got.Status != metav1.ConditionTrue {
		t.Fatalf("Ready %+v", got)
	}
}

// After an agent restart, a container whose fence is still Strict over no
// route of this agent and whose policy is now Audit (an interrupted switch,
// or an edit while the agent was down) reports ExecModeSwitchInterrupted
// with a neutral message on a node that can switch, and today's status
// without the capability. DESIGN 4.5, rows "S->A after step 3 or 4".
func TestExecModeSwitchInterruptedAfterRestart(t *testing.T) {
	for _, supported := range []bool{true, false} {
		c, routes, writer, _, _ := holdSetup(t, time.Minute, execPolicy("exec", api.ModeAudit))
		c.backend = &switchRoutes{igRoutes: routes, supported: supported}
		probe := &reconcileFenceProbe{backend: routes.fakeBackend, replaceError: keepsStrictRefusal(false)}
		c.options.ExecFence = &switchFence{reconcileFenceProbe: probe, weaken: true, strict: map[string]bool{}}
		if err := c.Refresh(t.Context(), discover(binding())); !errors.Is(err, ErrExecFenceKeepsStrict) {
			t.Fatalf("supported %v: %v", supported, err)
		}
		got := writer.reports["exec"].Status.Conditions[0]
		interrupted := got.Reason == ExecModeSwitchInterrupted && strings.Contains(got.Message, execSwitchInterruptedMessage)
		if got.Status == metav1.ConditionTrue || interrupted != supported || strings.Contains(got.Message, "interrupted") {
			t.Fatalf("supported %v: Ready %+v", supported, got)
		}
	}
}

// Status precedence between the switch reasons of a policy's bindings and
// #1281's ExecModeSwitchRestartRequired: Interrupted > RestartRequired >
// Draining > Unsupported > Switching; any of them replaces NotReady.
func TestExecModeSwitchStatusPrecedence(t *testing.T) {
	keepsAudit := &ExecKeepsAuditError{}
	for _, tc := range []struct {
		name    string
		failure error
		want    string
	}{
		{"draining over switching", errors.Join(&execModeSwitchState{reason: ExecModeSwitching}, &execModeSwitchState{reason: ExecModeSwitchDraining}), ExecModeSwitchDraining},
		{"draining over unsupported", errors.Join(&execModeSwitchState{reason: ExecModeSwitchUnsupported}, &execModeSwitchState{reason: ExecModeSwitchDraining}), ExecModeSwitchDraining},
		{"restart required over draining", errors.Join(keepsAudit, &execModeSwitchState{reason: ExecModeSwitchDraining}), ExecModeSwitchRestartRequired},
		{"interrupted over restart required", errors.Join(keepsAudit, &execModeSwitchState{reason: ExecModeSwitchInterrupted}), ExecModeSwitchInterrupted},
		{"switching over NotReady", errors.Join(errors.New("publish failed"), &execModeSwitchState{reason: ExecModeSwitching}), ExecModeSwitching},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _, _, _ := setup(t, execPolicy("exec", api.ModeAudit))
			p := parsePolicy(mustUnstructured(t, execPolicy("exec", api.ModeAudit)))
			if got := c.report(p, tc.failure).Status.Conditions[0]; got.Reason != tc.want || got.Status != metav1.ConditionFalse {
				t.Fatalf("Ready %+v, want %s", got, tc.want)
			}
		})
	}
	// A node-wide cause keeps its reason.
	c, _, _, _ := setup(t, execPolicy("exec", api.ModeAudit))
	c.options.EnforcementUnavailable = &EnforcementUnavailableError{Section: "exec", Reason: "NoBPFLSM", Detail: "no BPF LSM"}
	p := parsePolicy(mustUnstructured(t, execPolicy("exec", api.ModeAudit)))
	if got := c.report(p, &execModeSwitchState{reason: ExecModeSwitchInterrupted}).Status.Conditions[0]; got.Reason != "NoBPFLSM" {
		t.Fatalf("node-wide cause: %+v", got)
	}
	// Another unconfirmed cause keeps ProtectionUnconfirmed.
	other := errors.Join(&protectionError{errors.New("health check failed")}, &execModeSwitchState{reason: ExecModeSwitchInterrupted})
	c.options.EnforcementUnavailable = nil
	if got := c.report(p, other).Status.Conditions[0]; got.Reason != "ProtectionUnconfirmed" {
		t.Fatalf("unconfirmed by another cause: %+v", got)
	}
}

func mustUnstructured(t *testing.T, p *api.SandboxPolicy) *unstructured.Unstructured {
	t.Helper()
	raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(p)
	if err != nil {
		t.Fatal(err)
	}
	return &unstructured.Unstructured{Object: raw}
}

// The fence attests a switch by the exact Audit exec plan revision at the
// committed generation (VerifyAndMove), which proves the route's class only
// if the revision covers it: two exec plans that differ only in their class
// (the policy mode, or one rule's mode) have different revisions, whether
// the exec plan is the whole plan, the exec-only policies, or the exec part
// of policies that share another section (SectionBackend.ExecPlan), and the
// intent is carried into the exec plan.
func TestExecPlanRevisionCoversClass(t *testing.T) {
	s, err := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, &fakeBackend{plans: map[string]Plan{}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rule := api.ExecRule{Rule: api.Rule{Name: "r", Action: api.ActionDeny}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/x"}}}}
	execOf := func(mode api.PolicyMode, ruleMode api.RuleMode, withPrivilege bool) CompiledPolicy {
		r := rule
		r.Mode = ruleMode
		p := CompiledPolicy{Identity: PolicyIdentity{UID: "e"}, Mode: mode, Exec: api.ExecSection{Default: api.ActionAllow, Rules: []api.ExecRule{r}}}
		if withPrivilege {
			p.Privilege = privilegeSection(api.ActionDeny)
		}
		return p
	}
	plan := func(policies ...CompiledPolicy) Plan {
		return Plan{Revision: digest(policies), Policies: policies}
	}
	privilegeOnly := CompiledPolicy{Identity: PolicyIdentity{UID: "p"}, Mode: api.ModeEnforce, Privilege: privilegeSection(api.ActionDeny)}
	for _, tc := range []struct {
		name          string
		strict, audit Plan
	}{
		{"policy mode, exec only", plan(execOf(api.ModeEnforce, "", false)), plan(execOf(api.ModeAudit, "", false))},
		{"rule mode, exec only", plan(execOf(api.ModeAudit, api.RuleEnforce, false)), plan(execOf(api.ModeAudit, "", false))},
		{"policy mode, beside a privilege policy", plan(execOf(api.ModeEnforce, "", false), privilegeOnly), plan(execOf(api.ModeAudit, "", false), privilegeOnly)},
		{"policy mode, shared policy", plan(execOf(api.ModeEnforce, "", true)), plan(execOf(api.ModeAudit, "", true))},
		{"rule mode, shared policy", plan(execOf(api.ModeAudit, api.RuleEnforce, true)), plan(execOf(api.ModeAudit, "", true))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if ExecPlanAuditOnly(s.ExecPlan(tc.strict)) || !ExecPlanAuditOnly(s.ExecPlan(tc.audit)) {
				t.Fatal("test plans do not differ in class")
			}
			if tc.strict.Revision == tc.audit.Revision {
				t.Fatal("plan revisions equal across classes")
			}
			tc.audit.ExecClassChange = true
			strict, audit := s.ExecPlan(tc.strict), s.ExecPlan(tc.audit)
			if strict.Revision == "" || strict.Revision == audit.Revision {
				t.Fatalf("exec plan revisions %q and %q", strict.Revision, audit.Revision)
			}
			if !audit.ExecClassChange || strict.ExecClassChange {
				t.Fatal("intent not carried into the exec plan")
			}
		})
	}
}

// A hold that starts while a switch's fence step is pending (the Audit
// policy removed right after the switch) is published with the intent, so
// the fence step goes on and the held Audit route is not refused as a
// Strict to Audit edit.
func TestExecModeSwitchHoldDuringPendingWeaken(t *testing.T) {
	c, routes, _, client, _ := holdSetup(t, time.Minute, execPolicy("exec", api.ModeEnforce))
	sr := &switchRoutes{igRoutes: routes, supported: true}
	c.backend = sr
	fence := &switchFence{reconcileFenceProbe: &reconcileFenceProbe{backend: routes.fakeBackend}, weaken: true, weakenFails: 1, strict: map[string]bool{}}
	c.options.ExecFence = fence
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	updatePolicy(t, client, execPolicy("exec", api.ModeAudit))
	if err := c.Refresh(t.Context(), discover(b)); err != nil || !c.execSwitches[key].weakenPending {
		t.Fatalf("switch with a pending fence step: %v %+v", err, c.execSwitches[key])
	}
	deletePolicy(t, client, "exec")
	sr.intents = nil
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	heldPlanOf(t, routes.plans[key])
	if !slices.Equal(sr.intents, []bool{true}) || !slices.Equal(fence.weakened, []string{key}) || routes.withdrawals != 0 {
		t.Fatalf("intents %v weakened %v withdrawals %d", sr.intents, fence.weakened, routes.withdrawals)
	}
}

// Release A: an Audit to Strict edit on a node that supports the switch
// (capable engine, fence with the weaken) never carries the switch intent,
// so the engine never asks IG for the class change; the edit ends in #1281's
// ExecModeSwitchRestartRequired with the live Audit route kept.
func TestExecModeSwitchAuditToStrictStaysRefused(t *testing.T) {
	c, routes, writer, client, _ := holdSetup(t, time.Minute, execPolicy("exec", api.ModeAudit))
	sr := &switchRoutes{igRoutes: routes, supported: true}
	c.backend = sr
	c.options.ExecFence = &switchFence{reconcileFenceProbe: &reconcileFenceProbe{backend: routes.fakeBackend}, weaken: true, strict: map[string]bool{}}
	b := binding()
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	updatePolicy(t, client, execPolicy("exec", api.ModeEnforce))
	for range 2 {
		if err := c.Refresh(t.Context(), discover(b)); !errors.Is(err, ErrExecKeepsAudit) {
			t.Fatalf("refusal: %v", err)
		}
	}
	if slices.Contains(sr.intents, true) || len(sr.intents) != 3 {
		t.Fatalf("intents %v, want none", sr.intents)
	}
	if _, ok := c.execSwitches[bindingKey(b)]; ok || routes.class[bindingKey(b)] != "audit" {
		t.Fatalf("switch record %v, class %q", c.execSwitches, routes.class[bindingKey(b)])
	}
	if ready := writer.reports["exec"].Status.Conditions[0]; ready.Reason != ExecModeSwitchRestartRequired {
		t.Fatalf("Ready %+v", ready)
	}
}

// A retryable IG refusal that is not a drain (no free policy object) and
// persists is never silent: each refresh keeps the last-good Strict route,
// reports ExecModeSwitching with the refusal in the message, and counts
// "failed"; the switch commits once the refusal clears.
func TestExecModeSwitchPersistentRefusal(t *testing.T) {
	s := switchSetup(t, true, true)
	key := bindingKey(s.b)
	refusal := errors.New("stage: retryable refusal (in-flight claims or pins): no free policy object for 4 cells")
	s.routes.refuse = refusal
	for range 2 {
		if err := s.c.Refresh(t.Context(), discover(s.b)); !errors.Is(err, refusal) {
			t.Fatalf("refusal not reported: %v", err)
		}
		ready := s.ready()
		if ready.Status != metav1.ConditionFalse || ready.Reason != ExecModeSwitching || !strings.Contains(ready.Message, "no free policy object") || !strings.Contains(ready.Message, execSwitchingMessage) {
			t.Fatalf("Ready %+v", ready)
		}
		if s.routes.class[key] != "strict" {
			t.Fatalf("last-good Strict not kept: %q", s.routes.class[key])
		}
	}
	if want := []string{"strict_to_audit/failed", "strict_to_audit/failed"}; !slices.Equal(s.metrics.results, want) {
		t.Fatalf("metrics %v, want %v", s.metrics.results, want)
	}
	s.routes.refuse = nil
	if err := s.c.Refresh(t.Context(), discover(s.b)); err != nil {
		t.Fatal(err)
	}
	if ready := s.ready(); ready.Status != metav1.ConditionTrue || s.routes.class[key] != "audit" {
		t.Fatalf("after the refusal cleared: Ready %+v class %q", ready, s.routes.class[key])
	}
}

// The fence refuses the intent while this agent's own Strict route is bound
// and serves (custody not switchable yet): the status is ExecModeSwitching
// with the refusal as cause, never ExecModeSwitchInterrupted, which says the
// container must restart. Before, every keeps-Strict refusal with the intent
// reported Interrupted.
func TestExecModeSwitchOwnedKeepsStrictNotInterrupted(t *testing.T) {
	s := switchSetup(t, true, true)
	s.fence.notSwitchable = true
	if err := s.c.Refresh(t.Context(), discover(s.b)); err == nil {
		t.Fatal("refused switch reported no error")
	}
	ready := s.ready()
	if ready.Status != metav1.ConditionFalse || ready.Reason != ExecModeSwitching || !strings.Contains(ready.Message, execSwitchingMessage) {
		t.Fatalf("Ready %+v, want ExecModeSwitching", ready)
	}
	if !slices.Equal(s.metrics.results, []string{"strict_to_audit/failed"}) {
		t.Fatalf("metrics %v", s.metrics.results)
	}
	s.fence.notSwitchable = false
	if err := s.c.Refresh(t.Context(), discover(s.b)); err != nil {
		t.Fatal(err)
	}
	if ready := s.ready(); ready.Status != metav1.ConditionTrue {
		t.Fatalf("after custody became switchable: Ready %+v", ready)
	}
}

// A fence that cannot be read (Snapshot or ReadPod failed) refuses the
// intent with an unknown state: that is ExecModeSwitching, retried, never
// ExecModeSwitchInterrupted ("restart the container"), with or without the
// intent. Before, an unknown refusal counted as not owned and reported
// Interrupted.
func TestExecModeSwitchUnknownFenceNotInterrupted(t *testing.T) {
	s := switchSetup(t, true, true)
	s.fence.unknown = true
	if err := s.c.Refresh(t.Context(), discover(s.b)); err == nil {
		t.Fatal("refused switch reported no error")
	}
	if ready := s.ready(); ready.Reason == ExecModeSwitchInterrupted || slices.Contains(s.metrics.results, "strict_to_audit/interrupted") {
		t.Fatalf("unknown fence state reported Interrupted: Ready %+v metrics %v", ready, s.metrics.results)
	}
	if ready := s.ready(); ready.Reason != ExecModeSwitching {
		t.Fatalf("Ready %+v, want ExecModeSwitching", ready)
	}
}

// After the switch committed with the fence weaken pending, a second Audit
// exec policy selecting the container (no longer one policy, so not
// eligible for a new switch) keeps the intent: the route already audits.
// IG refuses that revision for its own cause (another policy UID), and the
// status names that refusal, never a kept Strict route or a switch that
// did not commit. Before, the intent was dropped and the fence's refusal
// reported "this agent keeps the last-good Strict exec route".
func TestExecModeSwitchWeakenPendingKeepsIntent(t *testing.T) {
	s := switchSetup(t, true, true)
	key := bindingKey(s.b)
	s.fence.weakenFails = 1
	if err := s.c.Refresh(t.Context(), discover(s.b)); err != nil {
		t.Fatal(err)
	}
	if !s.c.execSwitches[key].weakenPending {
		t.Fatal("weaken not pending")
	}
	createPolicy(t, s.client, execPolicy("exec2", api.ModeAudit), "uid-exec2")
	s.routes.intents = nil
	if err := s.c.Refresh(t.Context(), discover(s.b)); err == nil {
		t.Fatal("revision with another policy UID committed")
	}
	if !slices.Equal(s.routes.intents, []bool{true}) || s.routes.class[key] != "audit" {
		t.Fatalf("intents %v class %q, want the intent kept on the Audit route", s.routes.intents, s.routes.class[key])
	}
	ready := s.ready()
	if strings.Contains(ready.Message, "Strict policy kept") || strings.Contains(ready.Message, "last-good Strict") || ready.Reason == ExecModeSwitching || ready.Reason == ExecModeSwitchUnsupported {
		t.Fatalf("status claims a kept Strict route over the Audit route: %+v", ready)
	}
	// Not Ready: the note keeps the pending weaken and its cause, but
	// claims no enforcement without current evidence (auditClaimPhrase).
	if status := s.writer.reports["exec"].Status; !strings.Contains(status.Error, "policy UID") || !strings.Contains(ready.Message, "until its weaken step succeeds") || strings.Contains(ready.Message, auditClaimPhrase) {
		t.Fatalf("Ready %+v error %q, want the revision's own refusal and the weaken note without the Audit claim", ready, status.Error)
	}
}

// The ExecModeSwitching message names each distinct cause once, in one
// order whatever the order of the error tree (built by ranging over the
// bindings map). Before, the causes were joined in tree order, so two
// containers of one policy with different causes rewrote the status at
// each refresh.
func TestExecSwitchStatusCausesStable(t *testing.T) {
	a := &execModeSwitchState{reason: ExecModeSwitching, cause: "no free policy object"}
	b := &execModeSwitchState{reason: ExecModeSwitching, cause: "fence row busy"}
	_, first := execSwitchStatus(errors.Join(a, b, a))
	_, second := execSwitchStatus(errors.Join(b, a))
	want := execSwitchingMessage + " (fence row busy; no free policy object)"
	if first != want || second != want {
		t.Fatalf("messages %q and %q, want %q for both orders", first, second, want)
	}
}

// A network-only policy on the container of a switch whose fence weaken is
// pending is not held back: it reports its applied generation and no fence
// note. Only the exec policy on the switched route waits for the weaken.
// Before, every policy in the binding's plan counted the pending weaken.
func TestExecModeSwitchWeakenPendingOnlyHoldsExecPolicy(t *testing.T) {
	s := switchSetup(t, true, true)
	createPolicy(t, s.client, networkOnlyPolicy("net"), "uid-net")
	s.fence.weakenFails = 1
	if err := s.c.Refresh(t.Context(), discover(s.b)); err != nil {
		t.Fatal(err)
	}
	exec, net := s.writer.reports["exec"].Status, s.writer.reports["uid-net"].Status
	if exec.AppliedGeneration != 0 || !strings.Contains(exec.Conditions[0].Message, "exec restart fence still Strict") {
		t.Fatalf("exec policy: applied %d Ready %+v, want held back with the note", exec.AppliedGeneration, exec.Conditions[0])
	}
	if net.AppliedGeneration == 0 || strings.Contains(net.Conditions[0].Message, "exec restart fence") {
		t.Fatalf("network-only policy: applied %d Ready %+v, want its generation and no fence note", net.AppliedGeneration, net.Conditions[0])
	}
}

// A switch publication whose outcome is unknown (the backend keeps it
// pending, ErrPublicationPending) never claims the last-good Strict route:
// IG may already run Audit. The reason stays ExecModeSwitching, with its
// own message.
func TestExecModeSwitchUnknownOutcomeNoStrictClaim(t *testing.T) {
	s := switchSetup(t, true, true)
	s.routes.refuse = fmt.Errorf("full publication 2 requires finalization: %w", ErrPublicationPending)
	if err := s.c.Refresh(t.Context(), discover(s.b)); !errors.Is(err, ErrPublicationPending) {
		t.Fatalf("unknown outcome: %v", err)
	}
	got := s.ready()
	if got.Status != metav1.ConditionFalse || got.Reason != ExecModeSwitching || !strings.Contains(got.Message, execSwitchUnknownMessage) || strings.Contains(got.Message, "last-good Strict") {
		t.Fatalf("Ready %+v", got)
	}
	if !slices.Equal(s.metrics.results, []string{"strict_to_audit/unknown"}) {
		t.Fatalf("metrics %v", s.metrics.results)
	}
}

// A held Strict binding whose policy comes back Audit while another policy
// selecting the container fails (b.err): markClassChange sets no intent (the
// failed policy may be Strict), so the hold keeps its allow-all route and
// says why, instead of restoring a publication the fence refuses at each
// refresh until the hold ends withdrawn. Once the error clears within the
// hold, the binding is switched.
func TestExecModeSwitchHeldAuditBackWithFailedPolicy(t *testing.T) {
	c, routes, writer, client, _ := holdSetup(t, time.Minute, execPolicy("exec", api.ModeEnforce))
	sr := &switchRoutes{igRoutes: routes, supported: true}
	c.backend = sr
	fence := &switchFence{reconcileFenceProbe: &reconcileFenceProbe{backend: routes.fakeBackend, inherited: true}, weaken: true, strict: map[string]bool{}}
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
	bad := networkOnlyPolicy("bad")
	bad.Spec.Mode = "Bogus"
	createPolicy(t, client, bad, "uid-bad")
	createPolicy(t, client, execPolicy("exec", api.ModeAudit), "exec-2")
	_ = c.Refresh(t.Context(), discover(b)) // the invalid policy's error
	if h, held := c.execHolds[key]; !held || h.end != execHoldActive {
		t.Fatalf("hold %+v held %v, want still active", h, held)
	}
	heldPlanOf(t, routes.plans[key])
	if st := writer.reports["exec-2"].Status; st.Conditions[0].Status == metav1.ConditionTrue || !strings.Contains(st.Error, "switched in once every policy selecting the container is valid") {
		t.Fatalf("Audit policy while held: Ready %+v error %q", st.Conditions[0], st.Error)
	}
	if routes.withdrawals != 0 {
		t.Fatalf("held route withdrawn: %d", routes.withdrawals)
	}
	deletePolicy(t, client, "bad")
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	if routes.withdrawals != 0 || routes.class[key] != "audit" || !slices.Equal(fence.weakened, []string{key}) {
		t.Fatalf("after the error cleared: withdrawals %d class %q weakened %v", routes.withdrawals, routes.class[key], fence.weakened)
	}
	if _, held := c.execHolds[key]; held {
		t.Fatal("hold not ended by the committed switch")
	}
}

// A switch refusal with a long cause still writes a Ready message within the
// CRD's diagnostic bound; an unbounded one would make the status write fail
// and leave the previous (perhaps Ready) status in place.
func TestExecModeSwitchLongCauseBounded(t *testing.T) {
	s := switchSetup(t, true, true)
	s.routes.refuse = errors.New(strings.Repeat("refused ", 200))
	_ = s.c.Refresh(t.Context(), discover(s.b))
	got := s.ready()
	if got.Reason != ExecModeSwitching || utf8.RuneCountInString(got.Message) > api.MaxStatusDiagnosticLength {
		t.Fatalf("Ready reason %s, message of %d runes (bound %d)", got.Reason, utf8.RuneCountInString(got.Message), api.MaxStatusDiagnosticLength)
	}
}

// appendBounded keeps message + part within the bound whatever their sizes,
// and keeps part (a weaken note, a switch message) visible.
func TestAppendBounded(t *testing.T) {
	note := execWeakenNote(1, []string{strings.Repeat("cause ", 100)})
	for _, tc := range []struct{ message, part string }{
		{strings.Repeat("m", 600), note},
		{strings.Repeat("m", 300), note},
		{"", strings.Repeat("p", 600)},
		{"short", "part"},
	} {
		got, _ := appendBounded(tc.message, tc.part)
		if n := utf8.RuneCountInString(got); n > api.MaxStatusDiagnosticLength {
			t.Fatalf("message %d + part %d runes: %d > %d", len(tc.message), len(tc.part), n, api.MaxStatusDiagnosticLength)
		}
		if p, _ := boundedText(tc.part, api.MaxStatusDiagnosticLength); !strings.HasSuffix(got, p) {
			t.Fatalf("part not kept: %q", got)
		}
	}
}

// A switch publication of unknown outcome keeps the intent like a pending
// weaken does (the route may already be Audit), also when the selection
// stops qualifying for a new switch (a second Audit exec policy). Without
// it the fence keeps the child Strict and the status claims the last-good
// Strict route while IG may run Audit.
func TestExecModeSwitchUnknownOutcomeKeepsIntent(t *testing.T) {
	s := switchSetup(t, true, true)
	s.routes.refuse = fmt.Errorf("full publication 2 requires finalization: %w", ErrPublicationPending)
	if err := s.c.Refresh(t.Context(), discover(s.b)); !errors.Is(err, ErrPublicationPending) {
		t.Fatalf("unknown outcome: %v", err)
	}
	createPolicy(t, s.client, execPolicy("exec-b", api.ModeAudit), "uid-exec-b")
	s.routes.intents = nil
	_ = s.c.Refresh(t.Context(), discover(s.b))
	if !slices.Equal(s.routes.intents, []bool{true}) {
		t.Fatalf("intents %v, want the switch intent kept", s.routes.intents)
	}
	check := func(step string) {
		t.Helper()
		for _, uid := range []string{"exec", "uid-exec-b"} {
			got := s.writer.reports[uid].Status.Conditions[0]
			if got.Reason != ExecModeSwitching || !strings.Contains(got.Message, execSwitchUnknownMessage) || strings.Contains(got.Message, "last-good Strict") {
				t.Fatalf("%s: %s: Ready %+v", step, uid, got)
			}
		}
	}
	check("resumed")
	// A definite refusal of a later revision (after an abort) does not
	// resolve the earlier unknown outcome either.
	s.routes.refuse = errors.New("route busy")
	_ = s.c.Refresh(t.Context(), discover(s.b))
	check("refused after abort")
}

// A held Strict binding (policy deleted, the allow-all hold runs) whose
// Audit policy comes back while the switch is refused (a drain, a retryable
// refusal) claims no Strict enforcement: only the held allow-all route runs.
func TestExecModeSwitchHeldRefusalNoStrictClaim(t *testing.T) {
	for _, drain := range []bool{true, false} {
		c, routes, writer, client, _ := holdSetup(t, time.Minute, execPolicy("exec", api.ModeEnforce))
		sr := &switchRoutes{igRoutes: routes, supported: true}
		c.backend = sr
		c.options.ExecFence = &switchFence{reconcileFenceProbe: &reconcileFenceProbe{backend: routes.fakeBackend, inherited: true}, weaken: true, strict: map[string]bool{}}
		b := binding()
		if err := c.Refresh(t.Context(), discover(b)); err != nil {
			t.Fatal(err)
		}
		deletePolicy(t, client, "exec")
		if err := c.Refresh(t.Context(), discover(b)); err != nil {
			t.Fatal(err)
		}
		if drain {
			sr.drains = 1
		} else {
			sr.refuse = errors.New("no free policy object")
		}
		createPolicy(t, client, execPolicy("exec", api.ModeAudit), "exec-2")
		_ = c.Refresh(t.Context(), discover(b))
		got := writer.reports["exec-2"].Status.Conditions[0]
		want := execSwitchHeldMessage
		if drain {
			want = execSwitchHeldDrainingMessage
		}
		if !strings.Contains(got.Message, want) || strings.Contains(got.Message, "last-good Strict") {
			t.Fatalf("drain %v: Ready %+v", drain, got)
		}
	}
}

// A long switch cause or weaken note never cuts a refusal from the status:
// the switch message (its causes bounded) and the weaken note come before
// the keeps-Audit and keeps-Strict refusals, which stay whole within the
// diagnostic bound.
func TestExecModeSwitchLongCauseKeepsRefusal(t *testing.T) {
	long := strings.Repeat("c", 500)
	for _, tc := range []struct {
		name    string
		failure error
		weaken  bool
		refusal string
	}{
		{"keeps-Audit after a switch cause", errors.Join(&execModeSwitchState{reason: ExecModeSwitching, cause: long}, &ExecKeepsAuditError{}), false, keepsAuditStatusMessage(1, 0)},
		{"keeps-Strict after a switch cause", errors.Join(&execModeSwitchState{reason: ExecModeSwitching, cause: long}, &keepsStrictError{err: ErrExecFenceKeepsStrict}), false, keepsStrictMessage(0, 1, 0)},
		{"keeps-Strict after the weaken note", errors.Join(errors.New("publish failed"), &keepsStrictError{err: ErrExecFenceKeepsStrict}), true, keepsStrictMessage(0, 1, 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _, _, _ := setup(t, execPolicy("exec", api.ModeAudit))
			p := parsePolicy(mustUnstructured(t, execPolicy("exec", api.ModeAudit)))
			if tc.weaken {
				compiled := CompiledPolicy{Identity: p.identity}
				compiled.Exec.Default = "allow"
				c.active["other"] = installed{plan: Plan{Policies: []CompiledPolicy{compiled}}, execWeakenPending: true, execWeakenCause: long}
			}
			got := c.report(p, tc.failure).Status.Conditions[0]
			if tc.weaken && !strings.Contains(got.Message, "weaken step") && !strings.Contains(got.Message, "more (see the status error)") {
				t.Fatalf("no weaken note in %q", got.Message)
			}
			if !strings.Contains(got.Message, tc.refusal) || utf8.RuneCountInString(got.Message) > api.MaxStatusDiagnosticLength {
				t.Fatalf("refusal %q not kept whole in %q (%d runes)", tc.refusal, got.Message, utf8.RuneCountInString(got.Message))
			}
		})
	}
}

// A policy with exec and network edited Strict to Audit: exec is refused (a
// drain) while network commits, so the binding commits with exec on its
// last-good Strict route. The exec class comes only from exec's own commit:
// the next refresh still sets the intent and commits the switch. Before,
// the whole-binding plan (Audit) read as the committed exec class, the
// intent was dropped and the child stayed Strict until a restart.
func TestExecModeSwitchAfterPartialCommit(t *testing.T) {
	both := execPolicy("exec", api.ModeEnforce)
	both.Spec.Network = netSpec(api.ActionDeny).Network
	c, routes, writer, client, _ := holdSetup(t, time.Minute, both)
	sr := &switchRoutes{igRoutes: routes, supported: true}
	sections, err := NewSectionBackend(sr, &fakeBackend{plans: map[string]Plan{}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.backend = sections.WithNetwork(&fakeBackend{plans: map[string]Plan{}}, nil)
	fence := &switchFence{reconcileFenceProbe: &reconcileFenceProbe{backend: routes.fakeBackend}, weaken: true, strict: map[string]bool{}}
	c.options.ExecFence = fence
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), discover(b)); err != nil || !fence.strict[key] {
		t.Fatalf("Strict publication: %v", err)
	}
	audit := execPolicy("exec", api.ModeAudit)
	audit.Spec.Network = netSpec(api.ActionDeny).Network
	updatePolicy(t, client, audit)
	sr.drains = 1
	_ = c.Refresh(t.Context(), discover(b))
	if routes.class[key] != "strict" || len(fence.weakened) != 0 {
		t.Fatalf("drain: class %q weakened %v", routes.class[key], fence.weakened)
	}
	sr.intents = nil
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if !slices.Contains(sr.intents, true) || routes.class[key] != "audit" || !slices.Equal(fence.weakened, []string{key}) {
		t.Fatalf("retry: intents %v class %q weakened %v", sr.intents, routes.class[key], fence.weakened)
	}
	if got := writer.reports["exec"].Status.Conditions[0]; got.Status != metav1.ConditionTrue {
		t.Fatalf("Ready %+v", got)
	}
}

// A switch whose committed Audit route fails attestation is not Ready: Ready
// requires a successful attestation of the route (a pending weaken keeps
// Ready only after one). The switch is retried at the next refresh, which
// attests, weakens and reports Ready.
func TestExecModeSwitchAttestationFailureNotReady(t *testing.T) {
	s := switchSetup(t, true, true)
	key := bindingKey(s.b)
	s.fence.attestFails = 1
	_ = s.c.Refresh(t.Context(), discover(s.b))
	if got := s.ready(); got.Status == metav1.ConditionTrue || got.Reason != "ProtectionUnconfirmed" || len(s.fence.weakened) != 0 {
		t.Fatalf("failed attestation: Ready %+v weakened %v", got, s.fence.weakened)
	}
	if err := s.c.Refresh(t.Context(), discover(s.b)); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if got := s.ready(); got.Status != metav1.ConditionTrue || !slices.Equal(s.fence.weakened, []string{key}) {
		t.Fatalf("retry: Ready %+v weakened %v", got, s.fence.weakened)
	}
}

// Two bindings with the weaken pending and different causes: the status
// error and message are the same at every report. c.active is a map; a
// reordered cause list read as a change and rewrote the Kubernetes status
// (statusWriteDue) at every refresh.
func TestExecModeSwitchWeakenCausesStableOrder(t *testing.T) {
	c, _, _, _ := setup(t, execPolicy("exec", api.ModeAudit))
	p := parsePolicy(mustUnstructured(t, execPolicy("exec", api.ModeAudit)))
	compiled := CompiledPolicy{Identity: p.identity}
	compiled.Exec.Default = "allow"
	for _, k := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		c.active[k] = installed{plan: Plan{Policies: []CompiledPolicy{compiled}}, execWeakenPending: true, execWeakenCause: "weaken failed " + k}
	}
	first := c.report(p, nil).Status
	if !strings.Contains(first.Error, "weaken failed a") || !strings.Contains(first.Error, "weaken failed h") {
		t.Fatalf("causes missing from the status error %q", first.Error)
	}
	for range 100 {
		got := c.report(p, nil).Status
		if got.Error != first.Error || got.Conditions[0].Message != first.Conditions[0].Message {
			t.Fatalf("unstable status:\nerror %q\nwant  %q\nmessage %q\nwant    %q", got.Error, first.Error, got.Conditions[0].Message, first.Conditions[0].Message)
		}
	}
}

// adoptedFence is switchFence with the release queries (StrictChildReleased).
type adoptedFence struct {
	*switchFence
	released bool
	releases int
	// adopted: bindings whose census kept a previous agent's Strict child.
	adopted map[string]bool
}

func (f *adoptedFence) AdoptedStrictChild(_ context.Context, b Binding) bool {
	return f.adopted[bindingKey(b)]
}

func (f *adoptedFence) ReleaseStrictChild(context.Context, Binding) error     { f.releases++; return nil }
func (f *adoptedFence) StrictChildReleased(context.Context, Binding) bool     { return f.released }
func (f *adoptedFence) ReleasedChildKeepsAudit(context.Context, Binding) bool { return f.released }

// Review round 21 #4 (adoption-time release): an Audit route of this agent
// committed over a previous agent's Strict child. Until the fence releases
// it (ExecFenceAdoptedError), Ready is False and says every exec is denied
// until the release, never the Audit route enforced; once released, the
// release wording until the census republished the child, then Ready.
// Before, the error was a plain unconfirmed protection with no such state.
func TestExecModeSwitchAdoptedStrictChildReleased(t *testing.T) {
	c, routes, writer, _, _ := holdSetup(t, time.Minute, execPolicy("exec", api.ModeAudit))
	c.backend = &switchRoutes{igRoutes: routes, supported: true}
	probe := &reconcileFenceProbe{backend: routes.fakeBackend, moveError: &ExecFenceAdoptedError{Err: errors.New("binding has no attestable enforcement owner")}}
	f := &adoptedFence{switchFence: &switchFence{reconcileFenceProbe: probe, weaken: true, strict: map[string]bool{}}}
	c.options.ExecFence = f
	ready := func() metav1.Condition { return writer.reports["exec"].Status.Conditions[0] }
	_ = c.Refresh(t.Context(), discover(binding()))
	got := ready()
	if got.Status == metav1.ConditionTrue || got.Reason != ExecModeSwitching || !strings.Contains(got.Message, "denied until the release after the Audit commit") || strings.Contains(got.Message, "Audit exec policy enforced") || strings.Contains(got.Message, "restart the container") {
		t.Fatalf("kept: Ready %+v", got)
	}
	probe.moveError = &ExecFenceAdoptedError{Released: true}
	_ = c.Refresh(t.Context(), discover(binding()))
	if got := ready(); got.Status == metav1.ConditionTrue || !strings.Contains(got.Message, "Audit exec policy pending republish") {
		t.Fatalf("released: Ready %+v", got)
	}
	probe.moveError, f.released = nil, true
	_ = c.Refresh(t.Context(), discover(binding()))
	if got := ready(); got.Status != metav1.ConditionTrue || len(c.execSwitches) != 0 || f.releases != 0 {
		t.Fatalf("republished: Ready %+v switches %+v releases %d", got, c.execSwitches, f.releases)
	}
}

// pendingRoutes is switchRoutes whose Replace returns pending (outcome
// unknown) while pending is set.
type pendingRoutes struct {
	*switchRoutes
	pending error
}

func (r *pendingRoutes) Replace(ctx context.Context, b Binding, plan Plan) (ReplaceResult, error) {
	if r.pending != nil {
		return ReplaceResult{ProtectionUnconfirmed: true}, r.pending
	}
	return r.switchRoutes.Replace(ctx, b, plan)
}

// R1 for the adoption-time release: while the Audit publication over a
// previous agent's Strict child is pending (outcome unknown), the fence
// step never runs (no VerifyAndMove, so no attestation, refence or
// release) and nothing releases the child; the Audit route is not claimed.
func TestExecModeSwitchAdoptedNoReleaseWhilePending(t *testing.T) {
	c, routes, writer, _, _ := holdSetup(t, time.Minute, execPolicy("exec", api.ModeAudit))
	pr := &pendingRoutes{switchRoutes: &switchRoutes{igRoutes: routes, supported: true}, pending: fmt.Errorf("full publication 1 requires finalization: %w", ErrPublicationPending)}
	c.backend = pr
	probe := &reconcileFenceProbe{backend: routes.fakeBackend, moveError: &ExecFenceAdoptedError{Released: true}}
	// The fence's contract (refusesRefence): this agent's Audit custody
	// over the kept Strict child refuses a refence (TestExecFenceAdoptedStrictChild).
	f := &adoptedFence{switchFence: &switchFence{reconcileFenceProbe: probe, weaken: true, strict: map[string]bool{}, refusesRefence: func(string) bool { return true }}}
	c.options.ExecFence = f
	for range 2 {
		_ = c.Refresh(t.Context(), discover(binding()))
		got := writer.reports["exec"].Status.Conditions[0]
		if len(f.lastMove) != 0 || f.releases != 0 || len(probe.refenced) != 0 || got.Status == metav1.ConditionTrue || strings.Contains(got.Message, "Audit exec policy enforced") || strings.Contains(got.Message, "released") {
			t.Fatalf("pending: moves %v releases %d refenced %v Ready %+v", f.lastMove, f.releases, probe.refenced, got)
		}
	}
	pr.pending = nil
	_ = c.Refresh(t.Context(), discover(binding()))
	if len(f.lastMove) != 1 || !strings.Contains(writer.reports["exec"].Status.Conditions[0].Message, "pending republish") {
		t.Fatalf("committed: moves %v Ready %+v", f.lastMove, writer.reports["exec"].Status.Conditions[0])
	}
}
