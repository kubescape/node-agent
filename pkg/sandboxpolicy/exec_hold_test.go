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
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic/fake"
)

var (
	errRouteWithdrawn   = errors.New("route withdrawn for the cgroup's lifetime")
	errRouteClassChange = errors.New("class change on a live route refused")
	errRouteIdentity    = errors.New("revision changes the policy UID or root role (terminal)")
	errRouteNoRule      = errors.New("compiled shared policy has no rule")
)

// igRoutes is a fakeBackend with IG's route rules: a withdrawal is terminal
// for the binding (a later Replace is refused); a live route keeps the exec
// class of its first publication (a Replace in the other class is refused);
// and a revision that changes the published policy ID (fullPolicies:
// NativeID, else the UID) or root role is terminal (G019); and an exec
// policy with no rule is refused (IG's sharedCompiledPolicyOfCells, review
// L4).
type igRoutes struct {
	*fakeBackend
	withdrawn map[string]bool
	class     map[string]string
	identity  map[string]string
	// published records each committed plan's exec class, in order.
	published []string
}

func newIGRoutes() *igRoutes {
	return &igRoutes{fakeBackend: &fakeBackend{plans: map[string]Plan{}}, withdrawn: map[string]bool{}, class: map[string]string{}, identity: map[string]string{}}
}

func routeIdentity(plan Plan) string {
	var ids []string
	for _, p := range execPolicies(plan) {
		ids = append(ids, string(nativeOf(p))+"/"+p.RootRole)
	}
	return strings.Join(ids, ",")
}

func (r *igRoutes) Replace(ctx context.Context, b Binding, plan Plan) (ReplaceResult, error) {
	key := bindingKey(b)
	if r.withdrawn[key] {
		return ReplaceResult{}, errRouteWithdrawn
	}
	for _, p := range execPolicies(plan) {
		if len(p.Exec.Rules) == 0 {
			return ReplaceResult{}, errRouteNoRule
		}
	}
	class, identity := probeExecClass(Plan{Policies: execPolicies(plan)}), routeIdentity(plan)
	if live, ok := r.identity[key]; ok && live != identity {
		r.withdrawn[key] = true
		return ReplaceResult{}, errRouteIdentity
	}
	if live, ok := r.class[key]; ok && live != class {
		return ReplaceResult{}, errRouteClassChange
	}
	result, err := r.fakeBackend.Replace(ctx, b, plan)
	if result.Committed {
		r.class[key], r.identity[key] = class, identity
		r.published = append(r.published, class)
	}
	return result, err
}

func (r *igRoutes) Withdraw(ctx context.Context, b Binding) (WithdrawResult, error) {
	result, err := r.fakeBackend.Withdraw(ctx, b)
	if result.Committed {
		r.withdrawn[bindingKey(b)] = true
	}
	return result, err
}

type holdClock struct{ now time.Time }

func (c *holdClock) Now() time.Time { return c.now }

func holdSetup(t *testing.T, grace time.Duration, objects ...runtime.Object) (*Controller, *igRoutes, *fakeWriter, *fake.FakeDynamicClient, *holdClock) {
	t.Helper()
	c, _, writer, client := setup(t, objects...)
	routes := newIGRoutes()
	c.backend = routes
	clock := &holdClock{now: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}
	c.options.ExecHoldGrace, c.options.Now = grace, clock.Now
	return c, routes, writer, client, clock
}

// discover is a snapshot that applies the controller's selector, as
// integration discovery does: a container no policy selects (and that no
// hold keeps) is not in it.
func discover(bindings ...Binding) func(context.Context, func(Binding) bool) ([]Binding, error) {
	return func(_ context.Context, selected func(Binding) bool) ([]Binding, error) {
		var out []Binding
		for _, b := range bindings {
			if selected(b) {
				out = append(out, b)
			}
		}
		return out, nil
	}
}

// createPolicy creates p, as a re-created object with a new UID.
func createPolicy(t *testing.T, client *fake.FakeDynamicClient, p *api.SandboxPolicy, uid types.UID) {
	t.Helper()
	p.UID = uid
	raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Resource(PolicyGVR).Namespace(p.Namespace).Create(t.Context(), &unstructured.Unstructured{Object: raw}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
}

func deletePolicy(t *testing.T, client *fake.FakeDynamicClient, name string) {
	t.Helper()
	if err := client.Resource(PolicyGVR).Namespace("ns").Delete(t.Context(), name, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
}

func heldPlanOf(t *testing.T, plan Plan) CompiledPolicy {
	t.Helper()
	exec := execPolicies(plan)
	if len(exec) != 1 || exec[0].Identity.Kind != execHoldKind || exec[0].Exec.Default != api.ActionAllow || len(exec[0].Exec.Rules) != 1 || exec[0].Exec.Rules[0].Action != api.ActionAllow {
		t.Fatalf("exec part is not one allow-all held policy: %+v", exec)
	}
	return exec[0]
}

func condition(r *api.SandboxPolicyNodeStatus, kind string) *metav1.Condition {
	for i := range r.Status.Conditions {
		if r.Status.Conditions[i].Type == kind {
			return &r.Status.Conditions[i]
		}
	}
	return nil
}

func lastCandidate(probe *reconcileFenceProbe, key string) *ExecFenceCandidate {
	for i := len(probe.prepared) - 1; i >= 0; i-- {
		if bindingKey(probe.prepared[i].Binding) == key {
			return &probe.prepared[i]
		}
	}
	return nil
}

// Deleting and re-creating a policy within the hold keeps the running
// container's exec route: discovery keeps the container while no policy
// selects it, the route is never withdrawn, it runs the allow-all revision
// in the same class under the route's first policy ID meanwhile, and the
// re-created policy (a new UID) is published in place under that ID and is
// Ready. Without the hold (grace 0) the same sequence withdraws the route,
// and the re-created policy is refused.
func TestExecHoldKeepsRouteAcrossPolicyRecreate(t *testing.T) {
	for _, mode := range []api.PolicyMode{api.ModeEnforce, api.ModeAudit} {
		t.Run(string(mode), func(t *testing.T) {
			c, routes, writer, client, _ := holdSetup(t, time.Minute, execPolicy("exec", mode))
			b := binding()
			key := bindingKey(b)
			if err := c.Refresh(t.Context(), discover(b)); err != nil {
				t.Fatal(err)
			}
			class := routes.class[key]
			deletePolicy(t, client, "exec")
			if err := c.Refresh(t.Context(), discover(b)); err != nil {
				t.Fatal(err)
			}
			if routes.withdrawals != 0 || routes.withdrawn[key] {
				t.Fatalf("route withdrawn on policy deletion: %d", routes.withdrawals)
			}
			held := heldPlanOf(t, routes.plans[key])
			if got := probeExecClass(Plan{Policies: []CompiledPolicy{held}}); got != class {
				t.Fatalf("held class %s, was %s", got, class)
			}
			if nativeOf(held) != "exec" {
				t.Fatalf("held policy publishes as %q, the route's ID is exec", nativeOf(held))
			}
			createPolicy(t, client, execPolicy("exec", mode), "exec-2")
			if err := c.Refresh(t.Context(), discover(b)); err != nil {
				t.Fatalf("re-created policy not applied in place: %v", err)
			}
			if routes.withdrawals != 0 || routes.withdrawn[key] {
				t.Fatalf("route withdrawn: %d", routes.withdrawals)
			}
			if got := routes.plans[key].Policies; len(got) != 1 || got[0].Identity.UID != "exec-2" || nativeOf(got[0]) != "exec" {
				t.Fatalf("route does not run the re-created policy under its first ID: %+v", got)
			}
			if r := writer.reports["exec-2"]; r == nil || r.Status.Conditions[0].Status != metav1.ConditionTrue {
				t.Fatalf("re-created policy not Ready: %+v", r)
			}
			if _, ok := c.execHolds[key]; ok {
				t.Fatal("hold kept after the policy came back")
			}
		})
	}
	t.Run("no hold", func(t *testing.T) {
		c, routes, writer, client, _ := holdSetup(t, 0, execPolicy("exec", api.ModeEnforce))
		b := binding()
		if err := c.Refresh(t.Context(), discover(b)); err != nil {
			t.Fatal(err)
		}
		deletePolicy(t, client, "exec")
		if err := c.Refresh(t.Context(), discover(b)); err != nil {
			t.Fatal(err)
		}
		if routes.withdrawals != 1 {
			t.Fatalf("withdrawals %d, want 1", routes.withdrawals)
		}
		createPolicy(t, client, execPolicy("exec", api.ModeEnforce), "exec-2")
		if err := c.Refresh(t.Context(), discover(b)); !errors.Is(err, errRouteWithdrawn) {
			t.Fatalf("re-created policy on a withdrawn route: %v", err)
		}
		if r := writer.reports["exec-2"]; r == nil || r.Status.Conditions[0].Status == metav1.ConditionTrue {
			t.Fatalf("re-created policy Ready on a withdrawn route: %+v", r)
		}
	})
}

// Removing the exec section (the policy stays, with its network section)
// holds the exec route; the policy's status shows the held pod once the
// hold committed; re-adding the section within the hold is an in-place
// edit.
func TestExecHoldExecSectionRemovedAndReAdded(t *testing.T) {
	p := execPolicy("exec", api.ModeEnforce)
	p.Spec.Network = netSpec(api.ActionDeny).Network
	c, routes, writer, client, clock := holdSetup(t, time.Minute, p)
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	noExec := p.DeepCopy()
	noExec.Spec.Exec = nil
	updatePolicy(t, client, noExec)
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	if routes.withdrawals != 0 {
		t.Fatalf("route withdrawn: %d", routes.withdrawals)
	}
	heldPlanOf(t, routes.plans[key])
	until := clock.now.Add(time.Minute).Format(time.RFC3339)
	if cond := condition(writer.reports["exec"], "ExecBindingHeld"); cond == nil || cond.Reason != "ExecPolicyRemoved" || !strings.Contains(cond.Message, "ns/pod container app (Strict, until "+until+")") {
		t.Fatalf("held pod not reported: %+v", writer.reports["exec"].Status.Conditions)
	}
	updatePolicy(t, client, p)
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatalf("re-added section not applied in place: %v", err)
	}
	if routes.withdrawals != 0 || len(execPolicies(routes.plans[key])) != 1 || execPolicies(routes.plans[key])[0].Identity.UID != "exec" {
		t.Fatalf("route %+v, withdrawals %d", routes.plans[key], routes.withdrawals)
	}
	if cond := condition(writer.reports["exec"], "ExecBindingHeld"); cond != nil {
		t.Fatalf("hold still reported after the section came back: %+v", cond)
	}
}

// A hold whose allow-all revision did not commit is not reported held.
func TestExecHoldStatusOnlyWhenCommitted(t *testing.T) {
	p := execPolicy("exec", api.ModeEnforce)
	p.Spec.Network = netSpec(api.ActionDeny).Network
	c, routes, writer, client, _ := holdSetup(t, time.Minute, p)
	b := binding()
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	noExec := p.DeepCopy()
	noExec.Spec.Exec = nil
	updatePolicy(t, client, noExec)
	routes.fail = true
	if err := c.Refresh(t.Context(), discover(b)); err == nil {
		t.Fatal("failed hold publication not reported")
	}
	if cond := condition(writer.reports["exec"], "ExecBindingHeld"); cond != nil {
		t.Fatalf("uncommitted hold reported: %+v", cond)
	}
	routes.fail = false
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	if cond := condition(writer.reports["exec"], "ExecBindingHeld"); cond == nil {
		t.Fatal("committed hold not reported")
	}
}

// After the grace period the held route is withdrawn as without the hold.
// The container stays classified Off for its lifetime: a policy re-created
// later is never published or classified on it, and reports
// ExecHoldExpired at every refresh.
func TestExecHoldExpires(t *testing.T) {
	c, routes, writer, client, clock := holdSetup(t, time.Minute, execPolicy("exec", api.ModeEnforce))
	probe := &reconcileFenceProbe{backend: routes.fakeBackend, inherited: true, requireOff: true}
	c.options.ExecFence = probe
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	deletePolicy(t, client, "exec")
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	clock.now = clock.now.Add(59 * time.Second)
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	if routes.withdrawals != 0 {
		t.Fatal("withdrawn within the hold")
	}
	clock.now = clock.now.Add(time.Second)
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	if !routes.withdrawn[key] || !slices.Equal(probe.removed, []string{b.ContainerID}) {
		t.Fatalf("expired hold not withdrawn (withdrawn %v, fence Off %v)", routes.withdrawn[key], probe.removed)
	}
	published := slices.Clone(routes.published)
	createPolicy(t, client, execPolicy("exec", api.ModeEnforce), "exec-2")
	for i := 0; i < 2; i++ {
		probe.beforeReplaced = nil
		err := c.Refresh(t.Context(), discover(b))
		var refused *BindingRefusedError
		if !errors.As(err, &refused) || refused.Reason != ExecHoldExpired {
			t.Fatalf("refresh %d after the hold: %v", i, err)
		}
		if got := lastCandidate(probe, key); got == nil || !got.Known || !got.NoExec {
			t.Fatalf("refresh %d: census candidate %+v, want Off", i, got)
		}
		if len(probe.beforeReplaced) != 0 || !slices.Equal(routes.published, published) {
			t.Fatalf("refresh %d: published on the withdrawn route (%v, %v)", i, probe.beforeReplaced, routes.published)
		}
		if got := writer.reports["exec-2"].Status.Conditions[0]; got.Status == metav1.ConditionTrue || got.Reason != ExecHoldExpired {
			t.Fatalf("refresh %d: Ready %+v", i, got)
		}
	}
	// The container ends: its records go with it.
	if err := c.Refresh(t.Context(), discover()); err != nil {
		t.Fatal(err)
	}
	if len(c.execHolds) != 0 || len(c.nativeIDs) != 0 {
		t.Fatalf("records of a gone binding: %+v %+v", c.execHolds, c.nativeIDs)
	}
}

// A same-class policy back after the deadline is not published in place:
// the held route is withdrawn and the policy reports ExecHoldExpired.
func TestExecHoldSameClassAfterDeadlineWithdraws(t *testing.T) {
	c, routes, writer, client, clock := holdSetup(t, time.Minute, execPolicy("exec", api.ModeEnforce))
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	deletePolicy(t, client, "exec")
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	clock.now = clock.now.Add(time.Minute)
	createPolicy(t, client, execPolicy("exec", api.ModeEnforce), "exec-2")
	err := c.Refresh(t.Context(), discover(b))
	var refused *BindingRefusedError
	if !errors.As(err, &refused) || refused.Reason != ExecHoldExpired || !routes.withdrawn[key] {
		t.Fatalf("late restore: %v (withdrawn %v)", err, routes.withdrawn[key])
	}
	if got := writer.reports["exec-2"].Status.Conditions[0]; got.Reason != ExecHoldExpired {
		t.Fatalf("Ready %+v", got)
	}
}

// A same-class restore that does not commit keeps the hold, with its
// deadline: the route is withdrawn when the deadline passes.
func TestExecHoldFailedRestoreKeepsDeadline(t *testing.T) {
	c, routes, _, client, clock := holdSetup(t, time.Minute, execPolicy("exec", api.ModeEnforce))
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	deletePolicy(t, client, "exec")
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	createPolicy(t, client, execPolicy("exec", api.ModeEnforce), "exec-2")
	routes.fail = true
	if err := c.Refresh(t.Context(), discover(b)); err == nil {
		t.Fatal("failed restore not reported")
	}
	if h, ok := c.execHolds[key]; !ok || h.end != execHoldActive {
		t.Fatalf("hold dropped by an uncommitted restore: %+v (%v)", h, ok)
	}
	routes.fail = false
	clock.now = clock.now.Add(time.Minute)
	if err := c.Refresh(t.Context(), discover(b)); err == nil || !routes.withdrawn[key] {
		t.Fatalf("deadline not enforced after a failed restore: %v (withdrawn %v)", err, routes.withdrawn[key])
	}
}

// A policy re-created in the other class over a held binding is never
// classified or published on the route: the census classifies the binding
// Off (the candidate of a removed policy), so PrepareWithdrawal accepts it,
// the held route is withdrawn (fence sealed, then Off), and the policy
// reports ExecHoldModeChange. At the following refreshes the binding stays
// classified Off and nothing is published, so the fence child is never
// strengthened over the withdrawn route.
func TestExecHoldModeChangeWithdraws(t *testing.T) {
	for _, tc := range []struct{ from, to api.PolicyMode }{{api.ModeAudit, api.ModeEnforce}, {api.ModeEnforce, api.ModeAudit}} {
		t.Run(string(tc.from)+" to "+string(tc.to), func(t *testing.T) {
			c, routes, writer, client, _ := holdSetup(t, time.Minute, execPolicy("exec", tc.from))
			probe := &reconcileFenceProbe{backend: routes.fakeBackend, inherited: true, requireOff: true}
			c.options.ExecFence = probe
			b := binding()
			key := bindingKey(b)
			if err := c.Refresh(t.Context(), discover(b)); err != nil {
				t.Fatal(err)
			}
			heldClass := routes.class[key]
			deletePolicy(t, client, "exec")
			if err := c.Refresh(t.Context(), discover(b)); err != nil {
				t.Fatal(err)
			}
			heldPlanOf(t, routes.plans[key])
			createPolicy(t, client, execPolicy("exec", tc.to), "exec-2")
			for i := 0; i < 3; i++ {
				probe.beforeReplaced = nil
				err := c.Refresh(t.Context(), discover(b))
				var refused *BindingRefusedError
				if !errors.As(err, &refused) || refused.Reason != ExecHoldModeChange {
					t.Fatalf("refresh %d: mode change not refused: %v", i, err)
				}
				got := lastCandidate(probe, key)
				if got == nil || !got.Known || !got.NoExec || len(got.Plan.Policies) != 0 {
					t.Fatalf("refresh %d: census candidate %+v, want Off", i, got)
				}
				// The policy that came back still selects the pod: the
				// Off child keeps the pod's scope and Strict fallback.
				if !got.Scope || got.MayStrict != (tc.to == api.ModeEnforce) {
					t.Fatalf("refresh %d: census candidate scope %v MayStrict %v, want the pod's (%v, %v)", i, got.Scope, got.MayStrict, true, tc.to == api.ModeEnforce)
				}
				if len(probe.beforeReplaced) != 0 {
					t.Fatalf("refresh %d: published over the route: %v", i, probe.beforeReplaced)
				}
				if !routes.withdrawn[key] || !slices.Equal(probe.removed, []string{b.ContainerID}) {
					t.Fatalf("refresh %d: held route not withdrawn (withdrawn %v, fence Off %v)", i, routes.withdrawn[key], probe.removed)
				}
				if !slices.Equal(routes.published, []string{heldClass, heldClass}) {
					t.Fatalf("refresh %d: published classes %v", i, routes.published)
				}
				if got := writer.reports["exec-2"].Status.Conditions[0]; got.Status == metav1.ConditionTrue || got.Reason != ExecHoldModeChange {
					t.Fatalf("refresh %d: Ready %+v", i, got)
				}
			}
		})
	}
}

// A binding whose last plan is unconfirmed is not held: there is no healthy
// route to keep.
func TestExecHoldSkipsUnconfirmedBinding(t *testing.T) {
	c, routes, _, client, _ := holdSetup(t, time.Minute, execPolicy("exec", api.ModeEnforce))
	b := binding()
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	installed := c.active[bindingKey(b)]
	installed.protectionUnconfirmed = true
	c.active[bindingKey(b)] = installed
	deletePolicy(t, client, "exec")
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	if routes.withdrawals != 1 || len(c.execHolds) != 0 {
		t.Fatalf("unconfirmed binding held (withdrawals %d, holds %+v)", routes.withdrawals, c.execHolds)
	}
}

// With sections and the exec fence: removing the exec section of a policy
// that also has a network section keeps the exec route (no exec withdrawal,
// no fence withdrawal or deactivation) and the network section, and the
// census classifies the held plan, in its class, as the exec plan published.
func TestExecHoldSectionsKeepExecAndOtherSections(t *testing.T) {
	both := execPolicy("both", api.ModeEnforce)
	both.Spec.Network = netSpec(api.ActionDeny).Network
	c, probe, execBackend, _, network, writer, client := sectionFenceSetup(t, both)
	c.options.ExecHoldGrace = time.Minute
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	noExec := both.DeepCopy()
	noExec.Spec.Exec = nil
	updatePolicy(t, client, noExec)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	if execBackend.withdrawals != 0 || network.withdrawals != 0 || len(probe.withdrawalAsked) != 0 || len(probe.deactivated) != 0 {
		t.Fatalf("withdrawn: exec %d, network %d, fence %v, deactivated %v", execBackend.withdrawals, network.withdrawals, probe.withdrawalAsked, probe.deactivated)
	}
	held := heldPlanOf(t, execBackend.plans[key])
	if len(execBackend.plans[key].Policies) != 1 || held.Network != nil || nativeOf(held) != "both" {
		t.Fatalf("exec backend plan %+v", execBackend.plans[key])
	}
	if len(network.plans[key].Policies) != 1 {
		t.Fatalf("network section %+v", network.plans[key])
	}
	candidate := lastCandidate(probe, key)
	if candidate == nil || !candidate.Scope || candidate.NoExec || !candidate.MayStrict || candidate.Plan.Revision != execBackend.plans[key].Revision || probeExecClass(candidate.Plan) != "strict" {
		t.Fatalf("census candidate %+v", candidate)
	}
	updatePolicy(t, client, both)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	if got := execBackend.plans[key].Policies; len(got) != 1 || got[0].Identity.UID != "both" {
		t.Fatalf("exec section not back in place: %+v", got)
	}
	if r := writer.reports["both"]; r.Status.Conditions[0].Status != metav1.ConditionTrue {
		t.Fatalf("not Ready: %+v", r.Status.Conditions[0])
	}
}

// With sections: a policy that keeps its network section but whose exec
// comes back in the other class keeps the network section bound while its
// held exec route is withdrawn and never republished.
func TestExecHoldSectionsModeChangeKeepsOtherSections(t *testing.T) {
	both := execPolicy("both", api.ModeAudit)
	both.Spec.Network = netSpec(api.ActionDeny).Network
	c, probe, execBackend, _, network, writer, client := sectionFenceSetup(t, both)
	probe.requireOff, probe.inherited = true, true
	c.options.ExecHoldGrace = time.Minute
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	noExec := both.DeepCopy()
	noExec.Spec.Exec = nil
	updatePolicy(t, client, noExec)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	strict := both.DeepCopy()
	strict.Spec.Mode = api.ModeEnforce
	updatePolicy(t, client, strict)
	for i := 0; i < 2; i++ {
		err := c.Refresh(t.Context(), readBindings(b))
		var refused *BindingRefusedError
		if !errors.As(err, &refused) || refused.Reason != ExecHoldModeChange {
			t.Fatalf("refresh %d: %v", i, err)
		}
	}
	if execBackend.withdrawals != 1 || len(execPolicies(execBackend.plans[key])) != 0 {
		t.Fatalf("exec route: withdrawals %d, plan %+v", execBackend.withdrawals, execBackend.plans[key])
	}
	if network.withdrawals != 0 || len(network.plans[key].Policies) != 1 {
		t.Fatalf("network section: withdrawals %d, plan %+v", network.withdrawals, network.plans[key])
	}
	if got := writer.reports["both"].Status.Conditions[0]; got.Reason != ExecHoldModeChange {
		t.Fatalf("Ready %+v", got)
	}
}

// With sections: a same-class restore whose exec section commits ends the
// hold although the network section fails, so the restored route is not
// withdrawn when the original deadline passes.
func TestExecHoldRestoreEndsOnExecResult(t *testing.T) {
	both := execPolicy("both", api.ModeEnforce)
	both.Spec.Network = netSpec(api.ActionDeny).Network
	c, _, execBackend, _, network, _, client := sectionFenceSetup(t, both)
	clock := &holdClock{now: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}
	c.options.ExecHoldGrace, c.options.Now = time.Minute, clock.Now
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	noExec := both.DeepCopy()
	noExec.Spec.Exec = nil
	updatePolicy(t, client, noExec)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	heldPlanOf(t, execBackend.plans[key])
	network.fail = true
	updatePolicy(t, client, both)
	if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
		t.Fatal("network failure not reported")
	}
	if got := execBackend.plans[key].Policies; len(got) != 1 || got[0].Identity.UID != "both" {
		t.Fatalf("exec section not restored: %+v", got)
	}
	if _, ok := c.execHolds[key]; ok {
		t.Fatal("hold kept although the exec section committed the restored policy")
	}
	network.fail = false
	clock.now = clock.now.Add(2 * time.Minute)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	if execBackend.withdrawals != 0 || len(execPolicies(execBackend.plans[key])) != 1 {
		t.Fatalf("restored route withdrawn at the old deadline: withdrawals %d, plan %+v", execBackend.withdrawals, execBackend.plans[key])
	}
}

// With sections: when the fence step of a held route's withdrawal fails
// after the native withdrawal committed, it is retried at the next refresh
// (only the fence step) until the child is Off.
func TestExecHoldRetriesFenceAfterWithdrawal(t *testing.T) {
	both := execPolicy("both", api.ModeAudit)
	both.Spec.Network = netSpec(api.ActionDeny).Network
	c, probe, execBackend, _, network, _, client := sectionFenceSetup(t, both)
	probe.requireOff, probe.inherited = true, true
	c.options.ExecHoldGrace = time.Minute
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	noExec := both.DeepCopy()
	noExec.Spec.Exec = nil
	updatePolicy(t, client, noExec)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	strict := both.DeepCopy()
	strict.Spec.Mode = api.ModeEnforce
	updatePolicy(t, client, strict)
	probe.withdrawnError = errors.New("fence busy")
	if err := c.Refresh(t.Context(), readBindings(b)); err == nil || execBackend.withdrawals != 1 {
		t.Fatalf("mode change: %v (exec withdrawals %d)", err, execBackend.withdrawals)
	}
	if len(probe.removed) != 0 || !c.execHolds[key].fencePending {
		t.Fatalf("fence step not left pending: removed %v, hold %+v", probe.removed, c.execHolds[key])
	}
	probe.withdrawnError = nil
	err := c.Refresh(t.Context(), readBindings(b))
	var refused *BindingRefusedError
	if !errors.As(err, &refused) || refused.Reason != ExecHoldModeChange {
		t.Fatalf("retry refresh: %v", err)
	}
	if !slices.Equal(probe.removed, []string{b.ContainerID}) || c.execHolds[key].fencePending {
		t.Fatalf("fence step not retried: removed %v, hold %+v", probe.removed, c.execHolds[key])
	}
	if execBackend.withdrawals != 1 || network.withdrawals != 0 || len(network.plans[key].Policies) != 1 {
		t.Fatalf("retry withdrew more than the fence step: exec %d, network %d %+v", execBackend.withdrawals, network.withdrawals, network.plans[key])
	}
}
