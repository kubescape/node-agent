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
)

// igRoutes is a fakeBackend with IG's route rules: a withdrawal is terminal
// for the binding (a later Replace is refused), and a live route keeps the
// exec class of its first publication (a Replace in the other class is
// refused).
type igRoutes struct {
	*fakeBackend
	withdrawn map[string]bool
	class     map[string]string
	// published records each committed plan's exec class, in order.
	published []string
}

func newIGRoutes() *igRoutes {
	return &igRoutes{fakeBackend: &fakeBackend{plans: map[string]Plan{}}, withdrawn: map[string]bool{}, class: map[string]string{}}
}

func (r *igRoutes) Replace(ctx context.Context, b Binding, plan Plan) (ReplaceResult, error) {
	key := bindingKey(b)
	if r.withdrawn[key] {
		return ReplaceResult{}, errRouteWithdrawn
	}
	class := probeExecClass(Plan{Policies: execPolicies(plan)})
	if live, ok := r.class[key]; ok && live != class {
		return ReplaceResult{}, errRouteClassChange
	}
	result, err := r.fakeBackend.Replace(ctx, b, plan)
	if result.Committed {
		r.class[key] = class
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
	if len(exec) != 1 || exec[0].Identity.Kind != execHoldKind || exec[0].Exec.Default != api.ActionAllow || len(exec[0].Exec.Rules) != 0 {
		t.Fatalf("exec part is not one allow-all held policy: %+v", exec)
	}
	return exec[0]
}

// Deleting and re-creating a policy within the hold keeps the running
// container's exec route: the route is never withdrawn, it runs the
// allow-all revision in the same class meanwhile, and the re-created policy
// is an in-place edit that is Ready. Without the hold (grace 0) the same
// sequence withdraws the route, and the re-created policy is refused.
func TestExecHoldKeepsRouteAcrossPolicyRecreate(t *testing.T) {
	for _, mode := range []api.PolicyMode{api.ModeEnforce, api.ModeAudit} {
		t.Run(string(mode), func(t *testing.T) {
			c, routes, writer, client, _ := holdSetup(t, time.Minute, execPolicy("exec", mode))
			b := binding()
			key := bindingKey(b)
			if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
				t.Fatal(err)
			}
			class := routes.class[key]
			deletePolicy(t, client, "exec")
			if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
				t.Fatal(err)
			}
			if routes.withdrawals != 0 || routes.withdrawn[key] {
				t.Fatalf("route withdrawn on policy deletion: %d", routes.withdrawals)
			}
			held := heldPlanOf(t, routes.plans[key])
			if got := probeExecClass(Plan{Policies: []CompiledPolicy{held}}); got != class {
				t.Fatalf("held class %s, was %s", got, class)
			}
			createPolicy(t, client, execPolicy("exec", mode), "exec-2")
			if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
				t.Fatalf("re-created policy not applied in place: %v", err)
			}
			if routes.withdrawals != 0 {
				t.Fatalf("route withdrawn: %d", routes.withdrawals)
			}
			if got := routes.plans[key].Policies; len(got) != 1 || got[0].Identity.UID != "exec-2" {
				t.Fatalf("route does not run the re-created policy: %+v", got)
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
		if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
			t.Fatal(err)
		}
		deletePolicy(t, client, "exec")
		if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
			t.Fatal(err)
		}
		if routes.withdrawals != 1 {
			t.Fatalf("withdrawals %d, want 1", routes.withdrawals)
		}
		createPolicy(t, client, execPolicy("exec", api.ModeEnforce), "exec-2")
		if err := c.Refresh(t.Context(), readBindings(b)); !errors.Is(err, errRouteWithdrawn) {
			t.Fatalf("re-created policy on a withdrawn route: %v", err)
		}
		if r := writer.reports["exec-2"]; r == nil || r.Status.Conditions[0].Status == metav1.ConditionTrue {
			t.Fatalf("re-created policy Ready on a withdrawn route: %+v", r)
		}
	})
}

// Removing the exec section (the policy stays, with its network section)
// holds the exec route; the policy's status shows the held pod; re-adding the
// section within the hold is an in-place edit.
func TestExecHoldExecSectionRemovedAndReAdded(t *testing.T) {
	p := execPolicy("exec", api.ModeEnforce)
	p.Spec.Network = netSpec(api.ActionDeny).Network
	c, routes, writer, client, clock := holdSetup(t, time.Minute, p)
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	noExec := p.DeepCopy()
	noExec.Spec.Exec = nil
	updatePolicy(t, client, noExec)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	if routes.withdrawals != 0 {
		t.Fatalf("route withdrawn: %d", routes.withdrawals)
	}
	heldPlanOf(t, routes.plans[key])
	var cond *metav1.Condition
	for i, got := range writer.reports["exec"].Status.Conditions {
		if got.Type == "ExecBindingHeld" {
			cond = &writer.reports["exec"].Status.Conditions[i]
		}
	}
	until := clock.now.Add(time.Minute).Format(time.RFC3339)
	if cond == nil || cond.Reason != "ExecPolicyRemoved" || !strings.Contains(cond.Message, "ns/pod container app (Strict, until "+until+")") {
		t.Fatalf("held pod not reported: %+v", writer.reports["exec"].Status.Conditions)
	}
	updatePolicy(t, client, p)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatalf("re-added section not applied in place: %v", err)
	}
	if routes.withdrawals != 0 || len(execPolicies(routes.plans[key])) != 1 || execPolicies(routes.plans[key])[0].Identity.UID != "exec" {
		t.Fatalf("route %+v, withdrawals %d", routes.plans[key], routes.withdrawals)
	}
	for _, got := range writer.reports["exec"].Status.Conditions {
		if got.Type == "ExecBindingHeld" {
			t.Fatalf("hold still reported after the section came back: %+v", got)
		}
	}
}

// After the grace period the held route is withdrawn as without the hold,
// and a policy re-created later is refused (V1).
func TestExecHoldExpires(t *testing.T) {
	c, routes, _, client, clock := holdSetup(t, time.Minute, execPolicy("exec", api.ModeEnforce))
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	deletePolicy(t, client, "exec")
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	clock.now = clock.now.Add(59 * time.Second)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	if routes.withdrawals != 0 {
		t.Fatal("withdrawn within the hold")
	}
	clock.now = clock.now.Add(time.Second)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	if routes.withdrawals != 1 || !routes.withdrawn[key] {
		t.Fatalf("expired hold not withdrawn: %d", routes.withdrawals)
	}
	// Never held again for the binding's lifetime.
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	createPolicy(t, client, execPolicy("exec", api.ModeEnforce), "exec-2")
	if err := c.Refresh(t.Context(), readBindings(b)); !errors.Is(err, errRouteWithdrawn) {
		t.Fatalf("re-created policy after the hold: %v", err)
	}
	// The container ends: its hold record goes with it.
	if err := c.Refresh(t.Context(), readBindings()); err != nil {
		t.Fatal(err)
	}
	if len(c.execHolds) != 0 {
		t.Fatalf("hold records of a gone binding: %+v", c.execHolds)
	}
}

// A policy re-created in the other class over a held binding is never
// classified or published in the new class on the live route: the fence
// census keeps the held class, BeforeReplace is not called, the held route is
// withdrawn (fence sealed, then Off), and the policy reports
// ExecHoldModeChange. The next reconcile is V1: the route is withdrawn, so IG
// refuses the new policy.
func TestExecHoldModeChangeWithdraws(t *testing.T) {
	for _, tc := range []struct{ from, to api.PolicyMode }{{api.ModeAudit, api.ModeEnforce}, {api.ModeEnforce, api.ModeAudit}} {
		t.Run(string(tc.from)+" to "+string(tc.to), func(t *testing.T) {
			c, routes, writer, client, _ := holdSetup(t, time.Minute, execPolicy("exec", tc.from))
			probe := &reconcileFenceProbe{backend: routes.fakeBackend, inherited: true}
			c.options.ExecFence = probe
			b := binding()
			key := bindingKey(b)
			if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
				t.Fatal(err)
			}
			heldClass := routes.class[key]
			deletePolicy(t, client, "exec")
			if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
				t.Fatal(err)
			}
			heldPlanOf(t, routes.plans[key])
			createPolicy(t, client, execPolicy("exec", tc.to), "exec-2")
			probe.beforeReplaced, probe.removed = nil, nil
			err := c.Refresh(t.Context(), readBindings(b))
			var refused *BindingRefusedError
			if !errors.As(err, &refused) || refused.Reason != ExecHoldModeChange {
				t.Fatalf("mode change not refused: %v", err)
			}
			for _, candidate := range probe.prepared {
				if bindingKey(candidate.Binding) == key && probeExecClass(candidate.Plan) != heldClass {
					t.Fatalf("census classified the new class %s over the held %s route", probeExecClass(candidate.Plan), heldClass)
				}
			}
			if len(probe.beforeReplaced) != 0 {
				t.Fatalf("published over the held route: %v", probe.beforeReplaced)
			}
			if !routes.withdrawn[key] || !slices.Equal(probe.removed, []string{b.ContainerID}) {
				t.Fatalf("held route not withdrawn (withdrawn %v, fence Off %v)", routes.withdrawn[key], probe.removed)
			}
			if !slices.Equal(routes.published, []string{heldClass, heldClass}) {
				t.Fatalf("published classes %v", routes.published)
			}
			if got := writer.reports["exec-2"].Status.Conditions[0]; got.Status == metav1.ConditionTrue || got.Reason != ExecHoldModeChange {
				t.Fatalf("Ready %+v", got)
			}
			// V1 from here: the route is gone for the cgroup's lifetime.
			if err := c.Refresh(t.Context(), readBindings(b)); !errors.Is(err, errRouteWithdrawn) {
				t.Fatalf("after the mode change: %v", err)
			}
			if !slices.Equal(routes.published, []string{heldClass, heldClass}) {
				t.Fatalf("published classes %v", routes.published)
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
	if len(execBackend.plans[key].Policies) != 1 || held.Network != nil {
		t.Fatalf("exec backend plan %+v", execBackend.plans[key])
	}
	if len(network.plans[key].Policies) != 1 {
		t.Fatalf("network section %+v", network.plans[key])
	}
	var candidate *ExecFenceCandidate
	for i := range probe.prepared {
		if bindingKey(probe.prepared[i].Binding) == key {
			candidate = &probe.prepared[i]
		}
	}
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
