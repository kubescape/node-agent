// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

import (
	"context"
	"errors"
	"k8s.io/apimachinery/pkg/types"
	"slices"
	"strings"
	"testing"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/dynamic/fake"
)

// sectionFenceSetup is setup with a real SectionBackend: setup's fake is the
// exec backend, next to fake privilege and network backends.
func sectionFenceSetup(t *testing.T, objects ...runtime.Object) (*Controller, *reconcileFenceProbe, *fakeBackend, *fakeBackend, *fakeBackend, *fakeWriter, *fake.FakeDynamicClient) {
	t.Helper()
	c, exec, writer, client := setup(t, objects...)
	privilege, network := &fakeBackend{plans: map[string]Plan{}}, &fakeBackend{plans: map[string]Plan{}}
	sections, err := NewSectionBackend(exec, privilege, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.backend = sections.WithNetwork(network, nil)
	probe := &reconcileFenceProbe{backend: exec}
	c.options.ExecFence = probe
	return c, probe, exec, privilege, network, writer, client
}

// probeExecClass is the compiled execution class rule of the shared engine
// (the maximum of the policy and rule modes), on the plan the fence was given.
func probeExecClass(plan Plan) string {
	class := "audit"
	for _, p := range plan.Policies {
		if p.Mode == api.ModeEnforce {
			class = "strict"
		}
		for _, r := range p.Exec.Rules {
			if r.Mode == api.RuleEnforce {
				class = "strict"
			}
		}
	}
	return class
}

func execPolicy(name string, mode api.PolicyMode) *api.SandboxPolicy {
	p := policy(name, "ns")
	p.Spec.Mode = mode
	return p
}

func networkOnlyPolicy(name string) *api.SandboxPolicy {
	p := policy(name, "ns")
	p.Spec.Exec = nil
	p.Spec.Network = netSpec(api.ActionDeny).Network
	return p
}

// The fence classifies and hands over the exact exec plan that the
// SectionBackend gives its exec backend, never the whole binding plan.
func TestExecFenceKeysOnSectionExecPlan(t *testing.T) {
	privilegeOnly := policy("privilege", "ns")
	privilegeOnly.Spec.Exec = nil
	privilegeOnly.Spec.Privilege = privilegeSection(api.ActionDeny)
	both := execPolicy("both", api.ModeEnforce)
	both.Spec.Network = netSpec(api.ActionDeny).Network
	for _, tc := range []struct {
		name      string
		objects   []runtime.Object
		class     string
		privilege bool
		network   bool
	}{
		{"exec and privilege", []runtime.Object{execPolicy("exec", api.ModeEnforce), privilegeOnly}, "strict", true, false},
		{"audit exec and enforced network", []runtime.Object{execPolicy("exec", api.ModeAudit), networkOnlyPolicy("network")}, "audit", false, true},
		{"one object with exec and network", []runtime.Object{both}, "strict", false, true},
		{"strict exec and network", []runtime.Object{execPolicy("exec", api.ModeEnforce), networkOnlyPolicy("network")}, "strict", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, probe, exec, privilege, network, writer, _ := sectionFenceSetup(t, tc.objects...)
			b := binding()
			if err := c.Refresh(t.Context(), func(context.Context, func(Binding) bool) ([]Binding, error) {
				return []Binding{b}, nil
			}); err != nil {
				t.Fatal(err)
			}
			if len(probe.prepared) != 1 {
				t.Fatalf("census %+v", probe.prepared)
			}
			candidate := probe.prepared[0]
			published := exec.plans[bindingKey(b)]
			if !candidate.Known || candidate.NoExec || candidate.Plan.Revision == "" || candidate.Plan.Revision != published.Revision {
				t.Fatalf("census revision %q, exec backend revision %q (%+v)", candidate.Plan.Revision, published.Revision, candidate)
			}
			for _, p := range candidate.Plan.Policies {
				if p.Exec.Default == "" || p.Network != nil || p.Privilege != nil || p.File != nil {
					t.Fatalf("the fence classifies a non-exec section: %+v", p)
				}
			}
			if got := probeExecClass(candidate.Plan); got != tc.class {
				t.Fatalf("exec class %s, want %s", got, tc.class)
			}
			if !slices.Equal(probe.moved, []string{b.ContainerID}) {
				t.Fatalf("not handed over: moved %v", probe.moved)
			}
			if got := len(privilege.plans[bindingKey(b)].Policies) > 0; got != tc.privilege {
				t.Fatalf("privilege section bound %v, want %v", got, tc.privilege)
			}
			if got := len(network.plans[bindingKey(b)].Policies) > 0; got != tc.network {
				t.Fatalf("network section bound %v, want %v", got, tc.network)
			}
			for uid, r := range writer.reports {
				if r.Status.Conditions[0].Status != metav1.ConditionTrue {
					t.Fatalf("%s not Ready: %+v", uid, r.Status.Conditions[0])
				}
			}
		})
	}
}

// A census that is not committed holds only exec: the network section still
// reconciles (binds and withdraws), exec publishes nothing, no exec policy is
// reported Ready, and a later committed census publishes and hands over exec.
func TestExecFenceCensusRefusalHoldsOnlyExec(t *testing.T) {
	exec := execPolicy("exec", api.ModeEnforce)
	exec.Spec.Containers = []string{"app"}
	idle := execPolicy("idle", api.ModeEnforce)
	idle.Spec.Containers = []string{"none"} // selects no container
	c, probe, execBackend, _, network, writer, client := sectionFenceSetup(t, exec, idle, networkOnlyPolicy("network"))
	probe.prepareError = errors.New("fence refused")
	app, web := binding(), binding()
	web.ContainerID, web.ContainerName, web.CgroupID = "web-id", "web", 14
	read := func(context.Context, func(Binding) bool) ([]Binding, error) { return []Binding{app, web}, nil }
	if err := c.Refresh(t.Context(), read); !errors.Is(err, probe.prepareError) {
		t.Fatalf("census refusal not reported: %v", err)
	}
	if execBackend.replacements != 0 || len(execBackend.plans) != 0 || len(probe.moved) != 0 {
		t.Fatalf("exec published without a census: %d %v moved %v", execBackend.replacements, execBackend.plans, probe.moved)
	}
	for _, b := range []Binding{app, web} {
		if p := network.plans[bindingKey(b)]; len(p.Policies) != 1 || p.Policies[0].Identity.UID != "network" {
			t.Fatalf("network section of %s not reconciled: %+v", b.ContainerID, p)
		}
	}
	for _, name := range []string{"exec", "idle"} {
		if ready := writer.reports[name].Status.Conditions[0]; ready.Status == metav1.ConditionTrue {
			t.Fatalf("exec policy %s reported Ready without a census: %+v", name, ready)
		}
	}
	if !c.PlansComplete() {
		t.Fatal("a census refusal must not hold the other sections' settle back")
	}

	probe.prepareError = nil
	if err := c.Refresh(t.Context(), read); err != nil {
		t.Fatal(err)
	}
	if len(execBackend.plans[bindingKey(app)].Policies) != 1 || !slices.Equal(probe.moved, []string{app.ContainerID}) {
		t.Fatalf("committed census did not publish and hand over exec: %+v moved %v", execBackend.plans, probe.moved)
	}
	if got := writer.reports["exec"].Status.Conditions[0]; got.Status != metav1.ConditionTrue {
		t.Fatalf("exec not Ready after a committed census: %+v", got)
	}

	// Refused again, the network policy is deleted: its section withdraws
	// from the network-only container; exec keeps its last-good plan.
	probe.prepareError = errors.New("fence refused")
	if err := client.Resource(PolicyGVR).Namespace("ns").Delete(t.Context(), "network", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := c.Refresh(t.Context(), read); !errors.Is(err, probe.prepareError) {
		t.Fatalf("census refusal not reported: %v", err)
	}
	if _, bound := network.plans[bindingKey(web)]; bound {
		t.Fatalf("network section not withdrawn without a census: %+v", network.plans)
	}
	if len(execBackend.plans[bindingKey(app)].Policies) != 1 || execBackend.withdrawals != 0 {
		t.Fatalf("exec changed without a census: %+v withdrawals %d", execBackend.plans, execBackend.withdrawals)
	}
	if got := writer.reports["exec"].Status.Conditions[0]; got.Status == metav1.ConditionTrue {
		t.Fatalf("exec reported Ready without a census: %+v", got)
	}
}

// Deactivate needs an Off census and no remaining native route: an
// unconfirmed route keeps the pod's exec scope.
func TestExecFenceDeactivateWaitsForRemainingRoute(t *testing.T) {
	p := policy("empty", "ns")
	p.Spec.Exec = nil
	c, backend, _, _ := setup(t, p)
	probe := &reconcileFenceProbe{backend: backend}
	c.options.ExecFence = probe
	read := func(context.Context, func(Binding) bool) ([]Binding, error) { return []Binding{binding()}, nil }
	probe.prepareError = errors.New("census not committed")
	if err := c.Refresh(t.Context(), read); !errors.Is(err, probe.prepareError) {
		t.Fatalf("census refusal not reported: %v", err)
	}
	if len(probe.deactivated) != 0 {
		t.Fatalf("deactivated without a committed census: %v", probe.deactivated)
	}
	probe.prepareError = nil
	backend.protectionUnconfirmed = true
	if err := c.Refresh(t.Context(), read); err == nil {
		t.Fatal("unconfirmed protection not reported")
	}
	if len(probe.deactivated) != 0 {
		t.Fatalf("deactivated with an unconfirmed native route: %v", probe.deactivated)
	}
	backend.protectionUnconfirmed = false
	if err := c.Refresh(t.Context(), read); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(probe.deactivated, []string{binding().ContainerID}) {
		t.Fatalf("confirmed Off census not deactivated: %v", probe.deactivated)
	}
}

// A refused publication whose last-good route no longer attests refences it.
func TestExecFenceFailedAttestationRefences(t *testing.T) {
	c, backend, writer, _ := setup(t, policy("selected", "ns"))
	probe := &reconcileFenceProbe{backend: backend}
	c.options.ExecFence = probe
	read := func(context.Context, func(Binding) bool) ([]Binding, error) { return []Binding{binding()}, nil }
	if err := c.Refresh(t.Context(), read); err != nil {
		t.Fatal(err)
	}
	if len(probe.refenced) != 0 {
		t.Fatalf("healthy route refenced: %v", probe.refenced)
	}
	probe.replaceError = errors.New("retained class differs")
	backend.fail = true // the last-good route no longer attests
	if err := c.Refresh(t.Context(), read); !errors.Is(err, probe.replaceError) {
		t.Fatalf("refusal not reported: %v", err)
	}
	if !slices.Equal(probe.refenced, []string{binding().ContainerID}) {
		t.Fatalf("failed attestation did not refence: %v", probe.refenced)
	}
	if got := writer.reports["selected"].Status.Conditions[0]; got.Status == metav1.ConditionTrue {
		t.Fatalf("unattested route reported Ready: %+v", got)
	}
}

type containerResolver struct{ fail string }

func (r containerResolver) ResolveExecs(_ context.Context, _, _, container string) ([]api.ExecRule, error) {
	if container == r.fail {
		return nil, errors.New("profile unavailable")
	}
	return nil, nil
}

// A compile failure on one binding is counted as a failed binding of the
// policy, next to the binding where it applied.
func TestExecFenceCountsCompileFailurePerBinding(t *testing.T) {
	p := policy("sourced", "ns")
	p.Spec.Sources = []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}
	c, backend, writer, _ := setup(t, p)
	c.resolver = containerResolver{fail: "web"}
	c.options.ExecFence = &reconcileFenceProbe{backend: backend}
	app, web := binding(), binding()
	web.ContainerID, web.ContainerName, web.CgroupID = "web-id", "web", 14
	if err := c.Refresh(t.Context(), func(context.Context, func(Binding) bool) ([]Binding, error) {
		return []Binding{app, web}, nil
	}); err == nil {
		t.Fatal("compile failure not reported")
	}
	got := writer.reports["sourced"].Status.Conditions[0]
	if got.Status == metav1.ConditionTrue || !strings.Contains(got.Message, "applied on 1 binding(s), failed on 1") {
		t.Fatalf("compile failure not counted: %+v", got)
	}
}

// An http-only policy that gets an invalid edit while the binding's exec
// policy is deleted keeps its last-good plan, which has no exec: the exec
// route is withdrawn through the fence's withdrawal steps, never directly
// by the exec section (SUB-10631 review).
func TestExecFenceInvalidHTTPOnlyWithdrawsThroughFence(t *testing.T) {
	for _, requireOff := range []bool{false, true} {
		httpOnly := policy("http", "ns")
		httpOnly.Spec.Exec = nil
		httpOnly.Spec.HTTP = &api.HTTPSection{Default: api.HTTPDefault{LLM: "allow", MCP: "allow", Other: "allow"}}
		c, probe, execBackend, _, _, _, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), httpOnly)
		probe.inherited = true
		b := binding()
		if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
			t.Fatal(err)
		}
		if _, routed := execBackend.plans[bindingKey(b)]; !routed {
			t.Fatal("setup: no exec route")
		}
		// As ExecFenceManager: with an invalid policy selected, the census
		// is not Off, so the fence refuses the withdrawal and the route
		// stays (fail-closed) until the policy is valid again.
		probe.requireOff = requireOff
		deletePolicy(t, client, "exec")
		invalid := httpOnly.DeepCopy()
		invalid.Spec.Mode = "bogus"
		updatePolicy(t, client, invalid)
		_ = c.Refresh(t.Context(), readBindings(b))
		if !slices.Contains(probe.withdrawalAsked, b.ContainerID) {
			t.Fatalf("requireOff %v: the fence's withdrawal steps were skipped (asked %v)", requireOff, probe.withdrawalAsked)
		}
		if withdrawn := execBackend.withdrawals != 0; withdrawn == requireOff {
			t.Fatalf("requireOff %v: %d exec withdrawals", requireOff, execBackend.withdrawals)
		}
	}
}

func httpOnlyPolicy(name string) *api.SandboxPolicy {
	p := policy(name, "ns")
	p.Spec.Exec = nil
	p.Spec.HTTP = &api.HTTPSection{Default: api.HTTPDefault{LLM: "allow", MCP: "allow", Other: "allow"}}
	return p
}

// When a binding read fails, withdrawDisabled replaces the retained plan.
// A retained http-only plan drops exec: the route goes through the fence's
// withdrawal steps, as in reconcile (SUB-10631 review).
func TestExecFenceWithdrawDisabledUsesFence(t *testing.T) {
	c, probe, execBackend, _, _, _, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), httpOnlyPolicy("http"))
	probe.inherited = true
	b := binding()
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	deletePolicy(t, client, "exec")
	_ = c.Refresh(t.Context(), func(context.Context, func(Binding) bool) ([]Binding, error) {
		return nil, errors.New("bindings unavailable")
	})
	if execBackend.withdrawals != 1 || !slices.Contains(probe.withdrawalAsked, b.ContainerID) {
		t.Fatalf("%d exec withdrawals, fence asked %v", execBackend.withdrawals, probe.withdrawalAsked)
	}
}

// The fence refusing the exec withdrawal (an invalid policy keeps the census
// from being Off) holds only exec: the other sections still move, as on a
// BeforeReplace refusal (SUB-10631 review).
func TestExecFenceRefusedWithdrawalMovesOtherSections(t *testing.T) {
	net := networkOnlyPolicy("net")
	c, probe, execBackend, _, network, _, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), httpOnlyPolicy("http"), net)
	probe.inherited = true
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	before := network.plans[key].Revision
	probe.requireOff = true
	deletePolicy(t, client, "exec")
	invalid := httpOnlyPolicy("http")
	invalid.Spec.Mode = "bogus"
	updatePolicy(t, client, invalid)
	edited := net.DeepCopy()
	edited.Spec.Network.Default.Listen = api.ActionDeny // a new deny in the network section
	updatePolicy(t, client, edited)
	_ = c.Refresh(t.Context(), readBindings(b))
	if execBackend.withdrawals != 0 {
		t.Fatalf("exec withdrawn although the fence refused: %d", execBackend.withdrawals)
	}
	if after := network.plans[key].Revision; after == "" || after == before {
		t.Fatalf("network section did not move: %q -> %q", before, after)
	}
}

// replaceExec's fence withdrawal (an empty exec plan where a route ran)
// that fails keeps the binding unconfirmed, also once the exec section no
// longer owns the route, and runs again at the next replace until it
// succeeds (SUB-10631 review).
func TestExecFenceFailedGateWithdrawalIsRetried(t *testing.T) {
	c, probe, _, _, _, _, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), httpOnlyPolicy("http"))
	probe.inherited = true
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	deletePolicy(t, client, "exec")
	invalid := httpOnlyPolicy("http")
	invalid.Spec.Mode = "bogus"
	updatePolicy(t, client, invalid)
	probe.withdrawnError = errors.New("fence busy")
	_ = c.Refresh(t.Context(), readBindings(b))
	if old := c.active[key]; !old.protectionUnconfirmed || !old.execWithdrawPending {
		t.Fatalf("failed fence withdrawal not kept: %+v", old)
	}
	asked := len(probe.withdrawalAsked)
	probe.withdrawnError = nil
	_ = c.Refresh(t.Context(), readBindings(b))
	if old := c.active[key]; len(probe.withdrawalAsked) == asked || old.execWithdrawPending || old.protectionUnconfirmed {
		t.Fatalf("fence withdrawal not retried: asked %v, %+v", probe.withdrawalAsked, old)
	}
}

// A pending gate withdrawal (execWithdrawPending) survives every path: a
// replace that commits nothing (another section fails), an attestation
// (withdrawDisabled), and a retry the fence no longer asks for while the
// exec cleanup failed (SUB-10631 review at e696a57f).
func TestExecFenceGateWithdrawalPendingSurvives(t *testing.T) {
	for _, tc := range []string{"replace commits nothing", "attest", "fence already off, cleanup failed"} {
		t.Run(tc, func(t *testing.T) {
			c, probe, execBackend, _, network, _, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), httpOnlyPolicy("http"), networkOnlyPolicy("net"))
			probe.inherited = true
			b := binding()
			key := bindingKey(b)
			if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
				t.Fatal(err)
			}
			deletePolicy(t, client, "exec")
			invalid := httpOnlyPolicy("http")
			invalid.Spec.Mode = "bogus"
			updatePolicy(t, client, invalid)
			switch tc {
			case "fence already off, cleanup failed":
				execBackend.withdrawPostCommit = true
			case "replace commits nothing":
				network.fail = true
				probe.withdrawnError = errors.New("fence busy")
			default:
				probe.withdrawnError = errors.New("fence busy")
			}
			_ = c.Refresh(t.Context(), readBindings(b))
			if !c.active[key].execWithdrawPending {
				t.Fatalf("gate failure not pending: %+v", c.active[key])
			}
			probe.withdrawnError, execBackend.withdrawPostCommit = nil, false
			switch tc {
			case "replace commits nothing":
				// The route is gone from the exec section (OwnsExec false):
				// only the flag brings the gate back.
				network.fail = false
				probe.inherited = false
				withdrawals := execBackend.withdrawals
				_ = c.Refresh(t.Context(), readBindings(b))
				if execBackend.withdrawals == withdrawals {
					t.Fatal("gate not run again after a replace that committed nothing")
				}
				return
			case "attest":
				_ = c.Refresh(t.Context(), func(context.Context, func(Binding) bool) ([]Binding, error) {
					return nil, errors.New("bindings unavailable")
				})
			case "fence already off, cleanup failed":
				probe.inherited = false // the child is Off: PrepareWithdrawal needs nothing
				withdrawals := execBackend.withdrawals
				_ = c.Refresh(t.Context(), readBindings(b))
				if execBackend.withdrawals == withdrawals {
					t.Fatal("exec cleanup not retried")
				}
				if old := c.active[key]; old.execWithdrawPending || old.protectionUnconfirmed {
					t.Fatalf("clean retry still pending: %+v", old)
				}
				return
			}
			if old := c.active[key]; !old.execWithdrawPending || !old.protectionUnconfirmed {
				t.Fatalf("pending gate withdrawal lost: %+v", old)
			}
		})
	}
}

// A pending gate withdrawal (execWithdrawPending) is not dropped when the
// binding is then withdrawn by a path other than replace: the tombstone
// carries it as a pending fence step (fenceWithdrawPending), and Withdrawn
// is retried until it succeeds (SUB-10631 review at 994b17a5).
func TestExecFenceGateWithdrawalPendingSurvivesWithdraw(t *testing.T) {
	for _, tc := range []string{"binding gone", "pod census held", "census failed", "census failed, then gone"} {
		t.Run(tc, func(t *testing.T) {
			c, probe, _, _, _, _, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), httpOnlyPolicy("http"), networkOnlyPolicy("net"))
			probe.inherited = true
			b := binding()
			key := bindingKey(b)
			if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
				t.Fatal(err)
			}
			deletePolicy(t, client, "exec")
			invalid := httpOnlyPolicy("http")
			invalid.Spec.Mode = "bogus"
			updatePolicy(t, client, invalid)
			probe.withdrawnError = errors.New("fence busy")
			_ = c.Refresh(t.Context(), readBindings(b))
			if !c.active[key].execWithdrawPending {
				t.Fatalf("gate failure not pending: %+v", c.active[key])
			}
			read := readBindings(b)
			switch tc {
			case "binding gone":
				read = readBindings()
			case "pod census held": // route gone: native-only, withdrawn without the hold
				deletePolicy(t, client, "http")
				deletePolicy(t, client, "net")
				probe.held = map[types.UID]error{b.PodUID: errors.New("census held")}
			case "census failed", "census failed, then gone": // withdrawHoldingExec
				deletePolicy(t, client, "http")
				deletePolicy(t, client, "net")
				probe.prepareError = errors.New("census failed")
			}
			_ = c.Refresh(t.Context(), read)
			if tc == "binding gone" {
				// A container gone from the census has no fence row to set
				// Off (ExecFenceManager.withdrawal refuses it): no fence
				// step, and no tombstone that could never clear.
				if _, pending := c.withdrawals[key]; pending {
					t.Fatalf("tombstone kept for a container gone from the census: %+v", c.withdrawals)
				}
				return
			}
			if _, pending := c.withdrawals[key]; !pending || !c.withdrawals[key].fenceWithdrawPending {
				t.Fatalf("pending fence step dropped: active %+v, tombstones %+v", c.active[key], c.withdrawals)
			}
			if tc == "census failed, then gone" {
				// The container exits before the hold clears: no fence row
				// is left (ExecFenceManager.withdrawal would refuse every
				// retry, as withdrawnError does here), so the tombstone
				// drops its fence step and clears.
				probe.prepareError = nil
				_ = c.Refresh(t.Context(), readBindings())
				if _, pending := c.withdrawals[key]; pending {
					t.Fatalf("tombstone of a gone container kept: %+v", c.withdrawals)
				}
				return
			}
			probe.withdrawnError, probe.held, probe.prepareError = nil, nil, nil
			_ = c.Refresh(t.Context(), read)
			if _, pending := c.withdrawals[key]; pending || !slices.Contains(probe.removed, b.ContainerID) {
				t.Fatalf("fence Off not retried: tombstones %+v, fence Off %v", c.withdrawals, probe.removed)
			}
		})
	}
}

// The gate's exec withdrawal committed with a cleanup error, the remaining
// policies are then removed while the census fails (withdrawHoldingExec:
// exec is not called, so the pending cleanup keeps the binding), and the
// container exits: the exit drops the fence Off step, but the tombstone
// still retries the native exec cleanup until it is clean (SUB-10631 owner
// comment at 263f7ecf).
func TestExecFenceGateCleanupErrorSurvivesHeldWithdrawAndExit(t *testing.T) {
	for _, tc := range []string{"unconfirmed", "cleanup error"} {
		t.Run(tc, func(t *testing.T) {
			c, probe, execBackend, _, _, _, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), httpOnlyPolicy("http"), networkOnlyPolicy("net"))
			probe.inherited = true
			b := binding()
			key := bindingKey(b)
			if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
				t.Fatal(err)
			}
			deletePolicy(t, client, "exec")
			fail := func(on bool) {
				if tc == "unconfirmed" {
					execBackend.withdrawUnconfirmed = on
				} else {
					execBackend.withdrawPostCommit = on
				}
			}
			fail(true)
			_ = c.Refresh(t.Context(), readBindings(b))
			if !c.active[key].execWithdrawPending {
				t.Fatalf("gate cleanup error not pending: %+v", c.active[key])
			}
			deletePolicy(t, client, "http")
			deletePolicy(t, client, "net")
			probe.prepareError = errors.New("census failed")
			_ = c.Refresh(t.Context(), readBindings(b))
			// The section backend keeps the gate's cleanup pending
			// (execCleanup, SUB-10632), so the held withdrawal (exec not
			// called) commits nothing: the binding stays, unconfirmed.
			if _, pending := c.withdrawals[key]; pending || !c.active[key].protectionUnconfirmed {
				t.Fatalf("held withdrawal with a pending exec cleanup: active %+v, tombstones %+v", c.active[key], c.withdrawals)
			}
			probe.prepareError = nil
			// Exactly one exec withdrawal per refresh: the tombstone's
			// backend Withdraw runs exec, so RetryExecCleanups skips the
			// key (no second retry owner).
			withdrawals := execBackend.withdrawals
			_ = c.Refresh(t.Context(), readBindings())
			old, pending := c.withdrawals[key]
			if !pending || execBackend.withdrawals != withdrawals+1 {
				t.Fatalf("exec cleanup dropped with the container: %d -> %d exec withdrawals, tombstones %+v", withdrawals, execBackend.withdrawals, c.withdrawals)
			}
			if old.fenceWithdrawPending {
				t.Fatalf("fence Off step kept for a gone container: %+v", old)
			}
			fail(false)
			withdrawals = execBackend.withdrawals
			_ = c.Refresh(t.Context(), readBindings())
			if _, pending := c.withdrawals[key]; pending || execBackend.withdrawals != withdrawals+1 {
				t.Fatalf("exec cleanup not retried to clean: %d -> %d exec withdrawals, tombstones %+v", withdrawals, execBackend.withdrawals, c.withdrawals)
			}
		})
	}
}

// An http-only binding (noExec) whose exec withdrawal commits with a cleanup
// error keeps the withdrawal pending: the next reconcile retries it, also
// when the fence needs no step any more, and the binding is confirmed only
// after a clean withdrawal (SUB-10631 review at 77b9a5db).
func TestExecFenceNoExecCleanupErrorIsRetried(t *testing.T) {
	c, probe, execBackend, _, _, _, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), httpOnlyPolicy("http"))
	probe.inherited = true
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	deletePolicy(t, client, "exec")
	execBackend.withdrawPostCommit = true
	_ = c.Refresh(t.Context(), readBindings(b))
	if old := c.active[key]; !old.execWithdrawPending || !old.protectionUnconfirmed {
		t.Fatalf("exec cleanup error not pending: %+v", old)
	}
	execBackend.withdrawPostCommit = false
	probe.inherited = false // the child is Off: PrepareWithdrawal needs nothing
	withdrawals := execBackend.withdrawals
	_ = c.Refresh(t.Context(), readBindings(b))
	if old := c.active[key]; execBackend.withdrawals == withdrawals || old.execWithdrawPending || old.protectionUnconfirmed {
		t.Fatalf("exec cleanup not retried: %d -> %d withdrawals, %+v", withdrawals, execBackend.withdrawals, old)
	}
}

// A pending gate withdrawal stays pending while an exec plan that came back
// is held and commits nothing: a later attestation does not confirm the
// binding (CodeRabbit, controller.go gate).
func TestExecFenceGateWithdrawalPendingSurvivesHeldExecPlan(t *testing.T) {
	c, probe, _, _, _, _, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), httpOnlyPolicy("http"), networkOnlyPolicy("net"))
	probe.inherited = true
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	deletePolicy(t, client, "exec")
	invalid := httpOnlyPolicy("http")
	invalid.Spec.Mode = "bogus"
	updatePolicy(t, client, invalid)
	probe.withdrawnError = errors.New("fence busy")
	_ = c.Refresh(t.Context(), readBindings(b))
	if !c.active[key].execWithdrawPending {
		t.Fatalf("gate failure not pending: %+v", c.active[key])
	}
	createPolicy(t, client, execPolicy("exec", api.ModeEnforce), "exec-2")
	probe.prepareError = errors.New("census failed")
	_ = c.Refresh(t.Context(), readBindings(b))
	_ = c.Refresh(t.Context(), func(context.Context, func(Binding) bool) ([]Binding, error) {
		return nil, errors.New("bindings unavailable")
	})
	if old, ok := c.active[key]; ok && !old.protectionUnconfirmed {
		t.Fatalf("binding confirmed with its exec withdrawal pending and the exec plan held: %+v", old)
	}
}

// A tombstone with a pending fence Off step on a container that is still
// live and that a replacement exec policy selects: the census classifies the
// container for the replacement, so the Off step is superseded and dropped.
// The tombstone clears, the replacement publishes, and the tombstone never
// withdraws the replacement's plan. Both orders: the replacement arrives
// after the census recovers, or while it is still held (SUB-10631 owner
// comment and review at 73165b90).
func TestExecFencePendingOffStepSupersededByReplacement(t *testing.T) {
	for _, tc := range []string{"census recovered first", "replacement while held"} {
		t.Run(tc, func(t *testing.T) {
			c, probe, execBackend, _, _, _, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), httpOnlyPolicy("http"), networkOnlyPolicy("net"))
			probe.inherited = true
			b := binding()
			key := bindingKey(b)
			if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
				t.Fatal(err)
			}
			deletePolicy(t, client, "exec")
			invalid := httpOnlyPolicy("http")
			invalid.Spec.Mode = "bogus"
			updatePolicy(t, client, invalid)
			probe.withdrawnError = errors.New("fence busy")
			_ = c.Refresh(t.Context(), readBindings(b))
			deletePolicy(t, client, "http")
			deletePolicy(t, client, "net")
			probe.prepareError = errors.New("census failed")
			_ = c.Refresh(t.Context(), readBindings(b))
			if !c.withdrawals[key].fenceWithdrawPending {
				t.Fatalf("no pending fence step: %+v", c.withdrawals)
			}
			// From here the probe refuses a withdrawal step of a binding the
			// census does not classify Off, as ExecFenceManager.withdrawal.
			probe.withdrawnError, probe.requireOff = nil, true
			if tc == "census recovered first" {
				probe.prepareError = nil
			}
			createPolicy(t, client, execPolicy("exec", api.ModeEnforce), "exec-2")
			_ = c.Refresh(t.Context(), readBindings(b))
			probe.prepareError = nil
			withdrawals := execBackend.withdrawals
			for i := 0; i < 3; i++ {
				if err := c.Refresh(t.Context(), readBindings(b)); err != nil && i > 0 {
					t.Fatalf("refresh %d: %v", i, err)
				}
			}
			if _, pending := c.withdrawals[key]; pending {
				t.Fatalf("tombstone kept: %+v", c.withdrawals)
			}
			if got := execBackend.plans[key]; got.Revision == "" || got.Revision != c.execPlan(c.active[key].plan).Revision {
				t.Fatalf("replacement not published: exec runs %+v, active %+v", got, c.active[key])
			}
			if execBackend.withdrawals != withdrawals || c.active[key].protectionUnconfirmed {
				t.Fatalf("replacement withdrawn again or unconfirmed: %d -> %d exec withdrawals, %+v", withdrawals, execBackend.withdrawals, c.active[key])
			}
			if len(c.supersededOff) != 0 {
				t.Fatalf("skipped Off step kept after the replacement committed: %v", c.supersededOff)
			}
		})
	}
}

// A tombstone whose backend withdrawal committed unconfirmed (no error) is
// not fenceOnly: its retry withdraws the backend again, and the fence child
// is set Off only after a confirmed withdrawal (SUB-10631 review at
// c4ad83f8).
func TestExecFenceUnconfirmedWithdrawalIsNotFenceOnly(t *testing.T) {
	c, backend, _, client := setup(t, execPolicy("exec", api.ModeEnforce))
	probe := &reconcileFenceProbe{backend: backend, inherited: true}
	c.options.ExecFence = probe
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	deletePolicy(t, client, "exec")
	backend.withdrawUnconfirmedNoError = true
	_ = c.Refresh(t.Context(), readBindings(b))
	old, pending := c.withdrawals[key]
	if !pending || old.fenceOnly || slices.Contains(probe.removed, b.ContainerID) {
		t.Fatalf("unconfirmed withdrawal: tombstone %+v (kept %v), fence Off %v", old, pending, probe.removed)
	}
	withdrawals := backend.withdrawals
	_ = c.Refresh(t.Context(), readBindings(b))
	if backend.withdrawals == withdrawals || slices.Contains(probe.removed, b.ContainerID) {
		t.Fatalf("retry skipped the backend or set the child Off unconfirmed: %d -> %d withdrawals, fence Off %v", withdrawals, backend.withdrawals, probe.removed)
	}
	backend.withdrawUnconfirmedNoError = false
	_ = c.Refresh(t.Context(), readBindings(b))
	if _, pending := c.withdrawals[key]; pending || !slices.Contains(probe.removed, b.ContainerID) {
		t.Fatalf("confirmed retry did not finish: tombstones %+v, fence Off %v", c.withdrawals, probe.removed)
	}
}

// A pending fence Off step is not superseded by a candidate that only has
// an error (a profile read error for one reconcile): the census classifies
// the container for no replacement exec plan, so the step stays (SUB-10631
// review at c4ad83f8).
func TestExecFencePendingOffStepSurvivesCandidateError(t *testing.T) {
	c, probe, _, _, _, _, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), httpOnlyPolicy("http"), networkOnlyPolicy("net"))
	probe.inherited = true
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	deletePolicy(t, client, "exec")
	invalid := httpOnlyPolicy("http")
	invalid.Spec.Mode = "bogus"
	updatePolicy(t, client, invalid)
	probe.withdrawnError = errors.New("fence busy")
	_ = c.Refresh(t.Context(), readBindings(b))
	deletePolicy(t, client, "http")
	deletePolicy(t, client, "net")
	probe.prepareError = errors.New("census failed")
	_ = c.Refresh(t.Context(), readBindings(b))
	if !c.withdrawals[key].fenceWithdrawPending {
		t.Fatalf("no pending fence step: %+v", c.withdrawals)
	}
	probe.prepareError = nil
	src := policy("src", "ns")
	src.Spec.Exec = nil
	src.Spec.Sources = []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}
	c.resolver = resolverFunc(func(context.Context, string, string, string) ([]api.ExecRule, error) {
		return nil, errors.New("profile read failed")
	})
	createPolicy(t, client, src, "src")
	_ = c.Refresh(t.Context(), readBindings(b))
	if old, pending := c.withdrawals[key]; !pending || !old.fenceWithdrawPending {
		t.Fatalf("pending fence step dropped on a candidate error: %+v", c.withdrawals)
	}
}

// A tombstone's pending Off step skipped for a replacement exec policy stays
// on the tombstone while it exists: when its withdrawal keeps a cleanup
// error and the replacement is deleted before it publishes, the retry still
// sets the child Off (SUB-10631 review at 5ec6baa5).
func TestExecFenceSupersededOffStepKeptUntilTombstoneClears(t *testing.T) {
	c, probe, execBackend, _, _, _, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), httpOnlyPolicy("http"), networkOnlyPolicy("net"))
	probe.inherited = true
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	deletePolicy(t, client, "exec")
	invalid := httpOnlyPolicy("http")
	invalid.Spec.Mode = "bogus"
	updatePolicy(t, client, invalid)
	probe.withdrawnError = errors.New("fence busy")
	_ = c.Refresh(t.Context(), readBindings(b))
	deletePolicy(t, client, "http")
	deletePolicy(t, client, "net")
	probe.prepareError = errors.New("census failed")
	_ = c.Refresh(t.Context(), readBindings(b))
	if !c.withdrawals[key].fenceWithdrawPending {
		t.Fatalf("no pending fence step: %+v", c.withdrawals)
	}
	probe.withdrawnError, probe.prepareError = nil, nil
	createPolicy(t, client, execPolicy("exec", api.ModeEnforce), "exec-2")
	execBackend.withdrawPostCommit = true
	_ = c.Refresh(t.Context(), readBindings(b))
	if old, kept := c.withdrawals[key]; !kept || !old.fenceWithdrawPending {
		t.Fatalf("Off step dropped from the kept tombstone: %+v", c.withdrawals)
	}
	deletePolicy(t, client, "exec")
	execBackend.withdrawPostCommit = false
	_ = c.Refresh(t.Context(), readBindings(b))
	if _, kept := c.withdrawals[key]; kept || !slices.Contains(probe.removed, b.ContainerID) {
		t.Fatalf("child not set Off after the replacement went away: tombstones %+v, fence Off %v", c.withdrawals, probe.removed)
	}
}

// An inherited route with no policy left (no record in this process) whose
// withdrawal commits with a cleanup error: the fence child is set Off, and
// once the fence no longer asks for the withdrawal the next reconcile
// retries the cleanup (RetryExecCleanups) until it succeeds (SUB-10632).
func TestExecFenceNoPlanCleanupErrorIsRetried(t *testing.T) {
	c, probe, execBackend, _, _, _, _ := sectionFenceSetup(t)
	probe.inherited = true
	b := binding()
	execBackend.withdrawPostCommit = true
	if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
		t.Fatal("cleanup error not reported")
	}
	if execBackend.withdrawals != 1 || !slices.Equal(probe.removed, []string{b.ContainerID}) || len(c.withdrawals) != 0 {
		t.Fatalf("exec withdrawals %d, fence Off %v, tombstones %+v", execBackend.withdrawals, probe.removed, c.withdrawals)
	}
	probe.inherited = false // the child is Off: the fence asks for nothing more
	if err := c.Refresh(t.Context(), readBindings(b)); err == nil || execBackend.withdrawals != 2 {
		t.Fatalf("failing cleanup not retried: %v, %d exec withdrawals", err, execBackend.withdrawals)
	}
	execBackend.withdrawPostCommit = false
	for i := 0; i < 2; i++ {
		if err := c.Refresh(t.Context(), readBindings(b)); err != nil || execBackend.withdrawals != 3 {
			t.Fatalf("refresh %d: %v, %d exec withdrawals (want 3)", i, err, execBackend.withdrawals)
		}
	}
}

// An inherited route with no policy left (no call for it in the next
// reconciles) whose withdrawal committed with a cleanup error, and then a
// census that fails: the sweep does not withdraw it and the exec backend
// does not stop its record while exec is held; both retry once the census
// commits again (SUB-10632 review at bd02ef01).
func TestExecFenceNoPlanCleanupHeldByFailedCensus(t *testing.T) {
	c, probe, execBackend, _, _, _, _ := sectionFenceSetup(t)
	probe.inherited = true
	b := binding()
	execBackend.withdrawPostCommit = true
	_ = c.Refresh(t.Context(), readBindings(b))
	sections := c.backend.(*SectionBackend)
	if execBackend.withdrawals != 1 || len(sections.execCleanups) != 1 || len(execBackend.retired) != 1 {
		t.Fatalf("inherited route: %d exec withdrawals, cleanups %+v, retired %v", execBackend.withdrawals, sections.execCleanups, execBackend.retired)
	}
	probe.inherited = false // the child is Off: no call for the binding any more
	probe.prepareError = errors.New("census failed")
	for i := 0; i < 3; i++ {
		if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
			t.Fatalf("held refresh %d: no error", i)
		}
		if execBackend.withdrawals != 1 || len(sections.execCleanups) != 1 || execBackend.retiredStops != 0 {
			t.Fatalf("held refresh %d: exec changed while held: %d exec withdrawals, cleanups %+v, %d backend stops", i, execBackend.withdrawals, sections.execCleanups, execBackend.retiredStops)
		}
	}
	probe.prepareError = nil
	execBackend.withdrawPostCommit = false
	_ = c.Refresh(t.Context(), readBindings(b))
	if execBackend.withdrawals != 2 || len(sections.execCleanups) != 0 {
		t.Fatalf("after the census recovered: %d exec withdrawals, cleanups %+v", execBackend.withdrawals, sections.execCleanups)
	}
}

// A mixed binding (exec and network) whose gate exec withdrawal committed
// with a cleanup error: the refresh where the exec backend recovers
// finishes the cleanup in the binding's Replace and succeeds, with no
// pending report from RetryExecCleanups (SUB-10632 owner comment at
// 6808af11, controller.go).
func TestExecFenceMixedCleanupRecoveryRefreshSucceeds(t *testing.T) {
	c, probe, execBackend, _, _, _, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), networkOnlyPolicy("net"))
	probe.inherited = true
	b := binding()
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	deletePolicy(t, client, "exec")
	execBackend.withdrawPostCommit = true
	if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
		t.Fatal("cleanup error not reported")
	}
	execBackend.withdrawPostCommit = false
	probe.inherited = false
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatalf("recovery refresh: %v", err)
	}
	if n := len(c.backend.(*SectionBackend).execCleanups); n != 0 {
		t.Fatalf("%d exec cleanups still pending", n)
	}
}

// A mixed binding whose exec withdrawal committed with a cleanup error,
// while the fence census fails (exec held): exec is not changed, neither by
// the held Replace nor by RetryExecCleanups (only the fence's steps
// withdraw exec while the census is not Off), nor by the exec backend's own
// retry of its record (RetiredRetrier); the cleanup is reported pending and
// finishes once the census recovers (SUB-10632).
func TestExecFenceHeldMixedCleanupWaitsForCensus(t *testing.T) {
	c, probe, execBackend, _, _, _, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), networkOnlyPolicy("net"))
	probe.inherited = true
	b := binding()
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	deletePolicy(t, client, "exec")
	execBackend.withdrawPostCommit = true
	_ = c.Refresh(t.Context(), readBindings(b))
	sections := c.backend.(*SectionBackend)
	if len(sections.execCleanups) != 1 {
		t.Fatalf("cleanup not pending: %+v", sections.execCleanups)
	}
	probe.prepareError = errors.New("census failed")
	for i := 0; i < 3; i++ {
		withdrawals := execBackend.withdrawals
		if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
			t.Fatalf("held refresh %d: no error for a pending cleanup", i)
		}
		if execBackend.withdrawals != withdrawals || len(sections.execCleanups) != 1 {
			t.Fatalf("held refresh %d: %d -> %d exec withdrawals (want none), cleanups %+v", i, withdrawals, execBackend.withdrawals, sections.execCleanups)
		}
		// The exec backend's own retry (RetiredRetrier) is held too.
		if execBackend.retiredStops != 0 || len(execBackend.retired) != 1 {
			t.Fatalf("held refresh %d: the backend stopped the held record: %d stops, retired %v", i, execBackend.retiredStops, execBackend.retired)
		}
	}
	probe.prepareError = nil
	execBackend.withdrawPostCommit = false
	_ = c.Refresh(t.Context(), readBindings(b))
	_ = c.Refresh(t.Context(), readBindings(b))
	if len(sections.execCleanups) != 0 || sections.active[bindingKey(b)].execCleanup {
		t.Fatalf("cleanup not finished after recovery: %+v, %+v", sections.execCleanups, sections.active[bindingKey(b)])
	}
}

// After an agent restart, the first reconcile of a noExec binding (network
// only) finds an inherited exec route with no record in this process
// (withdrawManagedFence with hasOld false, which writes no
// execWithdrawPending): a cleanup error of its WithdrawExec stays pending in
// the section backend (execCleanup, execCleanups). Once the child is Off the
// gate is skipped, but the binding's Replace still sees the pending cleanup
// and retries it at every reconcile (RetryExecCleanups too, once no call
// touches the binding); the policy is not Ready and the binding does not
// attest until it succeeds (SUB-10632, #1284 review case a, and the
// controller.go withdrawManagedFence hasOld finding at 549424bb).
func TestExecFenceNoExecInheritedCleanupErrorIsRetried(t *testing.T) {
	c, probe, execBackend, _, _, writer, _ := sectionFenceSetup(t, networkOnlyPolicy("net"))
	probe.inherited = true
	b := binding()
	execBackend.withdrawPostCommit = true
	_ = c.Refresh(t.Context(), readBindings(b))
	sections := c.backend.(*SectionBackend)
	if execBackend.withdrawals != 1 || len(sections.execCleanups) != 1 {
		t.Fatalf("inherited route: %d exec withdrawals, cleanups %+v", execBackend.withdrawals, sections.execCleanups)
	}
	if _, owned := c.active[bindingKey(b)]; owned {
		t.Fatalf("restart scenario: the gate wrote a controller record: %+v", c.active[bindingKey(b)])
	}
	probe.inherited = false // the child is Off: the gate is skipped
	for i := 0; i < 2; i++ {
		withdrawals := execBackend.withdrawals
		if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
			t.Fatalf("refresh %d: no error while the cleanup fails", i)
		}
		if execBackend.withdrawals <= withdrawals || len(sections.execCleanups) != 1 {
			t.Fatalf("refresh %d: failing cleanup not retried: %d -> %d exec withdrawals, cleanups %+v", i, withdrawals, execBackend.withdrawals, sections.execCleanups)
		}
		if cond := condition(writer.reports["net"], "Ready"); cond == nil || cond.Status == metav1.ConditionTrue {
			t.Fatalf("refresh %d: policy Ready while its exec cleanup fails: %+v", i, cond)
		}
		if err := sections.Attest(t.Context(), b, sections.active[bindingKey(b)].revision); err == nil {
			t.Fatalf("refresh %d: binding attests while its exec cleanup fails", i)
		}
	}
	execBackend.withdrawPostCommit = false
	_ = c.Refresh(t.Context(), readBindings(b))
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatalf("after recovery: %v", err)
	}
	if len(sections.execCleanups) != 0 || sections.active[bindingKey(b)].execCleanup || c.active[bindingKey(b)].protectionUnconfirmed {
		t.Fatalf("cleanup not finished: %+v, %+v, %+v", sections.execCleanups, sections.active[bindingKey(b)], c.active[bindingKey(b)])
	}
	if cond := condition(writer.reports["net"], "Ready"); cond == nil || cond.Status != metav1.ConditionTrue {
		t.Fatalf("policy not Ready after the cleanup succeeded: %+v", cond)
	}
}

// A running container keeps a pending fence Off step after its last policy
// goes (SUB-10631 review at 68653d90): Refresh's snapshot keeps it while the
// step is pending, so the step is not dropped as if the container had exited,
// and once it is done the container leaves the snapshot.
func TestExecFencePendingOffStepSurvivesLastPolicyRemoval(t *testing.T) {
	for _, tc := range []string{"gate pending", "tombstone pending"} {
		t.Run(tc, func(t *testing.T) {
			c, probe, _, _, _, _, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), httpOnlyPolicy("http"))
			probe.inherited = true
			b := binding()
			key := bindingKey(b)
			if err := c.Refresh(t.Context(), discover(b)); err != nil {
				t.Fatal(err)
			}
			deletePolicy(t, client, "exec")
			probe.withdrawnError = errors.New("fence busy")
			_ = c.Refresh(t.Context(), discover(b))
			if !c.active[key].execWithdrawPending {
				t.Fatalf("gate failure not pending: %+v", c.active[key])
			}
			deletePolicy(t, client, "http")
			if tc == "gate pending" {
				probe.withdrawnError = nil
			}
			_ = c.Refresh(t.Context(), discover(b))
			if tc == "tombstone pending" {
				if old, pending := c.withdrawals[key]; !pending || !old.fenceWithdrawPending {
					t.Fatalf("pending fence step dropped for a running container: tombstones %+v", c.withdrawals)
				}
				probe.withdrawnError = nil
				_ = c.Refresh(t.Context(), discover(b))
			}
			if _, pending := c.withdrawals[key]; pending || !slices.Contains(probe.removed, b.ContainerID) {
				t.Fatalf("running container's child not set Off: tombstones %+v, fence Off %v", c.withdrawals, probe.removed)
			}
			_ = c.Refresh(t.Context(), discover(b))
			if _, bound := c.bindings[key]; bound {
				t.Fatal("container kept in the snapshot after its fence step completed")
			}
		})
	}
}

// A tombstone's Off step skipped for a replacement exec policy is not lost
// when the replacement never commits (SUB-10631 review at 429d3445): the
// census fails in the reconcile that clears the tombstone, so exec is held,
// and the replacement is deleted. The running container stays in discovery
// and its child is set Off.
func TestExecFenceSupersededOffStepKeptUntilReplacementCommits(t *testing.T) {
	for _, tc := range []string{"no policy left", "http policy left"} {
		t.Run(tc, func(t *testing.T) {
			c, probe, _, _, _, _, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), httpOnlyPolicy("http"))
			probe.inherited = true
			b := binding()
			key := bindingKey(b)
			if err := c.Refresh(t.Context(), discover(b)); err != nil {
				t.Fatal(err)
			}
			deletePolicy(t, client, "exec")
			probe.withdrawnError = errors.New("fence busy")
			_ = c.Refresh(t.Context(), discover(b))
			deletePolicy(t, client, "http")
			_ = c.Refresh(t.Context(), discover(b))
			if !c.withdrawals[key].fenceWithdrawPending {
				t.Fatalf("no pending fence step: %+v", c.withdrawals)
			}
			probe.withdrawnError = nil
			createPolicy(t, client, execPolicy("exec", api.ModeEnforce), "exec-2")
			probe.prepareError = errors.New("census failed")
			_ = c.Refresh(t.Context(), discover(b))
			if len(c.committedExecOf(key)) != 0 {
				t.Fatalf("replacement committed under a failed census: %+v", c.active[key])
			}
			probe.prepareError = nil
			if tc == "http policy left" {
				createPolicy(t, client, httpOnlyPolicy("http"), "http-2")
			}
			deletePolicy(t, client, "exec")
			_ = c.Refresh(t.Context(), discover(b))
			if !slices.Contains(probe.removed, b.ContainerID) {
				t.Fatalf("child not set Off after the replacement went away uncommitted: bindings %v, tombstones %+v", c.bindings, c.withdrawals)
			}
			for i := 0; i < 2; i++ {
				_ = c.Refresh(t.Context(), discover(b))
			}
			if len(c.supersededOff) != 0 {
				t.Fatalf("Off step still pending after the child went Off: %v", c.supersededOff)
			}
			if tc == "no policy left" {
				if _, bound := c.bindings[key]; bound {
					t.Fatal("container kept in the snapshot after its fence step completed")
				}
				return
			}
			if _, owned := c.active[key]; !owned || !slices.Contains(probe.deactivated, b.ContainerID) {
				t.Fatalf("pod not deactivated next to the http binding: active %v, deactivated %v", owned, probe.deactivated)
			}
		})
	}
}

// committedExecOf is the exec the backend holds committed for key.
func (c *Controller) committedExecOf(key string) []CompiledPolicy {
	old, ok := c.active[key]
	if !ok {
		return nil
	}
	return old.committedExec()
}
