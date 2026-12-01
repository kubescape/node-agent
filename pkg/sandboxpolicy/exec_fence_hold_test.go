// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

import (
	"context"
	"errors"
	"slices"
	"testing"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
)

// hold holds exec for b: a node-wide census refusal, or (podHold) a hold of
// b's pod only.
func hold(probe *reconcileFenceProbe, b Binding, podHold bool) {
	err := errors.New("fence refused")
	if podHold {
		probe.held = map[types.UID]error{b.PodUID: err}
		return
	}
	probe.prepareError = err
}

func readBindings(bindings ...Binding) func(context.Context, func(Binding) bool) ([]Binding, error) {
	return func(context.Context, func(Binding) bool) ([]Binding, error) { return bindings, nil }
}

// Removing the only exec policy of a binding that also has a network policy
// withdraws only the exec section: the network section is never withdrawn
// (not even for a moment), the exec route goes, and the fence child goes Off
// only after the exec section committed its removal. A failing replace of
// the other sections still leaves them enforced.
func TestExecFenceNoExecWithdrawsOnlyExecSection(t *testing.T) {
	for _, tc := range []struct {
		name        string
		failNetwork bool
	}{{"replace commits", false}, {"replace fails", true}} {
		t.Run(tc.name, func(t *testing.T) {
			c, probe, execBackend, _, network, _, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), networkOnlyPolicy("network"))
			b := binding()
			key := bindingKey(b)
			if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(probe.moved, []string{b.ContainerID}) || len(network.plans[key].Policies) != 1 {
				t.Fatalf("setup: moved %v network %+v", probe.moved, network.plans)
			}
			probe.inherited = true // the Strict child was handed over
			if err := client.Resource(PolicyGVR).Namespace("ns").Delete(t.Context(), "exec", metav1.DeleteOptions{}); err != nil {
				t.Fatal(err)
			}
			if tc.failNetwork {
				network.failKeys = map[string]bool{key: true}
			}
			err := c.Refresh(t.Context(), readBindings(b))
			if tc.failNetwork != (err != nil) {
				t.Fatalf("Refresh() = %v", err)
			}
			if network.withdrawals != 0 {
				t.Fatalf("network section withdrawn %d time(s) for an exec-only change", network.withdrawals)
			}
			if p := network.plans[key]; len(p.Policies) != 1 || p.Policies[0].Identity.UID != "network" {
				t.Fatalf("network section not enforced: %+v", network.plans)
			}
			if _, live := execBackend.plans[key]; live || execBackend.withdrawals != 1 {
				t.Fatalf("exec route not removed: %+v withdrawals %d", execBackend.plans, execBackend.withdrawals)
			}
			if !slices.Equal(probe.removed, []string{b.ContainerID}) {
				t.Fatalf("fence child not Off after the exec commit: %v", probe.removed)
			}
		})
	}
}

// A native exec withdrawal that commits without confirmation never publishes
// the fence child Off.
func TestExecFenceUnconfirmedWithdrawalKeepsFence(t *testing.T) {
	c, backend, _, client := setup(t, policy("selected", "ns"))
	probe := &reconcileFenceProbe{backend: backend, inherited: true}
	c.options.ExecFence = probe
	b := binding()
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	if err := client.Resource(PolicyGVR).Namespace("ns").Delete(t.Context(), "selected", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	backend.withdrawUnconfirmed = true
	if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
		t.Fatal("unconfirmed native withdrawal not reported")
	}
	if len(probe.removed) != 0 {
		t.Fatalf("fence child Off after an unconfirmed native withdrawal: %v", probe.removed)
	}
}

// While exec is held (no committed census for its pod), the healthy
// handed-over route is attested read-only and not refenced; only a route
// that fails attestation is refenced. Exec-only and mixed bindings, with a
// node-wide refusal and with a hold of the binding's pod.
func TestExecFenceHeldExecRefencesOnlyUnattestedRoute(t *testing.T) {
	for _, tc := range []struct {
		name    string
		objects []runtime.Object
		podHold bool
	}{
		{"exec only, refused", []runtime.Object{execPolicy("exec", api.ModeEnforce)}, false},
		{"mixed, refused", []runtime.Object{execPolicy("exec", api.ModeEnforce), networkOnlyPolicy("network")}, false},
		{"exec only, pod held", []runtime.Object{execPolicy("exec", api.ModeEnforce)}, true},
		{"mixed, pod held", []runtime.Object{execPolicy("exec", api.ModeEnforce), networkOnlyPolicy("network")}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, probe, execBackend, _, _, writer, _ := sectionFenceSetup(t, tc.objects...)
			b := binding()
			if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
				t.Fatal(err)
			}
			hold(probe, b, tc.podHold)
			if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
				t.Fatal("hold not reported")
			}
			if len(probe.refenced) != 0 {
				t.Fatalf("healthy handed-over route refenced while held: %v", probe.refenced)
			}
			if got := c.active[bindingKey(b)]; !got.protectionUnconfirmed {
				t.Fatalf("held exec reported confirmed: %+v", got)
			}
			if r := writer.reports["exec"].Status.Conditions[0]; r.Status == metav1.ConditionTrue {
				t.Fatalf("held exec policy Ready: %+v", r)
			}
			execBackend.protectionUnconfirmed = true // the route stops attesting
			if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
				t.Fatal("hold not reported")
			}
			if !slices.Equal(probe.refenced, []string{b.ContainerID}) {
				t.Fatalf("unattested held route not refenced: %v", probe.refenced)
			}
		})
	}
}

// A held exec-only binding neither publishes a new exec plan nor withdraws
// its last-good exec plan.
func TestExecFenceHoldKeepsExecOnlyBinding(t *testing.T) {
	for _, podHold := range []bool{false, true} {
		c, probe, execBackend, _, _, _, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce))
		b := binding()
		key := bindingKey(b)
		if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
			t.Fatal(err)
		}
		last := execBackend.plans[key]
		hold(probe, b, podHold)
		edited := execPolicy("exec", api.ModeAudit)
		edited.Generation = 2
		raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(edited)
		if err != nil {
			t.Fatal(err)
		}
		updated, err := client.Resource(PolicyGVR).Namespace("ns").Get(t.Context(), "exec", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		updated.Object["spec"] = raw["spec"]
		updated.SetGeneration(2)
		if _, err := client.Resource(PolicyGVR).Namespace("ns").Update(t.Context(), updated, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
			t.Fatal("hold not reported")
		}
		if got := execBackend.plans[key]; got.Revision != last.Revision || execBackend.replacements != 1 {
			t.Fatalf("held exec published %q (replacements %d), want last-good %q", got.Revision, execBackend.replacements, last.Revision)
		}
		if err := client.Resource(PolicyGVR).Namespace("ns").Delete(t.Context(), "exec", metav1.DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
			t.Fatal("hold not reported")
		}
		if got := execBackend.plans[key]; got.Revision != last.Revision || execBackend.withdrawals != 0 {
			t.Fatalf("held exec withdrawn: %+v withdrawals %d", execBackend.plans, execBackend.withdrawals)
		}
	}
}

// A partial commit in which only another section fails still hands over the
// committed exec section; it is not refenced.
func TestExecFencePartialSectionCommitMovesExec(t *testing.T) {
	c, probe, execBackend, _, network, writer, _ := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), networkOnlyPolicy("network"))
	b := binding()
	network.failKeys = map[string]bool{bindingKey(b): true}
	if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
		t.Fatal("network failure not reported")
	}
	if len(execBackend.plans[bindingKey(b)].Policies) != 1 {
		t.Fatalf("exec section not committed: %+v", execBackend.plans)
	}
	if !slices.Equal(probe.moved, []string{b.ContainerID}) || len(probe.refenced) != 0 {
		t.Fatalf("committed exec section: moved %v refenced %v", probe.moved, probe.refenced)
	}
	if r := writer.reports["network"].Status.Conditions[0]; r.Status == metav1.ConditionTrue {
		t.Fatalf("failed network section reported Ready: %+v", r)
	}
}

// A failed handover leaves the binding unconfirmed.
func TestExecFenceFailedMoveIsUnconfirmed(t *testing.T) {
	c, backend, writer, _ := setup(t, policy("selected", "ns"))
	probe := &reconcileFenceProbe{backend: backend, moveError: errors.New("generation not attested")}
	c.options.ExecFence = probe
	b := binding()
	if err := c.Refresh(t.Context(), readBindings(b)); !errors.Is(err, probe.moveError) {
		t.Fatalf("Refresh() = %v", err)
	}
	if got := c.active[bindingKey(b)]; !got.protectionUnconfirmed {
		t.Fatalf("failed handover not unconfirmed: %+v", got)
	}
	if r := writer.reports["selected"].Status.Conditions[0]; r.Status == metav1.ConditionTrue {
		t.Fatalf("failed handover Ready: %+v", r)
	}
}

// The census candidate classification: any policy that can enforce (an
// Enforce mode, sources, an Enforce rule) or an invalid policy whose scope
// cannot be evaluated makes the pod possibly Strict; an invalid policy also
// makes the candidate unknown.
func TestExecFenceCandidateClassification(t *testing.T) {
	audit := execPolicy("p", api.ModeAudit)
	sourced := execPolicy("p", api.ModeAudit)
	sourced.Spec.Sources = []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}
	rule := execPolicy("p", api.ModeAudit)
	rule.Spec.Exec.Rules[0].Mode = api.RuleEnforce
	invalid := execPolicy("p", api.ModeAudit)
	invalid.Spec.Containers = nil
	for _, tc := range []struct {
		name                    string
		policy                  *api.SandboxPolicy
		known, scope, mayStrict bool
	}{
		{"audit", audit, true, true, false},
		{"enforce", execPolicy("p", api.ModeEnforce), true, true, true},
		{"sources", sourced, true, true, true},
		{"enforce rule", rule, true, true, true},
		{"invalid", invalid, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, backend, _, _ := setup(t, tc.policy)
			c.resolver = containerResolver{}
			probe := &reconcileFenceProbe{backend: backend}
			c.options.ExecFence = probe
			_ = c.Refresh(t.Context(), readBindings(binding()))
			if len(probe.prepared) != 1 {
				t.Fatalf("census %+v", probe.prepared)
			}
			got := probe.prepared[0]
			if got.Known != tc.known || got.Scope != tc.scope || got.MayStrict != tc.mayStrict {
				t.Fatalf("candidate known=%v scope=%v mayStrict=%v, want %v %v %v", got.Known, got.Scope, got.MayStrict, tc.known, tc.scope, tc.mayStrict)
			}
		})
	}
}

// A pod whose census is held (a static/mirror pod whose kubelet UID fails
// the cgroup proof, a container that exited since the snapshot) does not refuse the census of the node: the other pod
// publishes and hands over exec, while the held pod gets its product route
// but no fence part (no BeforeReplace, no handover), no withdrawal, no Off
// and no deactivation, and no exec policy that may select it is reported
// Ready. Once its census commits, its route is handed over.
func TestExecFenceHeldPodDoesNotRefuseCensus(t *testing.T) {
	exec := execPolicy("exec", api.ModeEnforce)
	exec.Spec.Containers = []string{"app"}
	// future selects no current container, but may select a future one of
	// every pod in its namespace, the held pod included.
	future := execPolicy("future", api.ModeEnforce)
	future.Spec.Containers = []string{"future"}
	c, probe, execBackend, _, _, writer, _ := sectionFenceSetup(t, exec, future)
	app := binding()
	mirror := binding()
	mirror.PodUID, mirror.PodName, mirror.ContainerID, mirror.CgroupID = "mirror", "mirror", "mirror-id", 20
	unscoped := binding()
	unscoped.PodUID, unscoped.PodName, unscoped.Namespace, unscoped.ContainerID, unscoped.CgroupID = "unscoped", "unscoped", "free-ns", "unscoped-id", 30
	free := binding()
	free.PodUID, free.PodName, free.Namespace, free.ContainerID, free.CgroupID = "free", "free", "free-ns", "free-id", 40
	probe.held = map[types.UID]error{
		mirror.PodUID:   errors.New("container has no verified kubelet pod ancestor"),
		unscoped.PodUID: errors.New("container exited"),
	}
	if err := c.Refresh(t.Context(), readBindings(app, mirror, unscoped, free)); err == nil {
		t.Fatal("held pods not reported")
	}
	if len(probe.prepared) != 4 {
		t.Fatalf("census is not the full node: %+v", probe.prepared)
	}
	if len(execBackend.plans[bindingKey(app)].Policies) != 1 || !slices.Equal(probe.moved, []string{app.ContainerID}) {
		t.Fatalf("committed pod not published and handed over: %+v moved %v", execBackend.plans, probe.moved)
	}
	if len(execBackend.plans[bindingKey(mirror)].Policies) != 1 {
		t.Fatalf("held pod has no product route: %+v", execBackend.plans)
	}
	if slices.Contains(probe.beforeReplaced, mirror.ContainerID) || slices.Contains(probe.moved, mirror.ContainerID) {
		t.Fatalf("held pod reached the fence: BeforeReplace %v moved %v", probe.beforeReplaced, probe.moved)
	}
	for _, id := range append(slices.Clone(probe.withdrawalAsked), probe.deactivated...) {
		if id == mirror.ContainerID || id == unscoped.ContainerID {
			t.Fatalf("held pod withdrawn or deactivated: withdrawals %v deactivated %v", probe.withdrawalAsked, probe.deactivated)
		}
	}
	if !slices.Contains(probe.deactivated, free.ContainerID) {
		t.Fatalf("committed unscoped pod not deactivated: %v", probe.deactivated)
	}
	for _, name := range []string{"exec", "future"} {
		if r := writer.reports[name].Status.Conditions[0]; r.Status == metav1.ConditionTrue {
			t.Fatalf("policy %s that may select a held pod reported Ready: %+v", name, r)
		}
	}
	// Without the hold, the scope-only policy is Ready.
	probe.held = nil
	if err := c.Refresh(t.Context(), readBindings(app, mirror, unscoped, free)); err != nil {
		t.Fatal(err)
	}
	if r := writer.reports["future"].Status.Conditions[0]; r.Status != metav1.ConditionTrue {
		t.Fatalf("scope-only policy not Ready without a hold: %+v", r)
	}
	if !slices.Contains(probe.moved, mirror.ContainerID) {
		t.Fatalf("route of a pod whose census committed not handed over: %v", probe.moved)
	}
	if r := writer.reports["exec"].Status.Conditions[0]; r.Status != metav1.ConditionTrue {
		t.Fatalf("exec policy not Ready once every census committed: %+v", r)
	}
}

// A held pod that no exec policy may select and that owns no binding (a
// static pod outside every exec scope) is held silently: the pass and every
// policy elsewhere still report success. Once an exec policy may select it,
// the hold is a failure.
func TestExecFenceUnscopedHeldPodIsSilent(t *testing.T) {
	exec := execPolicy("exec", api.ModeEnforce)
	c, probe, _, _, _, writer, _ := sectionFenceSetup(t, exec)
	app := binding()
	static := binding()
	static.PodUID, static.PodName, static.Namespace, static.ContainerID, static.CgroupID = "static", "static", "kube-system", "static-id", 20
	probe.held = map[types.UID]error{static.PodUID: errors.New("container has no verified kubelet pod ancestor")}
	if err := c.Refresh(t.Context(), readBindings(app, static)); err != nil {
		t.Fatalf("an unscoped held pod failed the pass: %v", err)
	}
	if r := writer.reports["exec"].Status.Conditions[0]; r.Status != metav1.ConditionTrue {
		t.Fatalf("policy not selecting the held pod not Ready: %+v", r)
	}
	if slices.Contains(probe.deactivated, static.ContainerID) {
		t.Fatalf("held pod deactivated: %v", probe.deactivated)
	}
	static.Namespace = "ns" // now in the exec policy's scope
	if err := c.Refresh(t.Context(), readBindings(app, static)); err == nil {
		t.Fatal("a scoped held pod not reported")
	}
}

// Deleting the policy of an owned binding seals the handed-over child before
// the native withdrawal, then publishes it Off.
func TestExecFencePolicyRemovalSealsBeforeOff(t *testing.T) {
	c, backend, _, client := setup(t, policy("selected", "ns"))
	probe := &reconcileFenceProbe{backend: backend}
	c.options.ExecFence = probe
	b := binding()
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	if err := client.Resource(PolicyGVR).Namespace("ns").Delete(t.Context(), "selected", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	probe.inherited = true
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(probe.removed, []string{b.ContainerID}) || backend.withdrawals != 1 {
		t.Fatalf("removed %v withdrawals %d", probe.removed, backend.withdrawals)
	}
}

// A new pod whose census was not committed (IG's fence_cgroups map or its
// child cap is full, so PublishCensus fails and the pod stays unmarked; its
// exec is allowed during the next node-agent outage) is reported
// ProtectionUnconfirmed, never Ready: exec only and mixed, with a hold of
// its pod and with a node-wide census refusal, with and without a failing
// other section. A hold of its pod still publishes its product route (as
// without the fence) with no fence part; a node-wide refusal publishes none.
func TestExecFenceUncommittedCensusOfNewPodIsUnconfirmed(t *testing.T) {
	for _, tc := range []struct {
		name        string
		objects     []runtime.Object
		podHold     bool
		failNetwork bool
	}{
		{"exec only, pod held", []runtime.Object{execPolicy("exec", api.ModeEnforce)}, true, false},
		{"exec only, refused", []runtime.Object{execPolicy("exec", api.ModeEnforce)}, false, false},
		{"audit exec only, pod held", []runtime.Object{execPolicy("exec", api.ModeAudit)}, true, false},
		{"mixed, pod held", []runtime.Object{execPolicy("exec", api.ModeEnforce), networkOnlyPolicy("network")}, true, false},
		{"mixed, pod held, network fails", []runtime.Object{execPolicy("exec", api.ModeEnforce), networkOnlyPolicy("network")}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, probe, execBackend, _, network, writer, _ := sectionFenceSetup(t, tc.objects...)
			b := binding()
			if tc.failNetwork {
				network.failKeys = map[string]bool{bindingKey(b): true}
			}
			hold(probe, b, tc.podHold)
			if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
				t.Fatal("uncommitted census not reported")
			}
			_, live := execBackend.plans[bindingKey(b)]
			if live != tc.podHold {
				t.Fatalf("product route published %v, want %v: %+v", live, tc.podHold, execBackend.plans)
			}
			if len(probe.beforeReplaced) != 0 || len(probe.moved) != 0 {
				t.Fatalf("uncommitted census reached the fence: BeforeReplace %v moved %v", probe.beforeReplaced, probe.moved)
			}
			r := writer.reports["exec"].Status.Conditions[0]
			if r.Status != metav1.ConditionFalse || r.Reason != "ProtectionUnconfirmed" {
				t.Fatalf("new pod with an uncommitted census reported %s/%s, want False/ProtectionUnconfirmed: %s", r.Status, r.Reason, r.Message)
			}
		})
	}
}

// A new Strict pod whose census stays held (a static pod whose proof fails,
// a cgroup layout outside kubepods, a full fence table) gets the same exec
// enforcement as without the fence while node-agent runs: its product route
// is published, follows a policy edit and is withdrawn when the policy goes,
// with no fence part (no BeforeReplace, handover, Off or refence). Only its
// restart protection is reported unconfirmed.
func TestExecFenceHeldNewStrictPodGetsProductRoute(t *testing.T) {
	c, probe, execBackend, _, _, writer, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce))
	b := binding()
	key := bindingKey(b)
	hold(probe, b, true)
	if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
		t.Fatal("hold not reported")
	}
	first := execBackend.plans[key]
	if len(first.Policies) != 1 || first.Policies[0].Mode != api.ModeEnforce {
		t.Fatalf("held Strict pod has no product route: %+v", execBackend.plans)
	}
	if r := writer.reports["exec"].Status.Conditions[0]; r.Status != metav1.ConditionFalse || r.Reason != "ProtectionUnconfirmed" {
		t.Fatalf("held pod reported %s/%s, want False/ProtectionUnconfirmed", r.Status, r.Reason)
	}
	edited := execPolicy("exec", api.ModeEnforce)
	edited.Spec.Exec.Rules[0].Target.Path = []string{"/bin/bash"}
	raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(edited)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := client.Resource(PolicyGVR).Namespace("ns").Get(t.Context(), "exec", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	updated.Object["spec"] = raw["spec"]
	updated.SetGeneration(2)
	if _, err := client.Resource(PolicyGVR).Namespace("ns").Update(t.Context(), updated, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
		t.Fatal("hold not reported")
	}
	if got := execBackend.plans[key]; got.Revision == first.Revision || len(got.Policies) != 1 {
		t.Fatalf("held pod's route did not follow the edit: %+v", got)
	}
	if err := client.Resource(PolicyGVR).Namespace("ns").Delete(t.Context(), "exec", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	_ = c.Refresh(t.Context(), readBindings(b))
	if _, live := execBackend.plans[key]; live {
		t.Fatalf("held pod's route kept after its policy was deleted: %+v", execBackend.plans)
	}
	if len(probe.beforeReplaced)+len(probe.moved)+len(probe.removed)+len(probe.refenced) != 0 {
		t.Fatalf("held pod reached the fence: BeforeReplace %v moved %v Off %v refenced %v", probe.beforeReplaced, probe.moved, probe.removed, probe.refenced)
	}
}

// A route published native-only and later handed over is never native-only
// again, also when the binding never committed in between (another section
// keeps failing): held again with a policy edit, its exec stays held (an
// update would refence the handed-over Strict child and deny every exec),
// and removing its policies withdraws holding exec.
func TestExecFenceHandedOverRouteIsNotNativeOnlyAfterPartialCommit(t *testing.T) {
	c, probe, execBackend, _, network, _, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), networkOnlyPolicy("network"))
	b := binding()
	key := bindingKey(b)
	network.failKeys = map[string]bool{key: true} // persistently failing
	// N: held, native-only publication, partial commit.
	hold(probe, b, true)
	if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
		t.Fatal("hold not reported")
	}
	published := execBackend.plans[key]
	if len(published.Policies) != 1 || len(probe.moved) != 0 {
		t.Fatalf("N: route %+v moved %v", execBackend.plans, probe.moved)
	}
	// N+1: the census commits, same plan: the route is handed over, but the
	// network section still fails, so the binding does not commit.
	probe.held = nil
	if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
		t.Fatal("network failure not reported")
	}
	if !slices.Equal(probe.moved, []string{b.ContainerID}) {
		t.Fatalf("N+1: route not handed over: %v", probe.moved)
	}
	// N+2: held again, plus a policy edit.
	hold(probe, b, true)
	edited := execPolicy("exec", api.ModeEnforce)
	edited.Spec.Exec.Rules[0].Target.Path = []string{"/bin/bash"}
	raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(edited)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := client.Resource(PolicyGVR).Namespace("ns").Get(t.Context(), "exec", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	updated.Object["spec"] = raw["spec"]
	updated.SetGeneration(2)
	if _, err := client.Resource(PolicyGVR).Namespace("ns").Update(t.Context(), updated, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
		t.Fatal("hold not reported")
	}
	if got := execBackend.plans[key]; got.Revision != published.Revision {
		t.Fatalf("N+2: handed-over route updated while held (would refence its child): %q, want %q", got.Revision, published.Revision)
	}
	if len(probe.refenced) != 0 {
		t.Fatalf("N+2: handed-over child refenced: %v", probe.refenced)
	}
	// Removing every policy while held withdraws holding exec
	// (withdrawHoldingExec), never as a native-only route.
	for _, name := range []string{"exec", "network"} {
		if err := client.Resource(PolicyGVR).Namespace("ns").Delete(t.Context(), name, metav1.DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	_ = c.Refresh(t.Context(), readBindings(b))
	if got := execBackend.plans[key]; got.Revision != published.Revision || execBackend.withdrawals != 0 {
		t.Fatalf("handed-over route withdrawn while held: %+v withdrawals %d", execBackend.plans, execBackend.withdrawals)
	}
}
