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

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/dynamic/fake"
)

// updatePolicy replaces the spec of the namespaced policy name with p's, at
// the next generation.
func updatePolicy(t *testing.T, client *fake.FakeDynamicClient, p *api.SandboxPolicy) {
	t.Helper()
	raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(p)
	if err != nil {
		t.Fatal(err)
	}
	current, err := client.Resource(PolicyGVR).Namespace(p.Namespace).Get(t.Context(), p.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	current.Object["spec"] = raw["spec"]
	current.SetGeneration(current.GetGeneration() + 1)
	if _, err := client.Resource(PolicyGVR).Namespace(p.Namespace).Update(t.Context(), current, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
}

// An exec section withdrawal that commits but cannot confirm the route is
// gone never publishes the fence child Off (sections path), and the binding,
// whose exec part may be gone, is not claimed confirmed.
func TestExecFenceUnconfirmedExecSectionWithdrawalKeepsFence(t *testing.T) {
	c, probe, execBackend, _, network, _, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), networkOnlyPolicy("network"))
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	probe.inherited = true
	if err := client.Resource(PolicyGVR).Namespace("ns").Delete(t.Context(), "exec", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	execBackend.withdrawUnconfirmed = true
	if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
		t.Fatal("unconfirmed exec withdrawal not reported")
	}
	if len(probe.removed) != 0 {
		t.Fatalf("fence child Off after an unconfirmed exec withdrawal: %v", probe.removed)
	}
	if network.withdrawals != 0 {
		t.Fatalf("network section withdrawn %d time(s)", network.withdrawals)
	}
	if got, ok := c.active[key]; !ok || !got.protectionUnconfirmed {
		t.Fatalf("binding after an exec withdrawal claimed confirmed: %+v (owned %v)", got, ok)
	}
}

// All policies of a mixed binding go while its pod is held: the other
// sections are withdrawn, but exec keeps its last-good route (the exec
// backend is not called), and the binding stays owned and unconfirmed.
func TestExecFenceHeldMixedWithdrawalKeepsExec(t *testing.T) {
	c, probe, execBackend, _, network, _, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), networkOnlyPolicy("network"))
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	last := execBackend.plans[key]
	hold(probe, b, true)
	for _, name := range []string{"exec", "network"} {
		if err := client.Resource(PolicyGVR).Namespace("ns").Delete(t.Context(), name, metav1.DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
		t.Fatal("hold not reported")
	}
	if got := execBackend.plans[key]; got.Revision != last.Revision || execBackend.withdrawals != 0 {
		t.Fatalf("held exec withdrawn: %+v withdrawals %d", execBackend.plans, execBackend.withdrawals)
	}
	if _, live := network.plans[key]; live || network.withdrawals != 1 {
		t.Fatalf("network section not withdrawn: %+v withdrawals %d", network.plans, network.withdrawals)
	}
	if got, ok := c.active[key]; !ok || !got.protectionUnconfirmed {
		t.Fatalf("held exec binding dropped or confirmed: %+v (owned %v)", got, ok)
	}
}

// A backend without sections publishes nothing while the census is held,
// and its owned binding is no longer confirmed: status reports no applied
// generation for it.
func TestExecFenceHeldCensusUnconfirmsSectionlessBinding(t *testing.T) {
	for _, podHold := range []bool{false, true} {
		c, backend, writer, client := setup(t, execPolicy("exec", api.ModeEnforce))
		probe := &reconcileFenceProbe{backend: backend}
		c.options.ExecFence = probe
		b := binding()
		if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
			t.Fatal(err)
		}
		if writer.reports["exec"].Status.AppliedGeneration != 1 {
			t.Fatalf("setup: %+v", writer.reports["exec"].Status)
		}
		hold(probe, b, podHold)
		updatePolicy(t, client, execPolicy("exec", api.ModeAudit))
		if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
			t.Fatal("hold not reported")
		}
		if backend.replacements != 1 {
			t.Fatalf("held binding published: %d replacements", backend.replacements)
		}
		if got := c.active[bindingKey(b)]; !got.protectionUnconfirmed {
			t.Fatalf("held binding claimed confirmed: %+v", got)
		}
		if g := writer.reports["exec"].Status.AppliedGeneration; g != 0 {
			t.Fatalf("held binding reported applied generation %d", g)
		}
	}
}

// A binding whose plan is unknown (here: more policies than a binding takes)
// and that no exec policy scopes is not proven free of exec routes: its pod
// is never deactivated.
func TestExecFenceUnknownUnscopedBindingNotDeactivated(t *testing.T) {
	var objects []runtime.Object
	for i := 0; i <= MaxPoliciesPerBinding; i++ {
		objects = append(objects, networkOnlyPolicy(fmt.Sprintf("network-%d", i)))
	}
	c, probe, _, _, _, _, _ := sectionFenceSetup(t, objects...)
	b := binding()
	if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
		t.Fatal("overfull binding not reported")
	}
	if len(probe.prepared) != 1 || probe.prepared[0].Known || probe.prepared[0].Scope {
		t.Fatalf("setup: candidate %+v, want unknown and unscoped", probe.prepared)
	}
	if len(probe.deactivated) != 0 {
		t.Fatalf("unknown binding deactivated: %v", probe.deactivated)
	}
}

// While the snapshot has pending (uncorrelated) containers, no pod is
// deactivated: a pending container may belong to it.
func TestExecFencePendingSnapshotDefersDeactivation(t *testing.T) {
	c, probe, _, _, _, _, _ := sectionFenceSetup(t, networkOnlyPolicy("network"))
	b := binding()
	pending := func(context.Context, func(Binding) bool) ([]Binding, error) {
		return []Binding{b}, &BindingPendingError{Containers: 1}
	}
	if err := c.Refresh(t.Context(), pending); err == nil {
		t.Fatal("pending snapshot not reported")
	}
	if len(probe.prepared) != 1 || !probe.prepared[0].Known || probe.prepared[0].Scope {
		t.Fatalf("setup: candidate %+v, want known and unscoped", probe.prepared)
	}
	if len(probe.deactivated) != 0 {
		t.Fatalf("pod deactivated during a pending snapshot: %v", probe.deactivated)
	}
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(probe.deactivated, []string{b.ContainerID}) {
		t.Fatalf("settled unscoped pod not deactivated: %v", probe.deactivated)
	}
}

// A binding whose selected policies have no exec rules (an empty exec
// policy) withdraws a managed exec route only under a committed census:
// held, nothing is sealed or withdrawn.
func TestExecFenceHeldCensusSkipsNoExecWithdrawal(t *testing.T) {
	for _, podHold := range []bool{false, true} {
		c, probe, execBackend, _, _, _, _ := sectionFenceSetup(t, networkOnlyPolicy("network"))
		b := binding()
		probe.inherited = true
		hold(probe, b, podHold)
		// A pod hold outside every exec scope is silent; only the effect counts.
		_ = c.Refresh(t.Context(), readBindings(b))
		if len(probe.withdrawalAsked) != 0 || len(probe.removed) != 0 || execBackend.withdrawals != 0 {
			t.Fatalf("held census withdrew exec: asked %v removed %v withdrawals %d", probe.withdrawalAsked, probe.removed, execBackend.withdrawals)
		}
	}
}

// A refused native exec publication (Strict to Audit on a live child) holds
// only exec: the binding's other sections still move to the new plan. The
// status says whether the last-good Strict route still serves (owned here,
// and the fence attests the child bound to it) or, owned by no one (an agent
// restart), the fence denies every exec of the container until it restarts.
func TestExecFenceKeepsStrictRefusalMovesOtherSections(t *testing.T) {
	c, probe, execBackend, _, network, writer, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), networkOnlyPolicy("network"))
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	lastExec, lastNetwork := execBackend.plans[key], network.plans[key]
	// The fence attests the Strict child bound to this agent's live route.
	probe.replaceError = keepsStrictRefusal(true)
	allow := networkOnlyPolicy("network")
	allow.Spec.Network = netSpec(api.ActionAllow).Network
	updatePolicy(t, client, allow)
	updatePolicy(t, client, execPolicy("exec", api.ModeAudit))
	if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
		t.Fatal("refusal not reported")
	}
	if got := execBackend.plans[key]; got.Revision != lastExec.Revision || execBackend.replacements != 1 {
		t.Fatalf("refused exec published %q (replacements %d)", got.Revision, execBackend.replacements)
	}
	if got := network.plans[key]; got.Revision == lastNetwork.Revision || len(got.Policies) != 1 {
		t.Fatalf("network section held by the exec refusal: %+v", got)
	}
	if len(probe.refenced) != 0 {
		t.Fatalf("healthy Strict route refenced: %v", probe.refenced)
	}
	message := writer.reports["exec"].Status.Conditions[0].Message
	if !strings.Contains(message, "Strict policy kept") || strings.Contains(message, "denies every exec") {
		t.Fatalf("owned route message: %q", message)
	}

	// A new agent process owns no native route for the child.
	c, probe, _, _, network, writer, _ = sectionFenceSetup(t, execPolicy("exec", api.ModeAudit), allow)
	probe.replaceError = keepsStrictRefusal(false)
	if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
		t.Fatal("refusal not reported")
	}
	if got := network.plans[key]; len(got.Policies) != 1 {
		t.Fatalf("network section not published: %+v", got)
	}
	message = writer.reports["exec"].Status.Conditions[0].Message
	if !strings.Contains(message, "denies every exec") {
		t.Fatalf("unowned route message: %q", message)
	}
	// The other sections' partial commit owns the binding, but still no
	// exec route: the next pass says the same.
	if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
		t.Fatal("refusal not reported")
	}
	if message = writer.reports["exec"].Status.Conditions[0].Message; !strings.Contains(message, "denies every exec") {
		t.Fatalf("unowned route message on the next pass: %q", message)
	}
	// Both are needed to claim the route: a fence row reported bound is not
	// owned while this agent's exec section runs no route for the binding
	// (the partial commit owns the binding, not an exec route).
	probe.replaceError = keepsStrictRefusal(true)
	if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
		t.Fatal("refusal not reported")
	}
	if message = writer.reports["exec"].Status.Conditions[0].Message; !strings.Contains(message, "denies every exec") || strings.Contains(message, "Strict policy kept") {
		t.Fatalf("bound fence row without an exec route of this agent: %q", message)
	}
}

// An exec-only binding whose policy loses its exec rules (now network-only)
// withdraws its exec section first; when the network publication that
// follows fails, the binding (its exec route gone, nothing new published) is
// not claimed confirmed.
func TestExecFenceExecWithdrawnThenFailedReplaceIsUnconfirmed(t *testing.T) {
	c, probe, execBackend, _, network, writer, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce))
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	probe.inherited = true
	networkOnly := networkOnlyPolicy("exec")
	updatePolicy(t, client, networkOnly)
	network.failKeys = map[string]bool{key: true}
	if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
		t.Fatal("failed network publication not reported")
	}
	if _, live := execBackend.plans[key]; live || !slices.Equal(probe.removed, []string{b.ContainerID}) {
		t.Fatalf("setup: exec route %+v removed %v", execBackend.plans, probe.removed)
	}
	if got, ok := c.active[key]; ok && !got.protectionUnconfirmed {
		t.Fatalf("binding without its exec route claimed confirmed: %+v", got)
	}
	if g := writer.reports["exec"].Status.AppliedGeneration; g != 0 {
		t.Fatalf("withdrawn exec plan reported applied (generation %d)", g)
	}
}

// keepsStrictRefusal is the fence's keeps-Strict refusal: bound says whether
// the fence attests the Strict child bound to this agent's live route.
func keepsStrictRefusal(bound bool) error {
	return fmt.Errorf("exec fence: %w", &ExecFenceKeepsStrictError{Bound: bound})
}

// A generic fence refusal of the new exec plan holds exec like a keeps-Strict
// one but keeps its own cause: the status never names the keeps-Strict case
// for it (sections and section-less backends).
func TestExecFenceGenericRefusalKeepsItsOwnStatus(t *testing.T) {
	const cause = "native publication has no exact prepared exec classification"
	for _, withSections := range []bool{false, true} {
		var c *Controller
		var probe *reconcileFenceProbe
		var writer *fakeWriter
		var client *fake.FakeDynamicClient
		if withSections {
			c, probe, _, _, _, writer, client = sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce))
		} else {
			var backend *fakeBackend
			c, backend, writer, client = setup(t, execPolicy("exec", api.ModeEnforce))
			probe = &reconcileFenceProbe{backend: backend}
			c.options.ExecFence = probe
		}
		b := binding()
		if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
			t.Fatal(err)
		}
		probe.replaceError = fmt.Errorf("exec fence: %s", cause)
		updatePolicy(t, client, execPolicy("exec", api.ModeAudit))
		if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
			t.Fatal("refusal not reported")
		}
		status := writer.reports["exec"].Status
		message := status.Conditions[0].Message
		if strings.Contains(message, "Strict policy kept") || strings.Contains(message, "Strict to Audit refused") || strings.Contains(status.Error, "Strict to Audit refused") {
			t.Fatalf("sections %v: generic refusal reported as keeps-Strict: %q / %q", withSections, message, status.Error)
		}
		if !strings.Contains(status.Error, cause) {
			t.Fatalf("sections %v: refusal cause lost: %q", withSections, status.Error)
		}
	}
}

// A section-less backend reports a keeps-Strict refusal like the sections
// path: owned and attested bound by the fence, the Strict route serves;
// otherwise the fence denies every exec.
func TestExecFenceKeepsStrictSectionlessStatus(t *testing.T) {
	for _, bound := range []bool{true, false} {
		c, backend, writer, client := setup(t, execPolicy("exec", api.ModeEnforce))
		probe := &reconcileFenceProbe{backend: backend}
		c.options.ExecFence = probe
		b := binding()
		if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
			t.Fatal(err)
		}
		probe.replaceError = keepsStrictRefusal(bound)
		updatePolicy(t, client, execPolicy("exec", api.ModeAudit))
		if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
			t.Fatal("refusal not reported")
		}
		if backend.replacements != 1 {
			t.Fatalf("refused exec published: %d replacements", backend.replacements)
		}
		message := writer.reports["exec"].Status.Conditions[0].Message
		owned, unowned := strings.Contains(message, "Strict policy kept"), strings.Contains(message, "denies every exec")
		if owned != bound || unowned == bound {
			t.Fatalf("bound %v: keeps-Strict message %q", bound, message)
		}
	}
}

// Audit to Strict that fails to publish leaves this agent's Audit route in
// the exec section while the fence holds the child Strict and refenced (it
// denies every exec). When the policy then goes back to Audit, the refusal
// must not claim a Strict route that serves, nor an agent restart.
func TestExecFenceFailedStrengtheningKeepsStrictStatus(t *testing.T) {
	c, probe, execBackend, _, _, writer, client := sectionFenceSetup(t, execPolicy("exec", api.ModeAudit))
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	audit := execBackend.plans[key]
	updatePolicy(t, client, execPolicy("exec", api.ModeEnforce))
	execBackend.failKeys = map[string]bool{key: true}
	if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
		t.Fatal("failed Strict publication not reported")
	}
	if got := execBackend.plans[key]; got.Revision != audit.Revision {
		t.Fatalf("setup: exec section runs %q, want the Audit route %q", got.Revision, audit.Revision)
	}
	execBackend.failKeys = nil
	// The fence reports the child Strict, not bound to a live route.
	probe.replaceError = keepsStrictRefusal(false)
	updatePolicy(t, client, execPolicy("exec", api.ModeAudit))
	if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
		t.Fatal("refusal not reported")
	}
	if !c.backend.(execSections).OwnsExec(b) {
		t.Fatal("setup: the exec section no longer owns its Audit route")
	}
	message := writer.reports["exec"].Status.Conditions[0].Message
	if strings.Contains(message, "Strict policy kept") || !strings.Contains(message, "denies every exec") || strings.Contains(message, "restarted") {
		t.Fatalf("keeps-Strict message after a failed strengthening: %q", message)
	}
}

// The keeps-Strict refusal adds to another cause's message, never replaces
// it: unconfirmed protection, pending containers, a withdrawal cleanup and a
// node-wide unavailability keep their message, and their reason except the
// generic NotReady.
func TestExecFenceKeepsStrictAddsToOtherCauses(t *testing.T) {
	other := binding()
	other.ContainerID, other.CgroupID, other.PodUID = "other", 13, "other-pod"
	for _, tc := range []struct {
		name, reason, message string
		arrange               func(*Controller, *fakeBackend)
		read                  func(context.Context, func(Binding) bool) ([]Binding, error)
	}{
		{"unconfirmed", "ProtectionUnconfirmed", "other bindings may be unprotected",
			func(_ *Controller, backend *fakeBackend) { backend.protectionUnconfirmed = true },
			readBindings(binding(), other)},
		// Pending containers keep the generic reason NotReady, which a
		// Strict to Audit refusal on a node that cannot switch a running
		// container names (ExecModeSwitchUnsupported); the message keeps
		// both.
		{"pending", ExecModeSwitchUnsupported, "live container(s) selected by policies on this node are not yet bound",
			func(*Controller, *fakeBackend) {},
			func(context.Context, func(Binding) bool) ([]Binding, error) {
				return []Binding{binding(), other}, &BindingPendingError{Containers: 1}
			}},
		{"withdrawal cleanup", "WithdrawalCleanupPending", "Binding withdrawal committed",
			func(_ *Controller, backend *fakeBackend) { backend.withdrawPostCommit = true },
			readBindings(binding())},
		{"unavailable", "NoBPFLSM", "exec enforcement is unavailable on this node",
			func(c *Controller, _ *fakeBackend) {
				c.options.EnforcementUnavailable = &EnforcementUnavailableError{Section: "exec", Reason: "NoBPFLSM", Detail: "no BPF LSM"}
			},
			readBindings(binding(), other)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, backend, writer, client := setup(t, execPolicy("exec", api.ModeEnforce))
			probe := &reconcileFenceProbe{backend: backend}
			c.options.ExecFence = probe
			if err := c.Refresh(t.Context(), readBindings(binding(), other)); err != nil {
				t.Fatal(err)
			}
			probe.replaceError = keepsStrictRefusal(true)
			tc.arrange(c, backend)
			updatePolicy(t, client, execPolicy("exec", api.ModeAudit))
			if err := c.Refresh(t.Context(), tc.read); err == nil {
				t.Fatal("refusal not reported")
			}
			got := writer.reports["exec"].Status.Conditions[0]
			if got.Reason != tc.reason || !strings.Contains(got.Message, tc.message) || !strings.Contains(got.Message, "Strict to Audit") {
				t.Fatalf("reason %q message %q, want %q with %q and the keeps-Strict refusal", got.Reason, got.Message, tc.reason, tc.message)
			}
		})
	}
}

// A mirror pod re-created under a new API UID keeps its container (same
// cgroup, same kubelet UID): the old binding is withdrawn before the new
// one is published and handed over. While the old withdrawal fails, the new
// binding is never published or handed over and nothing turns the child
// Off: it stays fenced.
func TestExecFenceMirrorPodRecreationRetiresOldBindingFirst(t *testing.T) {
	c, backend, writer, _ := setup(t, execPolicy("exec", api.ModeEnforce))
	probe := &reconcileFenceProbe{backend: backend}
	c.options.ExecFence = probe
	old := binding()
	old.PodUID, old.KubeletPodUID = "11111111-1111-4111-8111-111111111111", "0123456789abcdef0123456789abcdef"
	recreated := old
	recreated.PodUID = "22222222-2222-4222-8222-222222222222"
	if err := c.Refresh(t.Context(), readBindings(old)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(probe.moved, []string{old.ContainerID}) {
		t.Fatalf("setup: %v", probe.moved)
	}
	backend.withdrawFail = true
	if err := c.Refresh(t.Context(), readBindings(recreated)); err == nil {
		t.Fatal("failed withdrawal of the old binding not reported")
	}
	if _, published := backend.plans[bindingKey(recreated)]; published || backend.replacements != 1 {
		t.Fatalf("new binding published before the old one retired: %d replacements", backend.replacements)
	}
	if len(probe.moved) != 1 || len(probe.removed) != 0 || len(probe.withdrawalAsked) != 0 {
		t.Fatalf("child handed over or turned Off: moved %v removed %v sealed %v", probe.moved, probe.removed, probe.withdrawalAsked)
	}
	if _, owned := c.active[bindingKey(old)]; !owned {
		t.Fatal("old binding dropped although its withdrawal failed")
	}
	if got := writer.reports["exec"].Status.Conditions[0]; got.Status != metav1.ConditionFalse {
		t.Fatalf("policy Ready while the new binding is unpublished: %+v", got)
	}
	backend.withdrawFail = false
	if err := c.Refresh(t.Context(), readBindings(recreated)); err != nil {
		t.Fatal(err)
	}
	if _, owned := c.active[bindingKey(old)]; owned {
		t.Fatal("old binding still owned")
	}
	if _, published := backend.plans[bindingKey(recreated)]; !published || !slices.Equal(probe.moved, []string{old.ContainerID, recreated.ContainerID}) || len(probe.removed) != 0 {
		t.Fatalf("new binding not handed over: plans %v moved %v removed %v", backend.plans, probe.moved, probe.removed)
	}
}

// An exec-section withdrawal of an inherited Off census that does not
// commit and cannot confirm the route leaves the binding unconfirmed (as
// withdrawHoldingExec and withdrawSealed do), with an error even when the
// backend returned none.
func TestExecFenceManagedWithdrawalNotCommittedIsUnconfirmed(t *testing.T) {
	c, probe, execBackend, _, _, _, _ := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce))
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	old, ok := c.active[key]
	if !ok || old.protectionUnconfirmed {
		t.Fatalf("setup: binding %+v (owned %v)", old, ok)
	}
	probe.inherited = true
	execBackend.withdrawFail, execBackend.protectionUnconfirmed = true, true
	if err := c.withdrawManagedFence(t.Context(), b, old, true); err == nil {
		t.Fatal("uncommitted exec withdrawal not reported")
	}
	if got := c.active[key]; !got.protectionUnconfirmed {
		t.Fatalf("binding after an uncommitted, unconfirmed exec withdrawal claimed confirmed: %+v", got)
	}
	if len(probe.removed) != 0 {
		t.Fatalf("fence child Off without a committed withdrawal: %v", probe.removed)
	}
}

// A committed native withdrawal of an explicit removal whose fence
// withdrawal fails keeps the removal intent in its tombstone: the retry
// (which runs without explicit intent) completes ExecFence.Withdrawn before
// the tombstone is cleared, and keeps the tombstone while it still fails.
func TestExecFenceWithdrawnTombstoneKeepsRemovalIntent(t *testing.T) {
	c, backend, _, _ := setup(t, execPolicy("exec", api.ModeEnforce))
	probe := &reconcileFenceProbe{backend: backend}
	c.options.ExecFence = probe
	b := binding()
	key := bindingKey(b)
	if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
		t.Fatal(err)
	}
	old := c.active[key]
	probe.withdrawnError = errors.New("fence row write failed")
	if err := c.withdrawWithIntent(t.Context(), old, true); err == nil {
		t.Fatal("failed fence withdrawal not reported")
	}
	tomb, pending := c.withdrawals[key]
	if !pending || !tomb.fenceWithdrawPending {
		t.Fatalf("tombstone %+v (pending %v), want the fence withdrawal pending", tomb, pending)
	}
	// Still failing: the tombstone stays.
	if err := c.withdraw(t.Context(), tomb); err == nil {
		t.Fatal("retry with a failing fence withdrawal reported success")
	}
	if tomb, pending = c.withdrawals[key]; !pending || !tomb.fenceWithdrawPending || len(probe.removed) != 0 {
		t.Fatalf("tombstone %+v (pending %v) removed %v", tomb, pending, probe.removed)
	}
	probe.withdrawnError = nil
	if err := c.withdraw(t.Context(), tomb); err != nil {
		t.Fatal(err)
	}
	if _, pending := c.withdrawals[key]; pending || !slices.Equal(probe.removed, []string{b.ContainerID}) {
		t.Fatalf("retry did not complete the fence withdrawal: pending %v removed %v", pending, probe.removed)
	}
}
