// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// SUB-10615 (Q13): an Audit to Strict edit of a running container is
// refused (the fence keeps its live Audit class, ExecKeepsAuditError). Ready
// is False with ExecModeSwitchRestartRequired and a message that says the
// container keeps its Audit exec policy until it restarts; the exec section
// keeps its last-good Audit plan, the binding's network section moves to
// the new plan, and appliedGeneration never names the refused generation.
// The same holds for IG's refusal without the fence (its error wrapped as
// ExecKeepsAuditError by the shared engine), with sections and without.
func TestExecKeepsAuditStatusAndOtherSections(t *testing.T) {
	for _, source := range []string{"fence", "ig"} {
		t.Run(source, func(t *testing.T) {
			both := execPolicy("both", api.ModeAudit)
			both.Spec.Network = netSpec(api.ActionDeny).Network
			c, probe, exec, _, network, writer, client := sectionFenceSetup(t, both)
			b := binding()
			key := bindingKey(b)
			if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
				t.Fatal(err)
			}
			first := writer.reports["both"].Status
			if first.Conditions[0].Status != metav1.ConditionTrue || first.AppliedGeneration == 0 {
				t.Fatalf("setup: %+v", first)
			}
			auditRevision := exec.plans[key].Revision
			strict := both.DeepCopy()
			strict.Spec.Mode = api.ModeEnforce
			strict.Generation = 2
			updatePolicy(t, client, strict)
			if source == "fence" {
				probe.replaceError = &ExecKeepsAuditError{}
			} else {
				c.options.ExecFence = nil
				exec.failKeys, exec.failErr = map[string]bool{key: true}, &ExecKeepsAuditError{Err: errors.New("execution class change requires a new binding")}
			}
			for pass := 0; pass < 3; pass++ {
				err := c.Refresh(t.Context(), readBindings(b))
				if !errors.Is(err, ErrExecKeepsAudit) {
					t.Fatalf("pass %d: refusal not reported: %v", pass, err)
				}
				status := writer.reports["both"].Status
				ready := status.Conditions[0]
				if ready.Status != metav1.ConditionFalse || ready.Reason != ExecModeSwitchRestartRequired || !strings.HasSuffix(ready.Message, keepsAuditMessage) {
					t.Fatalf("pass %d: Ready %+v", pass, ready)
				}
				// The refused generation is never applied (the partial
				// commit is unconfirmed, so appliedGeneration is absent).
				if status.ObservedGeneration != strict.Generation || status.AppliedGeneration == strict.Generation {
					t.Fatalf("pass %d: appliedGeneration %d claims the refused generation", pass, status.AppliedGeneration)
				}
				if got := exec.plans[key].Revision; got != auditRevision {
					t.Fatalf("pass %d: exec section moved to %q", pass, got)
				}
				if p := network.plans[key]; len(p.Policies) != 1 || p.Policies[0].Mode != api.ModeEnforce {
					t.Fatalf("pass %d: network section not moved: %+v", pass, p)
				}
			}
		})
	}
}

// Every keeps-Audit refusal of a policy counts once, over its bindings; a
// node-wide or refused-section cause keeps its reason and the refusal is
// still in the message.
func TestExecKeepsAuditCountedAndPrecedence(t *testing.T) {
	one, two := &ExecKeepsAuditError{}, &ExecKeepsAuditError{Err: errors.New("ig")}
	if kept, lost := countKeepsAudit(errors.Join(one, fmt.Errorf("exec section: %w", one), &protectionError{errors.Join(two, errProtectionUnconfirmed)})); kept != 2 || lost != 0 {
		t.Fatalf("counted %d %d, want 2 0", kept, lost)
	}
	if got := keepsAuditStatusMessage(2, 0); !strings.HasPrefix(got, "Audit to Strict not applied to 2 running containers") {
		t.Fatalf("counted message %q", got)
	}
	c, _, _, _ := setup(t)
	p := parseTypedPolicy(t, policy("policy", "ns"))
	b := binding()
	c.active[bindingKey(b)] = installed{binding: b, plan: Plan{Policies: []CompiledPolicy{{Identity: PolicyIdentity{UID: p.identity.UID, Generation: p.identity.Generation}, Revision: "r"}}}}
	if ready := c.report(p, errors.Join(one, two)).Status.Conditions[0]; ready.Reason != ExecModeSwitchRestartRequired || !strings.HasSuffix(ready.Message, keepsAuditStatusMessage(2, 0)) {
		t.Fatalf("two refusals: %+v", ready)
	}
	refused := &BindingRefusedError{Section: "exec", Reason: ExecBindingCapacityExhausted, Detail: "full"}
	if ready := c.report(p, errors.Join(refused, one)).Status.Conditions[0]; ready.Reason != ExecBindingCapacityExhausted || !strings.HasSuffix(ready.Message, keepsAuditMessage) {
		t.Fatalf("refused binding next to the refusal: %+v", ready)
	}
	// Next to a keeps-Strict refusal both stay, keeps-Strict last.
	strict := &keepsStrictError{owned: true, err: ErrExecFenceKeepsStrict}
	if ready := c.report(p, errors.Join(one, strict)).Status.Conditions[0]; ready.Reason != ExecModeSwitchRestartRequired || !strings.HasSuffix(ready.Message, keepsAuditMessage+"; "+keepsStrictOwnedMessage) {
		t.Fatalf("both refusals: %+v", ready)
	}
}

// A kept Audit route that fails its attestation in the same pass (for
// example IG withdrew it) is not claimed: the policy stays
// ProtectionUnconfirmed and the message says the protection is not
// confirmed, never that the container keeps its Audit exec policy (sections
// and section-less).
func TestExecKeepsAuditFailedAttestationClaimsNoCoverage(t *testing.T) {
	for _, withSections := range []bool{false, true} {
		c, probe, writer, client := keepsStrictSetup(t, withSections)
		updatePolicy(t, client, execPolicy("exec", api.ModeAudit))
		b := binding()
		if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
			t.Fatal(err)
		}
		probe.replaceError = &ExecKeepsAuditError{}
		probe.backend.fail = true // the kept route's attestation fails
		updatePolicy(t, client, execPolicy("exec", api.ModeEnforce))
		if err := c.Refresh(t.Context(), readBindings(b)); !errors.Is(err, ErrExecKeepsAudit) {
			t.Fatalf("sections %v: refusal not reported: %v", withSections, err)
		}
		ready := writer.reports["exec"].Status.Conditions[0]
		if ready.Reason != "ProtectionUnconfirmed" || strings.Contains(ready.Message, keepsAuditMessage) || !strings.HasSuffix(ready.Message, keepsAuditUnconfirmedMessage) {
			t.Fatalf("sections %v: Ready %+v", withSections, ready)
		}
	}
}
