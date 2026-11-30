// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"k8s.io/client-go/dynamic/fake"
)

// otherBinding is a second container, in another pod, that the test
// policies also select.
func otherBinding() Binding {
	other := binding()
	other.ContainerID, other.CgroupID, other.PodUID = "other", 13, "other-pod"
	return other
}

// Every keeps-Strict refusal of a policy counts, in any binding order: one
// binding's Strict route is kept (owned and attested bound), the other's
// container is held Strict with no route of this agent (the fence denies
// every exec there). The status names both, the same on every pass, and
// keeps the generic message.
func TestExecFenceKeepsStrictStatusCountsEveryBinding(t *testing.T) {
	const want = "Desired revision rejected; retaining existing last-good bindings; new bindings may be unprotected; " +
		"Strict to Audit refused for 2 live containers: no Strict exec route of this agent serves 1 of them, and the exec restart fence denies every exec in those until they restart; " +
		"this agent keeps the last-good Strict exec route of the other 1, which serves while it attests"
	c, backend, writer, client := setup(t, execPolicy("exec", api.ModeEnforce))
	probe := &reconcileFenceProbe{backend: backend}
	c.options.ExecFence = probe
	owned, unowned := binding(), otherBinding()
	if err := c.Refresh(t.Context(), readBindings(owned, unowned)); err != nil {
		t.Fatal(err)
	}
	probe.replaceErrors = map[string]error{bindingKey(owned): keepsStrictRefusal(true), bindingKey(unowned): keepsStrictRefusal(false)}
	updatePolicy(t, client, execPolicy("exec", api.ModeAudit))
	for pass := 0; pass < 40; pass++ {
		if err := c.Refresh(t.Context(), readBindings(owned, unowned)); err == nil {
			t.Fatal("refusal not reported")
		}
		status := writer.reports["exec"].Status
		if got := status.Conditions[0].Message; got != want {
			t.Fatalf("pass %d: message\n%q\nwant\n%q", pass, got, want)
		}
		// Each refusal is in the error once (cosmetic: no duplicate join).
		for _, m := range []string{keepsStrictOwnedMessage, keepsStrictUnownedMessage} {
			if n := strings.Count(status.Error, m); n != 1 {
				t.Fatalf("pass %d: %q appears %d times in the error %q", pass, m, n, status.Error)
			}
		}
	}
}

// Only owned refusals, or only unowned ones, each in two bindings: the
// counted forms.
func TestExecFenceKeepsStrictStatusCountedForms(t *testing.T) {
	for _, tc := range []struct {
		bound bool
		want  string
	}{
		{true, "Desired revision rejected; retaining existing last-good bindings; new bindings may be unprotected; " +
			"Strict policy kept on 2 bindings: the exec restart fence refuses Strict to Audit for live containers until they restart; this agent keeps their last-good Strict exec routes, which serve while they attest"},
		{false, "Desired revision rejected; retaining existing last-good bindings; new bindings may be unprotected; " +
			"Strict to Audit refused for 2 live containers, and no Strict exec route of this agent serves them: the exec restart fence denies every exec in them until they restart"},
	} {
		c, backend, writer, client := setup(t, execPolicy("exec", api.ModeEnforce))
		probe := &reconcileFenceProbe{backend: backend}
		c.options.ExecFence = probe
		a, b := binding(), otherBinding()
		if err := c.Refresh(t.Context(), readBindings(a, b)); err != nil {
			t.Fatal(err)
		}
		probe.replaceError = keepsStrictRefusal(tc.bound)
		updatePolicy(t, client, execPolicy("exec", api.ModeAudit))
		if err := c.Refresh(t.Context(), readBindings(a, b)); err == nil {
			t.Fatal("refusal not reported")
		}
		if got := writer.reports["exec"].Status.Conditions[0].Message; got != tc.want {
			t.Fatalf("bound %v: message\n%q\nwant\n%q", tc.bound, got, tc.want)
		}
	}
}

// A keeps-Strict refusal next to another binding's failed publication keeps
// the generic message (which names the failure), exactly, and adds the
// refusal to it.
func TestExecFenceKeepsStrictNextToFailedReplaceKeepsGenericMessage(t *testing.T) {
	const want = "Desired revision rejected; retaining existing last-good bindings; new bindings may be unprotected; " + keepsStrictOwnedMessage
	c, backend, writer, client := setup(t, execPolicy("exec", api.ModeEnforce))
	probe := &reconcileFenceProbe{backend: backend}
	c.options.ExecFence = probe
	kept, failing := binding(), otherBinding()
	if err := c.Refresh(t.Context(), readBindings(kept, failing)); err != nil {
		t.Fatal(err)
	}
	probe.replaceErrors = map[string]error{bindingKey(kept): keepsStrictRefusal(true)}
	backend.failKeys = map[string]bool{bindingKey(failing): true}
	updatePolicy(t, client, execPolicy("exec", api.ModeAudit))
	if err := c.Refresh(t.Context(), readBindings(kept, failing)); err == nil {
		t.Fatal("failure not reported")
	}
	status := writer.reports["exec"].Status
	if got := status.Conditions[0].Message; got != want {
		t.Fatalf("message\n%q\nwant\n%q", got, want)
	}
	if !strings.Contains(status.Error, "candidate failed") {
		t.Fatalf("failed publication lost from the error: %q", status.Error)
	}
}

// A single keeps-Strict refusal keeps the message before it too, exactly:
// the generic one (section-less), or, with sections, the unconfirmed one (the
// held exec route is not attested by a committed publication).
func TestExecFenceKeepsStrictSingleBindingExactMessage(t *testing.T) {
	for _, withSections := range []bool{false, true} {
		generic := "Desired revision rejected; retaining existing last-good bindings; new bindings may be unprotected; "
		if withSections {
			generic = "Owned binding protection cannot be confirmed: a Strict binding with a fault fails closed (the workload may be over-blocked), other bindings may be unprotected; ownership retained only for recovery/cleanup; "
		}
		for _, bound := range []bool{true, false} {
			c, probe, writer, client := keepsStrictSetup(t, withSections)
			b := binding()
			if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
				t.Fatal(err)
			}
			probe.replaceError = keepsStrictRefusal(bound)
			updatePolicy(t, client, execPolicy("exec", api.ModeAudit))
			if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
				t.Fatal("refusal not reported")
			}
			want := generic + keepsStrictUnownedMessage
			if bound {
				want = generic + keepsStrictOwnedMessage
			}
			if got := writer.reports["exec"].Status.Conditions[0].Message; got != want {
				t.Fatalf("sections %v bound %v: message\n%q\nwant\n%q", withSections, bound, got, want)
			}
		}
	}
}

// An owned and bound Strict route that then fails its attestation in the
// same pass is refenced: the fence then denies every exec of the container,
// and the status says so, not that the route serves (sections and
// section-less).
func TestExecFenceKeepsStrictRefencedRouteIsNotOwned(t *testing.T) {
	for _, withSections := range []bool{false, true} {
		c, probe, writer, client := keepsStrictSetup(t, withSections)
		b := binding()
		if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
			t.Fatal(err)
		}
		probe.replaceError = keepsStrictRefusal(true)
		probe.backend.fail = true // the held route's attestation fails
		updatePolicy(t, client, execPolicy("exec", api.ModeAudit))
		if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
			t.Fatal("refusal not reported")
		}
		if len(probe.refenced) == 0 {
			t.Fatalf("sections %v: setup: the failed route was not refenced", withSections)
		}
		message := writer.reports["exec"].Status.Conditions[0].Message
		if strings.Contains(message, "Strict policy kept") || !strings.Contains(message, keepsStrictUnownedMessage) {
			t.Fatalf("sections %v: refenced route reported as serving: %q", withSections, message)
		}
	}
}

// An owned Strict route that fails its attestation and whose refence fails
// too: neither the route nor the fence's deny-all is established, so the
// status reports the protection unconfirmed, never that the fence denies
// every exec (sections and section-less).
func TestExecFenceKeepsStrictFailedRefenceIsUnknown(t *testing.T) {
	for _, withSections := range []bool{false, true} {
		c, probe, writer, client := keepsStrictSetup(t, withSections)
		b := binding()
		if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
			t.Fatal(err)
		}
		probe.replaceError = keepsStrictRefusal(true)
		probe.backend.fail = true // the held route's attestation fails
		probe.refenceError = errors.New("fence row write failed")
		updatePolicy(t, client, execPolicy("exec", api.ModeAudit))
		if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
			t.Fatal("refusal not reported")
		}
		if len(probe.refenced) == 0 {
			t.Fatalf("sections %v: setup: no refence was tried", withSections)
		}
		status := writer.reports["exec"].Status
		ready := status.Conditions[0]
		if ready.Reason != "ProtectionUnconfirmed" || strings.Contains(ready.Message, "denies every exec") ||
			strings.Contains(ready.Message, "Strict policy kept") || !strings.Contains(ready.Message, keepsStrictUnknownMessage) ||
			!strings.Contains(status.Error, "fence row write failed") {
			t.Fatalf("sections %v: failed refence reported as %q %q (error %q)", withSections, ready.Reason, ready.Message, status.Error)
		}
	}
}

// The fence could not be read when it refused Strict to Audit: whether a
// route serves the child or the fence denies its every exec is unknown, so
// the status claims neither.
func TestExecFenceKeepsStrictUnreadFenceIsUnknown(t *testing.T) {
	for _, withSections := range []bool{false, true} {
		c, probe, writer, client := keepsStrictSetup(t, withSections)
		b := binding()
		if err := c.Refresh(t.Context(), readBindings(b)); err != nil {
			t.Fatal(err)
		}
		probe.replaceError = fmt.Errorf("exec fence: %w", &ExecFenceKeepsStrictError{Unknown: true})
		updatePolicy(t, client, execPolicy("exec", api.ModeAudit))
		if err := c.Refresh(t.Context(), readBindings(b)); err == nil {
			t.Fatal("refusal not reported")
		}
		message := writer.reports["exec"].Status.Conditions[0].Message
		if strings.Contains(message, "denies every exec") || strings.Contains(message, "Strict policy kept") || !strings.Contains(message, keepsStrictUnknownMessage) {
			t.Fatalf("sections %v: unread fence reported as %q", withSections, message)
		}
	}
	// Counted forms: unknown refusals next to known ones.
	if got := keepsStrictMessage(1, 0, 2); !strings.HasPrefix(got, keepsStrictOwnedMessage+"; ") || !strings.Contains(got, "for 2 live containers whose exec protection is unknown") {
		t.Fatalf("mixed message %q", got)
	}
	unknown := &keepsStrictError{unknown: true, err: ErrExecFenceKeepsStrict}
	if o, u, n := countKeepsStrict(errors.Join(unknown, unknown)); o != 0 || u != 0 || n != 1 {
		t.Fatalf("unknown counted %d %d %d", o, u, n)
	}
}

// keepsStrictSetup is a controller with one Strict exec policy and the
// probe fence, over a section backend or a section-less one. The probe's
// backend is the exec backend either way.
func keepsStrictSetup(t *testing.T, withSections bool) (*Controller, *reconcileFenceProbe, *fakeWriter, *fake.FakeDynamicClient) {
	t.Helper()
	if withSections {
		c, probe, _, _, _, writer, client := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce))
		return c, probe, writer, client
	}
	c, backend, writer, client := setup(t, execPolicy("exec", api.ModeEnforce))
	probe := &reconcileFenceProbe{backend: backend}
	c.options.ExecFence = probe
	return c, probe, writer, client
}

// countKeepsStrict counts each refusal once, however often it is joined (a
// policy's failures may carry the same binding error more than once), and
// finds refusals under single wraps and joins.
func TestCountKeepsStrictCountsEachRefusalOnce(t *testing.T) {
	owned := &keepsStrictError{owned: true, err: ErrExecFenceKeepsStrict}
	unowned := &keepsStrictError{err: ErrExecFenceKeepsStrict}
	joined := errors.Join(owned, fmt.Errorf("exec section: %w", owned), &protectionError{errors.Join(unowned, unowned)}, errors.New("other"))
	if o, u, n := countKeepsStrict(joined); o != 1 || u != 1 || n != 0 {
		t.Fatalf("counted owned %d unowned %d, want 1 and 1", o, u)
	}
	if o, u, n := countKeepsStrict(errors.New("other")); o != 0 || u != 0 || n != 0 {
		t.Fatalf("counted owned %d unowned %d in an error without refusals", o, u)
	}
}

// A keeps-Strict refusal next to a refused section or a failed kernel
// runtime check: the section's or the check's reason names the cause, and
// the message keeps both that cause and the refusal. When the message is too
// long, the other cause is shortened, never the refusal.
func TestExecFenceKeepsStrictWithRefusedSectionOrKernelRuntime(t *testing.T) {
	c, _, _, _ := setup(t)
	withPrivilege := policy("policy", "ns")
	withPrivilege.Spec.Privilege = privilegeSection(api.ActionDeny)
	p := parseTypedPolicy(t, withPrivilege)
	b := binding()
	c.active[bindingKey(b)] = installed{binding: b, plan: Plan{Policies: []CompiledPolicy{{Identity: PolicyIdentity{UID: p.identity.UID, Generation: p.identity.Generation}, Revision: "r"}}}}
	refusal := fmt.Errorf("exec fence: %w", &keepsStrictError{owned: true, err: ErrExecFenceKeepsStrict})
	for _, tc := range []struct {
		name, reason, cause string
		arrange             func()
	}{
		{"refused section", "PrivilegeKernelUnqualified", "kernel check btf", func() {
			refused, _ := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, nil, &EnforcementUnavailableError{Section: "privilege", Reason: "PrivilegeKernelUnqualified", Detail: "kernel check btf"})
			c.backend = refused
			c.options.KernelRuntime = nil
		}},
		{"kernel runtime", "FtraceDisabled", "bindings are unprotected", func() {
			loaded, _ := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, &fakeBackend{plans: map[string]Plan{}}, nil)
			c.backend = loaded
			c.options.KernelRuntime = func(string) error {
				return &EnforcementUnavailableError{Section: "privilege", Reason: "FtraceDisabled", Detail: "kernel check ftrace: ftrace_enabled is 0"}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.arrange()
			ready := c.report(p, refusal).Status.Conditions[0]
			if ready.Reason != tc.reason || !strings.Contains(ready.Message, tc.cause) || !strings.HasSuffix(ready.Message, "; "+keepsStrictOwnedMessage) {
				t.Fatalf("reason %q message %q, want %q with %q and the keeps-Strict refusal", ready.Reason, ready.Message, tc.reason, tc.cause)
			}
		})
	}
	// An unreadable witness next to the refusal: the refusal is a real
	// fault, so the protection is lost, not merely unknown (never
	// WitnessUnknown, whose message would drop the refusal), and the
	// message keeps both.
	loaded, _ := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, &fakeBackend{plans: map[string]Plan{}}, nil)
	c.backend, c.options.KernelRuntime = loaded, nil
	witness := &protectionError{errors.Join(fmt.Errorf("%w: node witness: EIO", ErrWitnessUnknown), errProtectionUnconfirmed)}
	if ready := c.report(p, witness).Status.Conditions[0]; ready.Reason != "WitnessUnknown" {
		t.Fatalf("setup: an unreadable witness alone is %q", ready.Reason)
	}
	ready := c.report(p, errors.Join(witness, refusal)).Status.Conditions[0]
	if ready.Reason != "ProtectionUnconfirmed" || !strings.Contains(ready.Message, "protection cannot be confirmed") || !strings.HasSuffix(ready.Message, "; "+keepsStrictOwnedMessage) {
		t.Fatalf("witness and refusal: reason %q message %q", ready.Reason, ready.Message)
	}
	// An overlong cause is cut, the refusal is kept whole.
	c.options.KernelRuntime = func(string) error {
		return &EnforcementUnavailableError{Section: "privilege", Reason: "FtraceDisabled", Detail: strings.Repeat("x", 2*api.MaxStatusDiagnosticLength)}
	}
	r := c.report(p, refusal)
	ready = r.Status.Conditions[0]
	if !r.Status.Truncated || len([]rune(ready.Message)) > api.MaxStatusDiagnosticLength || !strings.HasSuffix(ready.Message, "; "+keepsStrictOwnedMessage) || ready.Reason != "FtraceDisabled" {
		t.Fatalf("overlong cause (truncated %v, %d runes): %+v", r.Status.Truncated, len([]rune(ready.Message)), ready)
	}
}
