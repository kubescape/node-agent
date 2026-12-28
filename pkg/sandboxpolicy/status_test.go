package sandboxpolicy

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
)

func TestStatusIdentityBoundsAndUnprotected(t *testing.T) {
	c, _, _, _ := setup(t)
	p := parseTypedPolicy(t, policy("policy", "ns"))
	r := c.report(p, errors.New(strings.Repeat("x", api.MaxStatusErrorLength+1)))
	if r.Name != api.NodeStatusName("policy", "node-uid") || r.Spec.PolicyRef.UID != "policy" || r.Spec.NodeRef.UID != "node-uid" || len(r.OwnerReferences) != 1 || r.OwnerReferences[0].UID != "policy" {
		t.Fatalf("identity/ownership: %+v", r)
	}
	if !r.Status.Truncated || len(r.Status.Error) != api.MaxStatusErrorLength || r.Status.Conditions[0].Status != metav1.ConditionFalse || !strings.Contains(r.Status.Conditions[0].Message, "no last-good") {
		t.Fatalf("incorrect failure: %+v", r.Status)
	}
	if r.Status.AppliedGeneration != 0 {
		t.Fatalf("applied generation %d with no installed binding", r.Status.AppliedGeneration)
	}
}

func parseTypedPolicy(t *testing.T, p *api.SandboxPolicy) desiredPolicy {
	t.Helper()
	raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(p)
	if err != nil {
		t.Fatal(err)
	}
	return parsePolicy(&unstructured.Unstructured{Object: raw})
}

func TestDynamicStatusWriterCreateHeartbeatAndIdentity(t *testing.T) {
	ctx := context.Background()
	c, _, _, client := setup(t)
	r := c.report(parseTypedPolicy(t, policy("policy", "ns")), nil)
	writer := DynamicStatusWriter{Client: client}
	if err := writer.WriteStatus(ctx, r); err != nil {
		t.Fatal(err)
	}
	current, err := client.Resource(NodeStatusGVR).Namespace("ns").Get(ctx, r.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var first api.SandboxPolicyNodeStatus
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(current.Object, &first); err != nil {
		t.Fatal(err)
	}
	r.Status.Conditions[0].LastTransitionTime = metav1.Now()
	if err := writer.WriteStatus(ctx, r); err != nil {
		t.Fatal(err)
	}
	current, err = client.Resource(NodeStatusGVR).Namespace("ns").Get(ctx, r.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var second api.SandboxPolicyNodeStatus
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(current.Object, &second); err != nil {
		t.Fatal(err)
	}
	if !first.Status.Conditions[0].LastTransitionTime.Equal(&second.Status.Conditions[0].LastTransitionTime) {
		t.Fatal("heartbeat changed transition timestamp")
	}
	r.Spec.NodeRef.UID = "other"
	if err := writer.WriteStatus(ctx, r); err == nil {
		t.Fatal("accepted different report identity")
	}
	for _, action := range client.Actions() {
		if action.GetVerb() == "update" && action.GetSubresource() != "status" {
			t.Fatal("updated spec/parent instead of status")
		}
	}
}

func TestAppliedGenerationIsOldestConfirmedBinding(t *testing.T) {
	c, _, _, _ := setup(t)
	p := parseTypedPolicy(t, policy("policy", "ns"))
	p.identity.Generation = 3
	installedAt := func(container string, generation int64, unconfirmed bool) {
		b := binding()
		b.ContainerID = container
		c.active[bindingKey(b)] = installed{binding: b, protectionUnconfirmed: unconfirmed, plan: Plan{Policies: []CompiledPolicy{{Identity: PolicyIdentity{UID: p.identity.UID, Generation: generation}, Revision: container}}}}
	}
	installedAt("new", 3, false)
	installedAt("old", 2, false)
	installedAt("unconfirmed", 1, true) // cannot vouch for it
	if r := c.report(p, nil); r.Status.AppliedGeneration != 2 || r.Status.Tier != "bpf-lsm" {
		t.Fatalf("status %+v, want applied generation 2", r.Status)
	}
	c.options.EnforcementUnavailable = &EnforcementUnavailableError{Section: "sandbox policy", Reason: "BPFLSMInactive", Detail: "BPF LSM is not active"}
	if r := c.report(p, nil); r.Status.AppliedGeneration != 0 || r.Status.Tier != "none" {
		t.Fatalf("status %+v, want no applied generation with tier none", r.Status)
	}
}

func TestRefusedPrivilegeKeepsTierOfActiveExecBindings(t *testing.T) {
	c, _, _, _ := setup(t)
	withPrivilege := policy("policy", "ns")
	withPrivilege.Spec.Privilege = privilegeSection(api.ActionDeny)
	p := parseTypedPolicy(t, withPrivilege)
	sections, _ := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, nil, nil) // PrivilegeNotConfigured
	c.backend = sections
	if r := c.report(p, nil); r.Status.Tier != "none" || r.Status.Conditions[0].Reason != "PrivilegeNotConfigured" {
		t.Fatalf("no active binding: %+v", r.Status)
	}
	b := binding()
	c.active[bindingKey(b)] = installed{binding: b, plan: Plan{Policies: []CompiledPolicy{{Identity: PolicyIdentity{UID: p.identity.UID, Generation: 1}, Revision: "r"}}}}
	if r := c.report(p, nil); r.Status.Tier != "bpf-lsm" || r.Status.Conditions[0].Reason != "PrivilegeNotConfigured" {
		t.Fatalf("last-good exec binding: %+v", r.Status)
	}
}

type podReportingBackend struct {
	fakeBackend
	pods, faulted []Plan
}

func (b *podReportingBackend) BoundPodPlans() (confirmed, faulted []Plan) { return b.pods, b.faulted }

// A pod binding whose slot has a fault cannot be confirmed: it never counts as
// enforcement, and the policy reports that protection is unconfirmed.
func TestFaultedPodBindingIsUnconfirmed(t *testing.T) {
	c, _, _, _ := setup(t)
	p := parseTypedPolicy(t, policy("policy", "ns"))
	p.identity.Generation = 3
	backend := &podReportingBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}}
	backend.faulted = []Plan{{Policies: []CompiledPolicy{{Identity: PolicyIdentity{UID: p.identity.UID, Generation: 3}}}}}
	c.backend = backend
	r := c.report(p, nil)
	if r.Status.AppliedGeneration != 0 || r.Status.Conditions[0].Status != metav1.ConditionFalse || r.Status.Conditions[0].Reason != "ProtectionUnconfirmed" {
		t.Fatalf("status %+v", r.Status)
	}
}

// A faulted pod binding is a known loss: an unreadable witness next to it does
// not turn the report into Unknown.
func TestFaultedPodBindingIsNotWitnessUnknown(t *testing.T) {
	c, _, _, _ := setup(t)
	p := parseTypedPolicy(t, policy("policy", "ns"))
	p.identity.Generation = 3
	backend := &podReportingBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}}
	backend.faulted = []Plan{{Policies: []CompiledPolicy{{Identity: PolicyIdentity{UID: p.identity.UID, Generation: 3}}}}}
	c.backend = backend
	failure := &protectionError{errors.Join(fmt.Errorf("%w: privilege slot 0 faults: EIO", ErrWitnessUnknown), errProtectionUnconfirmed)}
	r := c.report(p, failure)
	if r.Status.Conditions[0].Status != metav1.ConditionFalse || r.Status.Conditions[0].Reason != "ProtectionUnconfirmed" {
		t.Fatalf("status %+v", r.Status)
	}
}

// A pod cgroup binding enforces even when the container binding failed, so the
// report must not say that nothing enforces.
func TestPodBindingsCountAsEnforcement(t *testing.T) {
	c, _, _, _ := setup(t)
	p := parseTypedPolicy(t, policy("policy", "ns"))
	p.identity.Generation = 3
	backend := &podReportingBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}}
	backend.pods = []Plan{{Policies: []CompiledPolicy{
		{Identity: PolicyIdentity{UID: p.identity.UID, Generation: 2}, Revision: "r2"},
		{Identity: PolicyIdentity{UID: "other", Generation: 1}, Revision: "o"},
	}}}
	c.backend = backend
	r := c.report(p, errors.New("container binding refused"))
	if r.Status.AppliedGeneration != 2 || r.Status.Tier != "bpf-lsm" || !r.Status.Stale {
		t.Fatalf("status %+v", r.Status)
	}
	if strings.Contains(r.Status.Conditions[0].Message, "no last-good") {
		t.Fatalf("pod binding ignored: %q", r.Status.Conditions[0].Message)
	}
}

// Bindings on the desired generation are not stale, even when another binding
// failed; pod plans carry no revision, so ActiveRevision shows none.
func TestPartialFailureOnCurrentGenerationIsNotStale(t *testing.T) {
	c, _, _, _ := setup(t)
	p := parseTypedPolicy(t, policy("policy", "ns"))
	p.identity.Generation = 3
	backend := &podReportingBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}}
	backend.pods = []Plan{{Policies: []CompiledPolicy{{Identity: PolicyIdentity{UID: p.identity.UID, Generation: 3}}}}}
	c.backend = backend
	r := c.report(p, errors.New("exec binding refused"))
	if r.Status.Stale || r.Status.AppliedGeneration != 3 || r.Status.Conditions[0].Status != metav1.ConditionFalse {
		t.Fatalf("status %+v", r.Status)
	}
	// No binding failed to apply it, so the message names no failed count.
	if message := r.Status.Conditions[0].Message; message != "Desired revision applied on 1 binding(s); another step failed; see error" {
		t.Fatalf("message %q", message)
	}
	if active := r.Status.Conditions[1]; active.Type != "ActiveRevision" || active.Message != "generation=3 scope=subtree" {
		t.Fatalf("active revision %+v", active)
	}
}

// A partial apply names how many bindings enforce the desired generation and
// how many failed to apply it.
func TestPartialFailureCountsBindings(t *testing.T) {
	ctx := context.Background()
	c, b, w, _ := setup(t, policy("policy", "ns"))
	if err := c.InitialSync(ctx); err != nil {
		t.Fatal(err)
	}
	var bindings []Binding
	for i, id := range []string{"a", "b", "c"} {
		next := binding()
		next.ContainerID, next.CgroupID = id, uint64(20+i)
		bindings = append(bindings, next)
	}
	b.failKeys = map[string]bool{bindingKey(bindings[2]): true}
	if err := c.SetBindings(ctx, bindings); err == nil {
		t.Fatal("a failed binding is reported")
	}
	r := w.reports["policy"]
	if r.Status.Stale || r.Status.AppliedGeneration != 1 || r.Status.Conditions[0].Status != metav1.ConditionFalse {
		t.Fatalf("status %+v", r.Status)
	}
	if message := r.Status.Conditions[0].Message; !strings.Contains(message, "applied on 2 binding(s), failed on 1") {
		t.Fatalf("message %q", message)
	}
	// The next reconcile counts again; it does not add to the last one.
	if err := c.Reconcile(ctx); err == nil {
		t.Fatal("a failed binding is reported")
	}
	if message := w.reports["policy"].Status.Conditions[0].Message; !strings.Contains(message, "applied on 2 binding(s), failed on 1") {
		t.Fatalf("message after retry %q", message)
	}
	b.failKeys = nil
	if err := c.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if ready := w.reports["policy"].Status.Conditions[0]; ready.Status != metav1.ConditionTrue {
		t.Fatalf("ready %+v", ready)
	}
}

// Without BPF LSM the message names the node-wide cause, not the first
// section that also failed for it.
func TestNodeWideUnavailableMessageWins(t *testing.T) {
	c, _, _, _ := setup(t)
	withPrivilege := policy("policy", "ns")
	withPrivilege.Spec.Privilege = privilegeSection(api.ActionDeny)
	p := parseTypedPolicy(t, withPrivilege)
	c.options.EnforcementUnavailable = &EnforcementUnavailableError{Section: "sandbox policy", Reason: "BPFLSMInactive", Detail: "BPF LSM is not active"}
	section := &EnforcementUnavailableError{Section: "privilege", Reason: "BPFLSMInactive", Detail: "BPF LSM is not active"}
	r := c.report(p, section)
	if ready := r.Status.Conditions[0]; ready.Reason != "BPFLSMInactive" || !strings.HasPrefix(ready.Message, "sandbox policy enforcement") {
		t.Fatalf("ready %+v", ready)
	}
}

// A Strict binding refused because the container holds io_uring rings
// reports NotReady with the typed reason IoUringHeld (review 7).
func TestIoUringHeldRefusalIsReported(t *testing.T) {
	c, _, _, _ := setup(t)
	withPrivilege := policy("policy", "ns")
	withPrivilege.Spec.Privilege = privilegeSection(api.ActionDeny)
	p := parseTypedPolicy(t, withPrivilege)
	refused := errors.Join(errors.New("bind failed"), &BindingRefusedError{Section: "privilege", Reason: "IoUringHeld", Detail: "container c holds io_uring rings opened before its Strict binding"})
	r := c.report(p, refused)
	if ready := r.Status.Conditions[0]; ready.Status != metav1.ConditionFalse || ready.Reason != "IoUringHeld" || !strings.Contains(ready.Message, "io_uring") {
		t.Fatalf("ready %+v", ready)
	}
}

// An exec binding refused because the node has no free exec binding slot
// reports NotReady with the reason the shared engine names.
func TestExecBindingCapacityRefusalIsReported(t *testing.T) {
	c, _, _, _ := setup(t)
	p := parseTypedPolicy(t, policy("policy", "ns"))
	refused := errors.Join(errors.New("shared binding capacity exhausted"), &BindingRefusedError{Section: "exec", Reason: ExecBindingCapacityExhausted, Detail: "every exec binding slot of this node is in use"})
	r := c.report(p, refused)
	if ready := r.Status.Conditions[0]; ready.Status != metav1.ConditionFalse || ready.Reason != ExecBindingCapacityExhausted || !strings.Contains(ready.Message, "slot") {
		t.Fatalf("ready %+v", ready)
	}
}

// A refused exec adoption is terminal for the container: the backend
// returns the same typed error on every reconcile, and the Ready reason
// stays stable. Audit (nothing enforces, ProtectionUnconfirmed false) is
// ExecBindingTerminal and is never refenced; Strict (unconfirmed, the
// latched route fails closed) is ExecBindingTerminal too, Ready False, with
// its own message, and is refenced at each reconcile. A terminal error that
// is not Audit and not unconfirmed stays NotReady. The reason clears once
// the container is gone (it restarted: a new cgroup binds afresh).
func TestExecBindingTerminalReasonIsStable(t *testing.T) {
	for _, tc := range []struct {
		name        string
		audit       bool
		unconfirmed bool
		reason      string
	}{
		{"audit", true, false, ExecBindingTerminal},
		{"strict", false, true, ExecBindingTerminal},
		{"not audit, confirmed", false, false, "NotReady"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			c, b, w, _ := setup(t, policy("policy", "ns"))
			probe := &reconcileFenceProbe{backend: b}
			c.options.ExecFence = probe
			bound := binding()
			read := func(context.Context, func(Binding) bool) ([]Binding, error) { return []Binding{bound}, nil }
			b.failKeys = map[string]bool{bindingKey(bound): true}
			b.protectionUnconfirmed = tc.unconfirmed
			b.failErr = fmt.Errorf("exec section: %w", &ExecBindingTerminalError{Audit: tc.audit, Err: errors.New("publish route slot 1: Audit adoption refused (AdoptionCloneRefused)")})
			var first metav1.Condition
			for i := range 4 {
				if err := c.Refresh(ctx, read); err == nil {
					t.Fatal("a refused adoption is reported")
				}
				ready := w.reports["policy"].Status.Conditions[0]
				if i == 0 {
					first = ready
				}
				if ready.Status != metav1.ConditionFalse || ready.Reason != tc.reason || ready.Reason != first.Reason || ready.Message != first.Message {
					t.Fatalf("reconcile %d: ready %+v, first %+v", i, ready, first)
				}
				if strings.Contains(ready.Message, "exec coverage ended") != tc.audit {
					t.Fatalf("reconcile %d: message %q (audit %v)", i, ready.Message, tc.audit)
				}
				if refenced := len(probe.refenced); refenced != map[bool]int{true: i + 1, false: 0}[tc.unconfirmed] {
					t.Fatalf("reconcile %d: refenced %v (unconfirmed %v)", i, probe.refenced, tc.unconfirmed)
				}
			}
			if tc.audit && first.Message != "exec coverage ended for 1 running container(s) of this policy; it returns when they restart (kubectl rollout restart the workload)" {
				t.Fatalf("message %q", first.Message)
			}
			if !tc.audit && tc.unconfirmed && !strings.Contains(first.Message, "may fail closed (over-block)") {
				t.Fatalf("strict message %q", first.Message)
			}
			// The container is gone: nothing terminal is left to report.
			gone := func(context.Context, func(Binding) bool) ([]Binding, error) { return nil, nil }
			if err := c.Refresh(ctx, gone); err != nil {
				t.Fatal(err)
			}
			if ready := w.reports["policy"].Status.Conditions[0]; ready.Status != metav1.ConditionTrue || ready.Reason == ExecBindingTerminal {
				t.Fatalf("after the container is gone: ready %+v", ready)
			}
		})
	}
}

// ExecBindingTerminal counts the terminal containers of the policy, and
// names them only when they are its sole unconfirmed cause: another
// container of the policy unconfirmed for another reason keeps
// ProtectionUnconfirmed.
func TestExecBindingTerminalCountsContainers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		other  error
		reason string
	}{
		{"both terminal", nil, ExecBindingTerminal},
		{"one terminal, one unconfirmed otherwise", errors.New("instance externally stopped"), "ProtectionUnconfirmed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			c, b, w, _ := setup(t, policy("policy", "ns"))
			c.options.ExecFence = &reconcileFenceProbe{backend: b}
			first, second := binding(), binding()
			second.ContainerID, second.CgroupID, second.ContainerName = "container2", 13, "app2"
			read := func(context.Context, func(Binding) bool) ([]Binding, error) { return []Binding{first, second}, nil }
			b.failKeys = map[string]bool{bindingKey(first): true, bindingKey(second): true}
			b.protectionUnconfirmed = true
			terminal := 0
			b.failErrFor = func(key string) error {
				if tc.other != nil && key == bindingKey(second) {
					return tc.other
				}
				terminal++
				return fmt.Errorf("exec section: %w", &ExecBindingTerminalError{Err: fmt.Errorf("adoption refused (AdoptionIdentity) %d", terminal)})
			}
			if err := c.Refresh(ctx, read); err == nil {
				t.Fatal("a refused adoption is reported")
			}
			ready := w.reports["policy"].Status.Conditions[0]
			if ready.Status != metav1.ConditionFalse || ready.Reason != tc.reason {
				t.Fatalf("ready %+v, want %s", ready, tc.reason)
			}
			if tc.other == nil && !strings.Contains(ready.Message, "of 2 running container(s)") {
				t.Fatalf("message %q lacks the count", ready.Message)
			}
		})
	}
}

// IG's root contract adoption refusals (AdoptionUserNamespaceNotHost,
// AdoptionRootNotNamespaceRoot) reach the controller as the terminal error
// joined with the exec reason (igbackend's terminalBindingError). An
// Audit-only plan reports that reason as Ready (over ExecBindingTerminal);
// a Strict plan reports ProtectionUnconfirmed (the latched route fails
// closed) and is refenced, with IG's reason in status.error. Both are stable
// across refreshes.
func TestExecRootContractRefusalReadyReason(t *testing.T) {
	for igReason, reason := range map[string]string{"AdoptionUserNamespaceNotHost": "ExecUserNamespaceNotHost", "AdoptionRootNotNamespaceRoot": "ExecContainerRootMoved"} {
		for _, audit := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/audit=%v", igReason, audit), func(t *testing.T) {
				ctx := context.Background()
				c, b, w, _ := setup(t, policy("policy", "ns"))
				probe := &reconcileFenceProbe{backend: b}
				c.options.ExecFence = probe
				bound := binding()
				read := func(context.Context, func(Binding) bool) ([]Binding, error) { return []Binding{bound}, nil }
				class := map[bool]string{true: "Audit", false: "Strict"}[audit]
				ig := fmt.Errorf("publish route slot 0: %s adoption refused (%s) on slot 0 cgroup 19", class, igReason)
				b.failKeys = map[string]bool{bindingKey(bound): true}
				b.protectionUnconfirmed = !audit
				b.failErr = fmt.Errorf("exec section: %w", errors.Join(&ExecBindingTerminalError{Audit: audit, Err: ig},
					&BindingRefusedError{Section: "exec", Reason: reason, Detail: "IG refused the adoption; the binding is not published again until the container restarts"}))
				want := map[bool]string{true: reason, false: "ProtectionUnconfirmed"}[audit]
				for i := range 4 {
					if err := c.Refresh(ctx, read); err == nil {
						t.Fatal("a refused adoption is reported")
					}
					status := w.reports["policy"].Status
					ready := status.Conditions[0]
					if ready.Status != metav1.ConditionFalse || ready.Reason != want {
						t.Fatalf("reconcile %d: ready %+v, want %s", i, ready, want)
					}
					if audit && !strings.Contains(ready.Message, "until the container restarts") {
						t.Fatalf("reconcile %d: message %q", i, ready.Message)
					}
					if !strings.Contains(status.Error, igReason) {
						t.Fatalf("reconcile %d: status.error %q lacks %s", i, status.Error, igReason)
					}
					if refenced := len(probe.refenced); refenced != map[bool]int{true: 0, false: i + 1}[audit] {
						t.Fatalf("reconcile %d: refenced %v (audit %v)", i, probe.refenced, audit)
					}
				}
			})
		}
	}
}

// An Audit binding whose container holds io_uring rings opened before it
// binds, and the policy reports it: Degraded, reason IoUringHeld.
func TestIoUringHeldAuditIsReported(t *testing.T) {
	c, _, _, _ := setup(t)
	withPrivilege := policy("policy", "ns")
	withPrivilege.Spec.Privilege = privilegeSection(api.ActionDeny)
	p := parseTypedPolicy(t, withPrivilege)
	b := binding()
	c.active[bindingKey(b)] = installed{binding: b, ioUringHeld: true, plan: Plan{Policies: []CompiledPolicy{{Identity: PolicyIdentity{UID: p.identity.UID, Generation: p.identity.Generation}, Revision: "r"}}}}
	r := c.report(p, nil)
	for _, cond := range r.Status.Conditions {
		if cond.Type == "Degraded" {
			if cond.Status != metav1.ConditionTrue || cond.Reason != "IoUringHeld" || !strings.Contains(cond.Message, "io_uring") {
				t.Fatalf("degraded %+v", cond)
			}
			return
		}
	}
	t.Fatalf("no Degraded condition: %+v", r.Status.Conditions)
}

// On a kernel outside the section's list the privilege section is not loaded:
// a privilege policy is Ready False with the kernel check's reason, tier none,
// and nothing binds its privilege section.
func TestKernelRefusedSectionIsNotLoaded(t *testing.T) {
	c, _, _, _ := setup(t)
	withPrivilege := policy("policy", "ns")
	withPrivilege.Spec.Privilege = privilegeSection(api.ActionDeny)
	p := parseTypedPolicy(t, withPrivilege)
	sections, _ := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, nil, &EnforcementUnavailableError{Section: "privilege", Reason: "PrivilegeKernelUnqualified", Detail: "kernel check btf: unreadable BTF"})
	c.backend = sections
	r := c.report(p, nil)
	if r.Status.Conditions[0].Status != metav1.ConditionFalse || r.Status.Conditions[0].Reason != "PrivilegeKernelUnqualified" || r.Status.Tier != "none" {
		t.Fatalf("refused kernel: %s %+v", r.Status.Tier, r.Status.Conditions[0])
	}
	if res, err := sections.Replace(context.Background(), Binding{ContainerID: "c"}, sectionPlan("r", CompiledPolicy{Revision: "p", Privilege: privilegeSection(api.ActionDeny)})); err == nil || res.Committed {
		t.Fatalf("a refused section never binds: %+v %v", res, err)
	}
	// A selected container whose exec part committed without the refused
	// section is unconfirmed; the kernel check still names the cause.
	b := binding()
	c.active[bindingKey(b)] = installed{binding: b, protectionUnconfirmed: true, plan: Plan{Policies: []CompiledPolicy{{Identity: PolicyIdentity{UID: p.identity.UID, Generation: p.identity.Generation}, Revision: "r"}}}}
	if r := c.report(p, nil); r.Status.Conditions[0].Reason != "PrivilegeKernelUnqualified" || !r.Status.Stale {
		t.Fatalf("refused kernel with a selected container: %v %+v", r.Status.Stale, r.Status.Conditions[0])
	}
}

// The runtime check is skipped where nothing of the section is loaded or
// enforced: a policy that is off, or a node without BPF LSM.
func TestKernelRuntimeSkipped(t *testing.T) {
	c, _, _, _ := setup(t)
	withPrivilege := policy("policy", "ns")
	withPrivilege.Spec.Privilege = privilegeSection(api.ActionDeny)
	p := parseTypedPolicy(t, withPrivilege)
	sections, _ := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, &fakeBackend{plans: map[string]Plan{}}, nil)
	c.backend = sections
	c.options.KernelRuntime = func(string) error {
		t.Fatal("no runtime check expected")
		return nil
	}
	off := p
	off.spec.Mode = api.ModeOff
	c.report(off, nil)
	c.options.EnforcementUnavailable = &EnforcementUnavailableError{Section: "node", Reason: "BPFLSMInactive", Detail: "bpf is not an active LSM"}
	if r := c.report(p, nil); r.Status.Conditions[0].Reason != "BPFLSMInactive" {
		t.Fatalf("node without BPF LSM: %+v", r.Status.Conditions[0])
	}
}

// Hooks a loaded section's canary does not prove are in its policies'
// status: the ones no node can prove in the Ready message, the ones not
// proven on this node as Degraded (<Section>HooksUnproven). Ready stays
// True: the section enforces, part of it is not attested.
func TestHooksUnprovenInStatus(t *testing.T) {
	c, _, _, _ := setup(t)
	withPrivilege := policy("policy", "ns")
	withPrivilege.Spec.Privilege = privilegeSection(api.ActionDeny)
	p := parseTypedPolicy(t, withPrivilege)
	sections, _ := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, &fakeBackend{plans: map[string]Plan{}}, nil)
	c.backend = sections
	b := binding()
	c.active[bindingKey(b)] = installed{binding: b, plan: Plan{Policies: []CompiledPolicy{{Identity: PolicyIdentity{UID: p.identity.UID, Generation: p.identity.Generation}, Revision: "r"}}}}
	unproven := HooksUnproven{Always: map[string]string{"kernel_read_file": "no harmless trigger"}}
	c.options.HooksUnproven = func(section string) HooksUnproven {
		if section != SectionPrivilege {
			t.Fatalf("section %q", section)
		}
		return unproven
	}
	degraded := func(r *api.SandboxPolicyNodeStatus) *metav1.Condition {
		for i := range r.Status.Conditions {
			if r.Status.Conditions[i].Type == "Degraded" {
				return &r.Status.Conditions[i]
			}
		}
		return nil
	}
	r := c.report(p, nil)
	ready := r.Status.Conditions[0]
	if ready.Status != metav1.ConditionTrue || !strings.Contains(ready.Message, "privilege: kernel_read_file (no harmless trigger)") {
		t.Fatalf("always unproven: %+v", ready)
	}
	if d := degraded(r); d != nil {
		t.Fatalf("a hook no node proves made the policy Degraded: %+v", d)
	}
	unproven.Node = map[string]string{"cred_alloc_blank": "its call was refused (EPERM)"}
	r = c.report(p, nil)
	d := degraded(r)
	if r.Status.Conditions[0].Status != metav1.ConditionTrue || d == nil || d.Status != metav1.ConditionTrue || d.Reason != "PrivilegeHooksUnproven" ||
		!strings.Contains(d.Message, "cred_alloc_blank (its call was refused (EPERM))") {
		t.Fatalf("unproven on this node: %+v %+v", r.Status.Conditions[0], d)
	}
	// Not consulted for a policy that is off.
	off := p
	off.spec.Mode = api.ModeOff
	c.options.HooksUnproven = func(string) HooksUnproven {
		t.Fatal("no report expected")
		return HooksUnproven{}
	}
	c.report(off, nil)
}

// Ftrace off (or a livepatch) is re-read at every status write. While it fails,
// every binding of a loaded section is unprotected: Ready False with the
// check's reason, tier none and no applied generation.
func TestKernelRuntimeFailureIsUnprotected(t *testing.T) {
	c, _, _, _ := setup(t)
	withPrivilege := policy("policy", "ns")
	withPrivilege.Spec.Privilege = privilegeSection(api.ActionDeny)
	p := parseTypedPolicy(t, withPrivilege)
	sections, _ := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, &fakeBackend{plans: map[string]Plan{}}, nil)
	c.backend = sections
	b := binding()
	c.active[bindingKey(b)] = installed{binding: b, plan: Plan{Policies: []CompiledPolicy{{Identity: PolicyIdentity{UID: p.identity.UID, Generation: p.identity.Generation}, Revision: "r"}}}}
	calls := 0
	var fail error
	c.options.KernelRuntime = func(section string) error {
		calls++
		if section != "privilege" {
			t.Fatalf("section %q", section)
		}
		return fail
	}
	if r := c.report(p, nil); r.Status.Conditions[0].Status != metav1.ConditionTrue || r.Status.AppliedGeneration == 0 {
		t.Fatalf("ftrace on: %+v", r.Status)
	}
	fail = &EnforcementUnavailableError{Section: "privilege", Reason: "FtraceDisabled", Detail: "kernel check ftrace: ftrace_enabled is 0"}
	r := c.report(p, nil)
	ready := r.Status.Conditions[0]
	if ready.Status != metav1.ConditionFalse || ready.Reason != "FtraceDisabled" || !strings.Contains(ready.Message, "unprotected") || r.Status.Tier != "none" || r.Status.AppliedGeneration != 0 || !r.Status.Stale {
		t.Fatalf("ftrace off: %s %d %v %+v", r.Status.Tier, r.Status.AppliedGeneration, r.Status.Stale, ready)
	}
	fail = nil
	if r := c.report(p, nil); r.Status.Conditions[0].Status != metav1.ConditionTrue || calls != 3 {
		t.Fatalf("ftrace back on, checked at every write: calls=%d %+v", calls, r.Status.Conditions[0])
	}
	// A network-only policy runs the check for the network section.
	sections.WithNetwork(&fakeBackend{plans: map[string]Plan{}}, nil)
	netOnly := policy("net", "ns")
	netOnly.Spec.Network = netSpec(api.ActionDeny).Network
	fail = &EnforcementUnavailableError{Section: "network", Reason: "FtraceDisabled", Detail: "kernel check ftrace: ftrace_enabled is 0"}
	c.options.KernelRuntime = func(section string) error {
		calls++
		if section != SectionNetwork {
			t.Fatalf("section %q", section)
		}
		return fail
	}
	if r := c.report(parseTypedPolicy(t, netOnly), nil); r.Status.Conditions[0].Reason != "FtraceDisabled" || r.Status.Tier != "none" || calls != 4 {
		t.Fatalf("network ftrace off: calls=%d %s %+v", calls, r.Status.Tier, r.Status.Conditions[0])
	}
	// Privilege refused, network loaded: the network check still runs, and
	// names the cause.
	both := policy("both", "ns")
	both.Spec.Privilege = privilegeSection(api.ActionDeny)
	both.Spec.Network = netSpec(api.ActionDeny).Network
	refusedSections, _ := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, nil, &EnforcementUnavailableError{Section: "privilege", Reason: "PrivilegeKernelUnqualified", Detail: "kernel check btf"})
	refusedSections.WithNetwork(&fakeBackend{plans: map[string]Plan{}}, nil)
	c.backend = refusedSections
	if r := c.report(parseTypedPolicy(t, both), nil); r.Status.Conditions[0].Reason != "FtraceDisabled" || calls != 5 {
		t.Fatalf("privilege refused, network ftrace off: calls=%d %+v", calls, r.Status.Conditions[0])
	}
	c.backend = sections
	// A file-only policy runs the check for the file section (it also
	// covers the root barrier, which loads with it).
	sections.WithFile(&fakeBackend{plans: map[string]Plan{}}, nil)
	fileOnly := policy("file", "ns")
	fileOnly.Spec.File = fileSpec(api.ActionAllow).File
	c.options.KernelRuntime = func(section string) error {
		calls++
		if section != SectionFile {
			t.Fatalf("section %q", section)
		}
		return fail
	}
	if r := c.report(parseTypedPolicy(t, fileOnly), nil); r.Status.Conditions[0].Reason != "FtraceDisabled" || r.Status.Tier != "none" || r.Status.AppliedGeneration != 0 || !r.Status.Stale || calls != 6 {
		t.Fatalf("file ftrace off: calls=%d %+v", calls, r.Status)
	}
	// A file section refused at start is not loaded: its own reason, and
	// no runtime check for it.
	fileRefused, _ := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, nil, nil)
	fileRefused.WithFile(nil, &EnforcementUnavailableError{Section: "file", Reason: "FileKernelUnqualified", Detail: "kernel check release"})
	c.backend = fileRefused
	if r := c.report(parseTypedPolicy(t, fileOnly), nil); r.Status.Conditions[0].Reason != "FileKernelUnqualified" || r.Status.Tier != "none" || calls != 6 {
		t.Fatalf("file refused: calls=%d %s %+v", calls, r.Status.Tier, r.Status.Conditions[0])
	}
	c.backend = sections
	// A policy without a loaded section is not this check's to judge.
	execOnly := parseTypedPolicy(t, policy("exec", "ns"))
	c.report(execOnly, nil)
	if calls != 6 {
		t.Fatal("an exec-only policy runs no section kernel check")
	}
}

type helperReporter struct {
	fakeBackend
	plans  []Plan
	exempt uint64
	err    error
}

func (h *helperReporter) RuntimeHelperStatus() (bool, []Plan, uint64, error) {
	return true, h.plans, h.exempt, h.err
}

// A policy whose pod bindings carry the operator-enabled runtime helper
// exemption reports it, with the exempted execs; an unreadable count is
// Unknown.
func TestRuntimeHelperExemptionInStatus(t *testing.T) {
	c, _, _, _ := setup(t)
	pol := policy("policy", "ns")
	pol.Spec.Privilege = privilegeSection(api.ActionDeny)
	p := parseTypedPolicy(t, pol)
	r := &helperReporter{fakeBackend: fakeBackend{plans: map[string]Plan{}}, plans: []Plan{{Policies: []CompiledPolicy{{Identity: p.identity}}}}, exempt: 3}
	c.backend = r
	find := func() *metav1.Condition {
		for _, cond := range c.report(p, nil).Status.Conditions {
			if cond.Type == "RuntimeHelperExemption" {
				return &cond
			}
		}
		return nil
	}
	if cond := find(); cond == nil || cond.Status != metav1.ConditionTrue || !strings.Contains(cond.Message, "ExemptExecs=3") || !strings.Contains(cond.Message, "1 pod bindings") {
		t.Fatalf("exemption condition: %+v", cond)
	}
	r.err = errors.New("witness unreadable")
	if cond := find(); cond == nil || cond.Status != metav1.ConditionUnknown || cond.Reason != "WitnessUnknown" {
		t.Fatalf("unknown count: %+v", cond)
	}
}

// Exec failing after the privilege removal leaves a binding that runs neither
// plan: its old revision must not attest.
func TestSectionBackendPartialRemovalDoesNotAttest(t *testing.T) {
	exec := &fakeBackend{plans: map[string]Plan{}}
	privilege := &fakeBackend{plans: map[string]Plan{}}
	s, _ := NewSectionBackend(exec, privilege, nil)
	b := Binding{ContainerID: "c"}
	execPolicy := CompiledPolicy{Revision: "e", Exec: api.ExecSection{Default: api.ActionDeny}}
	privPolicy := CompiledPolicy{Revision: "p", Privilege: privilegeSection(api.ActionAllow)}
	if _, err := s.Replace(context.Background(), b, sectionPlan("r1", execPolicy, privPolicy)); err != nil {
		t.Fatal(err)
	}
	exec.fail = true
	execPolicy.Revision = "e2"
	execPolicy.Exec.Default = api.ActionAllow
	if r, err := s.Replace(context.Background(), b, sectionPlan("r2", execPolicy)); err == nil || !r.Committed || !r.ProtectionUnconfirmed {
		t.Fatalf("exec failure after the removal: %+v %v", r, err)
	}
	if s.Attest(context.Background(), b, "r1") == nil || s.Attest(context.Background(), b, "r2") == nil {
		t.Fatal("neither revision may attest after a partial removal")
	}
}

type rateBackend struct {
	fakeBackend
	report RateReport
}

func (r *rateBackend) SampleRates(time.Time) {}
func (r *rateBackend) PolicyRates(types.UID, time.Time) (RateReport, bool) {
	return r.report, true
}

// The runtime reporting rule: Ready (NotReady, Unknown) and its own
// Degraded condition.
func TestStatusFollowsReportingRule(t *testing.T) {
	c, _, _, _ := setup(t)
	pol := policy("policy", "ns")
	pol.Spec.Privilege = privilegeSection(api.ActionDeny)
	p := parseTypedPolicy(t, pol)
	r := &rateBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}}
	c.backend = r
	for name, tc := range map[string]struct {
		report           RateReport
		failure          error
		ready            metav1.ConditionStatus
		reason, degraded string
	}{
		"clean":                            {RateReport{}, nil, metav1.ConditionTrue, "Reconciled", "False"},
		"degraded":                         {RateReport{Degraded: true, Message: "privilege: 1"}, nil, metav1.ConditionTrue, "Reconciled", "True"},
		"rate":                             {RateReport{Degraded: true, NotReady: true}, nil, metav1.ConditionFalse, "FailClosedRate", "True"},
		"unknown":                          {RateReport{Unknown: errors.New("unreadable"), Degraded: true}, nil, metav1.ConditionUnknown, "WitnessUnknown", "Unknown"},
		"rate and unreadable rate counter": {RateReport{NotReady: true, Unknown: errors.New("unreadable")}, nil, metav1.ConditionFalse, "FailClosedRate", "Unknown"},
		"rate and unreadable slot witness": {RateReport{NotReady: true}, &protectionError{errors.Join(ErrWitnessUnknown, errProtectionUnconfirmed)}, metav1.ConditionFalse, "FailClosedRate", "False"},
		// Lost verdicts degrade, never make the policy not ready.
		"suppressed": {RateReport{Suppressed: 5, SuppressedNote: "privilege 5"}, nil, metav1.ConditionTrue, "Reconciled", "True"},
	} {
		r.report = tc.report
		conds := c.report(p, tc.failure).Status.Conditions
		var degraded string
		for _, cond := range conds {
			if cond.Type == "Degraded" {
				degraded = string(cond.Status)
			}
		}
		if conds[0].Status != tc.ready || conds[0].Reason != tc.reason || degraded != tc.degraded {
			t.Errorf("%s: Ready %s/%s Degraded %q, want %s/%s %q", name, conds[0].Status, conds[0].Reason, degraded, tc.ready, tc.reason, tc.degraded)
		}
	}
}

type restartBackend struct {
	fakeBackend
	adopted []AdoptedSlot
	restart []SectionRestart
}

func (r *restartBackend) Adopted() []AdoptedSlot            { return r.adopted }
func (r *restartBackend) RestartSurvival() []SectionRestart { return r.restart }

// Restart survival in status: AdoptedLastGood names the revision the adopted
// state enforces; past the settle deadline the policy is Degraded; a pinned
// link that is gone makes it Unknown; RestartSurvival names what survives a
// restart (exec does not) and a failed pin.
func TestStatusRestartSurvival(t *testing.T) {
	c, _, _, _ := setup(t)
	pol := policy("policy", "ns")
	pol.Spec.Privilege = privilegeSection(api.ActionDeny)
	p := parseTypedPolicy(t, pol)
	slot := AdoptedSlot{Section: SectionPrivilege, Slot: 5, Generation: 7, Digest: "d", Bindings: 1,
		Policies: []PolicyRevision{{Policy: p.identity, Revision: "r0"}}}
	r := &restartBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}}
	c.backend = r
	find := func(conds []metav1.Condition, kind string) *metav1.Condition {
		for i := range conds {
			if conds[i].Type == kind {
				return &conds[i]
			}
		}
		return nil
	}
	r.adopted = []AdoptedSlot{slot}
	conds := c.report(p, nil).Status.Conditions
	if a := find(conds, "AdoptedLastGood"); a == nil || a.Reason != "RestartAdopted" || !strings.Contains(a.Message, "revision=r0 generation=7 digest=d") || conds[0].Reason != "Reconciled" {
		t.Fatalf("adopted: %+v", conds)
	}
	slot.Degraded = true
	r.adopted = []AdoptedSlot{slot}
	conds = c.report(p, nil).Status.Conditions
	if a, d := find(conds, "AdoptedLastGood"), find(conds, "Degraded"); a == nil || a.Reason != "SettleDeadlinePassed" || d == nil || d.Status != metav1.ConditionTrue || d.Reason != "SettleDeadlinePassed" || conds[0].Status != metav1.ConditionTrue {
		t.Fatalf("past the deadline: %+v", conds)
	}
	slot.LinkError = errors.New("pinned link gone")
	r.adopted = []AdoptedSlot{slot}
	conds = c.report(p, nil).Status.Conditions
	if a := find(conds, "AdoptedLastGood"); a == nil || a.Status != metav1.ConditionUnknown || conds[0].Status != metav1.ConditionUnknown {
		t.Fatalf("a missing pinned link: %+v", conds)
	}
	r.adopted = nil
	// Review 8, S5: True only when every section the policy uses survives.
	for _, tc := range []struct {
		name    string
		restart []SectionRestart
		status  metav1.ConditionStatus
		reason  string
	}{
		{"privilege pinned, exec never", []SectionRestart{{Section: SectionPrivilege, Pinned: true}, {Section: "exec", Err: errExecNotPinned}}, metav1.ConditionFalse, "PartlyPinned"},
		{"privilege not pinned yet", []SectionRestart{{Section: SectionPrivilege}, {Section: "exec", Err: errExecNotPinned}}, metav1.ConditionUnknown, "PinPending"},
		{"only a pending section", []SectionRestart{{Section: SectionPrivilege}}, metav1.ConditionUnknown, "PinPending"},
		{"only exec", []SectionRestart{{Section: "exec", Err: errExecNotPinned}}, metav1.ConditionFalse, "NotPinned"},
	} {
		r.restart = tc.restart
		if rs := find(c.report(p, nil).Status.Conditions, "RestartSurvival"); rs == nil || rs.Status != tc.status || rs.Reason != tc.reason {
			t.Fatalf("%s: %+v", tc.name, rs)
		}
	}
	r.restart = []SectionRestart{{Section: SectionPrivilege, Pinned: true}}
	noExec := p
	noExec.spec.Exec = nil
	if rs := find(c.report(noExec, nil).Status.Conditions, "RestartSurvival"); rs == nil || rs.Status != metav1.ConditionTrue || rs.Reason != "Pinned" || !strings.Contains(rs.Message, "privilege") {
		t.Fatalf("every used section pinned: %+v", rs)
	}
	// A sources policy without an exec section publishes its imported exec
	// rules (carriesExec): exec is used, and it is never pinned (SUB-10631
	// review at bda13d0e).
	r.restart = []SectionRestart{{Section: SectionPrivilege, Pinned: true}, {Section: "exec", Err: errExecNotPinned}}
	sourced := noExec
	sourced.spec.Sources = []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}
	if rs := find(c.report(sourced, nil).Status.Conditions, "RestartSurvival"); rs == nil || rs.Status != metav1.ConditionFalse || rs.Reason != "PartlyPinned" {
		t.Fatalf("sources policy with a pinned section: %+v", rs)
	}
	r.restart = []SectionRestart{{Section: SectionPrivilege, Pinned: true}, {Section: "exec", Err: errExecNotPinned}}
	r.restart[0] = SectionRestart{Section: SectionPrivilege, Err: errors.New("bpffs full")}
	if rs := find(c.report(p, nil).Status.Conditions, "RestartSurvival"); rs == nil || rs.Status != metav1.ConditionFalse || rs.Reason != "PinFailed" {
		t.Fatalf("pin failed: %+v", rs)
	}
}

type restartRateBackend struct {
	restartBackend
	rates RateReport
}

func (r *restartRateBackend) SampleRates(time.Time) {}
func (r *restartRateBackend) PolicyRates(types.UID, time.Time) (RateReport, bool) {
	return r.rates, true
}

// Past the settle deadline, Degraded is True and keeps both messages: the
// deadline is the reason over suppressed verdicts and an unreadable counter;
// fail-closed checks stay the reason and the deadline note is added.
func TestStatusDeadlineAndRateDegraded(t *testing.T) {
	c, _, _, _ := setup(t)
	pol := policy("policy", "ns")
	pol.Spec.Privilege = privilegeSection(api.ActionDeny)
	p := parseTypedPolicy(t, pol)
	r := &restartRateBackend{restartBackend: restartBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}}}
	r.adopted = []AdoptedSlot{{Section: SectionPrivilege, Slot: 5, Generation: 7, Digest: "d", Bindings: 1, Degraded: true,
		Policies: []PolicyRevision{{Policy: p.identity, Revision: "r0"}}}}
	c.backend = r
	for _, tc := range []struct {
		name   string
		rates  RateReport
		reason string
		keep   string
	}{
		{"no rate finding", RateReport{}, "SettleDeadlinePassed", "settle deadline passed"},
		{"suppressed verdicts", RateReport{Suppressed: 9, SuppressedNote: "privilege 9"}, "SettleDeadlinePassed", "privilege 9"},
		{"unreadable counter", RateReport{Unknown: errors.New("counter read failed")}, "SettleDeadlinePassed", "counter read failed"},
		{"fail-closed checks", RateReport{Degraded: true, Message: "privilege: 1"}, "FailClosedRecent", "settle deadline passed"},
	} {
		r.rates = tc.rates
		var degraded *metav1.Condition
		for _, cond := range c.report(p, nil).Status.Conditions {
			if cond.Type == "Degraded" {
				degraded = &cond
			}
		}
		if degraded == nil || degraded.Status != metav1.ConditionTrue || degraded.Reason != tc.reason || !strings.Contains(degraded.Message, tc.keep) {
			t.Fatalf("%s: degraded %+v", tc.name, degraded)
		}
	}
}

// Every degraded entry the status writes has a status CRD effective value:
// the CRD refuses any other, and then every status write of the policy fails
// (pen-test pilot). An execMap-only enforce deny has no entry; the Ready
// message names it.
func TestStatusDegradedEffectiveIsCRDValue(t *testing.T) {
	c, _, _, _ := setup(t)
	spec := fileSpec(api.ActionAllow,
		fileRule("wx", api.ActionDeny, api.FileTarget{Access: []string{"execMap"}}),
		fileRule("hooks", api.ActionDeny, api.FileTarget{Access: []string{"write", "execMap"}, PathTarget: api.PathTarget{Path: []string{"/x/**"}}}))
	pol := policy("policy", "ns")
	pol.Spec.Mode, pol.Spec.File = spec.Mode, spec.File
	p := parseTypedPolicy(t, pol)
	if c.filePlans == nil {
		c.filePlans = map[types.UID]*FilePlan{}
	}
	c.filePlans[p.identity.UID] = translateFile(t, spec, nil)
	st := c.report(p, nil).Status
	var rules []string
	for _, d := range st.Degraded {
		rules = append(rules, d.Rule)
		if !slices.Contains([]string{"audit", "enforce", "tripwire"}, d.Effective) {
			t.Fatalf("degraded %s: effective %q is not a status CRD value", d.Rule, d.Effective)
		}
	}
	if !slices.Equal(rules, []string{"hooks"}) {
		t.Fatalf("degraded %v, want only hooks", rules)
	}
	if ready := st.Conditions[0]; ready.Reason != "NotEnforceable" || !strings.Contains(ready.Message, "execMap deny is not enforced at all") {
		t.Fatalf("ready %+v", ready)
	}
}

// Denies with no verdict event: Degraded VerdictsSuppressed, with the count
// and the sections, said to be node-wide per section; with fail-closed checks
// in the window the stronger reason stays and the note is added.
func TestDegradedVerdictsSuppressed(t *testing.T) {
	c := degradedCondition(RateReport{Suppressed: 507, SuppressedNote: "privilege 500, file 7"})
	if c.Status != metav1.ConditionTrue || c.Reason != "VerdictsSuppressed" ||
		!strings.Contains(c.Message, "507") || !strings.Contains(c.Message, "privilege 500, file 7") ||
		!strings.Contains(c.Message, "node-wide per section, not per policy") || !strings.Contains(c.Message, "enforcement unchanged") {
		t.Fatalf("suppressed: %+v", c)
	}
	c = degradedCondition(RateReport{Degraded: true, Message: "privilege: 1", Suppressed: 3, SuppressedNote: "network 3"})
	if c.Reason != "FailClosedRecent" || !strings.Contains(c.Message, "network 3") {
		t.Fatalf("fail-closed and suppressed: %+v", c)
	}
	if c := degradedCondition(RateReport{}); c.Status != metav1.ConditionFalse || strings.Contains(c.Message, "no verdict") {
		t.Fatalf("clean: %+v", c)
	}
	// An unreadable verdict counter: the loss is unknown, never zero.
	c = degradedCondition(RateReport{SuppressedUnknown: "file"})
	if c.Status != metav1.ConditionUnknown || c.Reason != "VerdictLossUnknown" || !strings.Contains(c.Message, "cannot be counted") || !strings.Contains(c.Message, "file") {
		t.Fatalf("loss unknown: %+v", c)
	}
	c = degradedCondition(RateReport{Suppressed: 4, SuppressedNote: "network 4", SuppressedUnknown: "file"})
	if c.Reason != "VerdictsSuppressed" || !strings.Contains(c.Message, "network 4") || !strings.Contains(c.Message, "cannot be counted") {
		t.Fatalf("loss and unknown loss: %+v", c)
	}
}

// The CRD allows 8 conditions: a longer list keeps the most important ones,
// in order, and marks the report truncated.
func TestCapConditions(t *testing.T) {
	var conds []metav1.Condition
	for _, typ := range []string{"Ready", "ActiveRevision", "NetworkNotEnforced", "FileNotEnforced", "IdentityNotEnforced", "AdoptedLastGood", "RuntimeHelperExemption", "RestartSurvival", "Degraded"} {
		conds = append(conds, metav1.Condition{Type: typ})
	}
	got, cut := capConditions(conds)
	if !cut || len(got) != api.MaxStatusConditions || got[0].Type != "Ready" {
		t.Fatalf("cap: %v %+v", cut, got)
	}
	for _, c := range got {
		if c.Type == "ActiveRevision" {
			t.Fatalf("the lowest priority goes first: %+v", got)
		}
	}
	if same, cut := capConditions(conds[:3]); cut || len(same) != 3 {
		t.Fatal("a short list stays as it is")
	}
}

// With more reasons than the cap, ExecLoaderAllowed outranks ExecRootMismatch
// (a loader-allow notice must not be pushed out by the uncertainty detail).
func TestCapConditionsKeepsExecLoaderAllowedOverRootMismatch(t *testing.T) {
	var conds []metav1.Condition
	for _, typ := range []string{"ActiveRevision", "RuntimeHelperExemption", "ExecRootMismatch", "ExecMappingsNotEnforceable", "ExecLoaderAllowed", "IdentityNotEnforced", "FileNotEnforced", "NetworkNotEnforced", "RestartSurvival", "AdoptedLastGood", "Degraded", "Ready"} {
		conds = append(conds, metav1.Condition{Type: typ})
	}
	got, cut := capConditions(conds)
	if !cut || len(got) != api.MaxStatusConditions {
		t.Fatalf("cap: %v %+v", cut, got)
	}
	var loader, mismatch bool
	for _, c := range got {
		loader = loader || c.Type == "ExecLoaderAllowed"
		mismatch = mismatch || c.Type == "ExecRootMismatch"
	}
	if !loader || mismatch {
		t.Fatalf("ExecLoaderAllowed must survive and ExecRootMismatch go first: %+v", got)
	}
	// ExecMappingsNotEnforceable ranks below ExecLoaderAllowed, so it never
	// pushes it out. Both report an exec gap now, so both rank above the
	// restart durability conditions (Copilot round 5 review LOW): with
	// every condition present, those are cut first.
	if slices.Index(conditionPriority, "ExecMappingsNotEnforceable") < slices.Index(conditionPriority, "ExecLoaderAllowed") {
		t.Fatal("ExecMappingsNotEnforceable must rank below ExecLoaderAllowed")
	}
	var mappings, restart bool
	for _, c := range got {
		mappings = mappings || c.Type == "ExecMappingsNotEnforceable"
		restart = restart || c.Type == "RestartSurvival"
	}
	if !mappings || restart {
		t.Fatalf("an exec gap was cut while RestartSurvival survived: %+v", got)
	}
}

// conditionReasonSyntax is the API server's metav1.Condition reason syntax.
var conditionReasonSyntax = regexp.MustCompile(`^[A-Za-z]([A-Za-z0-9_,:]*[A-Za-z0-9_])?$`)

func TestBoundConditionReason(t *testing.T) {
	long := strings.Repeat("A", 60)
	for _, tc := range []struct {
		name, in, want string
		cut            bool
	}{
		{"single", "Reconciled", "Reconciled", false},
		{"list", "FailClosedRecent,WitnessUnknown", "FailClosedRecent,WitnessUnknown", false},
		{"leading empty item", ",VerdictEventLoss", "VerdictEventLoss", true},
		{"empty items", "A,,B,", "A,B", true},
		{"empty", "", "Unknown", true},
		{"malformed items", "Good,bad-item,1st,Also_Good", "Good,Also_Good", true},
		{"exactly at the bound", strings.Repeat("B", api.MaxStatusConditionKeyLength), strings.Repeat("B", api.MaxStatusConditionKeyLength), false},
		{"over the bound", strings.Repeat("B", api.MaxStatusConditionKeyLength+1), "Unknown", true},
		{"long first item and more", strings.Repeat("B", 127) + ",C", "More", true},
		{"fits", long + "," + long, long + "," + long, false},
		{"whole items dropped", long + "," + long + "," + long, long + "," + long + ",More", true},
		{"first item fits", strings.Repeat("C", 125) + ",D", strings.Repeat("C", 125) + ",D", false},
		{"first item and More", strings.Repeat("C", 120) + ",DDDDDDDDDD", strings.Repeat("C", 120) + ",More", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, cut := BoundConditionReason(tc.in)
			if got != tc.want || cut != tc.cut {
				t.Fatalf("got %q cut %v, want %q %v", got, cut, tc.want, tc.cut)
			}
			if len(got) > api.MaxStatusConditionKeyLength || !conditionReasonSyntax.MatchString(got) {
				t.Fatalf("out of schema: %q", got)
			}
		})
	}
	// Many reasons: whole items only, then More.
	var many []string
	for i := range 40 {
		many = append(many, fmt.Sprintf("Reason%02d", i))
	}
	got, cut := BoundConditionReason(strings.Join(many, ","))
	if !cut || len(got) > api.MaxStatusConditionKeyLength || !strings.HasSuffix(got, ",More") || !conditionReasonSyntax.MatchString(got) {
		t.Fatalf("many reasons %q", got)
	}
	for item := range strings.SplitSeq(strings.TrimSuffix(got, ",More"), ",") {
		if !slices.Contains(many, item) {
			t.Fatalf("cut item %q", item)
		}
	}
}

// The writer fits every condition into the schema and marks the status
// truncated.
func TestDynamicStatusWriterBoundsConditions(t *testing.T) {
	ctx := context.Background()
	c, _, _, client := setup(t)
	r := c.report(parseTypedPolicy(t, policy("policy", "ns")), nil)
	r.Status.Conditions = append(r.Status.Conditions, metav1.Condition{Type: "Degraded", Status: metav1.ConditionTrue, Reason: strings.Repeat("Reason,", 40) + ",", Message: strings.Repeat("m", 3000)})
	if err := (DynamicStatusWriter{Client: client}).WriteStatus(ctx, r); err != nil {
		t.Fatal(err)
	}
	current, err := client.Resource(NodeStatusGVR).Namespace("ns").Get(ctx, r.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var stored api.SandboxPolicyNodeStatus
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(current.Object, &stored); err != nil {
		t.Fatal(err)
	}
	if !stored.Status.Truncated {
		t.Fatal("truncation not reported")
	}
	for _, condition := range stored.Status.Conditions {
		if len(condition.Reason) > api.MaxStatusConditionKeyLength || !conditionReasonSyntax.MatchString(condition.Reason) || utf8.RuneCountInString(condition.Message) > api.MaxStatusDiagnosticLength {
			t.Fatalf("out of schema: %+v", condition)
		}
	}
	if r.Status.Conditions[len(r.Status.Conditions)-1].Message != strings.Repeat("m", 3000) {
		t.Fatal("caller's report mutated")
	}
}

func TestStatusAppliedGeneration(t *testing.T) {
	c, _, _, _ := setup(t)
	p := parseTypedPolicy(t, policy("policy", "ns"))
	p.identity.Generation = 3
	bind := func(key string, generation int64, unconfirmed bool) {
		identity := p.identity
		identity.Generation = generation
		c.active[key] = installed{plan: Plan{Policies: []CompiledPolicy{{Identity: identity, Revision: fmt.Sprintf("r%d", generation)}}}, protectionUnconfirmed: unconfirmed}
	}
	other := p.identity
	other.UID, other.Generation = "other", 1

	if got := c.report(p, nil).Status.AppliedGeneration; got != 0 {
		t.Fatalf("no bindings: appliedGeneration %d, want absent", got)
	}
	c.active["other"] = installed{plan: Plan{Policies: []CompiledPolicy{{Identity: other, Revision: "o1"}}}}
	if got := c.report(p, nil).Status.AppliedGeneration; got != 0 {
		t.Fatalf("other policy's binding counted: appliedGeneration %d", got)
	}
	bind("a", 3, false)
	if got := c.report(p, nil).Status.AppliedGeneration; got != 3 {
		t.Fatalf("current binding: appliedGeneration %d, want 3", got)
	}
	bind("b", 2, false)
	if got := c.report(p, errors.New("rejected")).Status.AppliedGeneration; got != 2 {
		t.Fatalf("mixed bindings: appliedGeneration %d, want the oldest (2)", got)
	}
	bind("c", 1, true)
	if got := c.report(p, nil).Status.AppliedGeneration; got != 2 {
		t.Fatalf("unconfirmed binding counted: appliedGeneration %d, want 2", got)
	}
	delete(c.active, "a")
	delete(c.active, "b")
	if got := c.report(p, nil).Status.AppliedGeneration; got != 0 {
		t.Fatalf("only unconfirmed bindings: appliedGeneration %d, want absent", got)
	}
	delete(c.active, "c")
	bind("d", 4, false)
	if r := c.report(p, nil); r.Status.AppliedGeneration != 0 || r.Status.ObservedGeneration != 3 {
		t.Fatalf("installed generation above observed must be omitted (admission rejects it): %+v", r.Status)
	}
}

// The CRD admits appliedGeneration only if it is absent or at most
// observedGeneration; zero must reach the API server as an absent field, and a
// heartbeat must remove a previously stored value.
func TestDynamicStatusWriterOmitsZeroAppliedGeneration(t *testing.T) {
	ctx := context.Background()
	c, _, _, client := setup(t)
	r := c.report(parseTypedPolicy(t, policy("policy", "ns")), nil)
	writer := DynamicStatusWriter{Client: client}
	stored := func() map[string]any {
		t.Helper()
		current, err := client.Resource(NodeStatusGVR).Namespace("ns").Get(ctx, r.Name, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		status, _, _ := unstructured.NestedMap(current.Object, "status")
		return status
	}
	r.Status.AppliedGeneration = 1
	if err := writer.WriteStatus(ctx, r); err != nil {
		t.Fatal(err)
	}
	if got, ok := stored()["appliedGeneration"]; !ok || got != int64(1) {
		t.Fatalf("appliedGeneration not stored: %v", got)
	}
	r.Status.AppliedGeneration = 0
	if err := writer.WriteStatus(ctx, r); err != nil {
		t.Fatal(err)
	}
	if got, ok := stored()["appliedGeneration"]; ok {
		t.Fatalf("zero appliedGeneration stored as %v, want absent", got)
	}
}

// The identity section has no not-ready reason of its own: its deny default
// becomes file and network rules, whose reports decide.
func TestNotReadyFromSectionsOnly(t *testing.T) {
	if reason, message := notReady(nil, nil); reason != "" || message != "" {
		t.Fatalf("reason %q message %q", reason, message)
	}
	if reason, _ := notReady(nil, &NetworkReport{NotReady: "ClassUnresolved"}); reason != "ClassUnresolved" {
		t.Fatalf("reason %q", reason)
	}
}

// Review 8, S1: adopted bindings whose policies are all gone from the listed
// configuration are counted for the node (no policy status carries them).
func TestAdoptedWithoutPolicy(t *testing.T) {
	c, _, _, _ := setup(t)
	r := &restartBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}}
	c.backend = r
	if _, ok := c.AdoptedWithoutPolicy(); ok {
		t.Fatal("no configuration listed yet: the count is not known")
	}
	versions := map[types.UID]string{"live": "1"}
	c.configurationVersions.Store(&versions)
	r.adopted = []AdoptedSlot{
		{Section: SectionNetwork, Slot: 1, Bindings: 2, Policies: []PolicyRevision{{Policy: PolicyIdentity{UID: "gone"}}}},
		{Section: SectionNetwork, Slot: 2, Bindings: 3, Policies: []PolicyRevision{{Policy: PolicyIdentity{UID: "gone"}}, {Policy: PolicyIdentity{UID: "live"}}}},
		{Section: SectionFile, Slot: 1, Bindings: 4}, // no manifest: policies unknown
	}
	counts, ok := c.AdoptedWithoutPolicy()
	if !ok || counts[SectionNetwork] != 2 || counts[SectionFile] != 0 {
		t.Fatalf("counts %v %v", counts, ok)
	}
}

// Review 8, S3: a pinned set that could not be read is kept; its policies are
// not known, so every policy of its section reports it (Unknown).
func TestStatusUnreadablePinnedSet(t *testing.T) {
	c, _, _, _ := setup(t)
	pol := policy("policy", "ns")
	pol.Spec.Privilege = privilegeSection(api.ActionDeny)
	p := parseTypedPolicy(t, pol)
	r := &restartBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}}
	c.backend = r
	r.adopted = []AdoptedSlot{{Section: SectionPrivilege, Unreadable: true, LinkError: errors.New("set-1 not validated: EIO")}}
	for _, cond := range c.report(p, nil).Status.Conditions {
		if cond.Type == "AdoptedLastGood" {
			if cond.Status != metav1.ConditionUnknown || !strings.Contains(cond.Message, "policies are not known") {
				t.Fatalf("unreadable set: %+v", cond)
			}
			r.adopted[0].Section = SectionNetwork
			for _, cond := range c.report(p, nil).Status.Conditions {
				if cond.Type == "AdoptedLastGood" {
					t.Fatalf("a set of another section must not show: %+v", cond)
				}
			}
			return
		}
	}
	t.Fatal("no AdoptedLastGood for an unreadable set")
}

// A slot with no manifest policies and an ordinary link error is not an
// unreadable set: it shows on no policy as "could not be read".
func TestStatusSlotWithoutPoliciesIsNotUnreadable(t *testing.T) {
	c, _, _, _ := setup(t)
	pol := policy("policy", "ns")
	pol.Spec.Privilege = privilegeSection(api.ActionDeny)
	p := parseTypedPolicy(t, pol)
	r := &restartBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}}
	c.backend = r
	r.adopted = []AdoptedSlot{{Section: SectionPrivilege, Slot: 3, Bindings: 1, LinkError: errors.New("pinned link gone")}}
	for _, cond := range c.report(p, nil).Status.Conditions {
		if cond.Type == "AdoptedLastGood" {
			t.Fatalf("a slot of no known policy must not show: %+v", cond)
		}
	}
}

// A binding whose image-only exec section runs without the
// executable-mapping gate (no image index): the policy reports it, and stays
// Ready.
func TestExecMappingsNotEnforceableIsReported(t *testing.T) {
	c, _, _, _ := setup(t)
	p := parseTypedPolicy(t, policy("policy", "ns"))
	b := binding()
	// The flag is the exec route's: the policy is on it (an exec section).
	compiled := CompiledPolicy{Identity: PolicyIdentity{UID: p.identity.UID, Generation: p.identity.Generation}, Revision: "r"}
	compiled.Exec.Default = "allow"
	c.active[bindingKey(b)] = installed{binding: b, execMappingsNotEnforceable: true, plan: Plan{Policies: []CompiledPolicy{compiled}}}
	r := c.report(p, nil)
	found := false
	for _, cond := range r.Status.Conditions {
		if cond.Type == "ExecMappingsNotEnforceable" {
			found = true
			if cond.Status != metav1.ConditionTrue || cond.Reason != "NoImageIndex" || !strings.Contains(cond.Message, "mappings: NotEnforceable (no image index)") || !strings.Contains(cond.Message, "1 binding") {
				t.Fatalf("condition %+v", cond)
			}
		}
	}
	if !found {
		t.Fatalf("no ExecMappingsNotEnforceable condition: %+v", r.Status.Conditions)
	}
	if ready := r.Status.Conditions[0]; ready.Type != "Ready" || ready.Status != metav1.ConditionTrue {
		t.Fatalf("ready %+v", ready)
	}
	// A policy without an exec section on the same binding: no condition.
	noExec := parseTypedPolicy(t, policy("policy", "ns"))
	noExec.spec.Exec, noExec.spec.Sources = nil, nil
	for _, cond := range c.report(noExec, nil).Status.Conditions {
		if cond.Type == "ExecMappingsNotEnforceable" {
			t.Fatalf("condition on a policy without an exec section %+v", cond)
		}
	}
	// Without the flag: no condition.
	c.active[bindingKey(b)] = installed{binding: b, plan: c.active[bindingKey(b)].plan}
	for _, cond := range c.report(p, nil).Status.Conditions {
		if cond.Type == "ExecMappingsNotEnforceable" {
			t.Fatalf("unexpected condition %+v", cond)
		}
	}
}

// ExecPlanAuditOnly: every policy Audit with no Enforce exec rule; an empty
// plan, an Enforce policy or an Enforce rule is not Audit-only.
func TestExecPlanAuditOnly(t *testing.T) {
	audit := CompiledPolicy{Mode: api.ModeAudit, Exec: api.ExecSection{Rules: []api.ExecRule{{Rule: api.Rule{Name: "a", Action: api.ActionDeny, Mode: api.RuleAudit}}, {Rule: api.Rule{Name: "b", Action: api.ActionDeny}}}}}
	enforceRule := audit
	enforceRule.Exec.Rules = append(append([]api.ExecRule(nil), audit.Exec.Rules...), api.ExecRule{Rule: api.Rule{Name: "c", Action: api.ActionDeny, Mode: api.RuleEnforce}})
	enforce := CompiledPolicy{Mode: api.ModeEnforce}
	for _, tc := range []struct {
		name string
		plan Plan
		want bool
	}{
		{"empty", Plan{}, false},
		{"audit", Plan{Policies: []CompiledPolicy{audit}}, true},
		{"enforce rule", Plan{Policies: []CompiledPolicy{enforceRule}}, false},
		{"enforce policy", Plan{Policies: []CompiledPolicy{audit, enforce}}, false},
	} {
		if got := ExecPlanAuditOnly(tc.plan); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

type execRootBackend struct {
	fakeBackend
	report ExecRootReport
	ok     bool
	// byUID, when non-nil, reports per policy (an absent UID has no bindings).
	byUID map[types.UID]ExecRootReport
}

func (r *execRootBackend) ExecRootStatus(uid types.UID) (ExecRootReport, bool) {
	if r.byUID != nil {
		rep, ok := r.byUID[uid]
		return rep, ok
	}
	return r.report, r.ok
}

// The exec root anchor is reported in its own condition, never as a fault:
// Ready and Degraded are unchanged.
func TestStatusReportsExecRootMismatch(t *testing.T) {
	c, _, _, _ := setup(t)
	p := parseTypedPolicy(t, policy("policy", "ns"))
	r := &execRootBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}}
	c.backend = r
	for name, tc := range map[string]struct {
		report ExecRootReport
		ok     bool
		reason string // "": no condition
	}{
		"no binding":   {ExecRootReport{}, false, ""},
		"anchored":     {ExecRootReport{Bindings: 2}, true, ""},
		"mismatches":   {ExecRootReport{Bindings: 2, RootMismatches: 3}, true, "RootMismatch"},
		"not anchored": {ExecRootReport{Bindings: 2, Unanchored: 1}, true, "RootNotAnchored"},
	} {
		r.report, r.ok = tc.report, tc.ok
		conds := c.report(p, nil).Status.Conditions
		if conds[0].Status != metav1.ConditionTrue || conds[0].Reason != "Reconciled" {
			t.Errorf("%s: Ready %s/%s, want True/Reconciled", name, conds[0].Status, conds[0].Reason)
		}
		var got *metav1.Condition
		for i := range conds {
			if conds[i].Type == "ExecRootMismatch" {
				got = &conds[i]
			}
			if conds[i].Type == "Degraded" && conds[i].Status == metav1.ConditionTrue {
				t.Errorf("%s: root report made the policy Degraded", name)
			}
		}
		switch {
		case tc.reason == "" && got != nil:
			t.Errorf("%s: unexpected condition %+v", name, *got)
		case tc.reason != "" && (got == nil || got.Reason != tc.reason || got.Status != metav1.ConditionTrue):
			t.Errorf("%s: condition %+v, want reason %s", name, got, tc.reason)
		case tc.reason == "RootMismatch" && !strings.Contains(got.Message, "3 exec pass(es)"):
			t.Errorf("%s: message %q", name, got.Message)
		}
	}
}

// The own-limit and account-leak reports drive the per-policy Ready and
// Degraded: a Strict-class limit stays Ready with an ExecTaskLimit/ExecWorkLimit
// Degraded reason, an Audit-class limit is Ready False with the same reason, a
// leak is Ready False (ExecSlotLeak) in either class, and a leak wins over a
// limit. The class is the binding's (the report), not the policy's mode.
func TestStatusExecOwnLimitAndLeak(t *testing.T) {
	find := func(conds []metav1.Condition, typ string) *metav1.Condition {
		for i := range conds {
			if conds[i].Type == typ {
				return &conds[i]
			}
		}
		return nil
	}
	for _, tc := range []struct {
		name         string
		report       ExecRootReport
		wantReady    metav1.ConditionStatus
		wantReadyWhy string
		readyMsg     string
		degradedWhy  string // "" means no True Degraded condition expected
		degradedMsg  string
	}{
		{"strict task", ExecRootReport{Bindings: 1, TaskStrict: ExecLimitAgg{Count: 1, Used: 128, Limit: 128, Lead: "ns/p/c"}},
			metav1.ConditionTrue, "Reconciled", "", "ExecTaskLimit", "TASK own-limit (128 of 128) on ns/p/c"},
		{"strict task unreaped", ExecRootReport{Bindings: 1, TaskStrict: ExecLimitAgg{Count: 1, Used: 128, Limit: 128, Unreaped: 3}},
			metav1.ConditionTrue, "Reconciled", "", "ExecTaskLimit", "3 of the used slots belong to exited processes that the container's own parent did not reap"},
		{"strict work", ExecRootReport{Bindings: 1, WorkStrict: ExecLimitAgg{Count: 1, Used: 64, Limit: 64}},
			metav1.ConditionTrue, "Reconciled", "", "ExecWorkLimit", "WORK own-limit (64 of 64)"},
		{"audit task", ExecRootReport{Bindings: 1, TaskAudit: ExecLimitAgg{Count: 1, Used: 90, Limit: 128}},
			metav1.ConditionFalse, "ExecTaskLimit", "new processes and threads run without being checked", "", ""},
		{"audit work", ExecRootReport{Bindings: 1, WorkAudit: ExecLimitAgg{Count: 1, Used: 64, Limit: 64}},
			metav1.ConditionFalse, "ExecWorkLimit", "WORK own-limit (64 of 64)", "", ""},
		{"slot leak", ExecRootReport{Bindings: 1, SuspectedCharges: 2, SuspectedLeak: ExecLimitAgg{Count: 1, Lead: "ns/p/c"}},
			metav1.ConditionFalse, "ExecSlotLeak", "2 exec account charge(s) have no live owner on ns/p/c", "", ""},
		{"leak unreadable", ExecRootReport{Bindings: 1, UnreadableLeak: ExecLimitAgg{Count: 1, Lead: "ns/p/c"}},
			metav1.ConditionFalse, "ExecSlotLeak", "could not be checked on ns/p/c", "", ""},
		{"leak wins over audit limit", ExecRootReport{Bindings: 1, TaskAudit: ExecLimitAgg{Count: 1, Used: 1, Limit: 128}, SuspectedCharges: 1, SuspectedLeak: ExecLimitAgg{Count: 1, Lead: "ns/p/c"}},
			metav1.ConditionFalse, "ExecSlotLeak", "no live owner", "", ""},
		{"mixed strict task and audit work", ExecRootReport{Bindings: 2, TaskStrict: ExecLimitAgg{Count: 1, Used: 128, Limit: 128}, WorkAudit: ExecLimitAgg{Count: 1, Used: 64, Limit: 64}},
			metav1.ConditionFalse, "ExecWorkLimit", "", "ExecTaskLimit", "TASK own-limit"},
		{"strict stalled", ExecRootReport{Bindings: 1, StalledStrict: ExecLimitAgg{Count: 1, Used: 128, Limit: 128, Lead: "ns/p/c"}},
			metav1.ConditionTrue, "Reconciled", "", "ExecReaperStalled", "exec slot reaper was stalled on ns/p/c: the stall may be the cause, so this is not reported as the container's own limit"},
		{"audit stalled", ExecRootReport{Bindings: 1, StalledAudit: ExecLimitAgg{Count: 1, Lead: "ns/p/c"}},
			metav1.ConditionFalse, "ExecReaperStalled", "not reported as the container's own limit; new processes and threads run without being checked", "", ""},
		{"strict stalled next to a strict own limit", ExecRootReport{Bindings: 2, TaskStrict: ExecLimitAgg{Count: 1, Used: 128, Limit: 128}, StalledStrict: ExecLimitAgg{Count: 1}},
			metav1.ConditionTrue, "Reconciled", "", "ExecTaskLimit,ExecReaperStalled", "the stall may be the cause"},
		{"audit task held, count known", ExecRootReport{Bindings: 1, TaskAudit: ExecLimitAgg{Count: 1, Used: 40, Limit: 128, Held: 1, Running: 13}},
			metav1.ConditionFalse, "ExecTaskLimit", "13 tasks still running whose exec checks could not be verified (each thread counts); 1 exec binding(s) at the TASK own-limit (40 of 128); new processes", "", ""},
		{"audit task held, count unknown", ExecRootReport{Bindings: 1, TaskAudit: ExecLimitAgg{Count: 1, Used: 40, Limit: 128, Held: 1, RunningUnknown: 1}},
			metav1.ConditionFalse, "ExecTaskLimit", "tasks still running whose exec checks could not be verified (count unknown); 1 exec binding(s) at the TASK own-limit", "", ""},
		{"audit task held, count partly unknown", ExecRootReport{Bindings: 2, TaskAudit: ExecLimitAgg{Count: 2, More: 1, Held: 2, Running: 5, RunningUnknown: 1}},
			metav1.ConditionFalse, "ExecTaskLimit", "at least 5 tasks still running whose exec checks could not be verified (each thread counts; count unknown on 1 binding(s))", "", ""},
		{"audit stalled and held on the same binding", ExecRootReport{Bindings: 1, StalledAudit: ExecLimitAgg{Count: 1, Lead: "ns/p/c", Held: 1, Running: 7}},
			metav1.ConditionFalse, "ExecReaperStalled", "7 tasks still running whose exec checks could not be verified (each thread counts); 1 exec binding(s) refused new processes", "", ""},
		{"audit stalled and held, count unknown", ExecRootReport{Bindings: 1, StalledAudit: ExecLimitAgg{Count: 1, Held: 1, RunningUnknown: 1}},
			metav1.ConditionFalse, "ExecReaperStalled", "tasks still running whose exec checks could not be verified (count unknown); 1 exec binding(s) refused new processes", "", ""},
		{"audit stalled next to another held binding", ExecRootReport{Bindings: 2, StalledAudit: ExecLimitAgg{Count: 1, Lead: "ns/a/c"}, TaskAudit: ExecLimitAgg{Count: 1, Used: 40, Limit: 128, Lead: "ns/b/c", Held: 1, Running: 4}},
			metav1.ConditionFalse, "ExecReaperStalled", "4 tasks still running whose exec checks could not be verified (each thread counts); 1 exec binding(s) refused new processes", "", ""},
		{"audit stalled next to a held binding, count unknown", ExecRootReport{Bindings: 2, StalledAudit: ExecLimitAgg{Count: 1, Held: 1, Running: 2}, TaskAudit: ExecLimitAgg{Count: 1, Held: 1, RunningUnknown: 1}},
			metav1.ConditionFalse, "ExecReaperStalled", "at least 2 tasks still running whose exec checks could not be verified (each thread counts; count unknown on 1 binding(s))", "", ""},
		{"strict task with held fields unchanged", ExecRootReport{Bindings: 1, TaskStrict: ExecLimitAgg{Count: 1, Used: 128, Limit: 128, Held: 1, Running: 13, RunningUnknown: 1}},
			metav1.ConditionTrue, "Reconciled", "", "ExecTaskLimit", "TASK own-limit (128 of 128); a container's own share is full"},
		{"clean", ExecRootReport{Bindings: 1}, metav1.ConditionTrue, "Reconciled", "", "", ""},
	} {
		c, _, _, _ := setup(t)
		p := parseTypedPolicy(t, policy("policy", "ns"))
		c.backend = &execRootBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}, report: tc.report, ok: true}
		conds := c.report(p, nil).Status.Conditions
		ready := conds[0]
		if ready.Status != tc.wantReady || ready.Reason != tc.wantReadyWhy {
			t.Fatalf("%s: Ready %s/%s, want %s/%s", tc.name, ready.Status, ready.Reason, tc.wantReady, tc.wantReadyWhy)
		}
		if tc.readyMsg != "" && !strings.Contains(ready.Message, tc.readyMsg) {
			t.Fatalf("%s: Ready message %q, want %q", tc.name, ready.Message, tc.readyMsg)
		}
		deg := find(conds, "Degraded")
		switch {
		case tc.degradedWhy == "":
			if deg != nil && deg.Status == metav1.ConditionTrue {
				t.Fatalf("%s: unexpected Degraded %+v", tc.name, *deg)
			}
		default:
			if deg == nil || deg.Status != metav1.ConditionTrue || deg.Reason != tc.degradedWhy {
				t.Fatalf("%s: Degraded %+v, want reason %s", tc.name, deg, tc.degradedWhy)
			}
			if tc.degradedMsg != "" && !strings.Contains(deg.Message, tc.degradedMsg) {
				t.Fatalf("%s: Degraded message %q, want %q", tc.name, deg.Message, tc.degradedMsg)
			}
		}
		// An unknown count is never shown as 0, and Strict never names the
		// tasks whose checks could not be verified.
		if strings.Contains(ready.Message, " 0 tasks") || (deg != nil && strings.Contains(deg.Message, "could not be verified")) {
			t.Fatalf("%s: Ready %q Degraded %+v", tc.name, ready.Message, deg)
		}
		// No own-limit/leak case ever adds a legacy new condition type.
		for _, typ := range []string{"ExecTaskLimit", "ExecWorkLimit", "ExecSlotLeak", "TaskOwnLimit", "WorkOwnLimit"} {
			if find(conds, typ) != nil {
				t.Fatalf("%s: own-limit must not add a %q condition type (reason only)", tc.name, typ)
			}
		}
	}

	// A Strict binding refused during a stall, with free slots again inside
	// the 60 s window (the reaper resumed): the note reports the past
	// refusals and the processes refused then, never an ongoing block.
	{
		c, _, _, _ := setup(t)
		p := parseTypedPolicy(t, policy("policy", "ns"))
		c.backend = &execRootBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}, report: ExecRootReport{Bindings: 1, StalledStrict: ExecLimitAgg{Count: 1, Used: 3, Limit: 128, Lead: "ns/p/c"}}, ok: true}
		deg := find(c.report(p, nil).Status.Conditions, "Degraded")
		if deg == nil || deg.Reason != "ExecReaperStalled" {
			t.Fatalf("recovered stall: Degraded %+v, want ExecReaperStalled", deg)
		}
		for _, claim := range []string{"until the reaper resumes", "refused further", "is refused"} {
			if strings.Contains(deg.Message, claim) {
				t.Fatalf("recovered stall: Degraded message %q claims an ongoing block (%q)", deg.Message, claim)
			}
		}
		if !strings.Contains(deg.Message, "within the last 60 s") || !strings.Contains(deg.Message, "a process refused then stays refused until it exits") {
			t.Fatalf("recovered stall: Degraded message %q, want the past refusals and the processes refused then", deg.Message)
		}
	}

	// Non-interference: a protection failure (Ready not True) is never masked by
	// a leak report; the fence, start gate and a Fault reach the Ready decision
	// the same way (all set Ready != True before the override). A leak report
	// must also leave every other condition (what those subsystems produce)
	// exactly as it is: it only ever changes Ready and the Degraded condition.
	c, _, _, _ := setup(t)
	p := parseTypedPolicy(t, policy("policy", "ns"))
	back := &execRootBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}}
	c.backend = back
	failure := &protectionError{errors.Join(ErrWitnessUnknown, errProtectionUnconfirmed)}
	back.report, back.ok = ExecRootReport{}, false
	without := c.report(p, failure).Status.Conditions
	back.report, back.ok = ExecRootReport{Bindings: 1, SuspectedCharges: 5, SuspectedLeak: ExecLimitAgg{Count: 1}}, true
	with := c.report(p, failure).Status.Conditions
	ready := with[0]
	if ready.Status == metav1.ConditionTrue || ready.Reason == "ExecSlotLeak" {
		t.Fatalf("a leak must not override a non-Ready protection status: %s/%s", ready.Status, ready.Reason)
	}
	withOther, withoutOther := without[1:], with[1:]
	if len(withOther) != len(withoutOther) {
		t.Fatalf("a leak report changed the other conditions: %d vs %d", len(withoutOther), len(withOther))
	}
	for i := range withOther {
		if withOther[i].Type != withoutOther[i].Type || withOther[i].Reason != withoutOther[i].Reason || withOther[i].Message != withoutOther[i].Message {
			t.Fatalf("a leak report changed condition %q", withOther[i].Type)
		}
	}

	// A second policy with no bindings of its own stays Ready while the first
	// has a leak (the report is read per policy UID).
	c2, _, _, _ := setup(t)
	pA := parseTypedPolicy(t, policy("a", "ns"))
	pB := parseTypedPolicy(t, policy("b", "ns"))
	c2.backend = &execRootBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}, byUID: map[types.UID]ExecRootReport{pA.identity.UID: {Bindings: 1, SuspectedCharges: 1, SuspectedLeak: ExecLimitAgg{Count: 1}}}}
	if ra := c2.report(pA, nil).Status.Conditions[0]; ra.Status != metav1.ConditionFalse || ra.Reason != "ExecSlotLeak" {
		t.Fatalf("policy A should be ExecSlotLeak: %s/%s", ra.Status, ra.Reason)
	}
	if rb := c2.report(pB, nil).Status.Conditions[0]; rb.Status != metav1.ConditionTrue {
		t.Fatalf("policy B should stay Ready: %s/%s", rb.Status, rb.Reason)
	}
}

// The held count survives the stored message bound (BoundCondition, as the
// status writer applies it) with the longest Kubernetes names in the lead
// container (namespace 63, pod 253, container 63 characters).
func TestStatusExecHeldCountSurvivesBound(t *testing.T) {
	lead := strings.Repeat("n", 63) + "/" + strings.Repeat("p", 253) + "/" + strings.Repeat("c", 63)
	for _, tc := range []struct {
		name, reason, want string
		report             ExecRootReport
	}{
		{"stalled and held", "ExecReaperStalled", "7 tasks still running whose exec checks could not be verified (each thread counts)",
			ExecRootReport{Bindings: 1, StalledAudit: ExecLimitAgg{Count: 1, Used: 128, Limit: 128, Lead: lead, Held: 1, Running: 7}}},
		{"own limit held, partly unknown, with unreaped and WORK", "ExecTaskLimit", "at least 7 tasks still running whose exec checks could not be verified (each thread counts; count unknown on 1 binding(s))",
			ExecRootReport{Bindings: 3,
				TaskAudit: ExecLimitAgg{Count: 2, More: 1, Used: 40, Limit: 128, Unreaped: 9, Lead: lead, Held: 2, Running: 7, RunningUnknown: 1},
				WorkAudit: ExecLimitAgg{Count: 1, Used: 64, Limit: 64, Lead: lead}}},
	} {
		c, _, _, _ := setup(t)
		p := parseTypedPolicy(t, policy("policy", "ns"))
		c.backend = &execRootBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}, report: tc.report, ok: true}
		ready := c.report(p, nil).Status.Conditions[0]
		BoundCondition(&ready)
		if ready.Status != metav1.ConditionFalse || ready.Reason != tc.reason || !strings.Contains(ready.Message, tc.want) {
			t.Fatalf("%s: stored Ready %s/%s %q, want %q", tc.name, ready.Status, ready.Reason, ready.Message, tc.want)
		}
	}
}

// A binding that ended while its switch's outcome was unknown replaces only
// the generic "retaining existing last-good bindings" claim (its route may
// be Audit), whatever reason was chosen first, and keeps every other fact
// of the message.
//   - keeps-Audit: another binding's kept Audit route under a Strict edit
//     sets ExecModeSwitchRestartRequired before the switch parts; the
//     retaining claim must still go.
//   - applied in part, pending counts: facts about other bindings, kept.
func TestExecEndedUnknownReplacesOnlyRetainingClause(t *testing.T) {
	ended := &execModeSwitchState{reason: ExecModeSwitchRestartRequired, route: routeEndedUnknown}
	terminal := &ExecBindingTerminalError{Err: errors.New("shared binding withdrawn")}
	for _, tc := range []struct {
		name    string
		stale   bool
		failed  int
		failure error
		reason  string
		keep    string
	}{
		{"keeps-Audit refusal", true, 0, errors.Join(terminal, ended, &ExecKeepsAuditError{}), ExecModeSwitchRestartRequired, "Desired revision rejected; "},
		{"stale, NotReady", true, 0, errors.Join(terminal, ended), ExecModeSwitchRestartRequired, "new bindings may be unprotected"},
		{"applied in part", false, 1, errors.Join(terminal, ended), ExecModeSwitchRestartRequired, "Desired revision applied in part: applied on 1 binding(s), failed on 1"},
		{"pending count", true, 0, errors.Join(terminal, ended, &BindingPendingError{Containers: 2}), ExecModeSwitchRestartRequired, "2 live container(s) selected by policies on this node are not yet bound"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _, _, _ := setup(t)
			p := parseTypedPolicy(t, policy("policy", "ns"))
			generation := p.identity.Generation
			if tc.stale {
				generation--
			}
			b := binding()
			c.active[bindingKey(b)] = installed{binding: b, plan: Plan{Policies: []CompiledPolicy{{Identity: PolicyIdentity{UID: p.identity.UID, Generation: generation}, Revision: "r"}}}}
			if tc.failed > 0 {
				c.failedBindings = map[string]int{string(p.identity.UID): tc.failed}
			}
			ready := c.report(p, tc.failure).Status.Conditions[0]
			if ready.Status == metav1.ConditionTrue || ready.Reason != tc.reason || strings.Contains(ready.Message, retainingLastGoodClause) ||
				!strings.Contains(ready.Message, execEndedMayBeAuditPhrase) || !strings.Contains(ready.Message, tc.keep) {
				t.Fatalf("ready %s %s %q: want reason %s, no %q, keep %q and the may-be-Audit part", ready.Status, ready.Reason, ready.Message, tc.reason, retainingLastGoodClause, tc.keep)
			}
		})
	}
}

type execRootRateBackend struct {
	execRootBackend
	rates RateReport
}

func (r *execRootRateBackend) SampleRates(time.Time) {}
func (r *execRootRateBackend) PolicyRates(types.UID, time.Time) (RateReport, bool) {
	return r.rates, true
}

// A Strict own-limit next to another True Degraded cause keeps both reasons:
// a consumer filtering on ExecTaskLimit still finds it.
func TestStatusExecLimitReasonBesideOtherDegraded(t *testing.T) {
	c, _, _, _ := setup(t)
	p := parseTypedPolicy(t, policy("policy", "ns"))
	c.backend = &execRootRateBackend{
		execRootBackend: execRootBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}, ok: true,
			report: ExecRootReport{Bindings: 1, TaskStrict: ExecLimitAgg{Count: 1, Used: 128, Limit: 128, Lead: "ns/p/c"}}},
		rates: RateReport{Suppressed: 2, SuppressedNote: "privilege 2"},
	}
	var deg *metav1.Condition
	for _, cond := range c.report(p, nil).Status.Conditions {
		if cond.Type == "Degraded" {
			deg = &cond
		}
	}
	if deg == nil || deg.Status != metav1.ConditionTrue {
		t.Fatalf("Degraded %+v, want True", deg)
	}
	reasons := strings.Split(deg.Reason, ",")
	if !slices.Contains(reasons, "VerdictsSuppressed") || !slices.Contains(reasons, "ExecTaskLimit") {
		t.Fatalf("Degraded reason %q, want both VerdictsSuppressed and ExecTaskLimit", deg.Reason)
	}
	if !strings.Contains(deg.Message, "privilege 2") || !strings.Contains(deg.Message, "TASK own-limit") {
		t.Fatalf("Degraded message %q, want both causes", deg.Message)
	}
}

// With several bindings at the limit, the usage names the binding it belongs
// to and the unreaped count is the total across them, not the lead's share.
func TestStatusExecLimitUnreapedAcrossBindings(t *testing.T) {
	note := execLimitStrictNote(ExecRootReport{Bindings: 2, TaskStrict: ExecLimitAgg{Count: 2, Used: 0, Limit: 128, Unreaped: 6, Lead: "ns/a/c", More: 1}})
	for _, want := range []string{"ns/a/c uses 0 of 128", "6 used slots across these 2 bindings"} {
		if !strings.Contains(note, want) {
			t.Fatalf("note %q, want %q", note, want)
		}
	}
	if strings.Contains(note, "6 of the used slots") {
		t.Fatalf("note %q reads the total as the lead's share", note)
	}
	one := execLimitStrictNote(ExecRootReport{Bindings: 1, TaskStrict: ExecLimitAgg{Count: 1, Used: 128, Limit: 128, Unreaped: 3, Lead: "ns/p/c"}})
	if !strings.Contains(one, "(128 of 128) on ns/p/c") || !strings.Contains(one, "3 of the used slots") {
		t.Fatalf("single-binding note %q changed", one)
	}
}
