package sandboxpolicy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	filepolicy "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_file/policy"
	netpolicy "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_network/policy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
)

func privilegeSection(def api.Action) *api.PrivilegeSection {
	return &api.PrivilegeSection{Default: def, Rules: []api.PrivilegeRule{{Rule: api.Rule{Name: "no-mount", Action: api.ActionDeny}, Target: api.PrivilegeTarget{Syscall: []string{"mount"}}}}}
}

func sectionPlan(revision string, policies ...CompiledPolicy) Plan {
	return Plan{Revision: revision, Policies: policies}
}

func TestSectionBackendExecOnlyPlanIsUnchanged(t *testing.T) {
	exec, privilege := &fakeBackend{plans: map[string]Plan{}}, &fakeBackend{plans: map[string]Plan{}}
	s, err := NewSectionBackend(exec, privilege, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan := sectionPlan("aggregate", CompiledPolicy{Revision: "p1", Exec: api.ExecSection{Default: api.ActionDeny}})
	r, err := s.Replace(context.Background(), Binding{ContainerID: "c"}, plan)
	if err != nil || !r.Committed || r.ActiveRevision != "aggregate" {
		t.Fatalf("replace: %+v %v", r, err)
	}
	if got := exec.plans[bindingKey(Binding{ContainerID: "c"})]; got.Revision != "aggregate" {
		t.Fatalf("exec got %+v", got)
	}
	if privilege.replacements+privilege.withdrawals != 0 {
		t.Fatal("privilege backend must not be called for an exec-only plan")
	}
	if err := s.Attest(context.Background(), Binding{ContainerID: "c"}, "aggregate"); err != nil {
		t.Fatal(err)
	}
}

func TestSectionBackendSplitsAndKeepsUnchangedSection(t *testing.T) {
	exec, privilege := &fakeBackend{plans: map[string]Plan{}}, &fakeBackend{plans: map[string]Plan{}}
	s, _ := NewSectionBackend(exec, privilege, nil)
	b := Binding{ContainerID: "c"}
	execPolicy := CompiledPolicy{Revision: "e", Exec: api.ExecSection{Default: api.ActionDeny}}
	privPolicy := CompiledPolicy{Revision: "p", Privilege: privilegeSection(api.ActionAllow)}
	if _, err := s.Replace(context.Background(), b, sectionPlan("r1", execPolicy, privPolicy)); err != nil {
		t.Fatal(err)
	}
	if len(exec.plans[bindingKey(b)].Policies) != 1 || exec.plans[bindingKey(b)].Policies[0].Privilege != nil {
		t.Fatalf("exec plan %+v", exec.plans[bindingKey(b)])
	}
	if len(privilege.plans[bindingKey(b)].Policies) != 1 {
		t.Fatalf("privilege plan %+v", privilege.plans[bindingKey(b)])
	}
	// An exec-only change keeps the privilege revision: no privilege restart.
	execPolicy.Revision = "e2"
	execPolicy.Exec.Default = api.ActionAllow
	if _, err := s.Replace(context.Background(), b, sectionPlan("r2", execPolicy, privPolicy)); err != nil {
		t.Fatal(err)
	}
	if exec.replacements != 2 || privilege.replacements != 1 {
		t.Fatalf("exec %d privilege %d replacements", exec.replacements, privilege.replacements)
	}
	// Dropping the privilege policy withdraws only the privilege section.
	if _, err := s.Replace(context.Background(), b, sectionPlan("r3", execPolicy)); err != nil {
		t.Fatal(err)
	}
	if privilege.withdrawals != 1 || exec.withdrawals != 0 {
		t.Fatalf("withdrawals exec %d privilege %d", exec.withdrawals, privilege.withdrawals)
	}
}

// A failed section stays on its last-good plan and never blocks another
// section: exec commits, and the binding is owned but unconfirmed.
func TestSectionBackendPrivilegeFailureKeepsExec(t *testing.T) {
	exec, privilege := &fakeBackend{plans: map[string]Plan{}}, &fakeBackend{plans: map[string]Plan{}, fail: true}
	s, _ := NewSectionBackend(exec, privilege, nil)
	b := Binding{ContainerID: "c"}
	execPolicy := CompiledPolicy{Revision: "e", Exec: api.ExecSection{Default: api.ActionDeny}}
	r, err := s.Replace(context.Background(), b, sectionPlan("r1", execPolicy, CompiledPolicy{Revision: "p", Privilege: privilegeSection(api.ActionAllow)}))
	if err == nil || !strings.Contains(err.Error(), "privilege section") || !r.Committed || !r.ProtectionUnconfirmed {
		t.Fatalf("expected a partial commit naming privilege: %+v %v", r, err)
	}
	if _, ok := exec.plans[bindingKey(b)]; !ok || exec.withdrawals != 0 {
		t.Fatalf("exec must keep the desired plan: %+v withdrawals=%d", exec.plans, exec.withdrawals)
	}
	if s.Attest(context.Background(), b, "r1") == nil {
		t.Fatal("a partial commit must not attest")
	}
}

// Regression: a refused exec plan (no root barrier) must not keep the other
// sections from binding the pod, and the error names only exec. When exec
// accepts it later, the same plan commits in full.
func TestSectionBackendExecRefusedOtherSectionsCommit(t *testing.T) {
	exec := &fakeBackend{plans: map[string]Plan{}, fail: true}
	privilege, network := &fakeBackend{plans: map[string]Plan{}}, &fakeBackend{plans: map[string]Plan{}}
	s, _ := NewSectionBackend(exec, privilege, nil)
	s.WithNetwork(network, nil)
	b := Binding{ContainerID: "c"}
	p := CompiledPolicy{Identity: PolicyIdentity{UID: "1"}, Exec: api.ExecSection{Default: api.ActionDeny}, Privilege: privilegeSection(api.ActionDeny), Network: networkPlan()}
	r, err := s.Replace(context.Background(), b, sectionPlan("r1", p))
	if err == nil || !strings.Contains(err.Error(), "exec section") || strings.Contains(err.Error(), "privilege section") || strings.Contains(err.Error(), "network section") {
		t.Fatalf("the error must name exec only: %v", err)
	}
	if !r.Committed || !r.ProtectionUnconfirmed || r.ActiveRevision != "r1" {
		t.Fatalf("the other sections must commit, unconfirmed: %+v", r)
	}
	if len(privilege.plans[bindingKey(b)].Policies) != 1 || len(network.plans[bindingKey(b)].Policies) != 1 {
		t.Fatalf("privilege and network must bind: %+v %+v", privilege.plans, network.plans)
	}
	if s.Attest(context.Background(), b, "r1") == nil {
		t.Fatal("a partial commit must not attest")
	}
	// A retry that moves nothing stays unconfirmed.
	if r, err := s.Replace(context.Background(), b, sectionPlan("r1", p)); err == nil || r.Committed || !r.ProtectionUnconfirmed {
		t.Fatalf("a retry of a partial commit must stay unconfirmed: %+v %v", r, err)
	}
	exec.fail = false
	if r, err := s.Replace(context.Background(), b, sectionPlan("r1", p)); err != nil || !r.Committed || r.ProtectionUnconfirmed {
		t.Fatalf("the retry must commit in full: %+v %v", r, err)
	}
	if err := s.Attest(context.Background(), b, "r1"); err != nil {
		t.Fatal(err)
	}
	if privilege.replacements != 1 || network.replacements != 1 {
		t.Fatalf("the retry must not restart the committed sections: privilege %d network %d", privilege.replacements, network.replacements)
	}
}

// refusingBackend refuses every Replace with err, as the shared exec engine
// does at its binding limit.
type refusingBackend struct {
	*fakeBackend
	err error
}

func (b refusingBackend) Replace(context.Context, Binding, Plan) (ReplaceResult, error) {
	return ReplaceResult{}, b.err
}

// An exec binding refused at the node's binding limit names its reason only
// when nothing else of the policy bound: with another section committed the
// binding is partial, and ProtectionUnconfirmed (the safe direction) wins.
func TestSectionBackendExecCapacityReason(t *testing.T) {
	refused := errors.Join(errors.New("shared binding capacity exhausted"), &BindingRefusedError{Section: "exec", Reason: ExecBindingCapacityExhausted, Detail: "binding limit reached"})
	for _, tc := range []struct {
		name      string
		privilege *api.PrivilegeSection
		reason    string
	}{
		{"exec only", nil, ExecBindingCapacityExhausted},
		{"exec and privilege", privilegeSection(api.ActionDeny), "ProtectionUnconfirmed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _, _, _ := setup(t)
			s, err := NewSectionBackend(refusingBackend{&fakeBackend{plans: map[string]Plan{}}, refused}, &fakeBackend{plans: map[string]Plan{}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			c.backend = s
			withSections := policy("policy", "ns")
			withSections.Spec.Privilege = tc.privilege
			p := parseTypedPolicy(t, withSections)
			compiled := CompiledPolicy{Identity: PolicyIdentity{UID: p.identity.UID, Generation: p.identity.Generation}, Exec: api.ExecSection{Default: api.ActionDeny}, Privilege: tc.privilege}
			failure := c.replace(context.Background(), Binding{ContainerID: "c"}, sectionPlan("r1", compiled), nil)
			if failure == nil {
				t.Fatal("a refused exec binding must fail")
			}
			conds := c.report(p, failure).Status.Conditions
			ready := conds[0]
			if ready.Status != metav1.ConditionFalse || ready.Reason != tc.reason {
				t.Fatalf("ready %+v, want reason %s", ready, tc.reason)
			}
			// The slot holders reach the status either way (SUB-10935): in
			// Ready when it names the refusal, else in ExecBindingCapacity.
			var capacity *metav1.Condition
			for i := range conds {
				if conds[i].Type == "ExecBindingCapacity" {
					capacity = &conds[i]
				}
			}
			if tc.reason == ExecBindingCapacityExhausted {
				if capacity != nil || !strings.Contains(ready.Message, "binding limit reached") {
					t.Fatalf("ready %+v, capacity condition %+v", ready, capacity)
				}
			} else if capacity == nil || capacity.Reason != ExecBindingCapacityExhausted || capacity.Message != "binding limit reached" {
				t.Fatalf("capacity condition %+v in %+v", capacity, conds)
			}
		})
	}
}

// A terminal exec binding (IG refused its adoption or withdrew its route)
// names ExecBindingTerminal, with the container count and the restart
// action, under Audit and Strict, exec only and with another section
// committed. Ready stays False. When another section is unconfirmed too,
// ProtectionUnconfirmed wins (the safe direction), also on every retry.
func TestSectionBackendExecBindingTerminalReason(t *testing.T) {
	for _, tc := range []struct {
		name               string
		strict             bool
		privilege          *api.PrivilegeSection
		privilegeUnconfirm bool
		reason, message    string
	}{
		{"audit exec only", false, nil, false, ExecBindingTerminal, "exec coverage ended for 1 running container(s)"},
		{"strict exec only", true, nil, false, ExecBindingTerminal, "may fail closed (over-block)"},
		{"audit exec and privilege", false, privilegeSection(api.ActionDeny), false, ExecBindingTerminal, "exec coverage ended for 1 running container(s)"},
		{"strict exec and privilege", true, privilegeSection(api.ActionDeny), false, ExecBindingTerminal, "may fail closed (over-block)"},
		{"audit exec and unconfirmed privilege", false, privilegeSection(api.ActionDeny), true, "ProtectionUnconfirmed", ""},
		{"strict exec and unconfirmed privilege", true, privilegeSection(api.ActionDeny), true, "ProtectionUnconfirmed", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _, _, _ := setup(t)
			refused := fmt.Errorf("exec section: %w", &ExecBindingTerminalError{Audit: !tc.strict, Err: errors.New("adoption refused (AdoptionIdentity)")})
			// Strict: the latched route fails closed, unconfirmed (FullBackend).
			exec := &fakeBackend{plans: map[string]Plan{}, fail: true, failErr: refused, protectionUnconfirmed: tc.strict}
			s, err := NewSectionBackend(exec, &fakeBackend{plans: map[string]Plan{}, protectionUnconfirmed: tc.privilegeUnconfirm}, nil)
			if err != nil {
				t.Fatal(err)
			}
			c.backend = s
			withSections := policy("policy", "ns")
			withSections.Spec.Privilege = tc.privilege
			p := parseTypedPolicy(t, withSections)
			mode := api.ModeAudit
			if tc.strict {
				mode = api.ModeEnforce
			}
			compiled := CompiledPolicy{Identity: PolicyIdentity{UID: p.identity.UID, Generation: p.identity.Generation}, Mode: mode, Exec: api.ExecSection{Default: api.ActionDeny}, Privilege: tc.privilege}
			for i := range 3 {
				failure := c.replace(context.Background(), Binding{ContainerID: "c"}, sectionPlan("r1", compiled), nil)
				if failure == nil {
					t.Fatal("a refused exec binding must fail")
				}
				ready := c.report(p, failure).Status.Conditions[0]
				if ready.Status != metav1.ConditionFalse || ready.Reason != tc.reason || !strings.Contains(ready.Message, tc.message) {
					t.Fatalf("replace %d: ready %+v, want reason %s", i, ready, tc.reason)
				}
				if tc.reason == ExecBindingTerminal && !strings.Contains(ready.Message, "kubectl rollout restart the workload") {
					t.Fatalf("replace %d: message %q names no action", i, ready.Message)
				}
			}
		})
	}
}

func TestSectionBackendRejectsPrivilegeWithoutImage(t *testing.T) {
	s, _ := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, nil, nil)
	if _, err := s.Replace(context.Background(), Binding{}, sectionPlan("r", CompiledPolicy{Privilege: privilegeSection(api.ActionDeny)})); err == nil {
		t.Fatal("privilege must be rejected without a privilege backend")
	}
}

func TestCompileKeepsPrivilegeSection(t *testing.T) {
	spec := execSpec()
	spec.Privilege = privilegeSection(api.ActionAllow)
	got, err := Compile(context.Background(), PolicyIdentity{}, spec, api.PolicyClasses{}, Binding{}, nil)
	if err != nil || got.Privilege == nil || got.Privilege.Rules[0].Name != "no-mount" {
		t.Fatalf("compile: %+v %v", got.Privilege, err)
	}
	spec.Privilege.Default = "maybe"
	if _, err := Compile(context.Background(), PolicyIdentity{}, spec, api.PolicyClasses{}, Binding{}, nil); err == nil {
		t.Fatal("invalid privilege default accepted")
	}
}

func TestSectionBackendKeepsCommittedCleanupErrors(t *testing.T) {
	// Exec-only: the exec backend result passes through unchanged.
	exec := &fakeBackend{plans: map[string]Plan{}, postCommit: true}
	s, _ := NewSectionBackend(exec, &fakeBackend{plans: map[string]Plan{}}, nil)
	b := Binding{ContainerID: "c"}
	r, err := s.Replace(context.Background(), b, sectionPlan("r1", CompiledPolicy{Exec: api.ExecSection{Default: api.ActionDeny}}))
	if err == nil || !r.Committed || r.ActiveRevision != "r1" {
		t.Fatalf("exec-only cleanup error must stay committed: %+v %v", r, err)
	}
	// With privilege: a committed section with a cleanup error does not roll back.
	privilege := &fakeBackend{plans: map[string]Plan{}, postCommit: true}
	s, _ = NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, privilege, nil)
	r, err = s.Replace(context.Background(), b, sectionPlan("r2", CompiledPolicy{Privilege: privilegeSection(api.ActionAllow)}))
	if err == nil || !r.Committed || r.ActiveRevision != "r2" {
		t.Fatalf("privilege cleanup error must stay committed: %+v %v", r, err)
	}
}

func TestSectionBackendPrivilegeChangeKeepsExecRevision(t *testing.T) {
	exec, privilege := &fakeBackend{plans: map[string]Plan{}}, &fakeBackend{plans: map[string]Plan{}}
	s, _ := NewSectionBackend(exec, privilege, nil)
	b := Binding{ContainerID: "c"}
	p := CompiledPolicy{Revision: "v1", Exec: api.ExecSection{Default: api.ActionDeny}, Privilege: privilegeSection(api.ActionAllow)}
	if _, err := s.Replace(context.Background(), b, sectionPlan("r1", p)); err != nil {
		t.Fatal(err)
	}
	p.Revision = "v2" // the compiler's policy revision changes with the privilege section
	p.Privilege = privilegeSection(api.ActionDeny)
	if _, err := s.Replace(context.Background(), b, sectionPlan("r2", p)); err != nil {
		t.Fatal(err)
	}
	if exec.replacements != 1 || privilege.replacements != 2 {
		t.Fatalf("exec %d privilege %d replacements", exec.replacements, privilege.replacements)
	}
}

func TestSectionBackendSendsAllPrivilegePolicies(t *testing.T) {
	privilege := &fakeBackend{plans: map[string]Plan{}}
	s, _ := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, privilege, nil)
	b := Binding{ContainerID: "c"}
	p1 := CompiledPolicy{Identity: PolicyIdentity{UID: "1"}, Privilege: privilegeSection(api.ActionAllow)}
	p2 := CompiledPolicy{Identity: PolicyIdentity{UID: "2"}, Privilege: privilegeSection(api.ActionDeny)}
	if _, err := s.Replace(context.Background(), b, sectionPlan("r", p1, p2)); err != nil {
		t.Fatal(err)
	}
	if got := privilege.plans[bindingKey(b)]; len(got.Policies) != 2 {
		t.Fatalf("privilege plan %+v", got)
	}
}

type preparingBackend struct {
	fakeBackend
	prepared []Plan
	calls    int
	clears   int
}

func (p *preparingBackend) Prepare(_ context.Context, plans []Plan) error {
	p.prepared = plans
	p.calls++
	return nil
}

func (p *preparingBackend) ClearPrepared(context.Context) error {
	p.prepared = nil
	p.clears++
	return nil
}

func TestSectionBackendPassesPrepare(t *testing.T) {
	privilege := &preparingBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}}
	s, _ := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, privilege, nil)
	if err := s.Prepare(context.Background(), []Plan{sectionPlan("r", CompiledPolicy{Privilege: privilegeSection(api.ActionDeny)})}); err != nil || len(privilege.prepared) != 1 {
		t.Fatalf("prepare: %v %v", err, privilege.prepared)
	}
	// A section with no active policy is not prepared: privilege loads its
	// gadget on an empty prepare, which a network-only node must not do.
	privilege.prepared = nil
	network := &preparingBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}}
	s.WithNetwork(network, nil)
	plans := []Plan{sectionPlan("r", CompiledPolicy{Network: networkPlan()})}
	if err := s.PrepareSections(context.Background(), plans, map[string]bool{SectionNetwork: true}); err != nil || privilege.prepared != nil || len(network.prepared) != 1 {
		t.Fatalf("prepare sections: %v privilege=%v network=%v", err, privilege.prepared, network.prepared)
	}
}

func TestSectionBackendModeChangeReachesPrivilege(t *testing.T) {
	privilege := &fakeBackend{plans: map[string]Plan{}}
	s, _ := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, privilege, nil)
	b := Binding{ContainerID: "c"}
	p := CompiledPolicy{Mode: api.ModeAudit, Privilege: privilegeSection(api.ActionAllow)}
	if _, err := s.Replace(context.Background(), b, sectionPlan("r1", p)); err != nil {
		t.Fatal(err)
	}
	p.Mode = api.ModeEnforce
	if _, err := s.Replace(context.Background(), b, sectionPlan("r2", p)); err != nil {
		t.Fatal(err)
	}
	if privilege.replacements != 2 {
		t.Fatalf("mode change must replace the privilege instance, replacements=%d", privilege.replacements)
	}
}

func TestSectionBackendRetriesPrivilegeCleanup(t *testing.T) {
	privilege := &fakeBackend{plans: map[string]Plan{}}
	s, _ := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, privilege, nil)
	b := Binding{ContainerID: "c"}
	if _, err := s.Replace(context.Background(), b, sectionPlan("r1", CompiledPolicy{Privilege: privilegeSection(api.ActionAllow)})); err != nil {
		t.Fatal(err)
	}
	privilege.withdrawPostCommit = true
	r, err := s.Withdraw(context.Background(), b)
	if err == nil || !r.Committed {
		t.Fatalf("committed withdraw with cleanup error expected: %+v %v", r, err)
	}
	privilege.withdrawPostCommit = false
	if r, err = s.Withdraw(context.Background(), b); err != nil || !r.Committed || privilege.withdrawals != 2 {
		t.Fatalf("retry must reach the privilege backend: %+v %v withdrawals=%d", r, err, privilege.withdrawals)
	}
	if _, ok := s.active[bindingKey(b)]; ok {
		t.Fatal("state must be gone after a clean retry")
	}
}

func TestSectionBackendPartialWithdrawIsUnconfirmed(t *testing.T) {
	privilege := &fakeBackend{plans: map[string]Plan{}}
	s, _ := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, privilege, nil)
	b := Binding{ContainerID: "c"}
	p := CompiledPolicy{Exec: api.ExecSection{Default: api.ActionDeny}, Privilege: privilegeSection(api.ActionAllow)}
	if _, err := s.Replace(context.Background(), b, sectionPlan("r1", p)); err != nil {
		t.Fatal(err)
	}
	privilege.fail = true
	if r, _ := s.Withdraw(context.Background(), b); r.Committed || !r.ProtectionUnconfirmed {
		t.Fatalf("exec removed but privilege not: %+v", r)
	}
}

func TestControllerPrepareScheduled(t *testing.T) {
	ctx := context.Background()
	withPrivilege := policy("with-privilege", "ns")
	withPrivilege.Spec.Privilege = privilegeSection(api.ActionDeny)
	execOnly := policy("exec-only", "ns")
	c, _, _, _ := setup(t, withPrivilege, execOnly)
	preparer := &preparingBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}}
	c.backend = preparer
	if err := c.InitialSync(ctx); err != nil {
		t.Fatal(err)
	}
	template := binding()
	template.ContainerID, template.CgroupID = "", 0 // a scheduled pod: no runtime identity yet
	other := template
	other.Namespace = "elsewhere"
	if err := c.PrepareScheduled(ctx, []Binding{template, other}); err != nil {
		t.Fatal(err)
	}
	// The pod plan of the matching pod, then one plan per active policy.
	if len(preparer.prepared) != 2 {
		t.Fatalf("prepared %+v", preparer.prepared)
	}
	for _, plan := range preparer.prepared {
		if len(plan.Policies) != 1 || plan.Policies[0].Identity.Name != "with-privilege" {
			t.Fatalf("prepared %+v", preparer.prepared)
		}
	}
}

// Before any pod is scheduled, each active policy gets a plan with only that
// policy (its privilege and translated network sections), in UID order. A
// policy with no slot section, an off policy and an untranslated network
// section get none. Only combinations of one policy are prepared.
func TestControllerPrepareScheduledPolicyPlans(t *testing.T) {
	ctx := context.Background()
	priv := policy("b-priv", "ns")
	priv.Spec.Privilege = privilegeSection(api.ActionDeny)
	net := policy("a-net", "ns")
	net.Spec.Network = netSpec(api.ActionAllow, netRule("r", api.ActionDeny, api.NetworkTarget{CIDR: []string{"192.0.2.0/24"}})).Network
	both := policy("c-both", "ns")
	both.Spec.Privilege = privilegeSection(api.ActionAllow)
	both.Spec.Network = net.Spec.Network.DeepCopy()
	off := policy("d-off", "ns")
	off.Spec.Privilege = privilegeSection(api.ActionDeny)
	off.Spec.Mode = api.ModeOff
	untranslated := policy("e-untranslated", "ns")
	untranslated.Spec.Network = netSpec(api.ActionAllow, netRule("r", api.ActionDeny, api.NetworkTarget{CIDR: []string{"::ffff:0:0/80"}})).Network
	c, _, _, _ := setup(t, priv, net, both, off, untranslated, policy("exec-only", "ns"))
	preparer := &sectionPreparingBackend{preparingBackend: preparingBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}}}
	c.backend = preparer
	_ = c.InitialSync(ctx)
	if err := c.PrepareScheduled(ctx, nil); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, plan := range preparer.prepared {
		if len(plan.Policies) != 1 {
			t.Fatalf("a policy plan has one policy: %+v", plan)
		}
		p := plan.Policies[0]
		got = append(got, fmt.Sprintf("%s:%v:%v", p.Identity.Name, p.Privilege != nil, p.Network != nil))
	}
	if want := "a-net:false:true,b-priv:true:false,c-both:true:true"; strings.Join(got, ",") != want {
		t.Fatalf("policy plans %v, want %s", got, want)
	}
	if !preparer.active[SectionPrivilege] || !preparer.active[SectionNetwork] {
		t.Fatalf("active %v", preparer.active)
	}
}

type sectionPreparingBackend struct {
	preparingBackend
	active map[string]bool
}

func (p *sectionPreparingBackend) PrepareSections(_ context.Context, plans []Plan, active map[string]bool) error {
	p.prepared, p.active = plans, active
	p.calls++
	return nil
}

// The network section is active, so its gadget loads before any pod matches,
// only when a valid, not-off policy has a translated network section.
func TestControllerPrepareScheduledNetworkNeedsTranslation(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		mutate func(*api.SandboxPolicy)
		active bool
	}{
		{"translated", func(*api.SandboxPolicy) {}, true},
		{"not translated", func(p *api.SandboxPolicy) {
			p.Spec.Network.Rules[0].Target.CIDR = []string{"::ffff:0:0/80"}
		}, false},
		{"off", func(p *api.SandboxPolicy) { p.Spec.Mode = api.ModeOff }, false},
	} {
		net := policy("net", "ns")
		net.Spec.Network = netSpec(api.ActionAllow, netRule("r", api.ActionDeny, api.NetworkTarget{CIDR: []string{"192.0.2.0/24"}})).Network
		tc.mutate(net)
		c, _, _, _ := setup(t, net)
		preparer := &sectionPreparingBackend{preparingBackend: preparingBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}}}
		c.backend = preparer
		_ = c.InitialSync(ctx)
		// No pod is scheduled.
		if err := c.PrepareScheduled(ctx, nil); err != nil || preparer.calls != 1 {
			t.Fatalf("%s: %v calls=%d", tc.name, err, preparer.calls)
		}
		// A translated policy also gets its policy plan (no pod needed).
		if want := map[bool]int{true: 1, false: 0}[tc.active]; preparer.active[SectionNetwork] != tc.active || preparer.active[SectionPrivilege] || len(preparer.prepared) != want {
			t.Fatalf("%s: active=%v prepared=%+v", tc.name, preparer.active, preparer.prepared)
		}
	}
}

func TestPrivilegeUnavailableIsReportedAndRefused(t *testing.T) {
	ctx := context.Background()
	p := policy("with-privilege", "ns")
	p.Spec.Privilege = privilegeSection(api.ActionDeny)
	c, _, w, _ := setup(t, p)
	lsm := &EnforcementUnavailableError{Section: "privilege", Reason: "BPFLSMInactive", Detail: "BPF LSM is not active"}
	sections, _ := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, nil, lsm)
	c.backend = sections
	if err := c.InitialSync(ctx); err != nil && !errors.Is(err, lsm) {
		t.Fatalf("initial sync: %v", err)
	}
	report := w.reports[string(p.UID)]
	if report == nil || len(report.Status.Conditions) == 0 {
		t.Fatal("no status report")
	}
	ready := report.Status.Conditions[0]
	if ready.Status != metav1.ConditionFalse || ready.Reason != "BPFLSMInactive" {
		t.Fatalf("ready condition %+v", ready)
	}
	if report.Status.Tier != "none" {
		t.Fatalf("tier %q, want none", report.Status.Tier)
	}
	if _, err := sections.Replace(ctx, Binding{ContainerID: "c"}, sectionPlan("r", CompiledPolicy{Privilege: privilegeSection(api.ActionDeny)})); !errors.Is(err, lsm) {
		t.Fatalf("privilege binding must be refused: %v", err)
	}
}

func networkPlan() *NetworkPlan {
	return &NetworkPlan{Egress: netpolicy.Document{Version: 1, Policy: netpolicy.Policy{Mode: "enforce", Egress: netpolicy.Section{Default: "allow"}}}}
}

func TestSectionBackendRoutesNetworkSection(t *testing.T) {
	exec, privilege, network := &fakeBackend{plans: map[string]Plan{}}, &fakeBackend{plans: map[string]Plan{}}, &fakeBackend{plans: map[string]Plan{}}
	s, _ := NewSectionBackend(exec, privilege, nil)
	s.WithNetwork(network, nil)
	b := Binding{ContainerID: "c"}
	p := CompiledPolicy{Identity: PolicyIdentity{UID: "1"}, Exec: api.ExecSection{Default: api.ActionDeny}, Network: networkPlan()}
	if _, err := s.Replace(context.Background(), b, sectionPlan("r1", p)); err != nil {
		t.Fatal(err)
	}
	if got := network.plans[bindingKey(b)]; len(got.Policies) != 1 || got.Policies[0].Network == nil {
		t.Fatalf("network plan %+v", got)
	}
	if got := exec.plans[bindingKey(b)]; len(got.Policies) != 1 || got.Policies[0].Network != nil {
		t.Fatalf("exec plan must not carry the network section: %+v", got)
	}
	if privilege.replacements != 0 {
		t.Fatal("privilege backend must not be called")
	}
	if err := s.Attest(context.Background(), b, "r1"); err != nil {
		t.Fatal(err)
	}
	// A network change keeps the exec revision.
	p.Network = networkPlan()
	p.Network.Egress.Policy.Egress.Default = "deny"
	if _, err := s.Replace(context.Background(), b, sectionPlan("r2", p)); err != nil || exec.replacements != 1 || network.replacements != 2 {
		t.Fatalf("exec %d network %d replacements, %v", exec.replacements, network.replacements, err)
	}
	if r, err := s.Withdraw(context.Background(), b); err != nil || !r.Committed || network.withdrawals != 1 || len(s.active) != 0 {
		t.Fatalf("withdraw %+v %v", r, err)
	}
}

func TestSectionBackendNetworkFailureKeepsOtherSections(t *testing.T) {
	exec, privilege, network := &fakeBackend{plans: map[string]Plan{}}, &fakeBackend{plans: map[string]Plan{}}, &fakeBackend{plans: map[string]Plan{}, fail: true}
	s, _ := NewSectionBackend(exec, privilege, nil)
	s.WithNetwork(network, nil)
	b := Binding{ContainerID: "c"}
	p := CompiledPolicy{Identity: PolicyIdentity{UID: "1"}, Exec: api.ExecSection{Default: api.ActionDeny}, Privilege: privilegeSection(api.ActionAllow), Network: networkPlan()}
	r, err := s.Replace(context.Background(), b, sectionPlan("r1", p))
	if err == nil || !strings.Contains(err.Error(), "network section") || !r.Committed || !r.ProtectionUnconfirmed {
		t.Fatalf("expected a partial commit naming network: %+v %v", r, err)
	}
	if len(exec.plans)+len(privilege.plans) != 2 || exec.withdrawals+privilege.withdrawals != 0 {
		t.Fatalf("exec and privilege must keep the desired plan: exec %+v privilege %+v", exec.plans, privilege.plans)
	}
}

func TestSectionBackendRejectsNetworkWithoutImage(t *testing.T) {
	s, _ := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, &fakeBackend{plans: map[string]Plan{}}, nil)
	_, err := s.Replace(context.Background(), Binding{}, sectionPlan("r", CompiledPolicy{Network: networkPlan()}))
	var u *EnforcementUnavailableError
	if !errors.As(err, &u) || u.Reason != "NetworkNotConfigured" || s.SectionUnavailable(SectionNetwork) == nil || s.SectionUnavailable(SectionPrivilege) != nil {
		t.Fatalf("network must be rejected without a network backend: %v", err)
	}
	if len(s.active) != 0 {
		t.Fatalf("a refused new binding must leave no entry: %+v", s.active)
	}
}

// The controller gives a plan the digest of its policies as revision. Adding a
// privilege policy to an exec-only binding, and removing it again, must keep
// the exec revision, so exec does not restart.
func TestSectionBackendSeparatePrivilegePolicyKeepsExecRevision(t *testing.T) {
	exec, privilege := &fakeBackend{plans: map[string]Plan{}}, &fakeBackend{plans: map[string]Plan{}}
	s, _ := NewSectionBackend(exec, privilege, nil)
	b := Binding{ContainerID: "c"}
	execPolicy := CompiledPolicy{Identity: PolicyIdentity{UID: "e", Generation: 3}, Revision: "e", Exec: api.ExecSection{Default: api.ActionDeny}}
	privPolicy := CompiledPolicy{Identity: PolicyIdentity{UID: "p", Generation: 1}, Revision: "p", Privilege: privilegeSection(api.ActionAllow)}
	plan := func(policies ...CompiledPolicy) Plan { return Plan{Revision: digest(policies), Policies: policies} }
	steps := []Plan{plan(execPolicy), plan(execPolicy, privPolicy), plan(execPolicy)}
	privPolicy.Identity.Generation = 2 // an edit of the privilege policy object
	privPolicy.Privilege = privilegeSection(api.ActionDeny)
	steps = append(steps[:2], plan(execPolicy, privPolicy), steps[2])
	for i, p := range steps {
		r, err := s.Replace(context.Background(), b, p)
		if err != nil || !r.Committed || r.ActiveRevision != p.Revision {
			t.Fatalf("step %d: %+v %v", i, r, err)
		}
	}
	if exec.replacements != 1 {
		t.Fatalf("exec restarted: %d replacements", exec.replacements)
	}
	if privilege.replacements != 2 || privilege.withdrawals != 1 {
		t.Fatalf("privilege %d replacements %d withdrawals", privilege.replacements, privilege.withdrawals)
	}
}

// Adding a separate network policy to an exec-only binding, editing it and
// removing it again must keep the exec revision, so exec does not restart.
func TestSectionBackendSeparateNetworkPolicyKeepsExecRevision(t *testing.T) {
	exec, privilege, network := &fakeBackend{plans: map[string]Plan{}}, &fakeBackend{plans: map[string]Plan{}}, &fakeBackend{plans: map[string]Plan{}}
	s, _ := NewSectionBackend(exec, privilege, nil)
	s.WithNetwork(network, nil)
	b := Binding{ContainerID: "c"}
	execPolicy := CompiledPolicy{Identity: PolicyIdentity{UID: "e", Generation: 3}, Revision: "e", Exec: api.ExecSection{Default: api.ActionDeny}}
	netPolicy := CompiledPolicy{Identity: PolicyIdentity{UID: "n", Generation: 1}, Revision: "n", Network: networkPlan()}
	plan := func(policies ...CompiledPolicy) Plan { return Plan{Revision: digest(policies), Policies: policies} }
	steps := []Plan{plan(execPolicy), plan(execPolicy, netPolicy)}
	netPolicy.Identity.Generation = 2 // an edit of the network policy object
	netPolicy.Network = networkPlan()
	netPolicy.Network.Egress.Policy.Egress.Default = "deny"
	steps = append(steps, plan(execPolicy, netPolicy), plan(execPolicy))
	for i, p := range steps {
		r, err := s.Replace(context.Background(), b, p)
		if err != nil || !r.Committed || r.ActiveRevision != p.Revision {
			t.Fatalf("step %d: %+v %v", i, r, err)
		}
	}
	if exec.replacements != 1 {
		t.Fatalf("exec restarted: %d replacements", exec.replacements)
	}
	if network.replacements != 2 || network.withdrawals != 1 || privilege.replacements != 0 {
		t.Fatalf("network %d replacements %d withdrawals, privilege %d", network.replacements, network.withdrawals, privilege.replacements)
	}
}

func TestControllerPodPlans(t *testing.T) {
	ctx := context.Background()
	all := policy("all", "ns")
	all.Spec.Privilege = privilegeSection(api.ActionDeny)
	app := policy("app-only", "ns")
	app.Spec.Containers = []string{"app"}
	app.Spec.Privilege = privilegeSection(api.ActionAllow)
	c, _, _, _ := setup(t, all, app)
	if err := c.InitialSync(ctx); err != nil {
		t.Fatal(err)
	}
	container := func(pod types.UID, name, kind string) Binding {
		b := binding()
		b.ContainerID, b.CgroupID, b.PodUID, b.ContainerName, b.Kind = "", 0, pod, name, kind
		return b
	}
	elsewhere := container("other-ns", "web", "regular")
	elsewhere.Namespace = "elsewhere"
	plans, ok := c.PodPlans([]Binding{
		container("uniform", "web", "regular"), container("uniform", "db", "regular"),
		container("init", "web", "regular"), container("init", "setup", "init"),
		container("mixed", "web", "regular"), container("mixed", "app", "regular"),
		elsewhere,
	})
	if !ok || len(plans) != 1 || len(plans["uniform"].Policies) != 1 || plans["uniform"].Policies[0].Identity.Name != "all" {
		t.Fatalf("only the pod whose containers all get the same policies has a pod plan: %+v", plans)
	}
}

// The pod plan is built per section: a section is kept only when every
// container of the pod gets the same nonempty set of its policies.
func TestControllerPodPlansPerSection(t *testing.T) {
	ctx := context.Background()
	net := policy("net", "ns")
	net.Spec.Network = netSpec(api.ActionDeny).Network
	netWeb := policy("net-web", "ns")
	netWeb.Spec.Containers = []string{"web"}
	netWeb.Spec.Network = netSpec(api.ActionAllow).Network
	privApp := policy("priv-app", "ns")
	privApp.Spec.Containers = []string{"app"}
	privApp.Spec.Privilege = privilegeSection(api.ActionDeny)
	c, _, _, _ := setup(t, net, netWeb, privApp)
	if err := c.InitialSync(ctx); err != nil {
		t.Fatal(err)
	}
	container := func(pod types.UID, name string) Binding {
		b := binding()
		b.ContainerID, b.CgroupID, b.PodUID, b.ContainerName = "", 0, pod, name
		return b
	}
	plans, ok := c.PodPlans([]Binding{
		// network uniform, privilege only on app: a network pod plan only.
		container("net-only", "app"), container("net-only", "db"),
		// one container: both sections.
		container("both", "app"),
		// network differs (net-web on web only), no privilege: no pod plan.
		container("mixed", "web"), container("mixed", "db"),
	})
	if !ok || len(plans) != 2 {
		t.Fatalf("pod plans: %+v", plans)
	}
	netOnly := plans["net-only"]
	if len(netOnly.Policies) != 1 || netOnly.Policies[0].Identity.Name != "net" || netOnly.Policies[0].Network == nil || netOnly.Policies[0].Privilege != nil {
		t.Fatalf("net-only: %+v", netOnly)
	}
	both := plans["both"]
	if len(both.Policies) != 2 {
		t.Fatalf("both: %+v", both)
	}
	for _, p := range both.Policies {
		if p.Identity.Name == "net" && p.Network == nil || p.Identity.Name == "priv-app" && p.Privilege == nil {
			t.Fatalf("both: %+v", p)
		}
	}
}

func TestSectionBackendBindsPodsInEveryAvailableSection(t *testing.T) {
	privilege := &podBinderBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}}
	network := &podBinderBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}}
	s, _ := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, nil, nil)
	if s.BindsPods() {
		t.Fatal("no available section binds pods")
	}
	s.WithNetwork(network, nil)
	pods := []PodBinding{{PodUID: "a"}}
	if err := s.BindPods(context.Background(), pods); err != nil || !s.BindsPods() || len(network.pods) != 1 {
		t.Fatalf("network only: %v %+v", err, network.pods)
	}
	s, _ = NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, privilege, nil)
	s.WithNetwork(network, nil)
	network.pods = nil
	if err := s.BindPods(context.Background(), pods); err != nil || len(privilege.pods) != 1 || len(network.pods) != 1 {
		t.Fatalf("both: %v %+v %+v", err, privilege.pods, network.pods)
	}
}

type podBinderBackend struct {
	fakeBackend
	pods []PodBinding
}

func (b *podBinderBackend) BindPods(_ context.Context, pods []PodBinding) error {
	b.pods = pods
	return nil
}

// An invalid policy that may select the pod makes its input incomplete: the
// pod gets an empty plan (keep the current binding), not a removal.
// putObject replaces a policy object, as the informer does on an edit.
func putObject(t *testing.T, c *Controller, obj runtime.Object) {
	t.Helper()
	raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		t.Fatal(err)
	}
	u := &unstructured.Unstructured{Object: raw}
	c.mu.Lock()
	c.objects[objectKey(u)] = u
	// As every objects write: a new configSeq, and a snapshot for PodPlans.
	c.configSeq++
	c.publishClassifySnap(nil)
	c.mu.Unlock()
}

func podPolicyGenerations(plan Plan) map[string]int64 {
	out := map[string]int64{}
	for _, p := range plan.Policies {
		out[string(p.Identity.UID)] = p.Identity.Generation
	}
	return out
}

// The pod path keeps last-good per policy, as the container path does: a
// policy that becomes invalid, has a class error or does not compile keeps
// its last version, and the valid edits, Off and deletes of the other
// policies still reach the pod binding.
func TestControllerPodPlansKeepLastGoodPerPolicy(t *testing.T) {
	ctx := context.Background()
	priv := policy("priv", "ns")
	priv.Spec.Privilege = privilegeSection(api.ActionDeny)
	other := policy("other", "ns")
	other.Spec.Privilege = privilegeSection(api.ActionAllow)
	c, _, _, _ := setup(t, priv, other)
	_ = c.InitialSync(ctx)
	pod := binding()
	pod.ContainerID, pod.CgroupID, pod.PodUID = "", 0, "pod"
	plans, ok := c.PodPlans([]Binding{pod})
	if got := podPolicyGenerations(plans["pod"]); !ok || len(got) != 2 {
		t.Fatalf("first plan: %+v", plans)
	}
	breaks := map[string]func(p *api.SandboxPolicy){
		"invalid": func(p *api.SandboxPolicy) { p.Spec.Containers = nil },
		"class error": func(p *api.SandboxPolicy) {
			p.Spec.Exec.Rules[0].Target.PathClass = []string{"tools"}
			// Two class objects define "tools": a class error, not a
			// missing class.
			for _, name := range []string{"classes", "duplicate"} {
				putObject(t, c, &api.SandboxPolicyClasses{TypeMeta: metav1.TypeMeta{APIVersion: api.SchemeGroupVersion.String(), Kind: "SandboxPolicyClasses"}, ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID(name)}, Spec: api.PolicyClasses{PathClasses: map[string][]string{"tools": {"/bin/one"}}}})
			}
			if snap := c.classify.Load(); snap.classErrors["tools"] == nil {
				t.Fatal("no class error for tools")
			}
		},
		"compile error": func(p *api.SandboxPolicy) { p.Spec.Exec.Rules[0].Target.PathClass = []string{"missing"} },
	}
	generation := int64(1)
	for name, breakIt := range breaks {
		t.Run(name, func(t *testing.T) {
			generation++
			broken := other.DeepCopy()
			broken.Generation = generation
			breakIt(broken)
			putObject(t, c, broken)
			edited := priv.DeepCopy()
			edited.Generation = generation
			putObject(t, c, edited)
			plans, ok := c.PodPlans([]Binding{pod})
			got := podPolicyGenerations(plans["pod"])
			if !ok || got["priv"] != generation || got["other"] != 1 || len(got) != 2 {
				t.Fatalf("the failing policy keeps its last-good version, the valid edit applies: %v", got)
			}
		})
	}
	// Off for the valid policy reaches the pod binding; the failing one
	// still keeps its last-good version.
	off := priv.DeepCopy()
	off.Generation = 10
	off.Spec.Mode = api.ModeOff
	putObject(t, c, off)
	plans, _ = c.PodPlans([]Binding{pod})
	if got := podPolicyGenerations(plans["pod"]); len(got) != 1 || got["other"] != 1 {
		t.Fatalf("Off removes the policy, the failing one stays last-good: %v", got)
	}
	// A new pod has no last-good: the failing policy is left out.
	putObject(t, c, priv)
	fresh := pod
	fresh.PodUID = "fresh"
	plans, _ = c.PodPlans([]Binding{fresh})
	if got := podPolicyGenerations(plans["fresh"]); len(got) != 1 || got["priv"] != 1 {
		t.Fatalf("a new pod gets the valid policies only: %v", got)
	}
}

// Too many policies keep the pod binding as it is, as a container binding
// keeps its plan.
func TestControllerPodPlansKeepOnTooManyPolicies(t *testing.T) {
	ctx := context.Background()
	var objects []runtime.Object
	for i := 0; i <= MaxPoliciesPerBinding; i++ {
		p := policy(fmt.Sprintf("priv-%d", i), "ns")
		p.Spec.Privilege = privilegeSection(api.ActionDeny)
		objects = append(objects, p)
	}
	c, _, _, _ := setup(t, objects...)
	_ = c.InitialSync(ctx)
	pod := binding()
	pod.ContainerID, pod.CgroupID, pod.PodUID = "", 0, "pod"
	plans, ok := c.PodPlans([]Binding{pod})
	plan, present := plans["pod"]
	if !ok || !present || len(plan.Policies) != 0 {
		t.Fatalf("too many policies must keep the pod binding (empty plan): %+v", plans)
	}
}

func TestControllerPodPlansNeedContainerEligibility(t *testing.T) {
	ctx := context.Background()
	priv := policy("priv", "ns")
	priv.Spec.Privilege = privilegeSection(api.ActionDeny)
	// A second policy that selects the same container but depends on a
	// ContainerProfile: the container binding can fail, so no pod binding.
	sourced := policy("sourced", "ns")
	sourced.Spec.Selector.PodSelector = metav1.LabelSelector{MatchLabels: map[string]string{"profile": "yes"}}
	sourced.Spec.Sources = []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}
	c, _, _, _ := setup(t, priv, sourced)
	if err := c.InitialSync(ctx); err != nil && !strings.Contains(err.Error(), "ContainerProfile") {
		t.Fatal(err)
	}
	plain := binding()
	plain.ContainerID, plain.CgroupID, plain.PodUID = "", 0, "plain"
	profiled := plain
	profiled.PodUID = "profiled"
	profiled.PodLabels = map[string]string{"app": "test", "profile": "yes"}
	plans, ok := c.PodPlans([]Binding{plain, profiled})
	if !ok || len(plans) != 1 || len(plans["plain"].Policies) != 1 {
		t.Fatalf("only the pod without a sourced policy has a pod plan: %+v", plans)
	}
}

// A section that becomes inactive has its prepared set cleared once, without a
// Prepare that could start an instance; later calls leave it alone.
func TestSectionBackendClearsPreparedSectionOnceWhenInactive(t *testing.T) {
	privilege := &preparingBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}}
	s, _ := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, privilege, nil)
	ctx := context.Background()
	plans := []Plan{sectionPlan("r", CompiledPolicy{Privilege: privilegeSection(api.ActionDeny)})}
	if err := s.PrepareSections(ctx, plans, map[string]bool{SectionPrivilege: true}); err != nil || privilege.calls != 1 || len(privilege.prepared) != 1 {
		t.Fatalf("active: %v calls=%d prepared=%v", err, privilege.calls, privilege.prepared)
	}
	for i := 0; i < 2; i++ {
		if err := s.PrepareSections(ctx, nil, map[string]bool{}); err != nil {
			t.Fatal(err)
		}
	}
	if privilege.calls != 1 || privilege.clears != 1 || privilege.prepared != nil {
		t.Fatalf("inactive: calls=%d clears=%d prepared=%v", privilege.calls, privilege.clears, privilege.prepared)
	}
}

// A file section that does not translate fails the policy, as in the
// container binding: a pod with no last-good version of it leaves it out, so
// here the pod gets no pod plan.
func TestControllerPodPlansNeedTranslatedFile(t *testing.T) {
	saved := checkFileDocument
	defer func() { checkFileDocument = saved }()
	checkFileDocument = func(filepolicy.Document) error { return errors.New("over limits") }
	ctx := context.Background()
	p := policy("priv-file", "ns")
	p.Spec.Privilege = privilegeSection(api.ActionDeny)
	p.Spec.File = &api.FileSection{Default: api.ActionAllow}
	c, _, _, _ := setup(t, p)
	_ = c.InitialSync(ctx)
	b := binding()
	b.ContainerID, b.CgroupID, b.PodUID = "", 0, "pod"
	plans, ok := c.PodPlans([]Binding{b})
	if _, present := plans["pod"]; !ok || present {
		t.Fatalf("no file pod plan when the file section is not translated: %+v %v", plans, ok)
	}
}

// A file-only policy prepares the file section through the section backend.
func TestControllerPrepareScheduledFile(t *testing.T) {
	ctx := context.Background()
	p := policy("file-only", "ns")
	p.Spec.File = &api.FileSection{Default: api.ActionAllow}
	c, _, _, _ := setup(t, p)
	privilege := &preparingBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}}
	file := &preparingBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}}
	sections, _ := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, privilege, nil)
	c.backend = sections.WithFile(file, nil)
	if err := c.InitialSync(ctx); err != nil {
		t.Fatal(err)
	}
	b := binding()
	b.ContainerID, b.CgroupID = "", 0
	if err := c.PrepareScheduled(ctx, []Binding{b}); err != nil {
		t.Fatal(err)
	}
	// The pod's plan, then one plan per active policy.
	if len(file.prepared) != 2 || len(privilege.prepared) != 0 {
		t.Fatalf("file prepared %v, privilege prepared %v", file.prepared, privilege.prepared)
	}
	for _, plan := range file.prepared {
		if len(plan.Policies) != 1 || plan.Policies[0].File == nil {
			t.Fatalf("file plan %+v", plan)
		}
	}
}

// A file policy that every container of a pod gets is in the pod plan.
func TestControllerPodPlansIncludeFile(t *testing.T) {
	ctx := context.Background()
	p := policy("files", "ns")
	p.Spec.File = &api.FileSection{Default: api.ActionDeny}
	c, _, _, _ := setup(t, p)
	if err := c.InitialSync(ctx); err != nil {
		t.Fatal(err)
	}
	b := binding()
	b.ContainerID, b.CgroupID, b.PodUID = "", 0, "pod"
	plans, ok := c.PodPlans([]Binding{b})
	if !ok || len(plans["pod"].Policies) != 1 || plans["pod"].Policies[0].File == nil {
		t.Fatalf("file pod plan: %+v %v", plans, ok)
	}
}

type podPlanBackend struct {
	fakeBackend
	plans []Plan
}

func (b *podPlanBackend) BoundPodPlans() (confirmed, faulted []Plan) { return b.plans, nil }

func TestSectionBackendCollectsBoundPodPlans(t *testing.T) {
	privilege := &podPlanBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}, plans: []Plan{{Revision: "privilege"}}}
	network := &podPlanBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}, plans: []Plan{{Revision: "network"}}}
	s, _ := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, privilege, nil)
	s.WithNetwork(network, nil)
	if plans, _ := s.BoundPodPlans(); len(plans) != 2 {
		t.Fatalf("plans %+v, want privilege and network", plans)
	}
	// An unavailable section protects nothing.
	s.WithNetwork(nil, &EnforcementUnavailableError{Section: SectionNetwork, Reason: "BPFLSMInactive", Detail: "BPF LSM is not active"})
	if plans, _ := s.BoundPodPlans(); len(plans) != 1 || plans[0].Revision != "privilege" {
		t.Fatalf("plans %+v, want privilege only", plans)
	}
}

// Every section enforces through BPF LSM. Without it, an exec-only policy must
// not report Ready or a bpf-lsm tier either.
func TestNodeWithoutBPFLSMReportsTierNone(t *testing.T) {
	ctx := context.Background()
	execOnly := policy("exec-only", "ns")
	off := policy("off", "ns")
	off.Spec.Mode = api.ModeOff
	c, _, w, _ := setup(t, execOnly, off)
	lsm := &EnforcementUnavailableError{Section: "sandbox policy", Reason: "BPFLSMInactive", Detail: "BPF LSM is not active"}
	c.options.EnforcementUnavailable = lsm
	if err := c.InitialSync(ctx); err != nil && !errors.Is(err, lsm) {
		t.Fatalf("initial sync: %v", err)
	}
	enabled := w.reports[string(execOnly.UID)]
	if enabled == nil || enabled.Status.Tier != "none" || enabled.Status.Conditions[0].Status != metav1.ConditionFalse || enabled.Status.Conditions[0].Reason != "BPFLSMInactive" {
		t.Fatalf("exec-only report %+v", enabled)
	}
	disabled := w.reports[string(off.UID)]
	if disabled == nil || disabled.Status.Tier != "none" || disabled.Status.Conditions[0].Status != metav1.ConditionTrue {
		t.Fatalf("off policy report %+v", disabled)
	}
}

func TestNodeWithBPFLSMReportsTierBPFLSM(t *testing.T) {
	c, _, w, _ := setup(t, policy("exec-only", "ns"))
	if err := c.InitialSync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r := w.reports["exec-only"]; r == nil || r.Status.Tier != "bpf-lsm" {
		t.Fatalf("report %+v", r)
	}
}

type replacePreparingBackend struct {
	fakeBackend
	prepareErr error
	prepared   []string
}

func (b *replacePreparingBackend) PrepareReplace(_ context.Context, _ Binding, plan Plan) error {
	b.prepared = append(b.prepared, plan.Revision)
	return b.prepareErr
}

// The privilege slot is prepared before exec commits. A failed prepare leaves
// privilege on its last-good plan and never blocks exec.
func TestSectionBackendPreparesPrivilegeBeforeExec(t *testing.T) {
	exec := &fakeBackend{plans: map[string]Plan{}}
	privilege := &replacePreparingBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}, prepareErr: errors.New("slot does not fit")}
	s, _ := NewSectionBackend(exec, privilege, nil)
	b := Binding{ContainerID: "c"}
	execPolicy := CompiledPolicy{Revision: "e", Exec: api.ExecSection{Default: api.ActionDeny}}
	privPolicy := CompiledPolicy{Revision: "p", Privilege: privilegeSection(api.ActionAllow)}
	r, err := s.Replace(context.Background(), b, sectionPlan("r1", execPolicy, privPolicy))
	if err == nil || !r.Committed || !r.ProtectionUnconfirmed {
		t.Fatalf("failed prepare: %+v %v", r, err)
	}
	if exec.replacements != 1 || exec.withdrawals != 0 || privilege.replacements != 0 {
		t.Fatalf("a failed prepare must change only its section: exec %d/%d privilege %d", exec.replacements, exec.withdrawals, privilege.replacements)
	}
	privilege.prepareErr = nil
	if r, err := s.Replace(context.Background(), b, sectionPlan("r1", execPolicy, privPolicy)); err != nil || !r.Committed {
		t.Fatalf("replace: %+v %v", r, err)
	}
	// An unchanged privilege revision needs no prepare.
	execPolicy.Revision = "e2"
	if _, err := s.Replace(context.Background(), b, sectionPlan("r2", execPolicy, privPolicy)); err != nil {
		t.Fatal(err)
	}
	if len(privilege.prepared) != 2 {
		t.Fatalf("prepares %v", privilege.prepared)
	}
}

type pendingWithdrawBackend struct {
	fakeBackend
	pending bool
}

func (b *pendingWithdrawBackend) Withdraw(ctx context.Context, binding Binding) (WithdrawResult, error) {
	if b.pending {
		return WithdrawResult{ProtectionUnconfirmed: true}, errors.New("unbind pending")
	}
	return b.fakeBackend.Withdraw(ctx, binding)
}

// Removing the privilege section withdraws it before exec commits. A pending
// withdraw does not block exec, and a retry does not reload exec.
func TestSectionBackendPendingPrivilegeRemovalDoesNotBlockExec(t *testing.T) {
	exec := &fakeBackend{plans: map[string]Plan{}}
	privilege := &pendingWithdrawBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}}
	s, _ := NewSectionBackend(exec, privilege, nil)
	b := Binding{ContainerID: "c"}
	execPolicy := CompiledPolicy{Revision: "e", Exec: api.ExecSection{Default: api.ActionDeny}}
	privPolicy := CompiledPolicy{Revision: "p", Privilege: privilegeSection(api.ActionAllow)}
	if _, err := s.Replace(context.Background(), b, sectionPlan("r1", execPolicy, privPolicy)); err != nil {
		t.Fatal(err)
	}
	privilege.pending = true
	execPolicy.Revision = "e2"
	execPolicy.Exec.Default = api.ActionAllow
	if r, err := s.Replace(context.Background(), b, sectionPlan("r2", execPolicy)); err == nil || !r.Committed || !r.ProtectionUnconfirmed {
		t.Fatalf("pending removal: %+v %v", r, err)
	}
	if r, err := s.Replace(context.Background(), b, sectionPlan("r2", execPolicy)); err == nil || r.Committed {
		t.Fatalf("pending removal retry: %+v %v", r, err)
	}
	if exec.replacements != 2 || exec.withdrawals != 0 {
		t.Fatalf("exec commits once while the removal is pending: %d replacements, %d withdrawals", exec.replacements, exec.withdrawals)
	}
	privilege.pending = false
	if r, err := s.Replace(context.Background(), b, sectionPlan("r2", execPolicy)); err != nil || !r.Committed {
		t.Fatalf("retry: %+v %v", r, err)
	}
	if exec.replacements != 2 {
		t.Fatalf("the retry must not reload exec: %d", exec.replacements)
	}
}

// Regression: exec refuses the plan (no root barrier). The privilege section
// still binds the container, and status names exec, not privilege, and does
// not report the binding as Ready.
func TestControllerExecRefusedOtherSectionsEnforce(t *testing.T) {
	ctx := context.Background()
	p := policy("with-privilege", "ns")
	p.Spec.Privilege = privilegeSection(api.ActionDeny)
	c, _, w, _ := setup(t, p)
	exec, privilege := &fakeBackend{plans: map[string]Plan{}, fail: true}, &fakeBackend{plans: map[string]Plan{}}
	sections, _ := NewSectionBackend(exec, privilege, nil)
	c.backend = sections
	if err := c.SetBindings(ctx, []Binding{binding()}); err != nil {
		t.Fatal(err)
	}
	_ = c.InitialSync(ctx)
	if len(privilege.plans[bindingKey(binding())].Policies) != 1 {
		t.Fatalf("privilege must bind: %+v", privilege.plans)
	}
	status := w.reports["with-privilege"].Status
	if status.Conditions[0].Status != metav1.ConditionFalse || !strings.Contains(status.Error, "exec section") || strings.Contains(status.Error, "privilege section") {
		t.Fatalf("status must name exec only: %+v", status)
	}
}

type settlingBackend struct {
	fakeBackend
	settles, snapshots int
}

func (b *settlingBackend) Settle(context.Context) error { b.settles++; return nil }
func (b *settlingBackend) SnapshotComplete()            { b.snapshots++ }

// Restart survival settles each section on its own: a failing binding of the
// network section holds only the network section back, until it commits or
// its container leaves the binding snapshot.
func TestSectionBackendSettlesEachSectionOnItsOwn(t *testing.T) {
	exec := &fakeBackend{plans: map[string]Plan{}}
	privilege := &settlingBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}}}
	network := &settlingBackend{fakeBackend: fakeBackend{plans: map[string]Plan{}, fail: true}}
	s, _ := NewSectionBackend(exec, privilege, nil)
	s.WithNetwork(network, nil)
	b := Binding{ContainerID: "c"}
	p := CompiledPolicy{Identity: PolicyIdentity{UID: "1"}, Exec: api.ExecSection{Default: api.ActionDeny}, Privilege: privilegeSection(api.ActionDeny), Network: networkPlan()}
	if _, err := s.Replace(context.Background(), b, sectionPlan("r1", p)); err == nil || !strings.Contains(err.Error(), "network section") {
		t.Fatalf("the network section must fail: %v", err)
	}
	s.SnapshotComplete([]Binding{b})
	if privilege.snapshots != 1 || network.snapshots != 1 {
		t.Fatalf("each section must see the complete snapshot: %d %d", privilege.snapshots, network.snapshots)
	}
	if err := s.Settle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if privilege.settles != 1 || network.settles != 0 {
		t.Fatalf("only privilege may settle: privilege %d network %d", privilege.settles, network.settles)
	}
	// The network bind commits: the network section settles too.
	network.fail = false
	if _, err := s.Replace(context.Background(), b, sectionPlan("r1", p)); err != nil {
		t.Fatal(err)
	}
	if err := s.Settle(context.Background()); err != nil || network.settles != 1 {
		t.Fatalf("network must settle after its bind commits: %d %v", network.settles, err)
	}
	// A failing binding whose container left the snapshot stops holding
	// its section back.
	gone := Binding{ContainerID: "gone"}
	network.fail = true
	_, _ = s.Replace(context.Background(), gone, sectionPlan("r1", p))
	if err := s.Settle(context.Background()); err != nil || network.settles != 1 {
		t.Fatalf("network must wait for its failing binding: %d %v", network.settles, err)
	}
	s.SnapshotComplete([]Binding{b})
	if err := s.Settle(context.Background()); err != nil || network.settles != 2 {
		t.Fatalf("a binding that left the snapshot must not hold network back: %d %v", network.settles, err)
	}
}

// Review 9, minor 4: a section whose bind failed (no committed plan) is still
// withdrawn when the plan stops using it, so it forgets the plan it was asked
// for (an adopted binding is kept by that plan).
func TestSectionBackendWithdrawsAFailedSectionThePlanDrops(t *testing.T) {
	exec := &fakeBackend{plans: map[string]Plan{}}
	privilege := &fakeBackend{plans: map[string]Plan{}}
	network := &fakeBackend{plans: map[string]Plan{}, fail: true}
	s, _ := NewSectionBackend(exec, privilege, nil)
	s.WithNetwork(network, nil)
	b := Binding{ContainerID: "c"}
	both := CompiledPolicy{Identity: PolicyIdentity{UID: "1"}, Exec: api.ExecSection{Default: api.ActionDeny}, Privilege: privilegeSection(api.ActionDeny), Network: networkPlan()}
	if _, err := s.Replace(context.Background(), b, sectionPlan("r1", both)); err == nil {
		t.Fatal("the network section must fail")
	}
	network.fail = false
	noNetwork := both
	noNetwork.Network = nil
	if _, err := s.Replace(context.Background(), b, sectionPlan("r2", noNetwork)); err != nil {
		t.Fatal(err)
	}
	if network.withdrawals != 1 {
		t.Fatalf("the dropped network section must be withdrawn: %d", network.withdrawals)
	}
	if _, err := s.Replace(context.Background(), b, sectionPlan("r2", noNetwork)); err != nil || network.withdrawals != 1 {
		t.Fatalf("withdrawn once: %d %v", network.withdrawals, err)
	}
}

// Review 9 (follow-up): the same for a plan that drops to exec only, and for
// a Withdraw of the container.
func TestSectionBackendWithdrawsAFailedSectionOnExecOnlyAndWithdraw(t *testing.T) {
	for _, viaWithdraw := range []bool{false, true} {
		exec := &fakeBackend{plans: map[string]Plan{}}
		network := &fakeBackend{plans: map[string]Plan{}, fail: true}
		s, _ := NewSectionBackend(exec, &fakeBackend{plans: map[string]Plan{}}, nil)
		s.WithNetwork(network, nil)
		b := Binding{ContainerID: "c"}
		withNetwork := CompiledPolicy{Identity: PolicyIdentity{UID: "1"}, Exec: api.ExecSection{Default: api.ActionDeny}, Network: networkPlan()}
		if _, err := s.Replace(context.Background(), b, sectionPlan("r1", withNetwork)); err == nil {
			t.Fatal("the network section must fail")
		}
		network.fail = false
		if viaWithdraw {
			if _, err := s.Withdraw(context.Background(), b); err != nil {
				t.Fatal(err)
			}
		} else {
			execOnly := withNetwork
			execOnly.Network = nil
			if _, err := s.Replace(context.Background(), b, sectionPlan("r2", execOnly)); err != nil {
				t.Fatal(err)
			}
		}
		if network.withdrawals != 1 {
			t.Fatalf("withdraw=%v: the failed network section must be withdrawn: %d", viaWithdraw, network.withdrawals)
		}
	}
}

// The exec section's "mappings not enforceable" state follows the exec plan
// that runs: an exec-only Replace reports it, a mixed Replace reports it, and
// a failed exec move or withdrawal keeps the last-good plan's state while
// another section moves.
func TestSectionBackendKeepsExecMappingsState(t *testing.T) {
	exec := &fakeBackend{plans: map[string]Plan{}, mappingsNotEnforceable: true}
	privilege := &fakeBackend{plans: map[string]Plan{}}
	s, _ := NewSectionBackend(exec, privilege, nil)
	b := Binding{ContainerID: "c"}
	execPolicy := CompiledPolicy{Revision: "e", Exec: api.ExecSection{Default: api.ActionDeny}}
	if r, err := s.Replace(context.Background(), b, sectionPlan("r0", execPolicy)); err != nil || !r.ExecMappingsNotEnforceable {
		t.Fatalf("exec-only: %+v %v", r, err)
	}
	privPolicy := CompiledPolicy{Revision: "p", Privilege: privilegeSection(api.ActionAllow)}
	if r, err := s.Replace(context.Background(), b, sectionPlan("r1", execPolicy, privPolicy)); err != nil || !r.ExecMappingsNotEnforceable {
		t.Fatalf("mixed: %+v %v", r, err)
	}
	// The exec move fails; the privilege section moves. Exec keeps its
	// last-good plan, which still has no gate.
	exec.fail = true
	execPolicy.Revision = "e2"
	privPolicy = CompiledPolicy{Revision: "p2", Privilege: privilegeSection(api.ActionDeny)}
	r, err := s.Replace(context.Background(), b, sectionPlan("r2", execPolicy, privPolicy))
	if err == nil || !r.Committed || !r.ExecMappingsNotEnforceable {
		t.Fatalf("partial: %+v %v", r, err)
	}
	// The exec withdrawal fails; the privilege section withdraws. The
	// retained exec plan keeps its state for a later partial Replace.
	if w, err := s.Withdraw(context.Background(), b); err == nil || w.Committed {
		t.Fatalf("withdraw: %+v %v", w, err)
	}
	execPolicy.Revision = "e3"
	privPolicy = CompiledPolicy{Revision: "p3", Privilege: privilegeSection(api.ActionAllow)}
	r, err = s.Replace(context.Background(), b, sectionPlan("r3", execPolicy, privPolicy))
	if err == nil || !r.Committed || !r.ExecMappingsNotEnforceable {
		t.Fatalf("after a failed exec withdrawal: %+v %v", r, err)
	}
}

// A policy without an exec section (http only, or no section) must not reach
// exec: the shared engine accepts one policy per binding (SUB-10631). Adding
// it to an exec binding keeps the exec plan and revision, with or without a
// network policy on the binding, and alone it gives exec nothing.
func TestSectionBackendPolicyWithoutExecStaysOutOfExec(t *testing.T) {
	exec, network := &fakeBackend{plans: map[string]Plan{}}, &fakeBackend{plans: map[string]Plan{}}
	s, _ := NewSectionBackend(exec, nil, nil)
	s.WithNetwork(network, nil)
	b := Binding{ContainerID: "c"}
	execPolicy := CompiledPolicy{Identity: PolicyIdentity{UID: "e"}, Revision: "e", Exec: api.ExecSection{Default: api.ActionDeny}}
	httpOnly := CompiledPolicy{Identity: PolicyIdentity{UID: "h"}, Revision: "h"}
	netPolicy := CompiledPolicy{Identity: PolicyIdentity{UID: "n"}, Revision: "n", Network: networkPlan()}
	plan := func(policies ...CompiledPolicy) Plan { return Plan{Revision: digest(policies), Policies: policies} }
	execRevision := plan(execPolicy).Revision
	for i, p := range []Plan{plan(execPolicy), plan(execPolicy, httpOnly), plan(execPolicy, httpOnly, netPolicy)} {
		if got := s.ExecPlan(p); got.Revision != execRevision || len(got.Policies) != 1 || got.Policies[0].Identity.UID != "e" {
			t.Fatalf("step %d: exec plan %+v", i, got)
		}
		r, err := s.Replace(context.Background(), b, p)
		if err != nil || !r.Committed || r.ActiveRevision != p.Revision {
			t.Fatalf("step %d: %+v %v", i, r, err)
		}
		if got := exec.plans[bindingKey(b)]; got.Revision != execRevision || len(got.Policies) != 1 {
			t.Fatalf("step %d: exec runs %+v", i, got)
		}
		if err := s.Attest(context.Background(), b, p.Revision); err != nil {
			t.Fatalf("step %d: attest: %v", i, err)
		}
	}
	if exec.replacements != 1 {
		t.Fatalf("exec restarted: %d replacements", exec.replacements)
	}
	// A policy that imports execs (ContainerProfile sources) and has no exec
	// section still reaches exec once its sources resolved a rule.
	imported := api.ExecSection{Rules: []api.ExecRule{{Rule: api.Rule{Name: "imported", Action: api.ActionAllow}}}}
	sourcesOnly := CompiledPolicy{Identity: PolicyIdentity{UID: "s"}, Revision: "s", importsExec: true, Exec: imported}
	for i, p := range []Plan{plan(sourcesOnly), plan(sourcesOnly, httpOnly), plan(sourcesOnly, httpOnly, netPolicy)} {
		if got := s.ExecPlan(p); len(got.Policies) != 1 || got.Policies[0].Identity.UID != "s" || got.Revision != plan(sourcesOnly).Revision {
			t.Fatalf("sources only %d: exec plan %+v", i, got)
		}
	}
	// Also next to a policy that holds exec and another section: both reach
	// exec (the shared engine then refuses the two-policy plan, D3).
	both := CompiledPolicy{Identity: PolicyIdentity{UID: "b"}, Revision: "b", Exec: api.ExecSection{Default: api.ActionDeny}, Network: networkPlan()}
	if got := s.ExecPlan(plan(both, sourcesOnly, httpOnly)); len(got.Policies) != 2 || got.Policies[0].Network != nil {
		t.Fatalf("shared: exec plan %+v", got)
	}
	// A binding without exec (an ended exec hold, withoutExec) gives exec
	// nothing, also from a policy that imports execs next to another section.
	sourcesNet := CompiledPolicy{Identity: PolicyIdentity{UID: "sn"}, Revision: "sn", importsExec: true, Exec: imported, Network: networkPlan()}
	if stripped := withoutExec(plan(sourcesNet, sourcesOnly)); len(stripped.Policies) != 1 || stripped.Policies[0].Network == nil || s.ExecPlan(stripped).Revision != "" {
		t.Fatalf("without exec: %+v, exec plan %+v", stripped, s.ExecPlan(stripped))
	}
	for i, p := range []Plan{plan(httpOnly), plan(httpOnly, netPolicy)} {
		if got := s.ExecPlan(p); got.Revision != "" || len(got.Policies) != 0 {
			t.Fatalf("http only %d: exec plan %+v", i, got)
		}
		hb := Binding{ContainerID: fmt.Sprintf("h%d", i)}
		r, err := s.Replace(context.Background(), hb, p)
		if err != nil || !r.Committed || r.ActiveRevision != p.Revision {
			t.Fatalf("http only %d: %+v %v", i, r, err)
		}
		if _, routed := exec.plans[bindingKey(hb)]; routed || s.OwnsExec(hb) {
			t.Fatalf("http only %d: exec route published", i)
		}
		if err := s.Attest(context.Background(), hb, p.Revision); err != nil {
			t.Fatalf("http only %d: attest: %v", i, err)
		}
	}
}

// Under a held exec census, withdrawal never claims the exec route gone
// without asking the exec backend, also for a tracked binding with no exec
// plan (http only): its tracking cannot prove that no route exists.
func TestSectionBackendHTTPOnlyHeldWithdrawRefuses(t *testing.T) {
	httpOnly := CompiledPolicy{Identity: PolicyIdentity{UID: "h"}, Revision: "h"}
	plan := Plan{Revision: digest([]CompiledPolicy{httpOnly}), Policies: []CompiledPolicy{httpOnly}}
	b := Binding{ContainerID: "c"}
	exec := &fakeBackend{plans: map[string]Plan{}}
	s, _ := NewSectionBackend(exec, nil, nil)
	if r, err := s.Replace(context.Background(), b, plan); err != nil || !r.Committed {
		t.Fatalf("replace: %+v %v", r, err)
	}
	if r, err := s.WithdrawHoldingExec(context.Background(), b, errors.New("census held")); err == nil || r.Committed || exec.withdrawals != 0 {
		t.Fatalf("held withdraw: %+v %v, %d exec withdrawals", r, err, exec.withdrawals)
	}
}

// A policy with ContainerProfile sources and no authored exec section,
// compiled, reaches exec; an http-only policy compiled next to it does not
// (SUB-10631 review: the compiler must set importsExec). A profile with no
// exec entry yet publishes the placeholder rule, also with a network
// section: the shared engine refuses a policy with no rule (SUB-10631 owner
// review at 0552217e), and the policy keeps its route in its own class
// while its rule count changes (review at 5ec6baa5).
func TestSectionBackendCompiledSourcesOnlyReachesExec(t *testing.T) {
	ctx := context.Background()
	binding := Binding{Namespace: "ns", ContainerName: "app"}
	sources := api.PolicySpec{Containers: []string{"*"}, Mode: api.ModeEnforce, Sources: []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}}
	httpOnly, err := Compile(ctx, PolicyIdentity{UID: "h"}, api.PolicySpec{Containers: []string{"*"}, Mode: api.ModeEnforce, HTTP: &api.HTTPSection{Default: api.HTTPDefault{LLM: "allow", MCP: "allow", Other: "allow"}}}, api.PolicyClasses{}, binding, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, nil, nil)
	for _, tc := range []struct {
		name    string
		rules   []api.ExecRule
		network bool
	}{
		{"one rule", []api.ExecRule{{Rule: api.Rule{Name: "imported", Action: api.ActionAllow}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/bin/sh"}}}}}, false},
		{"one rule, network", []api.ExecRule{{Rule: api.Rule{Name: "imported", Action: api.ActionAllow}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/bin/sh"}}}}}, true},
		{"no rule", nil, false},
		{"no rule, network", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolver := resolverFunc(func(context.Context, string, string, string) ([]api.ExecRule, error) { return tc.rules, nil })
			sourced, err := Compile(ctx, PolicyIdentity{UID: "s"}, sources, api.PolicyClasses{}, binding, resolver)
			if err != nil {
				t.Fatal(err)
			}
			if tc.network {
				sourced.Network = networkPlan()
			}
			policies := []CompiledPolicy{sourced, httpOnly}
			got := s.ExecPlan(Plan{Revision: digest(policies), Policies: policies})
			if len(got.Policies) != 1 || got.Policies[0].Identity.UID != "s" || len(got.Policies[0].Exec.Rules) == 0 {
				t.Fatalf("exec plan %+v", got)
			}
			if placeholder := got.Policies[0].Exec.Rules[0].Name == sourcePlaceholderName; placeholder != (len(tc.rules) == 0) || got.Policies[0].Exec.Default != "" {
				t.Fatalf("rules %+v", got.Policies[0].Exec)
			}
		})
	}
}

// A withdrawal that commits with a cleanup error (the exec instance detached,
// its cleanup failed) when a binding becomes http only is retried by every
// later Replace until it succeeds, and the binding does not attest meanwhile.
func TestSectionBackendRetriesExecCleanupOnHTTPOnlyPlan(t *testing.T) {
	ctx := context.Background()
	exec := &fakeBackend{plans: map[string]Plan{}}
	s, _ := NewSectionBackend(exec, nil, nil)
	b := Binding{ContainerID: "c"}
	execPolicy := CompiledPolicy{Identity: PolicyIdentity{UID: "e"}, Revision: "e", Exec: api.ExecSection{Default: api.ActionDeny}}
	httpOnly := CompiledPolicy{Identity: PolicyIdentity{UID: "h"}, Revision: "h"}
	plan := func(policies ...CompiledPolicy) Plan { return Plan{Revision: digest(policies), Policies: policies} }
	if _, err := s.Replace(ctx, b, plan(execPolicy)); err != nil {
		t.Fatal(err)
	}
	exec.withdrawPostCommit = true
	h := plan(httpOnly)
	for i := 1; i <= 2; i++ {
		r, err := s.Replace(ctx, b, h)
		if err == nil || exec.withdrawals != i {
			t.Fatalf("call %d: %+v %v, %d exec withdrawals", i, r, err, exec.withdrawals)
		}
		if err := s.Attest(ctx, b, h.Revision); err == nil {
			t.Fatalf("call %d: attested with exec cleanup pending", i)
		}
	}
	exec.withdrawPostCommit = false
	for i := 0; i < 2; i++ {
		if r, err := s.Replace(ctx, b, h); err != nil || !r.Committed || exec.withdrawals != 3 {
			t.Fatalf("after cleanup %d: %+v %v, %d exec withdrawals", i, r, err, exec.withdrawals)
		}
	}
	if err := s.Attest(ctx, b, h.Revision); err != nil {
		t.Fatal(err)
	}
}

// A pending exec cleanup survives a held withdrawal of the binding's other
// sections and is retried by the next ordinary withdrawal (SUB-10631
// review).
func TestSectionBackendKeepsPendingExecCleanup(t *testing.T) {
	ctx := context.Background()
	execPolicy := CompiledPolicy{Identity: PolicyIdentity{UID: "e"}, Revision: "e", Exec: api.ExecSection{Default: api.ActionDeny}}
	netPolicy := CompiledPolicy{Identity: PolicyIdentity{UID: "n"}, Revision: "n", Network: networkPlan()}
	plan := func(policies ...CompiledPolicy) Plan { return Plan{Revision: digest(policies), Policies: policies} }
	b := Binding{ContainerID: "c"}
	setup := func() (*fakeBackend, *SectionBackend) {
		exec, network := &fakeBackend{plans: map[string]Plan{}}, &fakeBackend{plans: map[string]Plan{}}
		s, _ := NewSectionBackend(exec, nil, nil)
		s.WithNetwork(network, nil)
		if _, err := s.Replace(ctx, b, plan(execPolicy, netPolicy)); err != nil {
			t.Fatal(err)
		}
		return exec, s
	}

	exec, s := setup()
	exec.withdrawPostCommit = true
	if _, err := s.Replace(ctx, b, plan(netPolicy)); err == nil {
		t.Fatal("exec cleanup error not reported")
	}
	exec.withdrawPostCommit = false
	if r, err := s.WithdrawHoldingExec(ctx, b, errors.New("census held")); err == nil || r.Committed || exec.withdrawals != 1 {
		t.Fatalf("held withdraw: %+v %v, %d exec withdrawals", r, err, exec.withdrawals)
	}
	if r, err := s.Withdraw(ctx, b); err != nil || !r.Committed || exec.withdrawals != 2 {
		t.Fatalf("withdraw: %+v %v, %d exec withdrawals", r, err, exec.withdrawals)
	}
}

// retiringBackend models FullBackend's retiring record: a withdrawal that
// commits with a cleanup error leaves the record retiring, and the next
// Replace runs stop (the cleanup) first, returning uncommitted when it
// fails (igbackend/fullbackend.go, the r.retiring branch of Replace).
type retiringBackend struct {
	*fakeBackend
	retiring          map[string]bool
	stopFail          bool
	stops             int
	failingWithdrawal bool
}

func (b *retiringBackend) Withdraw(ctx context.Context, binding Binding) (WithdrawResult, error) {
	b.withdrawPostCommit = b.failingWithdrawal
	r, err := b.fakeBackend.Withdraw(ctx, binding)
	b.retiring[bindingKey(binding)] = r.Committed && err != nil
	return r, err
}

func (b *retiringBackend) Replace(ctx context.Context, binding Binding, plan Plan) (ReplaceResult, error) {
	if b.retiring[bindingKey(binding)] {
		b.stops++
		if b.stopFail {
			return ReplaceResult{}, errors.New("retiring stop failed")
		}
		b.retiring[bindingKey(binding)] = false
	}
	return b.fakeBackend.Replace(ctx, binding, plan)
}

// A pending exec cleanup is finished by the Replace that brings an exec plan
// back, on the exec-only fast path and on the per-section path: that Replace
// runs the retiring stop first and commits only when it succeeds, so the
// flag clears only on a clean cleanup (SUB-10631 review at 994b17a5).
func TestSectionBackendExecPlanBackFinishesCleanup(t *testing.T) {
	ctx := context.Background()
	execPolicy := CompiledPolicy{Identity: PolicyIdentity{UID: "e"}, Revision: "e", Exec: api.ExecSection{Default: api.ActionDeny}}
	httpOnly := CompiledPolicy{Identity: PolicyIdentity{UID: "h"}, Revision: "h"}
	netPolicy := CompiledPolicy{Identity: PolicyIdentity{UID: "n"}, Revision: "n", Network: networkPlan()}
	plan := func(policies ...CompiledPolicy) Plan { return Plan{Revision: digest(policies), Policies: policies} }
	for _, tc := range []struct {
		name        string
		start, back Plan
	}{
		// An exec-only binding withdrawn with a cleanup error keeps an
		// exec-only entry with the flag: an exec-only plan takes the fast path.
		{"fast path", plan(execPolicy), plan(execPolicy)},
		{"per section", plan(execPolicy, netPolicy), plan(execPolicy, netPolicy)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec := &retiringBackend{fakeBackend: &fakeBackend{plans: map[string]Plan{}}, retiring: map[string]bool{}}
			network := &fakeBackend{plans: map[string]Plan{}}
			s, _ := NewSectionBackend(exec, nil, nil)
			s.WithNetwork(network, nil)
			b := Binding{ContainerID: "c"}
			k := bindingKey(b)
			if _, err := s.Replace(ctx, b, tc.start); err != nil {
				t.Fatal(err)
			}
			exec.failingWithdrawal = true
			if tc.name == "fast path" {
				if _, err := s.Withdraw(ctx, b); err == nil {
					t.Fatal("exec cleanup error not reported")
				}
			} else if _, err := s.Replace(ctx, b, plan(httpOnly, netPolicy)); err == nil {
				t.Fatal("exec cleanup error not reported")
			}
			if !s.active[k].execCleanup {
				t.Fatalf("no pending exec cleanup: %+v", s.active[k])
			}
			exec.failingWithdrawal, exec.stopFail = false, true
			if _, err := s.Replace(ctx, b, tc.back); err == nil {
				t.Fatal("exec plan back without error while the cleanup fails")
			}
			if !s.active[k].execCleanup || s.Attest(ctx, b, tc.back.Revision) == nil {
				t.Fatalf("pending exec cleanup dropped while the stop fails: %+v", s.active[k])
			}
			exec.stopFail = false
			if r, err := s.Replace(ctx, b, tc.back); err != nil || !r.Committed {
				t.Fatalf("exec plan back: %+v %v", r, err)
			}
			if s.active[k].execCleanup || exec.stops != 2 {
				t.Fatalf("cleanup not finished by the stop: flag %v, stops %d", s.active[k].execCleanup, exec.stops)
			}
			if err := s.Attest(ctx, b, tc.back.Revision); err != nil {
				t.Fatal(err)
			}
		})
	}

}

// WithdrawExec states (SUB-10632; the table is in sandbox-policy.md): a
// committed withdrawal with a cleanup error keeps the cleanup pending, the
// binding does not attest, and RetryExecCleanups retries it until it
// succeeds; a confirmed or uncommitted withdrawal leaves nothing to retry.
func TestSectionBackendWithdrawExecStates(t *testing.T) {
	ctx := context.Background()
	execPolicy := CompiledPolicy{Identity: PolicyIdentity{UID: "e"}, Revision: "e", Exec: api.ExecSection{Default: api.ActionDeny}}
	netPolicy := CompiledPolicy{Identity: PolicyIdentity{UID: "n"}, Revision: "n", Network: networkPlan()}
	plan := func(policies ...CompiledPolicy) Plan { return Plan{Revision: digest(policies), Policies: policies} }
	b := Binding{ContainerID: "c", CgroupID: 7}
	k := bindingKey(b)
	setup := func(t *testing.T, policies ...CompiledPolicy) (*fakeBackend, *SectionBackend) {
		exec, network := &fakeBackend{plans: map[string]Plan{}}, &fakeBackend{plans: map[string]Plan{}}
		s, _ := NewSectionBackend(exec, nil, nil)
		s.WithNetwork(network, nil)
		if len(policies) > 0 {
			if _, err := s.Replace(ctx, b, plan(policies...)); err != nil {
				t.Fatal(err)
			}
		}
		return exec, s
	}
	retryHeld := func(t *testing.T, exec *fakeBackend, s *SectionBackend, held func(Binding) bool, wantErr bool, wantWithdrawals int) {
		t.Helper()
		if err := s.RetryExecCleanups(ctx, held); (err != nil) != wantErr || exec.withdrawals != wantWithdrawals {
			t.Fatalf("retry: %v, %d exec withdrawals (want %d)", err, exec.withdrawals, wantWithdrawals)
		}
	}
	retry := func(t *testing.T, exec *fakeBackend, s *SectionBackend, wantErr bool, wantWithdrawals int) {
		t.Helper()
		retryHeld(t, exec, s, nil, wantErr, wantWithdrawals)
	}
	heldAll := func(Binding) bool { return true }
	for _, unconfirmed := range []bool{false, true} {
		t.Run(fmt.Sprintf("exec-only cleanup error, unconfirmed %v", unconfirmed), func(t *testing.T) {
			exec, s := setup(t, execPolicy)
			exec.withdrawPostCommit, exec.withdrawUnconfirmed = !unconfirmed, unconfirmed
			if r, err := s.WithdrawExec(ctx, b); err == nil || !r.Committed {
				t.Fatalf("withdraw: %+v %v", r, err)
			}
			if !s.active[k].execCleanup || s.OwnsExec(b) {
				t.Fatalf("cleanup not kept pending: %+v", s.active[k])
			}
			if err := s.Attest(ctx, b, plan(execPolicy).Revision); err == nil {
				t.Fatal("attested with exec cleanup pending")
			}
			retry(t, exec, s, true, 1) // just withdrawn: skipped once, reported
			retry(t, exec, s, true, 2) // still failing: kept
			exec.withdrawPostCommit, exec.withdrawUnconfirmed = false, false
			retry(t, exec, s, false, 3)
			if _, left := s.active[k]; left || len(s.execCleanups) != 0 {
				t.Fatalf("finished cleanup left state: %+v %v", s.active[k], s.execCleanups)
			}
			retry(t, exec, s, false, 3) // nothing left to retry
		})
	}
	t.Run("inherited route, cleanup error", func(t *testing.T) {
		exec, s := setup(t)
		exec.withdrawPostCommit = true
		if r, err := s.WithdrawExec(ctx, b); err == nil || !r.Committed || !s.active[k].execCleanup {
			t.Fatalf("withdraw: %+v %v, %+v", r, err, s.active[k])
		}
		exec.withdrawPostCommit = false
		retry(t, exec, s, true, 1)
		retry(t, exec, s, false, 2)
		if _, left := s.active[k]; left {
			t.Fatalf("finished cleanup left state: %+v", s.active[k])
		}
	})
	// An exec plan back on the binding owns the record once its Replace
	// reaches the exec backend, committed or not; while exec is held for
	// an exec plan, the sweep does not withdraw (SUB-10632 review at
	// c9da64ef).
	// An exec plan back whose Replace does not commit owns nothing: while
	// the binding gets calls (failed, then held) the sweep only reports the
	// cleanup; once its policy is gone (no call) the sweep retries it.
	t.Run("exec plan back, not committed, then held, then dropped", func(t *testing.T) {
		exec, s := setup(t, execPolicy)
		exec.withdrawPostCommit = true
		if r, err := s.WithdrawExec(ctx, b); err == nil || !r.Committed {
			t.Fatalf("withdraw: %+v %v", r, err)
		}
		retry(t, exec, s, true, 1) // skipped once
		exec.failKeys = map[string]bool{k: true}
		if r, err := s.Replace(ctx, b, plan(execPolicy)); err == nil || r.Committed {
			t.Fatalf("replace: %+v %v", r, err)
		}
		retry(t, exec, s, true, 1) // the failed Replace ran exec: skipped, reported
		for i := 0; i < 2; i++ {
			if _, _, err := s.ReplaceExec(ctx, b, plan(execPolicy), errors.New("census held")); err == nil {
				t.Fatal("held replace succeeded")
			}
			retryHeld(t, exec, s, heldAll, true, 1) // held, as the controller passes it: exec must not change
		}
		retry(t, exec, s, true, 2) // hold lifted, policy removed, no call: retried, fails again
		exec.withdrawPostCommit = false
		retry(t, exec, s, false, 3)
		if len(s.execCleanups) != 0 || len(s.active) != 0 {
			t.Fatalf("cleanup not finished: %+v %+v", s.execCleanups, s.active)
		}
	})
	// A fence retry whose WithdrawExec does not commit (a lock timeout) is
	// an attempt too: the sweep of the same reconcile does not call the
	// exec backend a second time.
	t.Run("committed error, then uncommitted retry", func(t *testing.T) {
		exec, s := setup(t, execPolicy)
		exec.withdrawPostCommit = true
		if r, err := s.WithdrawExec(ctx, b); err == nil || !r.Committed {
			t.Fatalf("withdraw: %+v %v", r, err)
		}
		retry(t, exec, s, true, 1) // skipped once
		exec.withdrawFail = true
		if r, err := s.WithdrawExec(ctx, b); err == nil || r.Committed {
			t.Fatalf("retry withdraw: %+v %v", r, err)
		}
		retry(t, exec, s, true, 2) // the uncommitted retry counts: skipped
		retry(t, exec, s, true, 3) // the next reconcile retries
	})
	t.Run("held for an exec plan", func(t *testing.T) {
		exec, s := setup(t, execPolicy)
		exec.withdrawPostCommit = true
		if r, err := s.WithdrawExec(ctx, b); err == nil || !r.Committed {
			t.Fatalf("withdraw: %+v %v", r, err)
		}
		retry(t, exec, s, true, 1)
		for i := 0; i < 2; i++ {
			if _, _, err := s.ReplaceExec(ctx, b, plan(execPolicy), errors.New("census held")); err == nil {
				t.Fatal("held replace succeeded")
			}
			retry(t, exec, s, true, 1) // skipped while held, reported
		}
		if len(s.execCleanups) != 1 {
			t.Fatalf("entry lost while held: %+v", s.execCleanups)
		}
	})
	// The sweep hands the exec backend its own retry (RetiredRetrier) at
	// every sweep, also once it dropped a gone container's entry: the
	// backend's record is still released.
	t.Run("container gone, backend keeps retrying", func(t *testing.T) {
		fake := &fakeBackend{plans: map[string]Plan{}}
		exec := &retiredFakeBackend{fakeBackend: fake}
		s, _ := NewSectionBackend(exec, nil, nil)
		if _, err := s.Replace(ctx, b, plan(execPolicy)); err != nil {
			t.Fatal(err)
		}
		fake.withdrawPostCommit = true
		if r, err := s.WithdrawExec(ctx, b); err == nil || !r.Committed {
			t.Fatalf("withdraw: %+v %v", r, err)
		}
		s.SetExecCleanupGone(func(Binding) bool { return true })
		for i := 1; i <= 2; i++ {
			if err := s.RetryExecCleanups(ctx, nil); err != nil || len(s.execCleanups) != 0 || exec.retries != i {
				t.Fatalf("sweep %d: %v, cleanups %+v, %d backend retries", i, err, s.execCleanups, exec.retries)
			}
		}
	})
	t.Run("container gone", func(t *testing.T) {
		for _, mixed := range []bool{false, true} {
			policies := []CompiledPolicy{execPolicy}
			if mixed {
				policies = append(policies, netPolicy)
			}
			exec, s := setup(t, policies...)
			exec.withdrawPostCommit = true
			if r, err := s.WithdrawExec(ctx, b); err == nil || !r.Committed {
				t.Fatalf("withdraw: %+v %v", r, err)
			}
			gone := false
			if mixed { // either proof drops it
				s.SetCgroupGone(func(cgroup uint64) bool { return gone && cgroup == b.CgroupID })
			} else {
				s.SetExecCleanupGone(func(c Binding) bool { return gone && c.CgroupID == b.CgroupID })
			}
			retry(t, exec, s, true, 1) // just withdrawn: skipped once
			retry(t, exec, s, true, 2) // live (no proof): retried, kept
			gone = true
			if err := s.RetryExecCleanups(ctx, nil); err != nil || exec.withdrawals != 2 || len(s.execCleanups) != 0 {
				t.Fatalf("mixed %v: %v, %d exec withdrawals, %+v", mixed, err, exec.withdrawals, s.execCleanups)
			}
			// A record with other sections stays for the controller's
			// Withdraw of the gone binding, which retries the cleanup.
			if p, left := s.active[k]; left != mixed || (mixed && !p.execCleanup) {
				t.Fatalf("mixed %v: record %v %+v", mixed, left, p)
			}
		}
	})
	t.Run("exec and network, cleanup error, next Replace retries", func(t *testing.T) {
		exec, s := setup(t, execPolicy, netPolicy)
		exec.withdrawPostCommit = true
		if r, err := s.WithdrawExec(ctx, b); err == nil || !r.Committed {
			t.Fatalf("withdraw: %+v %v", r, err)
		}
		if p := s.active[k]; !p.execCleanup || p.other[1].Revision == "" {
			t.Fatalf("cleanup not kept pending, or network plan lost: %+v", p)
		}
		exec.withdrawPostCommit = false
		n := plan(netPolicy)
		if r, err := s.Replace(ctx, b, n); err != nil || !r.Committed || exec.withdrawals != 2 {
			t.Fatalf("replace: %+v %v, %d exec withdrawals", r, err, exec.withdrawals)
		}
		if err := s.Attest(ctx, b, n.Revision); err != nil {
			t.Fatal(err)
		}
		retry(t, exec, s, false, 2) // the Replace finished it
		if _, left := s.active[k]; !left {
			t.Fatal("retry dropped a live binding")
		}
	})
	t.Run("cleanup error, then a new exec route", func(t *testing.T) {
		exec, s := setup(t, execPolicy)
		exec.withdrawPostCommit = true
		_, _ = s.WithdrawExec(ctx, b)
		exec.withdrawPostCommit = false
		e := plan(execPolicy)
		if r, err := s.Replace(ctx, b, e); err != nil || !r.Committed {
			t.Fatalf("replace: %+v %v", r, err)
		}
		retry(t, exec, s, false, 1) // never withdraws the live route
		if !s.OwnsExec(b) || exec.plans[k].Revision != e.Revision || len(s.execCleanups) != 0 {
			t.Fatalf("live route touched: owns %v, plan %+v, pending %v", s.OwnsExec(b), exec.plans[k], s.execCleanups)
		}
	})
	t.Run("confirmed", func(t *testing.T) {
		exec, s := setup(t, execPolicy)
		if r, err := s.WithdrawExec(ctx, b); err != nil || !r.Committed {
			t.Fatalf("withdraw: %+v %v", r, err)
		}
		if _, left := s.active[k]; left {
			t.Fatalf("confirmed withdrawal left state: %+v", s.active[k])
		}
		retry(t, exec, s, false, 1)
	})
	t.Run("not committed", func(t *testing.T) {
		exec, s := setup(t, execPolicy)
		exec.withdrawFail = true
		if r, err := s.WithdrawExec(ctx, b); err == nil || r.Committed {
			t.Fatalf("withdraw: %+v %v", r, err)
		}
		if !s.OwnsExec(b) || s.active[k].execCleanup {
			t.Fatalf("last-good plan not kept: %+v", s.active[k])
		}
		retry(t, exec, s, false, 1) // the caller retries, not the sweep
	})
}

// A plan with no exec plan before or after (http only) makes no exec call,
// so its exec section reports nothing published (zero); an exec plan is
// timed (SUB-10631 merge of #1283's exec timing).
func TestSectionBackendNoExecPublishesNothing(t *testing.T) {
	exec := &fakeBackend{plans: map[string]Plan{}}
	s, _ := NewSectionBackend(exec, nil, nil)
	at := time.Unix(0, 0)
	s.now = func() time.Time { at = at.Add(time.Second); return at }
	plan := func(policies ...CompiledPolicy) Plan { return Plan{Revision: digest(policies), Policies: policies} }
	httpOnly := CompiledPolicy{Identity: PolicyIdentity{UID: "h"}, Revision: "h"}
	b := Binding{ContainerID: "c"}
	for i := 0; i < 2; i++ {
		r, e, err := s.ReplaceExec(context.Background(), b, plan(httpOnly), nil)
		if err != nil || !r.Committed || e.Published != 0 || exec.replacements != 0 || exec.withdrawals != 0 {
			t.Fatalf("http only %d: %+v %+v %v, %d exec replacements, %d withdrawals", i, r, e, err, exec.replacements, exec.withdrawals)
		}
	}
	execPolicy := CompiledPolicy{Identity: PolicyIdentity{UID: "e"}, Revision: "e", Exec: api.ExecSection{Default: api.ActionDeny}}
	if _, e, err := s.ReplaceExec(context.Background(), b, plan(execPolicy, httpOnly), nil); err != nil || e.Published == 0 {
		t.Fatalf("exec plan not timed: %+v %v", e, err)
	}
}

// retiredFakeBackend is a fakeBackend that counts RetryRetired calls.
type retiredFakeBackend struct {
	*fakeBackend
	retries int
}

func (b *retiredFakeBackend) RetryRetired(context.Context, func(Binding) bool) { b.retries++ }

// denyingFenceProbe is a fence whose child of every binding is Strict and
// bound to no route: it denies every exec (execDenyingFence).
type denyingFenceProbe struct{ *reconcileFenceProbe }

func (denyingFenceProbe) DeniesExec(context.Context, Binding) bool { return true }

// The live shape of a Strict exec section added to a pod that already
// forked, next to a file or privilege section: the exec backend reports the
// terminal error with IG's status faults inside it (igbackend's
// TerminalCheck), unconfirmed, and the fence denies every exec. Ready names
// ExecBindingTerminal and keeps the fence's deny note. A cause beside the
// terminal error (a node not Ready) keeps ProtectionUnconfirmed, also with
// the note.
func TestSectionBackendStrictTerminalLiveShape(t *testing.T) {
	health := errors.Join(errors.New("route slot 0 holds {Generation:1} from a failed first publication: Strict adoption refused (AdoptionIdentity)"),
		errors.New("binding route generation 1, committed 0"), errors.New("binding root-task adoption refused: AdoptionIdentity"))
	for _, tc := range []struct {
		name   string
		beside error
		reason string
	}{
		{"status faults inside the terminal error", nil, ExecBindingTerminal},
		{"node not ready beside it", errors.New("shared node not ready"), "ProtectionUnconfirmed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			withSections := policy("policy", "ns")
			withSections.Spec.Mode = api.ModeEnforce
			withSections.Spec.Privilege = privilegeSection(api.ActionDeny)
			c, b, w, _ := setup(t, withSections)
			bound := binding()
			terminal := &ExecBindingTerminalError{Err: errors.Join(errors.New("publish route slot 0: Strict adoption refused (AdoptionIdentity)"), health)}
			b.failKeys = map[string]bool{bindingKey(bound): true}
			b.failErr, b.protectionUnconfirmed = errors.Join(terminal, tc.beside), true
			s, err := NewSectionBackend(b, &fakeBackend{plans: map[string]Plan{}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			c.backend = s
			c.options.ExecFence = denyingFenceProbe{&reconcileFenceProbe{backend: b}}
			read := func(context.Context, func(Binding) bool) ([]Binding, error) { return []Binding{bound}, nil }
			for i := range 3 {
				if err := c.Refresh(ctx, read); err == nil {
					t.Fatal("a terminal exec binding must fail")
				}
				ready := w.reports["policy"].Status.Conditions[0]
				if ready.Status != metav1.ConditionFalse || ready.Reason != tc.reason {
					t.Fatalf("refresh %d: ready %+v, want %s; error %s", i, ready, tc.reason, w.reports["policy"].Status.Error)
				}
				if !strings.Contains(ready.Message, "the exec restart fence denies every exec in them until they restart") {
					t.Fatalf("refresh %d: the fence's deny note is lost: %q", i, ready.Message)
				}
			}
		})
	}
}
