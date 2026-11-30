package igbackend

import (
	"context"
	"errors"
	"testing"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

func TestExecFenceModeCompiledRuleOverrides(t *testing.T) {
	for _, tc := range []struct {
		mode     api.PolicyMode
		override api.RuleMode
		want     rf.Mode
	}{{"audit", "audit", rf.Audit}, {"audit", "enforce", rf.Strict}, {"enforce", "audit", rf.Strict}} {
		p := sandboxpolicy.Plan{Revision: "plan", Policies: []sandboxpolicy.CompiledPolicy{{Identity: sandboxpolicy.PolicyIdentity{UID: "uid"}, Revision: "r", Mode: tc.mode, Exec: api.ExecSection{Rules: []api.ExecRule{{Rule: api.Rule{Name: "rule", Action: "deny", Mode: tc.override}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/bin/false"}}}}}}}}}
		got, err := ExecFenceMode(sandboxpolicy.Binding{ContainerName: "app"}, p)
		if err != nil || got != tc.want {
			t.Fatalf("mode=%s override=%s got=%d err=%v", tc.mode, tc.override, got, err)
		}
	}
}
func TestExecFenceModeRejectsUnresolvedPlan(t *testing.T) {
	p := fullPlan()
	p.Policies[0].Exec.Rules[0].Target.PathClass = []string{"unresolved"}
	if _, err := ExecFenceMode(sandboxpolicy.Binding{ContainerName: "app"}, p); err == nil {
		t.Fatal("unresolved class accepted")
	}
}

type sectionStub struct{}

func (sectionStub) Replace(context.Context, sandboxpolicy.Binding, sandboxpolicy.Plan) (sandboxpolicy.ReplaceResult, error) {
	return sandboxpolicy.ReplaceResult{}, errors.New("not called")
}
func (sectionStub) Withdraw(context.Context, sandboxpolicy.Binding) (sandboxpolicy.WithdrawResult, error) {
	return sandboxpolicy.WithdrawResult{}, errors.New("not called")
}

// An enforced network-only policy must not make an Audit exec plan Strict:
// the fence classifies the exec plan that SectionBackend gives FullBackend.
func TestExecFenceModeClassifiesSectionExecPlan(t *testing.T) {
	sections, err := sandboxpolicy.NewSectionBackend(sectionStub{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	sections.WithNetwork(sectionStub{}, nil)
	audit := sandboxpolicy.CompiledPolicy{Identity: sandboxpolicy.PolicyIdentity{UID: "exec"}, Revision: "r1", Mode: api.ModeAudit, RootRole: "agent", Exec: api.ExecSection{Default: api.ActionAllow}}
	network := sandboxpolicy.CompiledPolicy{Identity: sandboxpolicy.PolicyIdentity{UID: "network"}, Revision: "r2", Mode: api.ModeEnforce, RootRole: "agent", Network: &sandboxpolicy.NetworkPlan{}}
	plan := sandboxpolicy.Plan{Revision: "whole", Policies: []sandboxpolicy.CompiledPolicy{audit, network}}
	b := sandboxpolicy.Binding{ContainerName: "app"}
	exec := sections.ExecPlan(plan)
	if len(exec.Policies) != 1 || exec.Policies[0].Identity.UID != "exec" || exec.Revision == "" || exec.Revision == plan.Revision {
		t.Fatalf("exec plan %+v", exec)
	}
	if got, err := ExecFenceMode(b, exec); err != nil || got != rf.Audit {
		t.Fatalf("exec plan class %d, %v; want Audit", got, err)
	}
	// The whole binding plan would classify Strict: the defect this guards.
	if got, err := ExecFenceMode(b, plan); err != nil || got != rf.Strict {
		t.Fatalf("whole plan class %d, %v; want Strict", got, err)
	}
}
