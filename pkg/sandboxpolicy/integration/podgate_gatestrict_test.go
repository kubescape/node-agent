package integration

import (
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// auditWithEnforceFileRule is the classification of a pod selected by an
// Audit policy whose file section has an enforce rule: S4 marks the file
// section plan GateStrict (and Strict) without changing the policy's mode.
func auditWithEnforceFileRule(seq sandboxpolicy.Seq) sandboxpolicy.PodClassification {
	p := sandboxpolicy.CompiledPolicy{Identity: sandboxpolicy.PolicyIdentity{UID: "audit-file", Kind: "SandboxPolicy", Namespace: "ns", Name: "audit-file"}, Mode: api.ModeAudit, File: &sandboxpolicy.FilePlan{}}
	plan := sandboxpolicy.Plan{Policies: []sandboxpolicy.CompiledPolicy{p}, GateStrict: map[string]bool{sandboxpolicy.SectionFile: true}}
	return sandboxpolicy.PodClassification{Class: sandboxpolicy.PodSelected, Seq: seq, Strict: true,
		Sections: map[string]sandboxpolicy.SectionPlan{sandboxpolicy.SectionFile: {Plan: plan, Digest: planKeyOf(plan), Strict: true}}}
}

// Copilot #1165 4792384813 (rev-b MERGE-1): the NRI mark carries the
// section's GateStrict: the first JoinAndMark writes a Strict pending mark,
// and the hold reads it back Strict.
func TestJoinAndMarkCarriesGateStrict(t *testing.T) {
	b := newFakeGateBackend()
	g := newPodGate(t.Context(), b, nil)
	c := auditWithEnforceFileRule(sandboxpolicy.Seq{Config: 1, Input: 1})
	res, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), c, soon())
	if err != nil {
		t.Fatal(err)
	}
	if r := b.rec("pod-uid"); r == nil || !r.strict {
		t.Fatalf("an Audit policy with an enforce override got an Audit pending mark: %+v", r)
	}
	if len(res) != 1 || !res[0].Strict {
		t.Fatalf("mark results: %+v", res)
	}
	got := b.ConfirmPod("pod-uid", 77, classificationPlan(c))
	if len(got) != 1 || !got[0].Strict || got[0].State != sandboxpolicy.PodSectionPending {
		t.Fatalf("confirmation: %+v", got)
	}
	g.wait()
}

// A refresh raised the record to Strict (PodPlansAt carries GateStrict); a
// newer JoinAndMark with the same classification must not loosen it.
func TestJoinAndMarkKeepsARaisedGateStrict(t *testing.T) {
	b := newFakeGateBackend()
	g := newPodGate(t.Context(), b, nil)
	c := auditWithEnforceFileRule(sandboxpolicy.Seq{Config: 1, Input: 1})
	if _, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), c, soon()); err != nil {
		t.Fatal(err)
	}
	sb := testSandbox("sb1")
	refresh := sandboxpolicy.Seq{Config: 2, Input: 2}
	plan := c.Sections[sandboxpolicy.SectionFile].Plan
	if err := b.BindPodsAt(t.Context(), []sandboxpolicy.PodBinding{{PodUID: sb.UID, Namespace: sb.Namespace, PodName: sb.Name, CgroupID: sb.CgroupID, CgroupPath: sb.CgroupPath, Plan: plan}}, refresh); err != nil {
		t.Fatal(err)
	}
	if r := b.rec("pod-uid"); r == nil || !r.strict {
		t.Fatalf("setup: the refresh did not raise the record: %+v", r)
	}
	newer := auditWithEnforceFileRule(sandboxpolicy.Seq{Config: 3, Input: 3})
	if _, err := g.JoinAndMark(t.Context(), sb, newer, soon()); err != nil {
		t.Fatal(err)
	}
	if r := b.rec("pod-uid"); r == nil || !r.strict {
		t.Fatalf("a newer JoinAndMark loosened a GateStrict record to Audit: %+v", r)
	}
	g.wait()
}

// The job keys tell a GateStrict classification from one without it: a
// Strict mark never joins a queued Audit mark of the same policies.
func TestPlanKeyCarriesGateStrict(t *testing.T) {
	strict := auditWithEnforceFileRule(sandboxpolicy.Seq{Config: 1, Input: 1})
	audit := auditWithEnforceFileRule(sandboxpolicy.Seq{Config: 1, Input: 1})
	sp := audit.Sections[sandboxpolicy.SectionFile]
	sp.Plan.GateStrict, sp.Strict = nil, false
	audit.Sections = map[string]sandboxpolicy.SectionPlan{sandboxpolicy.SectionFile: sp}
	if planKey(strict) == planKey(audit) {
		t.Fatalf("one key for a Strict and an Audit pending class: %q", planKey(strict))
	}
}
