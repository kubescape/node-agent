package integration

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
)

// useHTTPOnlyPolicy replaces the controller with one whose only policy
// selects every pod of ns in enforce mode with an http section alone: the
// pod is Selected, not Strict, with no section a pod mark holds (batch 7
// F2).
func useHTTPOnlyPolicy(t *testing.T, s *Service, backend sandboxpolicy.Backend) {
	t.Helper()
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{sandboxpolicy.PolicyGVR: "SandboxPolicyList", sandboxpolicy.ClusterPolicyGVR: "ClusterSandboxPolicyList", sandboxpolicy.ClassesGVR: "SandboxPolicyClassesList"})
	p := &unstructured.Unstructured{Object: map[string]any{"apiVersion": api.SchemeGroupVersion.String(), "kind": "SandboxPolicy", "metadata": map[string]any{"name": "http", "namespace": "ns", "uid": "http-uid", "generation": int64(1)}, "spec": map[string]any{"selector": map[string]any{"podSelector": map[string]any{}}, "mode": "enforce", "containers": []any{"*"}, "http": map[string]any{"default": map[string]any{"llm": "audit", "mcp": "audit", "other": "allow"}, "decrypt": map[string]any{"exactHosts": []any{"api.example.com"}}}}}}
	if _, err := client.Resource(sandboxpolicy.PolicyGVR).Namespace("ns").Create(t.Context(), p, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	c, err := sandboxpolicy.NewController(client, backend, nil, nil, sandboxpolicy.Options{Node: api.NodeReference{Name: "node", UID: "node-uid"}, AgentNamespace: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.InitialSync(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.Controller = c
}

// TestCopilot1SectionlessSelectedUnmarks (Copilot round 1, #1176
// nrigate.go:367): an NRI-marked Strict pod whose policy becomes http-only
// is Selected, not Strict, with no section. The refresh's reclassification
// must remove the old Strict mark (as for an Unselected pod), not advance
// its memo and leave the mark in place.
func TestCopilot1SectionlessSelectedUnmarks(t *testing.T) {
	s, backend := nriTestService(t)
	n := readyNRIGate(t, s, backend)
	s.nriGate = n
	req := sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}}
	c := n.Classify(t.Context(), req)
	if c.Class != sandboxpolicy.PodSelected || !c.Strict {
		t.Fatalf("classification %+v", c)
	}
	sb, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.JoinAndMark(t.Context(), sb, c, soon()); err != nil {
		t.Fatal(err)
	}
	useHTTPOnlyPolicy(t, s, backend)
	s.inputEpoch.Add(1)
	c2 := n.Classify(t.Context(), req)
	if c2.Class != sandboxpolicy.PodSelected || c2.Strict || len(c2.Sections) != 0 || c2.Seq == c.Seq {
		t.Fatalf("after the http-only policy: %+v", c2)
	}
	s.podSeq = &c2.Seq
	for range 3 {
		s.bindPodPlans(t.Context(), nil, nil, nil, nil, false)
	}
	backend.mu.Lock()
	_, kept := backend.records["pod-uid"]
	backend.mu.Unlock()
	if backend.count("UnmarkPod") != 1 || kept || n.HoldsMark("pod-uid") {
		t.Fatalf("a sectionless Selected pod kept its Strict mark: calls %v, record kept %v", backend.calls, kept)
	}
	n.mu.Lock()
	left := len(n.payloads)
	n.mu.Unlock()
	if left != 0 {
		t.Fatal("an unmarked pod is still reclassified")
	}
}

// TestCopilot1PrunedPodPayloadDropped (Copilot round 1, #1176
// nrigate.go:343): a marked pod whose RemovePodSandbox was missed and whose
// gate entry prune removed (its cgroup is gone) is dead. Its payload is
// dropped: it is never reclassified, so it neither re-marks the dead pod
// nor spends the reclassification budget.
func TestCopilot1PrunedPodPayloadDropped(t *testing.T) {
	s, backend := nriTestService(t)
	n := readyNRIGate(t, s, backend)
	s.nriGate = n
	c := n.Classify(t.Context(), sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}})
	sb, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.JoinAndMark(t.Context(), sb, c, soon()); err != nil {
		t.Fatal(err)
	}
	marks := backend.count("MarkPod")
	n.gate.gone = func(uint64) bool { return true }
	n.gate.prune()
	n.gate.podMu.Lock()
	_, entry := n.gate.pods["pod-uid"]
	n.gate.podMu.Unlock()
	if entry {
		t.Fatal("prune kept the entry of a pod whose cgroup is gone")
	}
	moved := sandboxpolicy.Seq{Config: c.Seq.Config, Input: c.Seq.Input + 1}
	n.reclassifyUnbound(t.Context(), nil, moved)
	n.mu.Lock()
	left := len(n.payloads)
	n.mu.Unlock()
	if left != 0 || backend.count("MarkPod") != marks {
		t.Fatalf("a pruned pod was reclassified: %d payloads, calls %v", left, backend.calls)
	}
	n.gate.podMu.Lock()
	_, entry = n.gate.pods["pod-uid"]
	n.gate.podMu.Unlock()
	if entry {
		t.Fatal("reclassification re-created the gate entry of a pruned pod")
	}
}

// TestCopilot1AuditSourcesEnforceRuleKeepsMark (independent review A,
// MEDIUM): an Audit policy with ContainerProfile sources and a file rule in
// enforce mode is Strict for the gate (the S4 enforceOverride fix) with no
// section (sources). A refresh must keep its Strict mark: the sectionless
// unmark applies only to pods that are not Strict.
func TestCopilot1AuditSourcesEnforceRuleKeepsMark(t *testing.T) {
	s, backend := nriTestService(t)
	n := readyNRIGate(t, s, backend)
	s.nriGate = n
	req := sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}}
	c := n.Classify(t.Context(), req)
	sb, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.JoinAndMark(t.Context(), sb, c, soon()); err != nil {
		t.Fatal(err)
	}
	spec := api.PolicySpec{Containers: []string{"*"}, Mode: api.ModeAudit,
		Sources: []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}},
		File:    &api.FileSection{Default: api.ActionAllow, Rules: []api.FileRule{{Rule: api.Rule{Name: "no-etc", Action: api.ActionDeny, Mode: api.RuleEnforce}, Target: api.FileTarget{PathTarget: api.PathTarget{Path: []string{"/etc/**"}}, Access: []string{"write"}}}}}}
	p := &api.SandboxPolicy{TypeMeta: metav1.TypeMeta{APIVersion: api.SchemeGroupVersion.String(), Kind: "SandboxPolicy"}, ObjectMeta: metav1.ObjectMeta{Name: "sourced", Namespace: "ns", UID: "sourced-uid", Generation: 1}}
	p.Spec.PolicySpec = spec
	obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(p)
	if err != nil {
		t.Fatal(err)
	}
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{sandboxpolicy.PolicyGVR: "SandboxPolicyList", sandboxpolicy.ClusterPolicyGVR: "ClusterSandboxPolicyList", sandboxpolicy.ClassesGVR: "SandboxPolicyClassesList"})
	if _, err := client.Resource(sandboxpolicy.PolicyGVR).Namespace("ns").Create(t.Context(), &unstructured.Unstructured{Object: obj}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	ctl, err := sandboxpolicy.NewController(client, backend, nil, nil, sandboxpolicy.Options{Node: api.NodeReference{Name: "node", UID: "node-uid"}, AgentNamespace: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	if err := ctl.InitialSync(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.Controller = ctl
	s.inputEpoch.Add(1)
	c2 := n.Classify(t.Context(), req)
	if c2.Class != sandboxpolicy.PodSelected || !c2.Strict || len(c2.Sections) != 0 || c2.Shape&sandboxpolicy.ShapeSources == 0 {
		t.Fatalf("an Audit policy with sources and an enforce file rule: %+v", c2)
	}
	s.podSeq = &c2.Seq
	for range 3 {
		s.bindPodPlans(t.Context(), nil, nil, nil, nil, false)
	}
	if backend.count("UnmarkPod") != 0 || !n.HoldsMark("pod-uid") {
		t.Fatalf("a Strict sectionless pod lost its mark: calls %v", backend.calls)
	}
}

// TestCopilot3ReclassifyOutsideTheWriteLock (Copilot #1176 4792357705,
// review b M3): through bindPodPlans, which holds the pod gate's writeMu
// exclusively from its pod cgroup lookup to afterBind, the reclassification
// of an unbound marked pod awaits a worker that needs writeMu shared. It
// must run after the exclusive section: the unmark completes at once, the
// refresh does not stall for the reclassification budget, and nothing is
// reported.
func TestCopilot3ReclassifyOutsideTheWriteLock(t *testing.T) {
	s, backend := nriTestService(t)
	n := readyNRIGate(t, s, backend)
	s.nriGate = n
	var reported []error
	s.options.OnError = func(err error) { reported = append(reported, err) }
	req := sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}}
	c := n.Classify(t.Context(), req)
	sb, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.JoinAndMark(t.Context(), sb, c, soon()); err != nil {
		t.Fatal(err)
	}
	useNoPolicy(t, s, backend)
	s.inputEpoch.Add(1)
	c2 := n.Classify(t.Context(), req)
	if c2.Class != sandboxpolicy.PodUnselected {
		t.Fatalf("after deleting the policy: %+v", c2)
	}
	s.podSeq = &c2.Seq
	start := time.Now()
	s.bindPodPlans(t.Context(), nil, nil, nil, nil, false)
	took := time.Since(start)
	backend.mu.Lock()
	_, kept := backend.records["pod-uid"]
	backend.mu.Unlock()
	n.mu.Lock()
	left := len(n.payloads)
	n.mu.Unlock()
	if took >= reclassifyBudget/2 || len(reported) != 0 || kept || left != 0 {
		t.Fatalf("the refresh took %v (budget %v), reported %v, record kept %v, %d payloads; calls %v", took, reclassifyBudget, reported, kept, left, backend.calls)
	}
}

// TestCopilot3bHeldMarkStrict (round 3b): the plugin refuses a failed
// unmark only while the held mark may deny. HeldMarkStrict reads the plan
// the pod gate holds: Strict for an enforce policy, Audit for an audit
// one, and unknown with no plan (no entry, or after a release).
func TestCopilot3bHeldMarkStrict(t *testing.T) {
	for _, audit := range []bool{false, true} {
		s, backend := nriTestService(t)
		if audit {
			useAuditPolicy(t, s, backend.fakeGateBackend)
		}
		n := readyNRIGate(t, s, backend)
		if strict, known := n.HeldMarkStrict("pod-uid"); known || strict {
			t.Fatalf("audit=%v: no entry: strict %v known %v, want unknown", audit, strict, known)
		}
		c := n.Classify(t.Context(), sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}})
		sb, err := n.Sandbox(nriTestPod("sb1", 42))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := n.JoinAndMark(t.Context(), sb, c, soon()); err != nil {
			t.Fatal(err)
		}
		if strict, known := n.HeldMarkStrict("pod-uid"); !known || strict == audit {
			t.Fatalf("audit=%v: marked: strict %v known %v", audit, strict, known)
		}
		if _, err := n.ReleaseSandbox(t.Context(), sb, soon()); err != nil {
			t.Fatal(err)
		}
		if strict, known := n.HeldMarkStrict("pod-uid"); known || strict {
			t.Fatalf("audit=%v: released: strict %v known %v, want unknown", audit, strict, known)
		}
	}
}

// TestCopilot3cHeldMarkGateStrict (round 3c): a mark held for an Audit
// policy with an enforce override (Plan.GateStrict, no enforce policy) is
// Strict for HeldMarkStrict, as the backend classes it; a failed unmark of
// it refuses the pod.
func TestCopilot3cHeldMarkGateStrict(t *testing.T) {
	s, backend := nriTestService(t)
	n := readyNRIGate(t, s, backend)
	sb, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	c := auditWithEnforceFileRule(sandboxpolicy.Seq{Config: 1, Input: 1})
	if _, err := n.JoinAndMark(t.Context(), sb, c, soon()); err != nil {
		t.Fatal(err)
	}
	if r := backend.rec("pod-uid"); r == nil || !r.strict {
		t.Fatalf("setup: the backend holds no Strict mark: %+v", r)
	}
	if strict, known := n.HeldMarkStrict("pod-uid"); !known || !strict {
		t.Fatalf("GateStrict-held mark: strict %v known %v, want a known Strict mark", strict, known)
	}
	if planStrict(sandboxpolicy.Plan{Policies: c.Sections[sandboxpolicy.SectionFile].Plan.Policies}) {
		t.Fatal("an Audit plan with no GateStrict is Strict")
	}
}

// auditOf is c in audit mode at seq: every policy of every section in
// audit mode, with no enforce override.
func auditOf(c sandboxpolicy.PodClassification, seq sandboxpolicy.Seq) sandboxpolicy.PodClassification {
	out := c
	out.Strict, out.Seq = false, seq
	out.Sections = map[string]sandboxpolicy.SectionPlan{}
	for name, sec := range c.Sections {
		plan := sec.Plan
		plan.Policies = slices.Clone(plan.Policies)
		for i := range plan.Policies {
			plan.Policies[i].Mode = api.ModeAudit
		}
		plan.GateStrict = nil
		out.Sections[name] = sandboxpolicy.SectionPlan{Plan: plan, Digest: planKeyOf(plan), Strict: false}
	}
	return out
}

// strictThenAudit Strict-marks the test pod at its classification's
// sequence S, then records an Audit plan for it at audit(S) with the
// backend's mark answering markErr (nil: the backend decides). It returns
// the nriGate and S.
func strictThenAudit(t *testing.T, s *Service, backend *nriTestBackend, audit func(sandboxpolicy.Seq) sandboxpolicy.Seq, markErr error) (*nriGate, sandboxpolicy.Seq) {
	t.Helper()
	n := readyNRIGate(t, s, backend)
	c := n.Classify(t.Context(), sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}})
	if !c.Strict {
		t.Fatalf("setup: classification %+v", c)
	}
	sb, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.JoinAndMark(t.Context(), sb, c, soon()); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	backend.markErr = markErr
	backend.mu.Unlock()
	_, _ = n.JoinAndMark(t.Context(), sb, auditOf(c, audit(c.Seq)), soon())
	backend.mu.Lock()
	backend.markErr = nil
	backend.mu.Unlock()
	return n, c.Seq
}

// TestCopilot3dHeldMarkStrictIsSticky (round 3d, rev-a NEW MEDIUM): the
// gate entry records an Audit plan before its MarkPod runs and keeps it
// when the mark fails, while the backend keeps the Strict record. The held
// answer stays Strict until a write proven to replace the Strict plan was
// accepted.
func TestCopilot3dHeldMarkStrictIsSticky(t *testing.T) {
	same := func(seq sandboxpolicy.Seq) sandboxpolicy.Seq { return seq }
	newer := func(seq sandboxpolicy.Seq) sandboxpolicy.Seq {
		return sandboxpolicy.Seq{Config: seq.Config, Input: seq.Input + 1}
	}
	notReady := errors.New("privilege: instance not ready")
	for _, tc := range []struct {
		name       string
		audit      func(sandboxpolicy.Seq) sandboxpolicy.Seq
		markErr    error
		wantStrict bool
	}{
		{name: "Audit at the same sequence, refused as stale", audit: same, wantStrict: true},
		{name: "Audit at a newer sequence, not ready", audit: newer, markErr: notReady, wantStrict: true},
		{name: "Audit at a newer sequence, accepted", audit: newer, wantStrict: false},
	} {
		s, backend := nriTestService(t)
		n, _ := strictThenAudit(t, s, backend, tc.audit, tc.markErr)
		if r := backend.rec("pod-uid"); r == nil || r.strict != tc.wantStrict {
			t.Fatalf("%s: setup: backend record %+v", tc.name, r)
		}
		if strict, known := n.HeldMarkStrict("pod-uid"); !known || strict != tc.wantStrict {
			t.Fatalf("%s: HeldMarkStrict = strict %v known %v, want strict %v (the backend's record)", tc.name, strict, known, tc.wantStrict)
		}
	}
}

// TestCopilot3dStickyClearedOnlyByANewerWrite (round 3d): an older Audit
// mark accepted after a newer Strict plan was sent does not clear the held
// Strict answer, whatever the jobs' order; an accepted unmark at a newer
// sequence, or a release, does.
func TestCopilot3dStickyClearedOnlyByANewerWrite(t *testing.T) {
	s, backend := nriTestService(t)
	n := readyNRIGate(t, s, backend)
	uid := types.UID("pod-uid")
	s1, s2, s3 := sandboxpolicy.Seq{Config: 1, Input: 1}, sandboxpolicy.Seq{Config: 1, Input: 2}, sandboxpolicy.Seq{Config: 1, Input: 3}
	priv := []string{sandboxpolicy.SectionPrivilege}
	n.mu.Lock()
	n.noteStrictLocked(uid, sandboxpolicy.SectionPrivilege, s2)
	n.clearStrictLocked(uid, priv, s1) // an older Audit job finished last
	n.clearStrictLocked(uid, priv, s2) // an Audit job at the same sequence
	held := len(n.mayStrict[uid]) > 0
	n.mu.Unlock()
	if !held {
		t.Fatal("an Audit write not newer than the Strict plan cleared it")
	}
	n.mu.Lock()
	n.clearStrictLocked(uid, []string{sandboxpolicy.SectionFile}, s3) // another section
	held = len(n.mayStrict[uid]) > 0
	n.clearStrictLocked(uid, nil, s3) // an unmark at a newer sequence
	gone := n.mayStrict[uid] == nil
	n.mu.Unlock()
	if !held || !gone {
		t.Fatalf("another section's write cleared it (%v), or a newer unmark did not (%v)", !held, !gone)
	}
}
