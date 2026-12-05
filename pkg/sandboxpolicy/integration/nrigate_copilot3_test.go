package integration

// Regression tests for Copilot's review of #1178 (round 3): a pod in
// backoff is still classified, and a new outcome is written at once
// (4792363978); the refresh's unmarkDeselected shares the backoff of a
// failed unmark (4792364036); a failed Strict mark never backs off
// (4792364075).

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
)

// c3Policy is a namespaced privilege policy of ns: mode, the denied
// syscall, and the pod selector's matchLabels (nil: every pod).
func c3Policy(name, mode, syscall string, match map[string]any) *unstructured.Unstructured {
	selector := map[string]any{}
	if match != nil {
		selector["matchLabels"] = match
	}
	return &unstructured.Unstructured{Object: map[string]any{"apiVersion": api.SchemeGroupVersion.String(), "kind": "SandboxPolicy", "metadata": map[string]any{"name": name, "namespace": "ns", "uid": name + "-uid", "generation": int64(1)}, "spec": map[string]any{"selector": map[string]any{"podSelector": selector}, "mode": mode, "containers": []any{"*"}, "privilege": map[string]any{"default": "allow", "rules": []any{map[string]any{"name": "no-" + syscall, "action": "deny", "target": map[string]any{"syscall": []any{syscall}}}}}}}}
}

// c3UsePolicies replaces the controller with one holding policies. A new
// controller restarts configSeq: the caller moves the input epoch.
func c3UsePolicies(t *testing.T, s *Service, backend sandboxpolicy.Backend, policies ...*unstructured.Unstructured) {
	t.Helper()
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{sandboxpolicy.PolicyGVR: "SandboxPolicyList", sandboxpolicy.ClusterPolicyGVR: "ClusterSandboxPolicyList", sandboxpolicy.ClassesGVR: "SandboxPolicyClassesList"})
	for _, p := range policies {
		if _, err := client.Resource(sandboxpolicy.PolicyGVR).Namespace("ns").Create(t.Context(), p, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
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

// c3Refresh is one gate refresh's bindPodPlans with no API plan.
func c3Refresh(s *Service) {
	s.bindPodPlans(context.Background(), nil, nil, nil, nil, false)
}

// TestCopilot3BackoffStillClassifies (#1178 4792363978): an NRI-only pod
// (the informer misses it; classified by GET) whose changed Audit plan
// keeps failing to mark backs off. Its API labels then select an existing
// Strict policy, which moves no sequence. The next refresh classifies it,
// sees a new outcome, and Strict-marks it at once.
func TestCopilot3BackoffStillClassifies(t *testing.T) {
	s, backend := nriTestService(t)
	c3UsePolicies(t, s, backend.fakeGateBackend, c3Policy("audit", "audit", "chroot", nil))
	n := readyNRIGate(t, s, backend)
	s.nriGate = n
	clock := v4Clock(n)
	req := sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}}
	c := n.Classify(t.Context(), req)
	sb, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.JoinAndMark(t.Context(), sb, c, soon()); err != nil {
		t.Fatal(err)
	}
	idx := s.pods.Core().V1().Pods().Informer().GetIndexer()
	_ = idx.Delete(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod", Namespace: "ns", UID: "pod-uid"}})
	// The Audit plan changes; a Strict policy selects tier=strict only.
	c3UsePolicies(t, s, backend.fakeGateBackend, c3Policy("audit", "audit", "mount", nil), c3Policy("strict", "enforce", "chroot", map[string]any{"tier": "strict"}))
	s.inputEpoch.Add(1)
	c2 := n.Classify(t.Context(), req)
	if c2.Class != sandboxpolicy.PodSelected || c2.Strict {
		t.Fatalf("changed Audit classification %+v", c2)
	}
	seq := c2.Seq
	s.podSeq = &seq
	backend.mu.Lock()
	backend.markErr = errors.New("privilege: instance not ready")
	backend.mu.Unlock()
	for range 3 {
		c3Refresh(s)
	}
	if p := v4Payload(n); p.fails != 2 || !p.retryAt.After(*clock) {
		t.Fatalf("no backoff after 2 failed Audit marks: payload %+v", p)
	}
	// The pod's labels change in the API: no input epoch moves.
	pods := s.options.Kubernetes.(*kubefake.Clientset).CoreV1().Pods("ns")
	pod, err := pods.Get(t.Context(), "pod", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pod.Labels = map[string]string{"tier": "strict"}
	if _, err := pods.Update(t.Context(), pod, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	_ = idx.Delete(pod)
	if c3 := n.Classify(t.Context(), req); !c3.Strict || c3.Seq != seq {
		t.Fatalf("the relabeled pod: %+v (refresh seq %v)", c3, seq)
	}
	backend.mu.Lock()
	backend.markErr = nil
	backend.mu.Unlock()
	c3Refresh(s) // no time passed: mid-backoff
	if !strictRecordV4(backend) {
		t.Fatalf("a pod in backoff was not Strict-marked when its API labels selected a Strict policy: calls %v", backend.calls)
	}
}

// TestCopilot3StrictMarkFailureNoBackoff (#1178 4792364075): a running pod
// with no backend record of its now-Strict section (BindPodsAt never
// creates one for started containers) is retried on every refresh while
// its Strict mark fails, and is Strict-marked on the first refresh after
// the backend recovers.
func TestCopilot3StrictMarkFailureNoBackoff(t *testing.T) {
	s, backend, n, _ := v4AuditMarkedThenEnforce(t)
	clock := v4Clock(n)
	backend.mu.Lock()
	delete(backend.records, "pod-uid") // the missing record
	backend.markErr = errors.New("privilege: instance not ready")
	backend.mu.Unlock()
	before := backend.count("MarkPod")
	for range 12 {
		*clock = clock.Add(5 * time.Second)
		c3Refresh(s)
	}
	if got := backend.count("MarkPod") - before; got != 12 {
		t.Fatalf("12 refreshes over 60 s with a failing Strict mark: %d MarkPod, want 12 (no backoff)", got)
	}
	if p := v4Payload(n); p.fails != 0 || !p.retryAt.IsZero() {
		t.Fatalf("a failing Strict mark has backoff state: payload %+v", p)
	}
	backend.mu.Lock()
	backend.markErr = nil
	backend.mu.Unlock()
	*clock = clock.Add(time.Second)
	c3Refresh(s)
	if !strictRecordV4(backend) {
		t.Fatalf("the pod is not Strict-marked on the first refresh after recovery: calls %v", backend.calls)
	}
}

// c3UnmarkFailBackend fails every UnmarkPod while fail is set.
type c3UnmarkFailBackend struct {
	*nriTestBackend
	fail    atomic.Bool
	unmarks atomic.Int32
}

func (b *c3UnmarkFailBackend) UnmarkPod(ctx context.Context, uid types.UID, cgroup uint64, seq sandboxpolicy.Seq) error {
	b.unmarks.Add(1)
	if b.fail.Load() {
		return fmt.Errorf("privilege pod %s: instance not ready", uid)
	}
	return b.nriTestBackend.UnmarkPod(ctx, uid, cgroup, seq)
}

// TestCopilot3DeselectSharesUnmarkBackoff (#1178 4792364036): a pod the
// API path bound and NRI marked, still scheduled after its policy is
// deleted, whose unmark keeps failing. Through full bindGatePods
// refreshes, the reclassification's unmark and unmarkDeselected's share
// one backoff: at one sequence, with no time passing, two refreshes try
// it, then nothing until the retry is due.
func TestCopilot3DeselectSharesUnmarkBackoff(t *testing.T) {
	s, inner := nriTestService(t)
	backend := &c3UnmarkFailBackend{nriTestBackend: inner}
	s.backend = backend
	s.inputEpoch.Store(1)
	n := readyNRIGate(t, s, inner)
	s.nriGate = n
	clock := v4Clock(n)
	s.bindPods(t.Context())
	s.gate.Load().wait()
	if inner.rec("pod-uid") == nil {
		t.Fatalf("the first refresh did not bind the pod: %v", inner.callNames())
	}
	c := n.Classify(t.Context(), sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}})
	sb, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.JoinAndMark(t.Context(), sb, c, soon()); err != nil {
		t.Fatal(err)
	}
	useNoPolicy(t, s, inner.fakeGateBackend)
	s.inputEpoch.Add(1)
	backend.fail.Store(true)
	refresh := func() {
		s.bindPods(t.Context())
		s.gate.Load().wait()
	}
	refresh()
	refresh()
	if p := v4Payload(n); p.fails != 2 || !p.retryAt.After(*clock) {
		t.Fatalf("no unmark backoff after 2 failures: payload %+v", p)
	}
	before := backend.unmarks.Load()
	for range 5 {
		refresh()
	}
	if got := backend.unmarks.Load() - before; got != 0 {
		t.Fatalf("5 refreshes mid-backoff at one sequence: %d UnmarkPod, want 0 (both paths wait)", got)
	}
	// The retry is due: both paths may try again, and a recovery unmarks.
	*clock = v4Payload(n).retryAt
	backend.fail.Store(false)
	refresh()
	if inner.rec("pod-uid") != nil {
		t.Fatalf("the pod was not unmarked once its retry was due: %v", inner.callNames())
	}
}

// v4AuditMarkedThenAuditChanged is v4AuditMarkedThenEnforce with a changed
// Audit plan instead of an enforce one: the outcome a failed mark backs off
// for (a failed Strict mark never does, #1178 4792364075).
func v4AuditMarkedThenAuditChanged(t *testing.T) (*Service, *nriTestBackend, *nriGate, sandboxpolicy.Seq) {
	t.Helper()
	s, backend := nriTestService(t)
	c3UsePolicies(t, s, backend.fakeGateBackend, c3Policy("audit", "audit", "chroot", nil))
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
	c3UsePolicies(t, s, backend.fakeGateBackend, c3Policy("audit", "audit", "mount", nil))
	s.inputEpoch.Add(1)
	c2 := n.Classify(t.Context(), req)
	if c2.Class != sandboxpolicy.PodSelected || c2.Strict || c2.Seq == c.Seq || planKey(c2) == planKey(c) {
		t.Fatalf("changed Audit classification %+v", c2)
	}
	s.podSeq = &c2.Seq
	return s, backend, n, c2.Seq
}

// TestCopilot10ExecOnlyReplacementSharesUnmarkBackoff (Copilot #1178
// 4802098741): the pod's policy is replaced by an enforce exec-only one
// (Selected, Strict, no section, no shape: no pod binding wanted). Through
// full bindGatePods refreshes with a failing unmark, the reclassification
// and unmarkDeselected share one backoff for that outcome: at one
// sequence, with no time passing, two refreshes try it, then nothing until
// the retry is due.
func TestCopilot10ExecOnlyReplacementSharesUnmarkBackoff(t *testing.T) {
	s, inner := nriTestService(t)
	backend := &c3UnmarkFailBackend{nriTestBackend: inner}
	s.backend = backend
	s.inputEpoch.Store(1)
	n := readyNRIGate(t, s, inner)
	s.nriGate = n
	clock := v4Clock(n)
	s.bindPods(t.Context())
	s.gate.Load().wait()
	if inner.rec("pod-uid") == nil {
		t.Fatalf("the first refresh did not bind the pod: %v", inner.callNames())
	}
	req := sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}}
	sb, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.JoinAndMark(t.Context(), sb, n.Classify(t.Context(), req), soon()); err != nil {
		t.Fatal(err)
	}
	execOnly := &unstructured.Unstructured{Object: map[string]any{"apiVersion": api.SchemeGroupVersion.String(), "kind": "SandboxPolicy", "metadata": map[string]any{"name": "exec", "namespace": "ns", "uid": "exec-uid", "generation": int64(1)}, "spec": map[string]any{"selector": map[string]any{"podSelector": map[string]any{}}, "mode": "enforce", "containers": []any{"*"}, "exec": map[string]any{"default": "deny"}}}}
	c3UsePolicies(t, s, inner.fakeGateBackend, execOnly)
	s.inputEpoch.Add(1)
	if c := n.Classify(t.Context(), req); c.Class != sandboxpolicy.PodSelected || !c.Strict || len(c.Sections) != 0 || c.Shape != 0 {
		t.Fatalf("setup: exec-only classification %+v", c)
	}
	backend.fail.Store(true)
	refresh := func() {
		s.bindPods(t.Context())
		s.gate.Load().wait()
	}
	refresh()
	refresh()
	if p := v4Payload(n); p.fails != 2 || !p.retryAt.After(*clock) {
		t.Fatalf("no shared backoff after 2 failed exec-only unmarks: payload %+v", p)
	}
	before := backend.unmarks.Load()
	for range 5 {
		refresh()
	}
	if got := backend.unmarks.Load() - before; got != 0 {
		t.Fatalf("5 refreshes mid-backoff at one sequence: %d UnmarkPod, want 0 (both paths wait)", got)
	}
}
