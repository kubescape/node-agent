package integration

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// TestCR1178BackoffSurvivesUnchangedRefreshes (CodeRabbit #1178
// 4811231571): every Controller.Refresh moves configSeq, changed or not.
// A failing Audit mark, retried across 30 such refreshes 5 s apart (each
// at a newer sequence, from the real Refresh and PodPlansAt), follows the
// doubling schedule up to the 60 s cap instead of being retried on every
// refresh; a real policy change (a new plan digest) then retries at once
// and restarts the schedule.
func TestCR1178BackoffSurvivesUnchangedRefreshes(t *testing.T) {
	s, backend, n, _ := v4AuditMarkedThenAuditChanged(t)
	clock := v4Clock(n)
	backend.mu.Lock()
	backend.markErr = errors.New("privilege: instance not ready")
	backend.mu.Unlock()
	none := func(context.Context, func(sandboxpolicy.Binding) bool) ([]sandboxpolicy.Binding, error) {
		return nil, nil
	}
	var last sandboxpolicy.Seq
	refresh := func() {
		t.Helper()
		if err := s.Controller.Refresh(t.Context(), none); err != nil {
			t.Fatal(err)
		}
		_, configSeq, ok := s.Controller.PodPlansAt(nil)
		seq := sandboxpolicy.Seq{Config: configSeq, Input: s.inputEpoch.Load()}
		if !ok || seq == last {
			t.Fatalf("an unchanged Refresh did not move the sequence: %v (known %v)", seq, ok)
		}
		last = seq
		s.podSeq = &seq
		s.bindPodPlans(t.Context(), nil, nil, nil, nil, false)
	}
	start := *clock
	var tries []time.Duration
	for range 30 {
		*clock = clock.Add(5 * time.Second)
		before := backend.count("MarkPod")
		refresh()
		if backend.count("MarkPod") != before {
			tries = append(tries, clock.Sub(start))
		}
	}
	// The first failure at +5 s, its immediate retry at +10 s, then waits
	// of 5, 10, 20, 40 and 60 s (the cap).
	want := []time.Duration{5 * time.Second, 10 * time.Second, 15 * time.Second, 25 * time.Second, 45 * time.Second, 85 * time.Second, 145 * time.Second}
	if len(tries) != len(want) {
		t.Fatalf("30 unchanged refreshes over 150 s: tries at %v, want %v", tries, want)
	}
	for i := range want {
		if tries[i] != want[i] {
			t.Fatalf("30 unchanged refreshes over 150 s: tries at %v, want %v", tries, want)
		}
	}
	p := v4Payload(n)
	if p.fails != 7 || p.retryAt.Sub(start) != 205*time.Second {
		t.Fatalf("after 7 failures: fails %d, next retry at +%v; want 7, +3m25s (the 60 s cap)", p.fails, p.retryAt.Sub(start))
	}
	// A real change of the pod's policy (another rule: a new digest)
	// retries at once, mid-backoff, and restarts the schedule.
	c3UsePolicies(t, s, backend.fakeGateBackend, c3Policy("audit", "audit", "ptrace", nil))
	last = sandboxpolicy.Seq{}
	before := backend.count("MarkPod")
	refresh()
	if backend.count("MarkPod") != before+1 {
		t.Fatalf("a policy change did not retry at once: MarkPod %d -> %d", before, backend.count("MarkPod"))
	}
	if p := v4Payload(n); p.fails != 1 {
		t.Fatalf("a policy change did not restart the schedule: fails %d", p.fails)
	}
}

// TestCR1178StaleRefusalDoesNotBackOff (CodeRabbit #1178 4811231571): with
// the history keyed by outcome, a write refused as stale (a newer
// classification wrote the pod) keeps the per-refresh retry the sequence
// used to give it: its retry at the next, newer sequence resolves it.
func TestCR1178StaleRefusalDoesNotBackOff(t *testing.T) {
	s, backend, n, _ := v4AuditMarkedThenAuditChanged(t)
	v4Clock(n)
	backend.mu.Lock()
	backend.markErr = fmt.Errorf("privilege pod ns/pod: %w", sandboxpolicy.ErrStaleSequence)
	backend.mu.Unlock()
	before := backend.count("MarkPod")
	for range 5 {
		s.bindPodPlans(t.Context(), nil, nil, nil, nil, false)
	}
	if got, p := backend.count("MarkPod")-before, v4Payload(n); got != 5 || p.fails != 0 || !p.retryAt.IsZero() {
		t.Fatalf("5 refreshes with a stale refusal: %d MarkPod, payload fails %d retryAt %v; want 5, no backoff", got, p.fails, p.retryAt)
	}
}

// cr1178BackingOff fails the pod's Audit mark twice with no time passing,
// so the next try waits for the backoff.
func cr1178BackingOff(t *testing.T, s *Service, backend *nriTestBackend, n *nriGate) {
	t.Helper()
	backend.mu.Lock()
	backend.markErr = errors.New("privilege: instance not ready")
	backend.mu.Unlock()
	s.bindPodPlans(t.Context(), nil, nil, nil, nil, false)
	s.bindPodPlans(t.Context(), nil, nil, nil, nil, false)
	before := backend.count("MarkPod")
	s.bindPodPlans(t.Context(), nil, nil, nil, nil, false)
	if p := v4Payload(n); p.fails != 2 || backend.count("MarkPod") != before {
		t.Fatalf("setup: no backoff after 2 failures: payload fails %d, MarkPod %d -> %d", p.fails, before, backend.count("MarkPod"))
	}
}

// TestCR1178MovedPayloadRetriesAtOnce (rev-a #1178 review LOW 1): a pod
// whose Audit mark is backing off loses the sandbox its payload names; the
// payload moves to the surviving sandbox on another cgroup
// (followSurvivorLocked). That is a new target: the next refresh tries the
// write at once, mid-backoff, and restarts the schedule there.
func TestCR1178MovedPayloadRetriesAtOnce(t *testing.T) {
	s, backend, n, _ := v4AuditMarkedThenAuditChanged(t)
	v4Clock(n)
	req := sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}}
	c := n.Classify(t.Context(), req)
	sb1, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	// A second live sandbox of the pod on its own cgroup, with a known path
	// (its mark noted it); then sb1's mark again, so the payload names sb1.
	// Both marks fail, so the refresh keeps reclassifying the pod.
	backend.mu.Lock()
	backend.markErr = errors.New("privilege: instance not ready")
	backend.mu.Unlock()
	sb2 := startgate.Sandbox{UID: sb1.UID, Namespace: sb1.Namespace, Name: sb1.Name, ID: "sb2", CgroupID: 88, CgroupPath: "/kubepods.slice/sb2.slice"}
	_, _ = n.JoinAndMark(t.Context(), sb2, c, soon())
	_, _ = n.JoinAndMark(t.Context(), sb1, c, soon())
	if p := v4Payload(n); p.sb.ID != "sb1" {
		t.Fatalf("setup: payload on %s", p.sb.ID)
	}
	cr1178BackingOff(t, s, backend, n)
	if last, err := n.ReleaseSandbox(t.Context(), sb1, soon()); last || err != nil {
		t.Fatalf("setup: releasing sb1 with a survivor: last %v, %v", last, err)
	}
	if p := v4Payload(n); p.sb.ID != "sb2" || p.sb.CgroupID != 88 {
		t.Fatalf("setup: the payload did not move to the survivor: %+v", p.sb)
	}
	before := backend.count("MarkPod")
	s.bindPodPlans(t.Context(), nil, nil, nil, nil, false)
	if backend.count("MarkPod") != before+1 {
		t.Fatalf("a payload moved to another cgroup waited for the old target's backoff: MarkPod %d -> %d", before, backend.count("MarkPod"))
	}
	if p := v4Payload(n); p.fails != 1 || p.failCgroup != 88 {
		t.Fatalf("the moved write did not restart the schedule on its cgroup: fails %d, cgroup %d", p.fails, p.failCgroup)
	}
}

// TestCR1178GenerationBumpRetriesAtOnce (rev-a #1178 review LOW 2): a new
// generation of the pod's policy that keeps its shape (the same mode and
// sections, so the same class and strictness) but changes a section's
// content recompiles that section to a new digest: a new outcome, tried at
// once, mid-backoff. A new generation with the same section content is the
// same write (the section digest and the backend's combination key leave
// the generation out, igbackend combinationKey): it keeps the schedule.
func TestCR1178GenerationBumpRetriesAtOnce(t *testing.T) {
	s, backend, n, _ := v4AuditMarkedThenAuditChanged(t)
	v4Clock(n)
	req := sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}}
	before := n.Classify(t.Context(), req)
	cr1178BackingOff(t, s, backend, n)
	refresh := func(policy *unstructured.Unstructured) (sandboxpolicy.PodClassification, int) {
		t.Helper()
		c3UsePolicies(t, s, backend.fakeGateBackend, policy)
		s.inputEpoch.Add(1)
		c := n.Classify(t.Context(), req)
		if c.Class != before.Class || c.Strict != before.Strict || len(c.Sections) != len(before.Sections) || c.Shape != before.Shape {
			t.Fatalf("setup: want the same shape: before %+v, after %+v", before, c)
		}
		s.podSeq = &c.Seq
		calls := backend.count("MarkPod")
		s.bindPodPlans(t.Context(), nil, nil, nil, nil, false)
		return c, backend.count("MarkPod") - calls
	}
	same := c3Policy("audit", "audit", "mount", nil)
	same.SetGeneration(2)
	if c, tries := refresh(same); planKey(c) != planKey(before) || tries != 0 {
		t.Fatalf("generation 2, same content: digest changed %v, %d MarkPod; want the same digest and the backoff kept", planKey(c) != planKey(before), tries)
	}
	changed := c3Policy("audit", "audit", "chroot", nil)
	changed.SetGeneration(3)
	if c, tries := refresh(changed); planKey(c) == planKey(before) || tries != 1 {
		t.Fatalf("generation 3, same shape, new section content: digest changed %v, %d MarkPod; want a new digest tried at once", planKey(c) != planKey(before), tries)
	}
}

// cr1178MixedBackend answers every MarkPod, while mixed is set, with a stale
// privilege section followed by a network section that failed to write.
type cr1178MixedBackend struct {
	*nriTestBackend
	mixed atomic.Bool
}

func (b *cr1178MixedBackend) MarkPod(ctx context.Context, pod sandboxpolicy.PodBinding, seq sandboxpolicy.Seq) []sandboxpolicy.PodSectionResult {
	res := b.nriTestBackend.MarkPod(ctx, pod, seq)
	if !b.mixed.Load() {
		return res
	}
	return []sandboxpolicy.PodSectionResult{
		{Section: sandboxpolicy.SectionPrivilege, Err: fmt.Errorf("privilege pod %s: %w", pod.PodUID, sandboxpolicy.ErrStaleSequence)},
		{Section: sandboxpolicy.SectionNetwork, Err: errors.New("network: instance not ready")},
	}
}

// TestCR1178MixedSectionsStillBackOff (Copilot #1178 4811386257, CodeRabbit
// 4811426290): a reclassification mark whose first section is refused as
// stale and whose second fails to write is a real failure: it backs off
// (two tries with no time passing, then none), instead of taking the
// stale-only exemption on the first error alone.
func TestCR1178MixedSectionsStillBackOff(t *testing.T) {
	s, inner := nriTestService(t)
	c3UsePolicies(t, s, inner.fakeGateBackend, c3Policy("audit", "audit", "chroot", nil))
	backend := &cr1178MixedBackend{nriTestBackend: inner}
	s.backend = backend
	n := readyNRIGate(t, s, inner)
	s.nriGate = n
	v4Clock(n)
	req := sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}}
	sb, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.JoinAndMark(t.Context(), sb, n.Classify(t.Context(), req), soon()); err != nil {
		t.Fatal(err)
	}
	c3UsePolicies(t, s, inner.fakeGateBackend, c3Policy("audit", "audit", "mount", nil))
	s.inputEpoch.Add(1)
	c := n.Classify(t.Context(), req)
	s.podSeq = &c.Seq
	backend.mixed.Store(true)
	before := inner.count("MarkPod")
	for range 5 {
		s.bindPodPlans(t.Context(), nil, nil, nil, nil, false)
	}
	if got, p := inner.count("MarkPod")-before, v4Payload(n); got != 2 || p.fails != 2 {
		t.Fatalf("5 refreshes with a stale and a failed section: %d MarkPod, payload fails %d; want 2, 2 (backed off)", got, p.fails)
	}
}
