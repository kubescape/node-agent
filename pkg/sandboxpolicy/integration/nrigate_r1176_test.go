package integration

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// TestR1176SandboxKeepsANonPrimaryPath (CodeRabbit #1176 4810415593): a
// joined sandbox that is not the entry's own resolves to its cgroup and the
// path a mark noted for it, not an empty path the next mark would store.
func TestR1176SandboxKeepsANonPrimaryPath(t *testing.T) {
	n, _, m := c5Marked(t)
	const otherPath = "/kubepods.slice/other.slice"
	sb2 := startgate.Sandbox{UID: m.sb.UID, Namespace: m.sb.Namespace, Name: m.sb.Name, ID: "sb2", CgroupID: 88, CgroupPath: otherPath}
	// The fake refuses the move of the record; the gate notes the path.
	_, _ = n.JoinAndMark(t.Context(), sb2, m.c, soon())
	for _, want := range []startgate.Sandbox{m.sb, sb2} {
		got, err := n.Sandbox(nriTestPod(want.ID, 0))
		if err != nil || got.CgroupID != want.CgroupID || got.CgroupPath != want.CgroupPath {
			t.Fatalf("Sandbox(%s) = %d %q, %v; want %d %q", want.ID, got.CgroupID, got.CgroupPath, err, want.CgroupID, want.CgroupPath)
		}
	}
}

// TestR1176FailedMarkIsNotMemoized (CodeRabbit #1176 4810415611): a mark
// that failed in a section keeps the pod's payload but not its sequence as
// the reclassification memo, so the refresh at that same sequence
// reclassifies it; a successful mark still suppresses that.
func TestR1176FailedMarkIsNotMemoized(t *testing.T) {
	s, backend := nriTestService(t)
	n := readyNRIGate(t, s, backend)
	c := n.Classify(t.Context(), sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}})
	sb, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	backend.markErr = errors.New("instance not ready")
	backend.mu.Unlock()
	if res, err := n.JoinAndMark(t.Context(), sb, c, soon()); err != nil || len(res) != 1 || res[0].Err == nil {
		t.Fatalf("setup: a failed section mark: %v %v", res, err)
	}
	if p, ok := c5Payload(n); !ok || p.seq != (sandboxpolicy.Seq{}) {
		t.Fatalf("a failed mark: payload %+v (present %v), want it kept with no memo", p.seq, ok)
	}
	backend.mu.Lock()
	backend.markErr = nil
	backend.mu.Unlock()
	n.reclassifyUnbound(t.Context(), nil, c.Seq)
	if backend.count("MarkPod") != 2 {
		t.Fatalf("a failed mark was memoized at its sequence: calls %v", backend.calls)
	}
	n.reclassifyUnbound(t.Context(), nil, c.Seq)
	if backend.count("MarkPod") != 2 {
		t.Fatalf("a successful mark did not suppress the reclassification at its sequence: calls %v", backend.calls)
	}
	if p, _ := c5Payload(n); p.seq != c.Seq {
		t.Fatalf("a successful mark's memo %+v, want %+v", p.seq, c.Seq)
	}
	// An ErrPolicyEntry section (an adopted entry as strict as the plan)
	// counts as definitive, by reclassifyUnbound's own rule.
	newer := c
	newer.Seq = sandboxpolicy.Seq{Config: c.Seq.Config, Input: c.Seq.Input + 1}
	backend.mu.Lock()
	backend.markErr = fmt.Errorf("privilege: %w", sandboxpolicy.ErrPolicyEntry)
	backend.mu.Unlock()
	if _, err := n.JoinAndMark(t.Context(), sb, newer, soon()); err != nil {
		t.Fatal(err)
	}
	if p, _ := c5Payload(n); p.seq != newer.Seq {
		t.Fatalf("an ErrPolicyEntry mark's memo %+v, want %+v", p.seq, newer.Seq)
	}
	// A mark with no result (its wait ended) is not definitive either.
	hold := make(chan struct{})
	backend.mu.Lock()
	backend.markErr, backend.markGate = nil, hold
	backend.mu.Unlock()
	ctx, giveUp := context.WithCancel(t.Context())
	giveUp()
	latest := c
	latest.Seq = sandboxpolicy.Seq{Config: c.Seq.Config, Input: c.Seq.Input + 2}
	_, err = n.JoinAndMark(ctx, sb, latest, soon())
	close(hold)
	n.gate.wait()
	if err == nil {
		t.Fatal("setup: a mark whose handler went answered")
	}
	if p, _ := c5Payload(n); p.seq != (sandboxpolicy.Seq{}) {
		t.Fatalf("a mark with no result was memoized: %+v", p.seq)
	}
}

// TestR1176StatusKeepsTheEvictionNotice (CodeRabbit #1176 4810415622): with
// long pod reasons, the StartGatePods message stays within the status bound
// and still carries the "and N more" entry and the eviction notice.
func TestR1176StatusKeepsTheEvictionNotice(t *testing.T) {
	states := make([]startgate.PodStatus, 12)
	for i := range states {
		states[i] = startgate.PodStatus{Namespace: "ns", Name: fmt.Sprint(i), State: startgate.StateFaulted, Reason: strings.Repeat("r", 60), Policies: []types.UID{"p1"}}
	}
	inner := &captureStatus{}
	w := startGateStatusWriter{inner: inner, states: func() []startgate.PodStatus { return states }, evicted: func() uint64 { return 3 }}
	report := &api.SandboxPolicyNodeStatus{Spec: api.SandboxPolicyNodeStatusSpec{PolicyRef: api.SandboxPolicyReference{Kind: "SandboxPolicy", Name: "p1", UID: "p1"}},
		Status: &api.NodeStatus{Conditions: []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue}}}}
	if err := w.WriteStatus(t.Context(), report); err != nil {
		t.Fatal(err)
	}
	msg := inner.got[0].Status.Conditions[1].Message
	if n := utf8.RuneCountInString(msg); n > api.MaxStatusDiagnosticLength || !strings.Contains(msg, "3 older entries evicted") || !strings.Contains(msg, " more; ") || !strings.Contains(msg, "ns/0: Faulted") {
		t.Fatalf("message (%d runes) lost its bound, notice or overflow entry: %q", n, msg)
	}
}

// TestR1176KeptPinsSaySo: keptPins marks the section's error with
// sandboxpolicy.ErrPinnedSetsKept, which the start gate's read-back refuses
// on (CodeRabbit #1176 4810415632).
func TestR1176KeptPinsSaySo(t *testing.T) {
	if err := keptPins(sandboxpolicy.SectionPrivilege, errors.New("BPF LSM off"), true); !errors.Is(err, sandboxpolicy.ErrPinnedSetsKept) {
		t.Fatalf("kept: %v", err)
	}
	if err := keptPins(sandboxpolicy.SectionPrivilege, errors.New("BPF LSM off"), false); errors.Is(err, sandboxpolicy.ErrPinnedSetsKept) {
		t.Fatalf("not kept: %v", err)
	}
}

// TestR1176ReleaseReportsTheLastSandbox (CodeRabbit #1176 4810415652):
// nriGate.ReleaseSandbox reports whether the pod has no live joined
// sandbox left.
func TestR1176ReleaseReportsTheLastSandbox(t *testing.T) {
	n, _, m := c5Marked(t)
	sb2, err := n.Sandbox(nriTestPod("sb2", 42))
	if err != nil {
		t.Fatal(err)
	}
	if err := n.JoinUnselected(sb2); err != nil {
		t.Fatal(err)
	}
	if last, err := n.ReleaseSandbox(t.Context(), m.sb, soon()); last || err != nil {
		t.Fatalf("a release with a survivor: last %v, %v", last, err)
	}
	if last, err := n.ReleaseSandbox(t.Context(), sb2, soon()); !last || err != nil {
		t.Fatalf("the last sandbox's release: last %v, %v", last, err)
	}
}
