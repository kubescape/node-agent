// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type fenceStatusProbe struct {
	refusal, snapshotError error
	snapshot               restartfence.Snapshot
}

func (p fenceStatusProbe) Refusal() error { return p.refusal }
func (p fenceStatusProbe) Snapshot() (restartfence.Snapshot, error) {
	return p.snapshot, p.snapshotError
}

type fenceStatusCapture struct{ last *api.SandboxPolicyNodeStatus }

func (c *fenceStatusCapture) WriteStatus(_ context.Context, report *api.SandboxPolicyNodeStatus) error {
	c.last = report
	return nil
}

func TestExecFenceStatusDoesNotInventReadinessOrOutages(t *testing.T) {
	report := &api.SandboxPolicyNodeStatus{Status: &api.NodeStatus{
		AppliedGeneration: 8,
		Conditions: []metav1.Condition{
			{Type: "Ready", Status: metav1.ConditionFalse, Reason: "ProductUnavailable"},
			{Type: "Degraded", Status: metav1.ConditionTrue, Reason: "OtherDegradation", Message: "retain me"},
		},
	}}
	inner := &fenceStatusCapture{}
	w := execFenceStatusWriter{inner: inner, fence: fenceStatusProbe{snapshot: restartfence.Snapshot{
		PerCgroup: map[uint64]restartfence.Totals{1: {Denied: 99, OutageDenied: 3, OutageAudit: 5}},
	}}}
	if err := w.WriteStatus(context.Background(), report); err != nil {
		t.Fatal(err)
	}
	got := inner.last.Status
	if got.Conditions[0].Reason != "ProductUnavailable" || got.Conditions[0].Status != metav1.ConditionFalse {
		t.Fatalf("outage summary changed readiness: %+v", got)
	}
	c := got.Conditions[1]
	if !strings.Contains(c.Reason, "OtherDegradation") || !strings.Contains(c.Reason, "AgentOutageExecs") ||
		!strings.Contains(c.Message, "3 denied") || strings.Contains(c.Message, "99 denied") {
		t.Fatalf("did not merge actual outage counters: %+v", c)
	}
	w.fence = fenceStatusProbe{refusal: errors.New("old ABI cannot be attested")}
	if err := w.WriteStatus(context.Background(), report); err != nil {
		t.Fatal(err)
	}
	got = inner.last.Status
	// An unclassified refusal fails closed as orphaned.
	if got.AppliedGeneration != 0 || got.Conditions[0].Reason != ExecFenceOrphanedReason {
		t.Fatalf("adoption refusal asserted an unproven generation: %+v", got)
	}
	if report.Status.AppliedGeneration != 8 {
		t.Fatal("writer modified its caller's report")
	}
	// A stop report keeps its own reason under a refusal.
	for _, reason := range []string{sandboxpolicy.AgentStoppingReason, sandboxpolicy.AgentStoppingUnconfirmedReason} {
		stopping := &api.SandboxPolicyNodeStatus{Status: &api.NodeStatus{Conditions: []metav1.Condition{{Type: "Ready", Status: metav1.ConditionFalse, Reason: reason}}}}
		if err := w.WriteStatus(context.Background(), stopping); err != nil {
			t.Fatal(err)
		}
		if got := inner.last.Status.Conditions[0].Reason; got != reason {
			t.Fatalf("stop reason %s replaced by %s", reason, got)
		}
	}
}

// A known Degraded True from the fence wins over an Unknown Degraded (an
// unreadable witness): like igbackend.mergeDegraded, the Unknown reason and
// message are kept in the message, not dropped.
func TestExecFenceDegradedKeepsUnknownDiagnostic(t *testing.T) {
	report := &api.SandboxPolicyNodeStatus{Status: &api.NodeStatus{Conditions: []metav1.Condition{
		{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Reconciled"},
		{Type: "Degraded", Status: metav1.ConditionUnknown, Reason: "WitnessUnreadable", Message: "file witness unreadable"},
	}}}
	inner := &fenceStatusCapture{}
	w := execFenceStatusWriter{inner: inner, fence: fenceStatusProbe{snapshot: restartfence.Snapshot{
		PerCgroup: map[uint64]restartfence.Totals{1: {OutageDenied: 2}},
	}}}
	if err := w.WriteStatus(context.Background(), report); err != nil {
		t.Fatal(err)
	}
	c := inner.last.Status.Conditions[1]
	if c.Type != "Degraded" || c.Status != metav1.ConditionTrue || c.Reason != "AgentOutageExecs" ||
		!strings.HasPrefix(c.Message, "retained exec-fence outage totals: 2 denied") ||
		!strings.HasSuffix(c.Message, "; WitnessUnreadable: file witness unreadable") {
		t.Fatalf("Unknown diagnostic not kept on promotion to True: %+v", c)
	}
	// Without an Unknown diagnostic nothing is added.
	status := &api.NodeStatus{Conditions: []metav1.Condition{{Type: "Degraded", Status: metav1.ConditionUnknown}}}
	setExecFenceDegraded(status, "AgentOutageExecs", "ours")
	if c := status.Conditions[0]; c.Status != metav1.ConditionTrue || c.Message != "ours" {
		t.Fatalf("empty Unknown merged as %+v", c)
	}
}

// retiredFenceProbe is an adopted fence retired by this process whose GC and
// outage counters also degrade the node.
type retiredFenceProbe struct{ fenceStatusProbe }

func (retiredFenceProbe) Retired() bool           { return true }
func (retiredFenceProbe) ReclamationError() error { return errors.New("cgroup exit proof unavailable") }

// The sticky ExecFenceRetired marker survives the reason and message bounds,
// whatever other sections already degrade and whatever the later GC and
// outage merges add.
func TestExecFenceRetiredSurvivesBoundCondition(t *testing.T) {
	var others []string
	for i := range 12 {
		others = append(others, fmt.Sprintf("OtherSectionDegraded%02d", i))
	}
	longMessage := strings.Repeat("other section diagnostic ", 30)
	for _, tc := range []struct {
		name  string
		fence execFenceStatus
	}{
		{"retired by this process", retiredFenceProbe{fenceStatusProbe{snapshot: restartfence.Snapshot{PerCgroup: map[uint64]restartfence.Totals{1: {OutageLost: 4}}}}}},
		{"adoption refused retired", fenceStatusProbe{refusal: restartfence.ErrRetired}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := &api.SandboxPolicyNodeStatus{Status: &api.NodeStatus{Conditions: []metav1.Condition{
				{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Reconciled"},
				{Type: "Degraded", Status: metav1.ConditionTrue, Reason: strings.Join(others, ","), Message: longMessage},
			}}}
			inner := &fenceStatusCapture{}
			if err := (execFenceStatusWriter{inner: inner, fence: tc.fence}).WriteStatus(context.Background(), report); err != nil {
				t.Fatal(err)
			}
			got := inner.last.Status
			c := got.Conditions[1]
			if !got.Truncated || len(c.Reason) > api.MaxStatusConditionKeyLength || len([]rune(c.Message)) > api.MaxStatusDiagnosticLength {
				t.Fatalf("condition not bounded (truncated %v): %+v", got.Truncated, c)
			}
			if !strings.HasPrefix(c.Reason, ExecFenceRetiredReason+",") || !strings.HasSuffix(c.Reason, ",More") || strings.Count(c.Reason, "More") != 1 {
				t.Fatalf("ExecFenceRetired cut from the bounded reason %q", c.Reason)
			}
			if !strings.HasPrefix(c.Message, execFenceRetiredMessage+"; ") {
				t.Fatalf("retired message cut from the bounded message %q", c.Message)
			}
		})
	}
}

// An existing True Degraded with an empty reason adds no empty item (and so
// no spurious Truncated), and a reason already present is not merged again:
// its message is not repeated.
func TestExecFenceDegradedEmptyAndRepeatedReason(t *testing.T) {
	for _, reason := range []string{"AgentOutageExecs", ExecFenceRetiredReason} {
		status := &api.NodeStatus{Conditions: []metav1.Condition{{Type: "Degraded", Status: metav1.ConditionTrue, Message: "other"}}}
		setExecFenceDegraded(status, reason, "ours")
		if c := status.Conditions[0]; c.Reason != reason || status.Truncated {
			t.Fatalf("%s over an empty reason: %q (truncated %v)", reason, c.Reason, status.Truncated)
		}
	}
	status := &api.NodeStatus{Conditions: []metav1.Condition{{Type: "Degraded", Status: metav1.ConditionTrue, Reason: "Other,AgentOutageExecs", Message: "other; ours"}}}
	setExecFenceDegraded(status, "AgentOutageExecs", "ours")
	if c := status.Conditions[0]; c.Reason != "Other,AgentOutageExecs" || c.Message != "other; ours" || status.Truncated {
		t.Fatalf("repeated reason merged again: %+v (truncated %v)", c, status.Truncated)
	}
}
