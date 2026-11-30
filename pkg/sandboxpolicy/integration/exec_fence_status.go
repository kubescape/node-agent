// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ExecFenceRetiredReason marks every exec-policy status on a node whose
// exec restart fence was retired (sticky).
const ExecFenceRetiredReason = "ExecFenceRetired"

const (
	execFenceRetiredMessage         = "exec restart fence retired by uninstall; no restart protection on this node"
	execFenceRetiredAdoptionMessage = "fence retired by a previous uninstall; reboot or break-glass required"
)

type execFenceStatus interface {
	Refusal() error
	Snapshot() (restartfence.Snapshot, error)
}

type execFenceStatusWriter struct {
	inner sandboxpolicy.StatusWriter
	fence execFenceStatus
}

func (w execFenceStatusWriter) WriteStatus(ctx context.Context, report *api.SandboxPolicyNodeStatus) error {
	if report == nil || report.Status == nil {
		return w.inner.WriteStatus(ctx, report)
	}
	if exec, known := sandboxpolicy.PolicyExecFrom(ctx); known && !exec {
		return w.inner.WriteStatus(ctx, report)
	}
	copy := report.DeepCopy()
	status := copy.Status
	// The sticky retirement flag is consulted on every write, so a
	// reconcile, a heartbeat or a new policy never drops ExecFenceRetired.
	refusal := w.fence.Refusal()
	retired := errors.Is(refusal, restartfence.ErrRetired)
	if r, ok := w.fence.(interface{ Retired() bool }); ok && r.Retired() {
		retired = true
	}
	if err := refusal; err != nil {
		message := fmt.Sprintf("exec fence adoption refused; product enforcement cannot be reported: %v", err)
		if errors.Is(err, restartfence.ErrRetired) {
			message = "exec fence adoption refused: " + execFenceRetiredAdoptionMessage
		}
		for i, c := range status.Conditions {
			if c.Type != "Ready" || c.Reason == sandboxpolicy.AgentStoppingReason || c.Reason == sandboxpolicy.AgentStoppingUnconfirmedReason {
				continue
			}
			c.Status = metav1.ConditionFalse
			c.Reason = "ExecFenceAdoptionRefused"
			c.Message = message
			status.Truncated = sandboxpolicy.BoundCondition(&c) || status.Truncated
			status.Conditions[i] = c
		}
		status.AppliedGeneration = 0
		if retired {
			setExecFenceDegraded(status, ExecFenceRetiredReason, execFenceRetiredMessage)
		}
		return w.inner.WriteStatus(ctx, copy)
	}
	if retired {
		setExecFenceDegraded(status, ExecFenceRetiredReason, execFenceRetiredMessage)
	}
	if reclaimer, ok := w.fence.(interface{ ReclamationError() error }); ok {
		if err := reclaimer.ReclamationError(); err != nil {
			setExecFenceDegraded(status, "ExecFenceGCUnavailable", fmt.Sprintf("exec fence cgroup exit proof unavailable; retaining affected rows: %v", err))
		}
	}
	snapshot, err := w.fence.Snapshot()
	if err != nil {
		setExecFenceDegraded(status, "AgentOutageExecsUnavailable", fmt.Sprintf("exec fence outage counters unavailable: %v", err))
		return w.inner.WriteStatus(ctx, copy)
	}
	// A successful read that shows the graph retired marks this write too
	// (the manager latches it for later writes, even if their reads fail).
	if snapshot.Retired && !retired {
		setExecFenceDegraded(status, ExecFenceRetiredReason, execFenceRetiredMessage)
	}
	var denied, audit, lost uint64
	for _, totals := range snapshot.PerCgroup {
		denied += totals.OutageDenied
		audit += totals.OutageAudit
		lost += totals.OutageLost
	}
	if denied != 0 || audit != 0 || lost != 0 {
		setExecFenceDegraded(status, "AgentOutageExecs", fmt.Sprintf("retained exec-fence outage totals: %d denied, %d Audit unevaluated, %d lost observations", denied, audit, lost))
	}
	return w.inner.WriteStatus(ctx, copy)
}

// setExecFenceDegraded adds reason to the Degraded condition. An existing
// True condition keeps its reasons and message; ours are added. A known True
// wins over Unknown: like igbackend.mergeDegraded, the Unknown reason and
// message move to the message. The sticky ExecFenceRetired reason and its
// message always come first, so BoundCondition never cuts them, also when
// later merges (GC, outage) add theirs.
func setExecFenceDegraded(status *api.NodeStatus, reason, message string) {
	condition := metav1.Condition{Type: "Degraded", Status: metav1.ConditionTrue,
		Reason: reason, Message: message, ObservedGeneration: status.ObservedGeneration, LastTransitionTime: status.LastReported}
	for i, current := range status.Conditions {
		if current.Type != condition.Type {
			continue
		}
		switch current.Status {
		case metav1.ConditionTrue:
			// Empty items (an empty reason) are dropped, so the bound
			// never reports a spurious cut.
			reasons := slices.DeleteFunc(strings.Split(current.Reason, ","), func(r string) bool { return r == "" })
			present := slices.Contains(reasons, reason)
			if !present {
				// A reason list already cut at the bound keeps its
				// "More" marker last (sandboxpolicy.BoundConditionReason).
				at := len(reasons)
				if at > 0 && reasons[at-1] == "More" {
					at--
				}
				reasons = slices.Insert(reasons, at, reason)
			}
			if j := slices.Index(reasons, ExecFenceRetiredReason); j > 0 {
				reasons = slices.Insert(slices.Delete(reasons, j, j+1), 0, ExecFenceRetiredReason)
			}
			condition.Reason = strings.Join(reasons, ",")
			switch {
			case current.Message == "":
			case present:
				// The reason is already there: its message is too.
				condition.Message = current.Message
			case reason == ExecFenceRetiredReason:
				condition.Message = message + "; " + current.Message
			default:
				condition.Message = current.Message + "; " + message
			}
			condition.LastTransitionTime = current.LastTransitionTime
		case metav1.ConditionUnknown:
			if current.Reason != "" || current.Message != "" {
				condition.Message = message + "; " + current.Reason + ": " + current.Message
			}
		}
		status.Truncated = sandboxpolicy.BoundCondition(&condition) || status.Truncated
		status.Conditions[i] = condition
		return
	}
	status.Truncated = sandboxpolicy.BoundCondition(&condition) || status.Truncated
	status.Conditions = append(status.Conditions, condition)
}
