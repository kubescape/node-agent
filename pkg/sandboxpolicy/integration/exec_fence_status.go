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

// Cause and note texts the status message logic keys on.
const (
	// execFenceUnsupportedCause starts the cause of an unsupported node.
	execFenceUnsupportedCause = "unsupported node: "
	// execFenceNotOpenedCause starts the cause of a container that does not
	// see the host bpffs; it already carries the refusal.
	execFenceNotOpenedCause = "the exec restart fence was neither provisioned nor opened: "
	// execFenceProvisionRefusedPrefix starts the provisioning summary of a
	// refused run.
	execFenceProvisionRefusedPrefix = "fence-provision refused "
)

// ExecFenceRetiredReason marks every exec-policy status on a node whose
// exec restart fence was retired (sticky).
const ExecFenceRetiredReason = "ExecFenceRetired"

// ExecFenceUnavailableReason (Degraded) marks every exec-policy status on a
// node where the active fence runs the product exec engine without the
// fence: no fence graph to adopt, an unsupported node, or a retired graph;
// or where a misconfigured runtime gate left the fence dormant.
// Exec policies are enforced only while node-agent runs.
const ExecFenceUnavailableReason = "ExecFenceUnavailable"

// ExecFenceObjectMismatchReason (Degraded, reporting only) marks every
// exec-policy status of an active fence whose chart-declared fence object
// digest (FENCE_OBJECT_SHA256_<ARCH> for the node's architecture) is
// malformed, missing while the chart declares another architecture, or differs
// from the fence object this image embeds or fence-provision reported. It never changes Ready,
// adoption, provisioning or the fence class.
const ExecFenceObjectMismatchReason = "ExecFenceObjectMismatch"

// execFencePriorityReasons come first in Degraded, in this order, so the
// reason bound (sandboxpolicy.BoundConditionReason) never cuts them before
// other reasons; their messages likewise come first.
var execFencePriorityReasons = []string{ExecFenceRetiredReason, ExecFenceObjectMismatchReason}

// ExecFenceOrphanedReason (Ready False) marks every exec-policy status on a
// node where a fence graph exists but this agent cannot adopt it, or will not
// (a dormant fence). The product engine runs, but the orphaned graph keeps
// holding what it holds.
const ExecFenceOrphanedReason = "ExecFenceOrphaned"

// execFenceFallback classifies a refused adoption (Refusal() != nil). It
// decides whether the active fence runs the product engine without the
// fence and how exec-policy statuses report it.
type execFenceFallback int

const (
	// execFenceNoFallback: adopted, or a refusal without a startup class (a
	// context that ended during the retry: NewService fails; a closed
	// manager). Statuses treat such a refusal as orphaned.
	execFenceNoFallback execFenceFallback = iota
	// execFenceUnavailable: no fence graph and no fence-* sibling, or an
	// unsupported node (architecture, BPF LSM, cgroup v2). Nothing can hold
	// exec, so the engine runs and Ready comes from it.
	execFenceUnavailable
	// execFenceRetiredFallback: the graph is retired (it denies nothing). As
	// execFenceUnavailable, plus the sticky ExecFenceRetired.
	execFenceRetiredFallback
	// execFenceOrphaned: a graph (or a fence-* sibling) exists but cannot be
	// adopted. The engine runs; exec policies stay NotReady.
	execFenceOrphaned
	// execFenceLiveIncarnation: another fence incarnation stayed live past
	// the bounded retry. NewService fails so that kubelet restarts the agent.
	execFenceLiveIncarnation
)

// runsEngine: the product engine runs without the fence.
func (f execFenceFallback) runsEngine() bool {
	return f == execFenceUnavailable || f == execFenceRetiredFallback || f == execFenceOrphaned
}

const execFenceRetiredMessage = "exec restart fence retired by uninstall; no restart protection on this node"

// execFenceOrphanedStopNote is the orphan sentence, also in the final
// AgentStopping message.
const execFenceOrphanedStopNote = "an orphaned exec restart fence keeps denying exec in the Strict pods it holds"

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
	fallback, cause := execFenceNoFallback, ""
	if f, ok := w.fence.(interface {
		Fallback() (execFenceFallback, string)
	}); ok {
		fallback, cause = f.Fallback()
	}
	// The provisioning summary goes last, after the operator guidance, so
	// that BoundCondition cuts it first.
	provisionNote := ""
	if p, ok := w.fence.(interface{ ProvisionNote() string }); ok && p.ProvisionNote() != "" {
		provisionNote = "; " + p.ProvisionNote()
	}
	// Reporting only: added first, whatever the class below.
	if o, ok := w.fence.(interface{ ObjectMismatch() string }); ok && o.ObjectMismatch() != "" {
		setExecFenceDegraded(status, ExecFenceObjectMismatchReason, o.ObjectMismatch())
	}
	// A dormant fence's cause is the whole message (dormantExecFence).
	dormant := false
	if d, ok := w.fence.(interface{ Dormant() bool }); ok {
		dormant = d.Dormant()
	}
	if refusal != nil {
		if !fallback.runsEngine() {
			// Unclassified (no startup class): fail closed as orphaned,
			// unless retired.
			fallback = execFenceOrphaned
		}
		if fallback == execFenceOrphaned && retired {
			// Only this agent's owner retirement (or a retired refusal)
			// sets the flag: then the graph denies nothing any more. A
			// retirement from outside keeps ExecFenceOrphaned until the
			// agent restarts.
			fallback, cause = execFenceRetiredFallback, "retired by uninstall"
		}
		// The product engine runs without the fence; nothing claims
		// restart protection.
		if retired {
			setExecFenceDegraded(status, ExecFenceRetiredReason, execFenceRetiredMessage)
		}
		if fallback == execFenceOrphaned {
			// Degraded too, so the final AgentStopping report (whose Ready
			// is kept) still carries the orphan.
			var message string
			if dormant {
				message = cause
			} else if strings.HasPrefix(cause, execFenceNotOpenedCause) {
				// The cause already carries the refusal (nothing was inspected).
				message = fmt.Sprintf("%s; exec policies are enforced only while node-agent runs, and %s until the node reboots or the fence is retired%s", cause, execFenceOrphanedStopNote, provisionNote)
			} else {
				why := refusal.Error()
				if cause != "" {
					why += "; " + cause
				}
				message = fmt.Sprintf("an exec restart fence graph exists but cannot be adopted (%s); exec policies are enforced only while node-agent runs, and %s until the node reboots or the fence is retired%s", why, execFenceOrphanedStopNote, provisionNote)
			}
			setExecFenceNotReady(status, ExecFenceOrphanedReason, message)
			setExecFenceDegraded(status, ExecFenceOrphanedReason, message)
			return w.inner.WriteStatus(ctx, copy)
		}
		// Ready from the engine stands.
		// An unsupported-node cause is the proven evidence: the refusal
		// (the absent graph) and the provisioner's refusal summary repeat it.
		detail := fmt.Sprintf("%s: %v", cause, refusal)
		if dormant {
			detail = cause
		} else if strings.HasPrefix(cause, execFenceUnsupportedCause) {
			detail = cause
			if strings.HasPrefix(provisionNote, "; "+execFenceProvisionRefusedPrefix) {
				provisionNote = ""
			}
		}
		setExecFenceDegraded(status, ExecFenceUnavailableReason, fmt.Sprintf("exec restart fence not adopted (%s); exec policies are enforced only while node-agent runs, with no restart protection%s", detail, provisionNote))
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

// setExecFenceNotReady sets Ready False with reason and message (a stop
// report keeps its own) and clears the applied generation.
func setExecFenceNotReady(status *api.NodeStatus, reason, message string) {
	for i, c := range status.Conditions {
		if c.Type != "Ready" || c.Reason == sandboxpolicy.AgentStoppingReason || c.Reason == sandboxpolicy.AgentStoppingUnconfirmedReason {
			continue
		}
		c.Status = metav1.ConditionFalse
		c.Reason = reason
		c.Message = message
		status.Truncated = sandboxpolicy.BoundCondition(&c) || status.Truncated
		status.Conditions[i] = c
	}
	status.AppliedGeneration = 0
}

// setExecFenceDegraded adds reason to the Degraded condition. An existing
// True condition keeps its reasons and message; ours are added. A known True
// wins over Unknown: like igbackend.mergeDegraded, the Unknown reason and
// message move to the message. The sticky ExecFenceRetired reason and its
// message always come first, then ExecFenceObjectMismatch's
// (execFencePriorityReasons), so BoundCondition never cuts them, also when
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
			at := 0
			for _, priority := range execFencePriorityReasons {
				if j := slices.Index(reasons, priority); j >= 0 {
					reasons = slices.Insert(slices.Delete(reasons, j, j+1), at, priority)
					at++
				}
			}
			condition.Reason = strings.Join(reasons, ",")
			switch {
			case current.Message == "":
			case present:
				// The reason is already there: its message is too.
				condition.Message = current.Message
			case reason == ExecFenceRetiredReason:
				condition.Message = message + "; " + current.Message
			case reason == ExecFenceObjectMismatchReason:
				// After the retired message, before every other one.
				if rest, ok := strings.CutPrefix(current.Message, execFenceRetiredMessage); ok {
					condition.Message = execFenceRetiredMessage + "; " + message + rest
				} else {
					condition.Message = message + "; " + current.Message
				}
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
