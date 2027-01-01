package sandboxpolicy

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
)

func (c *Controller) report(p desiredPolicy, failure error) *api.SandboxPolicyNodeStatus {
	now := metav1.Now()
	namespace := p.identity.Namespace
	if p.identity.Kind == "ClusterSandboxPolicy" {
		namespace = c.options.AgentNamespace
	}
	status := &api.NodeStatus{Tier: "bpf-lsm", ObservedGeneration: p.identity.Generation, LastReported: now}
	ready := metav1.ConditionTrue
	reason, message := "Reconciled", "No selected running containers"
	active, stale := 0, false
	// refused: a section of the policy is not loaded on this node.
	// kernelRuntime: the kernel runtime check of a loaded section failed.
	var refused, kernelRuntime error
	// loaded: the policy's sections that are loaded on this node (their
	// canaries report hooks not proven, Options.HooksUnproven).
	var loaded []string
	unconfirmed := false
	// unconfirmedOther: an unconfirmed binding of the policy whose cause is
	// not (only) a kept Audit route under a refused Audit to Strict plan.
	unconfirmedOther := false
	// unconfirmedNotTerminal: an unconfirmed binding of the policy whose
	// cause is not (only) a terminal exec binding (installed.execTerminal).
	unconfirmedNotTerminal := false
	podFaulted := false
	var cleanup *cleanupError
	cleanupPending := errors.As(failure, &cleanup)
	revisions := make(map[string]bool)
	// scope is the binding scope: exact for a container cgroup, subtree for
	// a pod cgroup binding (its containers' cgroups below it).
	// loaderNote is the first installed exec section that denies by path but
	// keeps the loaders runnable (ExecLoaderAllowed).
	loaderNote := ""
	count := func(compiled CompiledPolicy, scope string) {
		active++
		if loaderNote == "" {
			loaderNote = execLoaderNote(compiled.Exec)
		}
		// The oldest generation still installed is the one this node can vouch for.
		if status.AppliedGeneration == 0 || compiled.Identity.Generation < status.AppliedGeneration {
			status.AppliedGeneration = compiled.Identity.Generation
		}
		entry := fmt.Sprintf("generation=%d scope=%s", compiled.Identity.Generation, scope)
		if compiled.Revision != "" { // pod plans carry no revision
			entry += " revision=" + compiled.Revision
		}
		revisions[entry] = true
		if compiled.Identity.Generation != p.identity.Generation {
			stale = true
		}
	}
	ioUringHeld := 0
	// mappingsUnjudged: bindings whose exec section runs without the
	// executable-mapping gate (no image index).
	mappingsUnjudged := 0
	// weakenPending: bindings whose Strict to Audit switch committed with
	// the fence weaken step pending (the Audit route enforces), counted only
	// when this policy's exec section is on that route: the exec policies
	// exec committed (committedExec, R5), not the plan, which after a split
	// names the exec policy that did not commit. Another section of the
	// binding does not wait for the fence. The mapping gate is the exec
	// route's too.
	weakenPending, weakenCauses := 0, []string(nil)
	// weakenUnconfirmed: a binding with the weaken pending is unconfirmed
	// now (its handover may be gone): the note keeps its cause but not the
	// Audit claim (auditClaimPhrase).
	weakenUnconfirmed := false
	// mergeNotes: how this policy's exec section, merged with another
	// policy's on a container, is not enforced or reported as written
	// (execMergeStatus); mergeDegraded lists its left-out audit rules.
	var mergeNotes []string
	var mergeDegraded []api.DegradedRule
	for _, installed := range c.active {
		onExecRoute := slices.ContainsFunc(installed.committedExec(), func(compiled CompiledPolicy) bool {
			return compiled.Identity.UID == p.identity.UID
		})
		// A binding that ended with the weaken pending reports that instead
		// (execSwitchEndedMessage): nothing there is enforced or retried.
		if installed.execWeakenPending && onExecRoute && !c.execSwitches[bindingKey(installed.binding)].ended {
			weakenPending++
			weakenUnconfirmed = weakenUnconfirmed || installed.protectionUnconfirmed
			if !slices.Contains(weakenCauses, installed.execWeakenCause) {
				weakenCauses = append(weakenCauses, installed.execWeakenCause)
			}
		}
		if installed.execMappingsNotEnforceable && onExecRoute {
			mappingsUnjudged++
		}
		if onExecRoute && !installed.protectionUnconfirmed {
			if note, entries := execMergeStatus(installed.committedExec(), p.identity.UID); note != "" && !slices.Contains(mergeNotes, note) {
				mergeNotes = append(mergeNotes, note)
				for _, e := range entries {
					// The status CRD keys degraded entries by rule: two
					// routes (P+Q, P+R) can name the same left-out rules.
					if !slices.ContainsFunc(mergeDegraded, func(d api.DegradedRule) bool { return d.Rule == e.Rule }) {
						mergeDegraded = append(mergeDegraded, e)
					}
				}
			}
		}
		for _, compiled := range installed.plan.Policies {
			if compiled.Identity.UID != p.identity.UID {
				continue
			}
			if installed.ioUringHeld {
				ioUringHeld++
			}
			if installed.protectionUnconfirmed {
				unconfirmed = true
				unconfirmedOther = unconfirmedOther || !installed.execKeepsAudit && !installed.execKeepsStrict
				unconfirmedNotTerminal = unconfirmedNotTerminal || !installed.execTerminal
				continue
			}
			count(compiled, "exact")
		}
	}
	// Sorted: c.active is a map, and a reordered status error reads as a
	// change (statusWriteDue) and rewrites the status at every refresh.
	slices.Sort(weakenCauses)
	// weakenInMessage: the failure branch put the weaken note (no claim)
	// in the message; an override that replaces the message clears it, and
	// the note is added after the last override (with the claim only when
	// the final Ready is True and the handover confirmed).
	weakenInMessage := false
	// Pod cgroup bindings enforce too, even when no container binding does,
	// but only where the witness counters confirm it.
	if reporter, ok := c.backend.(PodPlanReporter); ok {
		confirmed, faulted := reporter.BoundPodPlans()
		for _, plan := range confirmed {
			for _, compiled := range plan.Policies {
				if compiled.Identity.UID == p.identity.UID {
					count(compiled, "subtree")
				}
			}
		}
		for _, plan := range faulted {
			for _, compiled := range plan.Policies {
				if compiled.Identity.UID == p.identity.UID {
					unconfirmed, podFaulted = true, true
				}
			}
		}
	}
	if active > 0 {
		status.Tier = "bpf-lsm"
		message = "Selected containers have active enforcement"
	}
	if p.spec.Mode == api.ModeOff {
		message = "Policy is off"
	}
	// Without BPF LSM the programs attach but never run: nothing enforces or
	// audits, so the tier is none and an enabled policy is never Ready.
	if c.options.EnforcementUnavailable != nil {
		status.Tier = "none"
		status.AppliedGeneration = 0 // installed, but no generation is enforced
		if p.spec.Mode != api.ModeOff {
			failure = errors.Join(failure, c.options.EnforcementUnavailable)
		}
	} else if p.spec.Privilege != nil && p.spec.Mode != api.ModeOff {
		if err := c.sectionUnavailable(SectionPrivilege); err != nil {
			// The section never loaded; only other sections can enforce.
			if active == 0 {
				status.Tier = "none"
			}
			refused = err
			failure = errors.Join(failure, err)
		} else {
			loaded = append(loaded, SectionPrivilege)
			kernelRuntime = c.kernelRuntime(SectionPrivilege)
		}
	}
	var network *NetworkReport
	if p.spec.Network != nil && p.spec.Mode != api.ModeOff {
		if err := c.sectionUnavailable(SectionNetwork); err != nil && c.options.EnforcementUnavailable == nil {
			if active == 0 {
				status.Tier = "none"
			}
			if refused == nil {
				refused = err
			}
			failure = errors.Join(failure, err)
		} else if err == nil && c.options.EnforcementUnavailable == nil {
			loaded = append(loaded, SectionNetwork)
			if kernelRuntime == nil {
				kernelRuntime = c.kernelRuntime(SectionNetwork)
			}
		}
		if plan := c.networkPlans[p.identity.UID]; plan != nil {
			network = &plan.Report
		}
	}
	var file *NetworkReport
	if p.spec.File != nil && p.spec.Mode != api.ModeOff {
		if err := c.sectionUnavailable(SectionFile); err != nil && c.options.EnforcementUnavailable == nil {
			if active == 0 {
				status.Tier = "none"
			}
			if refused == nil {
				refused = err
			}
			failure = errors.Join(failure, err)
		} else if err == nil && c.options.EnforcementUnavailable == nil {
			loaded = append(loaded, SectionFile)
			if kernelRuntime == nil {
				kernelRuntime = c.kernelRuntime(SectionFile)
			}
		}
		if plan := c.filePlans[p.identity.UID]; plan != nil {
			r := NetworkReport(plan.Report)
			file = &r
		}
	}
	if kernelRuntime != nil {
		// Ftrace off or a livepatch: the BPF LSM trampolines may not run, so
		// no binding is protected (detected, not guarded).
		status.Tier = "none"
		status.AppliedGeneration = 0
		failure = errors.Join(failure, kernelRuntime)
	}
	if weakenPending > 0 {
		// The generation is applied only once its fence step is done.
		status.AppliedGeneration = 0
	}
	var uncertain *protectionError
	unconfirmed = unconfirmed || errors.As(failure, &uncertain)
	// An unreadable witness counter, and nothing else, leaves the protection
	// of a container binding unknown, not lost (Ready=Unknown). A pod binding
	// reports only that it is faulted (BoundPodPlans), not why, so any fault
	// of a pod binding counts as a known loss (ProtectionUnconfirmed), also
	// when its cause is an unreadable counter: a policy with pod bindings
	// then reports ProtectionUnconfirmed, the safe direction.
	witnessUnknown := unconfirmed && !podFaulted && witnessOnly(failure)
	if unconfirmed {
		failure = errors.Join(failure, fmt.Errorf("owned enforcement protection cannot be confirmed; workload may be unprotected"))
	}
	generationStale := stale
	if failure != nil {
		ready = metav1.ConditionFalse
		reason = "NotReady"
		message = "Desired revision rejected; no last-good enforcement exists"
		if active > 0 {
			// Stale only when installed bindings lag the desired generation.
			message = "Desired revision rejected; " + retainingLastGoodClause + "; new bindings may be unprotected"
			if !generationStale {
				if failed := c.failedBindings[string(p.identity.UID)]; failed > 0 {
					message = fmt.Sprintf("Desired revision applied in part: applied on %d binding(s), failed on %d; see error", active, failed)
				} else {
					// No binding failed to apply it: a withdrawal or the snapshot failed.
					message = fmt.Sprintf("Desired revision applied on %d binding(s); another step failed; see error", active)
				}
			}
		}
		var pending *BindingPendingError
		if errors.As(failure, &pending) {
			var parts []string
			if n := pending.Containers - len(pending.Mismatched); n > 0 {
				parts = append(parts, fmt.Sprintf("%d live container(s) selected by policies on this node are not yet bound", n))
			}
			if m := len(pending.Mismatched); m > 0 {
				parts = append(parts, fmt.Sprintf("%d container(s) registered at start contradict the runtime identity they were registered with; not reported protected until they agree or are removed", m))
			}
			if pending.Kept > 0 {
				parts = append(parts, fmt.Sprintf("%d live container(s) on this node claimed by no pod keep their existing binding (not newly bound)", pending.Kept))
			}
			if m := len(pending.Missing); m > 0 {
				parts = append(parts, fmt.Sprintf("%d container(s) selected by this policy are reported running by Kubernetes but missing from runtime discovery", m))
			}
			pendingMessage := strings.Join(parts, "; ")
			if _, joined := failure.(interface{ Unwrap() []error }); joined {
				// Another failure also applies: keep its reason, add the count.
				message += "; " + pendingMessage
			} else {
				reason, message, stale = "BindingPending", pendingMessage+"; other selected containers are bound", generationStale
			}
		}
		if cleanupPending {
			reason = "CleanupPending"
			message = "A desired binding committed; reconciliation or previous-instance cleanup is incomplete; see active revisions"
			stale = generationStale
		}
		var withdrawn *withdrawalCleanupError
		if errors.As(failure, &withdrawn) {
			reason = "WithdrawalCleanupPending"
			message = "Binding withdrawal committed; enforcement removed for that binding, resource cleanup pending"
			stale = generationStale
		}
		// A node-wide cause names the node, not the first section it hit.
		if r, m, ok := unavailableReason(c.options.EnforcementUnavailable); ok && p.spec.Mode != api.ModeOff {
			reason, message = r, m
		} else if r, m, ok := unavailableReason(failure); ok {
			reason, message = r, m
		}
		if unconfirmed {
			reason = "ProtectionUnconfirmed"
			message = "Owned binding protection cannot be confirmed: a Strict binding with a fault fails closed (the workload may be over-blocked), other bindings may be unprotected; ownership retained only for recovery/cleanup"
			stale = true
		}
		// A terminal exec binding needs a container restart: name it, with
		// the count, also in place of ProtectionUnconfirmed when every
		// unconfirmed binding of the policy is unconfirmed by it alone (its
		// other sections bound and confirmed). Ready stays False. The
		// overrides below (witness, refused section, kernel runtime) win.
		// A refusal a restart repeats (ExecForkedBeforeBind) is named so,
		// also when only its kept pod record (forkRefusals) remains, while
		// the refused container is between restarts: reason NotReady.
		if n, audit, forked := terminalExecs(failure); n > 0 && (reason == ExecBindingTerminal ||
			reason == "ProtectionUnconfirmed" && !unconfirmedNotTerminal && !podFaulted && protectionOnly(failure, terminalOnly) ||
			reason == "NotReady" && forked && terminalOnly(failure)) {
			reason, message = ExecBindingTerminal, fmt.Sprintf(map[bool]string{true: execTerminalAuditMessage, false: execTerminalStrictMessage}[audit], n)
			if forked {
				reason, message = ExecForkedBeforeBind, fmt.Sprintf(map[bool]string{true: execForkedAuditMessage, false: execForkedStrictMessage}[audit], n)
			}
		}
		if witnessUnknown && refused == nil && kernelRuntime == nil {
			ready, reason = metav1.ConditionUnknown, "WitnessUnknown"
			message = "A witness counter of an owned binding cannot be read; its protection is unknown"
		}
		// A refused section names the cause: its part of each binding never
		// loaded, which is more than unconfirmed.
		if r, m, ok := unavailableReason(refused); ok {
			reason, message = r, m
		}
		// The kernel runtime check names the cause: every binding of the
		// section is unprotected, whatever else failed.
		if r, m, ok := unavailableReason(kernelRuntime); ok {
			reason, message, stale = r, m+"; bindings are unprotected", true
		}
		// The weaken causes too: the message may drop a weaken note under
		// "+N more" (composeStatusTail), and only the installed record
		// holds its cause.
		causes := []error{failure}
		for _, cause := range weakenCauses {
			if cause != "" {
				causes = append(causes, errors.New(cause))
			}
		}
		status.Error, status.Truncated = boundedText(stableErrorText(errors.Join(causes...)), api.MaxStatusErrorLength)
		// Audit to Strict refused on running containers: they keep their
		// last-good Audit exec route until they restart. The reason names
		// it in place of the generic NotReady, and of ProtectionUnconfirmed
		// only when the refusal is its sole cause (a held exec section is
		// never confirmed, so the refusal alone makes the binding
		// unconfirmed): no other unconfirmed binding, section or pod binding
		// of the policy. A node-wide cause, a refused section, the kernel
		// runtime check and an unreadable witness keep their reason. Ready
		// stays False: the Strict plan is not enforced. The refusal is added
		// to the message like keeps-Strict below, after the switch message
		// and the weaken note, so the bound never cuts it.
		kept, lost := countKeepsAudit(failure)
		if kept+lost > 0 {
			// A kept route that failed attestation, or no committed route,
			// is not confirmed: its policy stays ProtectionUnconfirmed.
			onlyRefusal := !unconfirmedOther && !podFaulted && protectionKeepsAuditOnly(failure)
			if lost == 0 && (reason == "NotReady" || reason == "ProtectionUnconfirmed" && onlyRefusal) {
				reason = ExecModeSwitchRestartRequired
			}
		}
		// Live exec mode switch (Strict to Audit): the highest switch
		// reason replaces NotReady and a lower switch reason
		// (ExecModeSwitchRestartRequired ranks between Interrupted and
		// Draining); Interrupted also replaces ProtectionUnconfirmed when
		// every unconfirmed binding of the policy is one the fence keeps
		// Strict over no route of this agent. A node-wide cause, a refused
		// section, the kernel runtime check and an unreadable witness keep
		// their reason.
		// The switch parts, the weaken note and the refusals are appended
		// once, within one budget (composeStatusTail): the refusals whole,
		// every cause cut to its share, none dropped (R7).
		var tail []statusPart
		var refusals []string
		if switchReason, switchParts := execSwitchParts(failure); switchReason != "" {
			onlyKeepsStrict := !unconfirmedOther && !podFaulted && protectionKeepsStrictOnly(failure)
			onlyAdopted := !unconfirmedOther && !podFaulted && protectionAdoptedOnly(failure)
			if _, toStrict := lastGoodNotRetained(failure); toStrict {
				// An Audit to Strict state that keeps no confirmed
				// last-good Audit route (the predicate switchState uses):
				// the route may be Strict (a strengthened child), Audit
				// (an unknown outcome) or withdrawn (a released child).
				message = strings.Replace(message, retainingLastGoodClause, notAllRetainedStrictClause, 1)
			} else if slices.ContainsFunc(switchParts, func(part statusPart) bool {
				return part.text == execSwitchEndedUnknownMessage
			}) {
				// The last-good Strict route is not retained: IG's
				// latched route may run Audit (the part says so). Only
				// that clause is replaced, whatever reason a keeps-Audit
				// refusal or a pending count set; the rest stays.
				message = strings.Replace(message, retainingLastGoodClause, notAllRetainedClause, 1)
			}
			switch {
			case reason == "NotReady",
				execSwitchRank(reason) > 0 && execSwitchRank(switchReason) > execSwitchRank(reason),
				reason == "ProtectionUnconfirmed" && switchReason == ExecModeSwitchInterrupted && onlyKeepsStrict,
				reason == "ProtectionUnconfirmed" && onlyAdopted:
				reason = switchReason
			}
			tail = append(tail, switchParts...)
		}
		if weakenPending > 0 {
			// Not Ready: no current evidence confirms the handover, so the
			// note keeps the pending weaken and its cause, not the claim.
			tail = append(tail, execWeakenPart(weakenPending, weakenCauses, false))
			weakenInMessage = true
		}
		if kept+lost > 0 {
			refusals = append(refusals, keepsAuditStatus(failure))
		}
		if n := countTerminalDenied(failure); n > 0 {
			refusals = append(refusals, fmt.Sprintf(execTerminalDeniedMessage, n))
		}
		// Strict to Audit refused: say, over every binding of the policy,
		// whether the Strict route still enforces or, owned by no one, the
		// fence denies every exec. It is added last, after every cause that
		// replaces the message (pending, cleanup, unavailable, unconfirmed,
		// witness, a refused section, the kernel runtime check), so both
		// stay visible. The diagnostic bound cuts from the end: the other
		// cause is shortened, never the refusal.
		if owned, unowned, unknown := countKeepsStrict(failure); owned+unowned+unknown > 0 {
			// First: the deny-all refusal is the most serious claim (R7);
			// if both refusals exceed the bound, the keeps-Audit one is cut.
			refusals = append([]string{keepsStrictMessage(owned, unowned, unknown)}, refusals...)
		}
		if len(tail)+len(refusals) > 0 {
			// The message before the tail is cut first.
			composed, composedCut := composeStatusTail(tail, refusals)
			var cut bool
			message, cut = appendBounded(message, composed)
			status.Truncated = status.Truncated || cut || composedCut
		}
	} else if r, m := notReady(network, file); r != "" {
		// The policy enforces, with degraded defaults (see Degraded).
		ready, reason, message = metav1.ConditionFalse, r, m
	}
	status.Stale = stale
	// Admission rejects appliedGeneration above observedGeneration, which
	// would leave the previous (perhaps Ready) status in place; an installed
	// generation newer than the one observed cannot be stated, so omit it.
	if status.AppliedGeneration > status.ObservedGeneration {
		status.AppliedGeneration = 0
	}
	// Kernel bindings of the previous node-agent run that no container took
	// over yet still enforce its policies (restart survival): report the
	// revision they enforce, never the new one. An adopted state whose links
	// cannot be confirmed is Unknown; past the settle deadline the policy is
	// Degraded (below).
	adoption := c.adoption(p)
	if ready == metav1.ConditionTrue && adoption.linkErr != nil {
		ready, reason = metav1.ConditionUnknown, "AdoptedLinkMissing"
		message = "A pinned link of the previous node-agent run no longer runs its program: " + adoption.linkErr.Error()
		weakenInMessage = false
	}
	// Exec root anchor, own-limit (QUOTA) and account-leak reports, read once
	// for the overrides, the Degraded merge and the ExecRootMismatch condition.
	var execRoot ExecRootReport
	execRootOK := false
	if rr, ok := c.backend.(ExecRootReporter); ok && p.spec.Mode != api.ModeOff {
		execRoot, execRootOK = rr.ExecRootStatus(p.identity.UID)
	}
	// A known rate breach wins over an unreadable witness. Keep other
	// readiness reasons and report recent activity separately in Degraded.
	var degraded *metav1.Condition
	if rr, ok := c.backend.(RateReporter); ok && p.spec.Mode != api.ModeOff {
		if rep, ok := rr.PolicyRates(p.identity.UID, now.Time); ok {
			degraded = degradedCondition(rep)
			switch {
			case rep.NotReady && (ready == metav1.ConditionTrue || reason == "WitnessUnknown"):
				ready, reason, message = metav1.ConditionFalse, "FailClosedRate", "Fail-closed rate above the threshold: "+rep.Message
				weakenInMessage = false
			case rep.Unknown != nil && ready == metav1.ConditionTrue:
				ready, reason = metav1.ConditionUnknown, "WitnessUnknown"
				message = "Enforcement counters cannot be read; protection is unknown: " + rep.Unknown.Error()
				weakenInMessage = false
			}
		}
	}
	// Exec own-limit and account-leak readiness overrides. The class is the
	// binding's, not p.spec.Mode: a leak (a charge with no live owner) is
	// NotReady for the policy in either class; a full own-limit is NotReady
	// only for an Audit-class binding (its plan runs the exec unchecked), while
	// a Strict-class one refuses and stays Ready (Degraded, below). Each fires
	// only while Ready is still True, so a Fault, an unknown witness, the fence
	// and the start gate (already not True) are never masked.
	if execRootOK {
		switch {
		case (execRoot.SuspectedLeak.Count > 0 || execRoot.UnreadableLeak.Count > 0) && ready == metav1.ConditionTrue:
			ready, reason, message = metav1.ConditionFalse, "ExecSlotLeak", execSlotLeakMessage(execRoot)
			weakenInMessage = false
		case execRoot.StalledAudit.Count > 0 && ready == metav1.ConditionTrue:
			// The held count of any Audit binding, stalled or not, stays in
			// the message: the stall reason wins, the count is not lost. It
			// comes first, before the container names, so the message bound
			// (BoundCondition) never cuts it.
			held := ExecLimitAgg{
				Held:           execRoot.StalledAudit.Held + execRoot.TaskAudit.Held,
				Running:        execRoot.StalledAudit.Running + execRoot.TaskAudit.Running,
				RunningUnknown: execRoot.StalledAudit.RunningUnknown + execRoot.TaskAudit.RunningUnknown,
			}
			message = execStalledMessage(execRoot.StalledAudit)
			if s := execOverLimitPart(held); s != "" {
				message = s + "; " + message
			}
			ready, reason, message = metav1.ConditionFalse, "ExecReaperStalled", message+"; new processes and threads run without being checked"
			weakenInMessage = false
		case (execRoot.TaskAudit.Count > 0 || execRoot.WorkAudit.Count > 0) && ready == metav1.ConditionTrue:
			ready, reason, message = metav1.ConditionFalse, execLimitReason(execRoot, true), execLimitAuditMessage(execRoot)
			weakenInMessage = false
		}
	}
	if weakenPending > 0 && !weakenInMessage {
		// After every readiness override: the pending weaken and its cause
		// always; "the Audit exec policy is enforced" only when the final
		// Ready is True (R3's exception) and no binding with the weaken
		// pending is unconfirmed now. The message before the note comes
		// first (the most serious claim, R7); it is cut only so the note
		// fits as composed alone (its causes already bounded), e.g. after
		// an override's long error. The status error carries every weaken
		// cause on this path too.
		part := execWeakenPart(weakenPending, weakenCauses, ready == metav1.ConditionTrue && !weakenUnconfirmed)
		alone, _ := composeStatusTail([]statusPart{part}, nil)
		// composeStatusTail counts a separator after the refusal and
		// one before the part.
		room := api.MaxStatusDiagnosticLength - utf8.RuneCountInString(alone) - 2*len("; ")
		var cutMessage bool
		message, cutMessage = boundedText(message, max(0, room))
		status.Truncated = status.Truncated || cutMessage
		causes := []string{}
		if status.Error != "" {
			causes = append(causes, status.Error)
		}
		for _, cause := range weakenCauses {
			if cause != "" && !strings.Contains(status.Error, cause) {
				causes = append(causes, cause)
			}
		}
		var errCut bool
		status.Error, errCut = boundedText(strings.Join(causes, "\n"), api.MaxStatusErrorLength)
		status.Truncated = status.Truncated || errCut
		composed, cut := composeStatusTail([]statusPart{part}, []string{message})
		if message == "" {
			composed, cut = composeStatusTail([]statusPart{part}, nil)
		}
		message = composed
		status.Truncated = status.Truncated || cut
	}
	if adoption.degraded {
		// Past the deadline Degraded is True. Its reason is the deadline,
		// except after fail-closed checks (FailClosedRecent), which stay
		// first; the other message is kept in both cases.
		note := "The settle deadline passed: adopted bindings of the previous run are kept only where the current plan is Strict (fail closed)"
		switch {
		case degraded == nil || degraded.Status == metav1.ConditionFalse:
			degraded = &metav1.Condition{Type: "Degraded", Status: metav1.ConditionTrue, Reason: "SettleDeadlinePassed", Message: note}
		case degraded.Reason == "FailClosedRecent":
			degraded.Message += "; " + note
		default:
			degraded = &metav1.Condition{Type: "Degraded", Status: metav1.ConditionTrue, Reason: "SettleDeadlinePassed", Message: note + "; " + degraded.Message}
		}
	}
	// Hooks the section canaries do not prove to run (Options.HooksUnproven):
	// the ones no node can prove are named in the Ready message; the ones not
	// proven on this node make the policy Degraded, not NotReady.
	always, node, nodeReason := c.hooksUnproven(loaded)
	if always != "" && ready == metav1.ConditionTrue {
		message += "; hooks not proven to run (no harmless trigger on any node): " + always
	}
	if node != "" {
		note := "Hooks not proven to run on this node: " + node
		switch {
		case degraded == nil || degraded.Status == metav1.ConditionFalse:
			degraded = &metav1.Condition{Type: "Degraded", Status: metav1.ConditionTrue, Reason: nodeReason, Message: note}
		case degraded.Status == metav1.ConditionUnknown:
			degraded = &metav1.Condition{Type: "Degraded", Status: metav1.ConditionTrue, Reason: nodeReason, Message: note + "; " + degraded.Message}
		default:
			degraded.Message += "; " + note
		}
	}
	status.Conditions = []metav1.Condition{{Type: "Ready", Status: ready, Reason: reason, Message: message, ObservedGeneration: p.identity.Generation, LastTransitionTime: now}}
	// An exec binding refused at the node's binding limit names the slot
	// holders (the refusal's Detail, counts first) also when another reason
	// wins Ready, for example ProtectionUnconfirmed of a policy whose other
	// sections bound.
	if capacity := refusedFor(failure, ExecBindingCapacityExhausted); capacity != nil && reason != ExecBindingCapacityExhausted && p.spec.Mode != api.ModeOff {
		summary, truncated := boundedText(capacity.Detail, api.MaxStatusDiagnosticLength)
		status.Truncated = status.Truncated || truncated
		status.Conditions = append(status.Conditions, metav1.Condition{Type: "ExecBindingCapacity", Status: metav1.ConditionTrue, Reason: ExecBindingCapacityExhausted, Message: summary, ObservedGeneration: p.identity.Generation, LastTransitionTime: now})
	}
	if ioUringHeld > 0 {
		// An Audit binding with io_uring rings opened before it binds (a
		// Strict one is refused, reason IoUringHeld): report it here.
		note := fmt.Sprintf("%d Audit binding(s) hold io_uring rings opened before the bind; requests queued before it may run unjudged", ioUringHeld)
		switch {
		case degraded == nil || degraded.Status == metav1.ConditionFalse:
			degraded = &metav1.Condition{Type: "Degraded", Status: metav1.ConditionTrue, Reason: "IoUringHeld", Message: note}
		case degraded.Status == metav1.ConditionUnknown:
			// A known degradation is True; what is unknown stays in the
			// message.
			degraded = &metav1.Condition{Type: "Degraded", Status: metav1.ConditionTrue, Reason: "IoUringHeld", Message: note + "; " + degraded.Message}
		default:
			degraded.Message += "; " + note
		}
	}
	if len(mergeNotes) > 0 && p.spec.Mode != api.ModeOff {
		slices.Sort(mergeNotes) // c.active is a map
		note := strings.Join(mergeNotes, "; ")
		switch {
		case degraded == nil || degraded.Status == metav1.ConditionFalse:
			degraded = &metav1.Condition{Type: "Degraded", Status: metav1.ConditionTrue, Reason: ExecPolicyMerged, Message: note}
		case degraded.Status == metav1.ConditionUnknown:
			degraded = &metav1.Condition{Type: "Degraded", Status: metav1.ConditionTrue, Reason: ExecPolicyMerged, Message: note + "; " + degraded.Message}
		default:
			degraded.Reason, _ = BoundConditionReason(degraded.Reason + "," + ExecPolicyMerged)
			degraded.Message += "; " + note
		}
	}
	if execRootOK && (execRoot.TaskStrict.Count > 0 || execRoot.WorkStrict.Count > 0) {
		// A Strict-class binding at its own per-container TASK/WORK limit
		// refuses (fail closed): the policy stays Ready and reports the full
		// share here, with ExecTaskLimit/ExecWorkLimit as the Degraded reason.
		note := execLimitStrictNote(execRoot)
		switch {
		case degraded == nil || degraded.Status == metav1.ConditionFalse:
			degraded = &metav1.Condition{Type: "Degraded", Status: metav1.ConditionTrue, Reason: execLimitReason(execRoot, false), Message: note}
		case degraded.Status == metav1.ConditionUnknown:
			degraded = &metav1.Condition{Type: "Degraded", Status: metav1.ConditionTrue, Reason: execLimitReason(execRoot, false), Message: note + "; " + degraded.Message}
		default:
			// Keep the limit in the reason list too: a consumer filtering
			// on ExecTaskLimit/ExecWorkLimit must still find it.
			degraded.Reason, _ = BoundConditionReason(degraded.Reason + "," + execLimitReason(execRoot, false))
			degraded.Message += "; " + note
		}
	}
	if execRootOK && execRoot.StalledStrict.Count > 0 {
		// A Strict-class binding refused while the node reaper was stalled:
		// the policy stays Ready (fail closed) and the stall is reported.
		// StalledActive covers the last 60 s: the reaper may have resumed and
		// the kernel returns slots during a stall too, so the note reports the
		// past refusals only, never an ongoing block.
		note := execStalledMessage(execRoot.StalledStrict) + " (refusals within the last 60 s; the reaper may have resumed since, and a process refused then stays refused until it exits)"
		switch {
		case degraded == nil || degraded.Status == metav1.ConditionFalse:
			degraded = &metav1.Condition{Type: "Degraded", Status: metav1.ConditionTrue, Reason: "ExecReaperStalled", Message: note}
		case degraded.Status == metav1.ConditionUnknown:
			degraded = &metav1.Condition{Type: "Degraded", Status: metav1.ConditionTrue, Reason: "ExecReaperStalled", Message: note + "; " + degraded.Message}
		default:
			degraded.Reason, _ = BoundConditionReason(degraded.Reason + ",ExecReaperStalled")
			degraded.Message += "; " + note
		}
	}
	if degraded != nil {
		degraded.ObservedGeneration, degraded.LastTransitionTime = p.identity.Generation, now
		status.Conditions = append(status.Conditions, *degraded)
	}
	if network != nil || file != nil || len(mergeDegraded) > 0 {
		status.Compiled = &api.CompiledStatus{}
		degraded := slices.Clone(mergeDegraded)
		for _, section := range []struct {
			report    *NetworkReport
			condition string
		}{{network, "NetworkNotEnforced"}, {file, "FileNotEnforced"}} {
			r := section.report
			if r == nil {
				continue
			}
			status.Compiled.Rules += r.Rules
			status.Compiled.ClassesResolved += r.ClassesResolved
			status.Compiled.ClassesUnresolved += r.ClassesUnresolved
			degraded = append(degraded, r.Degraded...)
			if len(r.NotEnforced) > 0 {
				summary, truncated := boundedText(strings.Join(r.NotEnforced, "; "), api.MaxStatusDiagnosticLength)
				status.Truncated = status.Truncated || truncated
				status.Conditions = append(status.Conditions, metav1.Condition{Type: section.condition, Status: metav1.ConditionTrue, Reason: "UnsupportedByGadget", Message: summary, ObservedGeneration: p.identity.Generation, LastTransitionTime: now})
			}
		}
		degraded = sortedDegraded(degraded)
		status.Counts.Degraded = int64(len(degraded))
		if len(degraded) > api.MaxStatusRuleDetails {
			degraded, status.Truncated = degraded[:api.MaxStatusRuleDetails], true
		}
		status.Degraded = degraded
	}
	if len(p.identityStatus.Notes) > 0 {
		summary, truncated := boundedText(strings.Join(p.identityStatus.Notes, "; "), api.MaxStatusDiagnosticLength)
		status.Truncated = status.Truncated || truncated
		status.Conditions = append(status.Conditions, metav1.Condition{Type: "IdentityNotEnforced", Status: metav1.ConditionTrue, Reason: "NotExpressible", Message: summary, ObservedGeneration: p.identity.Generation, LastTransitionTime: now})
	}
	if execRootOK && (execRoot.RootMismatches > 0 || execRoot.Unanchored > 0) {
		reason := "RootMismatch"
		if execRoot.RootMismatches == 0 {
			reason = "RootNotAnchored"
		}
		message := fmt.Sprintf("%d of %d exec binding(s) have no recorded root anchor; %d exec pass(es) had UNKNOWN path facts: they ran outside a binding's anchored root (chroot or another mount namespace) or raced a root or cwd change of a task sharing their fs_struct (Strict denies, Audit reports uncertain)", execRoot.Unanchored, execRoot.Bindings, execRoot.RootMismatches)
		status.Conditions = append(status.Conditions, metav1.Condition{Type: "ExecRootMismatch", Status: metav1.ConditionTrue, Reason: reason, Message: message, ObservedGeneration: p.identity.Generation, LastTransitionTime: now})
	}
	if loaderNote != "" && p.spec.Mode != api.ModeOff {
		summary, truncated := boundedText(loaderNote, api.MaxStatusDiagnosticLength)
		status.Truncated = status.Truncated || truncated
		status.Conditions = append(status.Conditions, metav1.Condition{Type: "ExecLoaderAllowed", Status: metav1.ConditionTrue, Reason: "LoaderAllowRule", Message: summary, ObservedGeneration: p.identity.Generation, LastTransitionTime: now})
	}
	if mappingsUnjudged > 0 && p.spec.Mode != api.ModeOff && p.hasExec() {
		plural := "s"
		if mappingsUnjudged == 1 {
			plural = ""
		}
		message := fmt.Sprintf("mappings: NotEnforceable (no image index) on %d binding%s: the exec section was published without the mapping gate, so a file that is not from the image can still run through a mapping (LD_PRELOAD, dlopen, an explicit loader)", mappingsUnjudged, plural)
		status.Conditions = append(status.Conditions, metav1.Condition{Type: "ExecMappingsNotEnforceable", Status: metav1.ConditionTrue, Reason: "NoImageIndex", Message: message, ObservedGeneration: p.identity.Generation, LastTransitionTime: now})
	}
	if note := c.execHoldNote(p); note != "" && p.spec.Mode != api.ModeOff {
		// Informational: the held binding is no part of this policy's
		// protection and never counts toward its Ready.
		summary, truncated := boundedText(note, api.MaxStatusDiagnosticLength)
		status.Truncated = status.Truncated || truncated
		status.Conditions = append(status.Conditions, metav1.Condition{Type: "ExecBindingHeld", Status: metav1.ConditionTrue, Reason: "ExecPolicyRemoved", Message: summary, ObservedGeneration: p.identity.Generation, LastTransitionTime: now})
	}
	if len(revisions) > 0 {
		ordered := make([]string, 0, len(revisions))
		for revision := range revisions {
			ordered = append(ordered, revision)
		}
		sort.Strings(ordered)
		summary, truncated := boundedText(strings.Join(ordered, "; "), api.MaxStatusDiagnosticLength)
		status.Truncated = status.Truncated || truncated
		status.Conditions = append(status.Conditions, metav1.Condition{Type: "ActiveRevision", Status: metav1.ConditionTrue, Reason: "Installed", Message: summary, ObservedGeneration: p.identity.Generation, LastTransitionTime: now})
	}
	if len(adoption.entries) > 0 {
		sort.Strings(adoption.entries)
		summary, truncated := boundedText(strings.Join(adoption.entries, "; "), api.MaxStatusDiagnosticLength)
		status.Truncated = status.Truncated || truncated
		cond := metav1.Condition{Type: "AdoptedLastGood", Status: metav1.ConditionTrue, Reason: "RestartAdopted", Message: summary, ObservedGeneration: p.identity.Generation, LastTransitionTime: now}
		switch {
		case adoption.linkErr != nil:
			cond.Status, cond.Reason = metav1.ConditionUnknown, "AdoptedLinkMissing"
		case adoption.degraded:
			cond.Reason = "SettleDeadlinePassed"
		}
		status.Conditions = append(status.Conditions, cond)
	}
	if cond, ok := c.restartCondition(p); ok {
		cond.ObservedGeneration, cond.LastTransitionTime = p.identity.Generation, now
		status.Conditions = append(status.Conditions, cond)
	}

	if reporter, ok := c.backend.(RuntimeHelperReporter); ok {
		if cond, ok := runtimeHelperCondition(reporter, p.identity.UID); ok {
			cond.ObservedGeneration, cond.LastTransitionTime = p.identity.Generation, now
			status.Conditions = append(status.Conditions, cond)
		}
	}

	if p.spec.HTTP != nil && p.err == nil && c.options.HTTPStatus != nil {
		if http, truncated := c.options.HTTPStatus(p.identity.UID); http != nil {
			status.HTTP = http
			status.Truncated = status.Truncated || truncated
		}
	}

	if cs, reason, message, ok := c.strictEligibleCondition(p.identity.UID); ok && p.spec.Mode != api.ModeOff && p.hasExec() {
		// Informational, like ExecBindingHeld: never part of Ready. Only a
		// policy with an Audit exec binding on this node has one.
		summary, truncated := boundedText(message, api.MaxStatusDiagnosticLength)
		status.Truncated = status.Truncated || truncated
		status.Conditions = append(status.Conditions, metav1.Condition{Type: ExecStrictEligible, Status: metav1.ConditionStatus(cs), Reason: reason, Message: summary, ObservedGeneration: p.identity.Generation, LastTransitionTime: now})
	}

	var dropped bool
	status.Conditions, dropped = capConditions(status.Conditions)
	status.Truncated = status.Truncated || dropped

	return &api.SandboxPolicyNodeStatus{
		TypeMeta:   metav1.TypeMeta{APIVersion: api.SchemeGroupVersion.String(), Kind: "SandboxPolicyNodeStatus"},
		ObjectMeta: metav1.ObjectMeta{Name: api.NodeStatusName(p.identity.UID, c.options.Node.UID), Namespace: namespace, OwnerReferences: []metav1.OwnerReference{{APIVersion: api.SchemeGroupVersion.String(), Kind: p.identity.Kind, Name: p.identity.Name, UID: p.identity.UID}}},
		Spec:       api.SandboxPolicyNodeStatusSpec{PolicyRef: api.SandboxPolicyReference{Kind: p.identity.Kind, Name: p.identity.Name, UID: p.identity.UID}, NodeRef: c.options.Node}, Status: status,
	}
}

// notReady returns the Ready=False reason and message when a section rule
// cannot be resolved or enforced, else "".
func notReady(network, file *NetworkReport) (string, string) {
	var reason string
	var parts []string
	if network != nil && network.NotReady == "NotEnforceable" {
		reason = network.NotReady
		parts = append(parts, "part of an enforce network deny cannot be enforced (a class resolved in part or an unsupported proto); the rest enforces")
	} else if network != nil && network.NotReady != "" {
		reason = network.NotReady
		parts = append(parts, "network rule or except entry cannot be resolved; enforcement is kept (an enforce default deny over-blocks)")
	}
	if file != nil && file.NotReady != "" {
		if reason == "" {
			reason = file.NotReady
		}
		parts = append(parts, "file rule or except entry cannot be resolved or enforced; an unresolved class keeps enforcement, an unenforceable allow runs the defaults of its access kinds in audit, an enforce deny keeps its paths without what cannot be judged (it over-blocks) and drops the globs the gadget cannot express, and an enforce execMap deny is not enforced at all (FileNotEnforced)")
	}
	if reason == "" {
		return "", ""
	}
	return reason, "A " + strings.Join(parts, "; a ") + "; see degraded and the NotEnforced conditions"
}

// appendBounded appends part to message ("; " between them) within the
// status diagnostic bound: part is bounded first, then message is cut from
// its end to make room, so part stays visible. cut reports either cut.
func appendBounded(message, part string) (string, bool) {
	part, cutPart := boundedText(part, api.MaxStatusDiagnosticLength)
	head, cut := boundedText(message, max(0, api.MaxStatusDiagnosticLength-utf8.RuneCountInString(part)-2))
	if head == "" {
		return part, cut || cutPart
	}
	return head + "; " + part, cut || cutPart
}

func boundedText(value string, limit int) (string, bool) {
	if utf8.RuneCountInString(value) <= limit {
		return value, false
	}
	return string([]rune(value)[:limit]), true
}

// conditionReasonItem is one item of a comma-joined condition reason list
// (the metav1.Condition reason syntax, without commas).
var conditionReasonItem = regexp.MustCompile(`^[A-Za-z]([A-Za-z0-9_:]*[A-Za-z0-9_])?$`)

// conditionReasonMore marks a reason list cut at the bound.
const conditionReasonMore = "More"

// BoundConditionReason fits a comma-joined reason list into
// api.MaxStatusConditionKeyLength. It drops empty and malformed items and,
// when the list is too long, whole trailing items (never half of one),
// appending ",More" ("More" alone if not even the first item fits beside it).
// The result always matches the condition reason syntax
// ("Unknown" if no item is usable). cut reports any change.
func BoundConditionReason(reason string) (bounded string, cut bool) {
	var items []string
	for item := range strings.SplitSeq(reason, ",") {
		if conditionReasonItem.MatchString(item) && len(item) <= api.MaxStatusConditionKeyLength {
			items = append(items, item)
		}
	}
	if len(items) == 0 {
		return "Unknown", true
	}
	if joined := strings.Join(items, ","); len(joined) <= api.MaxStatusConditionKeyLength {
		return joined, joined != reason
	}
	length := len(conditionReasonMore)
	var kept []string
	for _, item := range items {
		if length+len(item)+1 > api.MaxStatusConditionKeyLength {
			break
		}
		kept = append(kept, item)
		length += len(item) + 1
	}
	return strings.Join(append(kept, conditionReasonMore), ","), true
}

// BoundCondition fits c's reason and message into the storage schema
// (api.MaxStatusConditionKeyLength, api.MaxStatusDiagnosticLength); an
// out-of-schema status update would be rejected and leave the previous
// status (perhaps Ready True) in place. It reports whether anything was cut.
func BoundCondition(c *metav1.Condition) bool {
	reason, reasonCut := BoundConditionReason(c.Reason)
	message, messageCut := boundedText(c.Message, api.MaxStatusDiagnosticLength)
	c.Reason, c.Message = reason, message
	return reasonCut || messageCut
}

// retainingLastGoodClause: the generic claim that a rejected revision keeps
// the existing bindings; notAllRetainedClause replaces it when a binding
// ended while its route may be Audit (execSwitchEndedUnknownMessage), and
// notAllRetainedStrictClause for any Audit to Strict state that keeps no
// confirmed last-good Audit route (lastGoodNotRetained).
const (
	retainingLastGoodClause = "retaining existing last-good bindings"
	notAllRetainedClause    = "not every last-good binding is retained (an exec route may be Audit, see below)"
	// notAllRetainedStrictClause: the same toward Strict.
	notAllRetainedStrictClause = "not every last-good binding is retained (an exec route may be Strict, Audit or withdrawn, see below)"
)

const (
	// StatusHeartbeat is the longest time a report goes unwritten: an
	// unchanged report is written again, with a new lastReported, once its
	// stored lastReported is this old. Readers treat a report older than three
	// heartbeats as stale.
	StatusHeartbeat = 5 * time.Minute
	// StatusCountCoalesce is the shortest time between two writes that change
	// only numbers in condition messages (counts that move with traffic).
	StatusCountCoalesce = time.Minute
)

// stableErrorText is err's text with the causes of its errors.Join trees in
// sorted order. Reconcile joins binding errors in map order, so the plain text
// of a lasting failure on two or more bindings would change from pass to pass
// and defeat write-on-change. A wrapped error is kept whole.
func stableErrorText(err error) string {
	texts := joinedErrorTexts(err)
	sort.Strings(texts)
	return strings.Join(texts, "\n")
}

// joinErrorType is the type errors.Join returns.
var joinErrorType = reflect.TypeOf(errors.Join(errors.New("")))

// joinedErrorTexts flattens errors.Join trees into their causes' texts, each
// rendered once into one shared slice, so a left-nested chain stays linear.
// Any other error, a multi-%w fmt.Errorf included, is one text.
func joinedErrorTexts(err error) []string {
	var out []string
	appendJoinedErrorTexts(&out, err)
	return out
}

func appendJoinedErrorTexts(out *[]string, err error) {
	if reflect.TypeOf(err) != joinErrorType {
		*out = append(*out, err.Error())
		return
	}
	for _, cause := range err.(interface{ Unwrap() []error }).Unwrap() {
		if cause != nil {
			appendJoinedErrorTexts(out, cause)
		}
	}
}

// messageDigits matches the numbers a count-only message change differs in.
var messageDigits = regexp.MustCompile(`[0-9]+`)

// failOpenWindowsChanged reports fail-open windows that differ from the stored
// ones, to the second the API keeps. A store with no list says nothing: an API
// server with an older CRD prunes the list, and that must not make every
// refresh write. The first window comes with a gate change, which writes.
func failOpenWindowsChanged(stored, next *api.NodeStatus) bool {
	if stored.HTTP == nil || len(stored.HTTP.FailOpenWindows) == 0 {
		return false
	}
	var windows []api.HTTPFailOpenWindow
	if next.HTTP != nil {
		windows = next.HTTP.FailOpenWindows
	}
	return !slices.EqualFunc(stored.HTTP.FailOpenWindows, windows, func(a, b api.HTTPFailOpenWindow) bool {
		second := func(t *metav1.Time) int64 {
			if t == nil {
				return -1
			}
			return t.Unix()
		}
		return second(&a.OpenedAt) == second(&b.OpenedAt) && second(a.ClosedAt) == second(b.ClosedAt)
	})
}

// identityMessageConditions carry installed generations and revisions, not
// counts: their messages are compared exactly.
var identityMessageConditions = map[string]bool{"ActiveRevision": true, "AdoptedLastGood": true}

// statusWriteDue reports whether next must replace the stored status: on any
// change other than lastReported, condition-message numbers and the http bypass list (fail-open windows: see
// failOpenWindowsChanged), when the
// stored report is a heartbeat old, when only message numbers changed and the
// stored report is StatusCountCoalesce old, or when the stored lastReported is
// missing or ahead of next (a clock step).
func statusWriteDue(stored, next *api.NodeStatus) bool {
	if stored == nil || stored.LastReported.IsZero() {
		return true
	}
	elapsed := next.LastReported.Sub(stored.LastReported.Time)
	if elapsed < 0 || elapsed >= StatusHeartbeat {
		return true
	}
	if failOpenWindowsChanged(stored, next) {
		return true
	}
	a, b := stored.DeepCopy(), next.DeepCopy()
	a.LastReported, b.LastReported = metav1.Time{}, metav1.Time{}
	// Bypass counts ride on the next write: alone they never cause one. Fail-open
	// windows are compared above, only once the store holds a list.
	for _, s := range []*api.NodeStatus{a, b} {
		if s.HTTP != nil {
			s.HTTP.Bypass, s.HTTP.BypassDropped, s.HTTP.FailOpenWindows = nil, 0, nil
		}
	}
	if equality.Semantic.DeepEqual(a, b) {
		return false
	}
	for _, s := range []*api.NodeStatus{a, b} {
		for i := range s.Conditions {
			if !identityMessageConditions[s.Conditions[i].Type] {
				s.Conditions[i].Message = messageDigits.ReplaceAllString(s.Conditions[i].Message, "0")
			}
		}
	}
	if equality.Semantic.DeepEqual(a, b) {
		return elapsed >= StatusCountCoalesce
	}
	return true
}

// DynamicStatusWriter only creates the UID-scoped report and writes its status
// subresource. It never edits policy parent aggregates. It writes on change:
// an unchanged report is not written again until StatusHeartbeat
// (statusWriteDue), so an idle node does not bump resourceVersion on every
// refresh. Conflicts are returned so the controller's periodic reconciliation
// can retry without hiding write loss; a failed write leaves the stored report
// behind, so the next refresh compares against it and writes again.
type DynamicStatusWriter struct{ Client dynamic.Interface }

func (w DynamicStatusWriter) WriteStatus(ctx context.Context, report *api.SandboxPolicyNodeStatus) error {
	resource := w.Client.Resource(NodeStatusGVR).Namespace(report.Namespace)
	existing, err := resource.Get(ctx, report.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		initial := report.DeepCopy()
		initial.Status = nil
		raw, convertErr := runtime.DefaultUnstructuredConverter.ToUnstructured(initial)
		if convertErr != nil {
			return convertErr
		}
		existing, err = resource.Create(ctx, &unstructured.Unstructured{Object: raw}, metav1.CreateOptions{})
	}
	if err != nil {
		return err
	}
	var current api.SandboxPolicyNodeStatus
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(existing.Object, &current); err != nil {
		return err
	}
	if current.Spec != report.Spec {
		return fmt.Errorf("node report identity mismatch for %s", report.Name)
	}
	status := report.Status.DeepCopy()
	// Every condition fits the schema, whoever composed it: each one, and
	// their count, which a wrapper may raise after the controller capped
	// it (Copilot #1176 4796599305).
	for i := range status.Conditions {
		if BoundCondition(&status.Conditions[i]) {
			status.Truncated = true
		}
	}
	if capped, cut := capConditions(status.Conditions); cut {
		status.Conditions, status.Truncated = capped, true
	}
	// Preserve transition timestamps for stable conditions across heartbeats
	// (also before the change comparison below).
	if current.Status != nil {
		for i := range status.Conditions {
			for _, previous := range current.Status.Conditions {
				if previous.Type == status.Conditions[i].Type && previous.Status == status.Conditions[i].Status {
					status.Conditions[i].LastTransitionTime = previous.LastTransitionTime
				}
			}
		}
	}
	if !statusWriteDue(current.Status, status) {
		return nil
	}
	raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(status)
	if err != nil {
		return err
	}
	existing.Object["status"] = raw
	_, err = resource.UpdateStatus(ctx, existing, metav1.UpdateOptions{})
	return err
}

// runtimeHelperCondition reports a policy whose pod bindings carry the
// runtime helper exemption (the host operator enabled it): the helper-flagged
// bindings and the execs exempted on the node. An unreadable count is
// Unknown, never zero.
func runtimeHelperCondition(r RuntimeHelperReporter, uid types.UID) (metav1.Condition, bool) {
	enabled, plans, exempt, err := r.RuntimeHelperStatus()
	if !enabled {
		return metav1.Condition{}, false
	}
	pods := 0
	for _, plan := range plans {
		for _, compiled := range plan.Policies {
			if compiled.Identity.UID == uid {
				pods++
				break
			}
		}
	}
	if pods == 0 {
		return metav1.Condition{}, false
	}
	if err != nil {
		return metav1.Condition{Type: "RuntimeHelperExemption", Status: metav1.ConditionUnknown, Reason: "WitnessUnknown",
			Message: fmt.Sprintf("%d pod bindings exempt OCI runtime helpers (operator setting); exempted execs unknown: %v", pods, err)}, true
	}
	return metav1.Condition{Type: "RuntimeHelperExemption", Status: metav1.ConditionTrue, Reason: "OperatorEnabled",
		Message: fmt.Sprintf("%d pod bindings exempt OCI runtime helpers (operator setting); ExemptExecs=%d on this node", pods, exempt)}, true
}

// adoptionReport is the restart adoption of one policy (AdoptionReporter).
type adoptionReport struct {
	entries  []string
	degraded bool
	linkErr  error
}

func (c *Controller) adoption(p desiredPolicy) adoptionReport {
	var r adoptionReport
	reporter, ok := c.backend.(AdoptionReporter)
	if !ok {
		return r
	}
	uses := map[string]bool{SectionPrivilege: p.spec.Privilege != nil, SectionNetwork: p.spec.Network != nil, SectionFile: p.spec.File != nil}
	for _, a := range reporter.Adopted() {
		if a.PendingMark {
			if !uses[a.Section] {
				continue
			}
			// The previous run's pod marks name no policy: every policy of
			// the section reports them, never hidden.
			r.entries = append(r.entries, fmt.Sprintf("%s: %d pod marks of the previous run (no policy: a Strict mark denies, an Audit mark allows)", a.Section, a.Bindings))
			r.degraded = r.degraded || a.Degraded
			if a.LinkError != nil && r.linkErr == nil {
				r.linkErr = a.LinkError
			}
			continue
		}
		if a.Unreadable {
			if !uses[a.Section] {
				continue
			}
			// A pinned set that could not be read (its policies are not
			// known) is kept: every policy of its section reports it.
			r.entries = append(r.entries, fmt.Sprintf("%s: kept state of the previous run whose policies are not known", a.Section))
			r.degraded = r.degraded || a.Degraded
			if r.linkErr == nil {
				r.linkErr = a.LinkError
				if r.linkErr == nil {
					r.linkErr = fmt.Errorf("%s: kept state of the previous run whose policies are not known", a.Section)
				}
			}
			continue
		}
		for _, policy := range a.Policies {
			if policy.Policy.UID == p.identity.UID {
				r.entries = append(r.entries, fmt.Sprintf("%s slot %d: revision=%s generation=%d digest=%s bindings=%d", a.Section, a.Slot, policy.Revision, a.Generation, a.Digest, a.Bindings))
				r.degraded = r.degraded || a.Degraded
				if a.LinkError != nil && r.linkErr == nil {
					r.linkErr = a.LinkError
				}
			}
		}
	}
	return r
}

// RestartSurvivor optionally reports, per section, whether enforcement
// survives a node-agent restart (SectionBackend.RestartSurvival).
type RestartSurvivor interface {
	RestartSurvival() []SectionRestart
}

// restartCondition reports whether the sections the policy uses keep
// enforcing through a node-agent restart: True (Pinned) only when every one of
// them survives; Unknown (PinPending) while a slot section is not pinned yet;
// False when a pin failed (PinFailed), when nothing survives (NotPinned), or
// when some sections do not survive (PartlyPinned: exec is never pinned).
func (c *Controller) restartCondition(p desiredPolicy) (metav1.Condition, bool) {
	survivor, ok := c.backend.(RestartSurvivor)
	if !ok {
		return metav1.Condition{}, false
	}
	// Exec is used also by ContainerProfile sources without an exec
	// section (carriesExec; with no resolved rule, the placeholder rule).
	uses := map[string]bool{SectionPrivilege: p.spec.Privilege != nil, SectionNetwork: p.spec.Network != nil, SectionFile: p.spec.File != nil, "exec": p.spec.Exec != nil || len(p.spec.Sources) != 0}
	var survive, lost, failed, pending []string
	for _, s := range survivor.RestartSurvival() {
		if !uses[s.Section] {
			continue
		}
		switch {
		case s.Section == "exec":
			lost = append(lost, "exec: "+s.Err.Error())
		case s.Err != nil:
			failed = append(failed, s.Section+": "+s.Err.Error())
		case s.Pinned:
			survive = append(survive, s.Section)
		default:
			pending = append(pending, s.Section+": not pinned yet")
		}
	}
	if len(survive)+len(lost)+len(failed)+len(pending) == 0 {
		return metav1.Condition{}, false
	}
	parts := []string{}
	if len(survive) > 0 {
		parts = append(parts, "survive a node-agent restart: "+strings.Join(survive, ", "))
	}
	parts = append(append(append(parts, failed...), pending...), lost...)
	msg, _ := boundedText(strings.Join(parts, "; "), api.MaxStatusDiagnosticLength)
	cond := func(status metav1.ConditionStatus, reason string) (metav1.Condition, bool) {
		return metav1.Condition{Type: "RestartSurvival", Status: status, Reason: reason, Message: msg}, true
	}
	switch {
	case len(failed) > 0:
		return cond(metav1.ConditionFalse, "PinFailed")
	case len(pending) > 0:
		return cond(metav1.ConditionUnknown, "PinPending")
	case len(survive) == 0:
		return cond(metav1.ConditionFalse, "NotPinned")
	case len(lost) > 0:
		return cond(metav1.ConditionFalse, "PartlyPinned")
	}
	return cond(metav1.ConditionTrue, "Pinned")
}

// degradedCondition is the Degraded condition of the reporting rule: True on
// any fail-closed refusal or unevaluated judgement in the last 60 s, Unknown
// when a counter is unreadable or moved backwards, else False.
func degradedCondition(rep RateReport) *metav1.Condition {
	var suppressed string
	if rep.Suppressed > 0 {
		suppressed = fmt.Sprintf("%d denies in the last minute have no verdict (kernel report rate limit, full ring buffer, or the kept links of a previous node-agent run; enforcement unchanged); the count is node-wide per section, not per policy: %s", rep.Suppressed, rep.SuppressedNote)
	}
	if rep.SuppressedUnknown != "" {
		lossUnknown := fmt.Sprintf("lost verdicts cannot be counted (a verdict counter is unreadable, or was unreadable or reset in the last minute): %s", rep.SuppressedUnknown)
		if suppressed == "" {
			suppressed = lossUnknown
		} else {
			suppressed += "; " + lossUnknown
		}
	}
	withSuppressed := func(message string) string {
		if suppressed == "" {
			return message
		}
		return message + "; " + suppressed
	}
	switch {
	case rep.Unknown != nil:
		return &metav1.Condition{Type: "Degraded", Status: metav1.ConditionUnknown, Reason: "WitnessUnknown", Message: withSuppressed(rep.Unknown.Error())}
	case rep.Degraded:
		return &metav1.Condition{Type: "Degraded", Status: metav1.ConditionTrue, Reason: "FailClosedRecent", Message: withSuppressed("Fail-closed or unevaluated checks in the last minute: " + rep.Message)}
	case rep.Suppressed > 0:
		// Lost evidence, not lost enforcement: Ready keeps its state.
		return &metav1.Condition{Type: "Degraded", Status: metav1.ConditionTrue, Reason: "VerdictsSuppressed", Message: suppressed}
	case suppressed != "":
		// The loss is unknown, never zero.
		return &metav1.Condition{Type: "Degraded", Status: metav1.ConditionUnknown, Reason: "VerdictLossUnknown", Message: suppressed}
	default:
		return &metav1.Condition{Type: "Degraded", Status: metav1.ConditionFalse, Reason: "NoRecentFailures", Message: rep.Message}
	}
}

// execLimitReason is ExecTaskLimit when a TASK own-limit is reported, else
// ExecWorkLimit. audit picks the Audit-class counts (the Ready override), !audit
// the Strict-class ones (the Degraded reason).
func execLimitReason(rep ExecRootReport, audit bool) string {
	task := rep.TaskStrict.Count
	if audit {
		task = rep.TaskAudit.Count
	}
	if task > 0 {
		return "ExecTaskLimit"
	}
	return "ExecWorkLimit"
}

// execLeadSuffix names the lead container of an aggregate and how many others:
// " on <lead>[ and <m> more]" (empty when the lead has no name, as a host does).
func execLeadSuffix(a ExecLimitAgg) string {
	s := ""
	if a.Lead != "" {
		s += " on " + a.Lead
	}
	if a.More > 0 {
		s += fmt.Sprintf(" and %d more", a.More)
	}
	return s
}

// execLimitPart renders one own-limit aggregate: "<n> exec binding(s) at the
// <resource> own-limit (<used> of <limit>) on <lead>" for one binding, or
// "(<lead> uses <used> of <limit>, and <m> more)" for several, with the
// unreaped clause (TASK only): the total across the aggregate's bindings.
func execLimitPart(resource string, a ExecLimitAgg) string {
	if a.Count <= 1 {
		s := fmt.Sprintf("%d exec binding(s) at the %s own-limit (%d of %d)%s", a.Count, resource, a.Used, a.Limit, execLeadSuffix(a))
		if resource == "TASK" && a.Unreaped > 0 {
			s += fmt.Sprintf("; %d of the used slots belong to exited processes that the container's own parent did not reap", a.Unreaped)
		}
		return s
	}
	// Several bindings: Used/Limit are the lead's alone, Unreaped is the total.
	lead := a.Lead
	if lead == "" {
		lead = "the first"
	}
	s := fmt.Sprintf("%d exec binding(s) at the %s own-limit (%s uses %d of %d, and %d more)", a.Count, resource, lead, a.Used, a.Limit, a.More)
	if resource == "TASK" && a.Unreaped > 0 {
		s += fmt.Sprintf("; %d used slots across these %d bindings belong to exited processes that their containers' own parents did not reap", a.Unreaped, a.Count)
	}
	return s
}

// execLimitAuditMessage is the Ready=False message of an Audit-class own-limit:
// the plan runs the exec unchecked.
func execLimitAuditMessage(rep ExecRootReport) string {
	var parts []string
	if rep.TaskAudit.Count > 0 {
		// The held count first, before the container names, so the message
		// bound (BoundCondition) never cuts it.
		if s := execOverLimitPart(rep.TaskAudit); s != "" {
			parts = append(parts, s)
		}
		parts = append(parts, execLimitPart("TASK", rep.TaskAudit))
	}
	if rep.WorkAudit.Count > 0 {
		parts = append(parts, execLimitPart("WORK", rep.WorkAudit))
	}
	return strings.Join(parts, "; ") + "; new processes and threads run without being checked"
}

// execOverLimitPart renders the tasks whose checks could not be verified on the
// Audit bindings held past their TASK limit (IG counts each thread). An
// unreadable count is "count unknown", never 0; a known 0 adds nothing.
func execOverLimitPart(a ExecLimitAgg) string {
	switch {
	case a.Held == 0:
		return ""
	case a.RunningUnknown == 0 && a.Running == 0:
		return ""
	case a.RunningUnknown == 0:
		return fmt.Sprintf("%d tasks still running whose exec checks could not be verified (each thread counts)", a.Running)
	case a.Running == 0:
		return "tasks still running whose exec checks could not be verified (count unknown)"
	default:
		return fmt.Sprintf("at least %d tasks still running whose exec checks could not be verified (each thread counts; count unknown on %d binding(s))", a.Running, a.RunningUnknown)
	}
}

// execLimitStrictNote is the Degraded note of a Strict-class own-limit: the
// container is refused further exec slots (fail closed), a per-container limit,
// never a node fault.
func execLimitStrictNote(rep ExecRootReport) string {
	var parts []string
	if rep.TaskStrict.Count > 0 {
		parts = append(parts, execLimitPart("TASK", rep.TaskStrict))
	}
	if rep.WorkStrict.Count > 0 {
		parts = append(parts, execLimitPart("WORK", rep.WorkStrict))
	}
	return strings.Join(parts, "; ") + "; a container's own share is full or contended, not a node fault (the container is refused further exec slots; a process refused at this limit stays refused until it exits)"
}

// execStalledMessage names the bindings refused while the node's exec slot
// reaper was stalled (ExecReaperStalled): the stall may be the cause, so it is
// not reported as the container's own limit.
func execStalledMessage(a ExecLimitAgg) string {
	return fmt.Sprintf("%d exec binding(s) refused new processes while the node agent's exec slot reaper was stalled%s: the stall may be the cause, so this is not reported as the container's own limit", a.Count, execLeadSuffix(a))
}

// execSlotLeakMessage is the Ready=False message of an exec account leak: a
// TASK/WORK charge with no live owner, or a due leak check that could not read.
// Both name the container (ExecLimitAgg Lead/More).
func execSlotLeakMessage(rep ExecRootReport) string {
	var parts []string
	if rep.SuspectedLeak.Count > 0 {
		parts = append(parts, fmt.Sprintf("%d exec account charge(s) have no live owner%s", rep.SuspectedCharges, execLeadSuffix(rep.SuspectedLeak)))
	}
	if rep.UnreadableLeak.Count > 0 {
		parts = append(parts, fmt.Sprintf("%d exec binding(s) whose account leak could not be checked%s", rep.UnreadableLeak.Count, execLeadSuffix(rep.UnreadableLeak)))
	}
	return "exec slot leak: " + strings.Join(parts, "; ")
}

// conditionPriority orders the condition types kept when a report has more
// than api.MaxStatusConditions (the CRD's limit): enforcement state first
// (with the start gate's StartGatePods and StartGateUnavailable, which a
// status writer wrapper adds),
// then every condition that reports protection not enforced now (the
// section gaps, then the exec loader and mapping gaps, loader first), then
// restart durability (AdoptedLastGood, RestartSurvival), then details.
// A condition that reports a protection gap is never cut while one of the
// later ones survives. Unlisted types go last.
var conditionPriority = []string{"Ready", "Degraded", "StartGatePods", "StartGateUnavailable",
	"NetworkNotEnforced", "FileNotEnforced", "IdentityNotEnforced", "ExecBindingCapacity", "ExecLoaderAllowed", "ExecMappingsNotEnforceable",
	"AdoptedLastGood", "RestartSurvival", "ExecRootMismatch", "RuntimeHelperExemption", "ActiveRevision", "ExecBindingHeld", ExecStrictEligible}

// capConditions keeps at most api.MaxStatusConditions conditions, by
// conditionPriority, in their original order; dropped reports a cut.
func capConditions(conds []metav1.Condition) ([]metav1.Condition, bool) {
	if len(conds) <= api.MaxStatusConditions {
		return conds, false
	}
	rank := func(t string) int {
		for i, p := range conditionPriority {
			if p == t {
				return i
			}
		}
		return len(conditionPriority)
	}
	order := make([]int, len(conds))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool { return rank(conds[order[a]].Type) < rank(conds[order[b]].Type) })
	keep := map[int]bool{}
	for _, i := range order[:api.MaxStatusConditions] {
		keep[i] = true
	}
	out := make([]metav1.Condition, 0, api.MaxStatusConditions)
	for i, c := range conds {
		if keep[i] {
			out = append(out, c)
		}
	}
	return out, true
}

// execLoaderNote reports a compiled exec section that denies by path but
// keeps the dynamic loaders runnable, because an allow rule names one
// (authored, from a path class, or from a ContainerProfile): the full compiler
// then adds no loader deny, so "ld.so <program>" can run a program that a
// path deny names.
func execLoaderNote(exec api.ExecSection) string {
	if !ExecDeniesByPath(exec) {
		return ""
	}
	rule, path, ok := LoaderAllowRule(exec)
	if !ok {
		return ""
	}
	from := ""
	if rule.Origin != nil && *rule.Origin != "" {
		from = " (origin " + *rule.Origin + ")"
	}
	return fmt.Sprintf("exec rule %s%s allows the loader path %s, so no loader deny is added: \"ld.so <program>\" can run a program that an exec path deny names", rule.Name, from, path)
}
