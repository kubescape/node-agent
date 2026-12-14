// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"k8s.io/apimachinery/pkg/types"
)

// ExecStrictEligible is the informational condition on a policy edited
// from Audit to Strict whose running containers on this node keep their
// Audit route this refresh (SUB-10616, DESIGN 6.3): True when IG's census of
// each such binding read no Audit history (the switch did not commit for
// another cause), False when at least one has history (the message gives
// the counts), Unknown when a census could not be read. The census is read
// only for a binding whose policy moved toward Strict, once per refresh
// (strictCensus), so a policy with no such binding on this node has no
// condition. Like ExecBindingHeld it never changes Ready.
const ExecStrictEligible = "ExecStrictEligible"

// ExecModeSwitchIneligibleGauge is an ExecModeSwitchMetrics that also
// reports, for the bindings whose census was read at the last reconcile,
// how many read Audit history and how many could not be read
// (node_agent.sandbox_policy.exec_mode_switch.ineligible_bindings, by
// census).
type ExecModeSwitchIneligibleGauge interface {
	ReportSandboxPolicyExecModeSwitchIneligible(ineligible, unknown int)
}

// strictEligibility is one binding's census at the last reconcile.
type strictEligibility struct {
	policy types.UID
	census *ExecStrictCensus // nil: unknown
	cause  string            // why unknown
}

// execSwitchBudget bounds the switch I/O of one reconcile that runs under
// c.mu (IG census reads, rollbacks of strengthened children): one IG
// operation timeout (igbackend.FullOperationTimeout), shared by all.
const execSwitchBudget = 5 * time.Second

// errSwitchBudget: the reconcile's switch budget was spent: the census is
// unknown, or the rollback stays pending, until the next reconcile.
var errSwitchBudget = errors.New("not tried: this refresh's time budget for live exec mode switch operations is spent, retried at the next refresh")

// switchBudget is ctx bounded by the reconcile's switch budget, started at
// its first use (reset with the census reads); ok false once it is spent.
// Callers hold c.mu and cancel the context.
func (c *Controller) switchBudget(ctx context.Context) (context.Context, context.CancelFunc, bool) {
	if c.strictCensusDeadline.IsZero() {
		budget := c.strictCensusBudget
		if budget <= 0 {
			budget = execSwitchBudget
		}
		c.strictCensusDeadline = time.Now().Add(budget)
	}
	if !time.Now().Before(c.strictCensusDeadline) {
		return ctx, func() {}, false
	}
	budgetCtx, cancel := context.WithDeadline(ctx, c.strictCensusDeadline)
	return budgetCtx, cancel, true
}

// strictCensusRead is one census read of this reconcile (strictCensus).
type strictCensusRead struct {
	policy types.UID
	census *ExecStrictCensus
	err    error
}

// resetStrictEligibility forgets the censuses: at the start of each
// reconcile, and before every status written without one (a configuration
// or binding failure, stopping, a rewrite), so ExecStrictEligible is never
// carried over from an earlier census. zeroGauge also sets the gauge to
// zero: on those failure and stop paths, never at the start of a reconcile,
// where the gauge keeps its last counts until refreshStrictEligibility
// writes the new ones (a scrape in between never reads a false 0). Callers
// hold c.mu.
func (c *Controller) resetStrictEligibility(zeroGauge bool) {
	c.strictCensusReads, c.strictEligible, c.strictCensusDeadline, c.ownRollbackSpent, c.rollbackRetried = nil, nil, time.Time{}, 0, nil
	if !zeroGauge {
		return
	}
	if gauge, ok := c.options.ExecModeSwitchMetrics.(ExecModeSwitchIneligibleGauge); ok {
		gauge.ReportSandboxPolicyExecModeSwitchIneligible(0, 0)
	}
}

// strictCensus reads IG's census of the binding's route at most once per
// reconcile (DESIGN 4.4 step 1), for policy, the Strict policy the binding
// moves to. The hold path and markStrictward share the read, so one refresh
// never decides on two different censuses. Callers hold c.mu.
func (c *Controller) strictCensus(ctx context.Context, key string, policy types.UID) (*ExecStrictCensus, error) {
	if read, ok := c.strictCensusReads[key]; ok {
		return read.census, read.err
	}
	read := strictCensusRead{policy: policy}
	// A read past the reconcile's switch budget is unknown (never
	// eligible), retried next reconcile.
	if reader, ok := c.backend.(ExecStrictEligibilityReader); !ok {
		read.err = errors.New("the backend reads no class-change census")
	} else if readCtx, cancel, ok := c.switchBudget(ctx); !ok {
		read.err = errSwitchBudget
	} else {
		census, err := reader.ExecStrictEligibility(readCtx, c.bindings[key])
		cancel()
		if err != nil {
			read.err = err
		} else {
			read.census = &census
		}
	}
	if c.strictCensusReads == nil {
		c.strictCensusReads = map[string]strictCensusRead{}
	}
	c.strictCensusReads[key] = read
	return read.census, read.err
}

// refreshStrictEligibility builds ExecStrictEligible from this reconcile's
// census reads, for the bindings still live on their Audit route (a switch
// that committed is not listed), and reports the gauge. Callers hold c.mu.
func (c *Controller) refreshStrictEligibility() {
	c.strictEligible = map[string]strictEligibility{}
	ineligible, unknown := 0, 0
	for key, read := range c.strictCensusReads {
		if _, live := c.bindings[key]; !live {
			continue
		}
		old, ok := c.active[key]
		if exec := old.committedExec(); !ok || len(exec) != 1 || !ExecPlanAuditOnly(Plan{Policies: exec}) {
			continue
		}
		entry := strictEligibility{policy: read.policy, census: read.census}
		switch {
		case read.err != nil:
			entry.cause = read.err.Error()
			unknown++
		case read.census.unreadOnly():
			// No history read (unstamped): unknown, never ineligible.
			entry.census, entry.cause = nil, execHistoryUnreadCause
			unknown++
		case !read.census.Eligible():
			ineligible++
		}
		c.strictEligible[key] = entry
	}
	if gauge, ok := c.options.ExecModeSwitchMetrics.(ExecModeSwitchIneligibleGauge); ok {
		gauge.ReportSandboxPolicyExecModeSwitchIneligible(ineligible, unknown)
	}
}

// strictEligibleCondition is the ExecStrictEligible status, reason and
// message for policy uid, from the last reconcile's censuses.
// ok is false when no census was read for the policy this reconcile.
func (c *Controller) strictEligibleCondition(uid types.UID) (status, reason, message string, ok bool) {
	eligible, unknown := 0, 0
	var history ExecStrictCensus
	var ineligible int
	var causes []string
	for _, e := range c.strictEligible {
		if e.policy != uid {
			continue
		}
		switch {
		case e.census == nil:
			unknown++
			causes = append(causes, e.cause)
		case e.census.Eligible():
			eligible++
		default:
			ineligible++
			history = history.add(*e.census)
		}
	}
	sort.Strings(causes)
	total := eligible + ineligible + unknown
	switch {
	case ineligible > 0:
		message = fmt.Sprintf("%d of %d Audit exec binding(s) cannot switch to Strict without a restart: %s", ineligible, total, history)
		if unknown > 0 {
			message += fmt.Sprintf("; %d not read", unknown)
		}
		return "False", "AuditHistory", message, true
	case total == 0:
		return "", "", "", false
	case unknown > 0:
		return "Unknown", "CensusUnavailable", fmt.Sprintf("the census of %d of %d Audit exec binding(s) could not be read: %s", unknown, total, causes[0]), true
	}
	return "True", "NoAuditHistory", fmt.Sprintf("all %d Audit exec binding(s) can switch to Strict without a restart", total), true
}
