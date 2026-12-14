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

// execStrictCensusBudget bounds all census reads of one reconcile (they run
// under c.mu): one IG operation timeout (igbackend.FullOperationTimeout).
const execStrictCensusBudget = 5 * time.Second

// errStrictCensusBudget: the reconcile's census budget was spent on earlier
// reads; this binding's census is unknown until the next reconcile.
var errStrictCensusBudget = errors.New("class-change census not read: this refresh's census time budget is spent, read at the next refresh")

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
	c.strictCensusReads, c.strictEligible, c.strictCensusDeadline = nil, nil, time.Time{}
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
	// The reads run under c.mu: one budget bounds them all per reconcile;
	// a read past it is unknown (never eligible), retried next reconcile.
	if c.strictCensusDeadline.IsZero() {
		budget := c.strictCensusBudget
		if budget <= 0 {
			budget = execStrictCensusBudget
		}
		c.strictCensusDeadline = time.Now().Add(budget)
	}
	if reader, ok := c.backend.(ExecStrictEligibilityReader); !ok {
		read.err = errors.New("the backend reads no class-change census")
	} else if !time.Now().Before(c.strictCensusDeadline) {
		read.err = errStrictCensusBudget
	} else {
		readCtx, cancel := context.WithDeadline(ctx, c.strictCensusDeadline)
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
