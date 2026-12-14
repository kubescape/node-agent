// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

import (
	"context"
	"fmt"
	"sort"

	"k8s.io/apimachinery/pkg/types"
)

// ExecStrictEligible is the informational condition that tells, before an
// edit, whether a policy's running containers on this node could switch
// their exec from Audit to Strict without a restart (SUB-10616, DESIGN 6.3):
// True when IG's census of every Audit exec binding of the policy reads no
// Audit history, False when at least one has history (the message gives the
// counts), Unknown when a census could not be read or the node cannot
// switch. A policy with no Audit exec binding on this node has no such
// condition. Like ExecBindingHeld it never changes Ready.
const ExecStrictEligible = "ExecStrictEligible"

// ExecModeSwitchIneligibleGauge is an ExecModeSwitchMetrics that also
// reports the number of Audit exec bindings whose census read Audit history
// at the last reconcile (node_agent.sandbox_policy.exec_mode_switch.ineligible_bindings).
type ExecModeSwitchIneligibleGauge interface {
	ReportSandboxPolicyExecModeSwitchIneligible(bindings int)
}

// strictEligibility is one binding's census at the last reconcile.
type strictEligibility struct {
	policy types.UID
	census *ExecStrictCensus // nil: unknown
	cause  string            // why unknown
}

// refreshStrictEligibility reads IG's census of every binding whose
// committed exec route is one Audit policy, after the reconcile's
// publications. The map is rebuilt each time: a binding that ended, a census
// that failed, or a new agent process (empty) never keeps an old True.
// Callers hold c.mu.
func (c *Controller) refreshStrictEligibility(ctx context.Context) {
	c.strictEligible = map[string]strictEligibility{}
	supported := c.execStrictSwitchSupported()
	ineligible := 0
	for key, old := range c.active {
		if _, live := c.bindings[key]; !live {
			continue
		}
		exec := old.committedExec()
		if len(exec) != 1 || !ExecPlanAuditOnly(Plan{Policies: exec}) {
			continue
		}
		entry := strictEligibility{policy: exec[0].Identity.UID}
		if !supported {
			entry.cause = "this node's exec engine or exec restart fence cannot switch a running container"
		} else if census, err := c.strictCensus(ctx, key); err != nil {
			entry.cause = err.Error()
		} else {
			entry.census = census
			if !census.Eligible() {
				ineligible++
			}
		}
		c.strictEligible[key] = entry
	}
	if gauge, ok := c.options.ExecModeSwitchMetrics.(ExecModeSwitchIneligibleGauge); ok {
		gauge.ReportSandboxPolicyExecModeSwitchIneligible(ineligible)
	}
}

// strictEligibleCondition is the ExecStrictEligible status, reason and
// message for policy uid, from the last reconcile's censuses.
// ok is false when the policy has no Audit exec binding on this node.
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
