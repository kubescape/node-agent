// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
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

// execSwitchBudget bounds one round of IG census reads, outside c.mu
// (readWantedCensuses): one IG operation timeout
// (igbackend.FullOperationTimeout), shared by all.
const execSwitchBudget = 5 * time.Second

// execRollbackLockCap bounds the rollback time of one reconcile under c.mu
// (rollbackStrengthen), well below the start gate's work deadline (the NRI
// request timeout, 2 s by default, minus a 250 ms reply margin) that
// BindStarting waits for c.mu within.
const execRollbackLockCap = 500 * time.Millisecond

// errSwitchBudget: the switch budget was spent: the census is unknown
// (unless readWantedCensuses keeps the last read), or the rollback stays
// pending, until the next reconcile.
var errSwitchBudget = errors.New("not tried: this refresh's time budget for live exec mode switch operations is spent, retried at the next refresh")

// errCensusNotRead: no census of the binding was read outside the
// controller lock yet (a binding that just moved toward Strict): unknown
// for this pass; Refresh reads it and reconciles again.
var errCensusNotRead = errors.New("not read yet: the class-change census is read outside the controller lock, retried at once")

// censusWant identifies the census a reconcile asked for: the binding's
// identity, the incarnation of its committed exec route
// (installed.execRoute: another section's commit does not change it) and
// the policy it moves to. A read is used only while all three are unchanged.
type censusWant struct {
	runtime, containerID string
	cgroupID, mountNS    uint64
	pid                  uint32
	podUID               types.UID
	execRoute            uint64
	policy               types.UID
}

// censusCacheEntry is one census read outside c.mu.
type censusCacheEntry struct {
	want   censusWant
	census *ExecStrictCensus
	err    error
	// commit: the census IG refused the switch with at its commit
	// (recordCommitCensus), at this censusSeq; 0: an advisory read.
	commit uint64
}

// censusWantOf is the census want of key's binding for policy. Callers
// hold c.mu.
func (c *Controller) censusWantOf(key string, policy types.UID) censusWant {
	b := c.bindings[key]
	return censusWant{runtime: b.Runtime, containerID: b.ContainerID, cgroupID: b.CgroupID, mountNS: b.MountNamespace, pid: b.PID, podUID: b.PodUID, execRoute: c.active[key].execRoute, policy: policy}
}

// readWantedCensuses reads, outside c.mu, the censuses the reconciles
// since the last round asked for (onlyMissed: only those they had no
// usable read for, so a census is read once per binding per refresh),
// within one execSwitchBudget, and keeps each read only if its binding is
// unchanged after it (identity, exec route): otherwise it is not used
// (unknown for the next pass). A binding the round skipped or cut short
// keeps its last read while that one is not eligible (history, or not
// read), so waiting for its turn changes no status; an eligible one is
// never kept: unknown. The round reads first the binding whose
// last full turn is the oldest (censusTurn), so the first one a round
// skipped or cut short starts the next round, whichever pass of a Refresh
// that is: a hung read never keeps the others from being read. It reports
// whether anything was read. Callers do not hold c.mu.
func (c *Controller) readWantedCensuses(ctx context.Context, onlyMissed bool) bool {
	c.mu.Lock()
	wants := c.censusWanted
	if onlyMissed {
		wants = map[string]censusWant{}
		for key := range c.censusMissed {
			if want, ok := c.censusWanted[key]; ok {
				wants[key] = want
			}
		}
	}
	bindings := make(map[string]Binding, len(wants))
	for key := range wants {
		bindings[key] = c.bindings[key]
	}
	c.censusWanted, c.censusMissed = nil, nil
	for key := range c.censusCache {
		if _, live := c.bindings[key]; !live {
			delete(c.censusCache, key)
		}
	}
	for key := range c.censusTurn {
		if _, live := c.bindings[key]; !live {
			delete(c.censusTurn, key)
		}
	}
	if c.censusTurn == nil {
		c.censusTurn = map[string]uint64{}
	}
	for key := range wants {
		if _, seen := c.censusTurn[key]; !seen {
			c.censusTurn[key] = c.censusSeq // after the keys already waiting
		}
	}
	keys := slices.SortedFunc(maps.Keys(wants), func(a, b string) int {
		return cmp.Or(cmp.Compare(c.censusTurn[a], c.censusTurn[b]), cmp.Compare(a, b))
	})
	started := c.censusSeq
	reader, ok := c.backend.(ExecStrictEligibilityReader)
	budget := c.strictCensusBudget
	c.mu.Unlock()
	if len(wants) == 0 || !ok {
		return false
	}
	if budget <= 0 {
		budget = execSwitchBudget
	}
	readCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	read := make(map[string]censusCacheEntry, len(keys))
	full := make(map[string]bool, len(keys))
	for i, key := range keys {
		entry := censusCacheEntry{want: wants[key]}
		if readCtx.Err() != nil {
			entry.err = errSwitchBudget // skipped
		} else if census, err := reader.ExecStrictEligibility(readCtx, bindings[key]); err != nil {
			entry.err = err
		} else {
			entry.census = &census
		}
		// The first one had the whole budget; a later one the budget ended
		// on did not (cut short).
		full[key] = i == 0 || entry.err == nil || readCtx.Err() == nil
		if !full[key] {
			entry.err = errSwitchBudget
		}
		read[key] = entry
	}
	spent := readCtx.Err() != nil
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.censusCache == nil {
		c.censusCache = map[string]censusCacheEntry{}
	}
	for _, key := range keys {
		if _, live := c.bindings[key]; !live {
			continue
		}
		entry := read[key]
		used := c.censusWantOf(key, entry.want.policy) == entry.want
		// A read dropped because its binding changed uses up no turn,
		// unless the budget is spent: then it must not lead again and
		// starve the others.
		if full[key] && (used || spent) {
			c.censusSeq++
			c.censusTurn[key] = c.censusSeq
		}
		last, cached := c.censusCache[key]
		switch {
		case !used:
		case last.commit > started:
			// A reconcile during this round got IG's newer commit census.
		case !full[key] && cached && last.want == entry.want && (last.err != nil || !last.census.Eligible()):
			// Only waiting for its turn: what the last read said stands.
		default:
			c.censusCache[key] = entry
		}
	}
	return true
}

// recordCommitCensus records the census IG refused key's switch with at
// its commit, newer than the read before the publication: for this
// reconcile, and in place of the cached read, so no later reconcile finds
// the older clean read again (it would report the binding eligible and try
// the switch again) before the next round reads IG. A cached read of
// another binding, exec route or policy is dropped. Callers hold c.mu.
func (c *Controller) recordCommitCensus(key string, census *ExecStrictCensus) {
	read, ok := c.strictCensusReads[key]
	if !ok {
		delete(c.censusCache, key)
		return
	}
	read.census, read.err = census, nil
	c.strictCensusReads[key] = read
	entry, cached := c.censusCache[key]
	if !cached {
		return
	}
	if entry.want != c.censusWantOf(key, read.policy) {
		delete(c.censusCache, key)
		return
	}
	c.censusSeq++
	entry.census, entry.err, entry.commit = census, nil, c.censusSeq
	c.censusCache[key] = entry
}

// reportCensusRefusal counts a switch to Strict refused for its census
// (strictCensus): failed when no history was read, tainted otherwise, and
// nothing while the read is still to come in this Refresh
// (errCensusNotRead). Callers hold c.mu.
func (c *Controller) reportCensusRefusal(key string, census *ExecStrictCensus, err error) {
	switch {
	case errors.Is(err, errCensusNotRead):
	case censusUnread(census, err):
		c.reportSwitch(key, execSwitchAuditToStrict, "failed")
	default:
		c.reportSwitch(key, execSwitchAuditToStrict, "tainted")
	}
}

// errSwitchOutcomeUnknown: no census is read for a binding whose switch to
// Strict has an unknown outcome.
var errSwitchOutcomeUnknown = errors.New("the outcome of the last switch is unknown")

// strictCensusRead is one census read of this reconcile (strictCensus).
type strictCensusRead struct {
	policy types.UID
	census *ExecStrictCensus
	err    error
}

// gaugeReset says what resetStrictEligibility does with the gauge.
type gaugeReset int

const (
	// gaugeKeep: the start of a reconcile; the gauge keeps its last counts
	// until refreshStrictEligibility writes the new ones (a scrape in
	// between never reads a false 0).
	gaugeKeep gaugeReset = iota
	// gaugeUnknown: a configuration or binding discovery failure; no census
	// is read, so every binding the last refresh counted that is still live
	// is unknown (never 0: their history is not known to be gone).
	gaugeUnknown
	// gaugeStop: the agent stopping; nothing is written (an OTel gauge has
	// no delete, and the series ends with the process's exporter).
	gaugeStop
)

// resetStrictEligibility forgets the censuses: at the start of each
// reconcile, and before every status written without one (a configuration
// or binding failure, stopping, a rewrite), so ExecStrictEligible is never
// carried over from an earlier census; gauge says what the gauge reports.
// Callers hold c.mu.
func (c *Controller) resetStrictEligibility(gauge gaugeReset) {
	unknown := 0
	for key := range c.strictCounted {
		if _, live := c.bindings[key]; live {
			unknown++
		}
	}
	c.strictCensusReads, c.strictEligible, c.rollbackSpent, c.rollbackRetried = nil, nil, 0, nil
	if gauge != gaugeUnknown {
		return
	}
	if g, ok := c.options.ExecModeSwitchMetrics.(ExecModeSwitchIneligibleGauge); ok {
		g.ReportSandboxPolicyExecModeSwitchIneligible(0, unknown)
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
	// Never an IG call under c.mu: the read outside it (readWantedCensuses)
	// for this exact binding, exec route and policy, else unknown for this
	// pass. Every use asks for the next round's read.
	want := c.censusWantOf(key, policy)
	if _, ok := c.backend.(ExecStrictEligibilityReader); !ok {
		read.err = errors.New("the backend reads no class-change census")
	} else {
		if c.censusWanted == nil {
			c.censusWanted = map[string]censusWant{}
		}
		c.censusWanted[key] = want
		if entry, ok := c.censusCache[key]; ok && entry.want == want {
			read.census, read.err = entry.census, entry.err
		} else {
			read.err = errCensusNotRead
			if c.censusMissed == nil {
				c.censusMissed = map[string]bool{}
			}
			c.censusMissed[key] = true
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
	defer func() {
		// The bindings the gauge counted, for a failure path's unknown.
		c.strictCounted = map[string]bool{}
		for key := range c.strictEligible {
			c.strictCounted[key] = true
		}
	}()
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
		case c.execSwitches[key].unknown:
			// The switch ran after the read: IG may run Strict already.
			entry.census, entry.cause = nil, errSwitchOutcomeUnknown.Error()
			unknown++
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
