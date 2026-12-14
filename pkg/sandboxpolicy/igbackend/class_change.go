// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package igbackend

import (
	"context"
	"errors"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// sharedClassChange is the IG surface of a live exec class change
// (Strict to Audit, SUB-10615; DESIGN 3.3). Tests replace it with a fake.
type sharedClassChange interface {
	// Supported: the product object advertises the class-change capability
	// (image annotation enforce-exec-shared-class-change).
	Supported() bool
	// Allow asks IG to accept a class change in this publication
	// (SharedBindingPolicy.AllowClassChange).
	Allow(*fullruntime.SharedBindingPolicy)
	// Draining reports IG's refusal of a class change because the route
	// did not drain in time (ErrSharedRevisionDraining: execs or forks of
	// the route still in flight, or a retiring record still held): nothing
	// was published. Other retryable refusals (ErrSharedRetryableRefusal
	// alone, for example no free policy object) are not a drain.
	Draining(error) bool
}

// nodeClassChange asks the engine's started node, and before the node
// starts the image's advertised capability (SharedEngine.imageClassChange):
// an agent restart must tell an interrupted switch (ExecModeSwitchInterrupted)
// even when the fence refuses every publication that would start the node.
type nodeClassChange struct{ engine *SharedEngine }

// classChangeNode is the node's capability (realSharedNode). A node without
// it (test fakes) never switches.
type classChangeNode interface{ SupportsClassChange() bool }

func (c nodeClassChange) Supported() bool {
	c.engine.nodeMu.Lock()
	node := c.engine.node
	c.engine.nodeMu.Unlock()
	if node == nil {
		return c.engine.imageClassChange
	}
	n, ok := node.(classChangeNode)
	return ok && n.SupportsClassChange()
}

func (nodeClassChange) Allow(p *fullruntime.SharedBindingPolicy) { p.AllowClassChange = true }

func (nodeClassChange) Draining(err error) bool {
	return errors.Is(err, fullruntime.ErrSharedRevisionDraining)
}

// ExecModeSwitchSupported reports whether this engine can switch a live
// exec route from Strict to Audit (sandboxpolicy.ExecModeSwitcher). A
// qualification engine never publishes a protected route, so it never
// switches one.
func (e *SharedEngine) ExecModeSwitchSupported() bool {
	return e.mode != sharedQualification && e.unavailable == nil && e.classChange != nil && e.classChange.Supported()
}

// strictCensus is IG's census in the controller's terms.
func strictCensus(c fullruntime.SharedClassChangeCensus) sandboxpolicy.ExecStrictCensus {
	return sandboxpolicy.ExecStrictCensus{
		Tainted:   c.Tainted + c.Quarantined + c.Unreadable,
		Untracked: c.Untracked,
		Sticky:    c.Sticky != 0,
		Unstamped: !c.Stamped,
	}
}

// sharedEligibilitySession is a session that reads IG's advisory
// class-change census (fullruntime.BindingSession).
type sharedEligibilitySession interface {
	ClassChangeEligibility(context.Context) (fullruntime.SharedClassChangeEligibility, error)
}

// strictEligibility is IG's advisory census of this binding's live Audit
// route (DESIGN 3.4). Unknown (an error) unless the route is committed,
// Audit, not latched and not pending.
func (i *sharedInstance) strictEligibility(ctx context.Context) (sandboxpolicy.ExecStrictCensus, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	switch {
	case i.removed || i.terminal != nil || i.generation == 0 || i.pending != 0:
		return sandboxpolicy.ExecStrictCensus{}, errors.New("no committed exec route to census")
	case !sandboxpolicy.ExecPlanAuditOnly(i.plan):
		return sandboxpolicy.ExecStrictCensus{}, errors.New("the exec route is not Audit")
	}
	session, ok := i.session.(sharedEligibilitySession)
	if !ok {
		return sandboxpolicy.ExecStrictCensus{}, errors.New("the exec session reads no class-change census")
	}
	report, err := session.ClassChangeEligibility(ctx)
	if err != nil {
		return sandboxpolicy.ExecStrictCensus{}, err
	}
	census := strictCensus(report.Census)
	if report.Eligible != census.Eligible() {
		// IG's verdict and its counts disagree: never eligible on a doubt.
		census.Unstamped = true
	}
	return census, nil
}

// ExecStrictEligibility is IG's advisory census of the binding's live Audit
// exec route (sandboxpolicy.ExecStrictEligibilityReader).
func (b *FullBackend) ExecStrictEligibility(ctx context.Context, binding sandboxpolicy.Binding) (sandboxpolicy.ExecStrictCensus, error) {
	ctx, cancel := context.WithTimeout(ctx, b.operationTimeout)
	defer cancel()
	r, _, err := b.lockRecord(ctx, binding, false)
	if err != nil {
		return sandboxpolicy.ExecStrictCensus{}, err
	}
	if r == nil {
		return sandboxpolicy.ExecStrictCensus{}, errors.New("binding has no exec route")
	}
	defer b.unlockRecord(key(binding), r)
	instance, ok := r.instance.(*sharedInstance)
	if !ok || r.retiring || r.protocolFault || r.pending != 0 {
		return sandboxpolicy.ExecStrictCensus{}, errors.New("binding has no committed shared exec route")
	}
	return instance.strictEligibility(ctx)
}

var _ sharedEligibilitySession = (*fullruntime.BindingSession)(nil)
