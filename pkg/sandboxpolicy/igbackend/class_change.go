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
// IG reports a history it cannot read as the error
// fullruntime.ErrSharedClassChangeUnstamped, never as a census with Stamped
// false; that field is still checked, so a census is never eligible on it.
func strictCensus(c fullruntime.SharedClassChangeCensus) sandboxpolicy.ExecStrictCensus {
	return sandboxpolicy.ExecStrictCensus{
		Tainted:   c.Tainted + c.Quarantined + c.Unreadable,
		Untracked: c.Untracked,
		// An unstamped census read no history of this route: its sticky
		// bit is not this route's (Unstamped says it was not read).
		Sticky:    c.Stamped && c.Sticky != 0,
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
//
// IG's census runs outside i.mu (the session serializes it itself): the
// route is snapshot first and checked again after the read, so a read that
// raced a publication is unknown (an error), never a census of another
// route. A census with sticky history is kept (stickyCensus) and not read
// again; later reads report it without live counts (CountsUnread).
func (i *sharedInstance) strictEligibility(ctx context.Context) (sandboxpolicy.ExecStrictCensus, error) {
	route := func() (uint64, error) {
		switch {
		case i.removed || i.terminal != nil || i.generation == 0 || i.pending != 0:
			return 0, errors.New("no committed exec route to census")
		case !sandboxpolicy.ExecPlanAuditOnly(i.plan):
			return 0, errors.New("the exec route is not Audit")
		}
		return i.generation, nil
	}
	i.mu.Lock()
	generation, err := route()
	sticky := i.stickyCensus
	session, ok := i.session.(sharedEligibilitySession)
	i.mu.Unlock()
	switch {
	case err != nil:
		return sandboxpolicy.ExecStrictCensus{}, err
	case sticky != nil:
		return *sticky, nil
	case !ok:
		return sandboxpolicy.ExecStrictCensus{}, errors.New("the exec session reads no class-change census")
	}
	report, err := session.ClassChangeEligibility(ctx)
	if err != nil {
		return sandboxpolicy.ExecStrictCensus{}, err
	}
	census := strictCensus(report.Census)
	stamped := !census.Unstamped
	if report.Eligible != census.Eligible() {
		// IG's verdict and its counts disagree: never eligible on a doubt.
		census.Unstamped, stamped = true, false
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if now, err := route(); err != nil || now != generation {
		return sandboxpolicy.ExecStrictCensus{}, errors.Join(err, errors.New("the exec route changed during its class-change census"))
	}
	if census.Sticky && stamped {
		// Kept without its live counts, which change: only the lasting
		// history is claimed on the next reads. Only from a stamped read
		// that IG's verdict agreed with: an unstamped one (a history IG
		// could not read, or a verdict its counts contradict) is unknown
		// for this read only, never the container's lasting history.
		i.stickyCensus = &sandboxpolicy.ExecStrictCensus{Sticky: true, CountsUnread: true}
	}
	return census, nil
}

// withdrawn is IG's terminal refusal of this binding: latched by a
// publication, or read from the session (its class-change read refuses a
// withdrawn binding before any kernel read); nil when neither says so.
func (i *sharedInstance) withdrawn(ctx context.Context) error {
	i.mu.Lock()
	terminal := i.terminal
	session, ok := i.session.(sharedEligibilitySession)
	i.mu.Unlock()
	if terminal != nil || !ok {
		return terminal
	}
	if _, err := session.ClassChangeEligibility(ctx); errors.Is(err, fullruntime.ErrSharedBindingWithdrawn) {
		return err
	}
	return nil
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
	instance, ok := r.instance.(*sharedInstance)
	usable := ok && !r.retiring && !r.protocolFault && r.pending == 0
	// The census runs outside the record lock: the instance checks its
	// route again after the read.
	b.unlockRecord(key(binding), r)
	if !usable {
		return sandboxpolicy.ExecStrictCensus{}, errors.New("binding has no committed shared exec route")
	}
	return instance.strictEligibility(ctx)
}

var _ sharedEligibilitySession = (*fullruntime.BindingSession)(nil)
