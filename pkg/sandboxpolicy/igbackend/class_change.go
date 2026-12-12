// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package igbackend

import (
	"errors"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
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
