// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package igbackend

import (
	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
)

// sharedClassChange is the IG surface of a live exec class change
// (Strict to Audit, SUB-10615; DESIGN 3.3). The pinned IG has none of it:
// no capability annotation, no SharedBindingPolicy.AllowClassChange, no
// ErrSharedRevisionDraining. pinnedClassChange stands in for it until the
// IG bump, which replaces it with the real calls and nothing else.
type sharedClassChange interface {
	// Supported: the product object advertises the class-change capability
	// (image annotation enforce-exec-shared-class-change).
	Supported() bool
	// Allow asks IG to accept a class change in this publication
	// (SharedBindingPolicy.AllowClassChange).
	Allow(*fullruntime.SharedBindingPolicy)
	// Draining reports IG's refusal of a class change because execs of the
	// old revision did not drain in time (ErrSharedRevisionDraining):
	// nothing was published.
	Draining(error) bool
}

// pinnedClassChange is the pinned IG's answer: no capability, so no
// publication ever asks for a class change.
type pinnedClassChange struct{}

func (pinnedClassChange) Supported() bool                        { return false }
func (pinnedClassChange) Allow(*fullruntime.SharedBindingPolicy) {}
func (pinnedClassChange) Draining(error) bool                    { return false }

// ExecModeSwitchSupported reports whether this engine can switch a live
// exec route from Strict to Audit (sandboxpolicy.ExecModeSwitcher). A
// qualification engine never publishes a protected route, so it never
// switches one.
func (e *SharedEngine) ExecModeSwitchSupported() bool {
	return e.mode != sharedQualification && e.unavailable == nil && e.classChange != nil && e.classChange.Supported()
}
