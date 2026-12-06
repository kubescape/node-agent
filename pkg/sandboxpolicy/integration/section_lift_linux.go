//go:build linux

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/ebpf/gadgets/common/enforcement"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/httpgateway"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
)

// sectionLiftGated reports whether the start gate's lift rules apply (owner
// D4/D5: they are gated with the start gate). While it is false (every
// release build until S9), the three removal paths behave as before: the
// feature off and an unconfigured section remove the pinned sets at start,
// and an uninstall removes them at shutdown. While it is true, only an
// authorized fence retirement (liftSections, run by the FenceRetirement
// consumer) removes the sections' sets; every other path keeps them until
// the node reboots. The gateway redirect's pins are not a section (the
// start gate never covers http) and keep their removal rules. A variable
// only for tests.
var sectionLiftGated = startgate.Buildable

// liftedSections are the sections whose pinned sets the lift removes (and
// the gated paths keep).
var liftedSections = []string{sandboxpolicy.SectionPrivilege, sandboxpolicy.SectionNetwork, sandboxpolicy.SectionFile}

// removeGatewayPins removes the gateway redirect's pins under root
// (replaced in tests).
var removeGatewayPins = func(root string) error {
	return httpgateway.Remove(filepath.Join(root, gatewayPinDir))
}

// errSectionLiftNoRoot: the agent sees no host bpffs, so it cannot remove
// or verify the pinned sets (fail closed: the lift fails and is retried).
var errSectionLiftNoRoot = errors.New("section lift: no host bpffs: the pinned sets cannot be removed or verified")

// sectionLiftRoot and sectionPinsLeft are the pin root and the check of what
// remains (replaced in tests).
var (
	sectionLiftRoot = RestartPinRoot
	sectionPinsLeft = func(root string) ([]string, error) {
		return igbackend.RestartPinsLeft(root, enforcement.PinRoot)
	}
)

// pinStopper is a section backend with a stop-pinning latch
// (igbackend nodeOwner.StopPinning).
type pinStopper interface{ StopPinning() }

// Every section backend that pins has the latch.
var (
	_ pinStopper = (*igbackend.PrivilegeBackend)(nil)
	_ pinStopper = (*igbackend.NetworkBackend)(nil)
	_ pinStopper = (*igbackend.FileBackend)(nil)
)

// liftSections is the authorized lift of the privilege, network and file
// sections' pinned sets (owner OD-1(a)): the FenceRetirement consumer runs
// it (Config.AfterRetire) after the fence is retired, or found absent, and
// before this node's Retired or NoGraph entry.
//
//  1. It sets the stop-pinning latch of every section backend, each under
//     its own lock and with no other lock held, so nothing is pinned after.
//  2. It removes the sections' pinned sets and state map pins
//     (RemoveRestartPins of liftedSections). The gateway redirect's pins
//     stay until shutdown (removePinsOnUninstall).
//  3. It verifies that none is left. Only then it sets sectionsLifted, which
//     lets the uninstall path remove at shutdown and makes Registration
//     refuse.
//
// It is idempotent: a retry repeats every step. A partial lift returns an
// error naming what is left (the consumer writes Failed and retries; the
// fence stays retired, and the hook times out if it never succeeds).
func (s *Service) liftSections(context.Context) error {
	s.mu.RLock()
	owners := make([]sectionOwner, 0, len(s.sectionOwners))
	for _, o := range s.sectionOwners {
		owners = append(owners, o)
	}
	s.mu.RUnlock()
	for _, o := range owners {
		if p, ok := o.(pinStopper); ok {
			p.StopPinning()
		}
	}
	root := sectionLiftRoot()
	if root == "" {
		return errSectionLiftNoRoot
	}
	removeErr := removeSectionPins(root, liftedSections...)
	left, err := sectionPinsLeft(root)
	if err != nil {
		return errors.Join(removeErr, fmt.Errorf("section lift: cannot verify the pinned sets are gone: %w", err))
	}
	if len(left) > 0 {
		return errors.Join(removeErr, fmt.Errorf("section lift partial: %d pinned entries left: %s", len(left), strings.Join(left, ", ")))
	}
	if !s.sectionsLifted.Swap(true) {
		logger.L().Info("sandbox sections lifted by an authorized fence retirement: no pinned set is left", helpers.String("root", root))
	}
	if removeErr != nil {
		// Nothing is left: a removal error (an entry another path removed
		// meanwhile) does not fail the lift.
		logger.L().Warning("sandbox section lift: a removal failed, but no pinned set is left", helpers.Error(removeErr))
	}
	return nil
}
