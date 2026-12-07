//go:build linux

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/ebpf/gadgets/common/enforcement"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/httpgateway"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
)

// sectionLiftGated reports whether the start gate's lift rules apply (owner
// D4/D5: they are gated with the start gate): the gate is built and
// sandboxPolicyStartGateEnabled is set (startGateConfigured), or this node
// holds the start gate record (startGateRecorded: a run with the gate on
// since the last boot, not lifted since). While it is false (a node that
// never ran the gate, the default), the three removal paths behave as before: the
// feature off and an unconfigured section remove the pinned sets at start,
// and an uninstall removes them at shutdown. While it is true, only an
// authorized fence retirement (liftSections, run by the FenceRetirement
// consumer) removes the sections' sets; every other path keeps them until
// the node reboots. The gateway redirect's pins are not a section (the
// start gate never covers http) and keep their removal rules. A variable
// only for tests.
var sectionLiftGated = func() bool {
	return startgate.Buildable() && startGateConfigured.Load() || startGateRecorded()
}

// startGateConfigured is sandboxPolicyStartGateEnabled
// (ServiceOptions.StartGate), stored by NewService before the start-time
// pin removal. With the feature off it stays false: the key requires
// sandboxPolicyEnabled.
var startGateConfigured atomic.Bool

// startGateRecordName is the start gate record: a directory under the
// restart pin root (<host bpffs>/kubescape-sandbox/start-gate-ran). It is on
// the host's bpffs, like the pinned sets, so it outlives node-agent (a
// restart, a crash, an uninstall) and goes with them on a reboot. A bpffs
// holds only directories and pinned objects, hence a directory. It is not a
// section: RestartPinsLeft does not list it, and only liftSections (an
// authorized fence retirement) removes it; the whole-root removal
// (RemoveRestartPins with no section) runs only while sectionLiftGated is
// false, that is when no record is seen.
const startGateRecordName = "start-gate-ran"

// errStartGateRecord: the start gate record could not be written; the gate
// is not enabled.
var errStartGateRecord = errors.New("start gate: cannot write the node's start gate record")

// startGateRecorded reports whether the node holds the start gate record. A
// read fault other than "does not exist" counts as held (fail closed: the
// lift rules apply). With no host bpffs (no pin root) nothing can be pinned
// or removed, so there is no record to see: false, as on a node that never
// ran the gate. The read fault is logged as a warning once per process,
// then at debug level (it is checked several times per start).
func startGateRecorded() bool {
	root := sectionLiftRoot()
	if root == "" {
		return false
	}
	_, err := os.Lstat(filepath.Join(root, startGateRecordName))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		logStartGateRecordFault(startGateRecordWarned.CompareAndSwap(false, true), err)
	}
	return !errors.Is(err, fs.ErrNotExist)
}

// startGateRecordWarned: startGateRecorded logged its read-fault warning.
var startGateRecordWarned atomic.Bool

// logStartGateRecordFault logs a start gate record read fault, as a warning
// or at debug level (replaced in tests).
var logStartGateRecordFault = func(warning bool, err error) {
	const msg = "sandbox start gate record unreadable: the lift rules apply"
	if warning {
		logger.L().Warning(msg, helpers.Error(err))
		return
	}
	logger.L().Debug(msg, helpers.Error(err))
}

// writeStartGateRecord writes the start gate record (EnableNRIStartGate,
// before anything of the gate exists). Without a pin root it fails: the
// gate needs restart survival anyway, and a gate whose marks could outlive
// node-agent without the record would let a later run drop them.
func writeStartGateRecord() error {
	root := sectionLiftRoot()
	if root == "" {
		return fmt.Errorf("%w: no host bpffs", errStartGateRecord)
	}
	if err := os.MkdirAll(filepath.Join(root, startGateRecordName), 0o700); err != nil {
		return fmt.Errorf("%w: %w", errStartGateRecord, err)
	}
	return nil
}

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
//     Only the owners in s.sectionOwners when it runs are latched; all are
//     created in NewService today. A backend created lazily later must
//     check sectionsLifted at its pin sites, or be latched at creation
//     (FU-S6-1).
//  2. It removes the sections' pinned sets and state map pins
//     (RemoveRestartPins of liftedSections). The gateway redirect's pins
//     stay until shutdown (removePinsOnUninstall).
//  3. It verifies that none is left. Only then it removes the start gate
//     record (startGateRecordName) and sets sectionsLifted, which lets the
//     uninstall path remove at shutdown and makes Registration refuse.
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
	// Nothing is left that a Strict mark could be in: the start gate record
	// goes, so a later run with the key off is main's again. A failure fails
	// the lift (retried); the record stays, which keeps the rules on.
	if err := os.RemoveAll(filepath.Join(root, startGateRecordName)); err != nil {
		return errors.Join(removeErr, fmt.Errorf("section lift: removing the start gate record: %w", err))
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
