//go:build linux

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// S9 option C: the start gate record. Each test runs with the real
// sectionLiftGated and startGateRecorded, a temp pin root, and the key as
// set here.

// recordRig sets the pin root to a temp dir, the key to key, and records
// the whole-root and gateway removals.
type recordRig struct {
	root    string
	removed int
	gateway *[]string
}

func newRecordRig(t *testing.T, key bool) *recordRig {
	t.Helper()
	r := &recordRig{root: filepath.Join(t.TempDir(), "kubescape-sandbox")}
	if err := os.MkdirAll(filepath.Join(r.root, "network/set1"), 0o700); err != nil {
		t.Fatal(err)
	}
	r.gateway = stubGatewayPins(t, r.root, nil)
	saved := removeRestartPins
	removeRestartPins = func() error { r.removed++; return nil }
	t.Cleanup(func() { removeRestartPins = saved })
	setStartGateKey(t, key)
	return r
}

func setStartGateKey(t *testing.T, on bool) {
	t.Helper()
	saved := startGateConfigured.Load()
	startGateConfigured.Store(on)
	t.Cleanup(func() { startGateConfigured.Store(saved) })
}

func (r *recordRig) recorded(t *testing.T) bool {
	t.Helper()
	_, err := os.Lstat(filepath.Join(r.root, startGateRecordName))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

// unconfiguredKept runs the start-time pass over an unconfigured network
// section that has a pinned set, and reports whether the set was kept.
func unconfiguredKept(t *testing.T, root string) bool {
	t.Helper()
	var removed []string
	saved := removeSectionPins
	removeSectionPins = func(_ string, sections ...string) error { removed = append(removed, sections...); return nil }
	t.Cleanup(func() { removeSectionPins = saved })
	kept := enableRestartSurvivalAt(root, map[string]restartSection{sandboxpolicy.SectionNetwork: {}}, func(error) {})
	if kept[sandboxpolicy.SectionNetwork] == (len(removed) > 0) {
		t.Fatalf("kept %v, removed %v", kept, removed)
	}
	return kept[sandboxpolicy.SectionNetwork]
}

// A node that never ran the gate (no record, key off) is main's: nothing
// is kept, the feature off removes everything, no lift is attached.
func TestS9RecordNeverRan(t *testing.T) {
	r := newRecordRig(t, false)
	if startGateRecorded() || sectionLiftGated() {
		t.Fatal("the lift rules apply on a node that never ran the gate")
	}
	if err := RemoveRestartPinsFeatureOff(); err != nil || r.removed != 1 || len(*r.gateway) != 0 {
		t.Fatalf("feature off: %v, removed %d, gateway %v", err, r.removed, *r.gateway)
	}
	if unconfiguredKept(t, r.root) {
		t.Fatal("an unconfigured section kept its sets")
	}
	if (&Service{}).fenceAfterRetire() != nil {
		t.Fatal("the consumer lifts on a node that never ran the gate")
	}
}

// The gate ran (EnableNRIStartGate wrote the record), then a run with the
// key off: the rules still apply.
func TestS9RecordRanThenKeyOff(t *testing.T) {
	r := newRecordRig(t, true)
	if err := writeStartGateRecord(); err != nil || !r.recorded(t) {
		t.Fatalf("write: %v", err)
	}
	startGateConfigured.Store(false)
	if !sectionLiftGated() {
		t.Fatal("the key off dropped the lift rules of a node that ran the gate")
	}
	if !unconfiguredKept(t, r.root) {
		t.Fatal("an unconfigured section lost its sets")
	}
	if (&Service{}).fenceAfterRetire() == nil {
		t.Fatal("no lift is attached")
	}
}

// The gate ran, then the feature off (no service, no key): the start keeps
// the sections' sets and removes only the gateway redirect's pins.
func TestS9RecordRanThenFeatureOff(t *testing.T) {
	r := newRecordRig(t, false)
	if err := writeStartGateRecord(); err != nil {
		t.Fatal(err)
	}
	if err := RemoveRestartPinsFeatureOff(); !errors.Is(err, ErrRestartPinsKept) || r.removed != 0 || len(*r.gateway) != 1 {
		t.Fatalf("feature off: %v, removed %d, gateway %v", err, r.removed, *r.gateway)
	}
	if !r.recorded(t) {
		t.Fatal("the feature off removed the record")
	}
}

// Only the authorized lift removes the record, and only once nothing is
// left; then a key-off run is main's again.
func TestS9RecordAuthorizedLiftRemovesIt(t *testing.T) {
	r := newLiftRig(t, "privilege/privilege-1-1")
	setStartGateKey(t, false)
	if err := writeStartGateRecord(); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(r.root, startGateRecordName)
	// A partial lift keeps it.
	r.remove = func(string) error { return nil }
	if err := r.s.liftSections(t.Context()); err == nil || r.s.sectionsLifted.Load() {
		t.Fatalf("partial lift: %v", err)
	}
	if _, err := os.Lstat(record); err != nil {
		t.Fatalf("a partial lift removed the record: %v", err)
	}
	r.remove = r.removeSections
	if err := r.s.liftSections(t.Context()); err != nil || !r.s.sectionsLifted.Load() {
		t.Fatalf("lift: %v", err)
	}
	if _, err := os.Lstat(record); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the lift left the record: %v", err)
	}
	if sectionLiftGated() {
		t.Fatal("the lift rules apply after the lift with the key off")
	}
}

// A record that cannot be read counts as held (fail closed).
func TestS9RecordUnreadableFailsClosed(t *testing.T) {
	r := newRecordRig(t, false)
	// The pin root is a file: Lstat of the record gets ENOTDIR.
	file := filepath.Join(t.TempDir(), "kubescape-sandbox")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	stubGatewayPins(t, file, nil)
	if !startGateRecorded() || !sectionLiftGated() {
		t.Fatal("an unreadable record reads as absent")
	}
	if err := RemoveRestartPinsFeatureOff(); !errors.Is(err, ErrRestartPinsKept) || r.removed != 0 {
		t.Fatalf("feature off: %v, removed %d", err, r.removed)
	}
	// And a failed write enables nothing (EnableNRIStartGate refuses).
	if err := writeStartGateRecord(); !errors.Is(err, errStartGateRecord) {
		t.Fatalf("write = %v", err)
	}
}

// EnableNRIStartGate writes the record before anything of the gate exists:
// a write failure enables nothing; no pin root refuses too.
func TestS9RecordWrittenBeforeTheGate(t *testing.T) {
	s, backend := nriTestService(t)
	s.options.StartGate = true
	setStartGateKey(t, true)
	file := filepath.Join(t.TempDir(), "kubescape-sandbox")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{file, ""} {
		stubGatewayPins(t, root, nil)
		if err := s.EnableNRIStartGate(t.Context()); !errors.Is(err, errStartGateRecord) {
			t.Fatalf("root %q: EnableNRIStartGate = %v, want errStartGateRecord", root, err)
		}
		if s.gate.Load() != nil || s.nriPlugin.Load() != nil || s.nriGate != nil || s.gateEnabling.Load() || s.execStart != nil || backend.gate != nil {
			t.Fatalf("root %q: the gate was enabled without its record", root)
		}
	}
}
