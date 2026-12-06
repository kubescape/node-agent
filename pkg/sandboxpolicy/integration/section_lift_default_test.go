//go:build linux

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
)

// S6 golden (owner D4/D5: the lift changes are gated with the start gate):
// with sandboxPolicyStartGateEnabled unset (the default) and no start gate
// record (a node that never ran the gate: the pin root is a temp dir), with
// the real sectionLiftGated (never replaced here), the three removal paths
// behave as before S6 and nothing lifts:
//   - the feature off removes every pinned set at start;
//   - a section that is not configured loses its sets at start, and its
//     status error is unchanged (no ErrPinnedSetsKept);
//   - an uninstall removes the sets at shutdown without any lift;
//   - the FenceRetirement consumer gets no AfterRetire.
func TestS6DefaultBuildBehavesAsMain(t *testing.T) {
	savedRoot := sectionLiftRoot
	pinRoot := filepath.Join(t.TempDir(), "kubescape-sandbox")
	sectionLiftRoot = func() string { return pinRoot }
	t.Cleanup(func() { sectionLiftRoot = savedRoot })
	if !startgate.Buildable() || startGateConfigured.Load() || sectionLiftGated() {
		t.Fatal("with the key unset, the lift rules are on")
	}
	removed := 0
	savedPins := removeRestartPins
	removeRestartPins = func() error { removed++; return nil }
	t.Cleanup(func() { removeRestartPins = savedPins })
	if err := RemoveRestartPinsFeatureOff(); err != nil || removed != 1 {
		t.Fatalf("feature off: %v, removed %d", err, removed)
	}

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "network/set1"), 0o700); err != nil {
		t.Fatal(err)
	}
	var sections []string
	savedSection := removeSectionPins
	removeSectionPins = func(_ string, s ...string) error { sections = append(sections, s...); return nil }
	t.Cleanup(func() { removeSectionPins = savedSection })
	kept := enableRestartSurvivalAt(root, map[string]restartSection{sandboxpolicy.SectionNetwork: {nil, false}}, func(err error) { t.Error(err) })
	if len(kept) != 0 || len(sections) != 1 || sections[0] != sandboxpolicy.SectionNetwork {
		t.Fatalf("unconfigured section: kept %v, removed %v", kept, sections)
	}
	if err := keptPins(sandboxpolicy.SectionNetwork, nil, true); err != nil {
		t.Fatalf("unconfigured status error: %v", err)
	}

	gateway := stubGatewayPins(t, "/bpf/kubescape-sandbox", nil)
	s := &Service{options: ServiceOptions{OnError: func(err error) { t.Errorf("reported %v", err) }}}
	s.uninstall = true
	s.removePinsOnUninstall()
	if removed != 2 || s.sectionsLifted.Load() || len(*gateway) != 0 {
		t.Fatalf("uninstall: removed %d, lifted %v", removed, s.sectionsLifted.Load())
	}
	if s.fenceAfterRetire() != nil {
		t.Fatal("the consumer lifts sections in the default build")
	}
}
