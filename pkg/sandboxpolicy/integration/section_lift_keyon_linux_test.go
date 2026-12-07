//go:build linux

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"errors"
	"testing"
)

// S6: the lift rules follow sandboxPolicyStartGateEnabled (stored by
// NewService): on with the key set (the S9 VM runs exercise them
// unreplaced).
func TestS6GatedBuildHasTheLiftRules(t *testing.T) {
	requireStartGateBuildable(t)
	startGateConfigured.Store(true)
	t.Cleanup(func() { startGateConfigured.Store(false) })
	if !sectionLiftGated() {
		t.Fatal("with the key set, the lift rules are off")
	}
	s := &Service{}
	if s.fenceAfterRetire() == nil {
		t.Fatal("the consumer does not lift sections with the key set")
	}
	// A temp root and a recording gateway removal: the VM runs as root with
	// the host bpffs, and the real removal would unpin the host's gateway
	// redirect (CodeRabbit #1234 4816485355). sectionLiftGated stays real.
	gateway := stubGatewayPins(t, t.TempDir(), nil)
	if err := RemoveRestartPinsFeatureOff(); !errors.Is(err, ErrRestartPinsKept) || len(*gateway) != 1 {
		t.Fatalf("feature off: %v, gateway removals %v", err, *gateway)
	}
}
