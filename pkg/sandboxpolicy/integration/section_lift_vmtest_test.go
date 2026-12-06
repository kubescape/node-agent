//go:build linux && startgate_vmtest

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"errors"
	"testing"
)

// S6: the lift rules follow the start gate's build constant: on in the
// startgate_vmtest build (the S9 VM runs exercise them unreplaced).
func TestS6GatedBuildHasTheLiftRules(t *testing.T) {
	if !sectionLiftGated() {
		t.Fatal("the start gate build has the lift rules off")
	}
	s := &Service{}
	if s.fenceAfterRetire() == nil {
		t.Fatal("the consumer does not lift sections in the start gate build")
	}
	if err := RemoveRestartPinsFeatureOff(); !errors.Is(err, ErrRestartPinsKept) {
		t.Fatalf("feature off: %v", err)
	}
}
