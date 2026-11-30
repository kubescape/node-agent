//go:build linux && fence_designated_agent && fence_retirement_helper && go1.27 && fence_retire_vm_test

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"errors"
	"os"
	"testing"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
)

// TestDesignatedOwnerRetireOnEnrolledGraph is the M18 VM hook: it runs the
// real IG owner-retire entry, through the real manager lock, against the
// node's real enrolled graph, and RETIRES it (irreversible until reboot or
// break-glass). It is compiled only with the extra fence_retire_vm_test tag
// (never part of the three workstation tag sets) and refuses to run unless
// NODE_AGENT_FENCE_RETIRE_VM_TEST=1. Run it only in the qualification VM, as
// root, after an enrolled graph was provisioned.
func TestDesignatedOwnerRetireOnEnrolledGraph(t *testing.T) {
	if os.Getenv("NODE_AGENT_FENCE_RETIRE_VM_TEST") != "1" {
		t.Fatal("NODE_AGENT_FENCE_RETIRE_VM_TEST=1 is required: this test retires the enrolled graph")
	}
	if enrolledGraphAbsent() {
		t.Fatalf("no enrolled graph at %s", enrolledFenceRoot)
	}
	ctx := t.Context()
	m := newExecFenceManager(ctx, "", "/proc", "/sys/fs/cgroup", openExecFence)
	refused := errors.New("refused by the test")
	// A refusing recheck: no write.
	if _, err := m.RetireByOwner(ctx, ownerRetire, func(context.Context) error { return refused }); !errors.Is(err, refused) || m.Retired() {
		t.Fatalf("refusing recheck: %v retired=%v", err, m.Retired())
	}
	rechecked := 0
	receipt, err := m.RetireByOwner(ctx, ownerRetire, func(context.Context) error { rechecked++; return nil })
	if err != nil || rechecked != 1 || receipt.Birth == ([32]byte{}) || receipt.BootID == "" || !m.Retired() {
		t.Fatalf("retire: %+v %v rechecked=%d retired=%v", receipt, err, rechecked, m.Retired())
	}
	// Idempotent with readback.
	again, err := m.RetireByOwner(ctx, ownerRetire, func(context.Context) error { return nil })
	if err != nil || again.Birth != receipt.Birth {
		t.Fatalf("second retire: %+v %v", again, err)
	}
	_ = m.Close()
	// A restarted agent cannot adopt the retired graph.
	restarted := newExecFenceManager(ctx, "", "/proc", "/sys/fs/cgroup", openExecFence)
	if !errors.Is(restarted.Refusal(), rf.ErrRetired) || !restarted.Retired() {
		t.Fatalf("restart refusal: %v", restarted.Refusal())
	}
}
