// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"errors"
	"testing"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/retirement"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// latchFenceFake is an adopted fence whose reads return snapshot or fail.
type latchFenceFake struct {
	startupFenceFake
	readErr error
}

func (f *latchFenceFake) Snapshot() (rf.Snapshot, error) {
	if f.readErr != nil {
		return rf.Snapshot{}, f.readErr
	}
	return f.startupFenceFake.Snapshot()
}

// IG wrote the retirement but its readback (or cleanup) failed: the owner
// retirement returns an error and does not set the flag. A later successful
// read showing the graph retired marks that status write and latches the
// flag, so a later failing read still reports ExecFenceRetired.
func TestExecFenceRetiredObservedAfterPostCommitError(t *testing.T) {
	calls := []string{}
	f := &latchFenceFake{startupFenceFake: startupFenceFake{calls: &calls, snapshot: rf.Snapshot{Owner: 17}}}
	m := newExecFenceManager(t.Context(), "unused", "unused", "unused", func(context.Context, string) (execFenceStartup, error) { return f, nil })
	if err := m.Refusal(); err != nil {
		t.Fatal(err)
	}
	postCommit := errors.New("retirement readback failed after the write")
	if _, err := m.RetireByOwner(t.Context(), func(context.Context, func(context.Context) error) (retirement.Receipt, error) {
		f.snapshot.Retired = true // the kernel state IG wrote
		return retirement.Receipt{}, postCommit
	}, func(context.Context) error { return nil }); !errors.Is(err, postCommit) || m.Retired() {
		t.Fatalf("RetireByOwner() = %v, retired %v; want the post-commit error, not yet latched", err, m.Retired())
	}
	write := func() *api.NodeStatus {
		t.Helper()
		inner := &fenceStatusCapture{}
		report := &api.SandboxPolicyNodeStatus{Status: &api.NodeStatus{Conditions: []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Reconciled"}}}}
		if err := (execFenceStatusWriter{inner: inner, fence: m}).WriteStatus(t.Context(), report); err != nil {
			t.Fatal(err)
		}
		return inner.last.Status
	}
	if s := write(); !hasRetiredReason(s) || !m.Retired() {
		t.Fatalf("retired snapshot: marker %v, latched %v: %+v", hasRetiredReason(s), m.Retired(), s.Conditions)
	}
	f.readErr = errors.New("fence read failed")
	if s := write(); !hasRetiredReason(s) || !m.Retired() {
		t.Fatalf("failing read after the latch: marker %v, latched %v: %+v", hasRetiredReason(s), m.Retired(), s.Conditions)
	}
	// The latch is monotonic: a later read that does not show the graph
	// retired never clears it.
	f.readErr, f.snapshot.Retired = nil, false
	if s := write(); !hasRetiredReason(s) || !m.Retired() {
		t.Fatalf("unretired read after the latch: marker %v, latched %v", hasRetiredReason(s), m.Retired())
	}
}

// ArmAndVerify that finds the graph retired latches the flag too.
func TestExecFenceArmAndVerifyLatchesRetired(t *testing.T) {
	calls := []string{}
	f := &startupFenceFake{calls: &calls, snapshot: rf.Snapshot{Owner: 17, Retired: true}}
	m := newExecFenceManager(t.Context(), "unused", "unused", "unused", func(context.Context, string) (execFenceStartup, error) { return f, nil })
	if armed, err := m.ArmAndVerify(); armed || err != nil || !m.Retired() {
		t.Fatalf("ArmAndVerify() = %v, %v; retired %v; want not armed and latched", armed, err, m.Retired())
	}
}
