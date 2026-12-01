//go:build linux && fence_designated_agent && fence_retirement_helper && go1.27

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"errors"
	"fmt"
	"testing"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	"golang.org/x/sys/unix"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/retirement"
)

// The designated build wires IG's owner-retire entry; its ErrGraphLocked
// (and only it) becomes the consumer's bounded-retry signal; the receipt
// is passed on only on success.
func TestDesignatedOwnerRetireMapping(t *testing.T) {
	if ownerRetire == nil {
		t.Fatal("designated build has no owner-retire entry")
	}
	saved := rfRetireDesignatedByOwner
	defer func() { rfRetireDesignatedByOwner = saved }()
	var gotRecheck func(context.Context) error
	rfRetireDesignatedByOwner = func(_ context.Context, recheck func(context.Context) error) (rf.RetirementReceipt, error) {
		gotRecheck = recheck
		return rf.RetirementReceipt{}, fmt.Errorf("%w: %w", rf.ErrGraphLocked, unix.EWOULDBLOCK)
	}
	marker := errors.New("recheck marker")
	_, err := ownerRetire(t.Context(), func(context.Context) error { return marker })
	if !errors.Is(err, retirement.ErrGraphLocked) || !errors.Is(err, rf.ErrGraphLocked) || gotRecheck == nil || !errors.Is(gotRecheck(t.Context()), marker) {
		t.Fatalf("lock contention: %v", err)
	}
	rfRetireDesignatedByOwner = func(context.Context, func(context.Context) error) (rf.RetirementReceipt, error) {
		return rf.RetirementReceipt{BootID: "ignored"}, unix.EWOULDBLOCK
	}
	if r, err := ownerRetire(t.Context(), nil); errors.Is(err, retirement.ErrGraphLocked) || err == nil || r != (retirement.Receipt{}) {
		t.Fatalf("other error: %+v %v", r, err)
	}
	rfRetireDesignatedByOwner = func(context.Context, func(context.Context) error) (rf.RetirementReceipt, error) {
		return rf.RetirementReceipt{Birth: [32]byte{7}, BootID: "boot", ObjectSHA256: [32]byte{1}, ManifestSHA256: [32]byte{2}}, nil
	}
	if r, err := ownerRetire(t.Context(), nil); err != nil || r.Birth != ([32]byte{7}) || r.BootID != "boot" {
		t.Fatalf("receipt %+v %v", r, err)
	}
}
