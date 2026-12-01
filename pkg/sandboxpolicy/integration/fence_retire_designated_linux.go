//go:build linux && fence_designated_agent && fence_retirement_helper && go1.27

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"errors"
	"fmt"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/retirement"
)

// ownerRetire is IG's authorized-uninstall entry (M1). IG never retries the
// lock; ErrGraphLocked is mapped so the consumer bounds its retries.
var ownerRetire = retireDesignatedByOwner

// rfRetireDesignatedByOwner is the IG entry (a variable only so tests can
// observe the mapping; production never replaces it).
var rfRetireDesignatedByOwner = rf.RetireDesignatedByOwner

func retireDesignatedByOwner(ctx context.Context, recheck func(context.Context) error) (retirement.Receipt, error) {
	r, err := rfRetireDesignatedByOwner(ctx, recheck)
	if err != nil {
		if errors.Is(err, rf.ErrGraphLocked) {
			return retirement.Receipt{}, fmt.Errorf("%w: %w", retirement.ErrGraphLocked, err)
		}
		return retirement.Receipt{}, err
	}
	return retirement.Receipt{Birth: r.Birth, BootID: r.BootID}, nil
}
