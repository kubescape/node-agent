//go:build linux && !(fence_designated_agent && fence_retirement_helper && go1.27)

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/retirement"
)

// ownerRetire is nil outside the designated build: no consumer starts and
// nothing can lift.
var ownerRetire func(context.Context, func(context.Context) error) (retirement.Receipt, error)
