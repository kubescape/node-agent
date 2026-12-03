//go:build fence_retirement_helper && go1.27

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

// ExecFenceBuilt is true: this binary carries the exec restart fence (IG's
// requirement: fence_retirement_helper and Go 1.27). It is active only when
// the runtime gate turns it on (ExecRestartFence).
const ExecFenceBuilt = true
