//go:build !(fence_retirement_helper && go1.27)

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

// ExecFenceBuilt is false: this binary has no exec restart fence support (it
// was built without fence_retirement_helper or before Go 1.27, for example a
// plain go test ./...). The runtime gate can never turn the fence on
// (ParseExecFenceGate).
const ExecFenceBuilt = false
