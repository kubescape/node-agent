// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// stubExecFenceGate selects the runtime gate for one test.
func stubExecFenceGate(t *testing.T, gate sandboxpolicy.ExecFenceGate) {
	t.Helper()
	saved := execFenceGate
	execFenceGate = func() sandboxpolicy.ExecFenceGate { return gate }
	t.Cleanup(func() { execFenceGate = saved })
}
