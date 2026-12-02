// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

import (
	"fmt"
	"os"
	"sync"
)

// The runtime gate of the exec restart fence. It is an environment variable
// of the node-agent container, so only someone who can edit the DaemonSet can
// set it; it is never read from a config file or ConfigMap.
const (
	ExecRestartFenceEnv     = "EXEC_RESTART_FENCE"
	ExecRestartFenceEnabled = "enabled"
	// fenceRetirementNameEnv (retirement.EnvName) implies the gate while
	// EXEC_RESTART_FENCE is unset: the chart renders it only with
	// fenceRetirement.enabled.
	fenceRetirementNameEnv = "FENCE_RETIREMENT_NAME"
)

// ExecFenceGate is the exec restart fence's runtime mode, fixed at start.
type ExecFenceGate struct {
	// Active: the fence is provisioned, adopted and armed (the former
	// designated build). Otherwise it is dormant: nothing is provisioned,
	// opened or armed, and a leftover fence graph is only detected.
	Active bool
	// Problem is a gate configuration error ("" none): an invalid value, or
	// a gate set in a binary without fence support. The fence is dormant
	// then, and exec-policy statuses report it.
	Problem string
}

// ParseExecFenceGate reads the gate: EXEC_RESTART_FENCE=enabled, or, while
// that is unset, a non-empty FENCE_RETIREMENT_NAME. Any other non-empty
// EXEC_RESTART_FENCE value is a configuration error. built is
// ExecFenceBuilt: a binary without fence support refuses a set gate.
func ParseExecFenceGate(getenv func(string) string, built bool) ExecFenceGate {
	var requested string
	switch value := getenv(ExecRestartFenceEnv); {
	case value == ExecRestartFenceEnabled:
		requested = ExecRestartFenceEnv + "=" + ExecRestartFenceEnabled
	case value != "":
		return ExecFenceGate{Problem: fmt.Sprintf("%s=%q is invalid (only %q turns the exec restart fence on)", ExecRestartFenceEnv, value, ExecRestartFenceEnabled)}
	case getenv(fenceRetirementNameEnv) != "":
		requested = fenceRetirementNameEnv + " is set"
	default:
		return ExecFenceGate{}
	}
	if !built {
		return ExecFenceGate{Problem: requested + " but this node-agent binary has no exec restart fence support (built without fence_retirement_helper)"}
	}
	return ExecFenceGate{Active: true}
}

// execRestartFence reads the process environment once.
var execRestartFence = sync.OnceValue(func() ExecFenceGate {
	return ParseExecFenceGate(os.Getenv, ExecFenceBuilt)
})

// ExecRestartFence is the gate of this process. It is read from the
// environment on the first call and never changes afterwards.
func ExecRestartFence() ExecFenceGate { return execRestartFence() }
