// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

import (
	"strings"
	"testing"
)

func TestParseExecFenceGate(t *testing.T) {
	for _, tc := range []struct {
		name    string
		env     map[string]string
		built   bool
		active  bool
		problem string
	}{
		{name: "unset", built: true},
		{name: "unset, no fence support"},
		{name: "enabled", env: map[string]string{"EXEC_RESTART_FENCE": "enabled"}, built: true, active: true},
		{name: "other value", env: map[string]string{"EXEC_RESTART_FENCE": "true"}, built: true, problem: `EXEC_RESTART_FENCE="true" is invalid`},
		{name: "other value wins over the retirement name", env: map[string]string{"EXEC_RESTART_FENCE": "Enabled", "FENCE_RETIREMENT_NAME": "kubescape.ks"}, built: true, problem: `EXEC_RESTART_FENCE="Enabled" is invalid`},
		{name: "retirement name implies the gate", env: map[string]string{"FENCE_RETIREMENT_NAME": "kubescape.ks"}, built: true, active: true},
		{name: "enabled and retirement name", env: map[string]string{"EXEC_RESTART_FENCE": "enabled", "FENCE_RETIREMENT_NAME": "kubescape.ks"}, built: true, active: true},
		{name: "enabled without fence support", env: map[string]string{"EXEC_RESTART_FENCE": "enabled"}, problem: "EXEC_RESTART_FENCE=enabled but this node-agent binary has no exec restart fence support"},
		{name: "retirement name without fence support", env: map[string]string{"FENCE_RETIREMENT_NAME": "kubescape.ks"}, problem: "FENCE_RETIREMENT_NAME is set but this node-agent binary has no exec restart fence support"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseExecFenceGate(func(k string) string { return tc.env[k] }, tc.built)
			if got.Active != tc.active || (tc.problem == "") != (got.Problem == "") || !strings.Contains(got.Problem, tc.problem) {
				t.Fatalf("ParseExecFenceGate() = %+v, want active %v, problem %q", got, tc.active, tc.problem)
			}
		})
	}
}

// The process gate is read once: a later environment change never moves it.
func TestExecRestartFenceReadOnce(t *testing.T) {
	t.Setenv(ExecRestartFenceEnv, "")
	first := ExecRestartFence()
	t.Setenv(ExecRestartFenceEnv, ExecRestartFenceEnabled)
	if got := ExecRestartFence(); got != first {
		t.Fatalf("gate moved from %+v to %+v", first, got)
	}
}
