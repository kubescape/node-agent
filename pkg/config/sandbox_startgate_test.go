package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The NRI start gate is opt-in: off by default, also with the sandbox
// policy on.
func TestSandboxStartGateDefaultOff(t *testing.T) {
	cfg, err := loadGatewayConfig(t, `{}`)
	require.NoError(t, err)
	assert.False(t, cfg.SandboxPolicyStartGateEnabled)

	cfg, err = loadGatewayConfig(t, `{"kubernetesMode": true, "sandboxPolicyEnabled": true, "sandboxPolicyContainerdSocket": "/run/containerd/containerd.sock"}`)
	require.NoError(t, err)
	assert.True(t, cfg.EnableSandboxPolicy)
	assert.False(t, cfg.SandboxPolicyStartGateEnabled)
}

// The start gate needs the sandbox policy feature, like the gateway.
func TestSandboxStartGateRequiresSandboxPolicy(t *testing.T) {
	_, err := loadGatewayConfig(t, `{"sandboxPolicyStartGateEnabled": true}`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "sandboxPolicyStartGateEnabled requires sandboxPolicyEnabled")

	t.Setenv("SANDBOXPOLICYSTARTGATEENABLED", "true")
	_, err = loadGatewayConfig(t, `{}`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "sandboxPolicyStartGateEnabled requires sandboxPolicyEnabled")

	cfg, err := loadGatewayConfig(t, `{"kubernetesMode": true, "sandboxPolicyEnabled": true, "sandboxPolicyContainerdSocket": "/run/containerd/containerd.sock"}`)
	require.NoError(t, err)
	assert.True(t, cfg.SandboxPolicyStartGateEnabled)
}

// N3 NA-1: the startup taint key is empty by default, needs the sandbox
// policy, and must be a qualified name (a taint key).
func TestSandboxStartGateStartupTaint(t *testing.T) {
	base := `"kubernetesMode": true, "sandboxPolicyEnabled": true, "sandboxPolicyContainerdSocket": "/run/containerd/containerd.sock"`
	cfg, err := loadGatewayConfig(t, `{`+base+`}`)
	require.NoError(t, err)
	assert.Empty(t, cfg.SandboxPolicyStartupTaint)

	cfg, err = loadGatewayConfig(t, `{`+base+`, "sandboxPolicyStartGateStartupTaint": "sandbox.kubescape.io/start-gate-not-ready"}`)
	require.NoError(t, err)
	assert.Equal(t, "sandbox.kubescape.io/start-gate-not-ready", cfg.SandboxPolicyStartupTaint)

	_, err = loadGatewayConfig(t, `{"sandboxPolicyStartGateStartupTaint": "sandbox.kubescape.io/start-gate-not-ready"}`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "sandboxPolicyStartGateStartupTaint requires sandboxPolicyEnabled")

	for _, bad := range []string{"bad key", "a/b/c", "-start"} {
		_, err = loadGatewayConfig(t, `{`+base+`, "sandboxPolicyStartGateStartupTaint": "`+bad+`"}`)
		require.Error(t, err, bad)
		assert.Contains(t, err.Error(), "is not a valid taint key", bad)
	}
}
