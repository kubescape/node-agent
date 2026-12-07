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
