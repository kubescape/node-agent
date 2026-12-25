package config

import (
	"os"
	"testing"
	"time"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loadGatewayConfig(t *testing.T, json string) (Config, error) {
	t.Helper()
	viper.Reset()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(dir+"/config.json", []byte(json), 0644))
	return LoadConfigOptional(dir, false)
}

func TestSandboxGatewayDefaults(t *testing.T) {
	cfg, err := loadGatewayConfig(t, `{}`)
	require.NoError(t, err)
	assert.Equal(t, SandboxPolicyGatewayConfig{
		ListenPort: 18443, HealthPort: 18444, LookupSocket: "/run/kubescape-sandbox/lookup.sock",
		ActivePortFile:   "/run/kubescape-sandbox-handoff/active-port",
		ProxyDeniedCIDRs: []string{}, ExemptCIDRs: []string{},
		ProbeInterval: 500 * time.Millisecond, ProbeTimeout: 400 * time.Millisecond, HealthyFor: 10 * time.Second, CertificateMargin: 5 * time.Minute,
		ProxyPodSelector: "app.kubernetes.io/component=sandbox-gateway", ProxyAllowedDestinations: []string{},
		NetnsLinkDir: "/run/kubescape-sandbox/netns", NetnsConnectorContainer: "netns-connector",
	}, cfg.SandboxPolicyGateway)
}

func TestSandboxGatewayNetnsKeys(t *testing.T) {
	cfg, err := loadGatewayConfig(t, `{"kubernetesMode": true, "sandboxPolicyEnabled": true, "sandboxPolicyContainerdSocket": "/run/containerd/containerd.sock",
		"sandboxPolicyGatewayEnabled": true, "sandboxPolicyGatewayNetnsUpstream": true, "sandboxPolicyGatewayNetnsLinkDir": "/run/other/netns"}`)
	require.NoError(t, err)
	assert.True(t, cfg.SandboxPolicyGateway.NetnsUpstream)
	assert.Equal(t, "/run/other/netns", cfg.SandboxPolicyGateway.NetnsLinkDir)
	assert.Equal(t, "netns-connector", cfg.SandboxPolicyGateway.NetnsConnectorContainer)
}

// The list keys are read from the environment when the file omits them.
func TestSandboxGatewayListsFromEnvironment(t *testing.T) {
	t.Setenv("SANDBOXPOLICYGATEWAYPROXYDENIEDCIDRS", "10.0.0.0/16")
	cfg, err := loadGatewayConfig(t, `{}`)
	require.NoError(t, err)
	assert.Equal(t, []string{"10.0.0.0/16"}, cfg.SandboxPolicyGateway.ProxyDeniedCIDRs)
}

// The deprecated key is the gateway pods' deny list; no key exempts destinations from the redirect.
func TestSandboxGatewayDeprecatedExemptKey(t *testing.T) {
	cfg, err := loadGatewayConfig(t, `{"sandboxPolicyGatewayExemptCIDRs": ["10.0.0.0/16"]}`)
	require.NoError(t, err)
	g := cfg.SandboxPolicyGateway
	assert.Equal(t, []string{"10.0.0.0/16"}, g.ProxyDeniedCIDRs)
	assert.Empty(t, g.ExemptCIDRs)

	t.Setenv("SANDBOXPOLICYGATEWAYEXEMPTCIDRS", "100.64.0.0/10")
	cfg, err = loadGatewayConfig(t, `{}`)
	require.NoError(t, err)
	assert.Equal(t, []string{"100.64.0.0/10"}, cfg.SandboxPolicyGateway.ProxyDeniedCIDRs)

	// With the new key set, the old one is ignored.
	cfg, err = loadGatewayConfig(t, `{"sandboxPolicyGatewayExemptCIDRs": ["10.0.0.0/16"], "sandboxPolicyGatewayProxyDeniedCIDRs": ["10.1.0.0/16"]}`)
	require.NoError(t, err)
	assert.Equal(t, []string{"10.1.0.0/16"}, cfg.SandboxPolicyGateway.ProxyDeniedCIDRs)

	// An explicitly empty new key is set too: the old list is not copied in.
	cfg, err = loadGatewayConfig(t, `{"sandboxPolicyGatewayExemptCIDRs": ["10.0.0.0/16"], "sandboxPolicyGatewayProxyDeniedCIDRs": []}`)
	require.NoError(t, err)
	assert.Empty(t, cfg.SandboxPolicyGateway.ProxyDeniedCIDRs)
	t.Setenv("SANDBOXPOLICYGATEWAYPROXYDENIEDCIDRS", "")
	cfg, err = loadGatewayConfig(t, `{}`)
	require.NoError(t, err)
	assert.Empty(t, cfg.SandboxPolicyGateway.ProxyDeniedCIDRs, "set empty in the environment")

	g = SandboxPolicyGatewayConfig{}
	assert.Equal(t, "", g.Normalize(false), "no note without the old key")
}

// An ignored deprecated list is not validated; one that is read is, under its own key.
func TestSandboxGatewayDeprecatedKeyValidation(t *testing.T) {
	base := `"kubernetesMode": true, "sandboxPolicyEnabled": true, "sandboxPolicyContainerdSocket": "/run/containerd/containerd.sock", "sandboxPolicyGatewayEnabled": true`
	cfg, err := loadGatewayConfig(t, `{`+base+`, "sandboxPolicyGatewayExemptCIDRs": ["obsolete"], "sandboxPolicyGatewayProxyDeniedCIDRs": ["10.1.0.0/16"]}`)
	require.NoError(t, err)
	assert.Equal(t, []string{"10.1.0.0/16"}, cfg.SandboxPolicyGateway.ProxyDeniedCIDRs)
	_, err = loadGatewayConfig(t, `{`+base+`, "sandboxPolicyGatewayExemptCIDRs": ["obsolete"]}`)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "sandboxPolicyGatewayExemptCIDRs")
	}
}

func TestSandboxGatewayKeys(t *testing.T) {
	cfg, err := loadGatewayConfig(t, `{"kubernetesMode": true, "sandboxPolicyEnabled": true, "sandboxPolicyContainerdSocket": "/run/containerd/containerd.sock",
		"sandboxPolicyGatewayEnabled": true, "sandboxPolicyGatewayListenPort": 28443, "sandboxPolicyGatewayHealthPort": 28444,
		"sandboxPolicyGatewayLookupSocket": "/run/other/lookup.sock", "sandboxPolicyGatewayProcessorGID": 65532, "sandboxPolicyGatewayTrustNamespace": "kubescape",
		"sandboxPolicyGatewayProxyDeniedCIDRs": ["169.254.169.254", "100.64.0.0/10"], "sandboxPolicyGatewayIPv6": true,
		"sandboxPolicyGatewayProbeInterval": "1s", "sandboxPolicyGatewayProbeTimeout": "800ms", "sandboxPolicyGatewayHealthyFor": "30s", "sandboxPolicyGatewayCertificateMargin": "10m"}`)
	require.NoError(t, err)
	assert.Equal(t, SandboxPolicyGatewayConfig{
		Enabled: true, ListenPort: 28443, HealthPort: 28444, LookupSocket: "/run/other/lookup.sock", ProcessorGID: 65532, TrustNamespace: "kubescape",
		ActivePortFile:   "/run/kubescape-sandbox-handoff/active-port",
		ProxyDeniedCIDRs: []string{"169.254.169.254", "100.64.0.0/10"}, ExemptCIDRs: []string{}, IPv6: true,
		ProbeInterval: time.Second, ProbeTimeout: 800 * time.Millisecond, HealthyFor: 30 * time.Second, CertificateMargin: 10 * time.Minute,
		ProxyPodSelector: "app.kubernetes.io/component=sandbox-gateway", ProxyAllowedDestinations: []string{},
		NetnsLinkDir: "/run/kubescape-sandbox/netns", NetnsConnectorContainer: "netns-connector",
	}, cfg.SandboxPolicyGateway)
}

func TestSandboxGatewayProxyKeys(t *testing.T) {
	cfg, err := loadGatewayConfig(t, `{"kubernetesMode": true, "sandboxPolicyEnabled": true, "sandboxPolicyContainerdSocket": "/run/containerd/containerd.sock",
		"sandboxPolicyGatewayEnabled": true, "sandboxPolicyGatewayProxyNamespace": "gateway", "sandboxPolicyGatewayProxyPodSelector": "app=gw,tier in (proxy)",
		"sandboxPolicyGatewayProxyAllowedDestinations": ["10.96.0.10:53", "[fd00::10]:4317", "100.64.0.0/16", "169.254.20.10:53"]}`)
	require.NoError(t, err)
	g := cfg.SandboxPolicyGateway
	assert.Equal(t, "gateway", g.ProxyNamespace)
	assert.Equal(t, "app=gw,tier in (proxy)", g.ProxyPodSelector)
	assert.Equal(t, []string{"10.96.0.10:53", "[fd00::10]:4317", "100.64.0.0/16", "169.254.20.10:53"}, g.ProxyAllowedDestinations)
}

func TestSandboxGatewayRefusals(t *testing.T) {
	base := `"kubernetesMode": true, "sandboxPolicyEnabled": true, "sandboxPolicyContainerdSocket": "/run/containerd/containerd.sock", "sandboxPolicyGatewayEnabled": true`
	for name, tc := range map[string]struct{ json, want string }{
		"needs the sandbox policy feature":     {`{"sandboxPolicyGatewayEnabled": true}`, "requires sandboxPolicyEnabled"},
		"port":                                 {`{` + base + `, "sandboxPolicyGatewayListenPort": 0}`, "sandboxPolicyGatewayListenPort"},
		"socket path":                          {`{` + base + `, "sandboxPolicyGatewayLookupSocket": "run/lookup.sock"}`, "sandboxPolicyGatewayLookupSocket"},
		"negative processor group":             {`{` + base + `, "sandboxPolicyGatewayProcessorGID": -1}`, "sandboxPolicyGatewayProcessorGID"},
		"processor group too large":            {`{` + base + `, "sandboxPolicyGatewayProcessorGID": 2147483648}`, "sandboxPolicyGatewayProcessorGID"},
		"timer":                                {`{` + base + `, "sandboxPolicyGatewayHealthyFor": "0s"}`, "sandboxPolicyGatewayHealthyFor"},
		"exempt range":                         {`{` + base + `, "sandboxPolicyGatewayExemptCIDRs": ["10.0.0.0/33"]}`, "is not a CIDR"},
		"proxy denied range":                   {`{` + base + `, "sandboxPolicyGatewayProxyDeniedCIDRs": ["10.0.0.0/33"]}`, "sandboxPolicyGatewayProxyDeniedCIDRs"},
		"zoned proxy denied address":           {`{` + base + `, "sandboxPolicyGatewayProxyDeniedCIDRs": ["fe80::1%eth0"]}`, "zoned"},
		"zoned exempt address":                 {`{` + base + `, "sandboxPolicyGatewayExemptCIDRs": ["fe80::1%eth0"]}`, "zoned"},
		"zoned prefix":                         {`{` + base + `, "sandboxPolicyGatewayProxyDeniedCIDRs": ["fe80::%eth0/64"]}`, "sandboxPolicyGatewayProxyDeniedCIDRs"},
		"empty proxy selector":                 {`{` + base + `, "sandboxPolicyGatewayProxyPodSelector": ""}`, "sandboxPolicyGatewayProxyPodSelector"},
		"bad proxy selector":                   {`{` + base + `, "sandboxPolicyGatewayProxyPodSelector": "a in ("}`, "sandboxPolicyGatewayProxyPodSelector"},
		"negation-only proxy selector":         {`{` + base + `, "sandboxPolicyGatewayProxyPodSelector": "!foo,app!=x"}`, "sandboxPolicyGatewayProxyPodSelector"},
		"existence-only proxy selector":        {`{` + base + `, "sandboxPolicyGatewayProxyPodSelector": "app"}`, "sandboxPolicyGatewayProxyPodSelector"},
		"proxy allows everything":              {`{` + base + `, "sandboxPolicyGatewayProxyAllowedDestinations": ["0.0.0.0/0"]}`, "sandboxPolicyGatewayProxyAllowedDestinations"},
		"proxy allows metadata":                {`{` + base + `, "sandboxPolicyGatewayProxyAllowedDestinations": ["169.254.169.254:80"]}`, "sandboxPolicyGatewayProxyAllowedDestinations"},
		"proxy destination by name":            {`{` + base + `, "sandboxPolicyGatewayProxyAllowedDestinations": ["kube-dns:53"]}`, "sandboxPolicyGatewayProxyAllowedDestinations"},
		"relative netns link dir":              {`{` + base + `, "sandboxPolicyGatewayNetnsUpstream": true, "sandboxPolicyGatewayNetnsLinkDir": "run/netns"}`, "sandboxPolicyGatewayNetnsLinkDir"},
		"root netns link dir":                  {`{` + base + `, "sandboxPolicyGatewayNetnsUpstream": true, "sandboxPolicyGatewayNetnsLinkDir": "/"}`, "sandboxPolicyGatewayNetnsLinkDir"},
		"unclean netns link dir":               {`{` + base + `, "sandboxPolicyGatewayNetnsUpstream": true, "sandboxPolicyGatewayNetnsLinkDir": "/run/../netns"}`, "sandboxPolicyGatewayNetnsLinkDir"},
		"no netns connector container":         {`{` + base + `, "sandboxPolicyGatewayNetnsUpstream": true, "sandboxPolicyGatewayNetnsConnectorContainer": ""}`, "sandboxPolicyGatewayNetnsConnectorContainer"},
		"half a handoff pair":                  {`{` + base + `, "sandboxPolicyGatewayHandoffPort": 18445}`, "sandboxPolicyGatewayHandoffHealthPort"},
		"handoff port reused":                  {`{` + base + `, "sandboxPolicyGatewayHandoffPort": 18443, "sandboxPolicyGatewayHandoffHealthPort": 18446}`, "both 18443"},
		"handoff without active port file":     {`{` + base + `, "sandboxPolicyGatewayHandoffPort": 18445, "sandboxPolicyGatewayHandoffHealthPort": 18446, "sandboxPolicyGatewayActivePortFile": ""}`, "needs sandboxPolicyGatewayActivePortFile"},
		"active port beside the lookup socket": {`{` + base + `, "sandboxPolicyGatewayActivePortFile": "/run/kubescape-sandbox/active-port"}`, "directory of its own"},
		"relative active port file":            {`{` + base + `, "sandboxPolicyGatewayActivePortFile": "run/x/active-port"}`, "directory of its own"},
	} {
		_, err := loadGatewayConfig(t, tc.json)
		if assert.Error(t, err, name) {
			assert.Contains(t, err.Error(), tc.want, name)
		}
	}
	// A disabled gateway is not validated: its keys are not in use.
	_, err := loadGatewayConfig(t, `{"sandboxPolicyGatewayListenPort": 0}`)
	assert.NoError(t, err)
}

func TestSandboxGatewayHandoffKeys(t *testing.T) {
	cfg, err := loadGatewayConfig(t, `{"kubernetesMode": true, "sandboxPolicyEnabled": true, "sandboxPolicyContainerdSocket": "/run/containerd/containerd.sock",
		"sandboxPolicyGatewayEnabled": true, "sandboxPolicyGatewayHandoffPort": 18445, "sandboxPolicyGatewayHandoffHealthPort": 18446}`)
	require.NoError(t, err)
	assert.Equal(t, 18445, cfg.SandboxPolicyGateway.HandoffPort)
	assert.Equal(t, 18446, cfg.SandboxPolicyGateway.HandoffHealthPort)
}
