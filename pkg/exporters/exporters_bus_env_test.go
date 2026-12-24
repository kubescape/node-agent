package exporters

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/metricsmanager"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func countingServer(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	t.Cleanup(server.Close)
	return server.URL, &requests
}

// The configuration comes from LoadConfig, as in main: its defaults decide
// whether HTTPExporterConfig is nil.
func loadExportersConfig(t *testing.T, body string) ExportersConfig {
	t.Helper()
	viper.Reset()
	t.Cleanup(viper.Reset)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(body), 0o600))
	cfg, err := config.LoadConfig(dir)
	require.NoError(t, err)
	return cfg.Exporters
}

func sendOneAlert(cfg ExportersConfig) {
	bus := InitExporters(cfg, "cluster", "node", nil, "", armotypes.AlertSourcePlatformK8sAgent, metricsmanager.NewMetricsNoop())
	bus.SendRuleAlert(&types.GenericRuleFailure{RuleID: "R0001"})
}

func TestInitExporters_HTTPEndpointURLFromEnv(t *testing.T) {
	url, requests := countingServer(t)
	t.Setenv("HTTP_ENDPOINT_URL", url)
	cfg := loadExportersConfig(t, `{"exporters": {"stdoutExporter": true}}`)

	sendOneAlert(cfg)

	assert.EqualValues(t, 1, requests.Load())
	assert.Empty(t, cfg.HTTPExporterConfig.URL, "the caller's configuration must not change")
}

func TestInitExporters_ConfiguredURLWinsOverEnv(t *testing.T) {
	envURL, envRequests := countingServer(t)
	configURL, configRequests := countingServer(t)
	t.Setenv("HTTP_ENDPOINT_URL", envURL)
	cfg := loadExportersConfig(t, `{"exporters": {"stdoutExporter": true, "httpExporterConfig": {"url": "`+configURL+`"}}}`)

	sendOneAlert(cfg)

	assert.EqualValues(t, 1, configRequests.Load())
	assert.Zero(t, envRequests.Load())
}
