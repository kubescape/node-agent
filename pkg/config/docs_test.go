package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubescape/node-agent/pkg/exporters/exporterconfig"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// loadExample loads the first JSON example after heading in a document.
func loadExample(t *testing.T, document, heading string) Config {
	t.Helper()
	data, err := os.ReadFile(document)
	require.NoError(t, err)
	_, section, found := strings.Cut(string(data), "\n"+heading+"\n")
	require.True(t, found, heading)
	_, section, found = strings.Cut(section, "```json\n")
	require.True(t, found, heading)
	example, _, found := strings.Cut(section, "```")
	require.True(t, found, heading)

	viper.Reset()
	t.Cleanup(viper.Reset)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(example), 0o644))
	cfg, err := LoadConfig(dir)
	require.NoError(t, err)
	return cfg
}

func TestDocumentedHTTPExporterHeaders(t *testing.T) {
	cfg := loadExample(t, "../../docs/CONFIGURATION.md", "#### HTTP Exporter")

	require.NotNil(t, cfg.Exporters.HTTPExporterConfig)
	assert.Equal(t, []exporterconfig.HTTPKeyValues{{Key: "Authorization", Value: "Bearer <token>"}}, cfg.Exporters.HTTPExporterConfig.Headers)
}

func TestDocumentedFIMExampleEnablesFIM(t *testing.T) {
	for _, heading := range []string{"### 1. Enable/Disable FIM", "## Complete Configuration Example"} {
		assert.True(t, loadExample(t, "../fimmanager/FIM_CONFIGURATION.md", heading).EnableFIM, heading)
	}
}
