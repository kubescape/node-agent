//go:build linux

package fimmanager

import (
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/exporters"
	"github.com/kubescape/node-agent/pkg/exporters/exporterconfig"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	configurationGuide = "../../docs/CONFIGURATION.md"
	fimGuide           = "FIM_CONFIGURATION.md"
)

// loadExample loads the first JSON example after a line of a document.
func loadExample(t *testing.T, document, line string) config.Config {
	t.Helper()
	data, err := os.ReadFile(document)
	require.NoError(t, err)
	_, section, found := strings.Cut(string(data), "\n"+line+"\n")
	require.True(t, found, line)
	_, section, found = strings.Cut(section, "```json\n")
	require.True(t, found, line)
	example, _, found := strings.Cut(section, "```")
	require.True(t, found, line)

	viper.Reset()
	t.Cleanup(viper.Reset)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(example), 0o644))
	cfg, err := config.LoadConfig(dir)
	require.NoError(t, err)
	return cfg
}

func TestDocumentedHTTPExporterHeaders(t *testing.T) {
	cfg := loadExample(t, configurationGuide, "#### HTTP Exporter")

	require.NotNil(t, cfg.Exporters.HTTPExporterConfig)
	assert.Equal(t, []exporterconfig.HTTPKeyValues{{Key: "Authorization", Value: "Bearer <token>"}}, cfg.Exporters.HTTPExporterConfig.Headers)
}

func TestDocumentedFIMExamplesStart(t *testing.T) {
	for _, example := range []struct{ document, line string }{
		{configurationGuide, "**Example FIM configuration:**"},
		{configurationGuide, "### Full Security Suite"},
		{fimGuide, "### 1. Enable/Disable FIM"},
		{fimGuide, "## Complete Configuration Example"},
	} {
		t.Run(example.line, func(t *testing.T) {
			cfg := loadExample(t, example.document, example.line)
			require.True(t, cfg.EnableFIM)
			require.NotNil(t, cfg.FIM.Exporters.StdoutExporter)
			assert.True(t, *cfg.FIM.Exporters.StdoutExporter, "FIM needs an exporter")

			hostRoot := t.TempDir()
			t.Setenv("HOST_ROOT", hostRoot)
			for _, directory := range cfg.FIM.Directories {
				// the periodic backend can report a modification as a chmod or a move,
				// and a new file as a rename or a move
				assert.Equal(t, directory.OnChange, directory.OnChmod, directory.Path)
				assert.True(t, directory.OnRename && directory.OnMove, directory.Path)
				require.NoError(t, os.MkdirAll(filepath.Join(hostRoot, directory.Path), 0o755))
			}
			manager, err := NewFIMManager(cfg, "test-cluster", &exporters.ExporterMock{}, nil)
			require.NoError(t, err)
			require.NoError(t, manager.Start(t.Context()))
			defer manager.Stop()
			assert.True(t, manager.IsRunning())
		})
	}
}

// The syslog exporter dials the address as it is, and node-agent stops if it is not host:port.
func TestDocumentedSyslogAddresses(t *testing.T) {
	address := regexp.MustCompile(`"syslogExporterURL": "([^"]*)"`)
	for _, document := range []string{configurationGuide, fimGuide} {
		data, err := os.ReadFile(document)
		require.NoError(t, err)
		matches := address.FindAllStringSubmatch(string(data), -1)
		require.NotEmpty(t, matches, document)
		for _, match := range matches {
			_, _, err := net.SplitHostPort(match[1])
			assert.NoError(t, err, "%s: %s", document, match[1])
		}
	}
}
