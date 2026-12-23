package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loadExcludeLabels(t *testing.T, excludeLabels string) Config {
	t.Helper()
	viper.Reset()
	t.Cleanup(viper.Reset)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"excludeLabels": `+excludeLabels+`}`), 0o600))
	cfg, err := LoadConfig(dir)
	require.NoError(t, err)
	return cfg
}

func TestLoadConfig_ExcludeLabelsKeyCase(t *testing.T) {
	cfg := loadExcludeLabels(t, `{"security.istio.io/tlsMode": ["istio"], "app": ["debug-pod"]}`)

	assert.True(t, cfg.IgnoreContainer("default", "web-1", map[string]string{"security.istio.io/tlsMode": "istio"}))
	assert.True(t, cfg.IgnoreContainer("default", "web-1", map[string]string{"app": "debug-pod"}))
	// Label keys are case-sensitive: a different key must not exclude a pod.
	assert.False(t, cfg.IgnoreContainer("default", "web-1", map[string]string{"security.istio.io/tlsmode": "istio"}))
}

func TestLoadConfig_ExcludeLabelsKeysThatDifferInCase(t *testing.T) {
	cfg := loadExcludeLabels(t, `{"jobName": ["a"], "jobname": ["b"]}`)

	assert.Equal(t, map[string][]string{"jobName": {"a"}, "jobname": {"b"}}, cfg.ExcludeLabels)
}

// The loader also accepts a single string and a list of other scalars.
func TestLoadConfig_ExcludeLabelsOtherValueForms(t *testing.T) {
	cfg := loadExcludeLabels(t, `{"jobName": "a,b", "shardIndex": [1, 2]}`)

	assert.Equal(t, map[string][]string{"jobName": {"a", "b"}, "shardIndex": {"1", "2"}}, cfg.ExcludeLabels)
}

func TestLoadConfig_ExcludeLabelsScalarsOfKeysThatDifferInCase(t *testing.T) {
	cfg := loadExcludeLabels(t, `{"jobName": "a", "jobname": "b"}`)

	assert.Equal(t, map[string][]string{"jobName": {"a"}, "jobname": {"b"}}, cfg.ExcludeLabels)
}

func TestLoadConfig_ExcludeLabelsEnvironmentOverride(t *testing.T) {
	t.Setenv("EXCLUDELABELS::JOBNAME", "env")
	cfg := loadExcludeLabels(t, `{"jobName": ["file"], "app": ["debug-pod"]}`)

	assert.Equal(t, map[string][]string{"jobName": {"env"}, "app": {"debug-pod"}}, cfg.ExcludeLabels)
}
