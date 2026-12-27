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
	return loadConfigFile(t, `{"excludeLabels": `+excludeLabels+`}`)
}

func loadConfigFile(t *testing.T, content string) Config {
	t.Helper()
	viper.Reset()
	t.Cleanup(viper.Reset)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(content), 0o600))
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

// Viper merges these forms by its own rules, so they stay as Viper decodes them.
func TestLoadConfig_ExcludeLabelsOtherFormsStayAsViperDecodesThem(t *testing.T) {
	for name, tt := range map[string]struct {
		file     string
		expected map[string][]string
	}{
		"flattened key": {`{"excludeLabels::app": ["debug-pod"]}`, map[string][]string{"app": {"debug-pod"}}},
		"flattened key and object": {`{"excludeLabels": {"app": ["debug-pod"]}, "excludeLabels::jobname": ["a"]}`,
			map[string][]string{"app": {"debug-pod"}, "jobname": {"a"}}},
		"flattened key wins over a value that is not valid": {`{"excludeLabels": {"jobName": [{"bad": "value"}]}, "excludeLabels::jobname": ["flat"]}`,
			map[string][]string{"jobname": {"flat"}}},
		"flattened key in uppercase": {`{"excludeLabels": {"jobName": ["nested"]}, "EXCLUDELABELS::jobName": ["flat"]}`,
			map[string][]string{"jobname": {"flat"}}},
		"list of objects": {`{"excludeLabels": [{"app": ["debug-pod"], "jobname": ["a"]}, {"jobname": ["b"]}]}`,
			map[string][]string{"app": {"debug-pod"}, "jobname": {"b"}}},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tt.expected, loadConfigFile(t, tt.file).ExcludeLabels)
		})
	}
}

// Viper does not find the variable for a list of objects. The value of the file, which the
// variable was meant to replace, must not exclude more pods than before.
func TestLoadConfig_ExcludeLabelsListWithEnvironmentOverride(t *testing.T) {
	t.Setenv("EXCLUDELABELS::JOBNAME", "env")
	cfg := loadExcludeLabels(t, `[{"jobName": ["file"]}]`)

	assert.False(t, cfg.IgnoreContainer("default", "web-1", map[string]string{"jobName": "file"}))
}

func TestLoadConfig_ExcludeLabelsEnvironmentOverrideExcludes(t *testing.T) {
	t.Setenv("EXCLUDELABELS::JOBNAME", "env")
	cfg := loadExcludeLabels(t, `{"jobName": ["file"]}`)

	assert.True(t, cfg.IgnoreContainer("default", "web-1", map[string]string{"jobName": "env"}))
	assert.False(t, cfg.IgnoreContainer("default", "web-1", map[string]string{"jobName": "file"}))
}
