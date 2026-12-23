package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loadWithEnv(t *testing.T, file string, env map[string]string) Config {
	t.Helper()
	viper.Reset()
	t.Cleanup(viper.Reset)
	for name, value := range env {
		t.Setenv(name, value)
	}
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(file), 0o644))
	cfg, err := LoadConfig(dir)
	require.NoError(t, err)
	return cfg
}

func TestLoadConfigReadsOptionsFromTheEnvironment(t *testing.T) {
	cfg := loadWithEnv(t, `{}`, map[string]string{
		"RUNTIMEDETECTIONENABLED": "true",
		"DEXEC":                   "true",
		"EXCLUDENAMESPACES":       "kube-system,monitoring",
		"MAXIMAGESIZE":            "10737418240",
	})

	assert.True(t, cfg.EnableRuntimeDetection)
	assert.True(t, cfg.DExec)
	assert.Equal(t, []string{"kube-system", "monitoring"}, cfg.ExcludeNamespaces)
	assert.Equal(t, int64(10737418240), cfg.MaxImageSize)
}

func TestLoadConfigWithoutEnvironmentKeepsTheFile(t *testing.T) {
	cfg := loadWithEnv(t, `{"runtimeDetectionEnabled": true, "excludeNamespaces": ["a"]}`, nil)

	assert.True(t, cfg.EnableRuntimeDetection)
	assert.False(t, cfg.DExec)
	assert.Equal(t, []string{"a"}, cfg.ExcludeNamespaces)
	assert.Nil(t, cfg.IncludeNamespaces)
}

// A new bool option must work from the environment too.
func TestEveryBoolOptionCanBeSetFromTheEnvironment(t *testing.T) {
	configType := reflect.TypeFor[Config]()
	for i := range configType.NumField() {
		field := configType.Field(i)
		key := field.Tag.Get("mapstructure")
		if field.Type.Kind() != reflect.Bool || strings.HasPrefix(key, "sandboxPolicy") {
			continue // the sandbox policy options depend on each other
		}
		t.Run(key, func(t *testing.T) {
			cfg := loadWithEnv(t, `{}`, map[string]string{strings.ToUpper(key): "true"})
			assert.True(t, reflect.ValueOf(cfg).Field(i).Bool())
		})
	}
}
