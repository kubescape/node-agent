package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The variables of the shell must not change the results of the tests.
func TestMain(m *testing.M) {
	configType := reflect.TypeFor[Config]()
	for i := range configType.NumField() {
		_ = os.Unsetenv(strings.ToUpper(configType.Field(i).Tag.Get("mapstructure")))
	}
	os.Exit(m.Run())
}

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

func TestNamespaceListsFromTheEnvironment(t *testing.T) {
	for _, tt := range []struct {
		name, include, exclude string
		skipped, monitored     []string
	}{
		{"exclude with spaces", "", "kube-system, monitoring ,\tlogging", []string{"kube-system", "monitoring", "logging"}, []string{"default", ""}},
		{"include with spaces", "production, staging", "", []string{"default", ""}, []string{"production", "staging"}},
		{"exclude with an empty entry", "", "kube-system, ,", []string{"kube-system", ""}, []string{"default"}},
		{"include with an empty entry", "production, ,", "", []string{"default"}, []string{"production"}},
		{"include without a name", " , ", "kube-system", []string{"kube-system", "default", ""}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := loadWithEnv(t, `{}`, map[string]string{"INCLUDENAMESPACES": tt.include, "EXCLUDENAMESPACES": tt.exclude})
			for _, namespace := range tt.skipped {
				assert.True(t, cfg.SkipNamespace(namespace), "%q is monitored", namespace)
			}
			for _, namespace := range tt.monitored {
				assert.False(t, cfg.SkipNamespace(namespace), "%q is not monitored", namespace)
			}
		})
	}
}

// An include list in a file that has only blank entries monitors no named namespace. It must not become
// "all namespaces" after an upgrade. Only a missing or an empty list means all.
func TestBlankIncludeNamespacesInTheFile(t *testing.T) {
	for _, tt := range []struct {
		file           string
		named, unnamed bool // monitored: the namespace "production", an object without a namespace
	}{
		{`{}`, true, true},
		{`{"includeNamespaces": []}`, true, true},
		{`{"includeNamespaces": ""}`, true, true},
		{`{"includeNamespaces": [""]}`, false, true},
		{`{"includeNamespaces": [" "]}`, false, false},
		{`{"includeNamespaces": " "}`, false, false},
		{`{"includeNamespaces": ","}`, false, true},
		{`{"includeNamespaces": [""], "excludeNamespaces": ["kube-system"]}`, false, true},
		{`{"includeNamespaces": ["production", " "]}`, true, false},
	} {
		t.Run(tt.file, func(t *testing.T) {
			cfg := loadWithEnv(t, tt.file, nil)
			assert.Equal(t, tt.named, !cfg.SkipNamespace("production"))
			assert.Equal(t, tt.unnamed, !cfg.SkipNamespace(""))
		})
	}
}

// An empty entry of the include list still matches containers without a namespace, so the warning
// speaks of named namespaces only.
func TestBlankNamespaceListWarning(t *testing.T) {
	output, err := os.CreateTemp(t.TempDir(), "log")
	require.NoError(t, err)
	writer := logger.L().GetWriter()
	logger.L().SetWriter(output)
	t.Cleanup(func() {
		logger.L().SetWriter(writer)
		_ = output.Close()
	})

	loadWithEnv(t, `{"includeNamespaces": [""]}`, nil)

	data, err := os.ReadFile(output.Name())
	require.NoError(t, err)
	assert.Contains(t, string(data), "it matches no named namespace")
}

// An empty entry excludes the objects that have no namespace. It must not get lost in an upgrade.
func TestBlankExcludeNamespaces(t *testing.T) {
	for _, tt := range []struct {
		file, env string
		unnamed   bool // monitored: an object without a namespace
	}{
		{`{"excludeNamespaces": [""]}`, "", false},
		{`{"excludeNamespaces": ["kube-system", ""]}`, "", false},
		{`{"excludeNamespaces": "kube-system,"}`, "", false},
		{`{"excludeNamespaces": ["kube-system"]}`, "", true},
		{`{"excludeNamespaces": []}`, "", true},
		// the variable replaces the list of the file
		{`{"excludeNamespaces": ["monitoring"]}`, "kube-system,", false},
		{`{"excludeNamespaces": [""]}`, "kube-system", true},
		{`{}`, "kube-system,", false},
	} {
		t.Run(tt.file+tt.env, func(t *testing.T) {
			cfg := loadWithEnv(t, tt.file, map[string]string{"EXCLUDENAMESPACES": tt.env})
			assert.Equal(t, tt.unnamed, !cfg.SkipNamespace(""))
			assert.False(t, cfg.SkipNamespace("production"))
		})
	}
}

// The Helm chart writes the lists as one string.
func TestNamespaceListsWithSpacesInTheFile(t *testing.T) {
	cfg := loadWithEnv(t, `{"excludeNamespaces": "kube-system, monitoring", "excludeJsonPaths": "a, b"}`, nil)

	assert.Equal(t, []string{"kube-system", "monitoring"}, cfg.ExcludeNamespaces)
	assert.Equal(t, []string{"a", "b"}, cfg.ExcludeJsonPaths)
}

// A new option without a default must work from the environment too.
func TestEveryOptionCanBeSetFromTheEnvironment(t *testing.T) {
	type value struct {
		env      string
		expected any
	}
	values := map[reflect.Type][]value{
		// both values, because one of them is the default
		reflect.TypeFor[bool]():          {{"true", true}, {"false", false}},
		reflect.TypeFor[[]string]():      {{"a,b", []string{"a", "b"}}},
		reflect.TypeFor[time.Duration](): {{"7s", 7 * time.Second}},
	}
	configType := reflect.TypeFor[Config]()
	for i := range configType.NumField() {
		field := configType.Field(i)
		key := field.Tag.Get("mapstructure")
		if strings.HasPrefix(key, "sandboxPolicy") {
			continue // the sandbox policy options depend on each other
		}
		fieldValues := values[field.Type]
		if key == "alertMetricLabels" {
			fieldValues = []value{{AlertMetricLabelTargetNamespace + "," + AlertMetricLabelTargetContainer, []string{AlertMetricLabelTargetNamespace, AlertMetricLabelTargetContainer}}}
		}
		for _, value := range fieldValues {
			t.Run(key+"="+value.env, func(t *testing.T) {
				cfg := loadWithEnv(t, `{}`, map[string]string{strings.ToUpper(key): value.env})
				assert.Equal(t, value.expected, reflect.ValueOf(cfg).Field(i).Interface())
			})
		}
	}
}
