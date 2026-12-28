package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/afero"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExcludeLabelsKeyCaseAcrossForms(t *testing.T) {
	for _, tt := range []struct {
		name string
		file string
		want map[string][]string
	}{
		{"flattened", `{"excludeLabels::jobName":["flat"]}`, map[string][]string{"jobName": {"flat"}}},
		{"nested and flat", `{"excludeLabels":{"jobName":["nested"]},"excludeLabels::jobName":["flat"]}`, map[string][]string{"jobName": {"flat"}}},
		{"list", `{"excludeLabels":[{"jobName":["a"]},{"shardIndex":["b"]}]}`, map[string][]string{"jobName": {"a"}, "shardIndex": {"b"}}},
		{"list collisions", `{"excludeLabels":[{"jobName":["a"]},{"jobname":["b"]}]}`, map[string][]string{"jobName": {"a"}, "jobname": {"b"}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := loadConfigFile(t, tt.file)
			assert.Equal(t, tt.want, cfg.ExcludeLabels)
		})
	}
}

func TestExcludeLabelsFlattenedEnvironmentPrecedence(t *testing.T) {
	t.Setenv("EXCLUDELABELS::JOBNAME", "env")
	cfg := loadConfigFile(t, `{"excludeLabels::jobName":["file"]}`)
	assert.Equal(t, map[string][]string{"jobName": {"env"}}, cfg.ExcludeLabels)
	assert.False(t, cfg.IgnoreContainer("default", "web", map[string]string{"jobName": "file"}))
	assert.True(t, cfg.IgnoreContainer("default", "web", map[string]string{"jobName": "env"}))
}

func TestExcludeLabelsListEnvironmentDoesNotAddExclusion(t *testing.T) {
	t.Setenv("EXCLUDELABELS::JOBNAME", "env")
	cfg := loadConfigFile(t, `{"excludeLabels":[{"jobName":["file"]}]}`)
	assert.False(t, cfg.IgnoreContainer("default", "web", map[string]string{"jobName": "file"}))
}

// replaceOnCloseFS atomically replaces the config after Viper reads it, so the
// test can verify which revision supplies both general options and label keys.
type replaceOnCloseFS struct {
	afero.Fs
	target      string
	replacement string
	swapped     bool
}

func (f *replaceOnCloseFS) Open(name string) (afero.File, error) {
	file, err := f.Fs.Open(name)
	if err != nil || name != f.target || f.swapped {
		return file, err
	}
	f.swapped = true
	return &replaceOnCloseFile{File: file, target: f.target, replacement: f.replacement}, nil
}

type replaceOnCloseFile struct {
	afero.File
	target, replacement string
}

func (f *replaceOnCloseFile) Close() error {
	if err := f.File.Close(); err != nil {
		return err
	}
	return os.Rename(f.replacement, f.target)
}

func TestExcludeLabelsConfigFileReplacement(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	next := filepath.Join(dir, "next.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"nodeName":"first","excludeLabels":{"KeyA":["a"]}}`), 0600))
	require.NoError(t, os.WriteFile(next, []byte(`{"nodeName":"second","excludeLabels":{"KeyB":["b"]}}`), 0600))
	fs := &replaceOnCloseFS{Fs: afero.NewOsFs(), target: path, replacement: next}
	viper.SetFs(fs)
	cfg, err := LoadConfig(dir)
	require.NoError(t, err)
	require.True(t, fs.swapped)
	assert.Equal(t, "first", cfg.NodeName)
	assert.Equal(t, map[string][]string{"KeyA": {"a"}}, cfg.ExcludeLabels)
}

func TestExcludeLabelsVirtualViperFilesystem(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	fs := afero.NewMemMapFs()
	require.NoError(t, fs.MkdirAll("/virtual", 0755))
	require.NoError(t, afero.WriteFile(fs, "/virtual/config.json", []byte(`{"nodeName":"node"}`), 0600))
	viper.SetFs(fs)
	cfg, err := LoadConfig("/virtual")
	require.NoError(t, err)
	assert.Equal(t, "node", cfg.NodeName)

	require.NoError(t, afero.WriteFile(fs, "/virtual/config.json", []byte(`{"nodeName":"node","excludeLabels":{"jobName":["a"]}}`), 0600))
	cfg, err = LoadConfig("/virtual")
	require.NoError(t, err)
	assert.Equal(t, map[string][]string{"jobName": {"a"}}, cfg.ExcludeLabels)
}

func TestExcludeLabelsListEnvironmentLeavesOtherKeys(t *testing.T) {
	t.Setenv("EXCLUDELABELS::JOBNAME", "env")
	cfg := loadExcludeLabels(t, `[{"jobName":["file"],"shardIndex":["x"]}]`)
	assert.False(t, cfg.IgnoreContainer("default", "web", map[string]string{"jobName": "file"}))
	assert.True(t, cfg.IgnoreContainer("default", "web", map[string]string{"shardIndex": "x"}))
}

func TestExcludeLabelsListEmptyEnvironmentUsesFile(t *testing.T) {
	t.Setenv("EXCLUDELABELS::JOBNAME", "")
	cfg := loadExcludeLabels(t, `[{"jobName":["file"]}]`)
	assert.True(t, cfg.IgnoreContainer("default", "web", map[string]string{"jobName": "file"}))
}

func TestExcludeLabelsFlattenedOverridesNestedSpelling(t *testing.T) {
	cfg := loadConfigFile(t, `{"excludeLabels":{"jobName":["nested"]},"EXCLUDELABELS::jobname":["flat"]}`)
	assert.Equal(t, map[string][]string{"jobname": {"flat"}}, cfg.ExcludeLabels)
	assert.False(t, cfg.IgnoreContainer("default", "web", map[string]string{"jobName": "nested"}))
}

func TestExcludeLabelsAmbiguousFlattenedCaseDoesNotAddUppercaseExclusion(t *testing.T) {
	cfg := loadConfigFile(t, `{"excludeLabels::jobName":["a"],"excludeLabels::jobname":["b"]}`)
	assert.False(t, cfg.IgnoreContainer("default", "web", map[string]string{"jobName": "a"}))
	assert.NotContains(t, cfg.ExcludeLabels, "jobName")
}

func TestExcludeLabelsExplicitViperOverrideWinsCollisions(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	viper.SetOptions(viper.KeyDelimiter("::"))
	viper.Set("excludeLabels::jobname", []string{"override"})
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"nodeName":"retained","excludeLabels":{"jobName":["a"],"jobname":["b"]}}`), 0600))
	cfg, err := LoadConfig(dir)
	require.NoError(t, err)
	assert.Equal(t, map[string][]string{"jobName": {"override"}, "jobname": {"override"}}, cfg.ExcludeLabels)
	assert.Equal(t, "retained", viper.GetString("nodeName"), "temporary per-key reads must restore the full configuration")
}

func TestExcludeLabelsViperDefaultDoesNotOverrideFileCollisions(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	viper.SetOptions(viper.KeyDelimiter("::"))
	viper.SetDefault("excludeLabels::jobname", []string{"default"})
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"excludeLabels":{"jobName":["a"],"jobname":["b"]}}`), 0600))
	cfg, err := LoadConfig(dir)
	require.NoError(t, err)
	assert.Equal(t, map[string][]string{"jobName": {"a"}, "jobname": {"b"}}, cfg.ExcludeLabels)
}

func TestExcludeLabelsInvalidReplacementWithoutLabels(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	next := filepath.Join(dir, "next.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"nodeName":"first"}`), 0600))
	require.NoError(t, os.WriteFile(next, []byte("{"), 0600))
	fs := &replaceOnCloseFS{Fs: afero.NewOsFs(), target: path, replacement: next}
	viper.SetFs(fs)
	cfg, err := LoadConfig(dir)
	require.NoError(t, err)
	require.True(t, fs.swapped)
	assert.Equal(t, "first", cfg.NodeName)
}

func TestExcludeLabelsListAndFlattened(t *testing.T) {
	t.Run("empty list", func(t *testing.T) {
		cfg := loadConfigFile(t, `{"excludeLabels":[],"excludeLabels::jobName":["flat"]}`)
		assert.Equal(t, map[string][]string{"jobName": {"flat"}}, cfg.ExcludeLabels)
	})
	t.Run("distinct keys", func(t *testing.T) {
		cfg := loadConfigFile(t, `{"nodeName":"node","excludeLabels":[{"shardIndex":["nested"]}],"excludeLabels::jobName":["flat"]}`)
		assert.Equal(t, map[string][]string{"shardIndex": {"nested"}, "jobName": {"flat"}}, cfg.ExcludeLabels)
		assert.Equal(t, "node", viper.GetString("nodeName"))
	})
	t.Run("flattened override", func(t *testing.T) {
		t.Setenv("EXCLUDELABELS::JOBNAME", "env")
		cfg := loadConfigFile(t, `{"excludeLabels":[{"jobName":["nested"]}],"excludeLabels::jobName":["flat"]}`)
		assert.Equal(t, map[string][]string{"jobName": {"env"}}, cfg.ExcludeLabels)
		assert.False(t, cfg.IgnoreContainer("default", "web", map[string]string{"jobName": "nested"}))
	})
	t.Run("different case is a distinct list key", func(t *testing.T) {
		cfg := loadConfigFile(t, `{"excludeLabels":[{"jobname":["worker"]}],"excludeLabels::jobName":["shard"]}`)
		assert.Equal(t, map[string][]string{"jobname": {"worker"}, "jobName": {"shard"}}, cfg.ExcludeLabels)
	})
	t.Run("list override remains unsupported", func(t *testing.T) {
		t.Setenv("EXCLUDELABELS::JOBNAME", "env")
		cfg := loadConfigFile(t, `{"excludeLabels":[{"jobName":["file"]}],"excludeLabels::shardIndex":["flat"]}`)
		assert.Equal(t, map[string][]string{"jobname": {"file"}, "shardIndex": {"flat"}}, cfg.ExcludeLabels)
	})
	t.Run("explicit list replaces the file", func(t *testing.T) {
		for name, file := range map[string]string{
			"mixed":  `{"excludeLabels":[{"jobname":["file"]}],"excludeLabels::shardindex":["flat"]}`,
			"list":   `{"excludeLabels":[{"jobName":["file"]}]}`,
			"object": `{"excludeLabels":{"jobName":["file"]}}`,
			"flat":   `{"excludeLabels::jobName":["file"]}`,
		} {
			t.Run(name, func(t *testing.T) {
				viper.Reset()
				t.Cleanup(viper.Reset)
				viper.Set("excludeLabels", []any{map[string]any{"jobname": []string{"override"}}})
				dir := t.TempDir()
				require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(file), 0600))
				cfg, err := LoadConfig(dir)
				require.NoError(t, err)
				assert.Equal(t, map[string][]string{"jobname": {"override"}}, cfg.ExcludeLabels)
			})
		}
	})
	for name, file := range map[string]string{
		"invalid list value":   `{"excludeLabels":[{"jobName":[{"bad":"value"}]}],"excludeLabels::shardIndex":["flat"]}`,
		"invalid list element": `{"excludeLabels":[5],"excludeLabels::shardIndex":["flat"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			viper.Reset()
			t.Cleanup(viper.Reset)
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(file), 0600))
			_, err := LoadConfig(dir)
			require.Error(t, err)
		})
	}
}

// When Viper is configured to accept empty environment values, restoring a
// list key must not add the file's exclusion under its original casing.
func TestExcludeLabelsListAllowedEmptyEnvironment(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	viper.AllowEmptyEnv(true)
	t.Setenv("EXCLUDELABELS::JOBNAME", "")
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"excludeLabels":[{"jobName":["file"]}]}`), 0600))
	cfg, err := LoadConfig(dir)
	require.NoError(t, err)
	assert.False(t, cfg.IgnoreContainer("default", "web", map[string]string{"jobName": "file"}))
}

// Mixed decoding can drop either half. Exercise both starting maps without
// depending on Go's map iteration order.
func TestExcludeLabelsRecoveryPreservesParsedConfig(t *testing.T) {
	t.Setenv("EXCLUDELABELS::JOBNAME", "env")
	data := []byte(`{"excludeLabels":[{"jobName":["file"]}],"excludeLabels::shardIndex":["flat"]}`)
	for name, decoded := range map[string]map[string][]string{
		"list last": {"jobname": {"file"}},
		"flat last": {"shardindex": {"flat"}},
	} {
		t.Run(name, func(t *testing.T) {
			viper.Reset()
			t.Cleanup(viper.Reset)
			viper.SetOptions(viper.KeyDelimiter("::"))
			viper.SetConfigType("json")
			viper.AutomaticEnv()
			require.NoError(t, viper.MergeConfigMap(map[string]any{"additionalSetting": "kept"}))
			cfg := Config{ExcludeLabels: decoded}
			require.NoError(t, cfg.restoreExcludeLabelKeys(data))
			assert.Equal(t, map[string][]string{"jobname": {"file"}, "shardIndex": {"flat"}}, cfg.ExcludeLabels)
			assert.True(t, viper.InConfig("additionalSetting"), "later presence checks must see the original parsed map")
		})
	}
}

// Force the successful initial decode that has already dropped the bad list.
func TestExcludeLabelsInvalidListAfterFlattenedDecode(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	viper.SetConfigType("json")
	cfg := Config{ExcludeLabels: map[string][]string{"shardindex": {"flat"}}}
	err := cfg.restoreExcludeLabelKeys([]byte(`{"excludeLabels":[5],"excludeLabels::shardIndex":["flat"]}`))
	require.ErrorContains(t, err, "list element 0")
}
