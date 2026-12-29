package config

import (
	"os"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestLoadAlertMetricLabels(t *testing.T) {
	for _, tt := range []struct {
		name, content, env string
		want               []string
		wantErr            bool
	}{
		{name: "omitted", content: `{}`, want: []string{}},
		{name: "empty array", content: `{"alertMetricLabels":[]}`, want: []string{}},
		{
			name:    "json valid labels",
			content: `{"alertMetricLabels":["target_namespace","target_container"]}`,
			want:    []string{"target_namespace", "target_container"},
		},
		{
			name:    "json deduplicates and trims",
			content: `{"alertMetricLabels":[" target_namespace ","target_namespace"]}`,
			want:    []string{"target_namespace"},
		},
		{
			name:    "empty environment preserves file",
			content: `{"alertMetricLabels":["target_namespace"]}`,
			env:     "",
			want:    []string{"target_namespace"},
		},
		{
			name:    "environment overrides file",
			content: `{"alertMetricLabels":["target_namespace"]}`,
			env:     "target_container",
			want:    []string{"target_container"},
		},
		{
			name:    "comma-separated environment with spaces",
			content: `{}`,
			env:     "target_namespace, target_container",
			want:    []string{"target_namespace", "target_container"},
		},
		{
			name:    "unknown json label rejected",
			content: `{"alertMetricLabels":["target_pod"]}`,
			wantErr: true,
		},
		{
			name:    "empty json element rejected",
			content: `{"alertMetricLabels":[""]}`,
			wantErr: true,
		},
		{
			name:    "unknown environment label rejected",
			content: `{}`,
			env:     "target_namespace,unknown",
			wantErr: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			viper.Reset()
			t.Cleanup(viper.Reset)
			t.Setenv("ALERTMETRICLABELS", tt.env)
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(dir+"/config.json", []byte(tt.content), 0600))
			cfg, err := LoadConfig(dir)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, cfg.AlertMetricLabels)
		})
	}
}
