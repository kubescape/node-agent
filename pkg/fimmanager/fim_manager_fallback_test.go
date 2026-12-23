//go:build linux

package fimmanager

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/exporters"
	"github.com/kubescape/node-agent/pkg/hostfimsensor"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recordingExporter struct {
	exporters.ExporterMock
	events chan string
}

func (r *recordingExporter) SendFimAlerts(events []hostfimsensor.FimEvent) {
	for _, event := range events {
		r.events <- string(event.GetEventType()) + " " + event.GetPath()
	}
}

// The default backend is fanotify. FIM must report changes with it, also where
// fanotify cannot be used.
func TestFIMReportsChangesWithTheDefaultBackend(t *testing.T) {
	hostRoot := t.TempDir()
	t.Setenv("HOST_ROOT", hostRoot)
	require.NoError(t, os.Mkdir(filepath.Join(hostRoot, "etc"), 0o755))

	viper.Reset()
	t.Cleanup(viper.Reset)
	configDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(configDir, "config.json"), []byte(`{
		"fimEnabled": true,
		"fim": {
			"directories": [{"path": "/etc", "onCreate": true, "onChange": true, "onRemove": true}],
			"batchConfig": {"maxBatchSize": 1},
			"periodicConfig": {"scanInterval": "50ms"}
		}
	}`), 0o644))
	cfg, err := config.LoadConfig(configDir)
	require.NoError(t, err)
	require.Equal(t, hostfimsensor.FimBackendFanotify, cfg.FIM.BackendConfig.BackendType)

	exporter := &recordingExporter{events: make(chan string, 100)}
	manager, err := NewFIMManager(cfg, "test-cluster", exporter, nil)
	require.NoError(t, err)
	require.NoError(t, manager.Start(context.Background()))
	defer manager.Stop()
	assert.True(t, manager.IsRunning())

	require.NoError(t, os.WriteFile(filepath.Join(hostRoot, "etc", "passwd"), []byte("x"), 0o644))
	select {
	case event := <-exporter.events:
		assert.Equal(t, "create /etc/passwd", event)
	case <-time.After(10 * time.Second):
		t.Fatal("no FIM event")
	}
}
