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
	shadow := filepath.Join(hostRoot, "etc", "shadow")
	require.NoError(t, os.WriteFile(shadow, []byte("a"), 0o600))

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

	next := func() string {
		select {
		case event := <-exporter.events:
			return event
		case <-time.After(10 * time.Second):
			t.Fatal("no FIM event")
			return ""
		}
	}
	// a write in the same second that keeps the size is a change, not a move
	file, err := os.OpenFile(shadow, os.O_WRONLY, 0)
	require.NoError(t, err)
	_, err = file.Write([]byte("b"))
	require.NoError(t, err)
	require.NoError(t, file.Close())
	assert.Equal(t, "change /etc/shadow", next())

	require.NoError(t, os.WriteFile(filepath.Join(hostRoot, "etc", "passwd"), nil, 0o644))
	assert.Equal(t, "create /etc/passwd", next())
}
