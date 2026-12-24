//go:build linux

package hostfimsensor

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/exporters"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A directory can be moved and get or lose an entry between two scans. Each change must pass the
// filter of the path configuration.
func TestPeriodicDirectoryChangesPassTheFilter(t *testing.T) {
	rename := func(t *testing.T, from, to string) { require.NoError(t, os.Rename(from, to)) }
	for _, tt := range []struct {
		name   string
		path   HostFimPathConfig
		change func(t *testing.T, etc string)
		want   []string
	}{
		{"renamed, entry added, onRename", HostFimPathConfig{OnRename: true}, func(t *testing.T, etc string) {
			rename(t, filepath.Join(etc, "sudoers.d"), filepath.Join(etc, "sudoers.old"))
			require.NoError(t, os.WriteFile(filepath.Join(etc, "sudoers.old", "new"), nil, 0o600))
		}, []string{"rename /etc/sudoers.old"}},
		{"renamed, entry removed, onRename", HostFimPathConfig{OnRename: true}, func(t *testing.T, etc string) {
			require.NoError(t, os.Remove(filepath.Join(etc, "sudoers.d", "admins")))
			rename(t, filepath.Join(etc, "sudoers.d"), filepath.Join(etc, "sudoers.old"))
		}, []string{"rename /etc/sudoers.old"}},
		{"moved, entry added, onMove", HostFimPathConfig{OnMove: true}, func(t *testing.T, etc string) {
			rename(t, filepath.Join(etc, "sudoers.d"), filepath.Join(etc, "backup", "sudoers.d"))
			require.NoError(t, os.WriteFile(filepath.Join(etc, "backup", "sudoers.d", "new"), nil, 0o600))
		}, []string{"move /etc/backup/sudoers.d", "move /etc/backup/sudoers.d/admins"}},
		{"deleted, other one created, onRemove", HostFimPathConfig{OnRemove: true}, func(t *testing.T, etc string) {
			require.NoError(t, os.Mkdir(filepath.Join(etc, "myapp"), 0o755))
			require.NoError(t, os.RemoveAll(filepath.Join(etc, "sudoers.d")))
		}, []string{"remove /etc/sudoers.d", "remove /etc/sudoers.d/admins"}},
		{"deleted, other one created, onRename and onMove", HostFimPathConfig{OnRename: true, OnMove: true}, func(t *testing.T, etc string) {
			require.NoError(t, os.Mkdir(filepath.Join(etc, "myapp"), 0o755))
			require.NoError(t, os.RemoveAll(filepath.Join(etc, "sudoers.d")))
		}, []string{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			hostPath := t.TempDir()
			etc := filepath.Join(hostPath, "etc")
			require.NoError(t, os.MkdirAll(filepath.Join(etc, "sudoers.d"), 0o755))
			require.NoError(t, os.Mkdir(filepath.Join(etc, "backup"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(etc, "sudoers.d", "admins"), []byte("x"), 0o600))

			tt.path.Path = "/etc"
			periodicConfig := DefaultPeriodicConfig()
			periodicConfig.ScanInterval = time.Hour
			sensor := NewHostFimSensorPeriodic(hostPath, HostFimConfig{
				BackendConfig:  HostFimBackendConfig{BackendType: FimBackendPeriodic},
				PathConfigs:    []HostFimPathConfig{tt.path},
				BatchConfig:    HostFimBatchConfig{MaxBatchSize: 1000, BatchTimeout: time.Hour},
				PeriodicConfig: &periodicConfig,
			}, &exporters.ExporterMock{}).(*HostFimSensorPeriodic)
			require.NoError(t, sensor.Start())
			defer sensor.Stop()

			tt.change(t, etc)
			require.NoError(t, sensor.performScan())

			sensor.batchCollector.mu.Lock()
			defer sensor.batchCollector.mu.Unlock()
			got := []string{}
			for _, event := range sensor.batchCollector.currentBatch {
				got = append(got, string(event.GetEventType())+" "+event.GetPath())
			}
			t.Logf("%s: %q", tt.name, got)
			assert.ElementsMatch(t, tt.want, got)
		})
	}
}
