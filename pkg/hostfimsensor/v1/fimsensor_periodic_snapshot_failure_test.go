//go:build linux

package hostfimsensor

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/hostfimsensor/v1/filetree"
	"github.com/stretchr/testify/require"
)

func TestPeriodicScanKeepsBaselineAfterRejectedSnapshot(t *testing.T) {
	host := t.TempDir()
	dir := filepath.Join(host, "watched")
	require.NoError(t, os.Mkdir(dir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "first"), nil, 0600))
	sm := filetree.NewSnapshotManager(2, filetree.SnapshotConfig{MaxScanDepth: 3, MaxFileSize: 1024})
	before, err := sm.CreateSnapshot(dir)
	require.NoError(t, err)

	sensor := &HostFimSensorPeriodic{
		hostPath:           host,
		config:             HostFimConfig{PathConfigs: []HostFimPathConfig{{Path: "watched", OnRemove: true}}},
		directorySnapshots: map[string]*filetree.SnapshotManager{"watched": sm},
		comparator:         filetree.NewTreeComparator(),
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "second"), nil, 0600))
	require.NoError(t, sensor.performScan())
	require.Same(t, before, sm.GetCurrentSnapshot())
}

func TestPeriodicStartRetriesAfterRejectedRoot(t *testing.T) {
	host := t.TempDir()
	root := filepath.Join(host, "etc")
	require.NoError(t, os.Symlink(t.TempDir(), root))
	sensor := unreadableTestSensor(host, 100)
	sensor.config.DedupConfig = HostFimDedupConfig{DedupEnabled: true, DedupTimeWindow: time.Hour, MaxCacheSize: 100}
	t.Cleanup(sensor.Stop)

	require.ErrorContains(t, sensor.Start(), "is a symlink and following is disabled")
	require.Nil(t, sensor.dedupCache, "a failed start must not launch the expiring cache")
	require.Nil(t, sensor.batchCollector)

	require.NoError(t, os.Remove(root))
	require.NoError(t, os.Mkdir(root, 0755))
	require.NoError(t, sensor.Start())
	require.NotNil(t, sensor.dedupCache)
	require.NoError(t, os.WriteFile(filepath.Join(root, "file"), []byte("data"), 0600))
	require.Equal(t, []string{"create /etc/file"}, newEvents(t, sensor))
}
