//go:build linux

package hostfimsensor

import (
	"os"
	"path/filepath"
	"testing"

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
