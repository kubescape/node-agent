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

func TestPeriodicDedupKeepsStaggeredAttributeObservations(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(*testing.T, string)
	}{
		{"second mode change", func(t *testing.T, path string) {
			require.NoError(t, os.Chmod(path, 0660))
		}},
		{"owner change", func(t *testing.T, path string) {
			if os.Geteuid() != 0 {
				t.Skip("changing owner requires root")
			}
			require.NoError(t, os.Chown(path, 1234, -1))
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			host := t.TempDir()
			outer := filepath.Join(host, "etc")
			inner := filepath.Join(outer, "nested")
			require.NoError(t, os.MkdirAll(inner, 0755))
			file := filepath.Join(inner, "file")
			require.NoError(t, os.WriteFile(file, []byte("test"), 0600))

			cfg := filetree.SnapshotConfig{MaxScanDepth: 10, MaxFileSize: 1 << 20}
			outerSnapshots := filetree.NewSnapshotManager(100, cfg)
			innerSnapshots := filetree.NewSnapshotManager(100, cfg)
			outerBefore, err := outerSnapshots.CreateSnapshot(outer)
			require.NoError(t, err)
			innerBefore, err := innerSnapshots.CreateSnapshot(inner)
			require.NoError(t, err)
			require.NoError(t, os.Chmod(file, 0640))
			outerAfter, err := outerSnapshots.CreateSnapshot(outer)
			require.NoError(t, err)
			tt.change(t, file)
			innerAfter, err := innerSnapshots.CreateSnapshot(inner)
			require.NoError(t, err)

			comparator := filetree.NewTreeComparator()
			first := comparator.CompareSnapshots(outerBefore, outerAfter)
			second := comparator.CompareSnapshots(innerBefore, innerAfter)
			require.Len(t, first, 1)
			require.Len(t, second, 1)
			sensor := &HostFimSensorPeriodic{
				hostPath: host, comparator: comparator,
				batchCollector: newBatchCollector(nil, 100, time.Hour),
				dedupCache:     newDedupCache(time.Hour, 100),
				scanEvents:     make(map[string]struct{}),
			}
			pathCfg := HostFimPathConfig{OnChmod: true}
			sensor.reportChange(first[0], pathCfg)
			sensor.reportChange(second[0], pathCfg)
			sensor.reportChange(second[0], pathCfg) // same observation from another root
			events := sensor.batchCollector.currentBatch
			require.Len(t, events, 2, "distinct attributes must be reported; exact duplicates must be suppressed")
			require.Equal(t, events[0].GetPath(), events[1].GetPath())
			if tt.name == "owner change" {
				require.NotEqual(t, events[0].GetUid(), events[1].GetUid())
			} else {
				require.NotEqual(t, events[0].GetMode(), events[1].GetMode())
			}
		})
	}
}
