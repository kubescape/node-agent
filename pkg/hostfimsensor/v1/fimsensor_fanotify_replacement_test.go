//go:build linux

package hostfimsensor

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	fimtypes "github.com/kubescape/node-agent/pkg/hostfimsensor"
	"github.com/opcoder0/fanotify"
	"github.com/stretchr/testify/require"
)

func TestFanotifyReplacementWithoutOldEvents(t *testing.T) {
	requireFanotify(t)
	for _, kind := range []string{"file", "directory", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			host := t.TempDir()
			watched := filepath.Join(host, "watched")
			next := filepath.Join(host, "next")
			target := watched
			want := "/watched"
			for _, path := range []string{watched, next} {
				switch kind {
				case "directory":
					require.NoError(t, os.Mkdir(path, 0755))
					require.NoError(t, os.WriteFile(filepath.Join(path, "file"), nil, 0600))
					target = filepath.Join(watched, "file")
					want = "/watched/file"
				case "symlink":
					require.NoError(t, os.WriteFile(path+".data", nil, 0600))
					require.NoError(t, os.Symlink(path+".data", path))
				default:
					require.NoError(t, os.WriteFile(path, nil, 0600))
				}
			}

			recorder := &fimEventRecorder{events: make(chan fimtypes.FimEvent, 100)}
			sensor := NewHostFimSensorFanotifyWithConfig(host, []HostFimPathConfig{{Path: "/watched", OnChange: true}},
				recorder, HostFimBatchConfig{MaxBatchSize: 1, BatchTimeout: time.Second}, HostFimDedupConfig{})
			require.NoError(t, sensor.Start())
			defer sensor.Stop()
			if kind == "directory" {
				require.NoError(t, os.Rename(watched, watched+".old"))
			}
			require.NoError(t, os.Rename(next, watched))

			// Only write to the successor. Nothing arrives on the original mark.
			require.Eventually(t, func() bool {
				if err := os.WriteFile(target, []byte("new"), 0600); err != nil {
					t.Error(err)
					return false
				}
				select {
				case event := <-recorder.events:
					return event.GetEventType() == fimtypes.FimEventTypeChange && event.GetPath() == want
				default:
					return false
				}
			}, 4*time.Second, 50*time.Millisecond)
		})
	}
}

// A missing configured path must be retried without an event on the old mark.
func TestFanotifyWatchMissingPathAndRecovery(t *testing.T) {
	requireFanotify(t)
	host := t.TempDir()
	watched := filepath.Join(host, "watched")
	recorder := &fimEventRecorder{events: make(chan fimtypes.FimEvent, 100)}
	sensor := NewHostFimSensorFanotifyWithConfig(host, []HostFimPathConfig{{Path: "/watched", OnChange: true}},
		recorder, HostFimBatchConfig{MaxBatchSize: 1, BatchTimeout: time.Second}, HostFimDedupConfig{})
	require.NoError(t, sensor.Start())
	defer sensor.Stop()

	expectChange := func(contents string) {
		t.Helper()
		info, err := os.Stat(watched)
		require.NoError(t, err)
		stat := info.Sys().(*syscall.Stat_t)
		require.Eventually(t, func() bool {
			if err := os.WriteFile(watched, []byte(contents), 0600); err != nil {
				t.Error(err)
				return false
			}
			select {
			case event := <-recorder.events:
				return event.GetEventType() == fimtypes.FimEventTypeChange && event.GetPath() == "/watched" &&
					event.GetFileInode() == stat.Ino && event.GetFileDevice() == uint64(stat.Dev)
			default:
				return false
			}
		}, 4*time.Second, 50*time.Millisecond)
	}
	require.NoError(t, os.WriteFile(watched, nil, 0600))
	expectChange("first")
	require.NoError(t, os.Rename(watched, watched+".old"))
	require.NoError(t, os.WriteFile(watched, nil, 0600))
	expectChange("second")
}

// Retire with queued events before the reader has had a chance to run.
func TestFanotifyRetirementDrainsQueuedEvents(t *testing.T) {
	requireFanotify(t)
	dir := t.TempDir()
	listener, err := newFanotifyListener(dir, fanotify.FileCreated)
	require.NoError(t, err)
	defer listener.release()
	defer listener.close()
	for _, name := range []string{"first", "second"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), nil, 0600))
	}
	listener.retire()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "later"), nil, 0600))
	var names []string
	listener.run(func(event fanotify.Event) { names = append(names, event.FileName) })
	require.ElementsMatch(t, []string{"first", "second"}, names)
}
