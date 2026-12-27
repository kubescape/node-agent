//go:build linux

package hostfimsensor

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	fimtypes "github.com/kubescape/node-agent/pkg/hostfimsensor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An event must name the file that changed, also when its directory was renamed and another
// directory with a file of the same name is at the configured path.
func TestFanotifyWatchedPathIsRenamed(t *testing.T) {
	requireFanotify(t)
	for _, tt := range []struct {
		name    string
		path    string
		change  func(t *testing.T, host string)
		changed string // the file that is written, relative to host
		want    []string
	}{
		{"directory renamed and replaced", "/etc/watched", func(t *testing.T, host string) {
			require.NoError(t, os.Rename(filepath.Join(host, "etc/watched"), filepath.Join(host, "etc/renamed")))
			require.NoError(t, os.Mkdir(filepath.Join(host, "etc/watched"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(host, "etc/watched/a"), []byte("replacement"), 0o640))
		}, "etc/renamed/a", []string{"change /etc/renamed/a"}},
		{"directory renamed", "/etc/watched", func(t *testing.T, host string) {
			require.NoError(t, os.Rename(filepath.Join(host, "etc/watched"), filepath.Join(host, "etc/renamed")))
		}, "etc/renamed/a", []string{"change /etc/renamed/a"}},
		{"renamed to a name with the suffix of a deleted file", "/etc/watched", func(t *testing.T, host string) {
			require.NoError(t, os.Rename(filepath.Join(host, "etc/watched"), filepath.Join(host, "etc/x (deleted)")))
		}, "etc/x (deleted)/a", []string{"change /etc/x (deleted)/a"}},
		{"parent directory renamed and replaced", "/etc/watched", func(t *testing.T, host string) {
			require.NoError(t, os.Rename(filepath.Join(host, "etc"), filepath.Join(host, "etc.old")))
			require.NoError(t, os.MkdirAll(filepath.Join(host, "etc/watched"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(host, "etc/watched/a"), []byte("replacement"), 0o640))
		}, "etc.old/watched/a", []string{"change /etc.old/watched/a"}},
		{"symlink points to another directory", "/link", func(t *testing.T, host string) {
			require.NoError(t, os.Mkdir(filepath.Join(host, "other"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(host, "other/a"), []byte("replacement"), 0o640))
			require.NoError(t, os.Remove(filepath.Join(host, "link")))
			require.NoError(t, os.Symlink("other", filepath.Join(host, "link")))
		}, "etc/watched/a", []string{"change /etc/watched/a"}},
		{"nothing renamed, through a symlink", "/link", func(*testing.T, string) {}, "etc/watched/a", []string{"change /link/a"}},
		{"file renamed and replaced", "/etc/watched/a", func(t *testing.T, host string) {
			require.NoError(t, os.Rename(filepath.Join(host, "etc/watched/a"), filepath.Join(host, "etc/watched/a.old")))
			require.NoError(t, os.WriteFile(filepath.Join(host, "etc/watched/a"), []byte("replacement"), 0o640))
		}, "etc/watched/a.old", []string{"change /etc/watched/a.old"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			host := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(host, "etc/watched"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(host, "etc/watched/a"), []byte("a"), 0o600))
			require.NoError(t, os.Symlink("etc/watched", filepath.Join(host, "link")))
			recorder := &fimEventRecorder{events: make(chan fimtypes.FimEvent, 100)}
			sensor := NewHostFimSensorFanotifyWithConfig(host, []HostFimPathConfig{{Path: tt.path, OnChange: true}},
				recorder, HostFimBatchConfig{MaxBatchSize: 1, BatchTimeout: time.Second}, HostFimDedupConfig{})
			require.NoError(t, sensor.Start())
			defer sensor.Stop()

			tt.change(t, host)
			file, err := os.OpenFile(filepath.Join(host, tt.changed), os.O_WRONLY|os.O_APPEND, 0)
			require.NoError(t, err)
			_, err = file.WriteString("b")
			require.NoError(t, err)
			info, err := file.Stat()
			require.NoError(t, err)
			require.NoError(t, file.Close())

			select {
			case event := <-recorder.events:
				t.Logf("%s: [%s %s] inode of the changed file: %v, mode %o", tt.name, event.GetEventType(), event.GetPath(),
					event.GetFileInode() == info.Sys().(*syscall.Stat_t).Ino, event.GetMode()&0o777)
				assert.Equal(t, tt.want, []string{string(event.GetEventType()) + " " + event.GetPath()})
				assert.Equal(t, info.Sys().(*syscall.Stat_t).Ino, event.GetFileInode())
				assert.Equal(t, uint32(0o600), event.GetMode()&0o777)
			case <-time.After(5 * time.Second):
				t.Fatal("no FIM event")
			}
		})
	}
}

// The events of a deleted directory are often read when the directory is already gone.
func TestFanotifyWatchedDirectoryIsDeleted(t *testing.T) {
	requireFanotify(t)
	host := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(host, "watched"), 0o755))
	want := map[string]bool{}
	for _, name := range []string{"a", "b", "c", "d", "e", "f"} {
		require.NoError(t, os.WriteFile(filepath.Join(host, "watched", name), nil, 0o600))
		want["/watched/"+name] = true
	}
	recorder := &fimEventRecorder{events: make(chan fimtypes.FimEvent, 100)}
	sensor := NewHostFimSensorFanotifyWithConfig(host, []HostFimPathConfig{{Path: "/watched", OnRemove: true}},
		recorder, HostFimBatchConfig{MaxBatchSize: 1, BatchTimeout: time.Second}, HostFimDedupConfig{})
	require.NoError(t, sensor.Start())
	defer sensor.Stop()

	require.NoError(t, os.RemoveAll(filepath.Join(host, "watched")))
	for len(want) > 0 {
		select {
		case event := <-recorder.events:
			assert.Equal(t, fimtypes.FimEventTypeRemove, event.GetEventType())
			assert.Contains(t, want, event.GetPath())
			delete(want, event.GetPath())
		case <-time.After(5 * time.Second):
			t.Fatalf("no FIM event for %v", want)
		}
	}
}
