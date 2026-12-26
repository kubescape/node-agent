//go:build linux

package filetree

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// The changes are made on disk, so that both snapshots contain what the kernel reports.
func TestStatusChangeTimeOfAFileOnDisk(t *testing.T) {
	modified := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	write := func(t *testing.T, path string) {
		require.NoError(t, os.WriteFile(path, []byte("port=2"), 0o600))
	}
	restore := func(t *testing.T, path string) {
		require.NoError(t, os.Chtimes(path, modified, modified))
	}
	link := func(t *testing.T, path string) {
		require.NoError(t, os.Link(path, filepath.Join(filepath.Dir(filepath.Dir(path)), "link")))
	}
	chmod := func(t *testing.T, path string) {
		require.NoError(t, os.Chmod(path, 0o644))
	}
	setAttribute := func(t *testing.T, path string) {
		err := unix.Setxattr(path, "user.test", []byte("x"), 0)
		if errors.Is(err, unix.ENOTSUP) {
			t.Skip("the filesystem of the test directory has no extended attributes")
		}
		require.NoError(t, err)
	}
	replace := func(t *testing.T, path string) {
		require.NoError(t, os.WriteFile(path+".new", []byte("port=2"), 0o600))
		require.NoError(t, os.Rename(path+".new", path))
	}
	read := func(t *testing.T, path string) {
		_, err := os.ReadFile(path)
		require.NoError(t, err)
	}
	tests := []struct {
		name    string
		changes []func(*testing.T, string)
		want    []ChangeType
	}{
		{"read", []func(*testing.T, string){read}, nil},
		{"written, same size", []func(*testing.T, string){write}, []ChangeType{ChangeTypeModify}},
		{"written, same size, old modification time restored", []func(*testing.T, string){write, restore}, []ChangeType{ChangeTypeModify}},
		{"extended attribute", []func(*testing.T, string){setAttribute}, []ChangeType{ChangeTypeModify}},
		{"chmod", []func(*testing.T, string){chmod}, []ChangeType{ChangeTypeChmod}},
		{"hard link outside the directory", []func(*testing.T, string){link}, []ChangeType{ChangeTypeChmod}},
		{"hard link, written, old modification time restored", []func(*testing.T, string){link, write, restore}, []ChangeType{ChangeTypeChmod}},
		{"replaced by another file", []func(*testing.T, string){replace}, []ChangeType{ChangeTypeModify}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "etc")
			require.NoError(t, os.Mkdir(root, 0o755))
			path := filepath.Join(root, "app.conf")
			require.NoError(t, os.WriteFile(path, []byte("port=1"), 0o600))
			restore(t, path)

			sm := NewSnapshotManager(1000, SnapshotConfig{MaxScanDepth: 10, MaxFileSize: 1 << 20})
			before, err := sm.CreateSnapshot(root)
			require.NoError(t, err)
			waitForNewChangeTime(t, before.FindNode("app.conf").Ctime)
			for _, change := range tt.changes {
				change(t, path)
			}
			after, err := sm.CreateSnapshot(root)
			require.NoError(t, err)

			var got []ChangeType
			for _, change := range NewTreeComparator().CompareSnapshots(before, after) {
				got = append(got, change.Type)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

// waitForNewChangeTime waits until the filesystem gives a later status change time than last. The
// kernel clock for it moves only every few milliseconds.
func waitForNewChangeTime(t *testing.T, last time.Time) {
	path := filepath.Join(t.TempDir(), "clock")
	require.Eventually(t, func() bool {
		require.NoError(t, os.WriteFile(path, nil, 0o600))
		info, err := os.Stat(path)
		require.NoError(t, err)
		return info.ModTime().After(last)
	}, 5*time.Second, time.Millisecond)
}
