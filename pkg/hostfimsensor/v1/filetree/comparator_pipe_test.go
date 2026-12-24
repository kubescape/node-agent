package filetree

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A pipe without a writer must not block the scan, and a file that is replaced after the scan has
// no hash. Other files are hashed as before.
func TestPipesAreNotHashed(t *testing.T) {
	root := t.TempDir()
	sm := NewSnapshotManager(1000, SnapshotConfig{MaxScanDepth: 10, MaxFileSize: 1 << 20})
	before, err := sm.CreateSnapshot(root)
	require.NoError(t, err)
	pipe := filepath.Join(root, "pipe")
	require.NoError(t, syscall.Mkfifo(pipe, 0o600))
	for _, name := range []string{"file", "to-pipe", "to-symlink", "to-file", "same-inode"} {
		require.NoError(t, os.WriteFile(filepath.Join(root, name), []byte("x"), 0o600))
	}
	after, err := sm.CreateSnapshot(root)
	require.NoError(t, err)
	other := t.TempDir()
	for _, name := range []string{"target", "new"} {
		require.NoError(t, os.WriteFile(filepath.Join(other, name), []byte("y"), 0o600))
	}
	require.NoError(t, os.Remove(filepath.Join(root, "to-pipe")))
	require.NoError(t, syscall.Mkfifo(filepath.Join(root, "to-pipe"), 0o600))
	require.NoError(t, os.Remove(filepath.Join(root, "to-symlink")))
	require.NoError(t, os.Symlink(filepath.Join(other, "target"), filepath.Join(root, "to-symlink")))
	require.NoError(t, os.Rename(filepath.Join(other, "new"), filepath.Join(root, "to-file")))

	// a file in the inode of the scanned one
	require.NoError(t, os.WriteFile(filepath.Join(root, "same-inode"), []byte("yy"), 0o600))

	hashes := make(chan map[string]string, 1)
	go func() {
		tc := NewTreeComparator()
		got := map[string]string{}
		for _, event := range tc.ConvertToFimEvents(tc.CompareSnapshots(before, after), root) {
			got[event.GetPath()] = event.GetFileHash()
		}
		hashes <- got
	}()
	select {
	case got := <-hashes:
		assert.Equal(t, map[string]string{
			"/pipe":       "",
			"/to-pipe":    "",
			"/to-symlink": "",
			"/to-file":    "",
			"/same-inode": "",
			"/file":       "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881",
		}, got)
	case <-time.After(5 * time.Second):
		t.Fatal("the pipe blocks the scan")
	}
}
