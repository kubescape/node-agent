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

// A pipe without a writer must not block the scan. Other files are hashed as before.
func TestPipesAreNotHashed(t *testing.T) {
	root := t.TempDir()
	sm := NewSnapshotManager(1000, SnapshotConfig{MaxScanDepth: 10, MaxFileSize: 1 << 20})
	before, err := sm.CreateSnapshot(root)
	require.NoError(t, err)
	pipe := filepath.Join(root, "pipe")
	require.NoError(t, syscall.Mkfifo(pipe, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(root, "file"), []byte("x"), 0o600))
	after, err := sm.CreateSnapshot(root)
	require.NoError(t, err)

	hashes := make(chan map[string]string, 1)
	go func() {
		tc := NewTreeComparator()
		got := map[string]string{"swapped": tc.calculateFileHash(pipe)}
		for _, event := range tc.ConvertToFimEvents(tc.CompareSnapshots(before, after), root) {
			got[event.GetPath()] = event.GetFileHash()
		}
		hashes <- got
	}()
	select {
	case got := <-hashes:
		assert.Equal(t, map[string]string{
			"swapped": "",
			"/pipe":   "",
			"/file":   "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881",
		}, got)
	case <-time.After(5 * time.Second):
		t.Fatal("the pipe blocks the scan")
	}
}
