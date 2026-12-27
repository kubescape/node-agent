package filetree

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// changesBetween scans root, runs change, scans again and returns
// "type old path -> new path" for each reported change, without root.
func changesBetween(t *testing.T, root string, change func()) []string {
	t.Helper()
	sm := NewSnapshotManager(1000, SnapshotConfig{MaxScanDepth: 10, MaxFileSize: 1 << 20})
	before, err := sm.CreateSnapshot(root)
	require.NoError(t, err)
	change()
	after, err := sm.CreateSnapshot(root)
	require.NoError(t, err)

	path := func(node *FileNode) string {
		if node == nil {
			return "-"
		}
		rel, err := filepath.Rel(root, node.Path)
		require.NoError(t, err)
		return rel
	}
	var got []string
	for _, c := range NewTreeComparator().CompareSnapshots(before, after) {
		got = append(got, string(c.Type)+" "+path(c.OldNode)+" -> "+path(c.NewNode))
	}
	return got
}

// oldDirectory creates a directory that was last changed an hour ago.
func oldDirectory(t *testing.T, path string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(path, 0o755))
	past := time.Now().Add(-time.Hour)
	require.NoError(t, os.Chtimes(path, past, past))
}

func TestDeletedAndCreatedDirectoriesAreNotAMove(t *testing.T) {
	root := t.TempDir()
	oldDirectory(t, filepath.Join(root, "sudoers.d"))

	got := changesBetween(t, root, func() {
		// in this order the new directory cannot get the inode of the old one
		require.NoError(t, os.Mkdir(filepath.Join(root, "myapp"), 0o755))
		require.NoError(t, os.Remove(filepath.Join(root, "sudoers.d")))
	})

	assert.ElementsMatch(t, []string{"delete sudoers.d -> -", "create - -> myapp"}, got)
}

func TestMovedAndRenamedDirectories(t *testing.T) {
	root := t.TempDir()
	oldDirectory(t, filepath.Join(root, "conf"))
	oldDirectory(t, filepath.Join(root, "a", "plugins"))
	oldDirectory(t, filepath.Join(root, "b"))

	got := changesBetween(t, root, func() {
		require.NoError(t, os.Rename(filepath.Join(root, "conf"), filepath.Join(root, "conf.old")))
		require.NoError(t, os.Rename(filepath.Join(root, "a", "plugins"), filepath.Join(root, "b", "plugins")))
	})

	assert.ElementsMatch(t, []string{"rename conf -> conf.old", "move a/plugins -> b/plugins"}, got)
}
