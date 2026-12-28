package filetree

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPeriodicSnapshotPrefixReplacement(t *testing.T) {
	base := t.TempDir()
	parent := filepath.Join(base, "prefix")
	root := filepath.Join(parent, "watched")
	require.NoError(t, os.MkdirAll(root, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "entry"), []byte("original"), 0600))
	sm := NewSnapshotManager(100, SnapshotConfig{MaxScanDepth: 3, MaxFileSize: 1024})
	tree, err := sm.CreateSnapshot(root)
	require.NoError(t, err)
	entry := tree.FindNode("entry")
	require.NotNil(t, entry)
	change := &FileChange{Type: ChangeTypeCreate, NewNode: entry}
	comparator := NewTreeComparator()
	require.NotEmpty(t, comparator.convertChangeToFimEvent(change, "").GetFileHash())

	// Replace an intermediate directory after sampling but before hashing.
	// Point at the same inode so an inode check alone cannot pass the test.
	moved := parent + "-moved"
	require.NoError(t, os.Rename(parent, moved))
	require.NoError(t, os.Symlink(moved, parent))
	assert.Empty(t, comparator.convertChangeToFimEvent(change, "").GetFileHash())

	_, err = sm.CreateSnapshot(root)
	require.Error(t, err, "must not follow a symlink in the configured prefix")
	require.Same(t, tree, sm.GetCurrentSnapshot(), "the rejected scan keeps the previous baseline")
}

func TestPeriodicSnapshotSymlinkSetting(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(root, "dir"), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "dir", "entry"), []byte("data"), 0600))
	require.NoError(t, os.Symlink("dir", filepath.Join(root, "link")))
	for _, follow := range []bool{false, true} {
		sm := NewSnapshotManager(100, SnapshotConfig{MaxScanDepth: 3, MaxFileSize: 1024, FollowSymlinks: follow})
		tree, err := sm.CreateSnapshot(root)
		require.NoError(t, err)
		entry := tree.FindNode("link/entry")
		if !follow {
			require.Nil(t, entry)
			continue
		}
		require.NotNil(t, entry)
		change := &FileChange{Type: ChangeTypeCreate, NewNode: entry}
		require.NotEmpty(t, NewTreeComparator().convertChangeToFimEvent(change, "").GetFileHash())
	}
}

// Following a link intentionally must not let a later replacement of an
// ancestor redirect the hash lookup, even when the target file has the same inode.
func TestPeriodicSnapshotReplacedDirectoryWithSymlinkFollowing(t *testing.T) {
	root := t.TempDir()
	originalDir := filepath.Join(root, "dir")
	require.NoError(t, os.Mkdir(originalDir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(originalDir, "file"), []byte("content"), 0600))
	sm := NewSnapshotManager(100, SnapshotConfig{MaxScanDepth: 3, MaxFileSize: 1024, FollowSymlinks: true})
	tree, err := sm.CreateSnapshot(root)
	require.NoError(t, err)
	entry := tree.FindNode("dir/file")
	require.NotNil(t, entry)
	event := &FileChange{Type: ChangeTypeCreate, NewNode: entry}
	tc := NewTreeComparator()
	require.NotEmpty(t, tc.convertChangeToFimEvent(event, "").GetFileHash())

	outside := t.TempDir()
	require.NoError(t, os.Link(filepath.Join(originalDir, "file"), filepath.Join(outside, "file")))
	require.NoError(t, os.Rename(originalDir, filepath.Join(root, "old")))
	require.NoError(t, os.Symlink(outside, originalDir))
	require.Empty(t, tc.convertChangeToFimEvent(event, "").GetFileHash())
}

func TestPeriodicSnapshotChangedFileIsNotHashed(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "file")
	require.NoError(t, os.WriteFile(file, []byte("before"), 0600))
	sm := NewSnapshotManager(100, SnapshotConfig{MaxScanDepth: 3, MaxFileSize: 1024})
	tree, err := sm.CreateSnapshot(root)
	require.NoError(t, err)
	entry := tree.FindNode("file")
	require.NotNil(t, entry)
	change := &FileChange{Type: ChangeTypeCreate, NewNode: entry}
	comparator := NewTreeComparator()
	require.NotEmpty(t, comparator.convertChangeToFimEvent(change, "").GetFileHash())
	require.NoError(t, os.WriteFile(file, []byte("content changed after the sample"), 0600))
	require.Empty(t, comparator.convertChangeToFimEvent(change, "").GetFileHash())
}
