//go:build linux

package filetree

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A new directory can have the inode, the size and the modification time of a deleted one.
func TestDirectoryWithAReusedInode(t *testing.T) {
	now := time.Now()
	node := func(path string, size int64, mtime, birthTime time.Time) *FileNode {
		return &FileNode{Path: path, IsDir: true, Inode: 7, Device: 1, Size: size, Mtime: mtime, BirthTime: birthTime}
	}
	tc := NewTreeComparator()
	old := node("/etc/sudoers.d", 4096, now, now.Add(-time.Hour))
	assert.False(t, tc.couldBeMoveOrRename(old, node("/etc/myapp", 4096, now, now)))
	// the same directory with other entries
	assert.True(t, tc.couldBeMoveOrRename(old, node("/etc/sudoers.old", 8192, now.Add(time.Minute), old.BirthTime)))
	// without a birth time the inode decides
	assert.True(t, tc.couldBeMoveOrRename(old, node("/etc/sudoers.old", 8192, now.Add(time.Minute), time.Time{})))
	other := node("/etc/myapp", 4096, now, time.Time{})
	other.Inode++
	assert.False(t, tc.couldBeMoveOrRename(old, other))
}

func TestBirthTimeStaysWithTheDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a")
	require.NoError(t, os.Mkdir(dir, 0o755))
	inode := func(path string) uint64 {
		tree, err := NewSnapshotManager(10, SnapshotConfig{MaxScanDepth: 1}).CreateSnapshot(path)
		require.NoError(t, err)
		return tree.GetRoot().Inode
	}
	first := birthTime(dir, inode(dir))
	if first.IsZero() {
		t.Skip("the filesystem of the test directory has no birth time")
	}
	assert.True(t, birthTime(dir, inode(dir)+1).IsZero(), "another inode")

	require.NoError(t, os.WriteFile(filepath.Join(dir, "entry"), nil, 0o600))
	require.NoError(t, os.Chtimes(dir, time.Unix(1, 0), time.Unix(1, 0)))
	require.NoError(t, os.Rename(dir, dir+".old"))
	assert.True(t, first.Equal(birthTime(dir+".old", inode(dir+".old"))))

	require.NoError(t, os.RemoveAll(dir+".old"))
	require.NoError(t, os.Mkdir(dir, 0o755))
	assert.False(t, first.Equal(birthTime(dir, inode(dir))))
}
