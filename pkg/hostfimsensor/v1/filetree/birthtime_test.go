//go:build linux

package filetree

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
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
	readBirthTime := func(path string) time.Time {
		handle, err := os.Open(path)
		require.NoError(t, err)
		defer func() { assert.NoError(t, handle.Close()) }()
		return birthTime(handle)
	}
	first := readBirthTime(dir)
	if first.IsZero() {
		t.Skip("the filesystem of the test directory has no birth time")
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "entry"), nil, 0o600))
	require.NoError(t, os.Chtimes(dir, time.Unix(1, 0), time.Unix(1, 0)))
	require.NoError(t, os.Rename(dir, dir+".old"))
	assert.True(t, first.Equal(readBirthTime(dir+".old")))

	require.NoError(t, os.RemoveAll(dir+".old"))
	require.NoError(t, os.Mkdir(dir, 0o755))
	// Different objects may have equal birth times on filesystems with
	// coarse timestamp resolution, so equality is not an identity proof.
	assert.False(t, readBirthTime(dir).IsZero())
}

func TestBirthTimeStaysWithOpenedSnapshotObject(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "directory")
	require.NoError(t, os.Mkdir(path, 0700))
	handle, err := os.OpenFile(path, unix.O_PATH|unix.O_NOFOLLOW, 0)
	require.NoError(t, err)
	defer func() { assert.NoError(t, handle.Close()) }()
	first := birthTime(handle)
	if first.IsZero() {
		t.Skip("the filesystem of the test directory has no birth time")
	}

	// Replace the sampled path with a symlink before collecting birth time.
	// The snapshot must continue to describe the opened directory.
	require.NoError(t, os.Rename(path, filepath.Join(root, "moved")))
	other := filepath.Join(root, "other")
	require.NoError(t, os.Mkdir(other, 0700))
	require.NoError(t, os.Symlink(other, path))
	require.Equal(t, first, birthTime(handle))
}
