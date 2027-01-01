//go:build linux || darwin

package filetree

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func sampledFile(t *testing.T) (*FileNode, string) {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "file")
	written := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	require.NoError(t, os.WriteFile(path, []byte("AAAA"), 0o600))
	require.NoError(t, os.Chtimes(path, written, written))

	sm := NewSnapshotManager(100, SnapshotConfig{MaxScanDepth: 10, MaxFileSize: 1 << 20})
	tree, err := sm.CreateSnapshot(root)
	require.NoError(t, err)
	node := tree.FindNode("file")
	require.NotNil(t, node)
	info, err := os.Stat(path)
	require.NoError(t, err)
	stat, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	ctime, ok := statusChangeTime(stat)
	require.True(t, ok, "the platform must report a status change time")
	require.Equal(t, ctime, node.Ctime)
	return node, root
}

// waitForLaterChangeTime waits until the filesystem gives a later status change time than last. The
// kernel clock for it moves only every few milliseconds.
func waitForLaterChangeTime(t *testing.T, last time.Time) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "clock")
	require.Eventually(t, func() bool {
		require.NoError(t, os.WriteFile(path, nil, 0o600))
		info, err := os.Stat(path)
		require.NoError(t, err)
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return false
		}
		ctime, ok := statusChangeTime(stat)
		return ok && ctime.After(last)
	}, 5*time.Second, time.Millisecond)
}

// A same-size write with the modification time restored between the snapshot and the hash must not
// emit the hash of the new content with the metadata of the sampled file.
func TestHashOfAFileRewrittenBeforeHashingIsOmitted(t *testing.T) {
	node, root := sampledFile(t)
	waitForLaterChangeTime(t, node.Ctime)

	require.NoError(t, os.WriteFile(node.Path, []byte("BBBB"), 0o600))
	require.NoError(t, os.Chtimes(node.Path, node.Mtime, node.Mtime))
	info, err := os.Stat(node.Path)
	require.NoError(t, err)
	require.Equal(t, node.Size, info.Size())
	require.True(t, info.ModTime().Equal(node.Mtime), "the modification time is restored")

	tc := NewTreeComparator()
	events := tc.ConvertToFimEvents([]*FileChange{{
		Type:      ChangeTypeCreate,
		Path:      node.Path,
		NewNode:   node,
		Timestamp: time.Now(),
	}}, root)
	require.Len(t, events, 1)
	assert.Empty(t, events[0].GetFileHash())
}

type rewriteOnRead struct {
	reader  io.Reader
	once    sync.Once
	rewrite func()
}

func (r *rewriteOnRead) Read(p []byte) (int, error) {
	r.once.Do(r.rewrite)
	return r.reader.Read(p)
}

// A write during the read must not produce a hash of bytes read across the change.
func TestHashOfAFileWrittenDuringReadIsOmitted(t *testing.T) {
	tests := []struct {
		name    string
		rewrite func(*testing.T, *FileNode)
	}{
		{"same size, modification time restored", func(t *testing.T, node *FileNode) {
			waitForLaterChangeTime(t, node.Ctime)
			require.NoError(t, os.WriteFile(node.Path, []byte("BBBB"), 0o600))
			require.NoError(t, os.Chtimes(node.Path, node.Mtime, node.Mtime))
		}},
		{"other size", func(t *testing.T, node *FileNode) {
			require.NoError(t, os.WriteFile(node.Path, []byte("BBBBBB"), 0o600))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			node, _ := sampledFile(t)
			file, err := os.Open(node.Path)
			require.NoError(t, err)
			defer file.Close()

			reader := &rewriteOnRead{
				reader:  file,
				rewrite: func() { tt.rewrite(t, node) },
			}
			assert.Empty(t, hashFileIfUnchanged(node, reader, file.Stat))
		})
	}
}

func TestHashOfAnUnchangedFileIsKept(t *testing.T) {
	node, _ := sampledFile(t)
	file, err := os.Open(node.Path)
	require.NoError(t, err)
	defer file.Close()

	hash := hashFileIfUnchanged(node, file, file.Stat)
	assert.Equal(t, fmt.Sprintf("%x", sha256.Sum256([]byte("AAAA"))), hash)
}
