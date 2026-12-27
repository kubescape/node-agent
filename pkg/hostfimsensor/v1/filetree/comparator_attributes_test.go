package filetree

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestChangesOfAPathThatStays(t *testing.T) {
	tests := []struct {
		name   string
		path   string
		change func(*testing.T, *FileNode)
		want   []ChangeType
	}{
		{"owner of a file", "shadow", func(_ *testing.T, n *FileNode) { n.Uid++ }, []ChangeType{ChangeTypeChmod}},
		{"group of a file", "shadow", func(_ *testing.T, n *FileNode) { n.Gid++ }, []ChangeType{ChangeTypeChmod}},
		{"owner and mode of a file", "shadow", func(_ *testing.T, n *FileNode) { n.Uid++; n.Mode ^= 0o022 }, []ChangeType{ChangeTypeChmod}},
		{"owner and content of a file", "shadow", func(_ *testing.T, n *FileNode) { n.Uid++; n.Size++ }, []ChangeType{ChangeTypeModify, ChangeTypeChmod}},
		{"owner and content of a file, same size", "shadow", func(_ *testing.T, n *FileNode) { n.Uid++; n.Mtime = n.Mtime.Add(500 * time.Millisecond) }, []ChangeType{ChangeTypeModify, ChangeTypeChmod}},
		{"mode and content of a file, same size", "shadow", func(_ *testing.T, n *FileNode) { n.Mode ^= 0o022; n.Mtime = n.Mtime.Add(500 * time.Millisecond) }, []ChangeType{ChangeTypeModify, ChangeTypeChmod}},
		{"content of a file, same size", "shadow", func(_ *testing.T, n *FileNode) { n.Mtime = n.Mtime.Add(500 * time.Millisecond) }, []ChangeType{ChangeTypeModify}},
		{"same size and modification time, other status change time", "shadow", func(_ *testing.T, n *FileNode) { n.Ctime = n.Ctime.Add(time.Second) }, []ChangeType{ChangeTypeModify}},
		{"mode and status change time", "shadow", func(_ *testing.T, n *FileNode) { n.Mode ^= 0o022; n.Ctime = n.Ctime.Add(time.Second) }, []ChangeType{ChangeTypeChmod}},
		{"hard link and status change time", "shadow", func(_ *testing.T, n *FileNode) { n.Nlink++; n.Ctime = n.Ctime.Add(time.Second) }, []ChangeType{ChangeTypeChmod}},
		{"hard link and content of a file", "shadow", func(_ *testing.T, n *FileNode) { n.Nlink++; n.Size++ }, []ChangeType{ChangeTypeModify, ChangeTypeChmod}},
		{"set-user-ID bit of a file", "shadow", func(_ *testing.T, n *FileNode) { n.Mode |= uint32(os.ModeSetuid) }, []ChangeType{ChangeTypeChmod}},
		{"file replaced by one of the same size and time", "shadow", func(_ *testing.T, n *FileNode) { n.Inode++ }, []ChangeType{ChangeTypeModify}},
		{"file replaced by one with another link count", "shadow", func(_ *testing.T, n *FileNode) { n.Inode++; n.Nlink++ }, []ChangeType{ChangeTypeModify}},
		{"file replaced by one with another mode", "shadow", func(_ *testing.T, n *FileNode) { n.Inode++; n.Mode ^= 0o022 }, []ChangeType{ChangeTypeModify, ChangeTypeChmod}},
		{"file replaced by a pipe with the same mode", "shadow", func(_ *testing.T, n *FileNode) { n.Mode |= uint32(os.ModeNamedPipe) }, []ChangeType{ChangeTypeModify}},
		{"mode of a directory", "cron.d", func(_ *testing.T, n *FileNode) { n.Mode ^= 0o022 }, []ChangeType{ChangeTypeChmod}},
		{"owner of a directory", "cron.d", func(_ *testing.T, n *FileNode) { n.Uid++ }, []ChangeType{ChangeTypeChmod}},
		{"directory replaced by one with the same mode and owner", "cron.d", func(_ *testing.T, n *FileNode) { n.Inode++ }, []ChangeType{ChangeTypeModify}},
		{"directory replaced by a file with the same permissions and owner", "cron.d", func(_ *testing.T, n *FileNode) { n.IsDir = false; n.Mode &^= uint32(os.ModeDir); n.Nlink-- }, []ChangeType{ChangeTypeModify}},
		{"link count of a directory", "cron.d", func(_ *testing.T, n *FileNode) { n.Nlink++ }, nil},
		{"time and size of a directory", "cron.d", func(_ *testing.T, n *FileNode) { n.Mtime = n.Mtime.Add(time.Hour); n.Size++ }, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(root, "shadow"), []byte("root:*:"), 0o600))
			require.NoError(t, os.Mkdir(filepath.Join(root, "cron.d"), 0o755))

			sm := NewSnapshotManager(1000, SnapshotConfig{MaxScanDepth: 10, MaxFileSize: 1 << 20})
			before, err := sm.CreateSnapshot(root)
			require.NoError(t, err)
			after, err := sm.CreateSnapshot(root)
			require.NoError(t, err)
			node := after.FindNode(tt.path)
			require.NotNil(t, node)
			tt.change(t, node)

			var got []ChangeType
			for _, change := range NewTreeComparator().CompareSnapshots(before, after) {
				got = append(got, change.Type)
				assert.Equal(t, filepath.Join(root, tt.path), change.NewNode.Path)
			}
			t.Logf("%s: %q", tt.name, got)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestAttributesChangeTogetherWithTheName(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(root, "bin"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "tool"), []byte("x"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "same"), []byte("x"), 0o755))
	sm := NewSnapshotManager(1000, SnapshotConfig{MaxScanDepth: 10, MaxFileSize: 1 << 20})
	before, err := sm.CreateSnapshot(root)
	require.NoError(t, err)

	require.NoError(t, os.Chmod(filepath.Join(root, "tool"), 0o755|os.ModeSetuid))
	require.NoError(t, os.Rename(filepath.Join(root, "tool"), filepath.Join(root, "bin", "tool")))
	require.NoError(t, os.Rename(filepath.Join(root, "same"), filepath.Join(root, "same.old")))
	after, err := sm.CreateSnapshot(root)
	require.NoError(t, err)

	var got []string
	for _, change := range NewTreeComparator().CompareSnapshots(before, after) {
		got = append(got, string(change.Type)+" "+change.NewNode.Name)
	}
	t.Logf("%q", got)
	assert.ElementsMatch(t, []string{"move tool", "chmod tool", "rename same.old"}, got)
}

// No field of a file may change without an event, alone or together with another one.
func TestEveryFieldOfAFileIsCompared(t *testing.T) {
	fields := map[string]func(*FileNode){
		"IsDir":  func(n *FileNode) { n.IsDir = true; n.Mode |= uint32(os.ModeDir) },
		"Size":   func(n *FileNode) { n.Size++ },
		"Mode":   func(n *FileNode) { n.Mode ^= 0o022 },
		"Uid":    func(n *FileNode) { n.Uid++ },
		"Gid":    func(n *FileNode) { n.Gid++ },
		"Nlink":  func(n *FileNode) { n.Nlink++ },
		"Mtime":  func(n *FileNode) { n.Mtime = n.Mtime.Add(time.Millisecond) },
		"Ctime":  func(n *FileNode) { n.Ctime = n.Ctime.Add(time.Millisecond) },
		"Inode":  func(n *FileNode) { n.Inode++ },
		"Device": func(n *FileNode) { n.Device++ },
	}
	now := time.Now()
	node := func() *FileNode {
		return &FileNode{Name: "/", Path: "/f", Size: 1, Mode: 0o600, Inode: 7, Device: 1, Mtime: now, Ctime: now}
	}
	for first, changeFirst := range fields {
		for second, changeSecond := range fields {
			changed := node()
			changeFirst(changed)
			if first != second {
				changeSecond(changed)
			}
			assert.NotEmpty(t, NewTreeComparator().compareNodes(node(), changed, nil, 0), "%s and %s", first, second)
		}
	}
}
