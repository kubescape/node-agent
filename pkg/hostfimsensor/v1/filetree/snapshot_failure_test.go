package filetree

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestSnapshotFailureKeepsBaseline(t *testing.T) {
	base := t.TempDir()
	prefix := filepath.Join(base, "prefix")
	root := filepath.Join(prefix, "watched")
	require.NoError(t, os.MkdirAll(root, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "file"), []byte("old"), 0600))
	sm := NewSnapshotManager(100, SnapshotConfig{MaxScanDepth: 3, MaxFileSize: 1024})
	before, err := sm.CreateSnapshot(root)
	require.NoError(t, err)
	require.NoError(t, os.Rename(prefix, prefix+".old"))
	require.NoError(t, os.Symlink(prefix+".old", prefix))
	_, err = sm.CreateSnapshot(root)
	require.Error(t, err)
	require.Same(t, before, sm.GetCurrentSnapshot())
	require.NoError(t, os.Remove(prefix))
	require.NoError(t, os.Rename(prefix+".old", prefix))
	after, err := sm.CreateSnapshot(root)
	require.NoError(t, err)
	require.Empty(t, NewTreeComparator().CompareSnapshots(before, after))
}

func TestSnapshotNonDirectoryPrefixReportsRemoval(t *testing.T) {
	for _, follow := range []bool{false, true} {
		t.Run(map[bool]string{false: "no follow", true: "follow"}[follow], func(t *testing.T) {
			base := t.TempDir()
			prefix := filepath.Join(base, "prefix")
			root := filepath.Join(prefix, "watched")
			require.NoError(t, os.MkdirAll(root, 0755))
			file := filepath.Join(root, "file")
			require.NoError(t, os.WriteFile(file, []byte("old"), 0600))
			sm := NewSnapshotManager(100, SnapshotConfig{MaxScanDepth: 3, MaxFileSize: 1024, FollowSymlinks: follow})
			before, err := sm.CreateSnapshot(root)
			require.NoError(t, err)
			require.NoError(t, os.Rename(prefix, prefix+".old"))
			require.NoError(t, os.WriteFile(prefix, nil, 0600))
			after, err := sm.CreateSnapshot(root)
			require.NoError(t, err)
			require.Nil(t, after.GetRoot())
			changes := NewTreeComparator().CompareSnapshots(before, after)
			var deleted []string
			for _, change := range changes {
				if change.Type == ChangeTypeDelete {
					deleted = append(deleted, change.OldNode.Path)
				}
			}
			require.ElementsMatch(t, []string{root, file}, deleted)
		})
	}
}

func TestSnapshotSkipsDescendantSymlinkLoop(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "file")
	require.NoError(t, os.WriteFile(file, []byte("old"), 0600))
	sm := NewSnapshotManager(100, SnapshotConfig{MaxScanDepth: 3, MaxFileSize: 1024, FollowSymlinks: true})
	before, err := sm.CreateSnapshot(root)
	require.NoError(t, err)
	require.NoError(t, os.Symlink("loop", filepath.Join(root, "loop")))
	require.NoError(t, os.Chmod(file, 0644))
	after, err := sm.CreateSnapshot(root)
	require.NoError(t, err)
	var found bool
	for _, change := range NewTreeComparator().CompareSnapshots(before, after) {
		if change.Type == ChangeTypeChmod && change.NewNode.Path == file {
			found = true
		}
	}
	require.True(t, found, "a broken descendant must not block unrelated changes")
}

func TestSnapshotSkipsDescendantSymlinkWithNonDirectoryTarget(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "file")
	require.NoError(t, os.WriteFile(file, []byte("old"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(root, "prefix"), nil, 0600))
	sm := NewSnapshotManager(100, SnapshotConfig{MaxScanDepth: 3, MaxFileSize: 1024, FollowSymlinks: true})
	before, err := sm.CreateSnapshot(root)
	require.NoError(t, err)
	require.NoError(t, os.Symlink("prefix/child", filepath.Join(root, "link")))
	require.NoError(t, os.Chmod(file, 0644))
	after, err := sm.CreateSnapshot(root)
	require.NoError(t, err)
	var found bool
	for _, change := range NewTreeComparator().CompareSnapshots(before, after) {
		if change.Type == ChangeTypeChmod && change.NewNode.Path == file {
			found = true
		}
	}
	require.True(t, found, "a broken descendant must not block unrelated changes")
}

func TestSnapshotRejectsRootSymlinkLoop(t *testing.T) {
	root := filepath.Join(t.TempDir(), "loop")
	require.NoError(t, os.Symlink("loop", root))
	sm := NewSnapshotManager(100, SnapshotConfig{MaxScanDepth: 3, MaxFileSize: 1024, FollowSymlinks: true})
	_, err := sm.CreateSnapshot(root)
	require.ErrorIs(t, err, unix.ELOOP)
}

// Run the descriptor limit test in a child so the process-wide limit does not
// affect the rest of the test suite.
func TestSnapshotDescriptorExhaustionKeepsBaseline(t *testing.T) {
	if os.Getenv("FIM_FD_LIMIT_HELPER") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestSnapshotDescriptorExhaustionKeepsBaseline$")
		cmd.Env = append(os.Environ(), "FIM_FD_LIMIT_HELPER=1")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
		return
	}

	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "file"), []byte("old"), 0600))
	sm := NewSnapshotManager(100, SnapshotConfig{MaxScanDepth: 3, MaxFileSize: 1024})
	before, err := sm.CreateSnapshot(root)
	require.NoError(t, err)
	var limit unix.Rlimit
	require.NoError(t, unix.Getrlimit(unix.RLIMIT_NOFILE, &limit))
	original := limit
	if limit.Cur > 128 {
		limit.Cur = 128
	}
	require.NoError(t, unix.Setrlimit(unix.RLIMIT_NOFILE, &limit))
	var held []*os.File
	for {
		f, err := os.Open("/dev/null")
		if err != nil {
			require.True(t, errors.Is(err, unix.EMFILE), "%v", err)
			break
		}
		held = append(held, f)
	}
	require.NotEmpty(t, held)
	require.NoError(t, held[len(held)-1].Close())
	held = held[:len(held)-1]
	_, err = sm.CreateSnapshot(root)
	for _, f := range held {
		_ = f.Close()
	}
	require.NoError(t, unix.Setrlimit(unix.RLIMIT_NOFILE, &original))
	require.ErrorIs(t, err, unix.EMFILE)
	require.Same(t, before, sm.GetCurrentSnapshot())
}

func TestSnapshotHashRejectsRestoredMtime(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "file")
	require.NoError(t, os.WriteFile(file, []byte("before"), 0600))
	sm := NewSnapshotManager(100, SnapshotConfig{MaxScanDepth: 3, MaxFileSize: 1024})
	tree, err := sm.CreateSnapshot(root)
	require.NoError(t, err)
	node := tree.FindNode("file")
	require.NotNil(t, node)
	event := &FileChange{Type: ChangeTypeCreate, NewNode: node}
	comparator := NewTreeComparator()
	require.NotEmpty(t, comparator.convertChangeToFimEvent(event, "").GetFileHash())
	info, err := os.Stat(file)
	require.NoError(t, err)
	mtime := info.ModTime()
	// Wait for the filesystem's status-change clock to advance, without a fixed sleep.
	initial := info.Sys().(*syscall.Stat_t).Ctim
	require.Eventually(t, func() bool {
		if err := os.WriteFile(file, []byte("after!"), 0600); err != nil {
			t.Error(err)
			return false
		}
		if err := os.Chtimes(file, mtime, mtime); err != nil {
			t.Error(err)
			return false
		}
		newInfo, err := os.Stat(file)
		return err == nil && newInfo.Sys().(*syscall.Stat_t).Ctim != initial
	}, time.Second, time.Millisecond)
	require.Empty(t, comparator.convertChangeToFimEvent(event, "").GetFileHash())
}

func TestSnapshotStatusChangeKeepsEventWithoutHash(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "file")
	require.NoError(t, os.WriteFile(path, []byte("unchanged"), 0600))
	sm := NewSnapshotManager(100, SnapshotConfig{MaxScanDepth: 3, MaxFileSize: 1024})
	tree, err := sm.CreateSnapshot(root)
	require.NoError(t, err)
	node := tree.FindNode("file")
	require.NotNil(t, node)
	comparator := NewTreeComparator()
	changes := []*FileChange{{Type: ChangeTypeCreate, NewNode: node}}
	events := comparator.ConvertToFimEvents(changes, "")
	require.Len(t, events, 1)
	require.NotEmpty(t, events[0].GetFileHash())

	// Model a status-only change between sampling and hashing, without
	// depending on the filesystem clock or changing the file's contents.
	node.hashCtime = node.hashCtime.Add(-time.Second)
	events = comparator.ConvertToFimEvents(changes, "")
	require.Len(t, events, 1)
	require.Equal(t, path, events[0].GetPath())
	require.Empty(t, events[0].GetFileHash())

	next, err := sm.CreateSnapshot(root)
	require.NoError(t, err)
	require.Empty(t, comparator.CompareSnapshots(tree, next), "an unchanged scan does not replay the event")
}
