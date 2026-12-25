//go:build linux

package hostfimsensor

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/opcoder0/fanotify"
	"github.com/stretchr/testify/require"
)

// Queue an event for one inode and replace the child before reading the
// fanotify queue. A path lookup then observes the successor.
func TestFanotifyQueuedEventMarksSuccessorMetadataUnverified(t *testing.T) {
	requireFanotify(t)
	dir := t.TempDir()
	name := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(name, []byte("old"), 0600))
	old, err := os.OpenFile(name, os.O_WRONLY, 0)
	require.NoError(t, err)
	defer old.Close()
	oldInfo, err := old.Stat()
	require.NoError(t, err)

	listener, err := newFanotifyListener(dir, fanotify.FileModified)
	require.NoError(t, err)
	_, err = old.WriteString("changed")
	require.NoError(t, err)
	require.NoError(t, os.Remove(name))
	require.NoError(t, os.WriteFile(name, []byte("replacement"), 0644))
	replacement, err := os.Stat(name)
	require.NoError(t, err)
	require.NotEqual(t, oldInfo.Sys().(*syscall.Stat_t).Ino, replacement.Sys().(*syscall.Stat_t).Ino)

	events := make(chan fanotify.Event, 16)
	done := make(chan struct{})
	go func() {
		defer close(done)
		listener.run(func(event fanotify.Event) {
			select {
			case events <- event:
			default:
			}
		})
	}()
	t.Cleanup(func() {
		listener.close()
		<-done
		listener.release()
	})
	select {
	case event := <-events:
		require.Equal(t, "file", event.FileName)
		sensor := &HostFimSensorFanotify{hostPath: dir}
		exported := sensor.convertFanotifyEventToFimEvent(event)
		require.NotNil(t, exported)
		require.Equal(t, replacement.Sys().(*syscall.Stat_t).Ino, exported.GetFileInode())
		status, ok := any(exported).(interface{ GetFileMetadataStatus() string })
		require.True(t, ok, "consumers need a metadata status")
		require.Equal(t, "unverified", status.GetFileMetadataStatus())
	case <-time.After(5 * time.Second):
		t.Fatal("no queued fanotify event")
	}
}

func TestFanotifyFailedMetadataLookupIsUnavailable(t *testing.T) {
	sensor := &HostFimSensorFanotify{}
	event := sensor.convertFanotifyEventToFimEvent(fanotify.Event{Fd: -1, Path: "/missing", EventTypes: fanotify.FileModified})
	require.NotNil(t, event)
	status, ok := any(event).(interface{ GetFileMetadataStatus() string })
	require.True(t, ok)
	require.Equal(t, "unavailable", status.GetFileMetadataStatus())
}
