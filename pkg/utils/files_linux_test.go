package utils

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGetFileSizeClosesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sample")
	require.NoError(t, os.WriteFile(path, []byte("abc"), 0o600))
	info, err := os.Stat(path)
	require.NoError(t, err)

	// Don't let garbage collection hide a missing Close.
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	size, err := GetFileSize(path)
	require.NoError(t, err)
	require.Equal(t, int64(3), size)

	fds, err := os.ReadDir("/proc/self/fd")
	require.NoError(t, err)
	for _, fd := range fds {
		open, err := os.Stat(filepath.Join("/proc/self/fd", fd.Name()))
		if os.IsNotExist(err) {
			continue // The descriptor used by ReadDir has already closed.
		}
		require.NoError(t, err)
		require.False(t, os.SameFile(info, open), "GetFileSize left fd %s open", fd.Name())
	}
}
