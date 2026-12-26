package seccompmanager

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestSeccompProfilePathResolutionFailurePreventsInitialization(t *testing.T) {
	// Keep the parent searchable when CI runs the test binary as root.
	kubelet, err := os.MkdirTemp("", "kubelet-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(kubelet)) })
	require.NoError(t, os.Chmod(kubelet, 0755))
	blocked := filepath.Join(kubelet, "blocked")
	require.NoError(t, os.Mkdir(blocked, 0000))
	t.Cleanup(func() { require.NoError(t, os.Chmod(blocked, 0755)) })
	t.Setenv("KUBELET_ROOT", filepath.Join(blocked, "nested"))

	if os.Geteuid() == 0 {
		// Match the host FIM permission tests. The filesystem UID applies
		// to this thread only and must be restored before unlocking it.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		uid, err := unix.SetfsuidRetUid(65534)
		require.NoError(t, err)
		defer func() { require.NoError(t, unix.Setfsuid(uid)) }()
	}
	_, err = os.Stat(blocked)
	require.NoError(t, err, "the parent must be searchable")
	_, err = NewSeccompManager()
	require.ErrorIs(t, err, os.ErrPermission)
}
