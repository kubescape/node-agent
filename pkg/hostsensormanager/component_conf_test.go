package hostsensormanager

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// The controls on scheduler.conf and controller-manager.conf read configFile.
func TestControlPlaneInfoSenseComponentConf(t *testing.T) {
	root := t.TempDir()
	t.Cleanup(SetHostFSPrefixForTest(root))
	for pid, name := range map[string]string{"101": "kube-scheduler", "102": "kube-controller-manager"} {
		require.NoError(t, os.MkdirAll(filepath.Join(root, "proc", pid), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(root, "proc", pid, "cmdline"), []byte(name+"\x00--leader-elect=true\x00"), 0o644))
	}
	kubernetes := filepath.Join(root, "etc", "kubernetes")
	require.NoError(t, os.MkdirAll(kubernetes, 0o755))
	for _, name := range []string{"scheduler.conf", "controller-manager.conf"} {
		require.NoError(t, os.WriteFile(filepath.Join(kubernetes, name), []byte("kind: Config"), 0o600))
		require.NoError(t, os.Chmod(filepath.Join(kubernetes, name), 0o644))
	}

	data, err := NewControlPlaneInfoSensor("master-0").Sense()
	require.NoError(t, err)
	spec := data.(*ControlPlaneInfoSpec)
	for file, info := range map[string]*ProcessInfo{
		"/etc/kubernetes/scheduler.conf":          spec.SchedulerInfo,
		"/etc/kubernetes/controller-manager.conf": spec.ControllerManagerInfo,
	} {
		require.NotNil(t, info, file)
		require.NotNil(t, info.ConfigFile, file)
		require.Equal(t, file, info.ConfigFile.Path)
		require.Equal(t, 0o644, info.ConfigFile.Permissions)
		require.Empty(t, info.ConfigFile.Content, "the file holds credentials")
	}
}
