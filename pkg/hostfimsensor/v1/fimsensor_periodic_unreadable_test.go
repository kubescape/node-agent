//go:build linux

package hostfimsensor

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/exporters"
	"github.com/kubescape/node-agent/pkg/hostfimsensor/v1/filetree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// withoutRootAccess runs f in a thread that cannot read the files of root with mode 0700.
func withoutRootAccess(t *testing.T, f func()) {
	t.Helper()
	if os.Geteuid() != 0 {
		if os.Getenv("CI") != "" {
			t.Fatal("needs root")
		}
		t.Skip("needs root")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	uid, err := unix.SetfsuidRetUid(65534)
	require.NoError(t, err)
	defer func() { _ = unix.Setfsuid(uid) }()
	f()
}

func unreadableTestSensor(hostPath string, maxNodes int, excluded ...string) *HostFimSensorPeriodic {
	periodicConfig := DefaultPeriodicConfig()
	periodicConfig.ScanInterval = time.Hour
	periodicConfig.MaxSnapshotNodes = maxNodes
	periodicConfig.ExcludePatterns = excluded
	return NewHostFimSensorPeriodic(hostPath, HostFimConfig{
		BackendConfig: HostFimBackendConfig{BackendType: FimBackendPeriodic},
		PathConfigs: []HostFimPathConfig{
			{Path: "/etc", OnCreate: true, OnChange: true, OnRemove: true},
			{Path: "/missing", OnCreate: true},
		},
		BatchConfig:    HostFimBatchConfig{MaxBatchSize: 1000, BatchTimeout: time.Hour},
		PeriodicConfig: &periodicConfig,
	}, &exporters.ExporterMock{}).(*HostFimSensorPeriodic)
}

// newEvents scans and returns the events of this scan.
func newEvents(t *testing.T, sensor *HostFimSensorPeriodic) []string {
	t.Helper()
	require.NoError(t, sensor.performScan())
	sensor.batchCollector.mu.Lock()
	defer sensor.batchCollector.mu.Unlock()
	events := []string{}
	for _, event := range sensor.batchCollector.currentBatch {
		events = append(events, string(event.GetEventType())+" "+event.GetPath())
	}
	sensor.batchCollector.currentBatch = nil
	return events
}

func unreadableTestTree(t *testing.T) (hostPath, etc string) {
	t.Helper()
	hostPath = t.TempDir()
	require.NoError(t, os.Chmod(filepath.Dir(hostPath), 0o755))
	etc = filepath.Join(hostPath, "etc")
	require.NoError(t, os.MkdirAll(filepath.Join(etc, "ssl", "keys"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(etc, "ssl", "keys", "a"), []byte("a"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(etc, "ssl", "keys", "b"), []byte("b"), 0o644))
	return hostPath, etc
}

func TestPeriodicFirstScanMustBeComplete(t *testing.T) {
	hostPath, etc := unreadableTestTree(t)
	for _, path := range []string{hostPath, etc, filepath.Join(etc, "ssl")} {
		require.NoError(t, os.Chmod(path, 0o700))
		withoutRootAccess(t, func() {
			sensor := unreadableTestSensor(hostPath, 1000)
			err := sensor.Start()
			t.Logf("start: [%v]", err)
			if assert.Error(t, err) {
				assert.ErrorIs(t, err, os.ErrPermission)
				assert.ErrorContains(t, err, path)
			} else {
				sensor.Stop()
			}
		})
		require.NoError(t, os.Chmod(path, 0o755))
	}

	// a path that is excluded or does not exist is no error
	require.NoError(t, os.Chmod(filepath.Join(etc, "ssl"), 0o700))
	withoutRootAccess(t, func() {
		sensor := unreadableTestSensor(hostPath, 1000, "ssl")
		require.NoError(t, sensor.Start())
		sensor.Stop()
	})
}

func TestPeriodicKeepsTheStateOfAnUnreadablePath(t *testing.T) {
	for _, unreadable := range []string{"", "etc", "etc/ssl", "etc/ssl/keys"} {
		t.Run("/"+unreadable, func(t *testing.T) {
			hostPath, etc := unreadableTestTree(t)
			sensor := unreadableTestSensor(hostPath, 1000)
			require.NoError(t, sensor.Start())
			defer sensor.Stop()

			require.NoError(t, os.Chmod(filepath.Join(hostPath, unreadable), 0o700))
			for range 2 {
				withoutRootAccess(t, func() {
					got := newEvents(t, sensor)
					t.Logf("not readable: %q", got)
					assert.Empty(t, got)
				})
			}
			// changes while the path is not readable
			require.NoError(t, os.WriteFile(filepath.Join(etc, "ssl", "keys", "a"), []byte("new"), 0o644))
			require.NoError(t, os.Remove(filepath.Join(etc, "ssl", "keys", "b")))
			require.NoError(t, os.WriteFile(filepath.Join(etc, "passwd"), nil, 0o644))
			var got []string
			withoutRootAccess(t, func() { got = newEvents(t, sensor) })
			if unreadable == "etc/ssl" || unreadable == "etc/ssl/keys" {
				assert.Equal(t, []string{"create /etc/passwd"}, got, "the other paths are still compared")
			}

			require.NoError(t, os.Chmod(filepath.Join(hostPath, unreadable), 0o755))
			got = append(got, newEvents(t, sensor)...)
			t.Logf("readable again: %q", got)
			assert.ElementsMatch(t, []string{"create /etc/passwd", "change /etc/ssl/keys/a", "remove /etc/ssl/keys/b"}, got)
		})
	}
}

func TestPeriodicKeepsTheSnapshotAtTheNodeLimit(t *testing.T) {
	hostPath, etc := unreadableTestTree(t)
	sensor := unreadableTestSensor(hostPath, 8)
	require.NoError(t, sensor.Start())
	defer sensor.Stop()

	require.NoError(t, os.Remove(filepath.Join(etc, "ssl", "keys", "a")))
	for _, name := range []string{"1", "2", "3", "4", "5"} {
		require.NoError(t, os.WriteFile(filepath.Join(etc, name), nil, 0o644))
	}
	assert.Empty(t, newEvents(t, sensor))
	for _, name := range []string{"1", "2", "3", "4", "5"} {
		require.NoError(t, os.Remove(filepath.Join(etc, name)))
	}
	got := newEvents(t, sensor)
	t.Logf("after the limit: %q", got)
	assert.Equal(t, []string{"remove /etc/ssl/keys/a"}, got)
}

// checkParents checks that each node of the last snapshot has a parent in this snapshot.
func checkParents(t *testing.T, sensor *HostFimSensorPeriodic) {
	t.Helper()
	require.NoError(t, sensor.directorySnapshots["/etc"].GetCurrentSnapshot().Walk(func(node *filetree.FileNode) error {
		for _, child := range node.GetChildren() {
			assert.Same(t, node, child.Parent, child.Path)
		}
		return nil
	}))
}

// A scan that is not used must not leave its nodes in the last snapshot.
func TestPeriodicNodeLimitWithAnUnreadablePath(t *testing.T) {
	hostPath, etc := unreadableTestTree(t)
	sensor := unreadableTestSensor(hostPath, 8)
	require.NoError(t, sensor.Start())
	defer sensor.Stop()
	last := sensor.directorySnapshots["/etc"].GetCurrentSnapshot()

	require.NoError(t, os.Chmod(filepath.Join(etc, "ssl", "keys"), 0o700))
	for _, name := range []string{"z1", "z2", "z3", "z4", "z5"} {
		require.NoError(t, os.WriteFile(filepath.Join(etc, name), nil, 0o644))
	}
	withoutRootAccess(t, func() { assert.Empty(t, newEvents(t, sensor)) })
	require.Same(t, last, sensor.directorySnapshots["/etc"].GetCurrentSnapshot(), "above the node limit")
	checkParents(t, sensor)

	for _, name := range []string{"z1", "z2", "z3", "z4", "z5"} {
		require.NoError(t, os.Remove(filepath.Join(etc, name)))
	}
	withoutRootAccess(t, func() { assert.Empty(t, newEvents(t, sensor)) })
	require.NotSame(t, last, sensor.directorySnapshots["/etc"].GetCurrentSnapshot())
	checkParents(t, sensor)
}
