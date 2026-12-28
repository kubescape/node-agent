//go:build linux

package hostfimsensor

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/exporters"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// periodicScans starts a periodic sensor with de-duplication. The returned function scans once and
// returns "type path" for each event that this scan adds to the batch.
func periodicScans(t *testing.T, hostPath string, paths ...HostFimPathConfig) func() []string {
	t.Helper()
	return periodicScansWithCache(t, hostPath, 1000, paths...)
}

func periodicScansWithCache(t *testing.T, hostPath string, cacheSize int, paths ...HostFimPathConfig) func() []string {
	t.Helper()
	_, scan := periodicSensorWithCache(t, hostPath, cacheSize, paths...)
	return scan
}

func periodicSensorWithCache(t *testing.T, hostPath string, cacheSize int, paths ...HostFimPathConfig) (*HostFimSensorPeriodic, func() []string) {
	t.Helper()
	periodicConfig := DefaultPeriodicConfig()
	periodicConfig.ScanInterval = time.Hour
	sensor := NewHostFimSensorPeriodic(hostPath, HostFimConfig{
		BackendConfig:  HostFimBackendConfig{BackendType: FimBackendPeriodic},
		PathConfigs:    paths,
		BatchConfig:    HostFimBatchConfig{MaxBatchSize: 1000, BatchTimeout: time.Hour},
		DedupConfig:    HostFimDedupConfig{DedupEnabled: true, DedupTimeWindow: time.Hour, MaxCacheSize: cacheSize},
		PeriodicConfig: &periodicConfig,
	}, &exporters.ExporterMock{}).(*HostFimSensorPeriodic)
	require.NoError(t, sensor.Start())
	t.Cleanup(sensor.Stop)

	seen := 0
	return sensor, func() []string {
		require.NoError(t, sensor.performScan())
		sensor.batchCollector.mu.Lock()
		defer sensor.batchCollector.mu.Unlock()
		events := []string{}
		for _, event := range sensor.batchCollector.currentBatch[seen:] {
			events = append(events, string(event.GetEventType())+" "+event.GetPath())
		}
		seen += len(events)
		return events
	}
}

func TestPeriodicAttributesAndContentHaveTheirOwnFilter(t *testing.T) {
	for _, tt := range []struct {
		name  string
		paths HostFimPathConfig
		want  []string
	}{
		{"onChmod", HostFimPathConfig{Path: "/etc", OnChmod: true}, []string{"chmod /etc/shadow"}},
		{"onChange", HostFimPathConfig{Path: "/etc", OnChange: true}, []string{"change /etc/shadow"}},
		{"onChange and onChmod", HostFimPathConfig{Path: "/etc", OnChmod: true, OnChange: true}, []string{"change /etc/shadow", "chmod /etc/shadow"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			hostPath := t.TempDir()
			shadow := filepath.Join(hostPath, "etc", "shadow")
			require.NoError(t, os.Mkdir(filepath.Join(hostPath, "etc"), 0o755))
			require.NoError(t, os.WriteFile(shadow, []byte("root:x"), 0o600))
			written := time.Now().Add(-time.Hour)
			require.NoError(t, os.Chtimes(shadow, written, written))
			scan := periodicScans(t, hostPath, tt.paths)

			// a write that keeps the size, 500 ms after the last one
			require.NoError(t, os.WriteFile(shadow, []byte("root::"), 0o600))
			require.NoError(t, os.Chtimes(shadow, written, written.Add(500*time.Millisecond)))
			require.NoError(t, os.Chmod(shadow, 0o666))
			got := scan()
			t.Logf("write and chmod with %s: %q", tt.name, got)
			assert.ElementsMatch(t, tt.want, got)
		})
	}
}

func TestPeriodicDeduplicationKeepsDifferentChanges(t *testing.T) {
	hostPath := t.TempDir()
	etc := filepath.Join(hostPath, "etc")
	shadow := filepath.Join(etc, "shadow")
	require.NoError(t, os.Mkdir(etc, 0o755))
	require.NoError(t, os.WriteFile(shadow, []byte("a"), 0o600))
	all := HostFimPathConfig{OnCreate: true, OnChange: true, OnRemove: true, OnRename: true, OnChmod: true, OnMove: true}
	outer, inner := all, all
	outer.Path, inner.Path = "/", "/etc" // both see each change
	scan := periodicScans(t, hostPath, outer, inner)

	write := func(content string) {
		require.NoError(t, os.WriteFile(shadow, []byte(content), 0o600))
	}
	replace := func() {
		written, err := os.Stat(shadow)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(shadow+".new", []byte("xxx"), 0o600))
		require.NoError(t, os.Chtimes(shadow+".new", written.ModTime(), written.ModTime()))
		require.NoError(t, os.Rename(shadow+".new", shadow))
	}
	owner := []string{"chmod /etc/shadow"}
	if os.Geteuid() != 0 {
		owner = []string{} // a new owner needs root
	}
	for _, step := range []struct {
		name   string
		change func()
		want   []string
	}{
		{"mode", func() { require.NoError(t, os.Chmod(shadow, 0o666)) }, []string{"chmod /etc/shadow"}},
		{"owner", func() {
			if os.Geteuid() == 0 {
				require.NoError(t, os.Chown(shadow, 1234, 1234))
			}
		}, owner},
		{"mode back", func() { require.NoError(t, os.Chmod(shadow, 0o600)) }, []string{"chmod /etc/shadow"}},
		{"the first mode again", func() { require.NoError(t, os.Chmod(shadow, 0o666)) }, []string{"chmod /etc/shadow"}},
		{"nothing", func() {}, []string{}},
		{"write", func() { write("bb") }, []string{"change /etc/shadow"}},
		{"second write in the time window", func() { write("ccc") }, []string{}},
		{"replaced after a write, same size and time", replace, []string{"change /etc/shadow", "chmod /etc/shadow"}},
		{"write to the new file", func() { write("dddd") }, []string{"change /etc/shadow"}},
		{"second write to the new file", func() { write("eeeee") }, []string{}},
		{"replaced again", replace, []string{"change /etc/shadow"}},
	} {
		step.change()
		got := scan()
		t.Logf("%s: %q", step.name, got)
		assert.ElementsMatch(t, step.want, got, step.name)
	}
}

// Many other changes in the time window must not remove a write from the de-duplication cache.
func TestPeriodicDeduplicationOfWritesWithASmallCache(t *testing.T) {
	hostPath := t.TempDir()
	written, other := filepath.Join(hostPath, "written"), filepath.Join(hostPath, "other")
	require.NoError(t, os.WriteFile(written, []byte("a"), 0o600))
	require.NoError(t, os.WriteFile(other, nil, 0o600))
	scan := periodicScansWithCache(t, hostPath, 2, HostFimPathConfig{Path: "/", OnChange: true, OnChmod: true})

	require.NoError(t, os.WriteFile(written, []byte("bb"), 0o600))
	assert.Equal(t, []string{"change /written"}, scan())
	for _, mode := range []os.FileMode{0o601, 0o602, 0o603} {
		require.NoError(t, os.Chmod(other, mode))
		assert.Equal(t, []string{"chmod /other"}, scan())
	}
	require.NoError(t, os.WriteFile(written, []byte("ccc"), 0o600))
	got := scan()
	t.Logf("second write after three other changes, cache size 2: %q", got)
	assert.Empty(t, got)
}

// A change of only the status change time can be an extended attribute. It must not use the time
// window of the writes.
func TestPeriodicDeduplicationKeepsAWriteAfterAnExtendedAttribute(t *testing.T) {
	hostPath := t.TempDir()
	shadow := filepath.Join(hostPath, "etc", "shadow")
	require.NoError(t, os.Mkdir(filepath.Join(hostPath, "etc"), 0o755))
	require.NoError(t, os.WriteFile(shadow, []byte("a"), 0o600))
	scan := periodicScans(t, hostPath, HostFimPathConfig{Path: "/etc", OnChange: true})

	time.Sleep(20 * time.Millisecond) // the kernel clock of the status change time moves every few milliseconds
	err := unix.Setxattr(shadow, "user.test", []byte("x"), 0)
	if errors.Is(err, unix.ENOTSUP) {
		t.Skip("the filesystem of the test directory has no extended attributes")
	}
	require.NoError(t, err)
	assert.Equal(t, []string{"change /etc/shadow"}, scan(), "extended attribute")

	require.NoError(t, os.WriteFile(shadow, []byte("ab"), 0o600))
	assert.Equal(t, []string{"change /etc/shadow"}, scan(), "first write")

	require.NoError(t, os.WriteFile(shadow, []byte("abc"), 0o600))
	assert.Empty(t, scan(), "second write")
}

// Two directories that contain the same file are scanned one after the other. If the file changes
// between their scans, one of them has the change and the other one only a new status change time.
func TestPeriodicDeduplicationOfAChangeBetweenTwoDirectories(t *testing.T) {
	outer := HostFimPathConfig{Path: "/", OnChange: true}
	inner := HostFimPathConfig{Path: "/etc", OnChange: true}
	write := func(t *testing.T, shadow string) {
		require.NoError(t, os.WriteFile(shadow, []byte("ab"), 0o600))
	}
	replace := func(t *testing.T, shadow string) {
		write(t, shadow+".new")
		require.NoError(t, os.Rename(shadow+".new", shadow))
	}
	for _, tt := range []struct {
		name   string
		paths  []HostFimPathConfig
		change func(*testing.T, string)
		later  []string
	}{
		{"written, change first", []HostFimPathConfig{outer, inner}, write, []string{}},
		{"written, status change time first", []HostFimPathConfig{inner, outer}, write, []string{}},
		{"replaced, change first", []HostFimPathConfig{outer, inner}, replace, []string{"change /etc/shadow"}},
		{"replaced, status change time first", []HostFimPathConfig{inner, outer}, replace, []string{"change /etc/shadow"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			hostPath := t.TempDir()
			shadow := filepath.Join(hostPath, "etc", "shadow")
			require.NoError(t, os.Mkdir(filepath.Join(hostPath, "etc"), 0o755))
			require.NoError(t, os.WriteFile(shadow, []byte("a"), 0o600))
			sensor, scan := periodicSensorWithCache(t, hostPath, 1000, tt.paths...)

			tt.change(t, shadow)
			require.NoError(t, sensor.createSnapshotForDirectory(inner, false))
			info, err := os.Stat(shadow)
			require.NoError(t, err)
			time.Sleep(20 * time.Millisecond) // the kernel clock of the status change time moves every few milliseconds
			require.NoError(t, os.Chtimes(shadow, info.ModTime(), info.ModTime()))
			assert.Equal(t, []string{"change /etc/shadow"}, scan(), "both changes")

			// only a write starts the time window
			require.NoError(t, os.WriteFile(shadow, []byte("abc"), 0o600))
			assert.Equal(t, tt.later, scan(), "a later write")
		})
	}
}

// A write in the time window is not reported, so it must not hide a change that is.
func TestPeriodicDeduplicationKeepsAChangeAfterARepeatedWrite(t *testing.T) {
	outer := HostFimPathConfig{Path: "/", OnChange: true}
	inner := HostFimPathConfig{Path: "/etc", OnChange: true}
	for _, tt := range []struct {
		name  string
		paths []HostFimPathConfig
	}{
		{"write first", []HostFimPathConfig{outer, inner}},
		{"status change time first", []HostFimPathConfig{inner, outer}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			hostPath := t.TempDir()
			shadow := filepath.Join(hostPath, "etc", "shadow")
			require.NoError(t, os.Mkdir(filepath.Join(hostPath, "etc"), 0o755))
			require.NoError(t, os.WriteFile(shadow, []byte("a"), 0o600))
			sensor, scan := periodicSensorWithCache(t, hostPath, 1000, tt.paths...)

			require.NoError(t, os.WriteFile(shadow, []byte("ab"), 0o600))
			assert.Equal(t, []string{"change /etc/shadow"}, scan(), "the first write")

			require.NoError(t, os.WriteFile(shadow, []byte("abc"), 0o600))
			require.NoError(t, sensor.createSnapshotForDirectory(inner, false))
			hiddenWrite(t, shadow, "xyz")
			assert.Equal(t, []string{"change /etc/shadow"}, scan(), "a repeated write and a hidden write")
		})
	}
}

// The directories are scanned one after the other. What changes in between is reported too.
func TestPeriodicDeduplicationOfAChangeDuringAScan(t *testing.T) {
	for _, tt := range []struct {
		name   string
		before func(t *testing.T, etc string)
		during func(t *testing.T, etc string)
		events []string
	}{
		{
			"write after a hidden write",
			func(t *testing.T, etc string) { hiddenWrite(t, filepath.Join(etc, "shadow"), "b") },
			func(t *testing.T, etc string) {
				require.NoError(t, os.WriteFile(filepath.Join(etc, "shadow"), []byte("ab"), 0o600))
			},
			[]string{"change /etc/shadow", "change /etc/shadow"},
		},
		{
			"permissions after a hard link",
			func(t *testing.T, etc string) {
				require.NoError(t, os.Link(filepath.Join(etc, "shadow"), filepath.Join(etc, "..", "link")))
			},
			func(t *testing.T, etc string) {
				time.Sleep(20 * time.Millisecond)
				require.NoError(t, os.Chmod(filepath.Join(etc, "shadow"), 0o666))
			},
			[]string{"chmod /etc/shadow", "chmod /etc/shadow"},
		},
		{
			"write after other permissions",
			func(t *testing.T, etc string) { require.NoError(t, os.Chmod(filepath.Join(etc, "shadow"), 0o666)) },
			func(t *testing.T, etc string) {
				require.NoError(t, os.WriteFile(filepath.Join(etc, "shadow"), []byte("ab"), 0o600))
			},
			[]string{"chmod /etc/shadow", "change /etc/shadow"},
		},
		{
			"permissions after a replaced file",
			func(t *testing.T, etc string) {
				require.NoError(t, os.WriteFile(filepath.Join(etc, "..", "new"), []byte("b"), 0o600))
				require.NoError(t, os.Rename(filepath.Join(etc, "..", "new"), filepath.Join(etc, "shadow")))
			},
			func(t *testing.T, etc string) {
				time.Sleep(20 * time.Millisecond)
				require.NoError(t, os.Chmod(filepath.Join(etc, "shadow"), 0o666))
			},
			// the new status change time could also come from another write
			[]string{"change /etc/shadow", "change /etc/shadow", "chmod /etc/shadow"},
		},
		{
			"replaced after other permissions",
			func(t *testing.T, etc string) { require.NoError(t, os.Chmod(filepath.Join(etc, "shadow"), 0o666)) },
			func(t *testing.T, etc string) {
				require.NoError(t, os.WriteFile(filepath.Join(etc, "..", "new"), []byte("b"), 0o600))
				require.NoError(t, os.Chmod(filepath.Join(etc, "..", "new"), 0o666))
				require.NoError(t, os.Rename(filepath.Join(etc, "..", "new"), filepath.Join(etc, "shadow")))
			},
			[]string{"chmod /etc/shadow", "change /etc/shadow", "chmod /etc/shadow"},
		},
		{
			"other permissions for a directory twice",
			func(t *testing.T, etc string) { require.NoError(t, os.Chmod(filepath.Join(etc, "ssh"), 0o777)) },
			func(t *testing.T, etc string) { require.NoError(t, os.Chmod(filepath.Join(etc, "ssh"), 0o700)) },
			[]string{"chmod /etc/ssh", "chmod /etc/ssh"},
		},
		{
			"new subdirectory in a directory with other permissions",
			func(t *testing.T, etc string) { require.NoError(t, os.Chmod(filepath.Join(etc, "ssh"), 0o777)) },
			func(t *testing.T, etc string) { require.NoError(t, os.Mkdir(filepath.Join(etc, "ssh", "conf"), 0o755)) },
			[]string{"chmod /etc/ssh"},
		},
		{
			"new entry in a directory with other permissions",
			func(t *testing.T, etc string) { require.NoError(t, os.Chmod(filepath.Join(etc, "ssh"), 0o777)) },
			func(t *testing.T, etc string) {
				time.Sleep(20 * time.Millisecond)
				require.NoError(t, os.WriteFile(filepath.Join(etc, "ssh", "key"), nil, 0o600))
			},
			[]string{"chmod /etc/ssh"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			hostPath := t.TempDir()
			etc := filepath.Join(hostPath, "etc")
			require.NoError(t, os.MkdirAll(filepath.Join(etc, "ssh"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(etc, "shadow"), []byte("a"), 0o600))
			paths := []HostFimPathConfig{{Path: "/etc", OnChange: true, OnChmod: true}, {Path: "/", OnChange: true, OnChmod: true}}
			sensor, scan := periodicSensorWithCache(t, hostPath, 1000, paths...)
			require.Empty(t, scan())

			tt.before(t, etc)
			events := scanWithAChange(t, sensor, paths, func() { tt.during(t, etc) })
			assert.Equal(t, tt.events, events)
		})
	}
}

// The last snapshots of two directories can differ too, if a file changed between the scans before.
func TestPeriodicDeduplicationWithDifferentLastSnapshots(t *testing.T) {
	hostPath := t.TempDir()
	etc := filepath.Join(hostPath, "etc")
	shadow := filepath.Join(etc, "shadow")
	require.NoError(t, os.Mkdir(etc, 0o755))
	require.NoError(t, os.WriteFile(shadow, []byte("a"), 0o600))
	paths := []HostFimPathConfig{{Path: "/etc", OnChange: true}, {Path: "/", OnChange: true}}
	sensor, scan := periodicSensorWithCache(t, hostPath, 1000, paths...)
	require.Empty(t, scan())

	require.NoError(t, os.Chmod(shadow, 0o666))
	require.NoError(t, sensor.createSnapshotForDirectory(paths[1], false))
	require.NoError(t, os.Chmod(shadow, 0o600))
	hiddenWrite(t, shadow, "b")
	events := scanWithAChange(t, sensor, paths, func() {
		require.NoError(t, os.Chmod(shadow, 0o666))
		hiddenWrite(t, shadow, "c")
	})
	assert.Equal(t, []string{"change /etc/shadow", "change /etc/shadow"}, events)
}

// scanWithAChange scans two directories like performScan, with a change after the first one
func scanWithAChange(t *testing.T, sensor *HostFimSensorPeriodic, paths []HostFimPathConfig, change func()) []string {
	t.Helper()
	for i, path := range paths {
		if i == 1 {
			change()
		}
		require.NoError(t, sensor.createSnapshotForDirectory(path, false))
		snapshots := sensor.directorySnapshots[path.Path]
		for _, change := range sensor.comparator.CompareSnapshots(snapshots.GetPreviousSnapshot(), snapshots.GetCurrentSnapshot()) {
			sensor.reportChange(change, path)
		}
	}
	events := []string{}
	for _, event := range sensor.batchCollector.currentBatch {
		events = append(events, string(event.GetEventType())+" "+event.GetPath())
	}
	return events
}

// hiddenWrite writes content of the same size and sets the old modification time again
func hiddenWrite(t *testing.T, path, content string) {
	t.Helper()
	info, err := os.Stat(path)
	require.NoError(t, err)
	time.Sleep(20 * time.Millisecond) // the kernel clock of the status change time moves every few milliseconds
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	require.NoError(t, os.Chtimes(path, info.ModTime(), info.ModTime()))
}
