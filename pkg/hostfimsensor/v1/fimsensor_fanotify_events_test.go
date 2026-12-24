//go:build linux

package hostfimsensor

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/exporters"
	fimtypes "github.com/kubescape/node-agent/pkg/hostfimsensor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fimEventRecorder struct {
	exporters.ExporterMock
	events chan fimtypes.FimEvent
}

func (r *fimEventRecorder) SendFimAlerts(events []fimtypes.FimEvent) {
	for _, event := range events {
		r.events <- event
	}
}

// requireFanotify skips a test without fanotify, but fails it in CI, which runs the tests as root.
func requireFanotify(t *testing.T) {
	t.Helper()
	if canUseFanotify() {
		return
	}
	if os.Getenv("CI") != "" {
		t.Fatal("fanotify is not available")
	}
	t.Skip("fanotify is not available")
}

// Needs CAP_SYS_ADMIN, as node-agent does: go test -c, then run the binary as root.
func TestFanotifySensorReportsEvents(t *testing.T) {
	requireFanotify(t)
	hostPath := t.TempDir()
	etc := filepath.Join(hostPath, "etc")
	cron := filepath.Join(hostPath, "cron.d")
	require.NoError(t, os.Mkdir(etc, 0o755))
	require.NoError(t, os.Mkdir(cron, 0o755))

	recorder := &fimEventRecorder{events: make(chan fimtypes.FimEvent, 1000)}
	sensor := NewHostFimSensorFanotifyWithConfig(hostPath, []HostFimPathConfig{
		{Path: "/etc", OnCreate: true, OnRemove: true},
		{Path: "/cron.d", OnCreate: true},
	}, recorder, HostFimBatchConfig{MaxBatchSize: 1, BatchTimeout: time.Second}, HostFimDedupConfig{})

	started := make(chan error, 1)
	go func() { started <- sensor.Start() }()
	select {
	case err := <-started:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not return")
	}
	defer sensor.Stop()

	next := func() fimtypes.FimEvent {
		select {
		case event := <-recorder.events:
			return event
		case <-time.After(5 * time.Second):
			t.Fatal("no FIM event")
			return nil
		}
	}

	// the shell stays alive, so that its name can be read
	shell := exec.Command("sh", "-c", `echo x > "$0"; read -r _`, filepath.Join(etc, "passwd"))
	stdin, err := shell.StdinPipe()
	require.NoError(t, err)
	require.NoError(t, shell.Start())
	defer func() {
		_ = stdin.Close()
		_ = shell.Wait()
	}()
	event := next()
	assert.Equal(t, fimtypes.FimEventTypeCreate, event.GetEventType())
	assert.Equal(t, "/etc/passwd", event.GetPath())
	assert.Equal(t, uint32(shell.Process.Pid), event.GetProcessPid())
	assert.Equal(t, "sh", event.GetProcessName())

	require.NoError(t, os.Remove(filepath.Join(etc, "passwd")))
	event = next()
	assert.Equal(t, fimtypes.FimEventTypeRemove, event.GetEventType())
	assert.Equal(t, "/etc/passwd", event.GetPath())

	// every path is watched, and an event leaves no file descriptor open
	before := openFiles(t)
	for i := range 100 {
		require.NoError(t, os.WriteFile(filepath.Join(cron, fmt.Sprint(i)), nil, 0o644))
		assert.Equal(t, fimtypes.FimEventTypeCreate, next().GetEventType())
	}
	assert.Less(t, openFiles(t), before+50)
}

// The kernel returns the events of a burst together. None of them may be lost.
func TestFanotifySensorReportsEveryEventOfABurst(t *testing.T) {
	requireFanotify(t)
	hostPath := t.TempDir()
	recorder := &fimEventRecorder{events: make(chan fimtypes.FimEvent, 10000)}
	sensor := NewHostFimSensorFanotifyWithConfig(hostPath, []HostFimPathConfig{{Path: "/", OnCreate: true}},
		recorder, HostFimBatchConfig{MaxBatchSize: 1, BatchTimeout: time.Second}, HostFimDedupConfig{})
	require.NoError(t, sensor.Start())
	defer sensor.Stop()

	want := map[string]bool{}
	for i := range 2000 {
		name := fmt.Sprintf("/file-with-a-longer-name-%d", i)
		want[name] = true
		require.NoError(t, os.WriteFile(filepath.Join(hostPath, name), nil, 0o644))
	}
	for len(want) > 0 {
		select {
		case event := <-recorder.events:
			delete(want, event.GetPath())
		case <-time.After(3 * time.Second):
			t.Fatalf("%d of 2000 files have no FIM event", len(want))
		}
	}
}

// A configured path can be a file, also behind a symbolic link.
func TestFanotifySensorReportsAFile(t *testing.T) {
	requireFanotify(t)
	hostPath := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(hostPath, "target"), nil, 0o644))
	require.NoError(t, os.Symlink("target", filepath.Join(hostPath, "link")))
	recorder := &fimEventRecorder{events: make(chan fimtypes.FimEvent, 100)}
	sensor := NewHostFimSensorFanotifyWithConfig(hostPath, []HostFimPathConfig{{Path: "/link", OnChange: true}},
		recorder, HostFimBatchConfig{MaxBatchSize: 1, BatchTimeout: time.Second}, HostFimDedupConfig{})
	require.NoError(t, sensor.Start())
	defer sensor.Stop()

	require.NoError(t, os.WriteFile(filepath.Join(hostPath, "target"), []byte("x"), 0o644))
	select {
	case event := <-recorder.events:
		assert.Equal(t, fimtypes.FimEventTypeChange, event.GetEventType())
		assert.Equal(t, "/link", event.GetPath())
	case <-time.After(5 * time.Second):
		t.Fatal("no FIM event")
	}
}

// A changing directory must not break Stop.
func TestFanotifySensorStopsUnderLoad(t *testing.T) {
	requireFanotify(t)
	hostPath := t.TempDir()
	done := make(chan struct{})
	var writer sync.WaitGroup
	writer.Go(func() {
		for {
			select {
			case <-done:
				return
			default:
				_ = os.WriteFile(filepath.Join(hostPath, "file"), []byte("x"), 0o644)
				_ = os.Remove(filepath.Join(hostPath, "file"))
			}
		}
	})
	var files, goroutines int
	for i := range 31 {
		sensor := NewHostFimSensorFanotifyWithConfig(hostPath, []HostFimPathConfig{{Path: "/", OnCreate: true, OnChange: true, OnRemove: true}},
			&exporters.ExporterMock{}, HostFimBatchConfig{MaxBatchSize: 10, BatchTimeout: time.Second}, HostFimDedupConfig{})
		if !assert.NoError(t, sensor.Start()) {
			break
		}
		time.Sleep(time.Millisecond)
		sensor.Stop()
		if i == 0 { // the first sensor also starts the poller of the Go runtime
			files, goroutines = openFiles(t), runtime.NumGoroutine()
		}
	}
	// a stopped sensor leaves nothing behind
	assert.LessOrEqual(t, openFiles(t), files+1) // the writer can have a file open
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.LessOrEqual(c, runtime.NumGoroutine(), goroutines+5)
	}, 5*time.Second, 10*time.Millisecond)
	close(done)
	writer.Wait()
}

// The second path is a symbolic link to itself, which cannot be opened.
func TestFanotifySensorFailsForOnePath(t *testing.T) {
	requireFanotify(t)
	hostPath := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(hostPath, "etc"), 0o755))
	require.NoError(t, os.Symlink("loop", filepath.Join(hostPath, "loop")))
	before, goroutines := openFiles(t), runtime.NumGoroutine()
	for range 20 {
		sensor := NewHostFimSensorFanotifyWithConfig(hostPath, []HostFimPathConfig{{Path: "/etc", OnCreate: true}, {Path: "/loop", OnCreate: true}},
			&exporters.ExporterMock{}, HostFimBatchConfig{MaxBatchSize: 1, BatchTimeout: time.Second},
			HostFimDedupConfig{DedupEnabled: true, DedupTimeWindow: time.Minute, MaxCacheSize: 10})
		require.ErrorContains(t, sensor.Start(), "/loop")
	}
	assert.Equal(t, before, openFiles(t))
	assert.Less(t, runtime.NumGoroutine(), goroutines+10)
}

func openFiles(t *testing.T) int {
	t.Helper()
	files, err := os.ReadDir("/proc/self/fd")
	require.NoError(t, err)
	return len(files)
}
