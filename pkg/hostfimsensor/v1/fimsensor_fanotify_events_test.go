//go:build linux

package hostfimsensor

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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

// Needs CAP_SYS_ADMIN and CAP_DAC_READ_SEARCH, as node-agent does: go test -c, then run the binary as root.
func TestFanotifySensorReportsEvents(t *testing.T) {
	if !canUseFanotify() {
		t.Skip("fanotify is not available")
	}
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

	// every path is watched, and the file descriptors of the events are closed
	before := openFiles(t)
	for i := range 100 {
		require.NoError(t, os.WriteFile(filepath.Join(cron, fmt.Sprint(i)), nil, 0o644))
		assert.Equal(t, fimtypes.FimEventTypeCreate, next().GetEventType())
	}
	assert.Less(t, openFiles(t), before+50)
}

// A changing directory must not break Stop.
func TestFanotifySensorStopsUnderLoad(t *testing.T) {
	if !canUseFanotify() {
		t.Skip("fanotify is not available")
	}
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
	for range 30 {
		sensor := NewHostFimSensorFanotifyWithConfig(hostPath, []HostFimPathConfig{{Path: "/", OnCreate: true, OnChange: true, OnRemove: true}},
			&exporters.ExporterMock{}, HostFimBatchConfig{MaxBatchSize: 10, BatchTimeout: time.Second}, HostFimDedupConfig{})
		if !assert.NoError(t, sensor.Start()) {
			break
		}
		time.Sleep(time.Millisecond)
		sensor.Stop()
	}
	close(done)
	writer.Wait()
}

// The second path is a symbolic link to itself, which cannot be opened.
func TestFanotifySensorFailsForOnePath(t *testing.T) {
	if !canUseFanotify() {
		t.Skip("fanotify is not available")
	}
	hostPath := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(hostPath, "etc"), 0o755))
	require.NoError(t, os.Symlink("loop", filepath.Join(hostPath, "loop")))
	before := openFiles(t)
	sensor := NewHostFimSensorFanotifyWithConfig(hostPath, []HostFimPathConfig{{Path: "/etc", OnCreate: true}, {Path: "/loop", OnCreate: true}},
		&exporters.ExporterMock{}, HostFimBatchConfig{MaxBatchSize: 1, BatchTimeout: time.Second}, HostFimDedupConfig{})
	require.ErrorContains(t, sensor.Start(), "/loop")
	// the library keeps one descriptor for each listener
	assert.LessOrEqual(t, openFiles(t), before+2)
}

func openFiles(t *testing.T) int {
	t.Helper()
	files, err := os.ReadDir("/proc/self/fd")
	require.NoError(t, err)
	return len(files)
}
