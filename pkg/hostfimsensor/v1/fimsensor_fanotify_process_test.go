//go:build linux

package hostfimsensor

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/opcoder0/fanotify"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An event names the process that touched the file, not node-agent.
func TestFanotifyEventNamesTheProcessThatCausedIt(t *testing.T) {
	cmd := exec.Command("sleep", "60")
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	// the command line is that of sleep only after the exec
	require.Eventually(t, func() bool {
		cmdline, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(cmd.Process.Pid), "cmdline"))
		return err == nil && string(cmdline) == "sleep\x0060\x00"
	}, 5*time.Second, 5*time.Millisecond)

	sensor := &HostFimSensorFanotify{hostPath: t.TempDir()}
	event := sensor.convertFanotifyEventToFimEvent(fanotify.Event{
		Path:       filepath.Join(sensor.hostPath, "etc"),
		FileName:   "passwd",
		EventTypes: fanotify.FileModified,
		Pid:        cmd.Process.Pid,
	})

	require.NotNil(t, event)
	assert.Equal(t, uint32(cmd.Process.Pid), event.GetProcessPid())
	assert.Equal(t, "sleep", event.GetProcessName())
	assert.Equal(t, []string{"sleep", "60"}, event.GetProcessArgs())
}

func TestFanotifyEventOfAnExitedProcess(t *testing.T) {
	cmd := exec.Command("true")
	require.NoError(t, cmd.Run())

	sensor := &HostFimSensorFanotify{hostPath: t.TempDir()}
	event := sensor.convertFanotifyEventToFimEvent(fanotify.Event{
		Path:       sensor.hostPath,
		FileName:   "passwd",
		EventTypes: fanotify.FileDeleted,
		Pid:        cmd.Process.Pid,
	})

	require.NotNil(t, event)
	assert.Equal(t, uint32(cmd.Process.Pid), event.GetProcessPid(), "the pid is known even when the process is gone")
	assert.Empty(t, event.GetProcessName())
	assert.Empty(t, event.GetProcessArgs())
}

func TestFanotifyEventWithoutAPid(t *testing.T) {
	sensor := &HostFimSensorFanotify{hostPath: t.TempDir()}
	event := sensor.convertFanotifyEventToFimEvent(fanotify.Event{
		Path:       sensor.hostPath,
		FileName:   "passwd",
		EventTypes: fanotify.FileModified,
	})

	require.NotNil(t, event)
	assert.Zero(t, event.GetProcessPid())
	assert.Empty(t, event.GetProcessName())
	assert.Empty(t, event.GetProcessArgs())
}
