package containerwatcher

import (
	"context"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
)

// firstScanTracer is a procfs tracer stub that exposes a first-scan signal.
type firstScanTracer struct {
	*startRecordingTracer
	done chan struct{}
}

func (t *firstScanTracer) FirstScanDone() <-chan struct{} { return t.done }

// TestStartAllTracersWaitsForFirstScanSignal: eBPF tracers start when the
// procfs first scan ends, not after the scan interval.
func TestStartAllTracersWaitsForFirstScanSignal(t *testing.T) {
	procfs := &firstScanTracer{newStartRecordingTracer(utils.ProcfsEventType), make(chan struct{})}
	exec := newStartRecordingTracer(utils.ExecveEventType)
	tm := NewTracerManager(config.Config{ProcfsScanInterval: time.Hour}, staticTracerFactory{procfs, exec})

	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- tm.StartAllTracers(ctx) }()

	waitClosed(t, procfs.started, "procfs tracer start")
	time.Sleep(100 * time.Millisecond)
	assert.False(t, exec.wasStarted(), "eBPF tracer started before the first scan ended")

	close(procfs.done)
	waitClosed(t, exec.started, "eBPF tracer start after the first scan")
	cancel() // skip the 2 s stagger after the last tracer
	assert.ErrorIs(t, <-result, context.Canceled)
}

// TestStartAllTracersFirstScanSafetyTimeout: a first scan that never ends
// delays the eBPF tracers only up to the scan interval.
func TestStartAllTracersFirstScanSafetyTimeout(t *testing.T) {
	procfs := &firstScanTracer{newStartRecordingTracer(utils.ProcfsEventType), make(chan struct{})} // never closed
	exec := newStartRecordingTracer(utils.ExecveEventType)
	tm := NewTracerManager(config.Config{ProcfsScanInterval: 200 * time.Millisecond}, staticTracerFactory{procfs, exec})

	ctx, cancel := context.WithCancel(context.Background())
	begin := time.Now()
	result := make(chan error, 1)
	go func() { result <- tm.StartAllTracers(ctx) }()

	waitClosed(t, exec.started, "eBPF tracer start after the safety timeout")
	assert.GreaterOrEqual(t, time.Since(begin), 200*time.Millisecond)
	cancel()
	assert.ErrorIs(t, <-result, context.Canceled)
}

// TestStartAllTracersFirstScanCancel: cancel during the wait returns at once.
func TestStartAllTracersFirstScanCancel(t *testing.T) {
	procfs := &firstScanTracer{newStopRecordingTracer(utils.ProcfsEventType), make(chan struct{})}
	exec := newStartRecordingTracer(utils.ExecveEventType)
	tm := NewTracerManager(config.Config{ProcfsScanInterval: time.Hour}, staticTracerFactory{procfs, exec})

	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- tm.StartAllTracers(ctx) }()
	waitClosed(t, procfs.started, "procfs tracer start")
	cancel()
	select {
	case err := <-result:
		assert.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("cancel did not end the first-scan wait")
	}
	assert.False(t, exec.wasStarted())
	waitClosed(t, procfs.stopped, "procfs tracer cleanup after first-scan cancellation")
}
