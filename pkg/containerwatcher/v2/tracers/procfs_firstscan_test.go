package tracers

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	tracercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/tracer-collection"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/processtree"
	"github.com/kubescape/node-agent/pkg/processtree/conversion"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func chanClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func newTestProcfsTracer(t *testing.T, callback func(utils.K8sEvent, string, uint32)) *ProcfsTracer {
	t.Helper()
	cc := &containercollection.ContainerCollection{}
	tc, err := tracercollection.NewTracerCollection(cc)
	require.NoError(t, err)
	return NewProcfsTracer(cc, tc, containercollection.ContainerSelector{}, callback, func(utils.K8sEvent, string, uint32) {},
		config.Config{ProcfsScanInterval: time.Hour, ProcfsPidScanInterval: time.Hour}, processtree.NewProcessTreeManagerMock())
}

// TestProcfsTracer_FirstScanDone_NotStarted: a tracer that never started
// reports a closed channel, so a waiter never hangs.
func TestProcfsTracer_FirstScanDone_NotStarted(t *testing.T) {
	var nilTracer *ProcfsTracer
	assert.True(t, chanClosed(nilTracer.FirstScanDone()))
	assert.True(t, chanClosed(newTestProcfsTracer(t, nil).FirstScanDone()))
}

// TestProcfsTracer_FirstScanDone_AfterCallbacks: the tracer's signal closes
// only after the callback has run for every process of the first scan.
func TestProcfsTracer_FirstScanDone_AfterCallbacks(t *testing.T) {
	var mu sync.Mutex
	seen := map[uint32]bool{}
	tracer := newTestProcfsTracer(t, func(_ utils.K8sEvent, _ string, pid uint32) {
		mu.Lock()
		seen[pid] = true
		mu.Unlock()
	})
	require.NoError(t, tracer.Start(t.Context()))
	defer tracer.Stop()

	select {
	case <-tracer.FirstScanDone():
	case <-time.After(10 * time.Second):
		t.Fatal("first-scan signal did not close")
	}
	mu.Lock()
	defer mu.Unlock()
	assert.True(t, seen[uint32(os.Getpid())], "own PID not processed before the signal")
	assert.True(t, seen[1], "PID 1 not processed before the signal")
}

// TestProcfsTracer_ProcessEvents_DrainsBeforeSignal: when the feeder's signal
// arrives with events still queued, the tracer closes its own signal only
// after it has handled exactly those queued events.
func TestProcfsTracer_ProcessEvents_DrainsBeforeSignal(t *testing.T) {
	release := make(chan struct{})
	var mu sync.Mutex
	handled := 0
	tracer := newTestProcfsTracer(t, func(utils.K8sEvent, string, uint32) {
		<-release
		mu.Lock()
		handled++
		mu.Unlock()
	})

	events := make(chan conversion.ProcessEvent, 8)
	for pid := uint32(1); pid <= 3; pid++ {
		events <- conversion.ProcessEvent{Type: conversion.ProcfsEvent, PID: pid}
	}
	feederDone := make(chan struct{})
	close(feederDone)
	sig := newFirstScanSignal()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		tracer.processEvents(ctx, events, feederDone, sig)
	}()

	time.Sleep(50 * time.Millisecond)
	assert.False(t, chanClosed(sig.ch), "signal closed while first-scan events are still queued")
	close(release)
	select {
	case <-sig.ch:
	case <-time.After(5 * time.Second):
		t.Fatal("signal did not close after the queue drained")
	}
	mu.Lock()
	assert.Equal(t, 3, handled)
	mu.Unlock()

	cancel()
	<-exited
}

// TestProcfsTracer_ProcessEvents_CancelClosesSignal: a consumer that stops
// (Stop or a cancelled context) before the feeder's first scan ends still
// closes the signal, so a waiter never hangs.
func TestProcfsTracer_ProcessEvents_CancelClosesSignal(t *testing.T) {
	tracer := newTestProcfsTracer(t, nil)
	sig := newFirstScanSignal()
	ctx, cancel := context.WithCancel(t.Context())
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		tracer.processEvents(ctx, make(chan conversion.ProcessEvent), make(chan struct{}), sig)
	}()
	time.Sleep(50 * time.Millisecond)
	assert.False(t, chanClosed(sig.ch))
	cancel()
	<-exited
	assert.True(t, chanClosed(sig.ch))
}

// TestProcfsTracer_FirstScanDone_StopAndRestart: after Stop the signal is
// closed; a restart arms a new one that closes after the new first scan.
func TestProcfsTracer_FirstScanDone_StopAndRestart(t *testing.T) {
	tracer := newTestProcfsTracer(t, nil)
	require.NoError(t, tracer.Start(t.Context()))
	first := tracer.FirstScanDone()
	require.NoError(t, tracer.Stop())
	assert.True(t, chanClosed(first))

	require.NoError(t, tracer.Start(t.Context()))
	defer tracer.Stop()
	second := tracer.FirstScanDone()
	assert.NotEqual(t, first, second)
	select {
	case <-second:
	case <-time.After(10 * time.Second):
		t.Fatal("first-scan signal did not close after restart")
	}
}
