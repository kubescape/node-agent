package feeder

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/processtree"
	"github.com/kubescape/node-agent/pkg/processtree/conversion"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// TestProcfsFeeder_FirstScanDone_AfterScan: the signal closes only after the
// first scan has handed every process event to the subscriber.
func TestProcfsFeeder_FirstScanDone_AfterScan(t *testing.T) {
	f := NewProcfsFeeder(time.Hour, time.Hour, processtree.NewProcessTreeManagerMock())
	require.NotNil(t, f.FirstScanDone())
	assert.False(t, isClosed(f.FirstScanDone()), "closed before Start")

	// Larger than any test host's process count: the scan never blocks.
	ch := make(chan conversion.ProcessEvent, 1<<16)
	f.Subscribe(ch)
	require.NoError(t, f.Start(t.Context()))
	defer f.Stop()

	waitClosed(t, f.FirstScanDone(), "first scan")

	// Everything the first scan sent is already in the channel.
	ownPid := uint32(os.Getpid())
	found := false
	for n := len(ch); n > 0; n-- {
		if (<-ch).PID == ownPid {
			found = true
		}
	}
	assert.True(t, found, "own PID not delivered before the first-scan signal")
}

// TestProcfsFeeder_FirstScanDone_Cancel: a scan blocked on a subscriber that
// never reads still closes the signal when the context is cancelled.
func TestProcfsFeeder_FirstScanDone_Cancel(t *testing.T) {
	f := NewProcfsFeeder(time.Hour, time.Hour, processtree.NewProcessTreeManagerMock())
	f.Subscribe(make(chan conversion.ProcessEvent)) // unbuffered, never read

	ctx, cancel := context.WithCancel(t.Context())
	require.NoError(t, f.Start(ctx))
	defer f.Stop()

	time.Sleep(100 * time.Millisecond)
	assert.False(t, isClosed(f.FirstScanDone()), "closed while the scan is blocked")
	cancel()
	waitClosed(t, f.FirstScanDone(), "first-scan signal after cancel")
}

// TestProcfsFeeder_FirstScanDone_NoPIDs: a scan that finds no PID still closes
// the signal.
func TestProcfsFeeder_FirstScanDone_NoPIDs(t *testing.T) {
	f := NewProcfsFeeder(time.Hour, time.Hour, processtree.NewProcessTreeManagerMock())
	f.procfsPath = t.TempDir() // an empty "proc": no PID directories
	require.NoError(t, f.Start(t.Context()))
	defer f.Stop()
	waitClosed(t, f.FirstScanDone(), "first-scan signal with zero PIDs")
}

// TestProcfsFeeder_FirstScanDone_ClosesOnce: concurrent closes never panic and
// a restart gives a fresh signal (run with -race).
func TestProcfsFeeder_FirstScanDone_ClosesOnce(t *testing.T) {
	f := NewProcfsFeeder(time.Hour, time.Hour, processtree.NewProcessTreeManagerMock())
	f.procfsPath = t.TempDir()

	sig := f.firstScan
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			sig.markDone()
			_ = f.FirstScanDone()
		})
	}
	wg.Wait()
	assert.True(t, isClosed(sig.ch))

	// Start after the signal closed (a restart) arms a new one.
	require.NoError(t, f.Start(t.Context()))
	waitClosed(t, f.FirstScanDone(), "first run")
	require.NoError(t, f.Stop())
	first := f.FirstScanDone()

	require.NoError(t, f.Start(t.Context()))
	second := f.FirstScanDone()
	waitClosed(t, second, "second run")
	require.NoError(t, f.Stop())
	assert.NotEqual(t, first, second, "a restart reuses the closed signal")
}
