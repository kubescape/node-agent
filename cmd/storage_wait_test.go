package main

import (
	"errors"
	"os"
	"syscall"
	"testing"
	"time"
)

// FU-N3-1: with sandbox policy on, the storage wait runs in the background,
// so what starts after it (the sandbox policy service, its start gate and
// the startup taint removal) does not wait for storage. Main waits for the
// result before the dynamic watcher starts.
func TestStorageWaitInBackgroundDoesNotBlock(t *testing.T) {
	release := make(chan struct{})
	ready := waitInBackground(func() error { <-release; return nil })
	// Storage is unavailable: the caller is already past the wait.
	select {
	case err := <-ready:
		t.Fatalf("result %v before storage was ready", err)
	case <-time.After(50 * time.Millisecond):
	}
	// Storage arrives later: the result is delivered once.
	close(release)
	sig, err := awaitStorage(ready, make(chan os.Signal, 1))
	if sig != nil || err != nil {
		t.Fatalf("awaitStorage: signal %v, err %v", sig, err)
	}
}

// A storage wait that gives up is returned to main, which withdraws the
// sandbox service and exits.
func TestAwaitStorageReturnsTheFailure(t *testing.T) {
	failed := errors.New("too many retries waiting for storage")
	sig, err := awaitStorage(waitInBackground(func() error { return failed }), make(chan os.Signal, 1))
	if sig != nil || !errors.Is(err, failed) {
		t.Fatalf("awaitStorage: signal %v, err %v", sig, err)
	}
}

// A shutdown signal while storage is still unavailable ends the wait, so the
// sandbox service closes within the grace period.
func TestAwaitStorageShutdownFirst(t *testing.T) {
	shutdown := make(chan os.Signal, 1)
	shutdown <- syscall.SIGTERM
	never := make(chan error)
	sig, err := awaitStorage(never, shutdown)
	if sig != syscall.SIGTERM || err != nil {
		t.Fatalf("awaitStorage: signal %v, err %v", sig, err)
	}
}

// Sandbox policy off: storage was waited for before anything started (nil
// channel), and awaitStorage returns at once without reading a signal.
func TestAwaitStorageAlreadyReady(t *testing.T) {
	shutdown := make(chan os.Signal, 1)
	shutdown <- syscall.SIGTERM
	sig, err := awaitStorage(nil, shutdown)
	if sig != nil || err != nil || len(shutdown) != 1 {
		t.Fatalf("awaitStorage: signal %v, err %v, pending signals %d", sig, err, len(shutdown))
	}
}
