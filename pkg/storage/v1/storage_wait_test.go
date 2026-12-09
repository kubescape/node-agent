package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cenkalti/backoff/v4"
)

// FU-N3-1: the wait retries until storage serves, and gives up with an
// error after its bound (the caller decides what a failure means).
func TestWaitForStorageRetriesThenSucceeds(t *testing.T) {
	calls := 0
	err := waitForStorage(func(context.Context) error {
		calls++
		if calls < 3 {
			return errors.New("the server is currently unable to handle the request")
		}
		return nil
	}, time.Second, backoff.WithMaxRetries(&backoff.ZeroBackOff{}, 5))
	if err != nil || calls != 3 {
		t.Fatalf("err %v after %d probes, want nil after 3", err, calls)
	}
}

func TestWaitForStorageGivesUpAfterBound(t *testing.T) {
	calls := 0
	unavailable := errors.New("the server is currently unable to handle the request")
	err := waitForStorage(func(context.Context) error { calls++; return unavailable }, time.Second, backoff.WithMaxRetries(&backoff.ZeroBackOff{}, 4))
	if !errors.Is(err, unavailable) || calls != 5 {
		t.Fatalf("err %v after %d probes, want the probe error after 5", err, calls)
	}
}

// FU-N3-1b: each probe has its own deadline, so a hung call (one that only
// returns when its context ends) cannot stretch the wait.
func TestWaitForStorageBoundsAHungProbe(t *testing.T) {
	calls := 0
	start := time.Now()
	err := waitForStorage(func(ctx context.Context) error {
		calls++
		<-ctx.Done()
		return ctx.Err()
	}, 20*time.Millisecond, backoff.WithMaxRetries(&backoff.ZeroBackOff{}, 2))
	if !errors.Is(err, context.DeadlineExceeded) || calls != 3 {
		t.Fatalf("err %v after %d probes, want DeadlineExceeded after 3", err, calls)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("the wait took %v with hung probes", elapsed)
	}
}
