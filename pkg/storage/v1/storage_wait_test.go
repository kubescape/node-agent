package storage

import (
	"errors"
	"testing"

	"github.com/cenkalti/backoff/v4"
)

// FU-N3-1: the wait retries until storage serves, and gives up with an
// error after its bound (the caller decides what a failure means).
func TestWaitForStorageRetriesThenSucceeds(t *testing.T) {
	calls := 0
	err := waitForStorage(func() error {
		calls++
		if calls < 3 {
			return errors.New("the server is currently unable to handle the request")
		}
		return nil
	}, backoff.WithMaxRetries(&backoff.ZeroBackOff{}, 5))
	if err != nil || calls != 3 {
		t.Fatalf("err %v after %d probes, want nil after 3", err, calls)
	}
}

func TestWaitForStorageGivesUpAfterBound(t *testing.T) {
	calls := 0
	unavailable := errors.New("the server is currently unable to handle the request")
	err := waitForStorage(func() error { calls++; return unavailable }, backoff.WithMaxRetries(&backoff.ZeroBackOff{}, 4))
	if !errors.Is(err, unavailable) || calls != 5 {
		t.Fatalf("err %v after %d probes, want the probe error after 5", err, calls)
	}
}
