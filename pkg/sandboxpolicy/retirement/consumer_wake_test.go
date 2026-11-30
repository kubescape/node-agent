// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package retirement

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	clienttesting "k8s.io/client-go/testing"
)

// echoEntries is the status writer of a real cluster: every entry write of
// this node is a MODIFIED event of R on the watch.
type echoEntries struct {
	inner  *fakeEntries
	events *watch.FakeWatcher
	obj    runtime.Object
	writes atomic.Int32
}

func (e *echoEntries) WriteEntry(ctx context.Context, name string, entry Entry) error {
	err := e.inner.WriteEntry(ctx, name, entry)
	e.writes.Add(1)
	e.events.Modify(e.obj.DeepCopyObject())
	return err
}

// A failed attempt is retried every Retry, not on the watch events of its
// own (or other nodes') status writes; an event of a new generation still
// wakes Run at once.
func TestRunFailedAttemptWaitsForRetry(t *testing.T) {
	request := testRequest(testSpec(), "r-uid")
	r := newRig(t, newKube("3"), request)
	r.c.cfg.Sleep = sleep
	r.c.cfg.Retry = time.Hour
	var retires atomic.Int32
	r.fence.retire = func(context.Context, func(context.Context) error) (Receipt, error) {
		retires.Add(1)
		return Receipt{}, errors.New("retire failed after the write")
	}
	events := watch.NewFakeWithChanSize(100, false)
	r.dyn.PrependWatchReactor(Resource, func(clienttesting.Action) (bool, watch.Interface, error) { return true, events, nil })
	echo := &echoEntries{inner: r.entries, events: events, obj: request}
	r.c.cfg.Entries = echo
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.c.Run(ctx); close(done) }()
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				cancel()
				t.Fatalf("timed out waiting for %s (retires %d, writes %d)", what, retires.Load(), echo.writes.Load())
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitFor("the first failed attempt", func() bool { return retires.Load() == 1 && echo.writes.Load() >= 2 })
	// Its Observed and Failed writes (and another node's write of the same
	// request) are on the watch: none of them starts another attempt.
	events.Modify(request.DeepCopyObject())
	time.Sleep(300 * time.Millisecond)
	if n := retires.Load(); n != 1 {
		cancel()
		t.Fatalf("status writes woke %d attempts within Retry", n)
	}
	// A new generation of the request wakes Run at once.
	changed := request.DeepCopy()
	changed.SetGeneration(2)
	events.Modify(changed)
	waitFor("the attempt for a new generation", func() bool { return retires.Load() == 2 })
	time.Sleep(200 * time.Millisecond)
	cancel()
	<-done
	if n := retires.Load(); n != 2 {
		t.Fatalf("%d attempts, want 2", n)
	}
}
