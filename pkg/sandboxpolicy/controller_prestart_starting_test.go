package sandboxpolicy

// fu1270 overrun r2 (Q5, prestart): BindStarting does not wait for the
// controller lock while a section instance starts; it refuses at once with
// ErrSectionStarting and touches no backend.

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// startingFakeBackend is fakeBackend with SectionStarter.
type startingFakeBackend struct {
	*fakeBackend
	starting *atomic.Bool
}

func (b startingFakeBackend) Starting() bool { return b.starting.Load() }

func TestBindStartingGivesUpDuringASectionStart(t *testing.T) {
	c, b, _ := startedController(t)
	var starting atomic.Bool
	c.backend = startingFakeBackend{fakeBackend: b, starting: &starting}
	c.mu.Lock() // a Reconcile (or a section Replace) that may wait for the start
	starting.Store(true)
	began := time.Now()
	res, err := c.BindStarting(context.Background(), prestartBinding(), classOf(c, prestartBinding()), began.Add(1750*time.Millisecond))
	took := time.Since(began)
	c.mu.Unlock()
	if !errors.Is(err, ErrSectionStarting) || res.Confirmed {
		t.Fatalf("BindStarting during a start: %+v %v, want ErrSectionStarting", res, err)
	}
	if took > 50*time.Millisecond {
		t.Fatalf("BindStarting took %s during a start", took)
	}
	if b.replacements != 0 {
		t.Fatal("backend touched without the lock")
	}
	// No start: the lock is waited for as before, and the bind confirms.
	starting.Store(false)
	c.mu.Lock()
	time.AfterFunc(20*time.Millisecond, c.mu.Unlock)
	res, err = c.BindStarting(context.Background(), prestartBinding(), classOf(c, prestartBinding()), time.Now().Add(time.Second))
	if err != nil || !res.Confirmed {
		t.Fatalf("BindStarting after the start: %+v %v", res, err)
	}
}
