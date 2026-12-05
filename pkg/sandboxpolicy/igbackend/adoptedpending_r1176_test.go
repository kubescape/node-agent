package igbackend

import (
	"errors"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/ebpf/gadgets/common/enforcement"
)

// TestR1176AdoptedPendingSurvivalOff (CodeRabbit #1176 4810415561): restart
// survival that could not read the previous runs' sets (survivalOff, no
// pins) cannot tell: an error. With no restart state and no read failure,
// none remains.
func TestR1176AdoptedPendingSurvivalOff(t *testing.T) {
	b, _ := newGate(t)
	b.pins, b.survivalOff = nil, errors.New("privilege restart survival off for this run, pinned sets kept: EIO")
	if strict, err := b.AdoptedPending(podCgroup, time.Now().Add(time.Minute)); strict || err == nil {
		t.Fatalf("restart survival off after a read failure: %v %v, want an error", strict, err)
	}
	b.survivalOff = nil
	if strict, err := b.AdoptedPending(podCgroup, time.Now().Add(time.Minute)); strict || err != nil {
		t.Fatalf("no restart state: %v %v", strict, err)
	}
}

// TestR1176AdoptedPendingReadsOldSets (Copilot #1176 4810380460, CodeRabbit
// 4810415570): after a fresh start (a failed or incompatible restore), an
// old set judges with its own state: its Strict pending mark is reported
// even though the instance's own adopted entries are empty; an unvalidated
// or unreadable old set is an error; an old set on the restored maps is
// the instance's (its entries are read there).
func TestR1176AdoptedPendingReadsOldSets(t *testing.T) {
	b, _ := newGate(t)
	b.pins.settled = false
	const dir = "/bpf/privilege/old"
	b.pins.old = []string{dir}
	b.pins.sets[dir] = enforcement.PinManifest{StateMaps: []enforcement.PinnedMap{{MapID: 7}}}
	pinned := map[uint64]enforcement.PinnedBinding{podCgroup: {Slot: enforcement.PendingSlot, Strict: true}, podCgroup + 1: {Slot: enforcement.PendingSlot}}
	var readErr error
	b.pins.bindingsOf = func(enforcement.PinnedSet) (map[uint64]enforcement.PinnedBinding, error) { return pinned, readErr }
	soon := time.Now().Add(time.Minute)
	if strict, err := b.AdoptedPending(podCgroup, soon); !strict || err != nil {
		t.Fatalf("an old set's Strict pending mark: %v %v, want true", strict, err)
	}
	if strict, err := b.AdoptedPending(podCgroup+1, soon); strict || err != nil {
		t.Fatalf("an old set's Audit pending mark: %v %v, want false", strict, err)
	}
	if _, err := b.AdoptedPending(0, soon); err == nil {
		t.Fatal("an unresolved cgroup while an old set's Strict mark remains answered")
	}
	readErr = errors.New("EIO")
	if _, err := b.AdoptedPending(podCgroup+2, soon); err == nil {
		t.Fatal("an unreadable old set answered")
	}
	readErr = nil
	b.pins.unvalidated = map[string]error{dir: errors.New("EIO")}
	if _, err := b.AdoptedPending(podCgroup+2, soon); err == nil {
		t.Fatal("an unvalidated old set answered")
	}
	// The restored state's own set shares the instance's maps.
	b.pins.unvalidated = nil
	b.pins.restored, b.pins.restoredMaps = true, map[uint32]bool{7: true}
	if strict, err := b.AdoptedPending(podCgroup, soon); strict || err != nil {
		t.Fatalf("a set on the restored maps was read as independent: %v %v", strict, err)
	}
}

// TestR1176AdoptedPendingWaitsUntilTheDeadline (Copilot #1176 4810380439):
// while another holder keeps the owner's lock (Prepare compiling), the
// read-back gives up at its deadline (at once when it passed) instead of
// blocking the handler, and the owner is usable again once it is released.
func TestR1176AdoptedPendingWaitsUntilTheDeadline(t *testing.T) {
	b, _ := newGate(t)
	b.mu.Lock()
	if _, err := b.AdoptedPending(podCgroup, time.Now()); err == nil {
		t.Fatal("a passed deadline waited for, or skipped, a held lock")
	}
	start := time.Now()
	if _, err := b.AdoptedPending(podCgroup, start.Add(50*time.Millisecond)); err == nil {
		t.Fatal("a held lock answered")
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("the read-back waited %v past its deadline", took)
	}
	b.mu.Unlock()
	// Once released, a passed deadline gets an answer from the free lock.
	for give := time.Now().Add(5 * time.Second); ; {
		strict, err := b.AdoptedPending(podCgroup, time.Now())
		if err == nil && !strict {
			break
		}
		if time.Now().After(give) {
			t.Fatalf("a lock taken after the deadline was never released: %v %v", strict, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestR1176R2TimedOutReadBackLeavesNothingBehind (Copilot #1176
// 4810874456): read-backs that time out while Prepare holds the owner's
// lock leave no goroutine (and no mutex waiter) behind them.
func TestR1176R2TimedOutReadBackLeavesNothingBehind(t *testing.T) {
	b, _ := newGate(t)
	b.mu.Lock()
	defer b.mu.Unlock()
	before := runtime.NumGoroutine()
	const calls = 20
	for range calls {
		if _, err := b.AdoptedPending(podCgroup, time.Now().Add(5*time.Millisecond)); err == nil {
			t.Fatal("a held lock answered")
		}
	}
	// Still held: whatever a timed-out call left behind is still parked.
	if after := runtime.NumGoroutine(); after-before >= calls/2 {
		t.Fatalf("%d goroutines before, %d after %d timed-out read-backs: they outlive the calls", before, after, calls)
	}
}

// TestR1176R2OldSetsAreReadOnlyWithinTheDeadline (Copilot #1176
// 4810874483): with no budget left the old sets are not read (an error,
// fail-closed); a deadline that passes between two sets stops before the
// second read; with no old set, a passed deadline answers with no I/O.
func TestR1176R2OldSetsAreReadOnlyWithinTheDeadline(t *testing.T) {
	b, _ := newGate(t)
	b.pins.settled = false
	var reads atomic.Int32
	var slow time.Duration
	b.pins.bindingsOf = func(enforcement.PinnedSet) (map[uint64]enforcement.PinnedBinding, error) {
		reads.Add(1)
		time.Sleep(slow)
		return map[uint64]enforcement.PinnedBinding{}, nil
	}
	if strict, err := b.AdoptedPending(podCgroup, time.Now()); strict || err != nil || reads.Load() != 0 {
		t.Fatalf("no old set, passed deadline: %v %v, %d reads", strict, err, reads.Load())
	}
	b.pins.old = []string{"/bpf/privilege/a", "/bpf/privilege/b"}
	for _, dir := range b.pins.old {
		b.pins.sets[dir] = enforcement.PinManifest{StateMaps: []enforcement.PinnedMap{{MapID: 7}}}
	}
	if _, err := b.AdoptedPending(podCgroup, time.Now()); err == nil || reads.Load() != 0 {
		t.Fatalf("passed deadline with old sets: %v, %d reads; want an error and no read", err, reads.Load())
	}
	slow = 400 * time.Millisecond
	if _, err := b.AdoptedPending(podCgroup, time.Now().Add(100*time.Millisecond)); err == nil || reads.Load() != 1 {
		t.Fatalf("a deadline passing after the first set: %v, %d reads; want an error after one read", err, reads.Load())
	}
	slow = 0
	if strict, err := b.AdoptedPending(podCgroup, time.Now().Add(time.Minute)); strict || err != nil || reads.Load() != 3 {
		t.Fatalf("within the deadline: %v %v, %d reads; want both sets read, no mark", strict, err, reads.Load())
	}
}
