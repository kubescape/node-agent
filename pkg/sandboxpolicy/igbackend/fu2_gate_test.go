package igbackend

import (
	"errors"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// TestFU2SurvivalOffIsPinnedSetsKept (batch 17 follow-up, the cgroup-ID
// watermark): restart survival that could not read the previous runs' sets
// answers AdoptedPending with an error that wraps
// sandboxpolicy.ErrPinnedSetsKept, the one SectionBackend narrows by its
// watermark. Any other error does not wrap it.
func TestFU2SurvivalOffIsPinnedSetsKept(t *testing.T) {
	b, _ := newGate(t)
	off := errors.New("privilege restart survival off for this run, pinned sets kept: EIO")
	b.pins, b.survivalOff = nil, off
	_, err := b.AdoptedPending(podCgroup, time.Now().Add(time.Minute))
	if !errors.Is(err, sandboxpolicy.ErrPinnedSetsKept) || !errors.Is(err, off) {
		t.Fatalf("survival off: %v, want ErrPinnedSetsKept and the cause", err)
	}
	b2, _ := newGate(t)
	b2.instance = nil
	b2.pins.settled = false
	if _, err := b2.AdoptedPending(podCgroup, time.Now().Add(time.Minute)); err == nil || errors.Is(err, sandboxpolicy.ErrPinnedSetsKept) {
		t.Fatalf("no instance: %v, want an error that is not ErrPinnedSetsKept", err)
	}
}

// TestFU2ProveNRICgroup (rev-a MEDIUM on #1176 4802130614): a cgroup
// Synchronize held back only for sandboxes removed since is proven for that
// Synchronize by this run's classification at or after its sequence, for
// that same completion, with the gate on (owner batch 12). Once proven, the
// previous run's Strict pending mark on it is covered.
func TestFU2ProveNRICgroup(t *testing.T) {
	const other = podCgroup + 1
	for _, tt := range []struct {
		name  string
		setup func(b *PrivilegeBackend)
		epoch uint64
		seq   sandboxpolicy.Seq
		want  bool
	}{
		{name: "at Synchronize's sequence", epoch: 1, seq: seq(3, 3), want: true,
			setup: func(b *PrivilegeBackend) { b.SetStartGate(true); b.SetNRISynced(1, nil); b.SetNRISyncSeq(1, seq(3, 3)) }},
		{name: "after it", epoch: 1, seq: seq(3, 4), want: true,
			setup: func(b *PrivilegeBackend) { b.SetStartGate(true); b.SetNRISynced(1, nil); b.SetNRISyncSeq(1, seq(3, 3)) }},
		{name: "before it", epoch: 1, seq: seq(3, 2),
			setup: func(b *PrivilegeBackend) { b.SetStartGate(true); b.SetNRISynced(1, nil); b.SetNRISyncSeq(1, seq(3, 3)) }},
		{name: "incomparable", epoch: 1, seq: seq(4, 2),
			setup: func(b *PrivilegeBackend) { b.SetStartGate(true); b.SetNRISynced(1, nil); b.SetNRISyncSeq(1, seq(3, 3)) }},
		{name: "no sequence for the completion", epoch: 1, seq: seq(3, 3),
			setup: func(b *PrivilegeBackend) { b.SetStartGate(true); b.SetNRISynced(1, nil) }},
		{name: "another completion", epoch: 1, seq: seq(3, 3),
			setup: func(b *PrivilegeBackend) {
				b.SetStartGate(true)
				b.SetNRISynced(2, nil)
				b.SetNRISyncSeq(2, seq(3, 3))
			}},
		{name: "disconnected", epoch: 1, seq: seq(3, 3),
			setup: func(b *PrivilegeBackend) {
				b.SetStartGate(true)
				b.SetNRISynced(1, nil)
				b.SetNRISyncSeq(1, seq(3, 3))
				b.SetNRIDisconnected(1)
			}},
		{name: "gate off", epoch: 1, seq: seq(3, 3),
			setup: func(b *PrivilegeBackend) { b.SetNRISynced(1, nil); b.SetNRISyncSeq(1, seq(3, 3)) }},
		{name: "not synced", epoch: 1, seq: seq(3, 3),
			setup: func(b *PrivilegeBackend) { b.SetStartGate(true) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b, _ := newGate(t)
			tt.setup(b)
			if got := b.ProveNRICgroup(tt.epoch, podCgroup, tt.seq, time.Now().Add(time.Minute)); got != tt.want {
				t.Fatalf("ProveNRICgroup = %v, want %v", got, tt.want)
			}
			b.mu.Lock()
			covered, otherCovered := b.pendingCovered(podCgroup, true, true), b.pendingCovered(other, true, true)
			b.mu.Unlock()
			if covered != tt.want || otherCovered {
				t.Fatalf("pending mark covered %v (other cgroup %v), want %v (false)", covered, otherCovered, tt.want)
			}
		})
	}
	b, _ := newGate(t)
	b.SetStartGate(true)
	b.SetNRISynced(1, nil)
	b.SetNRISyncSeq(1, seq(3, 3))
	if b.ProveNRICgroup(1, 0, seq(3, 3), time.Now().Add(time.Minute)) {
		t.Fatal("cgroup 0 was proven")
	}
}

// TestFU2ProveNRICgroupBusy (PR #1231 Copilot 4812087571): with the owner
// mutex held (a hold worker compiling or publishing a slot), the prove
// returns false by its deadline and records nothing; once the mutex is
// free, the same prove is recorded.
func TestFU2ProveNRICgroupBusy(t *testing.T) {
	b, _ := newGate(t)
	b.SetStartGate(true)
	b.SetNRISynced(1, nil)
	b.SetNRISyncSeq(1, seq(3, 3))
	b.mu.Lock()
	done := make(chan bool, 1)
	start := time.Now()
	go func() { done <- b.ProveNRICgroup(1, podCgroup, seq(3, 3), time.Now().Add(50*time.Millisecond)) }()
	select {
	case got := <-done:
		if got {
			t.Fatal("a prove with the owner busy was recorded")
		}
	case <-time.After(10 * time.Second):
		b.mu.Unlock()
		t.Fatal("the prove waited for the owner past its deadline")
	}
	if waited := time.Since(start); waited < 50*time.Millisecond {
		t.Fatalf("the prove gave up after %v, before its deadline", waited)
	}
	proven := b.nriProven[podCgroup] // mu is held here
	b.mu.Unlock()
	if proven {
		t.Fatal("a busy prove recorded the cgroup")
	}
	if !b.ProveNRICgroup(1, podCgroup, seq(3, 3), time.Now()) {
		t.Fatal("with the owner free, a passed deadline still gets one try")
	}
}
