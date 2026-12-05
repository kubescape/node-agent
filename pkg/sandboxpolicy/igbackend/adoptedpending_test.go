package igbackend

import (
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/ebpf/gadgets/common/enforcement"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// TestAdoptedPending (Copilot #1176 4802130614, part B): the read-back of a
// previous run's Strict pending mark on a pod cgroup. True while it is
// adopted and not held by this run; false once Synchronize's proof lets
// keepPending drop it; an Audit one, or none, is false; an unresolved
// cgroup is an error while one remains; an instance that cannot list its
// adopted entries is an error; no restart state (or a settled one) is
// false.
func TestAdoptedPending(t *testing.T) {
	strictMark := enforcement.Binding{Container: enforcement.ContainerIdentity{Runtime: podRuntime, ID: "old", CgroupID: podCgroup}, Slot: enforcement.PendingSlot, Strict: true}
	b, e := newGate(t)
	i := e.last()
	b.pins.settled = false // a previous run's state remains
	i.entries[podCgroup], i.adopted[podCgroup] = strictMark, true
	if strict, err := b.AdoptedPending(podCgroup, time.Now().Add(time.Minute)); !strict || err != nil {
		t.Fatalf("an adopted Strict pending mark: %v %v", strict, err)
	}
	if strict, err := b.AdoptedPending(podCgroup+1, time.Now().Add(time.Minute)); strict || err != nil {
		t.Fatalf("another cgroup: %v %v", strict, err)
	}
	if _, err := b.AdoptedPending(0, time.Now().Add(time.Minute)); err == nil {
		t.Fatal("an unresolved cgroup while a Strict mark remains answered")
	}
	// A cgroup this run holds (a pod record) is not an adopted mark this
	// run does not hold, even while the instance still lists an adopted
	// Strict pending entry on it (the holds exclusion).
	held := uint64(podCgroup + 2)
	heldMark := strictMark
	heldMark.Container.CgroupID = held
	i.entries[held], i.adopted[held] = heldMark, true
	b.pods["held"] = &podBinding{pod: sandboxpolicy.PodBinding{PodUID: "held", CgroupID: held}}
	if strict, err := b.AdoptedPending(held, time.Now().Add(time.Minute)); strict || err != nil {
		t.Fatalf("a held cgroup with an adopted Strict pending entry: %v %v", strict, err)
	}
	delete(b.pods, "held")
	if strict, err := b.AdoptedPending(held, time.Now().Add(time.Minute)); !strict || err != nil {
		t.Fatalf("fixture: the same entry, not held: %v %v", strict, err)
	}
	delete(i.entries, held)
	delete(i.adopted, held)
	// Synchronize proves the pod: keepPending drops the mark.
	b.SetStartGate(true)
	b.SetNRISynced(1, map[uint64]bool{podCgroup: true})
	if _, err := i.DropAdopted(b.keepPending(nil)); err != nil {
		t.Fatal(err)
	}
	if strict, err := b.AdoptedPending(podCgroup, time.Now().Add(time.Minute)); strict || err != nil {
		t.Fatalf("after the proof retired it: %v %v", strict, err)
	}
	if strict, err := b.AdoptedPending(0, time.Now().Add(time.Minute)); strict || err != nil {
		t.Fatalf("an unresolved cgroup with none left: %v %v", strict, err)
	}
	// An Audit one is not Strict.
	audit := strictMark
	audit.Strict = false
	i.entries[podCgroup], i.adopted[podCgroup] = audit, true
	if strict, err := b.AdoptedPending(podCgroup, time.Now().Add(time.Minute)); strict || err != nil {
		t.Fatalf("an adopted Audit mark: %v %v", strict, err)
	}
	// An instance that cannot list its adopted entries cannot tell.
	b.instance = struct{ PrivilegeInstance }{i}
	if _, err := b.AdoptedPending(podCgroup, time.Now().Add(time.Minute)); err == nil {
		t.Fatal("an instance with no adopted listing answered")
	}
	// No restart state, or a settled one: none remains.
	b.pins.settled = true
	if strict, err := b.AdoptedPending(podCgroup, time.Now().Add(time.Minute)); strict || err != nil {
		t.Fatalf("settled: %v %v", strict, err)
	}
	b.pins = nil
	if strict, err := b.AdoptedPending(podCgroup, time.Now().Add(time.Minute)); strict || err != nil {
		t.Fatalf("no restart survival: %v %v", strict, err)
	}
}
