// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package enforcement

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
)

// parentIdentity is a parent cgroup marked before its containers start;
// containerInParent is a container that runs in that same cgroup (it shares
// the cgroup ID).
var (
	parentIdentity    = ContainerIdentity{Runtime: "parent", ID: "uid-1", CgroupID: 42, CgroupPath: "/workloads.slice/parent-uid-1"}
	containerInParent = ContainerIdentity{Runtime: "containerd", ID: "c1", CgroupID: 42, CgroupPath: "/workloads.slice/parent-uid-1"}
)

// pendingMark is the parent cgroup mark of a start gate: PendingSlot, Subtree and
// RuntimeHelpers, with its own class.
func pendingMark(strict bool) Binding {
	return Binding{Container: parentIdentity, Slot: PendingSlot, Strict: strict, Subtree: true, RuntimeHelpers: true}
}

// puts counts the binding map writes in the fixture's log.
func puts(log []string) int {
	n := 0
	for _, l := range log {
		if l == "put bindings" {
			n++
		}
	}
	return n
}

// validate takes the class of a real slot from the slot only, and exempts
// PendingSlot from the range check.
func TestValidatePendingSlot(t *testing.T) {
	f := newPublishFixture(t)
	tests := []struct {
		name    string
		binding Binding
		wantErr string
	}{
		{name: "Strict pending", binding: pendingMark(true)},
		{name: "Audit pending", binding: pendingMark(false)},
		{name: "exact Audit pending", binding: Binding{Container: parentIdentity, Slot: PendingSlot}},
		{name: "real slot", binding: Binding{Container: parentIdentity, Slot: 1}},
		{name: "Strict on a real slot", binding: Binding{Container: parentIdentity, Slot: 1, Strict: true}, wantErr: "only a pending binding carries its own class"},
		{name: "Strict on slot 0", binding: Binding{Container: parentIdentity, Slot: 0, Strict: true}, wantErr: "only a pending binding carries its own class"},
		{name: "out of range", binding: Binding{Container: parentIdentity, Slot: 4}, wantErr: "out of range"},
		{name: "one below PendingSlot", binding: Binding{Container: parentIdentity, Slot: PendingSlot - 1}, wantErr: "out of range"},
		{name: "pending runtime helpers without subtree", binding: Binding{Container: parentIdentity, Slot: PendingSlot, RuntimeHelpers: true}, wantErr: "subtree"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f.b.mu.Lock()
			err := f.b.validate(tt.binding)
			f.b.mu.Unlock()
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("validate: %v", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("validate: %v, want %q", err, tt.wantErr)
			}
		})
	}
}

// A pending binding needs no published slot (there is none); a real slot
// still does.
func TestBindPendingSlotNeedsNoPublication(t *testing.T) {
	f := newPublishFixture(t)
	if err := f.b.Bind(Binding{Container: parentIdentity, Slot: 2}); err == nil || !strings.Contains(err.Error(), "not published") {
		t.Fatalf("a bind to an unpublished real slot: %v", err)
	}
	if err := f.b.Bind(pendingMark(true)); err != nil {
		t.Fatalf("a pending bind: %v", err)
	}
	if v := f.members.data[parentIdentity.CgroupID].(bindingValue); v.Slot != PendingSlot {
		t.Fatalf("pending entry: %+v", v)
	}
}

// The kernel value of a pending binding carries its own class, whatever the
// configured class of the (missing) slot is: the fixture's StrictSlot says
// Audit for every slot.
func TestPendingSlotFlags(t *testing.T) {
	tests := []struct {
		name    string
		binding Binding
		checked bool
		want    bindingValue
	}{
		{name: "Strict mark", binding: pendingMark(true), want: bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingSubtree | bindingRuntimeHelpers}},
		{name: "Strict mark, checked", binding: pendingMark(true), checked: true, want: bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingSubtree | bindingRuntimeHelpers | bindingRingChecked}},
		{name: "Audit mark", binding: pendingMark(false), want: bindingValue{Slot: PendingSlot, Flags: bindingSubtree | bindingRuntimeHelpers}},
		{name: "Audit mark, checked", binding: pendingMark(false), checked: true, want: bindingValue{Slot: PendingSlot, Flags: bindingSubtree | bindingRuntimeHelpers}},
		{name: "exact Strict", binding: Binding{Container: parentIdentity, Slot: PendingSlot, Strict: true}, want: bindingValue{Slot: PendingSlot, Flags: bindingStrict}},
		{name: "exact Audit", binding: Binding{Container: parentIdentity, Slot: PendingSlot}, want: bindingValue{Slot: PendingSlot}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newPublishFixture(t)
			f.b.mu.Lock()
			value, kernel := f.b.value(tt.binding), f.b.kernelValue(tt.binding, tt.checked)
			f.b.mu.Unlock()
			if kernel != tt.want {
				t.Fatalf("kernelValue %+v, want %+v", kernel, tt.want)
			}
			if want := (bindingValue{Slot: tt.want.Slot, Flags: tt.want.Flags &^ bindingRingChecked}); value != want {
				t.Fatalf("value %+v, want %+v", value, want)
			}
			if got := f.b.ClassOf(tt.binding); got != tt.binding.Strict {
				t.Fatalf("ClassOf %v, want %v", got, tt.binding.Strict)
			}
			// Bind writes the same value (no walk in this fixture).
			if err := f.b.Bind(tt.binding); err != nil {
				t.Fatal(err)
			}
			if got := f.members.data[parentIdentity.CgroupID].(bindingValue); got != value {
				t.Fatalf("bound entry %+v, want %+v", got, value)
			}
		})
	}
}

// THE FLIP TEST: a parent cgroup bound from a Strict pending mark to a real Strict slot
// takes the slot's class there; a later in-place Strict->Audit flip of that
// slot leaves no BINDING_STRICT on it.
func TestPendingToSlotThenAuditFlipDropsStrict(t *testing.T) {
	f := newPublishFixture(t)
	if err := f.b.Publish(f.publication(2, 10, true)); err != nil {
		t.Fatal(err)
	}
	if err := f.b.Bind(pendingMark(true)); err != nil {
		t.Fatal(err)
	}
	if v := f.members.data[parentIdentity.CgroupID].(bindingValue); v != (bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingSubtree | bindingRuntimeHelpers}) {
		t.Fatalf("Strict pending mark: %+v", v)
	}
	// The class of a real slot is the slot's: a bound binding never carries
	// Strict itself.
	if err := f.b.Bind(Binding{Container: parentIdentity, Slot: 2, Strict: true, Subtree: true, RuntimeHelpers: true}); err == nil {
		t.Fatal("a Strict class on a real slot must be refused")
	}
	before := puts(*f.members.log)
	bound := Binding{Container: parentIdentity, Slot: 2, Subtree: true, RuntimeHelpers: true}
	if err := f.b.Bind(bound); err != nil {
		t.Fatal(err)
	}
	if n := puts(*f.members.log) - before; n != 1 {
		t.Fatalf("pending -> bound must be one map write, got %d", n)
	}
	if v := f.members.data[parentIdentity.CgroupID].(bindingValue); v != (bindingValue{Slot: 2, Flags: bindingStrict | bindingSubtree | bindingRuntimeHelpers}) {
		t.Fatalf("bound to a Strict slot: %+v", v)
	}
	// Strict -> Audit in place (slots.go publishSlot -> rewriteClass).
	f.clock = f.clock.Add(DefaultQuarantine)
	if err := f.b.Publish(f.publication(2, 11, false)); err != nil {
		t.Fatal(err)
	}
	if v := f.members.data[parentIdentity.CgroupID].(bindingValue); v.Flags&bindingStrict != 0 || v != (bindingValue{Slot: 2, Flags: bindingSubtree | bindingRuntimeHelpers}) {
		t.Fatalf("after the Audit flip the binding must not be Strict: %+v", v)
	}
	if f.b.ClassOf(bound) {
		t.Fatal("ClassOf must follow the slot after the flip")
	}
	if kept, strict := f.b.Kept(parentIdentity.CgroupID); !kept || strict {
		t.Fatalf("Kept after the flip: %v %v", kept, strict)
	}
	// A refresh re-bind writes nothing new and stays Audit.
	if err := f.b.Bind(bound); err != nil {
		t.Fatal(err)
	}
	if v := f.members.data[parentIdentity.CgroupID].(bindingValue); v.Flags&bindingStrict != 0 {
		t.Fatalf("re-bind after the flip: %+v", v)
	}
}

// rewriteClass (a class flip of a slot) and the adoption reconcile never
// touch a PendingSlot entry: its class is its own.
func TestRewriteClassSkipsPendingSlot(t *testing.T) {
	adoptedStrict := bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingSubtree | bindingRingChecked}
	adoptedAudit := bindingValue{Slot: PendingSlot, Flags: bindingSubtree}
	f := newPublishFixtureWith(t, func(f *publishFixture) {
		f.state.data[uint32(1)] = slotState(0, 4)
		f.strictAt[Storage(1, 0)] = true
		f.members.data[uint64(98)] = adoptedAudit
		f.members.data[uint64(99)] = adoptedStrict
	})
	// The adoption reconcile left both as they were. This holds without
	// adopt's PendingSlot guard too (no slot record exists for PendingSlot),
	// so it does not prove the guard; it pins the outcome.
	if f.members.data[uint64(98)] != adoptedAudit || f.members.data[uint64(99)] != adoptedStrict ||
		f.b.adopted[98] != adoptedAudit || f.b.adopted[99] != adoptedStrict {
		t.Fatalf("adoption must keep pending entries: kernel %v adopted %v", f.members.data, f.b.adopted)
	}
	if err := f.b.Bind(pendingMark(true)); err != nil {
		t.Fatal(err)
	}
	other := ContainerIdentity{Runtime: "docker", ID: "d1", CgroupID: 43, CgroupPath: "/system.slice/docker-d1.scope"}
	if err := f.b.Bind(Binding{Container: other, Slot: 1}); err != nil {
		t.Fatal(err)
	}
	pending := f.members.data[parentIdentity.CgroupID]
	for _, step := range []struct {
		generation uint64
		strict     bool
	}{{5, false}, {6, true}, {7, false}} {
		f.clock = f.clock.Add(DefaultQuarantine)
		if err := f.b.Publish(f.publication(1, step.generation, step.strict)); err != nil {
			t.Fatal(err)
		}
		if v := f.members.data[other.CgroupID].(bindingValue); (v.Flags&bindingStrict != 0) != step.strict {
			t.Fatalf("generation %d: the slot's binding follows the class: %+v", step.generation, v)
		}
		if f.members.data[parentIdentity.CgroupID] != pending || f.members.data[uint64(98)] != adoptedAudit || f.members.data[uint64(99)] != adoptedStrict {
			t.Fatalf("generation %d: a flip touched a pending entry: %v", step.generation, f.members.data)
		}
	}
	// Called with PendingSlot itself, it writes nothing.
	before := puts(*f.members.log)
	f.b.mu.Lock()
	err := f.b.rewriteClass(PendingSlot, false)
	f.b.mu.Unlock()
	if err != nil || puts(*f.members.log) != before {
		t.Fatalf("rewriteClass(PendingSlot): %v, %d writes", err, puts(*f.members.log)-before)
	}
}

// HealNode refuses while a Strict adopted entry has no bind: for a PendingSlot
// entry the class is its own flag, not the configured class of the slot (the
// fixture's StrictSlot says Audit for every slot).
func TestHealNodeAdoptedPendingSlot(t *testing.T) {
	tests := []struct {
		name    string
		adopted bindingValue
		wantErr bool
	}{
		{name: "Strict pending", adopted: bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingSubtree}, wantErr: true},
		{name: "Audit pending", adopted: bindingValue{Slot: PendingSlot, Flags: bindingSubtree}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newPublishFixtureWith(t, func(f *publishFixture) {
				f.members.data[parentIdentity.CgroupID] = tt.adopted
			})
			f.b.armed = &fakeMap{typ: ebpf.TaskStorage}
			f.b.witness = fakeWitness{0: 2}
			err := f.b.HealNode()
			if tt.wantErr {
				if err == nil || errors.Is(err, ErrNotHealable) || f.b.nodeFaultBase != 0 {
					t.Fatalf("a Strict pending adopted entry must keep the node faults: %v (base %d)", err, f.b.nodeFaultBase)
				}
				return
			}
			if err != nil || f.b.nodeFaultBase != 2 {
				t.Fatalf("an Audit pending adopted entry does not block the heal: %v (base %d)", err, f.b.nodeFaultBase)
			}
		})
	}
}

// A Strict pending binding that does not arm keeps the node faults counted:
// HealNode takes its class from the binding.
func TestHealNodeActivePendingSlotNotArmable(t *testing.T) {
	f := newPublishFixture(t)
	f.b.armed = &fakeMap{typ: ebpf.TaskStorage}
	f.b.witness = fakeWitness{0: 2}
	mark := pendingMark(true)
	mark.SkipArming = true
	if err := f.b.Bind(mark); err != nil {
		t.Fatal(err)
	}
	if err := f.b.HealNode(); !errors.Is(err, ErrNotHealable) {
		t.Fatalf("a Strict pending binding that does not arm: %v", err)
	}
}

// Kept reports the class of the entry the kernel holds for the cgroup.
func TestKeptPendingSlot(t *testing.T) {
	tests := []struct {
		name       string
		bind       *Binding
		adopted    *bindingValue
		wantStrict bool
	}{
		{name: "active Strict pending", bind: &Binding{Container: parentIdentity, Slot: PendingSlot, Strict: true, Subtree: true}, wantStrict: true},
		{name: "active Audit pending", bind: &Binding{Container: parentIdentity, Slot: PendingSlot, Subtree: true}},
		{name: "adopted Strict pending", adopted: &bindingValue{Slot: PendingSlot, Flags: bindingStrict}, wantStrict: true},
		{name: "adopted Audit pending", adopted: &bindingValue{Slot: PendingSlot}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newPublishFixtureWith(t, func(f *publishFixture) {
				if tt.adopted != nil {
					f.members.data[parentIdentity.CgroupID] = *tt.adopted
				}
			})
			if tt.bind != nil {
				if err := f.b.Bind(*tt.bind); err != nil {
					t.Fatal(err)
				}
			}
			if kept, strict := f.b.Kept(parentIdentity.CgroupID); !kept || strict != tt.wantStrict {
				t.Fatalf("Kept: %v %v, want true %v", kept, strict, tt.wantStrict)
			}
		})
	}
}

// Rebind hands a parent cgroup over to the container that runs in it: one
// identity swap and one map write; the old identity no longer owns it.
func TestRebind(t *testing.T) {
	setup := func(t *testing.T) *publishFixture {
		f := newPublishFixture(t)
		if err := f.b.Publish(f.publication(1, 10, true)); err != nil {
			t.Fatal(err)
		}
		if err := f.b.Bind(pendingMark(true)); err != nil {
			t.Fatal(err)
		}
		return f
	}
	t.Run("hand-over", func(t *testing.T) {
		f := setup(t)
		before := puts(*f.members.log)
		if err := f.b.Rebind(parentIdentity, Binding{Container: containerInParent, Slot: 1}); err != nil {
			t.Fatal(err)
		}
		if n := puts(*f.members.log) - before; n != 1 {
			t.Fatalf("a rebind is one map write, got %d", n)
		}
		if v := f.members.data[parentIdentity.CgroupID].(bindingValue); v != (bindingValue{Slot: 1, Flags: bindingStrict}) {
			t.Fatalf("rebound entry %+v", v)
		}
		if c := f.b.active[parentIdentity.CgroupID]; c.Container != containerInParent {
			t.Fatalf("active identity %+v", c.Container)
		}
		// The old identity no longer owns the cgroup: its removal is stale.
		if err := f.b.Unbind(parentIdentity); err != nil {
			t.Fatal(err)
		}
		if _, ok := f.members.data[parentIdentity.CgroupID]; !ok {
			t.Fatal("an unbind of the old identity must not remove the new binding")
		}
		if err := f.b.Unbind(containerInParent); err != nil {
			t.Fatal(err)
		}
		if _, ok := f.members.data[parentIdentity.CgroupID]; ok {
			t.Fatal("an unbind of the new identity removes it")
		}
	})
	// An identity-only hand-over (the same kernel value): no write, and the
	// active binding is next itself, with its own SkipArming.
	t.Run("pending to pending, same value", func(t *testing.T) {
		f := setup(t)
		next := pendingMark(true)
		next.Container, next.SkipArming = containerInParent, true
		before := puts(*f.members.log)
		if err := f.b.Rebind(parentIdentity, next); err != nil {
			t.Fatal(err)
		}
		if n := puts(*f.members.log) - before; n != 0 {
			t.Fatalf("an unchanged kernel value needs no write, got %d", n)
		}
		if c := f.b.active[parentIdentity.CgroupID]; c != next {
			t.Fatalf("active binding %+v, want %+v", c, next)
		}
	})
	refusals := []struct {
		name string
		old  ContainerIdentity
		next Binding
		prep func(*publishFixture)
		want string
	}{
		{name: "old identity not bound", old: ContainerIdentity{Runtime: "parent", ID: "uid-2", CgroupID: 42, CgroupPath: parentIdentity.CgroupPath},
			next: Binding{Container: containerInParent, Slot: 1}, want: "no active binding of the old identity"},
		{name: "another cgroup", old: parentIdentity,
			next: Binding{Container: ContainerIdentity{Runtime: "containerd", ID: "c1", CgroupID: 43, CgroupPath: "/workloads.slice/other"}, Slot: 1}, want: "same cgroup"},
		{name: "same cgroup ID, another path", old: parentIdentity,
			next: Binding{Container: ContainerIdentity{Runtime: "containerd", ID: "c1", CgroupID: 42, CgroupPath: "/workloads.slice/moved"}, Slot: 1}, want: "same cgroup"},
		{name: "Strict on a real slot", old: parentIdentity, next: Binding{Container: containerInParent, Slot: 1, Strict: true}, want: "only a pending binding"},
		{name: "unpublished slot", old: parentIdentity, next: Binding{Container: containerInParent, Slot: 3}, want: "not published"},
		{name: "new identity bound elsewhere", old: parentIdentity, next: Binding{Container: containerInParent, Slot: 1},
			prep: func(f *publishFixture) {
				elsewhere := containerInParent
				elsewhere.CgroupID, elsewhere.CgroupPath = 44, "/workloads.slice/elsewhere"
				if err := f.b.Bind(Binding{Container: elsewhere, Slot: 1}); err != nil {
					t.Fatal(err)
				}
			}, want: "already bound to a different cgroup"},
		{name: "failed arming undoes the move", old: parentIdentity, next: Binding{Container: containerInParent, Slot: 1},
			prep: func(f *publishFixture) {
				f.b.armed = &fakeMap{typ: ebpf.TaskStorage}
				f.b.armExisting = func(Map, string) error { return errors.New("arming failed") }
			}, want: "arming failed"},
	}
	for _, tt := range refusals {
		t.Run(tt.name, func(t *testing.T) {
			f := setup(t)
			if tt.prep != nil {
				tt.prep(f)
			}
			mark := f.members.data[parentIdentity.CgroupID]
			err := f.b.Rebind(tt.old, tt.next)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Rebind: %v, want %q", err, tt.want)
			}
			// The parent cgroup keeps its mark and its identity.
			if got := f.members.data[parentIdentity.CgroupID]; got != mark {
				t.Fatalf("the pending mark must stay: %+v, want %+v", got, mark)
			}
			if c := f.b.active[parentIdentity.CgroupID]; c != pendingMark(true) {
				t.Fatalf("the old identity must keep the binding: %+v", c)
			}
			if err := f.b.Unbind(parentIdentity); err != nil {
				t.Fatal(err)
			}
			if _, ok := f.members.data[parentIdentity.CgroupID]; ok {
				t.Fatal("the old identity still removes its mark")
			}
		})
	}
}

// The per-slot counters never read PendingSlot: unknown, never zero.
func TestPendingSlotHasNoCounters(t *testing.T) {
	f := newPublishFixture(t)
	if _, err := f.b.SlotFaults(PendingSlot); err == nil {
		t.Fatal("SlotFaults(PendingSlot) must be an error, not zero faults")
	}
	f.b.attempts, f.b.unevaluated = fakeFaults{}, fakeFaults{}
	if _, err := f.b.Counters(PendingSlot); err == nil {
		t.Fatal("Counters(PendingSlot) must be an error, not zero counts")
	}
}

// ReadEntry reads a cgroup's kernel entry back without bindingRingChecked,
// and EntryOf is the entry a bind writes: they match for a written mark
// whatever its io_uring check, differ when the class differs, and a cgroup
// with no entry reads back as none.
func TestReadEntry(t *testing.T) {
	f := newPublishFixture(t)
	if _, ok, err := f.b.ReadEntry(parentIdentity.CgroupID); ok || err != nil {
		t.Fatalf("no entry yet: %v %v", ok, err)
	}
	mark := pendingMark(true)
	if err := f.b.Bind(mark); err != nil {
		t.Fatal(err)
	}
	want := Entry{Slot: PendingSlot, Subtree: true, Strict: true, RuntimeHelpers: true}
	if got := f.b.EntryOf(mark); got != want {
		t.Fatalf("EntryOf %+v, want %+v", got, want)
	}
	for _, checked := range []bool{false, true} {
		f.b.mu.Lock()
		f.members.data[parentIdentity.CgroupID] = f.b.kernelValue(mark, checked)
		f.b.mu.Unlock()
		got, ok, err := f.b.ReadEntry(parentIdentity.CgroupID)
		if err != nil || !ok || got != want {
			t.Fatalf("checked %v: ReadEntry %+v %v %v, want %+v", checked, got, ok, err, want)
		}
	}
	if got := f.b.EntryOf(pendingMark(false)); got == want {
		t.Fatal("an Audit mark's entry must differ from the Strict one")
	}
}

// AdoptedEntries lists the adopted entries no bind took over, with their
// class (without bindingRingChecked); a bind takes one over.
func TestAdoptedEntries(t *testing.T) {
	f := newPublishFixtureWith(t, func(f *publishFixture) {
		f.members.data[uint64(98)] = bindingValue{Slot: PendingSlot, Flags: bindingSubtree}
		f.members.data[uint64(99)] = bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingSubtree | bindingRingChecked}
	})
	want := map[uint64]Entry{98: {Slot: PendingSlot, Subtree: true}, 99: {Slot: PendingSlot, Subtree: true, Strict: true}}
	got := f.b.AdoptedEntries()
	if len(got) != len(want) || got[98] != want[98] || got[99] != want[99] {
		t.Fatalf("AdoptedEntries %+v, want %+v", got, want)
	}
	mark := pendingMark(true)
	mark.Container.CgroupID = 99
	if err := f.b.Bind(mark); err != nil {
		t.Fatal(err)
	}
	if got := f.b.AdoptedEntries(); len(got) != 1 || got[98] != want[98] {
		t.Fatalf("after the bind: %+v", got)
	}
}

// DropAdopted calls keep with the controller's lock held: keep must not call
// back into the controller (Status, Ready, Bind, ...), which would deadlock.
// The node owner follows this by deciding every mark before the call. The
// check is deterministic: inside keep the lock is held (TryLock fails), and
// DropAdopted returns after calling keep.
func TestDropAdoptedCallsKeepUnderTheLock(t *testing.T) {
	f := newPublishFixtureWith(t, func(f *publishFixture) {
		f.members.data[uint64(99)] = bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingSubtree}
	})
	calls, unlocked := 0, 0
	remaining, err := f.b.DropAdopted(func(uint64, uint32, bool) bool {
		calls++
		if f.b.mu.TryLock() {
			unlocked++
			f.b.mu.Unlock()
		}
		return true
	})
	if err != nil || remaining != 1 {
		t.Fatalf("DropAdopted: %d %v", remaining, err)
	}
	if calls == 0 || unlocked != 0 {
		t.Fatalf("keep called %d times, %d without the lock held: the contract changed; update the node owner's keepPending", calls, unlocked)
	}
}

// A same-value hand-over from a SkipArming binding to one that arms walks the
// cgroup: the tasks the mark left unarmed are armed and their io_uring rings
// checked. A held ring leaves the Strict binding unconfirmed, never confirmed.
func TestRebindFromSkipArmingArms(t *testing.T) {
	for _, ring := range []bool{false, true} {
		t.Run(fmt.Sprintf("ring held %v", ring), func(t *testing.T) {
			f := newPublishFixture(t)
			f.b.armed = &fakeMap{typ: ebpf.TaskStorage}
			var armedPaths []string
			f.b.armExisting = func(_ Map, path string) error { armedPaths = append(armedPaths, path); return nil }
			walks := 0
			f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { walks++; return ring, nil }
			mark := pendingMark(true)
			mark.SkipArming = true
			// A SkipArming mark arms nothing; its check-only walk records
			// the credentials and scans the rings.
			if err := f.b.Bind(mark); err != nil || len(armedPaths) != 0 || walks != 1 {
				t.Fatalf("a SkipArming mark arms nothing: %v %v %d", err, armedPaths, walks)
			}
			walks = 0
			next := pendingMark(true)
			next.Container = containerInParent
			if err := f.b.Rebind(parentIdentity, next); err != nil {
				t.Fatal(err)
			}
			if len(armedPaths) != 1 || armedPaths[0] != parentIdentity.CgroupPath || walks != 1 {
				t.Fatalf("the hand-over must arm and walk the cgroup: %v %d", armedPaths, walks)
			}
			if c := f.b.active[parentIdentity.CgroupID]; c != next {
				t.Fatalf("active binding %+v, want %+v", c, next)
			}
			if got := f.b.RingUnconfirmed(PendingSlot); got != map[bool]int{false: 0, true: 1}[ring] {
				t.Fatalf("RingUnconfirmed = %d with ring held %v", got, ring)
			}
			// A further identical bind walks only while the ring keeps it unconfirmed.
			if err := f.b.Bind(next); err != nil {
				t.Fatal(err)
			}
			if want := map[bool]int{false: 1, true: 2}[ring]; walks != want {
				t.Fatalf("walks after a refresh = %d, want %d", walks, want)
			}
		})
	}
}

// A direct Bind that turns a same-value Strict SkipArming binding into one
// that arms, and finds a held ring, records the new binding: a heal then
// arms it and, once the ring is closed, confirms it.
func TestBindFromSkipArmingRingHeldHeals(t *testing.T) {
	f := newPublishFixture(t)
	f.b.armed = &fakeMap{typ: ebpf.TaskStorage}
	f.b.witness = fakeWitness{0: 2}
	walks, ring := 0, true
	f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { walks++; return ring, nil }
	mark := pendingMark(true)
	mark.SkipArming = true
	if err := f.b.Bind(mark); err != nil || walks != 1 || f.b.RingUnconfirmed(PendingSlot) != 1 {
		t.Fatalf("the check-only walk finds the ring: %v, walks %d", err, walks)
	}
	walks = 0
	next := pendingMark(true)
	if err := f.b.Bind(next); err != nil {
		t.Fatal(err)
	}
	if walks != 1 || f.b.RingUnconfirmed(PendingSlot) != 1 {
		t.Fatalf("the bind must walk and stay unconfirmed: walks %d, unconfirmed %d", walks, f.b.RingUnconfirmed(PendingSlot))
	}
	if c := f.b.active[parentIdentity.CgroupID]; c != next {
		t.Fatalf("active binding %+v, want %+v", c, next)
	}
	if v := f.members.data[parentIdentity.CgroupID].(bindingValue); v != f.b.value(next) {
		t.Fatalf("the Strict entry must stay unchanged and unchecked: %+v", v)
	}
	ring = false
	if err := f.b.HealNode(); err != nil {
		t.Fatalf("a heal after the ring closed: %v", err)
	}
	if walks != 2 || f.b.RingUnconfirmed(PendingSlot) != 0 || f.b.nodeFaultBase != 2 {
		t.Fatalf("the heal must check and confirm: walks %d, unconfirmed %d, base %d", walks, f.b.RingUnconfirmed(PendingSlot), f.b.nodeFaultBase)
	}
	if v := f.members.data[parentIdentity.CgroupID].(bindingValue); v.Flags&bindingRingChecked == 0 {
		t.Fatalf("a confirmed entry carries bindingRingChecked: %+v", v)
	}
}

// unrecordedAt makes the credential walk of the given cgroups fail as a
// Strict pending walk that cannot record every task does; other walks pass.
func unrecordedAt(b *Bindings, cgroups map[uint64]bool) *int {
	walks := 0
	b.recordCreds = func(cgroup uint64, _ string, _, _ uint32) (bool, error) {
		walks++
		if cgroups[cgroup] {
			return false, fmt.Errorf("%w: 1 tasks", ErrCredUnrecorded)
		}
		return false, nil
	}
	return &walks
}

// A live Bind whose walk leaves credentials unrecorded fails and never marks
// the entry checked: a fresh bind leaves no entry, a move from Audit keeps
// the Audit entry.
func TestBindUnrecordedCredentials(t *testing.T) {
	f := newPublishFixture(t)
	f.b.armed = &fakeMap{typ: ebpf.TaskStorage}
	unrecordedAt(f.b, map[uint64]bool{parentIdentity.CgroupID: true})
	if err := f.b.Bind(pendingMark(true)); !errors.Is(err, ErrCredUnrecorded) {
		t.Fatalf("fresh Strict pending bind: %v", err)
	}
	if _, ok := f.members.data[parentIdentity.CgroupID]; ok {
		t.Fatal("a failed fresh bind leaves no entry")
	}
	f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return false, nil }
	if err := f.b.Bind(pendingMark(false)); err != nil {
		t.Fatal(err)
	}
	unrecordedAt(f.b, map[uint64]bool{parentIdentity.CgroupID: true})
	if err := f.b.Bind(pendingMark(true)); !errors.Is(err, ErrCredUnrecorded) {
		t.Fatalf("Audit to Strict pending bind: %v", err)
	}
	if v := f.members.data[parentIdentity.CgroupID].(bindingValue); v.Flags&(bindingStrict|bindingRingChecked) != 0 {
		t.Fatalf("the Audit entry stays, never checked: %+v", v)
	}
}

// HealNode arms every binding even when one walk leaves credentials
// unrecorded; it then fails without moving the base, and that binding becomes
// unconfirmed (its entry loses bindingRingChecked). Once the record has room,
// a heal confirms it.
func TestHealNodeUnrecordedCredentials(t *testing.T) {
	other := ContainerIdentity{Runtime: "parent", ID: "uid-2", CgroupID: 43, CgroupPath: "/workloads.slice/parent-uid-2"}
	for range 8 { // map order varies: the failing binding must not stop the others
		f := newPublishFixture(t)
		f.b.armed = &fakeMap{typ: ebpf.TaskStorage}
		f.b.witness = fakeWitness{0: 2}
		f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return false, nil }
		second := pendingMark(true)
		second.Container = other
		for _, c := range []Binding{pendingMark(true), second} {
			if err := f.b.Bind(c); err != nil {
				t.Fatal(err)
			}
		}
		if v := f.members.data[parentIdentity.CgroupID].(bindingValue); v.Flags&bindingRingChecked == 0 {
			t.Fatalf("a bind with every credential recorded is checked: %+v", v)
		}
		armed := map[string]int{}
		f.b.armExisting = func(_ Map, path string) error { armed[path]++; return nil }
		unrecordedAt(f.b, map[uint64]bool{parentIdentity.CgroupID: true})
		if err := f.b.HealNode(); !errors.Is(err, ErrCredUnrecorded) {
			t.Fatalf("HealNode: %v", err)
		}
		if armed[parentIdentity.CgroupPath] != 1 || armed[other.CgroupPath] != 1 {
			t.Fatalf("every binding is armed again: %v", armed)
		}
		if f.b.nodeFaultBase != 0 || f.b.RingUnconfirmed(PendingSlot) != 1 {
			t.Fatalf("no rebase, still unconfirmed: base %d, unconfirmed %d", f.b.nodeFaultBase, f.b.RingUnconfirmed(PendingSlot))
		}
		if v := f.members.data[parentIdentity.CgroupID].(bindingValue); v.Flags&bindingRingChecked != 0 {
			t.Fatalf("an unrecorded binding is never checked: %+v", v)
		}
		f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return false, nil }
		if err := f.b.HealNode(); err != nil || f.b.nodeFaultBase != 2 || f.b.RingUnconfirmed(PendingSlot) != 0 {
			t.Fatalf("a heal with room confirms: %v, base %d, unconfirmed %d", err, f.b.nodeFaultBase, f.b.RingUnconfirmed(PendingSlot))
		}
	}
}

// A startup binding whose walk leaves credentials unrecorded does not stop
// the start: its Strict pending entry is written (it keeps denying), without
// bindingRingChecked, active and unconfirmed, so a heal walks it again.
// Another error still fails the start.
func TestStartKeepsUnrecordedPendingBinding(t *testing.T) {
	pending := ContainerIdentity{Runtime: "parent", ID: "uid-9", CgroupID: 77, CgroupPath: "/workloads.slice/parent-uid-9"}
	mark := Binding{Container: pending, Slot: PendingSlot, Strict: true, Subtree: true, RuntimeHelpers: true}
	b, policy, members, _ := newFixture(t, func(Map) error { return nil })
	b.desired[selector(pending)] = mark
	b.armExisting = func(Map, string) error { return nil }
	unrecordedAt(b, map[uint64]bool{pending.CgroupID: true})
	if err := b.start(policy, members, &fakeMap{typ: ebpf.TaskStorage}, nil, nil); err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := b.Ready(nil); err != nil {
		t.Fatalf("Ready: %v", err)
	}
	if v := members.data[pending.CgroupID].(bindingValue); v != (bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingSubtree | bindingRuntimeHelpers}) {
		t.Fatalf("the Strict pending entry, unchecked: %+v", v)
	}
	if c := b.active[pending.CgroupID]; c != mark || b.RingUnconfirmed(PendingSlot) != 1 {
		t.Fatalf("active %+v, unconfirmed %d", c, b.RingUnconfirmed(PendingSlot))
	}

	b, policy, members, _ = newFixture(t, func(Map) error { return nil })
	b.desired[selector(pending)] = mark
	b.armExisting = func(Map, string) error { return nil }
	b.recordCreds = func(cgroup uint64, _ string, _, _ uint32) (bool, error) {
		if cgroup == pending.CgroupID {
			return false, errors.New("listing container tasks: permission denied")
		}
		return false, nil
	}
	if err := b.start(policy, members, &fakeMap{typ: ebpf.TaskStorage}, nil, nil); err == nil {
		t.Fatal("another walk error still fails the start")
	}
}

// A failed write of the unchecked entry stays pending: the pinned entry may
// still carry bindingRingChecked, which a replacement instance would trust.
// Every heal writes it again and fails until the write succeeds, also when
// the walk finds a held ring (a heal that otherwise succeeds).
func TestHealRetriesUncheckedEntryWrite(t *testing.T) {
	f := newPublishFixture(t)
	f.b.armed = &fakeMap{typ: ebpf.TaskStorage}
	f.b.witness = fakeWitness{0: 2}
	f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return false, nil }
	if err := f.b.Bind(pendingMark(true)); err != nil {
		t.Fatal(err)
	}
	entry := func() bindingValue { return f.members.data[parentIdentity.CgroupID].(bindingValue) }
	if entry().Flags&bindingRingChecked == 0 {
		t.Fatalf("a bind with every credential recorded is checked: %+v", entry())
	}
	// The walk leaves credentials unrecorded and the unchecked write fails.
	unrecordedAt(f.b, map[uint64]bool{parentIdentity.CgroupID: true})
	f.members.putErr = errors.New("map busy")
	if err := f.b.HealNode(); !errors.Is(err, ErrCredUnrecorded) || !strings.Contains(err.Error(), "map busy") {
		t.Fatalf("first heal: %v", err)
	}
	// The ring is now held: the walk alone would let the heal succeed.
	f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return true, nil }
	if err := f.b.HealNode(); !errors.Is(err, ErrUncheckedWriteOwed) || !strings.Contains(err.Error(), "map busy") || f.b.nodeFaultBase != 0 {
		t.Fatalf("a heal with the unchecked write still pending must fail: %v (base %d)", err, f.b.nodeFaultBase)
	}
	if entry().Flags&bindingRingChecked == 0 {
		t.Fatal("fixture: the failed writes must leave the stale flag")
	}
	f.members.putErr = nil
	if err := f.b.HealNode(); err != nil || f.b.nodeFaultBase != 2 {
		t.Fatalf("the write succeeds, the held ring keeps the binding unconfirmed: %v (base %d)", err, f.b.nodeFaultBase)
	}
	if entry().Flags&bindingRingChecked != 0 || f.b.RingUnconfirmed(PendingSlot) != 1 || f.b.uncheckPending[parentIdentity.CgroupID] {
		t.Fatalf("entry %+v, unconfirmed %d, pending %v", entry(), f.b.RingUnconfirmed(PendingSlot), f.b.uncheckPending[parentIdentity.CgroupID])
	}
}

// failNthPut fails the nth write of a binding map (1-based) once.
type failNthPut struct {
	*fakeMap
	n, puts int
}

func (m *failNthPut) Put(k, v interface{}) error {
	m.puts++
	if m.puts == m.n {
		return errors.New("map busy")
	}
	return m.fakeMap.Put(k, v)
}

// A checked Strict binding moved to a Strict pending value whose walk leaves
// credentials unrecorded, and whose undo write fails: the entry written for
// the new value (with bindingRingChecked, from the old check) stays. The
// binding must then be unchecked and unconfirmed, and the unchecked entry
// written by the next heal (uncheckPending), never kept as checked.
func TestBindUnrecordedFailedUndoIsUnchecked(t *testing.T) {
	f := newPublishFixture(t)
	f.b.armed = &fakeMap{typ: ebpf.TaskStorage}
	f.b.witness = fakeWitness{0: 2}
	f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return false, nil }
	exact := Binding{Container: parentIdentity, Slot: PendingSlot, Strict: true}
	if err := f.b.Bind(exact); err != nil {
		t.Fatal(err)
	}
	if !f.b.ringChecked[parentIdentity.CgroupID] {
		t.Fatal("fixture: the first bind is checked")
	}
	f.b.members = &failNthPut{fakeMap: f.members, n: 2} // the move succeeds, its undo fails
	unrecordedAt(f.b, map[uint64]bool{parentIdentity.CgroupID: true})
	if err := f.b.Bind(pendingMark(true)); !errors.Is(err, ErrCredUnrecorded) {
		t.Fatalf("Bind: %v", err)
	}
	id := parentIdentity.CgroupID
	if c := f.b.active[id]; c != pendingMark(true) {
		t.Fatalf("the kept entry is the new binding's: %+v", c)
	}
	if f.b.ringChecked[id] || f.b.RingUnconfirmed(PendingSlot) != 1 || !f.b.uncheckPending[id] {
		t.Fatalf("checked %v, unconfirmed %d, pending %v", f.b.ringChecked[id], f.b.RingUnconfirmed(PendingSlot), f.b.uncheckPending[id])
	}
	// The next heal writes the unchecked entry; the walk still fails.
	if err := f.b.HealNode(); !errors.Is(err, ErrCredUnrecorded) || f.b.nodeFaultBase != 0 {
		t.Fatalf("HealNode: %v (base %d)", err, f.b.nodeFaultBase)
	}
	if v := f.members.data[id].(bindingValue); v.Flags&bindingRingChecked != 0 || f.b.uncheckPending[id] {
		t.Fatalf("entry %+v, pending %v", v, f.b.uncheckPending[id])
	}
}

// After a walk that leaves credentials unrecorded, a successful undo never
// restores a check: a checked SkipArming Strict pending binding (it took the
// check over without a walk) is restored unchecked and unconfirmed. It does
// not arm, so a heal cannot confirm it (ErrNotHealable); a bind that arms
// walks it again.
func TestUnrecordedUndoRestoresUnchecked(t *testing.T) {
	f := newPublishFixture(t)
	f.b.armed = &fakeMap{typ: ebpf.TaskStorage}
	f.b.witness = fakeWitness{0: 2}
	f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return false, nil }
	id := parentIdentity.CgroupID
	entry := func() bindingValue { return f.members.data[id].(bindingValue) }
	if err := f.b.Bind(Binding{Container: parentIdentity, Slot: PendingSlot, Strict: true}); err != nil {
		t.Fatal(err)
	}
	skip := pendingMark(true)
	skip.SkipArming = true
	if err := f.b.Bind(skip); err != nil {
		t.Fatal(err)
	}
	if !f.b.ringChecked[id] || entry().Flags&bindingRingChecked == 0 {
		t.Fatalf("fixture: the SkipArming binding keeps the check: %+v", entry())
	}
	unrecordedAt(f.b, map[uint64]bool{id: true})
	if err := f.b.Bind(pendingMark(true)); !errors.Is(err, ErrCredUnrecorded) {
		t.Fatalf("Bind: %v", err)
	}
	if c := f.b.active[id]; c != skip {
		t.Fatalf("the undo restores the SkipArming binding: %+v", c)
	}
	if entry().Flags&bindingRingChecked != 0 || f.b.ringChecked[id] || f.b.RingUnconfirmed(PendingSlot) != 1 || f.b.uncheckPending[id] {
		t.Fatalf("entry %+v, checked %v, unconfirmed %d, pending %v", entry(), f.b.ringChecked[id], f.b.RingUnconfirmed(PendingSlot), f.b.uncheckPending[id])
	}
	if err := f.b.HealNode(); !errors.Is(err, ErrNotHealable) || f.b.nodeFaultBase != 0 {
		t.Fatalf("a Strict binding that does not arm is not healable: %v (base %d)", err, f.b.nodeFaultBase)
	}
	f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return false, nil }
	if err := f.b.Bind(pendingMark(true)); err != nil {
		t.Fatal(err)
	}
	if entry().Flags&bindingRingChecked == 0 || f.b.RingUnconfirmed(PendingSlot) != 0 {
		t.Fatalf("a bind that arms and records every task confirms: %+v, unconfirmed %d", entry(), f.b.RingUnconfirmed(PendingSlot))
	}
}

// The same for an adopted checked Strict pending entry: its restore after an
// unrecorded walk drops bindingRingChecked and the binding is unconfirmed.
func TestUnrecordedRestoreOfAdoptedIsUnchecked(t *testing.T) {
	id := parentIdentity.CgroupID
	f := newPublishFixtureWith(t, func(f *publishFixture) {
		f.members.data[id] = bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingRingChecked}
	})
	f.b.armed = &fakeMap{typ: ebpf.TaskStorage}
	unrecordedAt(f.b, map[uint64]bool{id: true})
	if err := f.b.Bind(pendingMark(true)); !errors.Is(err, ErrCredUnrecorded) {
		t.Fatalf("Bind: %v", err)
	}
	want := bindingValue{Slot: PendingSlot, Flags: bindingStrict}
	if v := f.members.data[id].(bindingValue); v != want || f.b.adopted[id] != want {
		t.Fatalf("restored entry %+v, adopted %+v, want %+v", v, f.b.adopted[id], want)
	}
	if f.b.RingUnconfirmed(PendingSlot) != 1 || f.b.uncheckPending[id] {
		t.Fatalf("unconfirmed %d, pending %v", f.b.RingUnconfirmed(PendingSlot), f.b.uncheckPending[id])
	}
}

// A previous binding on a real Strict slot keeps its check after an
// unrecorded walk of a move to PendingSlot: its own failed records are counted
// as faults of its slot.
func TestUnrecordedUndoKeepsRealSlotCheck(t *testing.T) {
	f := newPublishFixture(t)
	if err := f.b.Publish(f.publication(1, 10, true)); err != nil {
		t.Fatal(err)
	}
	f.b.armed = &fakeMap{typ: ebpf.TaskStorage}
	f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return false, nil }
	id := parentIdentity.CgroupID
	if err := f.b.Bind(Binding{Container: parentIdentity, Slot: 1}); err != nil {
		t.Fatal(err)
	}
	unrecordedAt(f.b, map[uint64]bool{id: true})
	if err := f.b.Bind(pendingMark(true)); !errors.Is(err, ErrCredUnrecorded) {
		t.Fatalf("Bind: %v", err)
	}
	if v := f.members.data[id].(bindingValue); v != (bindingValue{Slot: 1, Flags: bindingStrict | bindingRingChecked}) || !f.b.ringChecked[id] || f.b.RingUnconfirmed(1) != 0 {
		t.Fatalf("entry %+v, checked %v, unconfirmed %d", v, f.b.ringChecked[id], f.b.RingUnconfirmed(1))
	}
}

// A same-value hand-over never skips an owed unchecked write (uncheckPending):
// a SkipArming next binding is skipped by heals, so the hand-over writes the
// unchecked entry, and fails while that write fails.
func TestRebindWritesOwedUncheckedEntry(t *testing.T) {
	f := newPublishFixture(t)
	f.b.armed = &fakeMap{typ: ebpf.TaskStorage}
	f.b.witness = fakeWitness{0: 2}
	f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return false, nil }
	id := parentIdentity.CgroupID
	entry := func() bindingValue { return f.members.data[id].(bindingValue) }
	if err := f.b.Bind(pendingMark(true)); err != nil {
		t.Fatal(err)
	}
	unrecordedAt(f.b, map[uint64]bool{id: true})
	f.members.putErr = errors.New("map busy")
	if err := f.b.HealNode(); err == nil || !f.b.uncheckPending[id] || entry().Flags&bindingRingChecked == 0 {
		t.Fatalf("fixture: the unchecked write is owed: %v, pending %v, entry %+v", err, f.b.uncheckPending[id], entry())
	}
	next := pendingMark(true)
	next.Container, next.SkipArming = containerInParent, true
	// Still failing: the hand-over fails and the old identity keeps the cgroup.
	if err := f.b.Rebind(parentIdentity, next); err == nil {
		t.Fatal("a hand-over whose owed write fails must fail")
	}
	if c := f.b.active[id]; c != pendingMark(true) || !f.b.uncheckPending[id] {
		t.Fatalf("active %+v, pending %v", c, f.b.uncheckPending[id])
	}
	f.members.putErr = nil
	if err := f.b.Rebind(parentIdentity, next); err != nil {
		t.Fatal(err)
	}
	if c := f.b.active[id]; c != next || f.b.uncheckPending[id] || entry().Flags&bindingRingChecked != 0 || entry().Flags&bindingStrict == 0 {
		t.Fatalf("active %+v, pending %v, entry %+v", c, f.b.uncheckPending[id], entry())
	}
	if f.b.RingUnconfirmed(PendingSlot) != 1 {
		t.Fatalf("still unconfirmed: %d", f.b.RingUnconfirmed(PendingSlot))
	}
}

// A heal skips a binding that does not arm, but still writes its owed
// unchecked entry (defensive: no bind path leaves one now).
func TestHealWritesOwedEntryOfUnarmableBinding(t *testing.T) {
	f := newPublishFixture(t)
	f.b.armed = &fakeMap{typ: ebpf.TaskStorage}
	f.b.witness = fakeWitness{0: 2}
	skip := pendingMark(true)
	skip.SkipArming = true
	if err := f.b.Bind(skip); err != nil {
		t.Fatal(err)
	}
	id := parentIdentity.CgroupID
	f.members.data[id] = bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingSubtree | bindingRuntimeHelpers | bindingRingChecked}
	f.b.uncheckPending[id] = true
	if err := f.b.HealNode(); !errors.Is(err, ErrNotHealable) {
		t.Fatalf("HealNode: %v", err)
	}
	if v := f.members.data[id].(bindingValue); v.Flags&bindingRingChecked != 0 || f.b.uncheckPending[id] {
		t.Fatalf("entry %+v, pending %v", v, f.b.uncheckPending[id])
	}
}

// An adopted Strict pending entry's bindingRingChecked is never trusted: an
// earlier instance may have owed its unchecked write (uncheckPending) when it
// was replaced or stopped. A take-over walks it as a new Strict binding: a held
// ring refuses it, and the entry restored is unchecked and unconfirmed.
func TestAdoptedPendingCheckIsNotTrusted(t *testing.T) {
	id := parentIdentity.CgroupID
	stale := bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingSubtree | bindingRuntimeHelpers | bindingRingChecked}
	for _, ring := range []bool{true, false} {
		t.Run(fmt.Sprintf("ring held %v", ring), func(t *testing.T) {
			f := newPublishFixtureWith(t, func(f *publishFixture) { f.members.data[id] = stale })
			f.b.armed = &fakeMap{typ: ebpf.TaskStorage}
			f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return ring, nil }
			err := f.b.Bind(pendingMark(true))
			v := f.members.data[id].(bindingValue)
			if ring {
				if !errors.Is(err, ErrIoUringHeld) || v.Flags&bindingRingChecked != 0 || v.Flags&bindingStrict == 0 || f.b.RingUnconfirmed(PendingSlot) != 1 {
					t.Fatalf("a held ring refuses the take-over: %v, entry %+v, unconfirmed %d", err, v, f.b.RingUnconfirmed(PendingSlot))
				}
				return
			}
			if err != nil || v.Flags&bindingRingChecked == 0 || f.b.RingUnconfirmed(PendingSlot) != 0 {
				t.Fatalf("a walk with no ring confirms it: %v, entry %+v", err, v)
			}
		})
	}
}

// A startup take-over of an adopted Strict pending entry whose tasks hold a
// ring does not stop the start (a replacement of an instance that enforces
// nothing must not be blocked): the binding is kept, its entry unchecked,
// and it is unconfirmed until a walk finds no ring.
func TestStartKeepsDistrustedPendingTakeOverWithRing(t *testing.T) {
	pending := ContainerIdentity{Runtime: "parent", ID: "uid-9", CgroupID: 77, CgroupPath: "/workloads.slice/parent-uid-9"}
	mark := Binding{Container: pending, Slot: PendingSlot, Strict: true, Subtree: true, RuntimeHelpers: true}
	b, policy, members, _ := newFixture(t, func(Map) error { return nil })
	b.desired[selector(pending)] = mark
	b.armExisting = func(Map, string) error { return nil }
	b.recordCreds = func(cgroup uint64, _ string, _, _ uint32) (bool, error) { return cgroup == pending.CgroupID, nil }
	stale := bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingSubtree | bindingRuntimeHelpers | bindingRingChecked}
	members.data[pending.CgroupID] = stale
	b.adopted[pending.CgroupID] = stale
	if err := b.start(policy, members, &fakeMap{typ: ebpf.TaskStorage}, nil, nil); err != nil {
		t.Fatalf("start: %v", err)
	}
	if v := members.data[pending.CgroupID].(bindingValue); v.Flags&bindingRingChecked != 0 || v.Flags&bindingStrict == 0 {
		t.Fatalf("entry %+v", v)
	}
	if c := b.active[pending.CgroupID]; c != mark || b.RingUnconfirmed(PendingSlot) != 1 || b.ringChecked[pending.CgroupID] {
		t.Fatalf("active %+v, unconfirmed %d", c, b.RingUnconfirmed(PendingSlot))
	}
}

// An adopted entry on a real slot keeps its trusted check (its owed writes
// never exist: only a Strict pending binding's walk leaves credentials
// unrecorded).
func TestAdoptedRealSlotCheckIsTrusted(t *testing.T) {
	id := parentIdentity.CgroupID
	f := newPublishFixtureWith(t, func(f *publishFixture) {
		f.members.data[id] = bindingValue{Slot: 1, Flags: bindingStrict | bindingRingChecked}
	})
	if err := f.b.Publish(f.publication(1, 10, true)); err != nil {
		t.Fatal(err)
	}
	f.b.armed = &fakeMap{typ: ebpf.TaskStorage}
	f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return true, nil }
	if err := f.b.Bind(Binding{Container: parentIdentity, Slot: 1}); err != nil {
		t.Fatalf("a checked real-slot entry is trusted: %v", err)
	}
}

// A startup take-over that moves an adopted Strict pending entry to a real
// Strict slot and finds a held ring is refused: the pending entry stays (no
// real slot before the ring check passes), unchecked, as an active Strict
// pending binding under the container's identity, unconfirmed, so a heal
// walks it and a later bind moves it. The start does not fail.
func TestStartRefusedMoveToRealSlotKeepsPending(t *testing.T) {
	pending := ContainerIdentity{Runtime: "containerd", ID: "c9", CgroupID: 77, CgroupPath: "/workloads.slice/parent-uid-9"}
	real := Binding{Container: pending, Slot: 1}
	b, policy, members, _ := newFixture(t, func(Map) error { return nil })
	b.config.StrictSlot = func(uint32) bool { return true }
	b.desired[selector(pending)] = real
	b.armExisting = func(Map, string) error { return nil }
	ring := true
	b.recordCreds = func(cgroup uint64, _ string, _, _ uint32) (bool, error) {
		return cgroup == pending.CgroupID && ring, nil
	}
	stale := bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingSubtree | bindingRuntimeHelpers | bindingRingChecked}
	members.data[pending.CgroupID] = stale
	b.adopted[pending.CgroupID] = stale
	if err := b.start(policy, members, &fakeMap{typ: ebpf.TaskStorage}, nil, fakeWitness{0: 2}); err != nil {
		t.Fatalf("start: %v", err)
	}
	if v := members.data[pending.CgroupID].(bindingValue); v != (bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingSubtree | bindingRuntimeHelpers}) {
		t.Fatalf("the pending entry stays, unchecked: %+v", v)
	}
	kept := Binding{Container: pending, Slot: PendingSlot, Strict: true, Subtree: true, RuntimeHelpers: true}
	if c := b.active[pending.CgroupID]; c != kept || b.RingUnconfirmed(PendingSlot) != 1 {
		t.Fatalf("active %+v, unconfirmed %d", c, b.RingUnconfirmed(PendingSlot))
	}
	if _, ok := b.adopted[pending.CgroupID]; ok {
		t.Fatal("the entry is this run's binding now")
	}
	// The ring closes: a heal confirms the pending binding, then the move
	// to the real slot binds.
	ring = false
	if err := b.Ready(nil); err != nil {
		t.Fatal(err)
	}
	if err := b.HealNode(); err != nil || b.RingUnconfirmed(PendingSlot) != 0 {
		t.Fatalf("heal: %v, unconfirmed %d", err, b.RingUnconfirmed(PendingSlot))
	}
	if err := b.Bind(real); err != nil {
		t.Fatal(err)
	}
	if v := members.data[pending.CgroupID].(bindingValue); v.Slot != 1 || v.Flags&bindingStrict == 0 {
		t.Fatalf("moved entry %+v", v)
	}
}

// A live take-over of an adopted Strict pending entry refused by a held ring
// succeeds once the ring is closed.
func TestLiveTakeOverRefusedThenSucceeds(t *testing.T) {
	id := parentIdentity.CgroupID
	stale := bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingSubtree | bindingRuntimeHelpers | bindingRingChecked}
	f := newPublishFixtureWith(t, func(f *publishFixture) { f.members.data[id] = stale })
	f.b.armed = &fakeMap{typ: ebpf.TaskStorage}
	ring := true
	f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return ring, nil }
	if err := f.b.Bind(pendingMark(true)); !errors.Is(err, ErrIoUringHeld) {
		t.Fatalf("a held ring refuses the take-over: %v", err)
	}
	if _, ok := f.b.adopted[id]; !ok {
		t.Fatal("the refused take-over keeps the adopted entry")
	}
	ring = false
	if err := f.b.Bind(pendingMark(true)); err != nil {
		t.Fatalf("take-over after the ring closed: %v", err)
	}
	v := f.members.data[id].(bindingValue)
	if v.Flags&bindingRingChecked == 0 || f.b.RingUnconfirmed(PendingSlot) != 0 || f.b.active[id] != pendingMark(true) {
		t.Fatalf("entry %+v, unconfirmed %d, active %+v", v, f.b.RingUnconfirmed(PendingSlot), f.b.active[id])
	}
	if _, ok := f.b.adopted[id]; ok {
		t.Fatal("taken over")
	}
}

// A move from an adopted Strict pending entry to a real Strict slot that a
// held ring refused at start is recorded: the slot counts it as unconfirmed
// (its health fails while the cgroup is not there), and a heal of the slot
// moves the cgroup once the ring is closed; the slot is then healthy.
func TestRefusedStartMoveIsRetriedByHeal(t *testing.T) {
	c9 := ContainerIdentity{Runtime: "containerd", ID: "c9", CgroupID: 77, CgroupPath: "/workloads.slice/parent-uid-9"}
	wanted := Binding{Container: c9, Slot: 1}
	ring := true
	f := newPublishFixtureWith(t, func(f *publishFixture) {
		f.members.data[c9.CgroupID] = bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingSubtree | bindingRuntimeHelpers | bindingRingChecked}
		f.b.config.InitialPublications = []Publication{f.publication(1, 10, true)}
		f.b.desired[selector(c9)] = wanted
		f.b.recordCreds = func(cgroup uint64, _ string, _, _ uint32) (bool, error) { return cgroup == c9.CgroupID && ring, nil }
		f.armed = &fakeMap{typ: ebpf.TaskStorage}
	})
	if !f.b.Strict(1) {
		t.Fatal("fixture: slot 1 is Strict")
	}
	if v := f.members.data[c9.CgroupID].(bindingValue); v.Slot != PendingSlot {
		t.Fatalf("the refused move keeps the pending entry: %+v", v)
	}
	if f.b.RingUnconfirmed(1) != 1 || f.b.moves[c9.CgroupID] != wanted {
		t.Fatalf("slot 1 must not look healthy: unconfirmed %d, moves %+v", f.b.RingUnconfirmed(1), f.b.moves)
	}
	// Still held: the heal keeps the pending entry and the record.
	if err := f.b.Heal(1); err != nil || f.b.RingUnconfirmed(1) != 1 {
		t.Fatalf("heal with the ring held: %v, unconfirmed %d", err, f.b.RingUnconfirmed(1))
	}
	ring = false
	if err := f.b.Heal(1); err != nil {
		t.Fatalf("heal: %v", err)
	}
	if v := f.members.data[c9.CgroupID].(bindingValue); v.Slot != 1 || v.Flags&bindingStrict == 0 || v.Flags&bindingRingChecked == 0 {
		t.Fatalf("the heal moves the cgroup to slot 1: %+v", v)
	}
	if f.b.RingUnconfirmed(1) != 0 || f.b.RingUnconfirmed(PendingSlot) != 0 || len(f.b.moves) != 0 || f.b.active[c9.CgroupID] != wanted {
		t.Fatalf("healthy: unconfirmed %d/%d, moves %+v, active %+v", f.b.RingUnconfirmed(1), f.b.RingUnconfirmed(PendingSlot), f.b.moves, f.b.active[c9.CgroupID])
	}
}

// A bind or an unbind of the cgroup replaces a refused move.
func TestRefusedStartMoveClearedByBindOrUnbind(t *testing.T) {
	c9 := ContainerIdentity{Runtime: "containerd", ID: "c9", CgroupID: 77, CgroupPath: "/workloads.slice/parent-uid-9"}
	for _, unbind := range []bool{false, true} {
		f := newPublishFixtureWith(t, func(f *publishFixture) {
			f.members.data[c9.CgroupID] = bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingSubtree | bindingRuntimeHelpers | bindingRingChecked}
			f.b.config.InitialPublications = []Publication{f.publication(1, 10, true)}
			f.b.desired[selector(c9)] = Binding{Container: c9, Slot: 1}
			f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return true, nil }
			f.armed = &fakeMap{typ: ebpf.TaskStorage}
		})
		if len(f.b.moves) != 1 {
			t.Fatal("fixture: a refused move")
		}
		var err error
		if unbind {
			err = f.b.Unbind(c9)
		} else {
			// The pending binding again (a refresh that walks it: unconfirmed).
			f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return false, nil }
			err = f.b.Bind(f.b.active[c9.CgroupID])
		}
		if err != nil || len(f.b.moves) != 0 || f.b.RingUnconfirmed(1) != 0 {
			t.Fatalf("unbind %v: %v, moves %+v", unbind, err, f.b.moves)
		}
	}
}

// Any bind attempt for a cgroup with a refused start move replaces the
// recorded wish: a same-value bind clears it, and a failed move to another
// slot that a held ring refuses records the newer wish, so a heal never
// moves the cgroup to the older one.
func TestBindAttemptReplacesRefusedMove(t *testing.T) {
	c9 := ContainerIdentity{Runtime: "containerd", ID: "c9", CgroupID: 77, CgroupPath: "/workloads.slice/parent-uid-9"}
	setup := func(ring *bool) func(*publishFixture) {
		return func(f *publishFixture) {
			f.members.data[c9.CgroupID] = bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingSubtree | bindingRuntimeHelpers | bindingRingChecked}
			f.b.config.InitialPublications = []Publication{f.publication(1, 10, true), f.publication(2, 20, true)}
			f.b.desired[selector(c9)] = Binding{Container: c9, Slot: 1}
			f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return *ring, nil }
			f.armed = &fakeMap{typ: ebpf.TaskStorage}
			f.witness = fakeWitness{0: 2}
		}
	}
	t.Run("failed move to another slot records the newer wish", func(t *testing.T) {
		ring := true
		f := newPublishFixtureWith(t, setup(&ring))
		newer := Binding{Container: c9, Slot: 2}
		if err := f.b.Bind(newer); !errors.Is(err, ErrIoUringHeld) {
			t.Fatalf("Bind: %v", err)
		}
		if f.b.moves[c9.CgroupID] != newer || f.b.RingUnconfirmed(1) != 0 || f.b.RingUnconfirmed(2) != 1 {
			t.Fatalf("moves %+v, unconfirmed slot 1 %d, slot 2 %d", f.b.moves, f.b.RingUnconfirmed(1), f.b.RingUnconfirmed(2))
		}
		ring = false
		if err := f.b.HealNode(); err != nil {
			t.Fatal(err)
		}
		if v := f.members.data[c9.CgroupID].(bindingValue); v.Slot != 2 {
			t.Fatalf("the heal moves the cgroup to the newer wish: %+v", v)
		}
	})
	t.Run("same-value bind clears it", func(t *testing.T) {
		ring := true
		f := newPublishFixtureWith(t, setup(&ring))
		delete(f.b.ringUnconfirmed, c9.CgroupID) // the fast path
		if err := f.b.Bind(f.b.active[c9.CgroupID]); err != nil {
			t.Fatal(err)
		}
		if len(f.b.moves) != 0 || f.b.RingUnconfirmed(1) != 0 {
			t.Fatalf("moves %+v", f.b.moves)
		}
	})
}

// refusedMoveFixture starts with a refused start move of c9 to slot 1
// (Strict), slot 2 published too (Audit), and a held ring (*ring).
func refusedMoveFixture(t *testing.T, ring *bool) (*publishFixture, ContainerIdentity) {
	t.Helper()
	c9 := ContainerIdentity{Runtime: "containerd", ID: "c9", CgroupID: 77, CgroupPath: "/workloads.slice/parent-uid-9"}
	f := newPublishFixtureWith(t, func(f *publishFixture) {
		f.members.data[c9.CgroupID] = bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingSubtree | bindingRuntimeHelpers | bindingRingChecked}
		f.b.config.InitialPublications = []Publication{f.publication(1, 10, true), f.publication(2, 20, false)}
		f.b.desired[selector(c9)] = Binding{Container: c9, Slot: 1}
		f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return *ring, nil }
		f.armed = &fakeMap{typ: ebpf.TaskStorage}
		f.witness = fakeWitness{0: 2}
	})
	if len(f.b.moves) != 1 {
		t.Fatal("fixture: a refused move")
	}
	return f, c9
}

// Free refuses a slot that a refused move still targets: reused for another
// policy (an Audit one), the heal's retry would move the Strict pending
// cgroup there. Once the move record goes (an unbind), Free frees it.
func TestFreeRefusesSlotOfRefusedMove(t *testing.T) {
	ring := true
	f, c9 := refusedMoveFixture(t, &ring)
	if err := f.b.Free(1); err == nil || !strings.Contains(err.Error(), "refused move") {
		t.Fatalf("Free: %v", err)
	}
	if s := f.slotState(1); s.Generation() != 10 {
		t.Fatalf("slot 1 must stay published: %+v", s)
	}
	if err := f.b.Unbind(c9); err != nil {
		t.Fatal(err)
	}
	if err := f.b.Free(1); err != nil {
		t.Fatalf("Free after the unbind: %v", err)
	}
}

// A Rebind refused by a held ring rolls back the move record with the
// identity: the old identity keeps its recorded move, so a heal moves it once
// the ring is closed (no identity conflict).
func TestRefusedRebindRestoresMoveRecord(t *testing.T) {
	ring := true
	f, c9 := refusedMoveFixture(t, &ring)
	before := f.b.moves[c9.CgroupID]
	next := Binding{Container: ContainerIdentity{Runtime: "containerd", ID: "c10", CgroupID: c9.CgroupID, CgroupPath: c9.CgroupPath}, Slot: 1}
	if err := f.b.Rebind(c9, next); !errors.Is(err, ErrIoUringHeld) {
		t.Fatalf("Rebind: %v", err)
	}
	if f.b.active[c9.CgroupID].Container != c9 || f.b.moves[c9.CgroupID] != before {
		t.Fatalf("active %+v, moves %+v", f.b.active[c9.CgroupID], f.b.moves)
	}
	ring = false
	if err := f.b.HealNode(); err != nil {
		t.Fatalf("heal: %v", err)
	}
	if v := f.members.data[c9.CgroupID].(bindingValue); v.Slot != 1 || f.b.active[c9.CgroupID] != before || len(f.b.moves) != 0 {
		t.Fatalf("entry %+v, active %+v, moves %+v", v, f.b.active[c9.CgroupID], f.b.moves)
	}
}

// CgroupRingUnconfirmed is false only for a binding that claims no
// protection (Audit) or whose Strict check passed; an unknown cgroup, an
// adopted Strict pending entry, an unconfirmed binding, an owed unchecked
// write and a refused move all read as not attested.
func TestCgroupRingUnconfirmed(t *testing.T) {
	t.Run("active", func(t *testing.T) {
		f := newPublishFixture(t)
		if err := f.b.Publish(f.publication(1, 10, false)); err != nil {
			t.Fatal(err)
		}
		f.b.armed = &fakeMap{typ: ebpf.TaskStorage}
		f.b.witness = fakeWitness{0: 2}
		f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return false, nil }
		id := parentIdentity.CgroupID
		if !f.b.CgroupRingUnconfirmed(id) {
			t.Fatal("an unknown cgroup is not attested")
		}
		if err := f.b.Bind(pendingMark(true)); err != nil {
			t.Fatal(err)
		}
		if f.b.CgroupRingUnconfirmed(id) {
			t.Fatal("a checked Strict pending binding is attested")
		}
		unrecordedAt(f.b, map[uint64]bool{id: true})
		_ = f.b.HealNode()
		if !f.b.CgroupRingUnconfirmed(id) {
			t.Fatal("unrecorded credentials: not attested")
		}
		f.b.ringUnconfirmed = map[uint64]bool{} // isolate the owed write
		f.b.uncheckPending[id] = true
		if !f.b.CgroupRingUnconfirmed(id) {
			t.Fatal("an owed unchecked write: not attested")
		}
		delete(f.b.uncheckPending, id)
		audit := ContainerIdentity{Runtime: "containerd", ID: "a1", CgroupID: 50, CgroupPath: "/workloads.slice/audit"}
		if err := f.b.Bind(Binding{Container: audit, Slot: 1}); err != nil {
			t.Fatal(err)
		}
		if f.b.CgroupRingUnconfirmed(audit.CgroupID) {
			t.Fatal("an Audit binding claims no protection")
		}
	})
	t.Run("adopted", func(t *testing.T) {
		f := newPublishFixtureWith(t, func(f *publishFixture) {
			f.members.data[uint64(60)] = bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingRingChecked}
			f.members.data[uint64(61)] = bindingValue{Slot: 1, Flags: bindingStrict | bindingRingChecked}
			f.members.data[uint64(62)] = bindingValue{Slot: PendingSlot}
		})
		if !f.b.CgroupRingUnconfirmed(60) {
			t.Fatal("an adopted Strict pending check is never trusted")
		}
		if f.b.CgroupRingUnconfirmed(61) {
			t.Fatal("an adopted checked real-slot entry is trusted")
		}
		if f.b.CgroupRingUnconfirmed(62) {
			t.Fatal("an adopted Audit pending entry claims no protection")
		}
		f.b.ringUnconfirmed[61] = true
		if !f.b.CgroupRingUnconfirmed(61) {
			t.Fatal("an unconfirmed adopted Strict entry is not attested")
		}
	})
	t.Run("refused move", func(t *testing.T) {
		ring := true
		f, c9 := refusedMoveFixture(t, &ring)
		delete(f.b.ringUnconfirmed, c9.CgroupID) // the move alone
		if !f.b.CgroupRingUnconfirmed(c9.CgroupID) {
			t.Fatal("a refused move: not attested")
		}
	})
}

// A SkipArming Strict binding that is unconfirmed (an adopted entry flagged
// by the purge at start, taken over without a walk) is checked by a re-bind
// of the same value with a check-only walk: the credentials are recorded and
// the rings scanned, no task is armed. A held ring or a failed record keeps
// it unconfirmed; once the ring is closed the re-bind confirms it. A heal
// does the same check, and still reports the binding as not healable (its
// tasks are not armed).
func TestSkipArmingCheckOnlyWalk(t *testing.T) {
	f := newPublishFixture(t)
	f.b.armed = &fakeMap{typ: ebpf.TaskStorage}
	f.b.witness = fakeWitness{0: 2}
	arms, walks := 0, 0
	f.b.armExisting = func(Map, string) error { arms++; return nil }
	ring := true
	var recordErr error
	f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { walks++; return ring, recordErr }
	id := parentIdentity.CgroupID
	mark := pendingMark(true)
	mark.SkipArming = true
	// A fresh SkipArming bind checks without arming: the ring keeps it
	// unconfirmed (never refused).
	if err := f.b.Bind(mark); err != nil || walks != 1 || !f.b.CgroupRingUnconfirmed(id) {
		t.Fatalf("fresh bind, held ring: %v (walks %d)", err, walks)
	}
	if err := f.b.Bind(mark); err != nil || walks != 2 || !f.b.CgroupRingUnconfirmed(id) {
		t.Fatalf("held ring: %v, walks %d, unconfirmed %v", err, walks, f.b.CgroupRingUnconfirmed(id))
	}
	recordErr = fmt.Errorf("%w: 1 tasks", ErrCredUnrecorded)
	ring = false
	if err := f.b.Bind(mark); !errors.Is(err, ErrCredUnrecorded) || !f.b.CgroupRingUnconfirmed(id) {
		t.Fatalf("a failed record keeps it unconfirmed: %v", err)
	}
	recordErr = nil
	if err := f.b.HealNode(); !errors.Is(err, ErrNotHealable) {
		t.Fatalf("HealNode: %v", err)
	}
	if f.b.CgroupRingUnconfirmed(id) || f.members.data[id].(bindingValue).Flags&bindingRingChecked == 0 {
		t.Fatalf("the heal's check confirms it: entry %+v", f.members.data[id])
	}
	if arms != 0 {
		t.Fatalf("no task is armed: %d", arms)
	}
	// And the re-bind path confirms it as well.
	f.b.ringUnconfirmed[id] = true
	f.b.setRingChecked(id, false)
	if err := f.b.Bind(mark); err != nil || f.b.CgroupRingUnconfirmed(id) || arms != 0 {
		t.Fatalf("re-bind with the ring closed: %v, unconfirmed %v, arms %d", err, f.b.CgroupRingUnconfirmed(id), arms)
	}
}

// An adopted Strict entry without bindingRingChecked (a real slot too, for
// example after an interrupted Audit to Strict rewrite) has not passed the io_uring
// check: in a section that walks credentials it is unconfirmed from the
// adoption on (slot health and the per-cgroup query report it), and the
// take-over walk confirms it. A checked one, an Audit one, and any entry in
// a section that walks no credentials are not.
func TestAdoptedStrictWithoutCheckIsUnconfirmed(t *testing.T) {
	seed := func(walks bool) func(*publishFixture) {
		return func(f *publishFixture) {
			f.state.data[uint32(1)] = slotState(0, 4)
			f.strictAt[Storage(1, 0)] = true
			f.members.data[uint64(70)] = bindingValue{Slot: 1, Flags: bindingStrict}                      // not checked
			f.members.data[uint64(71)] = bindingValue{Slot: 1, Flags: bindingStrict | bindingRingChecked} // checked
			if walks {
				f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return false, nil }
			}
		}
	}
	f := newPublishFixtureWith(t, seed(true))
	if !f.b.CgroupRingUnconfirmed(70) || f.b.CgroupRingUnconfirmed(71) || f.b.RingUnconfirmed(1) != 1 {
		t.Fatalf("unchecked %v, checked %v, slot %d", f.b.CgroupRingUnconfirmed(70), f.b.CgroupRingUnconfirmed(71), f.b.RingUnconfirmed(1))
	}
	f.b.armed = &fakeMap{typ: ebpf.TaskStorage}
	c := Binding{Container: ContainerIdentity{Runtime: "containerd", ID: "c70", CgroupID: 70, CgroupPath: "/workloads.slice/c70"}, Slot: 1}
	if err := f.b.Bind(c); err != nil {
		t.Fatal(err)
	}
	if f.b.CgroupRingUnconfirmed(70) || f.b.RingUnconfirmed(1) != 0 {
		t.Fatalf("the take-over walk confirms it: %d", f.b.RingUnconfirmed(1))
	}
	// No credential walk in the section: nothing to confirm.
	f = newPublishFixtureWith(t, seed(false))
	if f.b.RingUnconfirmed(1) != 0 {
		t.Fatalf("a section without credential walks: %d", f.b.RingUnconfirmed(1))
	}
}

// A startup take-over of an adopted unconfirmed Strict real-slot entry that a
// held ring refuses does not fail the start, and installs the wanted binding
// unconfirmed (a move to another real slot is never weaker than keeping the
// old policy: the ring exposure is the same): its slot reports it, and a heal
// of that slot confirms it once the ring is closed.
func TestStartKeepsUnconfirmedRealSlotTakeOverWithRing(t *testing.T) {
	c70 := ContainerIdentity{Runtime: "containerd", ID: "c70", CgroupID: 70, CgroupPath: "/workloads.slice/c70"}
	for _, slot := range []uint32{1, 2} {
		t.Run(fmt.Sprintf("wanted slot %d", slot), func(t *testing.T) {
			ring := true
			wanted := Binding{Container: c70, Slot: slot}
			f := newPublishFixtureWith(t, func(f *publishFixture) {
				f.state.data[uint32(1)] = slotState(0, 4)
				f.state.data[uint32(2)] = slotState(0, 5)
				f.strictAt[Storage(1, 0)] = true
				f.strictAt[Storage(2, 0)] = true
				f.members.data[c70.CgroupID] = bindingValue{Slot: 1, Flags: bindingStrict}
				f.b.desired[selector(c70)] = wanted
				f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return ring, nil }
				f.armed = &fakeMap{typ: ebpf.TaskStorage}
			})
			if v := f.members.data[c70.CgroupID].(bindingValue); v != (bindingValue{Slot: slot, Flags: bindingStrict}) {
				t.Fatalf("the wanted Strict entry, unchecked: %+v", v)
			}
			other := 3 - slot
			if f.b.active[c70.CgroupID] != wanted || !f.b.CgroupRingUnconfirmed(c70.CgroupID) || f.b.RingUnconfirmed(slot) != 1 || f.b.RingUnconfirmed(other) != 0 || len(f.b.moves) != 0 {
				t.Fatalf("active %+v, unconfirmed %v, slot %d: %d, moves %+v", f.b.active[c70.CgroupID], f.b.CgroupRingUnconfirmed(c70.CgroupID), slot, f.b.RingUnconfirmed(slot), f.b.moves)
			}
			ring = false
			if err := f.b.Heal(slot); err != nil {
				t.Fatalf("heal: %v", err)
			}
			if v := f.members.data[c70.CgroupID].(bindingValue); v != (bindingValue{Slot: slot, Flags: bindingStrict | bindingRingChecked}) || f.b.RingUnconfirmed(slot) != 0 {
				t.Fatalf("confirmed: %+v", v)
			}
		})
	}
}

// A live take-over or move from an unconfirmed Strict real-slot binding
// (adopted or active) to another Strict real slot that a held ring refuses
// installs the wanted binding unconfirmed (never weaker than the old policy);
// a heal confirms it. From an Audit binding the refusal keeps the Audit
// entry, as before; from a Strict pending one the pending entry stays.
func TestLiveRealSlotMoveWithRingInstallsUnconfirmed(t *testing.T) {
	c70 := ContainerIdentity{Runtime: "containerd", ID: "c70", CgroupID: 70, CgroupPath: "/workloads.slice/c70"}
	wanted := Binding{Container: c70, Slot: 2}
	for _, tt := range []struct {
		name    string
		adopted bindingValue
		bound   *Binding // an active previous binding instead
		install bool
	}{
		{name: "adopted Strict real slot", adopted: bindingValue{Slot: 1, Flags: bindingStrict}, install: true},
		{name: "active unconfirmed Strict real slot", bound: &Binding{Container: c70, Slot: 1}, install: true},
		{name: "adopted Audit real slot", adopted: bindingValue{Slot: 3}},
		{name: "adopted Strict pending", adopted: bindingValue{Slot: PendingSlot, Flags: bindingStrict}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ring := false
			f := newPublishFixtureWith(t, func(f *publishFixture) {
				f.state.data[uint32(1)] = slotState(0, 4)
				f.state.data[uint32(2)] = slotState(0, 5)
				f.state.data[uint32(3)] = slotState(0, 6)
				f.strictAt[Storage(1, 0)] = true
				f.strictAt[Storage(2, 0)] = true
				if tt.bound == nil {
					f.members.data[c70.CgroupID] = tt.adopted
				}
				f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return ring, nil }
				f.armed = &fakeMap{typ: ebpf.TaskStorage}
			})
			if tt.bound != nil {
				if err := f.b.Bind(*tt.bound); err != nil {
					t.Fatal(err)
				}
				f.b.ringUnconfirmed[c70.CgroupID] = true // as kept at start
				f.b.setRingChecked(c70.CgroupID, false)
			}
			before := f.members.data[c70.CgroupID].(bindingValue)
			ring = true
			err := f.b.Bind(wanted)
			v := f.members.data[c70.CgroupID].(bindingValue)
			if !tt.install {
				if !errors.Is(err, ErrIoUringHeld) || v.Slot != before.Slot || v.Flags&bindingStrict != before.Flags&bindingStrict {
					t.Fatalf("refused, the entry stays: %v, %+v (was %+v)", err, v, before)
				}
				return
			}
			if err != nil || v != (bindingValue{Slot: 2, Flags: bindingStrict}) || f.b.active[c70.CgroupID] != wanted || f.b.RingUnconfirmed(2) != 1 {
				t.Fatalf("installed unconfirmed: %v, %+v, active %+v, unconfirmed %d", err, v, f.b.active[c70.CgroupID], f.b.RingUnconfirmed(2))
			}
			if _, adopted := f.b.adopted[c70.CgroupID]; adopted || len(f.b.moves) != 0 {
				t.Fatalf("adopted %v, moves %+v", adopted, f.b.moves)
			}
			ring = false
			if err := f.b.Heal(2); err != nil || f.b.RingUnconfirmed(2) != 0 || f.members.data[c70.CgroupID].(bindingValue).Flags&bindingRingChecked == 0 {
				t.Fatalf("heal confirms: %v, unconfirmed %d", err, f.b.RingUnconfirmed(2))
			}
		})
	}
}

// A Strict pending c (it denies more than any policy) refused by a held ring
// over an unconfirmed Strict real-slot entry (adopted or active) is
// installed unchecked and unconfirmed, never the real-slot entry restored.
func TestPendingMarkOverRealSlotWithRingInstallsUnconfirmed(t *testing.T) {
	c70 := ContainerIdentity{Runtime: "containerd", ID: "c70", CgroupID: 70, CgroupPath: "/workloads.slice/c70"}
	mark := Binding{Container: c70, Slot: PendingSlot, Strict: true, Subtree: true, RuntimeHelpers: true}
	for _, bound := range []bool{false, true} {
		t.Run(fmt.Sprintf("active %v", bound), func(t *testing.T) {
			ring := false
			f := newPublishFixtureWith(t, func(f *publishFixture) {
				f.state.data[uint32(1)] = slotState(0, 4)
				f.strictAt[Storage(1, 0)] = true
				if !bound {
					f.members.data[c70.CgroupID] = bindingValue{Slot: 1, Flags: bindingStrict}
				}
				f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return ring, nil }
				f.armed = &fakeMap{typ: ebpf.TaskStorage}
			})
			if bound {
				if err := f.b.Bind(Binding{Container: c70, Slot: 1}); err != nil {
					t.Fatal(err)
				}
				f.b.ringUnconfirmed[c70.CgroupID] = true
				f.b.setRingChecked(c70.CgroupID, false)
			}
			ring = true
			err := f.b.Bind(mark)
			v := f.members.data[c70.CgroupID].(bindingValue)
			if err != nil || v != (bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingSubtree | bindingRuntimeHelpers}) ||
				f.b.active[c70.CgroupID] != mark || !f.b.CgroupRingUnconfirmed(c70.CgroupID) || f.b.RingUnconfirmed(PendingSlot) != 1 {
				t.Fatalf("installed unconfirmed: %v, entry %+v, active %+v", err, v, f.b.active[c70.CgroupID])
			}
		})
	}
}

// A class change of a slot keeps ringUnconfirmed in step with the adopted
// entries it rewrites, in a section that walks credentials: made Strict
// (written without bindingRingChecked), an entry is unconfirmed until a
// walk passes; made Audit, it claims no protection and its marker goes.
func TestRewriteClassKeepsRingUnconfirmed(t *testing.T) {
	adoptedFixture := func(t *testing.T, flags uint32, strictSlot bool) *publishFixture {
		return newPublishFixtureWith(t, func(f *publishFixture) {
			f.state.data[uint32(1)] = slotState(0, 4)
			f.strictAt[Storage(1, 0)] = strictSlot
			f.members.data[uint64(70)] = bindingValue{Slot: 1, Flags: flags}
			f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return false, nil }
		})
	}
	t.Run("adopted Audit to Strict", func(t *testing.T) {
		f := adoptedFixture(t, 0, false)
		if f.b.RingUnconfirmed(1) != 0 {
			t.Fatal("fixture: an Audit entry")
		}
		if err := f.b.Publish(f.publication(1, 10, true)); err != nil {
			t.Fatal(err)
		}
		if v := f.members.data[uint64(70)].(bindingValue); v != (bindingValue{Slot: 1, Flags: bindingStrict}) {
			t.Fatalf("entry %+v", v)
		}
		if !f.b.CgroupRingUnconfirmed(70) || f.b.RingUnconfirmed(1) != 1 {
			t.Fatalf("made Strict without a check: unconfirmed %v, slot %d", f.b.CgroupRingUnconfirmed(70), f.b.RingUnconfirmed(1))
		}
	})
	t.Run("adopted unchecked Strict to Audit", func(t *testing.T) {
		f := adoptedFixture(t, bindingStrict, true)
		if f.b.RingUnconfirmed(1) != 1 {
			t.Fatal("fixture: an unconfirmed Strict entry")
		}
		if err := f.b.Publish(f.publication(1, 10, false)); err != nil {
			t.Fatal(err)
		}
		if f.b.CgroupRingUnconfirmed(70) || f.b.RingUnconfirmed(1) != 0 {
			t.Fatalf("made Audit: unconfirmed %v, slot %d", f.b.CgroupRingUnconfirmed(70), f.b.RingUnconfirmed(1))
		}
	})
}

// A Strict SkipArming binding (a parent cgroup binding) whose only problem is the ring
// check does not make a heal return ErrNotHealable (no reload): the heal's
// check-only walk keeps it unconfirmed while a task holds a ring (the slot
// stays unhealthy) and confirms it once the ring is closed. With tracking
// faults in the slot (lost marks a heal cannot re-arm under it) the heal
// still returns ErrNotHealable; HealNode the same with new node faults.
func TestHealSkipArmingRingOnlyIsNotUnhealable(t *testing.T) {
	group := ContainerIdentity{Runtime: "parent", ID: "uid-5", CgroupID: 80, CgroupPath: "/workloads.slice/parent-uid-5"}
	setup := func(t *testing.T, ring *bool) *publishFixture {
		f := newPublishFixture(t)
		if err := f.b.Publish(f.publication(1, 10, true)); err != nil {
			t.Fatal(err)
		}
		f.b.armed = &fakeMap{typ: ebpf.TaskStorage}
		f.b.witness = fakeWitness{0: 0}
		arms := 0
		f.b.armExisting = func(Map, string) error { arms++; return nil }
		f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return *ring, nil }
		if err := f.b.Bind(Binding{Container: group, Slot: 1, Subtree: true, SkipArming: true}); err != nil {
			t.Fatal(err)
		}
		if arms != 0 {
			t.Fatal("a parent cgroup binding arms nothing")
		}
		return f
	}
	t.Run("ring only", func(t *testing.T) {
		ring := true
		f := setup(t, &ring)
		if f.b.RingUnconfirmed(1) != 1 || !f.b.CgroupRingUnconfirmed(group.CgroupID) {
			t.Fatal("a held ring: unconfirmed")
		}
		if err := f.b.Heal(1); err != nil || f.b.RingUnconfirmed(1) != 1 {
			t.Fatalf("no reload, still unconfirmed: %v, %d", err, f.b.RingUnconfirmed(1))
		}
		if err := f.b.HealNode(); err != nil {
			t.Fatalf("HealNode without node faults: %v", err)
		}
		ring = false
		if err := f.b.Heal(1); err != nil || f.b.RingUnconfirmed(1) != 0 || f.b.CgroupRingUnconfirmed(group.CgroupID) {
			t.Fatalf("the check-only walk confirms it: %v, %d", err, f.b.RingUnconfirmed(1))
		}
	})
	t.Run("tracking faults", func(t *testing.T) {
		ring := false
		f := setup(t, &ring)
		f.faults[1] = 3
		if err := f.b.Heal(1); !errors.Is(err, ErrNotHealable) {
			t.Fatalf("lost marks under a parent cgroup binding: %v", err)
		}
		f.b.witness = fakeWitness{0: 2}
		if err := f.b.HealNode(); !errors.Is(err, ErrNotHealable) {
			t.Fatalf("node faults with a Strict parent cgroup binding: %v", err)
		}
	})
}

// A move from a Strict pending entry (it denies more) to a real Strict slot
// walks while the pending entry stays installed: the real-slot entry is
// written only after the check passed, and a refused move writes nothing.
func TestPendingToRealSlotChecksBeforeWriting(t *testing.T) {
	c70 := ContainerIdentity{Runtime: "containerd", ID: "c70", CgroupID: 70, CgroupPath: "/workloads.slice/c70"}
	pendingValue := bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingSubtree | bindingRuntimeHelpers}
	for _, tt := range []struct {
		name    string
		adopted bool
		ring    bool
	}{
		{"active, ring held", false, true},
		{"active, no ring", false, false},
		{"adopted, ring held", true, true},
		{"adopted, no ring", true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newPublishFixtureWith(t, func(f *publishFixture) {
				f.state.data[uint32(1)] = slotState(0, 4)
				f.strictAt[Storage(1, 0)] = true
				if tt.adopted {
					f.members.data[c70.CgroupID] = pendingValue
				}
				f.armed = &fakeMap{typ: ebpf.TaskStorage}
			})
			if !tt.adopted {
				f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return false, nil }
				if err := f.b.Bind(Binding{Container: c70, Slot: PendingSlot, Strict: true, Subtree: true, RuntimeHelpers: true}); err != nil {
					t.Fatal(err)
				}
				// Unconfirmed, as after a purge or a failed check.
				f.members.data[c70.CgroupID] = pendingValue
				f.b.setRingChecked(c70.CgroupID, false)
				f.b.ringUnconfirmed[c70.CgroupID] = true
			}
			var during []bindingValue
			f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) {
				during = append(during, f.members.data[c70.CgroupID].(bindingValue))
				return tt.ring, nil
			}
			before := puts(*f.members.log)
			err := f.b.Bind(Binding{Container: c70, Slot: 1})
			if len(during) != 1 || during[0] != pendingValue {
				t.Fatalf("the pending entry stays during the walk: %+v", during)
			}
			v := f.members.data[c70.CgroupID].(bindingValue)
			if tt.ring {
				if !errors.Is(err, ErrIoUringHeld) || v != pendingValue || puts(*f.members.log) != before {
					t.Fatalf("refused, nothing written: %v, %+v, puts %d", err, v, puts(*f.members.log)-before)
				}
				if !f.b.CgroupRingUnconfirmed(c70.CgroupID) {
					t.Fatal("the pending binding stays unconfirmed")
				}
				return
			}
			if err != nil || v != (bindingValue{Slot: 1, Flags: bindingStrict | bindingRingChecked}) || puts(*f.members.log)-before != 1 {
				t.Fatalf("moved after the check, one write: %v, %+v, puts %d", err, v, puts(*f.members.log)-before)
			}
			if f.b.CgroupRingUnconfirmed(c70.CgroupID) {
				t.Fatal("confirmed")
			}
		})
	}
}

// A refused startup move retried while its write fails (round 15): the
// deferred move never leaves a binding the heal cannot clear. Once the ring
// is closed, a heal of the slot moves the cgroup and the slot is healthy.
func TestRefusedMoveRetryWithFailedWriteClears(t *testing.T) {
	ring := true
	f, c9 := refusedMoveFixture(t, &ring)
	f.b.members = &failNthPut{fakeMap: f.members, n: 2}
	if err := f.b.Heal(1); err != nil {
		t.Fatalf("heal with the ring held: %v", err)
	}
	if err := f.b.Heal(1); err != nil {
		t.Fatalf("heal again: %v", err)
	}
	ring = false
	if err := f.b.Heal(1); err != nil {
		t.Fatalf("heal after the ring closed: %v", err)
	}
	if err := f.b.Heal(1); err != nil {
		t.Fatal(err)
	}
	if n := f.b.RingUnconfirmed(1); n != 0 || len(f.b.moves) != 0 {
		t.Fatalf("slot 1 healthy: %d, moves %+v", n, f.b.moves)
	}
	if v := f.members.data[c9.CgroupID].(bindingValue); v.Slot != 1 {
		t.Fatalf("moved to slot 1: %+v", v)
	}
}

// keepFailed keeps the new binding's entry: a deferred move of the cgroup is
// moot and goes.
func TestKeepFailedClearsDeferredMove(t *testing.T) {
	ring := true
	f, c9 := refusedMoveFixture(t, &ring)
	w := f.b.moves[c9.CgroupID]
	f.b.keepFailed(w, false)
	if len(f.b.moves) != 0 {
		t.Fatalf("moves %+v", f.b.moves)
	}
}

// The same check-before-write for a SkipArming c (a parent cgroup binding taking over
// a Strict pending mark): a check-only preflight (credentials recorded, rings
// scanned, no task armed) runs with the pending entry still installed; a held
// ring refuses the move and nothing is written.
func TestPendingToRealSlotSkipArmingChecksBeforeWriting(t *testing.T) {
	c70 := ContainerIdentity{Runtime: "containerd", ID: "c70", CgroupID: 70, CgroupPath: "/workloads.slice/c70"}
	pendingValue := bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingSubtree | bindingRuntimeHelpers}
	want := Binding{Container: c70, Slot: 1, Subtree: true, SkipArming: true}
	for _, tt := range []struct {
		name    string
		adopted bool
		ring    bool
	}{
		{"active, ring held", false, true},
		{"active, no ring", false, false},
		{"adopted, ring held", true, true},
		{"adopted, no ring", true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newPublishFixtureWith(t, func(f *publishFixture) {
				f.state.data[uint32(1)] = slotState(0, 4)
				f.strictAt[Storage(1, 0)] = true
				if tt.adopted {
					f.members.data[c70.CgroupID] = pendingValue
				}
				f.armed = &fakeMap{typ: ebpf.TaskStorage}
			})
			arms := 0
			f.b.armExisting = func(Map, string) error { arms++; return nil }
			if !tt.adopted {
				f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return false, nil }
				if err := f.b.Bind(Binding{Container: c70, Slot: PendingSlot, Strict: true, Subtree: true, RuntimeHelpers: true, SkipArming: true}); err != nil {
					t.Fatal(err)
				}
				f.members.data[c70.CgroupID] = pendingValue // unconfirmed
				f.b.setRingChecked(c70.CgroupID, false)
				f.b.ringUnconfirmed[c70.CgroupID] = true
			}
			var during []bindingValue
			f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) {
				during = append(during, f.members.data[c70.CgroupID].(bindingValue))
				return tt.ring, nil
			}
			before := puts(*f.members.log)
			err := f.b.Bind(want)
			if len(during) != 1 || during[0] != pendingValue || arms != 0 {
				t.Fatalf("the pending entry stays during the check, nothing armed: %+v, arms %d", during, arms)
			}
			v := f.members.data[c70.CgroupID].(bindingValue)
			if tt.ring {
				if !errors.Is(err, ErrIoUringHeld) || v != pendingValue || puts(*f.members.log) != before || !f.b.CgroupRingUnconfirmed(c70.CgroupID) {
					t.Fatalf("refused, nothing written: %v, %+v, puts %d", err, v, puts(*f.members.log)-before)
				}
				return
			}
			if err != nil || v != (bindingValue{Slot: 1, Flags: bindingStrict | bindingSubtree | bindingRingChecked}) ||
				puts(*f.members.log)-before != 1 || f.b.CgroupRingUnconfirmed(c70.CgroupID) || f.b.active[c70.CgroupID] != want {
				t.Fatalf("moved after the check: %v, %+v, puts %d", err, v, puts(*f.members.log)-before)
			}
		})
	}
}

// A startup move of a SkipArming binding (a parent cgroup binding) off an
// adopted Strict pending entry that a held ring refuses keeps the pending
// entry as a binding that does not arm either: the heal then takes the
// check-only path and arms nothing (runtime helpers stay exempt), and moves
// the cgroup once the ring is closed.
func TestRefusedStartMoveKeepsSkipArming(t *testing.T) {
	c9 := ContainerIdentity{Runtime: "parent", ID: "uid-9", CgroupID: 77, CgroupPath: "/workloads.slice/parent-uid-9"}
	wanted := Binding{Container: c9, Slot: 1, Subtree: true, RuntimeHelpers: true, SkipArming: true}
	ring := true
	arms := 0
	f := newPublishFixtureWith(t, func(f *publishFixture) {
		f.members.data[c9.CgroupID] = bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingSubtree | bindingRuntimeHelpers}
		f.b.config.InitialPublications = []Publication{f.publication(1, 10, true)}
		f.b.desired[selector(c9)] = wanted
		f.b.armExisting = func(Map, string) error { arms++; return nil }
		f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return ring, nil }
		f.armed = &fakeMap{typ: ebpf.TaskStorage}
		f.witness = fakeWitness{0: 0}
	})
	kept := f.b.active[c9.CgroupID]
	if kept.Slot != PendingSlot || !kept.SkipArming || f.b.moves[c9.CgroupID] != wanted {
		t.Fatalf("kept %+v, moves %+v", kept, f.b.moves)
	}
	if err := f.b.HealNode(); err != nil {
		t.Fatalf("heal with the ring held: %v", err)
	}
	ring = false
	if err := f.b.HealNode(); err != nil {
		t.Fatalf("heal: %v", err)
	}
	if arms != 0 {
		t.Fatalf("nothing is armed: %d", arms)
	}
	if v := f.members.data[c9.CgroupID].(bindingValue); v.Slot != 1 || f.b.active[c9.CgroupID] != wanted || len(f.b.moves) != 0 || f.b.RingUnconfirmed(1) != 0 {
		t.Fatalf("moved: %+v, active %+v, moves %+v", v, f.b.active[c9.CgroupID], f.b.moves)
	}
}

// fullRecordFor models a full credential record (or a binding over its
// quota): the walk fails for every task, and only a walk with Strict pending
// semantics reports it (pendingRecordFault); a real slot's failure is a
// fault the program counts, not an error.
func fullRecordFor(flags, slot uint32) error {
	if pendingRecordFault(credFull, flags, slot) {
		return fmt.Errorf("%w: 1 tasks (record full or over quota)", ErrCredUnrecorded)
	}
	return nil
}

// A move off a Strict pending entry to a Strict real slot, arming or not,
// whose walk cannot record every credential is refused with the pending
// entry kept: the preflight walks with the pending entry's semantics, so the
// failure is an error, not a fault of the destination slot. At start the
// pending entry is kept too (never c installed), with the move recorded.
func TestPendingToRealSlotRecordFailureKeepsPending(t *testing.T) {
	c70 := ContainerIdentity{Runtime: "containerd", ID: "c70", CgroupID: 70, CgroupPath: "/workloads.slice/c70"}
	pendingValue := bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingSubtree | bindingRuntimeHelpers}
	record := func(_ uint64, _ string, flags, slot uint32) (bool, error) { return false, fullRecordFor(flags, slot) }
	for _, skip := range []bool{false, true} {
		want := Binding{Container: c70, Slot: 1, Subtree: true, SkipArming: skip}
		t.Run(fmt.Sprintf("live SkipArming %v", skip), func(t *testing.T) {
			f := newPublishFixtureWith(t, func(f *publishFixture) {
				f.state.data[uint32(1)] = slotState(0, 4)
				f.strictAt[Storage(1, 0)] = true
				f.members.data[c70.CgroupID] = pendingValue
				f.armed = &fakeMap{typ: ebpf.TaskStorage}
			})
			f.b.recordCreds = record
			before := puts(*f.members.log)
			err := f.b.Bind(want)
			if !errors.Is(err, ErrCredUnrecorded) || f.members.data[c70.CgroupID] != pendingValue || puts(*f.members.log) != before {
				t.Fatalf("refused, the pending entry kept: %v, %+v", err, f.members.data[c70.CgroupID])
			}
			if !f.b.CgroupRingUnconfirmed(c70.CgroupID) {
				t.Fatal("unconfirmed")
			}
		})
		t.Run(fmt.Sprintf("start SkipArming %v", skip), func(t *testing.T) {
			f := newPublishFixtureWith(t, func(f *publishFixture) {
				f.state.data[uint32(1)] = slotState(0, 4)
				f.strictAt[Storage(1, 0)] = true
				f.members.data[c70.CgroupID] = pendingValue
				f.b.desired[selector(c70)] = want
				f.b.recordCreds = record
				f.armed = &fakeMap{typ: ebpf.TaskStorage}
			})
			if v := f.members.data[c70.CgroupID].(bindingValue); v != pendingValue {
				t.Fatalf("start keeps the pending entry: %+v", v)
			}
			c := f.b.active[c70.CgroupID]
			if c.Slot != PendingSlot || !c.Strict || c.SkipArming != skip || f.b.moves[c70.CgroupID] != want || f.b.RingUnconfirmed(1) != 1 {
				t.Fatalf("kept %+v, moves %+v, slot 1 unconfirmed %d", c, f.b.moves, f.b.RingUnconfirmed(1))
			}
		})
	}
}
