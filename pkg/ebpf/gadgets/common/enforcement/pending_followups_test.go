// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package enforcement

import (
	"errors"
	"fmt"
	"testing"

	"github.com/cilium/ebpf"
)

// A live bind of a cgroup with a refused start move, to another Strict slot,
// whose preflight cannot record every credential (ErrCredUnrecorded, not a
// held ring) records the newer wish (hadMove): the pending entry stays, the
// newer slot is unconfirmed, and a heal moves the cgroup there once the
// record has room, never to the older wish (copilot-19 review LOW 1, M3).
func TestBindAttemptReplacesRefusedMoveOnUnrecordedCreds(t *testing.T) {
	c9 := ContainerIdentity{Runtime: "containerd", ID: "c9", CgroupID: 77, CgroupPath: "/workloads.slice/parent-uid-9"}
	pendingValue := bindingValue{Slot: PendingSlot, Flags: bindingStrict | bindingSubtree | bindingRuntimeHelpers | bindingRingChecked}
	full := true
	f := newPublishFixtureWith(t, func(f *publishFixture) {
		f.members.data[c9.CgroupID] = pendingValue
		f.b.config.InitialPublications = []Publication{f.publication(1, 10, true), f.publication(2, 20, true)}
		f.b.desired[selector(c9)] = Binding{Container: c9, Slot: 1}
		f.b.recordCreds = func(_ uint64, _ string, flags, slot uint32) (bool, error) {
			if full {
				return false, fullRecordFor(flags, slot)
			}
			return false, nil
		}
		f.armed = &fakeMap{typ: ebpf.TaskStorage}
		f.witness = fakeWitness{0: 2}
	})
	if f.b.moves[c9.CgroupID] != (Binding{Container: c9, Slot: 1}) {
		t.Fatalf("fixture: a refused start move to slot 1: %+v", f.b.moves)
	}
	kept := f.members.data[c9.CgroupID]
	newer := Binding{Container: c9, Slot: 2}
	if err := f.b.Bind(newer); !errors.Is(err, ErrCredUnrecorded) {
		t.Fatalf("Bind: %v", err)
	}
	if f.b.moves[c9.CgroupID] != newer || f.b.RingUnconfirmed(1) != 0 || f.b.RingUnconfirmed(2) != 1 {
		t.Fatalf("moves %+v, unconfirmed slot 1 %d, slot 2 %d", f.b.moves, f.b.RingUnconfirmed(1), f.b.RingUnconfirmed(2))
	}
	if v := f.members.data[c9.CgroupID]; v != kept {
		t.Fatalf("the pending entry stays: %+v, was %+v", v, kept)
	}
	full = false
	if err := f.b.HealNode(); err != nil {
		t.Fatal(err)
	}
	if v := f.members.data[c9.CgroupID].(bindingValue); v.Slot != 2 || len(f.b.moves) != 0 {
		t.Fatalf("the heal moves the cgroup to the newer wish: %+v, moves %+v", v, f.b.moves)
	}
}

// A heal's retry of a refused move whose cgroup is gone removes its entry;
// a failed delete is not a benign disappearance: the heal fails (the error
// does not match ErrContainerGone) and the entry and the move record stay
// until a retry removes them (CodeRabbit #1160 4802841890).
func TestRetriedMoveOfGoneCgroupFailedDeleteFailsHeal(t *testing.T) {
	ring := true
	f, c9 := refusedMoveFixture(t, &ring)
	f.b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) { return false, ErrContainerGone }
	f.members.deleteErr = errors.New("busy")
	err := f.b.HealNode()
	if err == nil || errors.Is(err, ErrContainerGone) {
		t.Fatalf("HealNode: %v, want a failure that is not a gone container", err)
	}
	if _, ok := f.b.moves[c9.CgroupID]; !ok {
		t.Fatalf("the move record stays: %+v", f.b.moves)
	}
	if _, ok := f.members.data[c9.CgroupID]; !ok {
		t.Fatal("the entry stays while its delete fails")
	}
	f.members.deleteErr = nil
	if err := f.b.HealNode(); err != nil {
		t.Fatalf("HealNode after the delete succeeds: %v", err)
	}
	if _, ok := f.members.data[c9.CgroupID]; ok || len(f.b.moves) != 0 {
		t.Fatalf("entry %v, moves %+v", f.members.data, f.b.moves)
	}
}

// A startup bind of a gone container whose entry cannot be removed fails the
// start: only a gone container that leaves nothing behind is skipped
// (TestStartSkipsGoneContainer; CodeRabbit #1160 4802841890).
func TestStartGoneContainerFailedDeleteFailsStart(t *testing.T) {
	b, policy, members, _ := newFixture(t, func(Map) error { return nil })
	b.armExisting = func(Map, string) error { return ErrContainerGone }
	members.deleteErr = errors.New("busy")
	err := b.start(policy, members, &fakeMap{typ: ebpf.TaskStorage}, nil, nil)
	if err == nil || errors.Is(err, ErrContainerGone) {
		t.Fatalf("start: %v, want a failure that is not a gone container", err)
	}
}

// start never installs a real-slot binding through keepUnrecorded: a walk
// that reports ErrCredUnrecorded for one (no Strict pending semantics
// produce it today; the fake does) fails the start, and nothing is written
// for it (copilot-19 review LOW 3).
func TestStartNeverKeepsUnrecordedRealSlot(t *testing.T) {
	c := ContainerIdentity{Runtime: "containerd", ID: "c71", CgroupID: 71, CgroupPath: "/workloads.slice/c71"}
	b, policy, members, _ := newFixture(t, func(Map) error { return nil })
	b.config.StrictSlot = func(uint32) bool { return true }
	b.config.InitialBindings = nil
	clear(b.desired)
	b.desired[selector(c)] = Binding{Container: c, Slot: 1}
	b.armExisting = func(Map, string) error { return nil }
	b.recordCreds = func(uint64, string, uint32, uint32) (bool, error) {
		return false, fmt.Errorf("%w: 1 tasks (record full or over quota)", ErrCredUnrecorded)
	}
	err := b.start(policy, members, &fakeMap{typ: ebpf.TaskStorage}, nil, nil)
	if !errors.Is(err, ErrCredUnrecorded) {
		t.Fatalf("start: %v, want the unrecorded walk to fail it", err)
	}
	if v, ok := members.data[c.CgroupID]; ok {
		t.Fatalf("a real-slot binding was installed: %+v", v)
	}
	if _, ok := b.active[c.CgroupID]; ok {
		t.Fatal("a real-slot binding is active")
	}
}

// A startup bind of a gone container whose entry is already deleted
// (ErrKeyNotExist: an in-place replacement raced the old instance's unbind
// of the same cgroup) is skipped like any gone container: the start does not
// fail, and nothing of it stays active (rev-c fu1 review MEDIUM).
func TestStartGoneContainerAlreadyDeletedIsSkipped(t *testing.T) {
	b, policy, members, _ := newFixture(t, func(Map) error { return nil })
	b.armExisting = func(Map, string) error {
		// The old instance unbinds the same cgroup meanwhile: the entry
		// this bind wrote is gone, and its delete finds no key.
		delete(members.data, identity.CgroupID)
		members.deleteErr = fmt.Errorf("delete: %w", ebpf.ErrKeyNotExist)
		return ErrContainerGone
	}
	if err := b.start(policy, members, &fakeMap{typ: ebpf.TaskStorage}, nil, nil); err != nil {
		t.Fatalf("start: %v, want the already deleted gone container skipped", err)
	}
	if len(b.active) != 0 || len(members.data) != 0 {
		t.Fatalf("active %+v, entries %v", b.active, members.data)
	}
}
