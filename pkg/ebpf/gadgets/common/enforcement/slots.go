// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package enforcement

import (
	"errors"
	"fmt"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// Long-lived instance: a slot's policy is published in place (../slots.h).
// Each slot has two storage buffers; the section's policy maps are keyed by
// the storage index. Publish writes the inactive buffer, flips the slot state
// in one map write and deletes the old buffer after a quarantine. A failed
// publish leaves the active buffer, so the slot keeps its last-good policy.

const (
	// MaxSlots matches SANDBOX_SLOTS in ../slots.h.
	MaxSlots = 64
	// SlotStateMap is the slot state array of ../slots.h, after
	// Config.MapPrefix.
	SlotStateMap = "slot_state"
	// DefaultQuarantine is how long a replaced or freed buffer stays. The
	// hooks are short and read the slot state once per call; this is a time
	// bound, checked by the kernel race test, not an RCU proof.
	DefaultQuarantine = 2 * time.Second
)

// ErrSlotBusy: the slot, or its inactive buffer, is still in quarantine.
var ErrSlotBusy = errors.New("policy slot in quarantine")

// ErrNotHealable: a heal cannot arm every task it would confirm (no arming
// map, or a binding that never arms). The faults stay counted.
var ErrNotHealable = errors.New("faults cannot heal in place")

// ErrUncheckedWriteOwed: a heal could not write a binding's unchecked entry,
// so the pinned entry may still carry a check (bindingRingChecked) that no
// longer holds. The heal fails (no rebase) and the next one retries. A new
// instance never trusts that check (only a Strict pending entry can owe one,
// and bind never trusts an adopted Strict pending entry's check), so a
// replacement is safe.
var ErrUncheckedWriteOwed = errors.New("an unchecked binding entry is still owed")

// SlotState matches struct slot_state in ../slots.h: generation << 1 |
// active buffer, one 8-byte value that a hook reads with one load.
type SlotState struct {
	State uint64
}

func slotState(active uint32, generation uint64) SlotState {
	return SlotState{State: generation<<1 | uint64(active&1)}
}

// Active and Generation decode a slot state.
func (s SlotState) Active() uint32     { return uint32(s.State & 1) }
func (s SlotState) Generation() uint64 { return s.State >> 1 }

// Storage is the storage index of a slot's buffer (../slots.h).
func Storage(slot, buffer uint32) uint32 { return slot*2 + buffer }

// Publication is one compiled policy of one slot.
type Publication struct {
	Slot uint32
	// Generation identifies the publication's policy (nonzero; under 2^63).
	// Verdicts carry it. The slots of one instance start share one.
	Generation uint64
	// Strict: the policy enforces. A binding of the slot gets
	// BINDING_STRICT, so the program fails closed on a fault.
	Strict bool
	// Write writes the entries keyed by storage, the slot header last. maps
	// holds Config.PublishMaps.
	Write func(maps map[string]Map, storage uint32) error
	// Delete removes the entries that Write wrote for storage. It runs on a
	// failed publish and after the quarantine of a replaced buffer.
	Delete func(maps map[string]Map, storage uint32) error
}

type slotRecord struct {
	active     uint32
	generation uint64
	strict     bool
	delete     func(map[string]Map, uint32) error
	// faultBase is the slot's fault count at its first publish (or last
	// heal): SlotFaults reports the faults after it. faultUnknown: the
	// count could not be read at the first publish, so SlotFaults is
	// unknown (an error, never zero) until a heal reads it.
	faultBase    uint64
	faultUnknown bool
	// freedUntil: the slot was freed; it is reusable after this time.
	freedUntil time.Time
	published  bool
}

type retirement struct {
	storage uint32
	delete  func(map[string]Map, uint32) error
	after   time.Time
}

// setPublishMaps checks the slot state layout (called by Start).
func (b *Bindings) setPublishMaps(state Map, publish map[string]Map) error {
	if state == nil || state.Type() != ebpf.Array || state.KeySize() != 4 || state.ValueSize() != 8 ||
		state.MaxEntries() != MaxSlots || state.Flags()&unix.BPF_F_RDONLY_PROG == 0 {
		return fmt.Errorf("invalid slot state map layout")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.slotState, b.publish = state, publish
	return nil
}

// strict is the class of a slot: the published policy's, else the
// configured one (a frozen instance). Called with mu held.
func (b *Bindings) strict(slot uint32) bool {
	if r := b.slots[slot]; r != nil && r.published {
		return r.strict
	}
	return b.config.StrictSlot != nil && b.config.StrictSlot(slot)
}

// Publish writes p into the slot's inactive buffer and flips the slot to it.
// An error before the flip keeps the last-good policy. An error of the
// Strict-to-Audit binding rewrite after the flip leaves the new policy active;
// collect retries the rewrite.
func (b *Bindings) Publish(p Publication) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.ready || b.stopped || b.slotState == nil {
		return fmt.Errorf("binding controller is not publishing")
	}
	return b.publishSlot(p)
}

// publishSlot is Publish with mu held (also used at start).
func (b *Bindings) publishSlot(p Publication) error {
	if p.Slot >= b.config.Slots || p.Generation == 0 || p.Generation>>63 != 0 || p.Write == nil || p.Delete == nil {
		return fmt.Errorf("invalid publication for slot %d", p.Slot)
	}
	b.collect()
	r := b.slots[p.Slot]
	if r != nil && !r.published && b.now().Before(r.freedUntil) {
		return ErrSlotBusy
	}
	buffer := uint32(0)
	if r != nil && r.published {
		buffer = 1 - r.active
	}
	storage := Storage(p.Slot, buffer)
	for _, old := range b.retiring {
		if old.storage == storage {
			return ErrSlotBusy // the inactive buffer is not deleted yet
		}
	}
	if err := p.Write(b.publish, storage); err != nil {
		return errors.Join(fmt.Errorf("publishing slot %d: %w", p.Slot, err), b.discard(p, storage))
	}
	first := r == nil || !r.published
	if !first && r.strict != p.Strict && p.Strict {
		// Audit to Strict: the bindings claim Strict before the flip, so
		// during this window the old Audit policy fails closed on a fault.
		if err := b.rewriteClass(p.Slot, true); err != nil {
			return errors.Join(err, b.restoreClass(p.Slot, r.strict), b.discard(p, storage))
		}
	}
	if err := b.slotState.Put(p.Slot, slotState(buffer, p.Generation)); err != nil {
		err = fmt.Errorf("flipping slot %d: %w", p.Slot, err)
		if !first && r.strict != p.Strict {
			err = errors.Join(err, b.restoreClass(p.Slot, r.strict))
		}
		return errors.Join(err, b.discard(p, storage))
	}
	next := &slotRecord{active: buffer, generation: p.Generation, strict: p.Strict, delete: p.Delete, published: true}
	if first {
		// A new or reused slot starts with no fault.
		next.faultBase, next.faultUnknown = b.faultCount(p.Slot)
	} else {
		next.faultBase, next.faultUnknown = r.faultBase, r.faultUnknown
		b.retiring = append(b.retiring, retirement{storage: Storage(p.Slot, r.active), delete: r.delete, after: b.now().Add(b.config.Quarantine)})
	}
	b.slots[p.Slot] = next
	if !first && r.strict && !p.Strict {
		// Strict to Audit: after the flip, so a binding never claims
		// Audit for a Strict policy. A failure is retried by collect, so
		// an Audit policy does not keep blocking on faults.
		if err := b.rewriteClass(p.Slot, false); err != nil {
			b.classRetry[p.Slot] = true
			return err
		}
	}
	return nil
}

// restoreClass rewrites the slot's bindings back to the active policy's class
// after a failed publish; a failure is retried by collect.
func (b *Bindings) restoreClass(slot uint32, strict bool) error {
	err := b.rewriteClass(slot, strict)
	if err != nil {
		b.classRetry[slot] = true
	}
	return err
}

// discard deletes a buffer that a failed publish wrote. When the delete fails
// too, the buffer stays busy (retired now): collect retries the delete, and no
// publication writes over leftover entries.
func (b *Bindings) discard(p Publication, storage uint32) error {
	err := p.Delete(b.publish, storage)
	if err != nil {
		b.retiring = append(b.retiring, retirement{storage: storage, delete: p.Delete, after: b.now()})
	}
	return err
}

// rewriteClass writes the bindings of slot with the class strict, the
// adopted ones too (a bind has not taken them over yet, but they enforce the
// slot's policy). Called with mu held, around a flip that changes the class.
// A PendingSlot binding is never rewritten: its class is its own.
func (b *Bindings) rewriteClass(slot uint32, strict bool) error {
	if slot == PendingSlot {
		return nil
	}
	r := b.slots[slot]
	saved := r.strict
	r.strict = strict
	defer func() { r.strict = saved }()
	var errs []error
	for id, c := range b.active {
		if c.Slot == slot {
			// A binding made Strict here was not checked for io_uring
			// rings: no bindingRingChecked (an adopter checks it). One made
			// Audit loses the check: an Audit binding over its quota
			// prepares credentials the record lacks.
			if err := b.members.Put(id, b.kernelValue(c, strict && b.ringChecked[id])); err != nil {
				errs = append(errs, fmt.Errorf("rewriting binding class: %w", err))
				continue
			}
			delete(b.uncheckPending, id) // the entry is written as the state holds it
			// Made Strict without a walk: unconfirmed until a bind walks
			// it (an Audit binding may hold rings it opened after its own
			// walk, under credentials the record lacks).
			b.markUnchecked(id, c, strict, b.ringChecked[id])
			if strict {
				// No longer an Audit binding with rings (IoUringHeld):
				// unconfirmed until a walk, which refuses or confirms it.
				delete(b.ioUringAudit, id)
			}
			if !strict {
				delete(b.ringChecked, id)
				delete(b.ringUnconfirmed, id)
			}
		}
	}
	for cgroup, v := range b.adopted {
		if v.Slot != slot {
			continue
		}
		v.Flags &^= bindingRingChecked
		if strict {
			v.Flags |= bindingStrict
		} else {
			v.Flags &^= bindingStrict
		}
		if err := b.members.Put(cgroup, v); err != nil {
			errs = append(errs, fmt.Errorf("rewriting an adopted binding class: %w", err))
			continue
		}
		b.adopted[cgroup] = v
		// Written without bindingRingChecked: a Strict entry is
		// unconfirmed until a walk checks it (adopt's rule); an Audit one
		// claims no protection.
		if strict && b.walksCreds() {
			b.ringUnconfirmed[cgroup] = true
		} else {
			delete(b.ringUnconfirmed, cgroup)
		}
	}
	return errors.Join(errs...)
}

// Free retires a slot that no binding uses: its state is cleared, its buffer
// is deleted after the quarantine, and it is not reused before then.
func (b *Bindings) Free(slot uint32) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.slotState == nil || !b.ready || b.stopped {
		return fmt.Errorf("binding controller is not publishing")
	}
	r := b.slots[slot]
	if r == nil || !r.published {
		return nil
	}
	for _, c := range b.active {
		if c.Slot == slot {
			return fmt.Errorf("slot %d is still bound", slot)
		}
	}
	for _, v := range b.adopted {
		if v.Slot == slot {
			return fmt.Errorf("slot %d still has adopted bindings", slot)
		}
	}
	for _, w := range b.moves {
		if w.Slot == slot {
			// The owner records that cgroup on this slot: as a bound slot,
			// it is not freed (a reuse for another policy would receive
			// the heal's move). The record goes with a bind or unbind of
			// the cgroup, so the slot is never stranded.
			return fmt.Errorf("slot %d is still the target of a refused move", slot)
		}
	}
	if err := b.slotState.Put(slot, SlotState{}); err != nil {
		return fmt.Errorf("clearing slot %d: %w", slot, err)
	}
	until := b.now().Add(b.config.Quarantine)
	b.retiring = append(b.retiring, retirement{storage: Storage(slot, r.active), delete: r.delete, after: until})
	b.slots[slot] = &slotRecord{freedUntil: until}
	return nil
}

// Available reports whether a slot can take a new publication now: never
// published, or freed and out of quarantine.
func (b *Bindings) Available(slot uint32) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	r := b.slots[slot]
	return slot < b.config.Slots && (r == nil || (!r.published && !b.now().Before(r.freedUntil)))
}

// Collect deletes the buffers whose quarantine ended. Call it from the
// owner's reconcile; Publish calls it too.
func (b *Bindings) Collect() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.collect()
}

// collect is Collect with mu held. A failed delete is retried next time.
func (b *Bindings) collect() error {
	var kept []retirement
	var errs []error
	now := b.now()
	for _, r := range b.retiring {
		if now.Before(r.after) {
			kept = append(kept, r)
			continue
		}
		if err := r.delete(b.publish, r.storage); err != nil {
			kept = append(kept, r)
			errs = append(errs, fmt.Errorf("deleting storage %d: %w", r.storage, err))
		}
	}
	b.retiring = kept
	for slot := range b.classRetry {
		r := b.slots[slot]
		if r == nil || !r.published {
			delete(b.classRetry, slot)
			continue
		}
		if err := b.rewriteClass(slot, r.strict); err != nil {
			errs = append(errs, err)
			continue
		}
		delete(b.classRetry, slot)
	}
	return errors.Join(errs...)
}

// SlotGeneration returns the generation of the slot's active publication, or
// 0.
func (b *Bindings) SlotGeneration(slot uint32) uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	if r := b.slots[slot]; r != nil && r.published {
		return r.generation
	}
	return 0
}

// Heal arms the running tasks of every bound cgroup of the slot again, then
// counts the slot's faults from the count read before (a fault during the
// heal still counts). It is the long-lived instance's answer to lost marks:
// no reload.
func (b *Bindings) Heal(slot uint32) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	r := b.slots[slot]
	if r == nil || !r.published || b.faults == nil {
		return fmt.Errorf("slot %d has no publication to heal", slot)
	}
	var count uint64
	if err := b.faults.Lookup(slot, &count); err != nil {
		return fmt.Errorf("reading tracking faults: %w", err)
	}
	if b.armed == nil {
		return fmt.Errorf("%w: no arming map (slot %d)", ErrNotHealable, slot)
	}
	// An adopted binding has no container to arm: its faults stay counted
	// until a bind takes it over or it is dropped. Not ErrNotHealable: a new
	// instance would adopt it again.
	for _, v := range b.adopted {
		if v.Slot == slot {
			return fmt.Errorf("slot %d has adopted bindings that no bind took over", slot)
		}
	}
	skipped := false
	var errs []error
	for _, c := range b.active {
		if c.Slot != slot {
			continue
		}
		if !armable(c) {
			skipped = true
			if b.ringUnconfirmed[c.Container.CgroupID] && b.classOf(c) && b.walksCreds() && !b.uncheckPending[c.Container.CgroupID] {
				// Not armed, but checked (checkOnly): confirmed once its
				// ring is closed. A failure keeps it unconfirmed; the heal
				// still reports it as not healable.
				_ = b.checkOnly(c)
			}
			if b.uncheckPending[c.Container.CgroupID] {
				// Not armed, but its owed unchecked entry is written. A
				// safeguard: no bind leaves a binding that does not arm
				// with a write owed (the fast path in bind writes it).
				if err := b.putUnchecked(c.Container.CgroupID, c); err != nil {
					errs = append(errs, err)
				}
			}
			continue
		}
		// Every binding is armed again, even after one fails: a failure
		// (a pending binding whose credentials stay unrecorded) must not
		// leave the others unarmed. The faults then stay counted.
		if err := b.healArm(c); err != nil && !errors.Is(err, ErrContainerGone) {
			errs = append(errs, err)
		}
	}
	errs = append(errs, b.retryMoves(func(w Binding) bool { return w.Slot == slot })...)
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	if skipped && (count != r.faultBase || r.faultUnknown) {
		// A binding that never arms covers tasks this heal did not mark:
		// the faults stay counted. Without a fault to heal (the slot is
		// unhealthy only because a binding is unconfirmed) a binding that
		// does not arm needs no reload: its check-only walk above checks
		// it, and it stays unconfirmed until that passes.
		return fmt.Errorf("%w: slot %d has bindings that do not arm", ErrNotHealable, slot)
	}
	r.faultBase, r.faultUnknown = count, false
	return nil
}

// HealNode arms the running tasks of every bound cgroup again, then counts
// node faults from the count read before. A node fault (a lost child mark that
// may start in any cgroup) affects every Strict slot; this is the long-lived
// instance's answer to it: no reload.
func (b *Bindings) HealNode() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.witness == nil {
		return fmt.Errorf("no witness map configured")
	}
	var count uint64
	if err := b.witness.Lookup(uint32(0), &count); err != nil {
		return fmt.Errorf("reading node faults: %w", err)
	}
	if b.armed == nil {
		return fmt.Errorf("%w: no arming map", ErrNotHealable)
	}
	for _, v := range b.adopted {
		// An adopted PendingSlot entry has no slot to take the class from:
		// its own flag is its class.
		if v.Slot == PendingSlot && v.Flags&bindingStrict != 0 {
			return fmt.Errorf("Strict pending adopted bindings that no bind took over")
		}
		if v.Slot != PendingSlot && b.strict(v.Slot) {
			return fmt.Errorf("slot %d has Strict adopted bindings that no bind took over", v.Slot)
		}
	}
	skipped := false
	var errs []error
	for _, c := range b.active {
		if !armable(c) {
			// Node faults concern Strict slots only.
			skipped = skipped || b.classOf(c)
			if b.ringUnconfirmed[c.Container.CgroupID] && b.classOf(c) && b.walksCreds() && !b.uncheckPending[c.Container.CgroupID] {
				_ = b.checkOnly(c) // as in Heal
			}
			if b.uncheckPending[c.Container.CgroupID] {
				// Not armed, but its owed unchecked entry is written. A
				// safeguard: no bind leaves a binding that does not arm
				// with a write owed (the fast path in bind writes it).
				if err := b.putUnchecked(c.Container.CgroupID, c); err != nil {
					errs = append(errs, err)
				}
			}
			continue
		}
		// As Heal: arm every binding, then report the failures.
		if err := b.healArm(c); err != nil && !errors.Is(err, ErrContainerGone) {
			errs = append(errs, err)
		}
	}
	errs = append(errs, b.retryMoves(func(Binding) bool { return true })...)
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	if skipped && count != b.nodeFaultBase {
		// As in Heal: only node faults need the tasks re-armed.
		return fmt.Errorf("%w: Strict bindings that do not arm", ErrNotHealable)
	}
	b.nodeFaultBase = count
	return nil
}

// retryMoves binds again the refused moves (moves) that match, after the
// heal walked their pending bindings: a pending binding the walk confirmed
// moves without a new ring check; one that still holds a ring is refused
// again (ErrIoUringHeld, not a heal failure: the slot stays unconfirmed).
// A success clears the move (bind). Called with mu held.
func (b *Bindings) retryMoves(match func(Binding) bool) []error {
	var errs []error
	for _, w := range b.moves {
		if !match(w) {
			continue
		}
		if err := b.bind(w); err != nil && !errors.Is(err, ErrIoUringHeld) && !errors.Is(err, ErrContainerGone) {
			errs = append(errs, err)
		}
	}
	return errs
}

// healArm arms a binding again in a heal. A Strict binding that is
// unconfirmed is checked for io_uring rings too (for an unchanged plan the
// owner heals the slot; it does not bind again): it is confirmed when the
// walk finds no ring, and stays unconfirmed while its tasks hold rings (the
// slot health reports it; the heal goes on). Called with mu held.
func (b *Bindings) healArm(c Binding) error {
	id := c.Container.CgroupID
	// An entry that still carries a stale bindingRingChecked (an earlier
	// write of the unchecked value failed) is written again first; the heal
	// fails until that write succeeds, whatever the walk finds.
	var perr error
	if b.uncheckPending[id] {
		perr = b.putUnchecked(id, c)
	}
	check := b.ringUnconfirmed[id] && b.classOf(c) && b.checkable(c)
	err := b.arm(c, check)
	switch {
	case check && err == nil:
		delete(b.ringUnconfirmed, id)
		b.setRingChecked(id, true)
		// Not retried: an adopter checks again.
		if b.members.Put(id, b.kernelValue(c, true)) == nil {
			delete(b.uncheckPending, id)
			perr = nil
		}
	case errors.Is(err, ErrIoUringHeld):
		err = nil
	case errors.Is(err, ErrCredUnrecorded):
		// Tasks whose credentials the record lacks: unconfirmed, and the
		// entry loses bindingRingChecked, until a heal walk records them
		// all (check above). The heal fails.
		b.ringUnconfirmed[id] = true
		if b.ringChecked[id] {
			b.setRingChecked(id, false)
			b.uncheckPending[id] = true
			perr = b.putUnchecked(id, c)
		}
	}
	if perr != nil && (err == nil || errors.Is(err, ErrContainerGone)) {
		// Never hidden behind a success or a gone container: the entry
		// may still claim a check.
		return perr
	}
	return errors.Join(err, perr)
}

// putUnchecked writes the entry of an active binding without
// bindingRingChecked. On a failure it stays pending (uncheckPending): every
// heal of the binding writes it again and fails until it succeeds, so a
// replacement instance never adopts a check that no longer holds. Called
// with mu held.
func (b *Bindings) putUnchecked(id uint64, c Binding) error {
	if err := b.members.Put(id, b.kernelValue(c, false)); err != nil {
		return fmt.Errorf("%w: clearing the io_uring check of a binding: %w", ErrUncheckedWriteOwed, err)
	}
	delete(b.uncheckPending, id)
	return nil
}

// armable reports whether a heal can arm the tasks a binding covers: a
// SkipArming binding never arms.
func armable(c Binding) bool { return !c.SkipArming }

// Strict reports the class of a slot: its publication's, else the
// configured one.
func (b *Bindings) Strict(slot uint32) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.strict(slot)
}

// faultCount reads the slot's fault counter; unknown is true when the
// counter cannot be read (0 with no fault map). Called with mu held.
func (b *Bindings) faultCount(slot uint32) (count uint64, unknown bool) {
	if b.faults != nil && b.faults.Lookup(slot, &count) != nil {
		return 0, true
	}
	return count, false
}

// adopt reads the pinned state that a previous instance of the section left
// (or that a running one holds, for a second instance): the published slots,
// with their class, and the kernel bindings. A buffer that is not active but
// holds entries (Occupied) is purged after a quarantine, like a replaced
// buffer: a crash can leave a publication half written there, and a hook of
// the previous instance can still read a buffer it just replaced. Adopted
// bindings get the class of their slot (a crash in the middle of a class
// rewrite can leave it stale). Faults count from zero for an adopted slot: a
// fault before the restart counts until a heal (see ResetFaults). Called with
// mu held, before any publication.
func (b *Bindings) adopt() error {
	state, ok := b.slotState.(interface {
		Lookup(key, valueOut interface{}) error
	})
	if !ok {
		return fmt.Errorf("slot state map cannot be read")
	}
	occupied, err := b.config.Occupied(b.publish)
	if err != nil {
		return fmt.Errorf("scanning the pinned policy: %w", err)
	}
	until := b.now().Add(b.config.Quarantine)
	retire := func(storage uint32) {
		if occupied[storage] {
			b.retiring = append(b.retiring, retirement{storage: storage, delete: b.config.Purge, after: until})
		}
	}
	for slot := uint32(0); slot < b.config.Slots; slot++ {
		var s SlotState
		if err := state.Lookup(slot, &s); err != nil {
			return fmt.Errorf("reading slot %d state: %w", slot, err)
		}
		if s.Generation() == 0 {
			if occupied[Storage(slot, 0)] || occupied[Storage(slot, 1)] {
				retire(Storage(slot, 0))
				retire(Storage(slot, 1))
				b.slots[slot] = &slotRecord{freedUntil: until}
			}
			continue
		}
		strict, err := b.config.ClassOf(b.publish, Storage(slot, s.Active()))
		if err != nil {
			return fmt.Errorf("reading the class of slot %d: %w", slot, err)
		}
		b.slots[slot] = &slotRecord{active: s.Active(), generation: s.Generation(), strict: strict, delete: b.config.Purge, published: true}
		retire(Storage(slot, 1-s.Active()))
	}
	adopted, err := b.listBindings(b.members)
	if err != nil {
		return fmt.Errorf("reading the pinned bindings: %w", err)
	}
	var errs []error
	for cgroup, v := range adopted {
		if v.Slot == PendingSlot {
			continue // its class is its own flag; no slot to reconcile with
		}
		r := b.slots[v.Slot]
		if r == nil || !r.published || (v.Flags&bindingStrict != 0) == r.strict {
			continue
		}
		v.Flags &^= bindingRingChecked // its class changes: checked again
		if r.strict {
			v.Flags |= bindingStrict
		} else {
			v.Flags &^= bindingStrict
		}
		if err := b.members.Put(cgroup, v); err != nil {
			errs = append(errs, fmt.Errorf("reconciling an adopted binding class: %w", err))
			continue
		}
		adopted[cgroup] = v
	}
	if b.walksCreds() {
		// A Strict entry that has not passed the io_uring check (no
		// bindingRingChecked: an interrupted Audit to Strict rewrite, a
		// failed check write), or a Strict pending one (its check is never
		// trusted, see bind), is unconfirmed until a walk checks it: the
		// take-over (bind), or recordAdopted after a purge. Not a start
		// failure.
		for cgroup, v := range adopted {
			if v.Flags&bindingStrict != 0 && (v.Flags&bindingRingChecked == 0 || v.Slot == PendingSlot) {
				b.ringUnconfirmed[cgroup] = true
			}
		}
	}
	b.adopted = adopted
	return errors.Join(errs...)
}

// ResetFaults counts the faults from now on: the slots' and the node's. Call
// it after a start that armed the bound tasks again (not after a crash
// restart, whose earlier faults still count until a heal).
func (b *Bindings) ResetFaults() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	var errs []error
	if b.faults != nil {
		for slot, r := range b.slots {
			if !r.published {
				continue
			}
			var count uint64
			if err := b.faults.Lookup(slot, &count); err != nil {
				errs = append(errs, err)
				continue
			}
			r.faultBase, r.faultUnknown = count, false
		}
	}
	if b.witness != nil {
		var count uint64
		if err := b.witness.Lookup(uint32(0), &count); err != nil {
			errs = append(errs, err)
		} else {
			b.nodeFaultBase = count
		}
	}
	return errors.Join(errs...)
}

// listPinnedBindings returns the entries of the binding map.
func listPinnedBindings(m Map) (map[uint64]bindingValue, error) {
	em, ok := m.(*ebpf.Map)
	if !ok {
		return nil, fmt.Errorf("binding map cannot be listed")
	}
	out := map[uint64]bindingValue{}
	var (
		key   uint64
		value bindingValue
	)
	it := em.Iterate()
	for it.Next(&key, &value) {
		out[key] = value
	}
	return out, it.Err()
}

// PublishedSlots returns each published slot with its generation: the
// publications of this instance and the adopted ones.
func (b *Bindings) PublishedSlots() map[uint32]uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := map[uint32]uint64{}
	for slot, r := range b.slots {
		if r.published {
			out[slot] = r.generation
		}
	}
	return out
}

// AdoptedBindings returns the adopted kernel bindings that no Bind took over,
// per slot.
func (b *Bindings) AdoptedBindings() map[uint32]int {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := map[uint32]int{}
	for _, v := range b.adopted {
		out[v.Slot]++
	}
	return out
}

// AdoptedEntries returns the adopted kernel bindings that no Bind took over,
// per cgroup (as Entry, without bindingRingChecked).
func (b *Bindings) AdoptedEntries() map[uint64]Entry {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make(map[uint64]Entry, len(b.adopted))
	for cgroup, v := range b.adopted {
		out[cgroup] = entryOf(v)
	}
	return out
}

// DropAdopted deletes the adopted kernel bindings that no Bind took over,
// except those keep accepts (by cgroup, slot and class). It returns how many remain.
// keep runs with the controller's lock held: it must not call back into the
// controller (Status, Ready, Bind, ...), which would deadlock.
func (b *Bindings) DropAdopted(keep func(cgroup uint64, slot uint32, strict bool) bool) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var errs []error
	for cgroup, v := range b.adopted {
		if keep != nil && keep(cgroup, v.Slot, v.Flags&bindingStrict != 0) {
			continue
		}
		if err := b.members.Delete(cgroup); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, fmt.Errorf("removing adopted binding: %w", err))
			continue
		}
		delete(b.adopted, cgroup)
		if err := b.forgetCreds(cgroup); err != nil {
			errs = append(errs, err)
		}
	}
	return len(b.adopted), errors.Join(errs...)
}
