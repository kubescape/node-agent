package igbackend

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/ebpf/gadgets/common/enforcement"
	privruntime "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_privilege/runtime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// gateInstance is a fake instance whose kernel binding map holds whole
// entries, as enforcement.Bindings does: one entry per cgroup, written by a
// bind, removed by an unbind of its identity (or of any identity when the
// entry is adopted: a previous instance on the same state wrote it), and read
// back. The class of a real slot is strictSlots'; a pending entry carries its
// own.
type gateInstance struct {
	*fakePrivilegeInstance
	entries map[uint64]enforcement.Binding
	adopted map[uint64]bool
	readErr error
	// unbindErrBy fails Unbind of a cgroup (S3: the ReleasePod retry).
	unbindErrBy map[uint64]error
	// unbindErr fails an unbind after its entry is deleted, as
	// enforcement.Bindings.unbind does when forgetCreds fails.
	unbindErr error
	// unbindBeforeErr fails an unbind before its entry is deleted.
	unbindBeforeErr error
	// ringHeld: the cgroups whose bind walk does not pass the io_uring
	// check (a held ring); a bind of any other cgroup passes it.
	ringHeld map[uint64]bool
	// armed counts the walks that arm a cgroup's tasks (a binding without
	// SkipArming); checked counts S1's check-only walks: a same-value
	// re-bind of an unconfirmed SkipArming Strict binding records and checks
	// without arming (enforcement.Bindings.checkOnly).
	armed, checked map[uint64]int
	// binds counts the binds per cgroup; health counts SlotHealth calls.
	binds  map[uint64]int
	health int
}

func newGateInstance() *gateInstance {
	return &gateInstance{fakePrivilegeInstance: &fakePrivilegeInstance{bound: map[uint64]uint32{}, ids: map[string]uint64{}},
		entries: map[uint64]enforcement.Binding{}, adopted: map[uint64]bool{}, binds: map[uint64]int{}}
}

func (i *gateInstance) class(b enforcement.Binding) bool {
	if b.Slot == enforcement.PendingSlot {
		return b.Strict
	}
	return i.strictSlots[b.Slot]
}

func (i *gateInstance) Bind(b enforcement.Binding) error {
	cgroup := b.Container.CgroupID
	if err := i.bindErr[cgroup]; err != nil {
		return err
	}
	if e, ok := i.entries[cgroup]; ok && !i.adopted[cgroup] && e.Container != b.Container {
		return errors.New("cgroup identity conflicts with active binding")
	}
	previous, had := i.entries[cgroup]
	switch {
	case !b.SkipArming:
		i.count(&i.armed, cgroup)
	case had && previous == b && i.class(b) && i.unconfirmed[cgroup]:
		i.count(&i.checked, cgroup)
	}
	i.entries[cgroup], i.binds[cgroup] = b, i.binds[cgroup]+1
	delete(i.adopted, cgroup)
	if i.ringHeld[cgroup] {
		if i.unconfirmed == nil {
			i.unconfirmed = map[uint64]bool{}
		}
		i.unconfirmed[cgroup] = true
	} else {
		delete(i.unconfirmed, cgroup) // the walk passed the check
	}
	if b.Slot != enforcement.PendingSlot {
		i.bound[cgroup] = b.Slot // the slot is in use (Free refuses it)
	} else {
		delete(i.bound, cgroup)
	}
	return nil
}

func (i *gateInstance) Unbind(c enforcement.ContainerIdentity) error {
	if err := i.unbindErrBy[c.CgroupID]; err != nil {
		return err
	}
	if i.unbindBeforeErr != nil {
		return i.unbindBeforeErr
	}
	if e, ok := i.entries[c.CgroupID]; ok && (i.adopted[c.CgroupID] || e.Container == c) {
		delete(i.entries, c.CgroupID)
		delete(i.adopted, c.CgroupID)
		delete(i.bound, c.CgroupID)
	}
	return i.unbindErr
}

func (i *gateInstance) count(m *map[uint64]int, cgroup uint64) {
	if *m == nil {
		*m = map[uint64]int{}
	}
	(*m)[cgroup]++
}

// CgroupRingUnconfirmed follows enforcement.Bindings.CgroupRingUnconfirmed:
// true for a cgroup with no entry, and for an adopted Strict pending entry;
// false for an Audit entry; else whether the last walk failed the check.
func (i *gateInstance) CgroupRingUnconfirmed(cgroup uint64) bool {
	e, ok := i.entries[cgroup]
	switch {
	case !ok:
		return true
	case !i.class(e):
		return false
	case i.adopted[cgroup] && e.Slot == enforcement.PendingSlot:
		return true
	}
	return i.unconfirmed[cgroup]
}

func (i *gateInstance) SlotHealth(slot uint32) error {
	i.health++
	return i.fakePrivilegeInstance.SlotHealth(slot)
}

func (i *gateInstance) ReadEntry(cgroup uint64) (enforcement.Entry, bool, error) {
	if i.readErr != nil {
		return enforcement.Entry{}, false, i.readErr
	}
	b, ok := i.entries[cgroup]
	if !ok {
		return enforcement.Entry{}, false, nil
	}
	return i.EntryOf(b), true, nil
}

func (i *gateInstance) EntryOf(b enforcement.Binding) enforcement.Entry {
	return enforcement.Entry{Slot: b.Slot, Subtree: b.Subtree, Strict: i.class(b), RuntimeHelpers: b.RuntimeHelpers}
}

func (i *gateInstance) AdoptedEntries() map[uint64]enforcement.Entry {
	out := map[uint64]enforcement.Entry{}
	for cgroup := range i.adopted {
		out[cgroup] = i.EntryOf(i.entries[cgroup])
	}
	return out
}

func (i *gateInstance) Rebind(old enforcement.ContainerIdentity, next enforcement.Binding) error {
	if e, ok := i.entries[next.Container.CgroupID]; !ok || e.Container != old {
		return errors.New("rebind: the cgroup has no active binding of the old identity")
	}
	delete(i.entries, next.Container.CgroupID)
	return i.Bind(next)
}

func (i *gateInstance) DropAdopted(keep func(uint64, uint32, bool) bool) (int, error) {
	n := 0
	for cgroup := range i.adopted {
		e := i.entries[cgroup]
		if keep != nil && keep(cgroup, e.Slot, i.class(e)) {
			n++
			continue
		}
		delete(i.entries, cgroup)
		delete(i.adopted, cgroup)
	}
	return n, nil
}

func (i *gateInstance) AdoptedBindings() map[uint32]int {
	out := map[uint32]int{}
	for cgroup := range i.adopted {
		out[i.entries[cgroup].Slot]++
	}
	return out
}

// gateEngine starts gateInstances. A new instance runs on the state of the
// last one (shared pinned maps): its published slots, and its entries as
// adopted ones.
type gateEngine struct {
	instances []*gateInstance
	configs   []privruntime.Config
	// onStart prepares each new instance before its initial binds; wrap
	// returns the instance the owner gets (nil: the gateInstance).
	onStart func(*gateInstance)
	wrap    func(*gateInstance) PrivilegeInstance
}

func (e *gateEngine) Start(_ context.Context, _ string, c privruntime.Config) (PrivilegeInstance, error) {
	i := newGateInstance()
	if n := len(e.instances); n > 0 {
		last := e.instances[n-1]
		i.published, i.strictSlots = map[uint32]any{}, last.strictSlots
		for slot, p := range last.published {
			i.published[slot] = p
		}
		for cgroup, b := range last.entries {
			i.entries[cgroup], i.adopted[cgroup] = b, true
		}
	}
	if e.onStart != nil {
		e.onStart(i)
	}
	for _, b := range c.InitialBindings {
		_ = i.Bind(b)
	}
	e.instances = append(e.instances, i)
	e.configs = append(e.configs, c)
	if e.wrap != nil {
		return e.wrap(i), nil
	}
	return i, nil
}

func (e *gateEngine) last() *gateInstance { return e.instances[len(e.instances)-1] }

// newGate starts a privilege owner with a ready, empty instance.
func newGate(t *testing.T) (*PrivilegeBackend, *gateEngine) {
	t.Helper()
	e := &gateEngine{}
	b, err := NewPrivilege(e, nil, "n")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Prepare(context.Background(), nil); err != nil || len(e.instances) != 1 {
		t.Fatalf("start: %v instances=%d", err, len(e.instances))
	}
	survive(b)
	return b, e
}

// survive turns restart survival on (a mark must outlive node-agent), with
// the running instance pinned and nothing left to settle from a previous run.
func survive(b *PrivilegeBackend) {
	b.pins = &pinning{settled: true, adopted: map[uint32]enforcement.PinnedSlot{}, sets: map[string]enforcement.PinManifest{},
		dirs: map[NodeInstance]string{b.instance: "/bpf/privilege/test"}, restoredMaps: map[uint32]bool{}, start: time.Now(),
		update: func(string, func(*enforcement.PinManifest)) error { return nil }, remove: func(string) error { return nil }}
}

func seq(config, epoch uint64) sandboxpolicy.Seq {
	return sandboxpolicy.Seq{Config: config, Input: epoch}
}

var (
	strictPlan    = privPlan("", privPolicy("strict", api.ActionDeny, denyMount))
	strictPlan2   = privPlan("", privPolicy("strict2", api.ActionDeny))
	privAuditPlan = privPlan("", auditPolicy("audit"))
)

func auditPolicy(uid string) sandboxpolicy.CompiledPolicy {
	p := privPolicy(uid, api.ActionDeny)
	p.Mode = api.ModeAudit
	return p
}

const podCgroup = 100

func gatePod(plan sandboxpolicy.Plan) sandboxpolicy.PodBinding {
	return testPodBinding("u", podCgroup, plan)
}

// mustMark marks the pod and fails the test on an error.
func mustMark(t *testing.T, b *PrivilegeBackend, plan sandboxpolicy.Plan, s sandboxpolicy.Seq) {
	t.Helper()
	if err := b.MarkPod(context.Background(), gatePod(plan), s); err != nil {
		t.Fatalf("mark: %v", err)
	}
}

// MarkPod's transitions: absent to pending and Audit to Strict at a newer or
// equal sequence, Strict to Audit only at a newer one, a plan change of a
// pending mark at a newer or equal one. A refused write is ErrStaleSequence
// and changes nothing; a write that changes nothing needs no order.
func TestMarkPodTransitions(t *testing.T) {
	tests := []struct {
		name string
		// setup runs on the owner before the call.
		setup func(t *testing.T, b *PrivilegeBackend)
		plan  sandboxpolicy.Plan
		seq   sandboxpolicy.Seq
		stale bool
		// want is the record's class and plan and lastSeq after the call.
		wantStrict bool
		wantPlan   sandboxpolicy.Plan
		wantSeq    sandboxpolicy.Seq
		// writes is the number of kernel writes of the call.
		writes int
	}{
		{name: "absent to Audit pending", plan: privAuditPlan, seq: seq(1, 1), wantPlan: privAuditPlan, wantSeq: seq(1, 1), writes: 1},
		{name: "absent to Strict pending", plan: strictPlan, seq: seq(1, 1), wantStrict: true, wantPlan: strictPlan, wantSeq: seq(1, 1), writes: 1},
		{name: "Audit to Strict, equal", setup: markAt(privAuditPlan, seq(5, 5)), plan: strictPlan, seq: seq(5, 5), wantStrict: true, wantPlan: strictPlan, wantSeq: seq(5, 5), writes: 1},
		{name: "Audit to Strict, newer", setup: markAt(privAuditPlan, seq(5, 5)), plan: strictPlan, seq: seq(6, 5), wantStrict: true, wantPlan: strictPlan, wantSeq: seq(6, 5), writes: 1},
		{name: "Audit to Strict, older", setup: markAt(privAuditPlan, seq(5, 5)), plan: strictPlan, seq: seq(4, 5), stale: true, wantPlan: privAuditPlan, wantSeq: seq(5, 5)},
		{name: "Audit to Strict, incomparable", setup: markAt(privAuditPlan, seq(5, 5)), plan: strictPlan, seq: seq(6, 4), stale: true, wantPlan: privAuditPlan, wantSeq: seq(5, 5)},
		{name: "Strict to Audit, newer", setup: markAt(strictPlan, seq(5, 5)), plan: privAuditPlan, seq: seq(5, 6), wantPlan: privAuditPlan, wantSeq: seq(5, 6), writes: 1},
		{name: "Strict to Audit, equal", setup: markAt(strictPlan, seq(5, 5)), plan: privAuditPlan, seq: seq(5, 5), stale: true, wantStrict: true, wantPlan: strictPlan, wantSeq: seq(5, 5)},
		{name: "Strict to Audit, older", setup: markAt(strictPlan, seq(5, 5)), plan: privAuditPlan, seq: seq(4, 4), stale: true, wantStrict: true, wantPlan: strictPlan, wantSeq: seq(5, 5)},
		{name: "Strict to Audit, incomparable", setup: markAt(strictPlan, seq(5, 5)), plan: privAuditPlan, seq: seq(4, 6), stale: true, wantStrict: true, wantPlan: strictPlan, wantSeq: seq(5, 5)},
		// Owner batch 16 (Copilot #1165 4799124574): another policy set at
		// an equal sequence may come from an older informer read.
		{name: "plan change, same class, equal: refused", setup: markAt(strictPlan, seq(5, 5)), plan: strictPlan2, seq: seq(5, 5), stale: true, wantStrict: true, wantPlan: strictPlan, wantSeq: seq(5, 5)},
		{name: "plan change, same class, newer", setup: markAt(strictPlan, seq(5, 5)), plan: strictPlan2, seq: seq(5, 6), wantStrict: true, wantPlan: strictPlan2, wantSeq: seq(5, 6)},
		{name: "plan change, same class, older", setup: markAt(strictPlan, seq(5, 5)), plan: strictPlan2, seq: seq(5, 4), stale: true, wantStrict: true, wantPlan: strictPlan, wantSeq: seq(5, 5)},
		{name: "same mark, older: nothing to write", setup: markAt(strictPlan, seq(5, 5)), plan: strictPlan, seq: seq(4, 4), wantStrict: true, wantPlan: strictPlan, wantSeq: seq(5, 5)},
		{name: "same mark, newer: order moves on", setup: markAt(strictPlan, seq(5, 5)), plan: strictPlan, seq: seq(7, 7), wantStrict: true, wantPlan: strictPlan, wantSeq: seq(7, 7)},
		{name: "after a removal, equal", setup: removedAt(seq(5, 5)), plan: strictPlan, seq: seq(5, 5), wantStrict: true, wantPlan: strictPlan, wantSeq: seq(5, 5), writes: 1},
		{name: "after a removal, older", setup: removedAt(seq(5, 5)), plan: strictPlan, seq: seq(4, 5), stale: true},
		{name: "after a removal, incomparable", setup: removedAt(seq(5, 5)), plan: strictPlan, seq: seq(6, 4), stale: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, e := newGate(t)
			if tt.setup != nil {
				tt.setup(t, b)
			}
			i := e.last()
			before := i.binds[podCgroup]
			err := b.MarkPod(context.Background(), gatePod(tt.plan), tt.seq)
			if tt.stale != errors.Is(err, sandboxpolicy.ErrStaleSequence) || (!tt.stale && err != nil) {
				t.Fatalf("MarkPod: %v, stale %v", err, tt.stale)
			}
			if got := i.binds[podCgroup] - before; got != tt.writes {
				t.Fatalf("%d kernel writes, want %d", got, tt.writes)
			}
			p := b.pods["u"]
			if tt.wantPlan.Policies == nil {
				if p != nil {
					t.Fatalf("a refused mark leaves no record: %+v", p)
				}
				if _, ok := i.entries[podCgroup]; ok {
					t.Fatal("a refused mark writes no entry")
				}
				return
			}
			key, _ := Combination(tt.wantPlan)
			if p == nil || !p.pendingMark || !p.sequenced || p.strict != tt.wantStrict || p.combination != key || p.lastSeq != tt.wantSeq {
				t.Fatalf("record %+v, want Strict %v, lastSeq %v", p, tt.wantStrict, tt.wantSeq)
			}
			entry := i.entries[podCgroup]
			if entry.Slot != enforcement.PendingSlot || entry.Strict != tt.wantStrict || !entry.Subtree || entry.Container.Runtime != podRuntime {
				t.Fatalf("kernel entry %+v, want a pending pod mark, Strict %v", entry, tt.wantStrict)
			}
		})
	}
}

func markAt(plan sandboxpolicy.Plan, s sandboxpolicy.Seq) func(*testing.T, *PrivilegeBackend) {
	return func(t *testing.T, b *PrivilegeBackend) { mustMark(t, b, plan, s) }
}

// removedAt marks the pod, then removes it with an authoritative removal at s.
func removedAt(s sandboxpolicy.Seq) func(*testing.T, *PrivilegeBackend) {
	return func(t *testing.T, b *PrivilegeBackend) {
		mustMark(t, b, strictPlan, seq(1, 1))
		if err := b.UnmarkPod(context.Background(), "u", podCgroup, s); err != nil {
			t.Fatal(err)
		}
		if b.pods["u"] != nil {
			t.Fatal("the removal must apply")
		}
	}
}

// MarkPod never writes a pending mark over an entry on a policy slot: an
// adopted one a previous run left, or one this run bound. A pod bound to the
// plan already needs no mark; one bound to another plan is refused. A
// previous run's pending mark is taken over.
func TestMarkPodNeverOverwritesARealSlotEntry(t *testing.T) {
	ctx := context.Background()
	// An adopted policy entry is ErrPolicyEntry only when it is as strict
	// as the plan; a looser one is another error (not covered).
	for _, tt := range []struct {
		name            string
		entryStrict     bool
		plan            sandboxpolicy.Plan
		wantPolicyEntry bool
	}{
		{name: "adopted Strict slot, Strict plan", entryStrict: true, plan: strictPlan, wantPolicyEntry: true},
		{name: "adopted Strict slot, Audit plan", entryStrict: true, plan: privAuditPlan, wantPolicyEntry: true},
		{name: "adopted Audit slot, Audit plan", plan: privAuditPlan, wantPolicyEntry: true},
		{name: "adopted Audit slot, Strict plan", plan: strictPlan},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b, e := newGate(t)
			i := e.last()
			i.strictSlots = map[uint32]bool{5: tt.entryStrict}
			previous := enforcement.Binding{Container: enforcement.ContainerIdentity{Runtime: podRuntime, ID: "u", CgroupID: podCgroup}, Slot: 5, Subtree: true}
			i.entries[podCgroup], i.adopted[podCgroup] = previous, true
			err := b.MarkPod(ctx, gatePod(tt.plan), seq(1, 1))
			if err == nil || errors.Is(err, sandboxpolicy.ErrPolicyEntry) != tt.wantPolicyEntry {
				t.Fatalf("MarkPod: %v, want ErrPolicyEntry %v", err, tt.wantPolicyEntry)
			}
			// A policy-slot entry is definitive: never the inherited
			// mark's sentinel (CodeRabbit #1176 4810415619).
			if errors.Is(err, sandboxpolicy.ErrInheritedStrictMark) {
				t.Fatalf("MarkPod: %v, an adopted policy-slot entry is not an inherited Strict mark", err)
			}
			if i.entries[podCgroup] != previous || !i.adopted[podCgroup] || b.pods["u"] != nil {
				t.Fatalf("never written over: entry %+v", i.entries[podCgroup])
			}
		})
	}
	t.Run("bound by this run", func(t *testing.T) {
		b, e := newGate(t)
		if err := b.Prepare(ctx, []sandboxpolicy.Plan{strictPlan}); err != nil {
			t.Fatal(err)
		}
		if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}); err != nil {
			t.Fatal(err)
		}
		i := e.last()
		bound := i.entries[podCgroup]
		if bound.Slot == enforcement.PendingSlot || b.pods["u"] == nil {
			t.Fatalf("not bound: %+v", bound)
		}
		if err := b.MarkPod(ctx, gatePod(strictPlan), seq(3, 3)); err != nil || i.entries[podCgroup] != bound {
			t.Fatalf("the same plan: %v, entry %+v", err, i.entries[podCgroup])
		}
		if p := b.pods["u"]; p.sequenced || p.pendingMark {
			t.Fatalf("a record main bound stays unordered (no sequence to seed it from): %+v", p)
		}
		if err := b.MarkPod(ctx, gatePod(privAuditPlan), seq(4, 4)); err == nil || errors.Is(err, sandboxpolicy.ErrPolicyEntry) || i.entries[podCgroup] != bound {
			t.Fatalf("another plan is not covered: %v, entry %+v", err, i.entries[podCgroup])
		}
		b.pods["u"].bindPending = true // a failed bind: nothing protects it
		if err := b.MarkPod(ctx, gatePod(strictPlan), seq(5, 5)); err == nil || errors.Is(err, sandboxpolicy.ErrPolicyEntry) {
			t.Fatalf("a failed bind is not covered: %v", err)
		}
	})
	// Copilot #1162 round 8 (4796954989): a previous run's Strict pending
	// mark (adopted) is never lowered by an Audit mark without the proof
	// that retires it (pendingCovered): ErrPolicyEntry, and its entry stays.
	// A Strict mark takes it over; so does an Audit one once a proof exists.
	for _, tt := range []struct {
		name      string
		plan      sandboxpolicy.Plan
		gate      bool
		proof     func(b *PrivilegeBackend)
		takesOver bool
	}{
		{name: "adopted Strict mark, Audit plan, no proof", plan: privAuditPlan},
		{name: "adopted Strict mark, Audit plan, gate on before Synchronize", plan: privAuditPlan, gate: true},
		// Owner batch 12: with the gate on, this run's Audit classification
		// at or after Synchronize's sequence retires the mark; before
		// Synchronize, before its sequence, without it, incomparable with
		// it, after a disconnect, or with the gate off, it does not.
		{name: "adopted Strict mark, Audit plan, gate on, synced, not proven, Audit at Synchronize's sequence", plan: privAuditPlan, gate: true, takesOver: true,
			proof: func(b *PrivilegeBackend) { b.SetNRISynced(1, nil); b.SetNRISyncSeq(1, seq(1, 1)) }},
		{name: "adopted Strict mark, Audit plan, gate on, synced, Audit after Synchronize's sequence", plan: privAuditPlan, gate: true, takesOver: true,
			proof: func(b *PrivilegeBackend) { b.SetNRISynced(1, nil); b.SetNRISyncSeq(1, seq(0, 1)) }},
		{name: "adopted Strict mark, Audit plan, gate on, pre-Synchronize classification", plan: privAuditPlan, gate: true,
			proof: func(b *PrivilegeBackend) { b.SetNRISynced(1, nil); b.SetNRISyncSeq(1, seq(2, 2)) }},
		{name: "adopted Strict mark, Audit plan, gate on, synced, sequence not given", plan: privAuditPlan, gate: true,
			proof: func(b *PrivilegeBackend) { b.SetNRISynced(1, nil) }},
		{name: "adopted Strict mark, Audit plan, gate on, incomparable with Synchronize's sequence", plan: privAuditPlan, gate: true,
			proof: func(b *PrivilegeBackend) { b.SetNRISynced(1, nil); b.SetNRISyncSeq(1, seq(2, 0)) }},
		{name: "adopted Strict mark, Audit plan, gate on, sequence before the completion", plan: privAuditPlan, gate: true,
			proof: func(b *PrivilegeBackend) { b.SetNRISyncSeq(1, seq(1, 1)); b.SetNRISynced(1, nil) }},
		{name: "adopted Strict mark, Audit plan, gate on, disconnected after Synchronize", plan: privAuditPlan, gate: true,
			proof: func(b *PrivilegeBackend) {
				b.SetNRISynced(1, nil)
				b.SetNRISyncSeq(1, seq(1, 1))
				b.SetNRIDisconnected(1)
			}},
		{name: "adopted Strict mark, Audit plan, gate off, synced", plan: privAuditPlan,
			proof: func(b *PrivilegeBackend) { b.SetNRISynced(1, nil); b.SetNRISyncSeq(1, seq(1, 1)) }},
		{name: "adopted Strict mark, Audit plan, cgroup gone", plan: privAuditPlan, takesOver: true,
			proof: func(b *PrivilegeBackend) { b.SetCgroupGone(func(c uint64) bool { return c == podCgroup }) }},
		{name: "adopted Strict mark, Audit plan, Synchronize proved Unselected", plan: privAuditPlan, gate: true, takesOver: true,
			proof: func(b *PrivilegeBackend) { b.SetNRISynced(1, map[uint64]bool{podCgroup: true}) }},
		{name: "adopted Strict mark, Strict plan", plan: strictPlan, takesOver: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b, e := newGate(t)
			i := e.last()
			b.SetStartGate(tt.gate)
			adopted := enforcement.Binding{Container: enforcement.ContainerIdentity{Runtime: podRuntime, ID: "u", CgroupID: podCgroup}, Slot: enforcement.PendingSlot, Strict: true, Subtree: true}
			i.entries[podCgroup], i.adopted[podCgroup] = adopted, true
			if tt.proof != nil {
				tt.proof(b)
			}
			err := b.MarkPod(ctx, gatePod(tt.plan), seq(1, 1))
			if !tt.takesOver {
				if !errors.Is(err, sandboxpolicy.ErrInheritedStrictMark) || !errors.Is(err, sandboxpolicy.ErrPolicyEntry) || i.entries[podCgroup] != adopted || !i.adopted[podCgroup] || b.pods["u"] != nil {
					t.Fatalf("the Strict mark stays: %v, entry %+v adopted %v", err, i.entries[podCgroup], i.adopted[podCgroup])
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			wantStrict := strictPolicies(tt.plan.Policies)
			if entry := i.entries[podCgroup]; entry.Strict != wantStrict || i.adopted[podCgroup] || entry.Slot != enforcement.PendingSlot {
				t.Fatalf("this run's mark takes the previous run's over: %+v adopted %v", entry, i.adopted[podCgroup])
			}
		})
	}
	t.Run("adopted Audit mark, Audit plan", func(t *testing.T) {
		b, e := newGate(t)
		i := e.last()
		i.entries[podCgroup] = enforcement.Binding{Container: enforcement.ContainerIdentity{Runtime: podRuntime, ID: "u", CgroupID: podCgroup}, Slot: enforcement.PendingSlot, Subtree: true}
		i.adopted[podCgroup] = true
		if err := b.MarkPod(ctx, gatePod(privAuditPlan), seq(1, 1)); err != nil || i.adopted[podCgroup] {
			t.Fatalf("an Audit mark lowers nothing: %v", err)
		}
	})
}

// MarkPod refuses when the mark cannot be written or would not last: no
// ready instance, restart survival off (or never on with the gate), no
// kernel read-back, a plan without the section, a record of another cgroup.
func TestMarkPodRefusals(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name  string
		setup func(b *PrivilegeBackend, i *gateInstance)
		pod   sandboxpolicy.PodBinding
		want  string
	}{
		{name: "no instance", setup: func(b *PrivilegeBackend, _ *gateInstance) { b.instance = nil }, pod: gatePod(strictPlan), want: "no running instance"},
		{name: "instance not ready", setup: func(_ *PrivilegeBackend, i *gateInstance) { i.readyErr = errors.New("link detached") }, pod: gatePod(strictPlan), want: "not ready"},
		{name: "restart survival off", setup: func(b *PrivilegeBackend, _ *gateInstance) { b.pins, b.survivalOff = nil, errors.New("no boot id") }, pod: gatePod(strictPlan), want: "restart survival is off"},
		{name: "survival never enabled", setup: func(b *PrivilegeBackend, _ *gateInstance) { b.pins = nil }, pod: gatePod(strictPlan), want: "restart survival is off"},
		{name: "survival never enabled, gate on", setup: func(b *PrivilegeBackend, _ *gateInstance) { b.pins = nil; b.SetStartGate(true) }, pod: gatePod(strictPlan), want: "restart survival is off"},
		{name: "the instance's pin failed", setup: func(b *PrivilegeBackend, _ *gateInstance) { b.pins.pinErr = errors.New("bpffs full") }, pod: gatePod(strictPlan), want: "bpffs full"},
		{name: "the instance is not pinned", setup: func(b *PrivilegeBackend, _ *gateInstance) { delete(b.pins.dirs, b.instance) }, pod: gatePod(strictPlan), want: "not pinned"},
		{name: "plan without the section", pod: gatePod(privPlan("", sandboxpolicy.CompiledPolicy{Identity: sandboxpolicy.PolicyIdentity{UID: "x"}, Mode: api.ModeEnforce})), want: "plan has no privilege section"},
		{name: "read-back fails", setup: func(_ *PrivilegeBackend, i *gateInstance) { i.readErr = errors.New("EIO") }, pod: gatePod(strictPlan), want: "EIO"},
		{name: "a record of another cgroup", setup: func(b *PrivilegeBackend, _ *gateInstance) {
			_ = b.MarkPod(ctx, testPodBinding("u", 99, strictPlan), seq(1, 1))
		}, pod: gatePod(strictPlan), want: "holds cgroup 99"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, e := newGate(t)
			i := e.last()
			if tt.setup != nil {
				tt.setup(b, i)
			}
			err := b.MarkPod(ctx, tt.pod, seq(2, 2))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("MarkPod: %v, want %q", err, tt.want)
			}
			if _, ok := i.entries[podCgroup]; ok {
				t.Fatal("a refused mark writes no entry")
			}
		})
	}
	// An instance without read-back cannot prove that no slot entry is
	// there: refused.
	pe := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(pe, nil, "n")
	if err := b.Prepare(ctx, nil); err != nil {
		t.Fatal(err)
	}
	survive(b)
	if err := b.MarkPod(ctx, gatePod(strictPlan), seq(1, 1)); err == nil || !strings.Contains(err.Error(), "read its kernel bindings back") {
		t.Fatalf("no read-back: %v", err)
	}
}

// EnsurePodBound moves a pending mark to its own plan's slot with one map
// write, publishing the slot in place; it binds a pod whose containers
// started too, and it is sequence-neutral (lastSeq stays). A failed bind
// keeps the mark.
func TestEnsurePodBound(t *testing.T) {
	ctx := context.Background()
	b, e := newGate(t)
	i := e.last()
	started := gatePod(strictPlan)
	started.ContainersStarted = true
	if err := b.MarkPod(ctx, started, seq(5, 5)); err != nil {
		t.Fatal(err)
	}
	if len(i.published) != 0 {
		t.Fatal("the mark publishes nothing")
	}
	i.bindErr = map[uint64]error{podCgroup: errors.New("map full")}
	if err := b.EnsurePodBound(ctx, "u"); err == nil {
		t.Fatal("a failed bind must fail")
	}
	if p := b.pods["u"]; !p.pendingMark || i.entries[podCgroup].Slot != enforcement.PendingSlot {
		t.Fatalf("a failed bind keeps the mark: %+v %+v", p, i.entries[podCgroup])
	}
	i.bindErr = nil
	writes := i.binds[podCgroup]
	if err := b.EnsurePodBound(ctx, "u"); err != nil {
		t.Fatal(err)
	}
	key, _ := Combination(strictPlan)
	slot, ok := b.slots[key]
	p := b.pods["u"]
	if !ok || len(i.published) != 1 || p.pendingMark || p.lastSeq != seq(5, 5) || !p.sequenced || p.confirmed {
		t.Fatalf("bound: slot %v record %+v published %d", ok, p, len(i.published))
	}
	if entry := i.entries[podCgroup]; entry.Slot != slot || entry.Strict || i.binds[podCgroup]-writes != 1 {
		t.Fatalf("one write to the slot: %+v, writes %d", entry, i.binds[podCgroup]-writes)
	}
	if err := b.EnsurePodBound(ctx, "u"); err != nil || i.binds[podCgroup]-writes != 1 {
		t.Fatalf("a bound pod needs nothing: %v", err)
	}
	if err := b.EnsurePodBound(ctx, "other"); err == nil {
		t.Fatal("a pod with no record must fail")
	}
}

// ConfirmPod is Confirmed only for a bound pod of the caller's plan whose
// healthy slot reads back from the kernel; a pending mark that reads back is
// Pending; everything else is Faulted with its reason.
func TestConfirmPod(t *testing.T) {
	ctx := context.Background()
	bound := func(t *testing.T, b *PrivilegeBackend, i *gateInstance) {
		mustMark(t, b, strictPlan, seq(1, 1))
		if err := b.EnsurePodBound(ctx, "u"); err != nil {
			t.Fatal(err)
		}
	}
	pending := func(t *testing.T, b *PrivilegeBackend, i *gateInstance) { mustMark(t, b, privAuditPlan, seq(1, 1)) }
	slotOf := func(b *PrivilegeBackend) uint32 { key, _ := Combination(strictPlan); return b.slots[key] }
	tests := []struct {
		name   string
		setup  func(t *testing.T, b *PrivilegeBackend, i *gateInstance)
		plan   sandboxpolicy.Plan
		cgroup uint64
		state  sandboxpolicy.PodSectionState
		reason string
	}{
		{name: "bound", setup: bound, plan: strictPlan, state: sandboxpolicy.PodSectionConfirmed},
		{name: "Audit pending mark", setup: pending, plan: privAuditPlan, state: sandboxpolicy.PodSectionPending, reason: "pending mark"},
		{name: "Strict pending mark", setup: func(t *testing.T, b *PrivilegeBackend, _ *gateInstance) { mustMark(t, b, strictPlan, seq(1, 1)) },
			plan: strictPlan, state: sandboxpolicy.PodSectionPending, reason: "pending mark"},
		{name: "no record", plan: strictPlan, reason: "no pod binding"},
		{name: "stale plan", setup: bound, plan: strictPlan2, reason: "another plan"},
		{name: "another cgroup", setup: bound, plan: strictPlan, cgroup: 7, reason: "holds cgroup"},
		{name: "unhealthy slot", setup: func(t *testing.T, b *PrivilegeBackend, i *gateInstance) {
			bound(t, b, i)
			i.faults = map[uint32]uint64{slotOf(b): 1}
		}, plan: strictPlan, reason: "tracking fault"},
		{name: "instance not ready", setup: func(t *testing.T, b *PrivilegeBackend, i *gateInstance) {
			bound(t, b, i)
			i.readyErr = errors.New("link detached")
		}, plan: strictPlan, reason: "not ready"},
		{name: "read-back: another slot", setup: func(t *testing.T, b *PrivilegeBackend, i *gateInstance) {
			bound(t, b, i)
			e := i.entries[podCgroup]
			e.Slot++
			i.entries[podCgroup] = e
		}, plan: strictPlan, reason: "read-back"},
		{name: "read-back: a pending Audit mark still Strict", setup: func(t *testing.T, b *PrivilegeBackend, i *gateInstance) {
			pending(t, b, i)
			e := i.entries[podCgroup]
			e.Strict = true
			i.entries[podCgroup] = e
		}, plan: privAuditPlan, reason: "read-back"},
		{name: "read-back: no entry", setup: func(t *testing.T, b *PrivilegeBackend, i *gateInstance) {
			bound(t, b, i)
			delete(i.entries, podCgroup)
		}, plan: strictPlan, reason: "no entry"},
		{name: "read-back fails", setup: func(t *testing.T, b *PrivilegeBackend, i *gateInstance) {
			bound(t, b, i)
			i.readErr = errors.New("EIO")
		}, plan: strictPlan, reason: "EIO"},
		{name: "the mark's write into a new instance failed", setup: func(t *testing.T, b *PrivilegeBackend, i *gateInstance) {
			pending(t, b, i)
			b.pods["u"].bindPending = true
		}, plan: privAuditPlan, reason: "last bind"},
		{name: "being removed", setup: func(t *testing.T, b *PrivilegeBackend, i *gateInstance) {
			bound(t, b, i)
			b.pods["u"].pendingUnbind = true
		}, plan: strictPlan, reason: "being removed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, e := newGate(t)
			i := e.last()
			if tt.setup != nil {
				tt.setup(t, b, i)
			}
			cgroup := tt.cgroup
			if cgroup == 0 {
				cgroup = podCgroup
			}
			c := b.ConfirmPod("u", cgroup, tt.plan)
			if c.State != tt.state || !strings.Contains(c.Reason, tt.reason) || c.Section != sandboxpolicy.SectionPrivilege {
				t.Fatalf("ConfirmPod %+v, want state %v reason %q", c, tt.state, tt.reason)
			}
			if c.Strict != strictPolicies(tt.plan.Policies) {
				t.Fatalf("the class is the caller plan's: %+v", c)
			}
		})
	}
}

// A pending pod's status is faulted ("pending mark"), never read from per-slot
// counters, even when its target slot exists and is healthy.
func TestBoundPodPlansPendingIsFaulted(t *testing.T) {
	ctx := context.Background()
	b, e := newGate(t)
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{strictPlan}); err != nil {
		t.Fatal(err)
	}
	mustMark(t, b, strictPlan, seq(1, 1))
	i := e.last()
	i.health = 0
	confirmed, faulted := b.BoundPodPlans()
	if len(confirmed) != 0 || len(faulted) != 1 || i.health != 0 {
		t.Fatalf("pending: confirmed %d faulted %d, %d slot health reads", len(confirmed), len(faulted), i.health)
	}
	if err := b.EnsurePodBound(ctx, "u"); err != nil {
		t.Fatal(err)
	}
	if confirmed, faulted := b.BoundPodPlans(); len(confirmed) != 1 || len(faulted) != 0 {
		t.Fatalf("bound before its containers started: confirmed %d faulted %d", len(confirmed), len(faulted))
	}
}

// ReleasePod removes a pod's binding whatever the sequence (the pod's last
// sandbox is gone), and forgets the removal's order; without a record it
// removes the entry a previous run left on the cgroup. While the instance is
// not ready, the record waits for the unbind.
func TestReleasePod(t *testing.T) {
	ctx := context.Background()
	t.Run("pending, after a newer write", func(t *testing.T) {
		b, e := newGate(t)
		mustMark(t, b, strictPlan, seq(9, 9))
		if err := b.ReleasePod(ctx, "u", podCgroup); err != nil {
			t.Fatal(err)
		}
		if _, ok := e.last().entries[podCgroup]; ok || b.pods["u"] != nil {
			t.Fatal("released")
		}
		// A new sandbox of the pod starts over: any sequence marks it.
		mustMark(t, b, strictPlan, seq(1, 1))
	})
	t.Run("removed by sequence, then released", func(t *testing.T) {
		b, _ := newGate(t)
		removedAt(seq(9, 9))(t, b)
		if err := b.ReleasePod(ctx, "u", podCgroup); err != nil {
			t.Fatal(err)
		}
		mustMark(t, b, strictPlan, seq(1, 1))
	})
	t.Run("bound", func(t *testing.T) {
		b, e := newGate(t)
		mustMark(t, b, strictPlan, seq(1, 1))
		if err := b.EnsurePodBound(ctx, "u"); err != nil {
			t.Fatal(err)
		}
		if err := b.ReleasePod(ctx, "u", podCgroup); err != nil {
			t.Fatal(err)
		}
		if _, ok := e.last().entries[podCgroup]; ok || b.pods["u"] != nil || len(b.slots) != 0 {
			t.Fatalf("released, and the sweep frees the slot: %v", b.slots)
		}
	})
	t.Run("a previous run's entry", func(t *testing.T) {
		b, e := newGate(t)
		i := e.last()
		i.entries[podCgroup] = enforcement.Binding{Container: enforcement.ContainerIdentity{Runtime: podRuntime, ID: "u", CgroupID: podCgroup, CgroupPath: "/kubepods/podu"}, Slot: enforcement.PendingSlot, Strict: true}
		i.adopted[podCgroup] = true
		if err := b.ReleasePod(ctx, "u", podCgroup); err != nil {
			t.Fatal(err)
		}
		if _, ok := i.entries[podCgroup]; ok {
			t.Fatal("the adopted mark goes")
		}
	})
	t.Run("a previous run's policy entry stays", func(t *testing.T) {
		b, e := newGate(t)
		i := e.last()
		previous := enforcement.Binding{Container: enforcement.ContainerIdentity{Runtime: podRuntime, ID: "u", CgroupID: podCgroup}, Slot: 5, Subtree: true}
		i.entries[podCgroup], i.adopted[podCgroup] = previous, true
		if err := b.ReleasePod(ctx, "u", podCgroup); err != nil {
			t.Fatal(err)
		}
		if i.entries[podCgroup] != previous || !i.adopted[podCgroup] {
			t.Fatal("ReleasePod with no record removes only a pending mark, never a policy entry")
		}
	})
	t.Run("a failed unbind is released", func(t *testing.T) {
		// Copilot #1162 4790439853: Unbind fails after deleting the entry;
		// a later BindPods listing the pod must not take the release back.
		b, e := newGate(t)
		i := e.last()
		mustMark(t, b, strictPlan, seq(1, 1))
		if err := b.EnsurePodBound(ctx, "u"); err != nil {
			t.Fatal(err)
		}
		i.unbindErr = errors.New("forget creds")
		if err := b.ReleasePod(ctx, "u", podCgroup); err == nil {
			t.Fatal("the unbind fails")
		}
		if p := b.pods["u"]; p == nil || !p.pendingUnbind || !p.released {
			t.Fatalf("released: %+v", p)
		}
		i.unbindErr = nil
		if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}); err != nil {
			t.Fatal(err)
		}
		if _, ok := i.entries[podCgroup]; ok || b.pods["u"] != nil {
			t.Fatalf("only its unbind is left: %+v", b.pods["u"])
		}
		if confirmed, _ := b.BoundPodPlans(); len(confirmed) != 0 {
			t.Fatal("a released pod is never confirmed")
		}
	})
	t.Run("instance not ready", func(t *testing.T) {
		b, e := newGate(t)
		mustMark(t, b, strictPlan, seq(1, 1))
		e.last().readyErr = errors.New("link detached")
		if err := b.ReleasePod(ctx, "u", podCgroup); err == nil || !b.pods["u"].pendingUnbind {
			t.Fatalf("release waits: %v", err)
		}
		e.last().readyErr = nil
		// The next ready call unbinds it, also without a sequence.
		if err := b.BindPods(ctx, nil); err != nil || b.pods["u"] != nil {
			t.Fatalf("the pending unbind: %v %+v", err, b.pods["u"])
		}
	})
}

// BindPods and BindPodsAt on start gate records:
//   - missing from the input never removes a marked pod (missing is not
//     Unselected), whatever the sequence;
//   - a plan without the section (an authoritative un-selection), a
//     loosening or another plan applies only at an admitted sequence, and a
//     refusal is an ErrStaleSequence error for that pod with BindPodsAt
//     while the other pods proceed;
//   - BindPods (no sequence) only raises a marked pod (Audit to Strict), and
//     its refusals are counted, never errors;
//   - a pending mark moves to its own plan's slot at any sequence, and
//     lastSeq never goes down.
func TestBindPodsOrdersStartGateRecords(t *testing.T) {
	ctx := context.Background()
	other := testPodBinding("other", 200, strictPlan)
	unselected := []sandboxpolicy.PodBinding{gatePod(privPlan("", sandboxpolicy.CompiledPolicy{Identity: sandboxpolicy.PolicyIdentity{UID: "x"}}))}
	tests := []struct {
		name string
		// mark is the record's plan, marked at (5, 5); bound binds it.
		mark  sandboxpolicy.Plan
		bound bool
		pods  []sandboxpolicy.PodBinding
		seq   *sandboxpolicy.Seq
		stale bool
		// want: "absent", "pending", or "bound"; strict is the record's
		// class, lastSeq its order after the call.
		want    string
		strict  bool
		lastSeq sandboxpolicy.Seq
	}{
		{name: "missing, newer: kept", mark: strictPlan, seq: ptrSeq(9, 9), want: "pending", strict: true, lastSeq: seq(5, 5)},
		{name: "missing, bound, newer: kept", mark: strictPlan, bound: true, seq: ptrSeq(9, 9), want: "bound", strict: true, lastSeq: seq(5, 5)},
		{name: "missing, no sequence: kept", mark: strictPlan, want: "pending", strict: true, lastSeq: seq(5, 5)},
		{name: "unselected, newer: unbound", mark: strictPlan, pods: unselected, seq: ptrSeq(6, 6), want: "absent"},
		{name: "unselected, equal: refused", mark: strictPlan, pods: unselected, seq: ptrSeq(5, 5), stale: true, want: "pending", strict: true, lastSeq: seq(5, 5)},
		{name: "unselected, older: refused", mark: strictPlan, pods: unselected, seq: ptrSeq(4, 4), stale: true, want: "pending", strict: true, lastSeq: seq(5, 5)},
		{name: "unselected, incomparable: refused", mark: strictPlan, pods: unselected, seq: ptrSeq(6, 4), stale: true, want: "pending", strict: true, lastSeq: seq(5, 5)},
		{name: "unselected, no sequence: kept, no error", mark: strictPlan, pods: unselected, want: "pending", strict: true, lastSeq: seq(5, 5)},
		{name: "unselected, bound, equal: refused", mark: strictPlan, bound: true, pods: unselected, seq: ptrSeq(5, 5), stale: true, want: "bound", strict: true, lastSeq: seq(5, 5)},
		{name: "unselected, bound, newer: unbound", mark: strictPlan, bound: true, pods: unselected, seq: ptrSeq(6, 5), want: "absent"},
		{name: "same plan, older: bound (sequence-neutral)", mark: strictPlan, pods: []sandboxpolicy.PodBinding{gatePod(strictPlan)}, seq: ptrSeq(1, 1), want: "bound", strict: true, lastSeq: seq(5, 5)},
		{name: "same plan, no sequence: bound", mark: privAuditPlan, pods: []sandboxpolicy.PodBinding{gatePod(privAuditPlan)}, want: "bound", lastSeq: seq(5, 5)},
		{name: "same plan, newer: bound, order moves on", mark: strictPlan, pods: []sandboxpolicy.PodBinding{gatePod(strictPlan)}, seq: ptrSeq(8, 8), want: "bound", strict: true, lastSeq: seq(8, 8)},
		{name: "Strict to Audit, equal: refused", mark: strictPlan, pods: []sandboxpolicy.PodBinding{gatePod(privAuditPlan)}, seq: ptrSeq(5, 5), stale: true, want: "pending", strict: true, lastSeq: seq(5, 5)},
		{name: "Strict to Audit, newer: bound to Audit", mark: strictPlan, pods: []sandboxpolicy.PodBinding{gatePod(privAuditPlan)}, seq: ptrSeq(6, 6), want: "bound", lastSeq: seq(6, 6)},
		{name: "Strict to Audit, no sequence: kept, no error", mark: strictPlan, pods: []sandboxpolicy.PodBinding{gatePod(privAuditPlan)}, want: "pending", strict: true, lastSeq: seq(5, 5)},
		{name: "Audit to Strict, equal: bound to Strict", mark: privAuditPlan, pods: []sandboxpolicy.PodBinding{gatePod(strictPlan)}, seq: ptrSeq(5, 5), want: "bound", strict: true, lastSeq: seq(5, 5)},
		{name: "Audit to Strict, older: refused", mark: privAuditPlan, pods: []sandboxpolicy.PodBinding{gatePod(strictPlan)}, seq: ptrSeq(5, 4), stale: true, want: "pending", lastSeq: seq(5, 5)},
		{name: "Audit to Strict, no sequence: bound to Strict (a raise)", mark: privAuditPlan, pods: []sandboxpolicy.PodBinding{gatePod(strictPlan)}, want: "bound", strict: true, lastSeq: seq(5, 5)},
		{name: "bound Audit to Strict, no sequence: moved (a raise)", mark: privAuditPlan, bound: true, pods: []sandboxpolicy.PodBinding{gatePod(strictPlan)}, want: "bound", strict: true, lastSeq: seq(5, 5)},
		{name: "Strict to another Strict, no sequence: kept", mark: strictPlan, pods: []sandboxpolicy.PodBinding{gatePod(strictPlan2)}, want: "pending", strict: true, lastSeq: seq(5, 5)},
		// Owner batch 16: another policy set needs a strictly newer sequence.
		{name: "Strict to another Strict, equal: refused", mark: strictPlan, pods: []sandboxpolicy.PodBinding{gatePod(strictPlan2)}, seq: ptrSeq(5, 5), stale: true, want: "pending", strict: true, lastSeq: seq(5, 5)},
		{name: "Strict to another Strict, newer: bound", mark: strictPlan, pods: []sandboxpolicy.PodBinding{gatePod(strictPlan2)}, seq: ptrSeq(6, 6), want: "bound", strict: true, lastSeq: seq(6, 6)},
		{name: "bound, Strict to Audit, equal: refused", mark: strictPlan, bound: true, pods: []sandboxpolicy.PodBinding{gatePod(privAuditPlan)}, seq: ptrSeq(5, 5), stale: true, want: "bound", strict: true, lastSeq: seq(5, 5)},
		{name: "empty plan keeps the mark", mark: strictPlan, pods: []sandboxpolicy.PodBinding{gatePod(sandboxpolicy.Plan{})}, want: "pending", strict: true, lastSeq: seq(5, 5)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, e := newGate(t)
			i := e.last()
			// Every plan's slot is ready, so a wanted pod can bind.
			if err := b.Prepare(ctx, []sandboxpolicy.Plan{strictPlan, strictPlan2, privAuditPlan}); err != nil {
				t.Fatal(err)
			}
			mustMark(t, b, tt.mark, seq(5, 5))
			if tt.bound {
				if err := b.EnsurePodBound(ctx, "u"); err != nil {
					t.Fatal(err)
				}
			}
			pods := append([]sandboxpolicy.PodBinding{other}, tt.pods...)
			var err error
			if tt.seq == nil {
				err = b.BindPods(ctx, pods)
			} else {
				err = b.BindPodsAt(ctx, pods, *tt.seq)
			}
			if tt.stale != errors.Is(err, sandboxpolicy.ErrStaleSequence) || (!tt.stale && err != nil) {
				t.Fatalf("bind: %v, stale %v", err, tt.stale)
			}
			if tt.stale && !strings.Contains(err.Error(), "pod ns/u") {
				t.Fatalf("the error names the pod: %v", err)
			}
			if _, ok := i.entries[200]; !ok || b.pods["other"] == nil {
				t.Fatal("the other pod proceeds")
			}
			if len(tt.pods) == 0 && b.absentKept != 1 {
				t.Fatalf("a kept missing pod is counted: %d", b.absentKept)
			}
			p, entry := b.pods["u"], i.entries[podCgroup]
			switch tt.want {
			case "absent":
				if _, ok := i.entries[podCgroup]; ok || p != nil {
					t.Fatalf("removed: record %+v entry %+v", p, entry)
				}
				if _, ok := b.removed[podCgroup]; !ok {
					t.Fatal("the removal's order is kept")
				}
				return
			case "pending":
				if p == nil || !p.pendingMark || entry.Slot != enforcement.PendingSlot || entry.Strict != tt.strict {
					t.Fatalf("pending: record %+v entry %+v", p, entry)
				}
			case "bound":
				if p == nil || p.pendingMark || entry.Slot == enforcement.PendingSlot || b.slots[p.combination] != entry.Slot {
					t.Fatalf("bound: record %+v entry %+v", p, entry)
				}
				policies := b.combinations[p.combination]
				if strictPolicies(policies) != tt.strict {
					t.Fatalf("bound to the class %v, want %v", strictPolicies(policies), tt.strict)
				}
			}
			if !p.sequenced || p.lastSeq != tt.lastSeq {
				t.Fatalf("order %+v, want %v", p, tt.lastSeq)
			}
		})
	}
}

func ptrSeq(config, epoch uint64) *sandboxpolicy.Seq {
	s := seq(config, epoch)
	return &s
}

// An un-selection while the instance is not ready keeps the pending mark
// until the next ready call (pendingUnbind), which removes it without asking
// the order again, even when the next input misses the pod; a pending mark is
// never confused with a pending bind (it has a kernel identity to remove).
func TestBindPodsUnbindsAPendingMarkAtTheNextReadyCall(t *testing.T) {
	ctx := context.Background()
	b, e := newGate(t)
	i := e.last()
	mustMark(t, b, strictPlan, seq(5, 5))
	i.readyErr = errors.New("link detached")
	unselected := gatePod(privPlan("", sandboxpolicy.CompiledPolicy{Identity: sandboxpolicy.PolicyIdentity{UID: "x"}}))
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{unselected}, seq(6, 6)); err != nil {
		t.Fatal(err)
	}
	if p := b.pods["u"]; p == nil || !p.pendingUnbind || p.lastSeq != seq(6, 6) {
		t.Fatalf("kept until ready: %+v", p)
	}
	if _, ok := i.entries[podCgroup]; !ok {
		t.Fatal("the mark stays while the instance is not ready")
	}
	i.readyErr = nil
	if err := b.BindPods(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := i.entries[podCgroup]; ok || b.pods["u"] != nil {
		t.Fatal("the next ready call removes the mark")
	}
	if err := b.MarkPod(ctx, gatePod(strictPlan), seq(5, 5)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
		t.Fatalf("a mark older than the removal: %v", err)
	}
}

// UnmarkPod removes a start gate pod only at a strictly newer sequence, keeps
// the removal's order (a stale mark or bind is refused after it), and never
// removes a record main bound.
func TestUnmarkPod(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name   string
		seq    sandboxpolicy.Seq
		bound  bool
		remove bool
	}{
		{name: "newer", seq: seq(6, 6), remove: true},
		{name: "newer, bound", seq: seq(5, 6), bound: true, remove: true},
		{name: "equal", seq: seq(5, 5)},
		{name: "older", seq: seq(4, 4)},
		{name: "incomparable", seq: seq(6, 4)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, e := newGate(t)
			mustMark(t, b, strictPlan, seq(5, 5))
			if tt.bound {
				if err := b.EnsurePodBound(ctx, "u"); err != nil {
					t.Fatal(err)
				}
			}
			err := b.UnmarkPod(ctx, "u", podCgroup, tt.seq)
			_, entry := e.last().entries[podCgroup]
			if tt.remove != (err == nil) || tt.remove == entry || tt.remove == (b.pods["u"] != nil) {
				t.Fatalf("UnmarkPod: %v, entry %v record %+v", err, entry, b.pods["u"])
			}
			if !tt.remove && !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
				t.Fatalf("a refusal is ErrStaleSequence: %v", err)
			}
			if tt.remove {
				if err := b.MarkPod(ctx, gatePod(strictPlan), seq(5, 5)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
					t.Fatalf("a mark older than the removal: %v", err)
				}
				if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}, seq(5, 5)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) || b.pods["u"] != nil {
					t.Fatalf("a bind older than the removal: %v", err)
				}
			}
		})
	}
	// Copilot #1162 4790439927: Unbind fails after deleting the entry. The
	// unmark stays pending at its sequence, status never confirms the pod,
	// an older classification is stale, and a newer take-back binds again.
	failedUnmark := func(t *testing.T) (*PrivilegeBackend, *gateInstance) {
		b, e := newGate(t)
		i := e.last()
		mustMark(t, b, strictPlan, seq(5, 5))
		if err := b.EnsurePodBound(ctx, "u"); err != nil {
			t.Fatal(err)
		}
		i.unbindErr = errors.New("forget creds")
		if err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)); err == nil {
			t.Fatal("the unbind fails")
		}
		i.unbindErr = nil
		if p := b.pods["u"]; p == nil || !p.pendingUnbind || !p.bindPending || p.lastSeq != seq(6, 6) {
			t.Fatalf("record %+v", p)
		}
		if confirmed, _ := b.BoundPodPlans(); len(confirmed) != 0 {
			t.Fatal("no entry: never confirmed")
		}
		return b, i
	}
	t.Run("a failed unbind, retried", func(t *testing.T) {
		b, i := failedUnmark(t)
		if err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)); err != nil || b.pods["u"] != nil {
			t.Fatalf("the retry: %v %+v", err, b.pods["u"])
		}
		if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}, seq(5, 5)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
			t.Fatalf("an older classification: %v", err)
		}
		if _, ok := i.entries[podCgroup]; ok || b.pods["u"] != nil {
			t.Fatal("removed")
		}
	})
	t.Run("a failed unbind, taken back", func(t *testing.T) {
		b, i := failedUnmark(t)
		if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}, seq(7, 7)); err != nil {
			t.Fatal(err)
		}
		key, _ := Combination(strictPlan)
		if entry, ok := i.entries[podCgroup]; !ok || entry.Slot != b.slots[key] {
			t.Fatalf("the take-back binds again: %+v %v", entry, ok)
		}
		if c := b.ConfirmPod("u", podCgroup, strictPlan); c.State != sandboxpolicy.PodSectionConfirmed {
			t.Fatalf("ConfirmPod %+v", c)
		}
	})
	t.Run("main's record", func(t *testing.T) {
		b, _ := newGate(t)
		if err := b.Prepare(ctx, []sandboxpolicy.Plan{strictPlan}); err != nil {
			t.Fatal(err)
		}
		if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}); err != nil {
			t.Fatal(err)
		}
		if err := b.UnmarkPod(ctx, "u", podCgroup, seq(9, 9)); err == nil || b.pods["u"] == nil {
			t.Fatalf("not a start gate binding: %v", err)
		}
	})
}

// A pod that BindPodsAt binds first is ordered from its sequence: a later
// MarkPod or un-selection at an older sequence is refused.
func TestBindPodsAtSequencesNewRecords(t *testing.T) {
	ctx := context.Background()
	b, _ := newGate(t)
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{strictPlan}); err != nil {
		t.Fatal(err)
	}
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}, seq(7, 7)); err != nil {
		t.Fatal(err)
	}
	if p := b.pods["u"]; p == nil || !p.sequenced || p.lastSeq != seq(7, 7) || !p.strict {
		t.Fatalf("record %+v", p)
	}
	if err := b.UnmarkPod(ctx, "u", podCgroup, seq(7, 7)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
		t.Fatalf("an equal un-selection: %v", err)
	}
}

// A failed move of a sequenced pod records the target as a failed bind (not a
// mark): status reports it faulted, never the new plan as confirmed, and a
// later bind binds the target.
func TestFailedSequencedMoveRecordsTheTarget(t *testing.T) {
	ctx := context.Background()
	b, e := newGate(t)
	i := e.last()
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{strictPlan, privAuditPlan}); err != nil {
		t.Fatal(err)
	}
	mustMark(t, b, privAuditPlan, seq(5, 5))
	if err := b.EnsurePodBound(ctx, "u"); err != nil {
		t.Fatal(err)
	}
	moved := testPodBinding("u", podCgroup+1, strictPlan)
	i.bindErr = map[uint64]error{podCgroup + 1: errors.New("map full")}
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{moved}, seq(6, 6)); err == nil {
		t.Fatal("the bind fails")
	}
	key, _ := Combination(strictPlan)
	p := b.pods["u"]
	if p.pendingMark || !p.bindPending || p.combination != key || !p.strict || p.pod.CgroupID != podCgroup+1 {
		t.Fatalf("record %+v", p)
	}
	if confirmed, faulted := b.BoundPodPlans(); len(confirmed) != 0 || len(faulted) != 1 {
		t.Fatalf("status: confirmed %d faulted %d", len(confirmed), len(faulted))
	}
	if c := b.ConfirmPod("u", podCgroup+1, strictPlan); c.State == sandboxpolicy.PodSectionConfirmed {
		t.Fatalf("ConfirmPod %+v", c)
	}
	i.bindErr = nil
	if err := b.EnsurePodBound(ctx, "u"); err != nil {
		t.Fatal(err)
	}
	if entry := i.entries[podCgroup+1]; entry.Slot != b.slots[key] {
		t.Fatalf("the target is bound: %+v", entry)
	}
	if c := b.ConfirmPod("u", podCgroup+1, strictPlan); c.State != sandboxpolicy.PodSectionConfirmed {
		t.Fatalf("ConfirmPod %+v", c)
	}
}

// Copilot #1162 4790439711: a failed move records its target at the move's
// sequence, so an older loosening is stale after the target is bound.
func TestFailedSequencedMoveKeepsItsSequence(t *testing.T) {
	ctx := context.Background()
	b, e := newGate(t)
	i := e.last()
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{strictPlan, privAuditPlan}); err != nil {
		t.Fatal(err)
	}
	mustMark(t, b, strictPlan, seq(5, 5))
	if err := b.EnsurePodBound(ctx, "u"); err != nil {
		t.Fatal(err)
	}
	i.bindErr = map[uint64]error{podCgroup + 1: errors.New("map full")}
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{testPodBinding("u", podCgroup+1, strictPlan)}, seq(9, 9)); err == nil {
		t.Fatal("the bind fails")
	}
	if p := b.pods["u"]; !p.bindPending || p.lastSeq != seq(9, 9) {
		t.Fatalf("record %+v", p)
	}
	i.bindErr = nil
	if err := b.EnsurePodBound(ctx, "u"); err != nil {
		t.Fatal(err)
	}
	err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{testPodBinding("u", podCgroup+1, privAuditPlan)}, seq(6, 6))
	key, _ := Combination(strictPlan)
	if !errors.Is(err, sandboxpolicy.ErrStaleSequence) || b.pods["u"].combination != key {
		t.Fatalf("an older Audit classification: %v %+v", err, b.pods["u"])
	}
}

// Lead follow-up to Copilot #1162 (BindPods removal path): Unbind fails after
// deleting the entry. The removal stays pending at its sequence, status never
// confirms the pod, and an older classification is stale (the next call
// completes the removal).
func TestBindPodsFailedUnbindStaysPending(t *testing.T) {
	ctx := context.Background()
	b, e := newGate(t)
	i := e.last()
	mustMark(t, b, strictPlan, seq(5, 5))
	if err := b.EnsurePodBound(ctx, "u"); err != nil {
		t.Fatal(err)
	}
	unselected := gatePod(privPlan("", sandboxpolicy.CompiledPolicy{Identity: sandboxpolicy.PolicyIdentity{UID: "x"}, Mode: api.ModeEnforce}))
	i.unbindErr = errors.New("forget creds")
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{unselected}, seq(6, 6)); err == nil {
		t.Fatal("the unbind fails")
	}
	i.unbindErr = nil
	if p := b.pods["u"]; p == nil || !p.pendingUnbind || !p.bindPending || p.lastSeq != seq(6, 6) {
		t.Fatalf("record %+v", p)
	}
	if confirmed, _ := b.BoundPodPlans(); len(confirmed) != 0 {
		t.Fatal("no entry: never confirmed")
	}
	if c := b.ConfirmPod("u", podCgroup, strictPlan); c.State == sandboxpolicy.PodSectionConfirmed {
		t.Fatalf("ConfirmPod %+v", c)
	}
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}, seq(5, 5)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
		t.Fatalf("an older classification: %v", err)
	}
	if _, ok := i.entries[podCgroup]; ok || b.pods["u"] != nil {
		t.Fatalf("the pending removal completes: %+v", b.pods["u"])
	}
}

// A take-back of a failed BindPods removal binds again.
func TestBindPodsFailedUnbindTakenBack(t *testing.T) {
	ctx := context.Background()
	b, e := newGate(t)
	i := e.last()
	mustMark(t, b, strictPlan, seq(5, 5))
	if err := b.EnsurePodBound(ctx, "u"); err != nil {
		t.Fatal(err)
	}
	unselected := gatePod(privPlan("", sandboxpolicy.CompiledPolicy{Identity: sandboxpolicy.PolicyIdentity{UID: "x"}, Mode: api.ModeEnforce}))
	i.unbindErr = errors.New("forget creds")
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{unselected}, seq(6, 6)); err == nil {
		t.Fatal("the unbind fails")
	}
	i.unbindErr = nil
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}, seq(7, 7)); err != nil {
		t.Fatal(err)
	}
	key, _ := Combination(strictPlan)
	if entry, ok := i.entries[podCgroup]; !ok || entry.Slot != b.slots[key] {
		t.Fatalf("the take-back binds again: %+v %v", entry, ok)
	}
	if c := b.ConfirmPod("u", podCgroup, strictPlan); c.State != sandboxpolicy.PodSectionConfirmed {
		t.Fatalf("ConfirmPod %+v", c)
	}
}

// Lead follow-up to Copilot #1162 (move path): the unbind of a moving pod's
// old cgroup fails, before or after deleting its entry. The old cgroup stays
// tracked (oldPod), the target is a failed bind at the move's sequence, the
// pod is never confirmed and binds nothing until a retry (BindPods or
// EnsurePodBound) removes the old cgroup; then the target is bound and
// confirmed.
func TestFailedMoveUnbindKeepsTheOldCgroup(t *testing.T) {
	ctx := context.Background()
	key, _ := Combination(strictPlan)
	moved := testPodBinding("u", podCgroup+1, strictPlan)
	for _, before := range []bool{true, false} {
		for _, retry := range []string{"BindPods", "EnsurePodBound"} {
			t.Run(fmt.Sprintf("before the delete %v, retried by %s", before, retry), func(t *testing.T) {
				b, e := newGate(t)
				i := e.last()
				mustMark(t, b, strictPlan, seq(5, 5))
				if err := b.EnsurePodBound(ctx, "u"); err != nil {
					t.Fatal(err)
				}
				fail := func(err error) {
					if before {
						i.unbindBeforeErr = err
					} else {
						i.unbindErr = err
					}
				}
				fail(errors.New("unbind"))
				if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{moved}, seq(9, 9)); err == nil {
					t.Fatal("the unbind fails")
				}
				p := b.pods["u"]
				if p == nil || p.oldPod == nil || p.oldPod.CgroupID != podCgroup || p.pod.CgroupID != podCgroup+1 || !p.bindPending || p.lastSeq != seq(9, 9) {
					t.Fatalf("record %+v", p)
				}
				if _, ok := i.entries[podCgroup]; ok != before {
					t.Fatalf("the old entry: %v", ok)
				}
				// While the old cgroup's unbind fails, nothing binds the target.
				if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{moved}, seq(9, 9)); err == nil {
					t.Fatal("the retry fails too")
				}
				if err := b.EnsurePodBound(ctx, "u"); err == nil {
					t.Fatal("EnsurePodBound fails too")
				}
				if i.binds[podCgroup+1] != 0 || b.pods["u"].oldPod == nil {
					t.Fatalf("the target is bound before the old cgroup goes: %+v", b.pods["u"])
				}
				if confirmed, _ := b.BoundPodPlans(); len(confirmed) != 0 {
					t.Fatal("never confirmed while the old cgroup's unbind is pending")
				}
				if c := b.ConfirmPod("u", podCgroup+1, strictPlan); c.State == sandboxpolicy.PodSectionConfirmed {
					t.Fatalf("ConfirmPod %+v", c)
				}
				fail(nil)
				var err error
				if retry == "BindPods" {
					err = b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{moved}, seq(9, 9))
				} else {
					err = b.EnsurePodBound(ctx, "u")
				}
				if err != nil {
					t.Fatal(err)
				}
				if _, ok := i.entries[podCgroup]; ok {
					t.Fatal("the old cgroup's entry goes")
				}
				if p := b.pods["u"]; p.oldPod != nil || i.entries[podCgroup+1].Slot != b.slots[key] {
					t.Fatalf("the target is bound: %+v %+v", p, i.entries[podCgroup+1])
				}
				if c := b.ConfirmPod("u", podCgroup+1, strictPlan); c.State != sandboxpolicy.PodSectionConfirmed {
					t.Fatalf("ConfirmPod %+v", c)
				}
				if confirmed, _ := b.BoundPodPlans(); len(confirmed) != 1 {
					t.Fatal("confirmed once both succeeded")
				}
			})
		}
	}
}

// A release while the old cgroup's unbind fails keeps the old cgroup
// tracked: the next ready call removes both.
func TestFailedMoveReleaseWaitsForTheOldCgroup(t *testing.T) {
	ctx := context.Background()
	b, e := newGate(t)
	i := e.last()
	mustMark(t, b, strictPlan, seq(5, 5))
	if err := b.EnsurePodBound(ctx, "u"); err != nil {
		t.Fatal(err)
	}
	i.unbindBeforeErr = errors.New("unbind")
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{testPodBinding("u", podCgroup+1, strictPlan)}, seq(9, 9)); err == nil {
		t.Fatal("the unbind fails")
	}
	if err := b.ReleasePod(ctx, "u", podCgroup+1); err == nil {
		t.Fatal("the old cgroup's unbind fails again")
	}
	if p := b.pods["u"]; p == nil || p.oldPod == nil || !p.released {
		t.Fatalf("the old cgroup stays tracked: %+v", p)
	}
	if err := b.BindPods(ctx, nil); err == nil || b.pods["u"] == nil {
		t.Fatalf("still failing: %v", err)
	}
	i.unbindBeforeErr = nil
	if err := b.BindPods(ctx, nil); err != nil || b.pods["u"] != nil {
		t.Fatalf("removed: %v %+v", err, b.pods["u"])
	}
	if len(i.entries) != 0 {
		t.Fatalf("no entry is left: %v", i.entries)
	}
}

// Review b HIGH-1 (rev-b's repro): an unmark whose Unbind fails before the
// delete owes that unbind (oldPod). A take-back whose bind fails, and a newer
// unmark, never strand the kernel entry: the record stays until an unbind
// succeeds, and then the sweep frees the slot.
func TestOwedUnbindIsNeverStranded(t *testing.T) {
	ctx := context.Background()
	for _, recovered := range []bool{false, true} {
		t.Run(fmt.Sprintf("unbind recovered before the take-back %v", recovered), func(t *testing.T) {
			b, e := newGate(t)
			i := e.last()
			mustMark(t, b, strictPlan, seq(5, 5))
			if err := b.EnsurePodBound(ctx, "u"); err != nil {
				t.Fatal(err)
			}
			i.unbindBeforeErr = errors.New("unbind")
			if err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)); err == nil {
				t.Fatal("the unbind fails")
			}
			if p := b.pods["u"]; p == nil || p.oldPod == nil || p.oldPod.CgroupID != podCgroup {
				t.Fatalf("the unbind is owed: %+v", p)
			}
			if recovered {
				i.unbindBeforeErr = nil
			}
			i.bindErr = map[uint64]error{podCgroup: errors.New("map full")}
			if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}, seq(7, 7)); err == nil {
				t.Fatal("the take-back fails")
			}
			if _, ok := i.entries[podCgroup]; ok == recovered {
				t.Fatalf("the entry: %v (the owed unbind goes first)", ok)
			}
			if confirmed, _ := b.BoundPodPlans(); len(confirmed) != 0 {
				t.Fatal("never confirmed")
			}
			err := b.UnmarkPod(ctx, "u", podCgroup, seq(8, 8))
			if !recovered {
				if err == nil || b.pods["u"] == nil || b.pods["u"].oldPod == nil {
					t.Fatalf("the record stays while its unbind is owed: %v %+v", err, b.pods["u"])
				}
				i.unbindBeforeErr = nil
				err = b.UnmarkPod(ctx, "u", podCgroup, seq(8, 8))
			}
			if err != nil || b.pods["u"] != nil {
				t.Fatalf("removed: %v %+v", err, b.pods["u"])
			}
			if _, ok := i.entries[podCgroup]; ok || len(b.slots) != 0 {
				t.Fatalf("nothing is stranded: entry %v slots %v", ok, b.slots)
			}
		})
	}
}

// The moved variant: a take-back that moves the pod to a new cgroup removes
// the owed entry of the old cgroup before it binds the new one.
func TestOwedUnbindMovedTakeBack(t *testing.T) {
	ctx := context.Background()
	key, _ := Combination(strictPlan)
	moved := testPodBinding("u", podCgroup+1, strictPlan)
	b, e := newGate(t)
	i := e.last()
	mustMark(t, b, strictPlan, seq(5, 5))
	if err := b.EnsurePodBound(ctx, "u"); err != nil {
		t.Fatal(err)
	}
	i.unbindBeforeErr = errors.New("unbind")
	if err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)); err == nil {
		t.Fatal("the unbind fails")
	}
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{moved}, seq(7, 7)); err == nil {
		t.Fatal("the owed unbind fails again")
	}
	if _, ok := i.entries[podCgroup]; !ok || i.binds[podCgroup+1] != 0 || b.pods["u"].oldPod == nil {
		t.Fatalf("nothing binds before the owed unbind: %+v", b.pods["u"])
	}
	i.unbindBeforeErr = nil
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{moved}, seq(7, 7)); err != nil {
		t.Fatal(err)
	}
	if _, ok := i.entries[podCgroup]; ok {
		t.Fatal("the old cgroup's entry is not stranded")
	}
	if entry := i.entries[podCgroup+1]; entry.Slot != b.slots[key] {
		t.Fatalf("the new cgroup is bound: %+v", entry)
	}
	if c := b.ConfirmPod("u", podCgroup+1, strictPlan); c.State != sandboxpolicy.PodSectionConfirmed {
		t.Fatalf("ConfirmPod %+v", c)
	}
}

// Copilot #1162 round 3 (a): after an unmark at (9,9), main's sequence-less
// BindPods binds the cgroup again (never refused), but the record keeps the
// removal's order: an older Audit classification at (6,6) cannot loosen it,
// and a newer one can.
func TestMainRebindKeepsTheRemovalOrder(t *testing.T) {
	ctx := context.Background()
	b, e := newGate(t)
	i := e.last()
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{strictPlan, privAuditPlan}); err != nil {
		t.Fatal(err)
	}
	mustMark(t, b, strictPlan, seq(5, 5))
	if err := b.EnsurePodBound(ctx, "u"); err != nil {
		t.Fatal(err)
	}
	if err := b.UnmarkPod(ctx, "u", podCgroup, seq(9, 9)); err != nil {
		t.Fatal(err)
	}
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}); err != nil {
		t.Fatal(err)
	}
	strictKey, _ := Combination(strictPlan)
	if p := b.pods["u"]; p == nil || p.combination != strictKey || i.entries[podCgroup].Slot != b.slots[strictKey] {
		t.Fatalf("main binds the pod again: %+v", p)
	}
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(privAuditPlan)}, seq(6, 6)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
		t.Fatalf("an Audit classification older than the removal: %v", err)
	}
	if p := b.pods["u"]; p.combination != strictKey || i.entries[podCgroup].Slot != b.slots[strictKey] {
		t.Fatalf("the Strict binding stays: %+v", p)
	}
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(privAuditPlan)}, seq(10, 10)); err != nil {
		t.Fatal(err)
	}
	auditKey, _ := Combination(privAuditPlan)
	if p := b.pods["u"]; p.combination != auditKey {
		t.Fatalf("a newer classification applies: %+v", p)
	}
}

// Copilot #1162 round 3 (b): a delayed ReleasePod for an older sandbox's
// cgroup leaves the pod's current record and binding; a release of the
// current cgroup removes it.
func TestReleasePodOfAnOlderCgroup(t *testing.T) {
	ctx := context.Background()
	b, e := newGate(t)
	i := e.last()
	if err := b.MarkPod(ctx, testPodBinding("u", podCgroup+1, strictPlan), seq(5, 5)); err != nil {
		t.Fatal(err)
	}
	if err := b.EnsurePodBound(ctx, "u"); err != nil {
		t.Fatal(err)
	}
	if err := b.ReleasePod(ctx, "u", podCgroup); err != nil {
		t.Fatal(err)
	}
	if p := b.pods["u"]; p == nil || p.pendingUnbind || p.released {
		t.Fatalf("the current record stays: %+v", p)
	}
	if _, ok := i.entries[podCgroup+1]; !ok {
		t.Fatal("the current binding stays")
	}
	if c := b.ConfirmPod("u", podCgroup+1, strictPlan); c.State != sandboxpolicy.PodSectionConfirmed {
		t.Fatalf("ConfirmPod %+v", c)
	}
	if err := b.ReleasePod(ctx, "u", podCgroup+1); err != nil || b.pods["u"] != nil {
		t.Fatalf("its own release: %v %+v", err, b.pods["u"])
	}
	if _, ok := i.entries[podCgroup+1]; ok {
		t.Fatal("released")
	}
}

// gateStrictAudit is an Audit plan whose start gate class is Strict
// (GateStrict: an Audit policy with an enforce override).
func gateStrictAudit() sandboxpolicy.Plan {
	p := privPlan("", auditPolicy("audit"))
	p.GateStrict = map[string]bool{"privilege": true}
	return p
}

// Copilot #1165 4792384813: an Audit plan that GateStrict names marks the pod
// Strict; ConfirmPod reports Strict; the record stays Strict across a
// refresh and once bound. Losing GateStrict is a loosening: refused without a
// sequence or at an equal one, applied at a newer one.
func TestGateStrictMarksStrict(t *testing.T) {
	ctx := context.Background()
	b, e := newGate(t)
	i := e.last()
	gs := gateStrictAudit()
	mustMark(t, b, gs, seq(5, 5))
	if entry := i.entries[podCgroup]; entry.Slot != enforcement.PendingSlot || !entry.Strict || !b.pods["u"].strict {
		t.Fatalf("a Strict pending mark: %+v %+v", entry, b.pods["u"])
	}
	if c := b.ConfirmPod("u", podCgroup, gs); c.State != sandboxpolicy.PodSectionPending || !c.Strict {
		t.Fatalf("ConfirmPod %+v", c)
	}
	if c := b.ConfirmPod("u", podCgroup, privAuditPlan); c.State == sandboxpolicy.PodSectionPending {
		t.Fatalf("an Audit plan never reads the Strict mark as its own: %+v", c)
	}
	// A refresh with the same class keeps it; main's BindPods (no
	// GateStrict, no sequence) and an equal Audit classification cannot
	// lower it. (A pending mark's refresh is sequence-neutral: lastSeq
	// stays (5,5).)
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(gs)}, seq(6, 6)); err != nil {
		t.Fatal(err)
	}
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{gatePod(privAuditPlan)}); err != nil {
		t.Fatal(err)
	}
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(privAuditPlan)}, seq(5, 5)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
		t.Fatalf("losing GateStrict at an equal sequence: %v", err)
	}
	if err := b.MarkPod(ctx, gatePod(privAuditPlan), seq(5, 5)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
		t.Fatalf("an Audit mark at an equal sequence: %v", err)
	}
	if entry := i.entries[podCgroup]; !entry.Strict || !b.pods["u"].strict {
		t.Fatalf("still Strict: %+v", entry)
	}
	// Bound to its plan's slot (the policy keeps its Audit mode there):
	// the record's class stays Strict.
	if err := b.EnsurePodBound(ctx, "u"); err != nil {
		t.Fatal(err)
	}
	key, _ := Combination(gs)
	if !b.class(b.pods["u"]) || i.strictSlots[b.slots[key]] {
		t.Fatalf("a Strict record on an Audit slot: class %v slot strict %v", b.class(b.pods["u"]), i.strictSlots[b.slots[key]])
	}
	if c := b.ConfirmPod("u", podCgroup, gs); c.State != sandboxpolicy.PodSectionConfirmed || !c.Strict {
		t.Fatalf("ConfirmPod %+v", c)
	}
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(gs)}, seq(7, 7)); err != nil || !b.class(b.pods["u"]) {
		t.Fatalf("a refresh keeps it Strict: %v", err)
	}
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(privAuditPlan)}, seq(7, 7)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) || !b.class(b.pods["u"]) {
		t.Fatalf("losing GateStrict at an equal sequence, bound: %v", err)
	}
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(privAuditPlan)}, seq(8, 8)); err != nil || b.class(b.pods["u"]) {
		t.Fatalf("a newer classification without GateStrict loosens it: %v", err)
	}
}

// rev-a (gatestrict-review-s4, MEDIUM): GateStrict alone changes the class.
// The same policies with GateStrict going false to true at a newer sequence
// rewrite an Audit pending mark Strict (BindPodsAt, and MarkPod), and raise a
// bound record's class; going back to false needs a newer sequence again.
func TestGateStrictAloneIsAChange(t *testing.T) {
	ctx := context.Background()
	for _, via := range []string{"BindPodsAt", "MarkPod"} {
		t.Run(via, func(t *testing.T) {
			b, e := newGate(t)
			i := e.last()
			mustMark(t, b, privAuditPlan, seq(5, 5))
			if i.entries[podCgroup].Strict {
				t.Fatal("an Audit pending mark")
			}
			gs := gateStrictAudit()
			var err error
			if via == "BindPodsAt" {
				err = b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(gs)}, seq(6, 6))
			} else {
				err = b.MarkPod(ctx, gatePod(gs), seq(6, 6))
			}
			if err != nil {
				t.Fatal(err)
			}
			if entry := i.entries[podCgroup]; entry.Slot != enforcement.PendingSlot || !entry.Strict || !b.pods["u"].strict || b.pods["u"].lastSeq != seq(6, 6) {
				t.Fatalf("a Strict pending mark at (6,6): %+v %+v", entry, b.pods["u"])
			}
			if c := b.ConfirmPod("u", podCgroup, gs); c.State != sandboxpolicy.PodSectionPending || !c.Strict {
				t.Fatalf("ConfirmPod %+v", c)
			}
			if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(privAuditPlan)}, seq(6, 6)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) || !i.entries[podCgroup].Strict {
				t.Fatalf("GateStrict lost at an equal sequence: %v", err)
			}
			if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(privAuditPlan)}, seq(7, 7)); err != nil || i.entries[podCgroup].Strict {
				t.Fatalf("GateStrict lost at a newer sequence: %v %+v", err, i.entries[podCgroup])
			}
		})
	}
	t.Run("bound", func(t *testing.T) {
		b, _ := newGate(t)
		mustMark(t, b, privAuditPlan, seq(5, 5))
		if err := b.EnsurePodBound(ctx, "u"); err != nil {
			t.Fatal(err)
		}
		if b.class(b.pods["u"]) {
			t.Fatal("an Audit record")
		}
		if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(gateStrictAudit())}, seq(6, 6)); err != nil || !b.class(b.pods["u"]) || b.pods["u"].lastSeq != seq(6, 6) {
			t.Fatalf("raised: %v %+v", err, b.pods["u"])
		}
	})
}

// A pod record bound to a GateStrict plan's (Audit) slot has a Strict class:
// it covers an old Strict pending mark of its cgroup (restart.go
// pendingCovered), as a record of an enforce plan does; an Audit plan's
// record does not.
func TestGateStrictRecordCoversAStrictMark(t *testing.T) {
	ctx := context.Background()
	for _, gs := range []bool{true, false} {
		b, _ := newGate(t)
		plan := privAuditPlan
		if gs {
			plan = gateStrictAudit()
		}
		mustMark(t, b, plan, seq(5, 5))
		if err := b.EnsurePodBound(ctx, "u"); err != nil {
			t.Fatal(err)
		}
		if got := b.pendingCovered(podCgroup, true, true); got != gs {
			t.Fatalf("GateStrict %v: a Strict mark covered %v", gs, got)
		}
	}
}

// Copilot #1162 round 4 (4796260725): an in-place heal whose replay of a
// pending mark fails leaves the record bindPending while the old Strict mark
// stays in the kernel (adopted). A move then removes that old cgroup's entry
// (or owes its unbind, oldPod) before it binds the new cgroup: never an
// orphaned mark.
func TestMoveAfterAFailedReplayUnbindsTheOldCgroup(t *testing.T) {
	ctx := context.Background()
	key, _ := Combination(strictPlan)
	moved := testPodBinding("u", podCgroup+1, strictPlan)
	for _, unbindFails := range []bool{false, true} {
		t.Run(fmt.Sprintf("unbind fails %v", unbindFails), func(t *testing.T) {
			b, e := newGate(t)
			mustMark(t, b, strictPlan, seq(5, 5))
			e.last().readyErr = errors.New("link detached")
			e.onStart = func(i *gateInstance) { i.bindErr = map[uint64]error{podCgroup: errors.New("map full")} }
			if err := b.Prepare(ctx, nil); err != nil {
				t.Fatal(err)
			}
			i := e.last()
			if p := b.pods["u"]; !p.bindPending || !p.pendingMark || !i.adopted[podCgroup] || !i.entries[podCgroup].Strict {
				t.Fatalf("a failed replay keeps the adopted Strict mark: %+v %v", p, i.adopted[podCgroup])
			}
			i.bindErr = nil
			if _, ok := b.slots[key]; !ok {
				t.Fatal("the mark's plan slot is published")
			}
			if unbindFails {
				i.unbindBeforeErr = errors.New("unbind")
				if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{moved}, seq(6, 6)); err == nil {
					t.Fatal("the old cgroup's unbind fails")
				}
				p := b.pods["u"]
				if p.oldPod == nil || p.oldPod.CgroupID != podCgroup || i.binds[podCgroup+1] != 0 {
					t.Fatalf("the old cgroup's unbind is owed: %+v", p)
				}
				if _, ok := i.entries[podCgroup]; !ok {
					t.Fatal("the old mark stays until its unbind succeeds")
				}
				i.unbindBeforeErr = nil
			}
			if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{moved}, seq(6, 6)); err != nil {
				t.Fatal(err)
			}
			if _, ok := i.entries[podCgroup]; ok {
				t.Fatalf("an orphaned mark on the old cgroup: %+v", i.entries[podCgroup])
			}
			if entry := i.entries[podCgroup+1]; entry.Slot != b.slots[key] || b.pods["u"].oldPod != nil {
				t.Fatalf("the new cgroup is bound: %+v %+v", entry, b.pods["u"])
			}
		})
	}
}

// rev-b on Copilot #1162 round 4: the same cgroup ID under another path is
// not a move (an in-place update): the record keeps the identity the kernel
// holds, nothing is unbound, and the Strict mark stays through a failing
// bind.
func TestSameCgroupIDOtherPathIsNotAMove(t *testing.T) {
	ctx := context.Background()
	key, _ := Combination(strictPlan)
	b, e := newGate(t)
	mustMark(t, b, strictPlan, seq(5, 5))
	e.last().readyErr = errors.New("link detached")
	e.onStart = func(i *gateInstance) { i.bindErr = map[uint64]error{podCgroup: errors.New("map full")} }
	if err := b.Prepare(ctx, nil); err != nil {
		t.Fatal(err)
	}
	i := e.last()
	if !i.adopted[podCgroup] || !i.entries[podCgroup].Strict || !b.pods["u"].bindPending {
		t.Fatalf("a failed replay keeps the adopted Strict mark: %+v", b.pods["u"])
	}
	renamed := gatePod(strictPlan)
	renamed.CgroupPath = "/kubepods/renamed"
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{renamed}, seq(6, 6)); err == nil {
		t.Fatal("the bind fails")
	}
	if entry, ok := i.entries[podCgroup]; !ok || !entry.Strict {
		t.Fatalf("the live cgroup's Strict mark stays: %+v %v", entry, ok)
	}
	if p := b.pods["u"]; p.pod.CgroupPath != "/kubepods/podu" || p.oldPod != nil {
		t.Fatalf("the record keeps the kernel's identity: %+v", p)
	}
	i.bindErr = nil
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{renamed}, seq(6, 6)); err != nil {
		t.Fatal(err)
	}
	if entry := i.entries[podCgroup]; entry.Slot != b.slots[key] || entry.Container.CgroupPath != "/kubepods/podu" {
		t.Fatalf("bound in place: %+v", entry)
	}
}

// Copilot #1162 round 5 (4796520178): a move to a cgroup that a newer write
// removed is refused at an older sequence before anything of the source is
// touched (its Strict binding and record stay), and applies at a newer one.
// Main's sequence-less move there keeps the removal's order (as
// TestMainRebindKeepsTheRemovalOrder).
func TestMoveKeepsTheTargetsRemovalOrder(t *testing.T) {
	ctx := context.Background()
	key, _ := Combination(strictPlan)
	target := testPodBinding("u", podCgroup+1, strictPlan)
	t.Run("start gate record", func(t *testing.T) {
		b, e := newGate(t)
		i := e.last()
		if err := b.UnmarkPod(ctx, "u", podCgroup+1, seq(9, 9)); err != nil {
			t.Fatal(err)
		}
		mustMark(t, b, strictPlan, seq(5, 5))
		if err := b.EnsurePodBound(ctx, "u"); err != nil {
			t.Fatal(err)
		}
		if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{target}, seq(6, 6)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
			t.Fatalf("a move older than the target's removal: %v", err)
		}
		if p := b.pods["u"]; p.pod.CgroupID != podCgroup || p.bindPending || p.oldPod != nil || p.lastSeq != seq(5, 5) {
			t.Fatalf("the record stays: %+v", p)
		}
		if entry := i.entries[podCgroup]; entry.Slot != b.slots[key] {
			t.Fatalf("the source binding stays: %+v", entry)
		}
		if _, ok := i.entries[podCgroup+1]; ok {
			t.Fatal("the removed target is not bound")
		}
		if c := b.ConfirmPod("u", podCgroup, strictPlan); c.State != sandboxpolicy.PodSectionConfirmed {
			t.Fatalf("ConfirmPod %+v", c)
		}
		if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{target}, seq(10, 10)); err != nil {
			t.Fatal(err)
		}
		if _, ok := i.entries[podCgroup]; ok || i.entries[podCgroup+1].Slot != b.slots[key] {
			t.Fatalf("a newer move applies: %+v", i.entries)
		}
		if _, ok := b.removed[podCgroup+1]; ok {
			t.Fatal("the target's removal order is superseded by the record")
		}
	})
	t.Run("main's sequence-less move", func(t *testing.T) {
		b, _ := newGate(t)
		if err := b.Prepare(ctx, []sandboxpolicy.Plan{strictPlan, privAuditPlan}); err != nil {
			t.Fatal(err)
		}
		if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}); err != nil || b.pods["u"].sequenced {
			t.Fatalf("main's record: %v", err)
		}
		b.rememberRemoval(podCgroup+1, seq(9, 9))
		if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{target}); err != nil {
			t.Fatal(err)
		}
		if p := b.pods["u"]; p.pod.CgroupID != podCgroup+1 || !p.sequenced || p.lastSeq != seq(9, 9) {
			t.Fatalf("main's move keeps the target's removal order: %+v", p)
		}
		audit := testPodBinding("u", podCgroup+1, privAuditPlan)
		if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{audit}, seq(6, 6)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) || b.pods["u"].combination != key {
			t.Fatalf("an older Audit classification: %v", err)
		}
	})
}

// Copilot #1162 round 6 (4796683363, rev-b LOW-1): main's sequence-less move
// of an Audit record at (5,5) to a Strict plan on a cgroup removed at (9,9)
// keeps both bounds (their join), for a moved record and for a failed target;
// with incomparable bounds, only a write newer than both applies.
func TestMoveMergesBothOrderBounds(t *testing.T) {
	ctx := context.Background()
	strictKey, _ := Combination(strictPlan)
	setup := func(t *testing.T, source, removal sandboxpolicy.Seq, bindFails bool) (*PrivilegeBackend, *gateInstance) {
		b, e := newGate(t)
		i := e.last()
		if err := b.Prepare(ctx, []sandboxpolicy.Plan{strictPlan, privAuditPlan}); err != nil {
			t.Fatal(err)
		}
		mustMark(t, b, privAuditPlan, source)
		if err := b.EnsurePodBound(ctx, "u"); err != nil {
			t.Fatal(err)
		}
		b.rememberRemoval(podCgroup+1, removal)
		if bindFails {
			i.bindErr = map[uint64]error{podCgroup + 1: errors.New("map full")}
		}
		err := b.BindPods(ctx, []sandboxpolicy.PodBinding{testPodBinding("u", podCgroup+1, strictPlan)})
		if bindFails != (err != nil) {
			t.Fatalf("the move: %v", err)
		}
		i.bindErr = nil
		if p := b.pods["u"]; p.pod.CgroupID != podCgroup+1 || p.combination != strictKey || p.bindPending != bindFails {
			t.Fatalf("moved: %+v", p)
		}
		return b, i
	}
	audit := testPodBinding("u", podCgroup+1, privAuditPlan)
	for _, bindFails := range []bool{false, true} {
		t.Run(fmt.Sprintf("(5,5) to a removal at (9,9), bind fails %v", bindFails), func(t *testing.T) {
			b, _ := setup(t, seq(5, 5), seq(9, 9), bindFails)
			if p := b.pods["u"]; p.lastSeq != seq(9, 9) {
				t.Fatalf("the moved record keeps the removal's bound: %+v", p.lastSeq)
			}
			if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{audit}, seq(6, 6)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) || b.pods["u"].combination != strictKey {
				t.Fatalf("an Audit update at (6,6), older than the removal: %v", err)
			}
			if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{audit}, seq(10, 10)); err != nil || b.pods["u"].combination == strictKey {
				t.Fatalf("a newer one applies: %v", err)
			}
		})
	}
	t.Run("incomparable bounds", func(t *testing.T) {
		b, _ := setup(t, seq(5, 9), seq(9, 5), false)
		if p := b.pods["u"]; p.lastSeq != seq(9, 9) {
			t.Fatalf("the join of both bounds: %+v", p.lastSeq)
		}
		for _, s := range []sandboxpolicy.Seq{seq(6, 9), seq(9, 6), seq(9, 9)} {
			if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{audit}, s); !errors.Is(err, sandboxpolicy.ErrStaleSequence) || b.pods["u"].combination != strictKey {
				t.Fatalf("an Audit update at %v, not newer than both: %v", s, err)
			}
		}
		if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{audit}, seq(10, 10)); err != nil || b.pods["u"].combination == strictKey {
			t.Fatalf("newer than both: %v", err)
		}
	})
}

// Copilot #1162 round 8, the bind path: an Audit bind (main's BindPods, or a
// refresh's BindPodsAt) of a cgroup that holds a previous run's Strict
// pending mark is refused while no proof retires the mark, as an Audit
// MarkPod is: the mark stays. With the proof, the pod binds.
func TestAuditBindNeverLowersAnAdoptedStrictMark(t *testing.T) {
	ctx := context.Background()
	auditKey, _ := Combination(privAuditPlan)
	for _, via := range []string{"BindPods", "BindPodsAt"} {
		t.Run(via, func(t *testing.T) {
			b, e := newGate(t)
			i := e.last()
			if err := b.Prepare(ctx, []sandboxpolicy.Plan{privAuditPlan}); err != nil {
				t.Fatal(err)
			}
			adopted := enforcement.Binding{Container: enforcement.ContainerIdentity{Runtime: podRuntime, ID: "u", CgroupID: podCgroup}, Slot: enforcement.PendingSlot, Strict: true, Subtree: true}
			i.entries[podCgroup], i.adopted[podCgroup] = adopted, true
			bind := func() error {
				if via == "BindPods" {
					return b.BindPods(ctx, []sandboxpolicy.PodBinding{gatePod(privAuditPlan)})
				}
				return b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(privAuditPlan)}, seq(1, 1))
			}
			if err := bind(); !errors.Is(err, sandboxpolicy.ErrInheritedStrictMark) || i.entries[podCgroup] != adopted || b.pods["u"] != nil {
				t.Fatalf("the Strict mark stays: %v, entry %+v", err, i.entries[podCgroup])
			}
			b.SetCgroupGone(func(c uint64) bool { return c == podCgroup })
			if err := bind(); err != nil || i.entries[podCgroup].Slot != b.slots[auditKey] {
				t.Fatalf("with the proof, the pod binds: %v %+v", err, i.entries[podCgroup])
			}
		})
	}
	// Owner batch 12: after Synchronize (gate on), a refresh's Audit
	// BindPodsAt at or after its sequence retires the mark; main's
	// sequence-less BindPods is never that proof.
	t.Run("after Synchronize", func(t *testing.T) {
		b, e := newGate(t)
		i := e.last()
		if err := b.Prepare(ctx, []sandboxpolicy.Plan{privAuditPlan}); err != nil {
			t.Fatal(err)
		}
		b.SetStartGate(true)
		adopted := enforcement.Binding{Container: enforcement.ContainerIdentity{Runtime: podRuntime, ID: "u", CgroupID: podCgroup}, Slot: enforcement.PendingSlot, Strict: true, Subtree: true}
		i.entries[podCgroup], i.adopted[podCgroup] = adopted, true
		b.SetNRISynced(1, nil)
		b.SetNRISyncSeq(1, seq(3, 3))
		if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{gatePod(privAuditPlan)}); !errors.Is(err, sandboxpolicy.ErrPolicyEntry) || i.entries[podCgroup] != adopted {
			t.Fatalf("main's sequence-less bind is no proof: %v", err)
		}
		if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(privAuditPlan)}, seq(2, 2)); !errors.Is(err, sandboxpolicy.ErrPolicyEntry) || i.entries[podCgroup] != adopted {
			t.Fatalf("a classification before Synchronize's sequence is no proof: %v", err)
		}
		if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(privAuditPlan)}, seq(3, 4)); err != nil || i.entries[podCgroup].Slot != b.slots[auditKey] {
			t.Fatalf("an Audit classification after Synchronize binds: %v %+v", err, i.entries[podCgroup])
		}
	})
}

// rev-b on Copilot #1162 round 8, LOWs 1-3: the bind path's check of an
// inherited Strict pending mark covers a move target (the source stays), a
// failed entry read and an instance without read-back (both refuse), and is
// silent for a pod that gets no pod bind (its containers started).
func TestAuditBindAdoptedMarkEdges(t *testing.T) {
	ctx := context.Background()
	auditKey, _ := Combination(privAuditPlan)
	strictMark := func(cgroup uint64) enforcement.Binding {
		return enforcement.Binding{Container: enforcement.ContainerIdentity{Runtime: podRuntime, ID: "old", CgroupID: cgroup}, Slot: enforcement.PendingSlot, Strict: true, Subtree: true}
	}
	t.Run("move target", func(t *testing.T) {
		b, e := newGate(t)
		i := e.last()
		if err := b.Prepare(ctx, []sandboxpolicy.Plan{privAuditPlan}); err != nil {
			t.Fatal(err)
		}
		mustMark(t, b, privAuditPlan, seq(5, 5))
		if err := b.EnsurePodBound(ctx, "u"); err != nil {
			t.Fatal(err)
		}
		source := i.entries[podCgroup]
		i.entries[podCgroup+1], i.adopted[podCgroup+1] = strictMark(podCgroup+1), true
		target := testPodBinding("u", podCgroup+1, privAuditPlan)
		if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{target}, seq(6, 6)); !errors.Is(err, sandboxpolicy.ErrPolicyEntry) {
			t.Fatalf("a move onto an inherited Strict mark: %v", err)
		}
		if i.entries[podCgroup] != source || b.pods["u"].pod.CgroupID != podCgroup || i.entries[podCgroup+1] != strictMark(podCgroup+1) {
			t.Fatalf("the source and the target's mark stay: %+v %+v", i.entries, b.pods["u"])
		}
		b.SetCgroupGone(func(c uint64) bool { return c == podCgroup+1 })
		if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{target}, seq(6, 6)); err != nil || i.entries[podCgroup+1].Slot != b.slots[auditKey] {
			t.Fatalf("with the proof, the move applies: %v %+v", err, i.entries[podCgroup+1])
		}
	})
	t.Run("failed entry read", func(t *testing.T) {
		b, e := newGate(t)
		i := e.last()
		if err := b.Prepare(ctx, []sandboxpolicy.Plan{privAuditPlan}); err != nil {
			t.Fatal(err)
		}
		i.readErr = errors.New("EIO")
		if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(privAuditPlan)}, seq(1, 1)); !errors.Is(err, sandboxpolicy.ErrPolicyEntry) || b.pods["u"] != nil || i.binds[podCgroup] != 0 {
			t.Fatalf("an unknown entry refuses the Audit bind: %v", err)
		}
	})
	t.Run("containers started", func(t *testing.T) {
		b, e := newGate(t)
		i := e.last()
		if err := b.Prepare(ctx, []sandboxpolicy.Plan{privAuditPlan}); err != nil {
			t.Fatal(err)
		}
		i.entries[podCgroup], i.adopted[podCgroup] = strictMark(podCgroup), true
		started := gatePod(privAuditPlan)
		started.ContainersStarted = true
		if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{started}, seq(1, 1)); err != nil || i.entries[podCgroup] != strictMark(podCgroup) {
			t.Fatalf("no pod bind, no error, the mark stays: %v", err)
		}
	})
	t.Run("no read-back", func(t *testing.T) {
		b, err := NewPrivilege(&fakePrivilegeEngine{}, nil, "n")
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Prepare(ctx, []sandboxpolicy.Plan{privAuditPlan}); err != nil {
			t.Fatal(err)
		}
		if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{gatePod(privAuditPlan)}); !errors.Is(err, sandboxpolicy.ErrPolicyEntry) || b.pods["u"] != nil {
			t.Fatalf("an instance without read-back refuses the Audit bind: %v", err)
		}
		if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}); err != nil {
			t.Fatalf("a Strict bind lowers nothing: %v", err)
		}
	})
}

// rev-b on owner batch 12: Synchronize's sequence never goes down within a
// completion (an older or incomparable second call keeps the join), and a
// call for another epoch than the recorded completion is ignored.
func TestSetNRISyncSeqNeverWidensTheProof(t *testing.T) {
	b, _ := newGate(t)
	b.SetStartGate(true)
	b.SetNRISynced(2, nil)
	b.SetNRISyncSeq(2, seq(5, 5))
	b.SetNRISyncSeq(2, seq(3, 3)) // older: kept at (5,5)
	if *b.nriSyncSeq != seq(5, 5) || b.auditRetires(&sandboxpolicy.Seq{Config: 4, Input: 4}) {
		t.Fatalf("an older call widens the proof: %v", *b.nriSyncSeq)
	}
	b.SetNRISyncSeq(2, seq(7, 2)) // incomparable: the join (7,5)
	if *b.nriSyncSeq != seq(7, 5) || b.auditRetires(&sandboxpolicy.Seq{Config: 5, Input: 5}) || !b.auditRetires(&sandboxpolicy.Seq{Config: 7, Input: 5}) {
		t.Fatalf("an incomparable call keeps the join: %v", *b.nriSyncSeq)
	}
	b.SetNRISyncSeq(1, seq(1, 1)) // an older epoch's: ignored
	b.SetNRISyncSeq(3, seq(1, 1)) // an epoch with no completion: ignored
	if *b.nriSyncSeq != seq(7, 5) {
		t.Fatalf("another epoch's call: %v", *b.nriSyncSeq)
	}
	b.SetNRISynced(3, nil) // a newer completion starts without a sequence
	if b.nriSyncSeq != nil || b.auditRetires(&sandboxpolicy.Seq{Config: 9, Input: 9}) {
		t.Fatal("a new completion needs its own sequence")
	}
}

// pending-unconfirmed (cop-s3's analysis): a Strict pending mark whose io_uring
// check did not pass is never Pending for ConfirmPod (it would admit a
// create); while its slot is not ready, each refresh binds the same mark
// again so the walk re-checks it; once the walk passes, it is Pending again.
// An Audit mark claims no protection: Pending, and not walked again.
func TestUnconfirmedPendingMark(t *testing.T) {
	ctx := context.Background()
	b, e := newGate(t)
	i := e.last()
	i.ringHeld = map[uint64]bool{podCgroup: true}
	mustMark(t, b, strictPlan, seq(5, 5))
	if c := b.ConfirmPod("u", podCgroup, strictPlan); c.State != sandboxpolicy.PodSectionFaulted || !strings.Contains(c.Reason, "io_uring") {
		t.Fatalf("an unattested Strict mark is faulted: %+v", c)
	}
	if _, ok := b.slots[func() string { k, _ := Combination(strictPlan); return k }()]; ok {
		t.Fatal("the slot is not ready in this test")
	}
	before := i.binds[podCgroup]
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}, seq(5, 5)); err != nil {
		t.Fatal(err)
	}
	if i.binds[podCgroup] != before+1 || i.entries[podCgroup].Slot != enforcement.PendingSlot || !i.entries[podCgroup].Strict {
		t.Fatalf("the refresh walks the same mark again: binds %d -> %d, entry %+v", before, i.binds[podCgroup], i.entries[podCgroup])
	}
	if c := b.ConfirmPod("u", podCgroup, strictPlan); c.State != sandboxpolicy.PodSectionFaulted {
		t.Fatalf("the held ring keeps it unattested: %+v", c)
	}
	delete(i.ringHeld, podCgroup) // the ring closes
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}); err != nil {
		t.Fatal(err)
	}
	if c := b.ConfirmPod("u", podCgroup, strictPlan); c.State != sandboxpolicy.PodSectionPending || !c.Strict {
		t.Fatalf("after a passed walk, Pending and Strict: %+v", c)
	}
	walked := i.binds[podCgroup]
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}); err != nil || i.binds[podCgroup] != walked {
		t.Fatalf("a confirmed mark is not bound again: %v %d -> %d", err, walked, i.binds[podCgroup])
	}
	// rev-c LOW: the privilege section arms, so the pod mark is SkipArming.
	// Its re-walk is S1's check-only walk (cda2148b): a held ring keeps it
	// unconfirmed, a closed one confirms it, and no task is ever armed.
	t.Run("SkipArming mark: check-only walk", func(t *testing.T) {
		b, e := newGate(t)
		i := e.last()
		if !b.section.arming {
			t.Fatal("the privilege section arms")
		}
		i.ringHeld = map[uint64]bool{podCgroup: true}
		mustMark(t, b, strictPlan, seq(5, 5))
		if !i.entries[podCgroup].SkipArming {
			t.Fatalf("a pod mark of an arming section is SkipArming: %+v", i.entries[podCgroup])
		}
		if c := b.ConfirmPod("u", podCgroup, strictPlan); c.State != sandboxpolicy.PodSectionFaulted {
			t.Fatalf("unconfirmed: %+v", c)
		}
		if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}, seq(5, 5)); err != nil {
			t.Fatal(err)
		}
		if i.checked[podCgroup] != 1 || !i.CgroupRingUnconfirmed(podCgroup) {
			t.Fatalf("a held ring keeps it unconfirmed after a check-only walk: checks %d", i.checked[podCgroup])
		}
		if c := b.ConfirmPod("u", podCgroup, strictPlan); c.State != sandboxpolicy.PodSectionFaulted {
			t.Fatalf("still unconfirmed: %+v", c)
		}
		delete(i.ringHeld, podCgroup)
		if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}, seq(5, 5)); err != nil {
			t.Fatal(err)
		}
		if i.checked[podCgroup] != 2 || i.CgroupRingUnconfirmed(podCgroup) {
			t.Fatalf("the next check-only walk confirms it: checks %d", i.checked[podCgroup])
		}
		if c := b.ConfirmPod("u", podCgroup, strictPlan); c.State != sandboxpolicy.PodSectionPending || !c.Strict {
			t.Fatalf("Pending and Strict: %+v", c)
		}
		if i.armed[podCgroup] != 0 {
			t.Fatalf("no task is armed: %d", i.armed[podCgroup])
		}
	})
	t.Run("Audit mark", func(t *testing.T) {
		b, e := newGate(t)
		i := e.last()
		i.ringHeld = map[uint64]bool{podCgroup: true}
		mustMark(t, b, privAuditPlan, seq(5, 5))
		if c := b.ConfirmPod("u", podCgroup, privAuditPlan); c.State != sandboxpolicy.PodSectionPending || c.Strict {
			t.Fatalf("an Audit mark claims no protection: %+v", c)
		}
		n := i.binds[podCgroup]
		if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{gatePod(privAuditPlan)}); err != nil || i.binds[podCgroup] != n {
			t.Fatalf("an Audit mark is not walked again: %v", err)
		}
	})
}

// Copilot #1162 round 14 (4799526748): an in-place heal that fails to
// replay a bound pod leaves the record bindPending while its old Strict entry
// stays adopted in the new instance. Every authorised removal (UnmarkPod,
// ReleasePod, BindPodsAt with a plan without the section) unbinds that entry
// (an unbind of an absent entry does nothing); a failed unbind keeps the
// record (owed) until a retry succeeds.
func TestRemovalAfterAFailedReplayUnbinds(t *testing.T) {
	ctx := context.Background()
	unselected := gatePod(privPlan("", sandboxpolicy.CompiledPolicy{Identity: sandboxpolicy.PolicyIdentity{UID: "x"}, Mode: api.ModeEnforce}))
	failedReplay := func(t *testing.T) (*PrivilegeBackend, *gateInstance) {
		b, e := newGate(t)
		if err := b.Prepare(ctx, []sandboxpolicy.Plan{strictPlan}); err != nil {
			t.Fatal(err)
		}
		mustMark(t, b, strictPlan, seq(5, 5))
		if err := b.EnsurePodBound(ctx, "u"); err != nil {
			t.Fatal(err)
		}
		e.last().readyErr = errors.New("link detached")
		e.onStart = func(i *gateInstance) { i.bindErr = map[uint64]error{podCgroup: errors.New("map full")} }
		if err := b.Prepare(ctx, []sandboxpolicy.Plan{strictPlan}); err != nil {
			t.Fatal(err)
		}
		i := e.last()
		i.bindErr = nil
		if p := b.pods["u"]; p == nil || !p.bindPending || p.pendingMark || !i.adopted[podCgroup] || i.entries[podCgroup].Slot == enforcement.PendingSlot {
			t.Fatalf("a failed replay of a bound pod keeps its old entry adopted: %+v %+v", p, i.entries[podCgroup])
		}
		// During a restored state's adoption the sweep drops no adopted
		// entry before Settle (dropPending is set at an adopting start):
		// only the removal's own unbind removes it.
		b.dropPending = false
		return b, i
	}
	removals := map[string]func(b *PrivilegeBackend) error{
		"UnmarkPod":  func(b *PrivilegeBackend) error { return b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)) },
		"ReleasePod": func(b *PrivilegeBackend) error { return b.ReleasePod(ctx, "u", podCgroup) },
		"BindPodsAt": func(b *PrivilegeBackend) error {
			return b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{unselected}, seq(6, 6))
		},
	}
	for name, remove := range removals {
		t.Run(name, func(t *testing.T) {
			b, i := failedReplay(t)
			if err := remove(b); err != nil {
				t.Fatal(err)
			}
			if _, ok := i.entries[podCgroup]; ok || b.pods["u"] != nil {
				t.Fatalf("the adopted entry goes with the record: %+v %+v", i.entries[podCgroup], b.pods["u"])
			}
		})
		t.Run(name+", unbind fails", func(t *testing.T) {
			b, i := failedReplay(t)
			i.unbindBeforeErr = errors.New("unbind")
			if err := remove(b); err == nil {
				t.Fatal("the unbind fails")
			}
			if p := b.pods["u"]; p == nil || p.oldPod == nil {
				t.Fatalf("the record stays and owes the unbind: %+v", p)
			}
			if _, ok := i.entries[podCgroup]; !ok {
				t.Fatal("the entry stays until its unbind succeeds")
			}
			i.unbindBeforeErr = nil
			if err := remove(b); err != nil { // the retry (UnmarkPod: the same sequence)
				t.Fatal(err)
			}
			if _, ok := i.entries[podCgroup]; ok || b.pods["u"] != nil {
				t.Fatalf("the retry finishes the removal: %+v %+v", i.entries[podCgroup], b.pods["u"])
			}
		})
	}
}

// Copilot #1162 4802103543: a refresh at a newer sequence (7,7) that
// advances, or completes, a removal an UnmarkPod at (6,6) left pending keeps
// that unmark's retry: pending while the removal is, nil (done) once it
// completed. An unmark older than the initiating one, and an older MarkPod,
// stay stale.
func TestUnmarkRetryAfterANewerRefresh(t *testing.T) {
	ctx := context.Background()
	notReady := errors.New("link detached")
	setup := func(t *testing.T) (*PrivilegeBackend, *gateInstance) {
		b, e := newGate(t)
		i := e.last()
		mustMark(t, b, strictPlan, seq(5, 5))
		i.readyErr = notReady
		if err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)); err == nil || errors.Is(err, sandboxpolicy.ErrStaleSequence) {
			t.Fatalf("the unmark is pending: %v", err)
		}
		return b, i
	}
	t.Run("pending", func(t *testing.T) {
		b, i := setup(t)
		if err := b.BindPodsAt(ctx, nil, seq(7, 7)); err != nil {
			t.Fatal(err)
		}
		if p := b.pods["u"]; p == nil || !p.pendingUnbind || p.lastSeq != seq(7, 7) {
			t.Fatalf("the refresh advanced the pending removal: %+v", p)
		}
		err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6))
		if err == nil || errors.Is(err, sandboxpolicy.ErrStaleSequence) || !strings.Contains(err.Error(), "unmark pending") {
			t.Fatalf("the retry while still pending: %v, want the pending error", err)
		}
		if _, ok := i.entries[podCgroup]; !ok || b.pods["u"] == nil {
			t.Fatal("nothing removed while pending")
		}
		if err := b.UnmarkPod(ctx, "u", podCgroup, seq(5, 6)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
			t.Fatalf("an unmark older than the initiating one: %v", err)
		}
		i.readyErr = nil
		if err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)); err != nil {
			t.Fatalf("the retry once ready unbinds: %v", err)
		}
		if _, ok := i.entries[podCgroup]; ok || b.pods["u"] != nil {
			t.Fatal("removed")
		}
		if err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)); err != nil {
			t.Fatalf("a further retry is done: %v", err)
		}
	})
	t.Run("completed by the refresh", func(t *testing.T) {
		b, i := setup(t)
		i.readyErr = nil
		if err := b.BindPodsAt(ctx, nil, seq(7, 7)); err != nil {
			t.Fatal(err)
		}
		if _, ok := i.entries[podCgroup]; ok || b.pods["u"] != nil || b.removed[podCgroup] != seq(7, 7) {
			t.Fatalf("the refresh completed the removal at (7,7): %+v %v", b.pods["u"], b.removed[podCgroup])
		}
		if err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)); err != nil {
			t.Fatalf("the initiating unmark's retry is done: %v", err)
		}
		if err := b.UnmarkPod(ctx, "u", podCgroup, seq(5, 6)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
			t.Fatalf("an unmark older than the initiating one: %v", err)
		}
		if err := b.MarkPod(ctx, gatePod(strictPlan), seq(6, 6)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
			t.Fatalf("a mark older than the removal: %v", err)
		}
		// A newer mark creates a record: the retry at (6,6) is stale again
		// (a binding that denies is in place).
		mustMark(t, b, strictPlan, seq(8, 8))
		if err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
			t.Fatalf("after a newer mark, the old unmark's retry: %v", err)
		}
	})
}

// rev-b on Copilot #1162 4802103543, MEDIUM-1: UnmarkPod of a released record
// whose unbind is still pending is never nil: the pending error while not
// ready, the release's unbind once ready (then nil). A release that never had
// a record answers nil. LOW-1: a take-back clears unmarkFrom.
func TestUnmarkPodOfAReleasedRecord(t *testing.T) {
	ctx := context.Background()
	t.Run("unbind pending", func(t *testing.T) {
		b, e := newGate(t)
		i := e.last()
		mustMark(t, b, strictPlan, seq(5, 5))
		i.readyErr = errors.New("link detached")
		if err := b.ReleasePod(ctx, "u", podCgroup); err == nil || !b.pods["u"].released {
			t.Fatalf("the release is pending: %v", err)
		}
		err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6))
		if err == nil || errors.Is(err, sandboxpolicy.ErrStaleSequence) {
			t.Fatalf("an unmark while the release's unbind is pending: %v, want the pending error", err)
		}
		if _, ok := i.entries[podCgroup]; !ok || b.pods["u"] == nil {
			t.Fatal("nothing removed yet")
		}
		i.readyErr = nil
		if err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)); err != nil {
			t.Fatalf("once ready, the release's unbind runs: %v", err)
		}
		if _, ok := i.entries[podCgroup]; ok || b.pods["u"] != nil {
			t.Fatal("removed")
		}
		if err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)); err != nil {
			t.Fatalf("a further retry: %v", err)
		}
	})
	t.Run("unbind fails", func(t *testing.T) {
		b, e := newGate(t)
		i := e.last()
		mustMark(t, b, strictPlan, seq(5, 5))
		i.unbindBeforeErr = errors.New("unbind")
		if err := b.ReleasePod(ctx, "u", podCgroup); err == nil {
			t.Fatal("the release's unbind fails")
		}
		if err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)); err == nil {
			t.Fatal("never nil while the unbind fails")
		}
		i.unbindBeforeErr = nil
		if err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)); err != nil || b.pods["u"] != nil {
			t.Fatalf("the retry finishes it: %v", err)
		}
	})
	t.Run("never bound", func(t *testing.T) {
		b, _ := newGate(t)
		if err := b.ReleasePod(ctx, "u", podCgroup); err != nil {
			t.Fatal(err)
		}
		if err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)); err != nil {
			t.Fatalf("no record: done: %v", err)
		}
	})
	t.Run("take-back clears unmarkFrom", func(t *testing.T) {
		b, e := newGate(t)
		e.last().readyErr = errors.New("link detached")
		mustMarkReady := func() {
			e.last().readyErr = nil
			mustMark(t, b, strictPlan, seq(5, 5))
			e.last().readyErr = errors.New("link detached")
		}
		mustMarkReady()
		if err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)); err == nil {
			t.Fatal("pending")
		}
		if p := b.pods["u"]; p.unmarkFrom == nil || *p.unmarkFrom != seq(6, 6) {
			t.Fatalf("unmarkFrom: %+v", p)
		}
		if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}, seq(7, 7)); err != nil {
			t.Fatal(err)
		}
		if p := b.pods["u"]; p.pendingUnbind || p.unmarkFrom != nil {
			t.Fatalf("a take-back clears the pending removal and unmarkFrom: %+v", p)
		}
		if err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
			t.Fatalf("the taken-back unmark's retry is stale: %v", err)
		}
	})
}

// A replacement carries a pending mark as a mark (PendingSlot, its class),
// never as its target slot: in place (a new instance on the same state) and
// with a new instance's initial bindings.
func TestReplacementCarriesAPendingMark(t *testing.T) {
	ctx := context.Background()
	t.Run("in place", func(t *testing.T) {
		b, e := newGate(t)
		mustMark(t, b, strictPlan, seq(1, 1))
		e.last().readyErr = errors.New("link detached")
		if err := b.Prepare(ctx, nil); err != nil || len(e.instances) != 2 {
			t.Fatalf("heal: %v instances %d", err, len(e.instances))
		}
		i := e.last()
		entry, p := i.entries[podCgroup], b.pods["u"]
		if entry.Slot != enforcement.PendingSlot || !entry.Strict || i.adopted[podCgroup] || !p.pendingMark || p.bindPending || p.confirmed {
			t.Fatalf("carried: entry %+v adopted %v record %+v", entry, i.adopted[podCgroup], p)
		}
		// The target's slot is published by the start (the pod comes
		// before speculation), and kept by the sweep.
		key, _ := Combination(strictPlan)
		if _, ok := b.slots[key]; !ok {
			t.Fatal("the mark's plan is wanted")
		}
	})
	t.Run("a failed carry keeps the state's entry until the mark is written", func(t *testing.T) {
		b, e := newGate(t)
		mustMark(t, b, strictPlan, seq(1, 1))
		e.last().readyErr = errors.New("link detached")
		old := e.last()
		// The next instance refuses the pod's bind.
		e.onStart = func(i *gateInstance) { i.bindErr = map[uint64]error{podCgroup: errors.New("map full")} }
		if err := b.Prepare(ctx, nil); err != nil {
			t.Fatal(err)
		}
		i := e.last()
		if i == old || !b.pods["u"].bindPending || !i.adopted[podCgroup] || !i.entries[podCgroup].Strict {
			t.Fatalf("the state's mark stays adopted: %+v adopted %v", b.pods["u"], i.adopted[podCgroup])
		}
		if err := b.Prepare(ctx, nil); err != nil {
			t.Fatal(err)
		}
		if _, ok := i.entries[podCgroup]; !ok {
			t.Fatal("the sweep must not drop the state's mark while the pod's mark is unwritten")
		}
		i.bindErr = nil
		survive(b) // the new instance is pinned (the fake cannot pin)
		if err := b.MarkPod(ctx, gatePod(strictPlan), seq(1, 1)); err != nil || b.pods["u"].bindPending || i.adopted[podCgroup] {
			t.Fatalf("a mark writes it again: %v %+v", err, b.pods["u"])
		}
	})
	t.Run("new instance", func(t *testing.T) {
		b, e := newGate(t)
		mustMark(t, b, strictPlan, seq(1, 1))
		b.section.inPlace = false
		e.last().readyErr = errors.New("link detached")
		if err := b.Prepare(ctx, nil); err != nil || len(e.instances) != 2 {
			t.Fatalf("replace: %v instances %d", err, len(e.instances))
		}
		var carried *enforcement.Binding
		for _, ib := range e.configs[1].InitialBindings {
			if ib.Container.CgroupID == podCgroup {
				carried = &ib
			}
		}
		if carried == nil || carried.Slot != enforcement.PendingSlot || !carried.Strict || !b.pods["u"].pendingMark {
			t.Fatalf("initial binding %+v", carried)
		}
	})
}

// The record's class answers the restart readers for a pending pod
// (currentStrict), and its plan keeps its slot wanted.
func TestPendingRecordReaders(t *testing.T) {
	b, _ := newGate(t)
	mustMark(t, b, privAuditPlan, seq(1, 1))
	if strict, ok := b.currentStrict(podCgroup); !ok || strict {
		t.Fatalf("Audit pending: %v %v", strict, ok)
	}
	if err := b.MarkPod(context.Background(), gatePod(strictPlan), seq(2, 2)); err != nil {
		t.Fatal(err)
	}
	if strict, ok := b.currentStrict(podCgroup); !ok || !strict {
		t.Fatalf("Strict pending: %v %v", strict, ok)
	}
	key, policies := Combination(strictPlan)
	if got := b.wanted(nil, nil, nil, b.pods); len(got[key]) != len(policies) {
		t.Fatalf("the pending plan is wanted with its policies: %v", got)
	}
}

// SetNRISynced records a completion (nil proven: synced, nothing proven);
// SetNRIDisconnected clears it, and a completion at or below the last
// disconnect's epoch is stale (the dying connection's late completion).
func TestSetNRISyncedEpoch(t *testing.T) {
	b, _ := newGate(t)
	b.SetNRISynced(2, map[uint64]bool{7: true})
	if b.nriEpoch != 2 || !b.nriProven[7] {
		t.Fatalf("synced: %d %v", b.nriEpoch, b.nriProven)
	}
	b.SetNRIDisconnected(2) // the connection closed
	if b.nriProven != nil {
		t.Fatalf("disconnect: %v", b.nriProven)
	}
	b.SetNRISynced(2, map[uint64]bool{8: true}) // its late completion
	if b.nriProven != nil {
		t.Fatalf("a completion at the disconnect's epoch is stale: %v", b.nriProven)
	}
	b.SetNRISynced(1, map[uint64]bool{8: true})
	if b.nriProven != nil {
		t.Fatalf("a completion below it is stale: %v", b.nriProven)
	}
	b.SetNRISynced(3, nil) // the next connection: synced, nothing proven
	if b.nriEpoch != 3 || b.nriProven == nil || len(b.nriProven) != 0 {
		t.Fatalf("nil proven is a completion, not a disconnect: %d %v", b.nriEpoch, b.nriProven)
	}
	b.SetNRISynced(4, map[uint64]bool{})
	b.SetNRISynced(3, map[uint64]bool{9: true}) // a late completion of an older connection
	if b.nriEpoch != 4 || b.nriProven[9] {
		t.Fatalf("a completion older than the last one is stale: %d %v", b.nriEpoch, b.nriProven)
	}
	b.SetNRIDisconnected(1) // an older disconnect does not lower the bound
	if b.nriProven == nil {
		// Copilot #1162 4790440011.
		t.Fatal("an older connection's late disconnect keeps the newer completion")
	}
	b.SetNRISynced(2, map[uint64]bool{})
	if b.nriEpoch != 4 {
		t.Fatalf("still stale at epoch 2: %d", b.nriEpoch)
	}
	b.SetNRIDisconnected(4)
	if b.nriProven != nil {
		t.Fatalf("the synced connection's disconnect: %v", b.nriProven)
	}
}

// The sweep forgets the removal order of a gone cgroup (no pod can be
// marked there again), and keeps the others.
func TestSweepPrunesRemovalsOfGoneCgroups(t *testing.T) {
	ctx := context.Background()
	b, _ := newGate(t)
	b.removed = map[uint64]sandboxpolicy.Seq{podCgroup: seq(5, 5), 200: seq(5, 5)}
	b.sweeps = 0
	calls := 0
	b.SetCgroupGone(func(cgroup uint64) bool { calls++; return cgroup == podCgroup })
	for n := 1; n < removedPruneEvery; n++ {
		if err := b.BindPods(ctx, nil); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 0 {
		t.Fatalf("the gone proof (I/O) runs at most once per %d sweeps: %d calls", removedPruneEvery, calls)
	}
	if err := b.BindPods(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.removed[podCgroup]; ok {
		t.Fatal("a gone cgroup's removal is forgotten")
	}
	if _, ok := b.removed[200]; !ok {
		t.Fatal("a live cgroup's removal is kept")
	}
}

// The native instance is a NodeInstance, so the owner reaches Rebind and its
// slot gate (S1 review finding 5).
var _ NodeInstance = (*nativeNodeInstance)(nil)

// S2 review v2, finding 2: a start gate pod missing from the input stays,
// unless its cgroup is proven gone; then it is removed whatever the
// sequence (none needed), and no removal order is kept for the gone cgroup.
func TestBindPodsRemovesAMissingPodOfAGoneCgroup(t *testing.T) {
	ctx := context.Background()
	b, e := newGate(t)
	mustMark(t, b, strictPlan, seq(5, 5))
	b.SetCgroupGone(func(cgroup uint64) bool { return false })
	if err := b.BindPods(ctx, nil); err != nil || b.pods["u"] == nil || b.absentKept != 1 {
		t.Fatalf("a live missing pod stays: %v %+v", err, b.pods["u"])
	}
	b.SetCgroupGone(func(cgroup uint64) bool { return cgroup == podCgroup })
	// The gone proof is I/O: checked once every removedPruneEvery calls.
	b.binds = 0
	for n := 1; n < removedPruneEvery; n++ {
		if err := b.BindPods(ctx, nil); err != nil || b.pods["u"] == nil {
			t.Fatalf("call %d checks no gone proof: %v", n, err)
		}
	}
	if err := b.BindPods(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.last().entries[podCgroup]; ok || b.pods["u"] != nil {
		t.Fatal("a gone cgroup's pod is removed")
	}
	if _, ok := b.removed[podCgroup]; ok {
		t.Fatal("no order is kept for a gone cgroup")
	}
}

// S2 review v2, LOW 6: a pod released while the instance was not ready only
// waits for its unbind: a later call without a sequence that lists it (even
// with a looser plan) neither takes it back nor binds it.
func TestReleasedPodOnlyUnbinds(t *testing.T) {
	ctx := context.Background()
	b, e := newGate(t)
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{strictPlan, privAuditPlan}); err != nil {
		t.Fatal(err)
	}
	mustMark(t, b, strictPlan, seq(5, 5))
	i := e.last()
	i.readyErr = errors.New("link detached")
	if err := b.ReleasePod(ctx, "u", podCgroup); err == nil || !b.pods["u"].released {
		t.Fatalf("release pending: %v", err)
	}
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{gatePod(privAuditPlan)}); err != nil {
		t.Fatal(err)
	}
	if p := b.pods["u"]; p == nil || !p.pendingUnbind || !p.pendingMark {
		t.Fatalf("not ready: the release waits, untouched: %+v", p)
	}
	i.readyErr = nil
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{gatePod(privAuditPlan)}); err != nil {
		t.Fatal(err)
	}
	if _, ok := i.entries[podCgroup]; ok || b.pods["u"] != nil {
		t.Fatalf("the released pod is unbound, not bound to the Audit plan: %+v %+v", b.pods["u"], i.entries[podCgroup])
	}
}

// S2 review v3, finding 3 (lead decision): UnmarkPod with no record only
// records the removal's order; it never drops a previous run's mark on the
// cgroup, on the first call or any later one (keepPending decides it). A
// stale call is refused, and a released record's removal returns nil.
func TestUnmarkPodWithoutARecord(t *testing.T) {
	ctx := context.Background()
	b, e := newGate(t)
	i := e.last()
	i.entries[podCgroup] = enforcement.Binding{Container: enforcement.ContainerIdentity{Runtime: podRuntime, ID: "old", CgroupID: podCgroup}, Slot: enforcement.PendingSlot, Strict: true}
	i.adopted[podCgroup] = true
	for n, s := range []sandboxpolicy.Seq{seq(5, 5), seq(6, 6)} {
		if err := b.UnmarkPod(ctx, "u", podCgroup, s); err != nil {
			t.Fatalf("call %d: %v", n+1, err)
		}
		if _, ok := i.entries[podCgroup]; !ok {
			t.Fatalf("call %d dropped the adopted mark", n+1)
		}
		if b.removed[podCgroup] != s {
			t.Fatalf("call %d: the order is recorded: %v", n+1, b.removed[podCgroup])
		}
	}
	// A retry at the recorded removal's sequence is done (rev-b on Copilot
	// #1176 4801294391), as the call that recorded it; the adopted mark
	// stays (UnmarkPod never drops it). An older one is stale.
	if err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)); err != nil {
		t.Fatalf("an equal sequence is done: %v", err)
	}
	if _, ok := i.entries[podCgroup]; !ok {
		t.Fatal("the equal-sequence retry dropped the adopted mark")
	}
	if err := b.UnmarkPod(ctx, "u", podCgroup, seq(5, 6)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
		t.Fatalf("an older sequence is stale: %v", err)
	}
	if err := b.MarkPod(ctx, gatePod(strictPlan), seq(6, 5)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
		t.Fatalf("a mark older than the removal: %v", err)
	}
	t.Run("released", func(t *testing.T) {
		b, e := newGate(t)
		mustMark(t, b, strictPlan, seq(5, 5))
		e.last().readyErr = errors.New("link detached")
		if err := b.ReleasePod(ctx, "u", podCgroup); err == nil {
			t.Fatal("release pending")
		}
		// Its removal is under way, but its unbind is pending: never nil
		// while the binding may deny (rev-b MEDIUM-1 on Copilot #1162
		// 4802103543); nil once the unbind ran.
		if err := b.UnmarkPod(ctx, "u", podCgroup, seq(9, 9)); err == nil || errors.Is(err, sandboxpolicy.ErrStaleSequence) {
			t.Fatalf("a released pod's pending removal: %v, want the pending error", err)
		}
		e.last().readyErr = nil
		if err := b.UnmarkPod(ctx, "u", podCgroup, seq(9, 9)); err != nil || b.pods["u"] != nil {
			t.Fatalf("once its unbind ran: %v", err)
		}
	})
}
