// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

// Package enforcement holds the native owner pieces shared by the enforcement
// gadgets. Bindings is the container binding controller of one node-wide gadget
// instance, after the enforce_exec simple engine in the Inspektor Gadget fork.
// Container membership changes live. The section's policy is either written
// and frozen before any binding (Config.WritePolicy), or, in a long-lived
// instance, published per slot in place (Publish, see slots.go and
// ../slots.h). It uses the enforce_exec identity type and key and value size
// in the section's binding map (<prefix>bindings, ../pin.h); the value holds
// the container's policy slot.
package enforcement

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"

	execpolicy "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
	execruntime "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
)

// MaxBindings matches BINDINGS_MAX in ../bindings.h.
const MaxBindings = 1024

// BindingsMap is the binding map of ../bindings.h, after Config.MapPrefix.
const BindingsMap = "bindings"

// ContainerIdentity is the enforce_exec identity, so one owner binds every gadget.
type ContainerIdentity = execruntime.ContainerIdentity

// Binding places one container in one policy slot.
type Binding struct {
	Container ContainerIdentity
	Slot      uint32
	// SkipArming binds without arming the tasks already in the cgroup. Use it
	// for a parent cgroup bound before its containers start: a container
	// runtime helper can be there between its namespace setup and its exec,
	// and must not be judged. Tasks are still armed at their own exec. It is
	// never walked, so never checked for io_uring rings either: the container
	// tasks under it are checked through their own container bindings, and
	// the parent cgroup itself normally holds no task. A bind that walks
	// nothing keeps an earlier unconfirmed mark.
	SkipArming bool
	// Subtree also covers the descendant cgroups. Scope is exact by default;
	// set it only for a parent cgroup bound before its containers start, and
	// report it in status.
	Subtree bool
	// RuntimeHelpers admits the runtime helper exemption of ../arming.h for
	// the tasks this binding covers (OCI hooks that runc init forks before the
	// workload starts). Set it only with Subtree on such a parent cgroup.
	RuntimeHelpers bool
	// Strict is the class of a PendingSlot binding, which has no slot to
	// take it from. It is refused on a real slot: there the class is the
	// slot's (see classOf).
	Strict bool
}

// PendingSlot is a slot index that is never published: a binding to it marks
// a cgroup before its policy slot is ready. The kernel finds no policy there,
// so a Strict pending binding fails closed (EPERM) and an Audit one allows.
// Its faults and lost judgements count only in the node-wide section error
// counter: there is no per-slot counter (SlotFaults and Counters return an
// error for it). Its class is Binding.Strict.
const PendingSlot uint32 = 0xFFFFFFFF

// Flags of struct sandbox_binding in ../bindings.h.
const (
	bindingSubtree        uint32 = 1 << 0
	bindingStrict         uint32 = 1 << 1
	bindingRuntimeHelpers uint32 = 1 << 2
	// bindingRingChecked: the io_uring check of the walk passed when the
	// binding became Strict. It is written only after that check, so a
	// failed write leaves it out and an adopter checks again.
	bindingRingChecked uint32 = 1 << 3
)

// SubtreeLevels is Config.SubtreeLevels for a gadget built with
// BINDINGS_CGROUP_DEPTH 32: a Subtree binding up to cgroup level 31.
const SubtreeLevels = 31

// bindingValue matches struct sandbox_binding in ../bindings.h.
type bindingValue struct {
	Slot  uint32
	Flags uint32
}

// Map is the part of *ebpf.Map the controller uses.
type Map interface {
	Put(key, value interface{}) error
	Delete(key interface{}) error
	Type() ebpf.MapType
	KeySize() uint32
	ValueSize() uint32
	MaxEntries() uint32
	Flags() uint32
	Freeze() error
}

// BindingMap is the binding map: a Map that also reads one entry
// (currentEntry reads an adopted entry at bind time).
type BindingMap interface {
	Map
	Lookup(key, valueOut interface{}) error
}

// Config describes one gadget instance.
type Config struct {
	// Name of the native operator instance.
	Name string
	// Generation identifies the policy of this instance (nonzero).
	Generation      uint64
	InitialBindings []Binding
	// Slots is the number of policy slots in the policy map.
	Slots uint32
	// PolicyMap is the name of the section's policy map.
	PolicyMap string
	// WritePolicy checks the policy map layout and writes the entries. The
	// controller freezes the map afterwards, before any binding. Leave it
	// nil for a long-lived instance whose slots are published (Publish).
	WritePolicy func(Map) error
	// PublishMaps names the maps a publication writes (the section's policy
	// maps). With WritePolicy nil, Publish passes them to Publication.Write.
	PublishMaps []string
	// Quarantine is how long a replaced or freed buffer stays before it is
	// deleted (default DefaultQuarantine).
	Quarantine time.Duration
	// InitialPublications are published at start, before InitialBindings.
	InitialPublications []Publication
	// MapPrefix is the section's prefix of its pinned maps (SANDBOX_SECTION
	// in ../pin.h). The binding, slot state, publish, arm, fault and witness
	// map names are given without it.
	MapPrefix string
	// Purge deletes every entry of one storage buffer, ClassOf reads the
	// class of the publication there, and Occupied scans the policy maps
	// once for the storage buffers that hold entries, without the compiled
	// policy: the controller adopts the pinned state a previous instance
	// left (see adopt in slots.go). Required with PublishMaps.
	Purge    func(maps map[string]Map, storage uint32) error
	ClassOf  func(maps map[string]Map, storage uint32) (strict bool, err error)
	Occupied func(maps map[string]Map) (map[uint32]bool, error)
	// ArmMap names the arming task-storage map. When set, binding a container
	// also arms the tasks already running in it (see ../arming.h).
	ArmMap string
	// FaultMap names the per-slot fault array (arming_faults in
	// ../arming.h). When set, SlotFaults reads it.
	FaultMap string
	// WitnessMap names the node-wide witness array (arming_witness in
	// ../arming.h). When set, ArmingWitness reads it.
	WitnessMap string
	// AttemptsMap and UnevaluatedMap name the per-slot reporting counters
	// (arming_attempts, arming_unevaluated in ../arming.h). When set,
	// Counters reads them.
	AttemptsMap, UnevaluatedMap string
	// StrictSlot reports whether a slot enforces. The class goes into each
	// binding (BINDING_STRICT), so the program fails closed for a Strict
	// binding even when the slot's policy is missing. Required with FaultMap.
	StrictSlot func(slot uint32) bool
	// SubtreeLevels is the deepest cgroup level of a Subtree binding that the
	// program sees from its descendants: BINDINGS_CGROUP_DEPTH - 1 of the
	// gadget. 0 refuses Subtree bindings.
	//
	// Levels are counted in the owner's cgroup namespace. The kernel counts
	// from the host root, so an owner in a nested cgroup namespace must not
	// bind a subtree near this limit.
	SubtreeLevels int
	// TestSwitches names the section's own fault-injection constants, added
	// to TestSwitches. FaultInjection admits an instance that sets one; only
	// kernel tests set it.
	TestSwitches   []string
	FaultInjection bool
	// Programs maps the gadget's LSM programs to their hooks: Attached
	// checks that each has a live link (CheckAttached).
	Programs map[string]string
	// CredWalk names the section's CRED_WALK_PROGRAM and CredFree its
	// cred_free program (../creds.h). With CredWalk set, Start purges a
	// stale record and probes that freed credentials leave it, and each bind
	// and heal records the credentials of the binding's tasks.
	CredWalk, CredFree string
}

// FaultMap is the part of *ebpf.Map that SlotFaults reads.
type FaultMap interface {
	Lookup(key, valueOut interface{}) error
	Type() ebpf.MapType
	KeySize() uint32
	ValueSize() uint32
	MaxEntries() uint32
}

type Status struct {
	Revision uint64
	Bound    int
	Ready    bool
	// Error is a startup or stop error: the instance does not protect.
	Error error
	// LastError is the result of the last live Bind or Unbind. It concerns
	// that call only and does not affect Ready.
	LastError error
}

// Bindings serializes all writes. Map handles are borrowed from the eBPF operator.
type Bindings struct {
	mu      sync.Mutex
	config  Config
	desired map[execpolicy.Container]Binding
	active  map[uint64]Binding
	// unarmed marks bound cgroups whose running tasks the last bind did
	// not arm, so a retry with the same slot arms them.
	unarmed         map[uint64]bool
	members         BindingMap
	armed           Map
	faults, witness FaultMap
	counters        FaultMap // the verdict counters array, nil when unavailable
	counterSlots    uint32   // the counters read (verdictCounterBase or verdictCounterCount)
	// summaries is the lost-verdict summary map (summaries.go), nil when
	// unavailable. summaryMu orders the drain with Stop, apart from mu, so
	// a drain never holds up Bind and Unbind; final holds the last drain
	// of a stopping instance.
	summaryMu sync.Mutex
	summaries summaryMap
	final     []VerdictSummary
	// gc is the running instance, for Attached.
	gc operators.GadgetContext
	// attempts (per CPU) and unevaluated: the reporting counters (counters.go).
	attempts, unevaluated FaultMap
	ready, stopped        bool
	startupComplete       bool
	startupError          error
	lastError             error
	// armExisting is replaced in tests.
	armExisting func(Map, string) error
	// creds is the credential record (nil when the section keeps none).
	creds *credRecord
	// ioUringAudit: Audit bindings whose tasks held io_uring rings at bind.
	ioUringAudit map[uint64]bool
	// recordCreds is creds.record; replaced in tests.
	recordCreds func(cgroupID uint64, cgroupPath string, flags, slot uint32) (ring bool, err error)
	// credsPurged: the record was purged at start, so an adopted entry's
	// tasks may hold credentials the record lost. credActiveErr: the last
	// write of the active binding count failed (CredRecordHealth reports it).
	credsPurged   bool
	credActiveErr error
	// ringChecked: Strict bindings whose io_uring check passed; their kernel
	// entries carry bindingRingChecked (unless that write failed).
	// ringUnconfirmed: Strict bindings (adopted or active) that have not
	// passed the io_uring check, so rings opened before them may run requests
	// under credentials the record lacks: after a purge at start (their tasks
	// held rings), a failure that leaves an unchecked Strict entry, or a class
	// change to Strict.
	// The slot's health fails until a bind walk finds no ring, or an unbind.
	ringChecked, ringUnconfirmed map[uint64]bool
	// uncheckPending: active bindings whose local check was cleared but
	// whose kernel entry may still carry bindingRingChecked (the write of
	// the unchecked value failed). Every heal writes it again (healArm).
	uncheckPending map[uint64]bool
	// moves: the wanted binding of a cgroup whose move from an adopted
	// Strict pending entry a held ring refused at start; the cgroup keeps a
	// Strict pending binding (see start). The wanted slot counts it as
	// unconfirmed (RingUnconfirmed) until a heal of that slot binds it, or
	// any bind or unbind of the cgroup replaces it.
	moves map[uint64]Binding
	// Long-lived instance (WritePolicy nil): see slots.go.
	slotState Map
	publish   map[string]Map
	slots     map[uint32]*slotRecord
	retiring  []retirement
	now       func() time.Time
	// nodeFaultBase: node faults before the last HealNode.
	nodeFaultBase uint64
	// exemptSeen is the last exempted-exec count read: it never goes down
	// within an instance.
	exemptSeen uint64
	// classRetry: slots whose Strict-to-Audit binding rewrite failed after
	// the flip (retried by collect).
	classRetry map[uint32]bool
	// adopted: kernel bindings of the pinned state that no Bind took over
	// yet (see adopt and DropAdopted). listBindings reads them.
	adopted      map[uint64]bindingValue
	listBindings func(Map) (map[uint64]bindingValue, error)
}

func New(config Config) (*Bindings, error) {
	if config.Name == "" || config.Generation == 0 {
		return nil, fmt.Errorf("enforcement controller requires a name and a generation")
	}
	if (config.WritePolicy == nil) == (len(config.PublishMaps) == 0) || (config.WritePolicy != nil && config.PolicyMap == "") {
		return nil, fmt.Errorf("enforcement controller requires a policy writer or the maps to publish")
	}
	if config.WritePolicy == nil && (config.Purge == nil || config.ClassOf == nil || config.Occupied == nil) {
		return nil, fmt.Errorf("a long-lived instance needs Purge, ClassOf and Occupied to adopt pinned state")
	}
	if config.WritePolicy == nil && config.Slots > MaxSlots {
		return nil, fmt.Errorf("%d slots exceed %d", config.Slots, MaxSlots)
	}
	if config.Quarantine == 0 {
		config.Quarantine = DefaultQuarantine
	}
	if len(config.InitialBindings) > MaxBindings {
		return nil, fmt.Errorf("too many initial bindings")
	}
	if config.FaultMap != "" && config.StrictSlot == nil {
		// Without the class a Strict binding would allow on a missing slot.
		return nil, fmt.Errorf("enforcement controller with a fault map requires the slot class")
	}
	b := &Bindings{config: config, desired: map[execpolicy.Container]Binding{}, active: map[uint64]Binding{}, unarmed: map[uint64]bool{}, armExisting: ArmExisting,
		slots: map[uint32]*slotRecord{}, now: time.Now, classRetry: map[uint32]bool{}, adopted: map[uint64]bindingValue{}, listBindings: listPinnedBindings, ioUringAudit: map[uint64]bool{}, ringChecked: map[uint64]bool{}, ringUnconfirmed: map[uint64]bool{}, uncheckPending: map[uint64]bool{}, moves: map[uint64]Binding{}}
	for _, c := range config.InitialBindings {
		if err := b.validate(c); err != nil {
			return nil, err
		}
		if _, exists := b.desired[selector(c.Container)]; exists {
			return nil, fmt.Errorf("duplicate initial container identity")
		}
		b.desired[selector(c.Container)] = c
	}
	return b, nil
}

func (b *Bindings) Name() string { return b.config.Name }

func (b *Bindings) Status() Status {
	b.mu.Lock()
	defer b.mu.Unlock()
	return Status{Revision: b.config.Generation, Bound: len(b.active), Ready: b.ready && b.startupComplete && !b.stopped, Error: b.startupError, LastError: b.lastError}
}

// Bind synchronously places one exact container in a slot. Binding a bound
// container to another slot moves it in one map write.
func (b *Bindings) Bind(c Binding) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.ready || b.stopped {
		return b.recordError(fmt.Errorf("binding controller is not running"))
	}
	return b.recordError(b.bind(c))
}

// Unbind ignores stale removal notifications, which cannot remove a newer identity.
func (b *Bindings) Unbind(c ContainerIdentity) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.ready || b.stopped {
		return b.recordError(fmt.Errorf("binding controller is not running"))
	}
	return b.recordError(b.unbind(c))
}

// Rebind hands the cgroup of an active binding over to another identity: the
// binding of old (a parent cgroup binding, for example) becomes next, a
// binding of the same cgroup under the next identity, with one map write. No
// moment leaves the cgroup without an entry, and none holds both identities.
// A failed bind that keeps the previous entry keeps old as its identity.
func (b *Bindings) Rebind(old ContainerIdentity, next Binding) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.ready || b.stopped {
		return b.recordError(fmt.Errorf("binding controller is not running"))
	}
	return b.recordError(b.rebind(old, next))
}

func (b *Bindings) rebind(old ContainerIdentity, next Binding) error {
	id := next.Container
	if old.CgroupID != id.CgroupID || old.CgroupPath != id.CgroupPath {
		// The same cgroup, by ID and path: arming walks the path, and the
		// old binding was validated with it.
		return fmt.Errorf("rebind needs the same cgroup (%d %s, not %d %s)", id.CgroupID, id.CgroupPath, old.CgroupID, old.CgroupPath)
	}
	previous, bound := b.active[id.CgroupID]
	if !bound || previous.Container != old {
		return fmt.Errorf("rebind: the cgroup has no active binding of the old identity")
	}
	if err := b.validate(next); err != nil {
		return err
	}
	for cgroup, other := range b.active {
		if cgroup != id.CgroupID && selector(other.Container) == selector(id) {
			return fmt.Errorf("container identity already bound to a different cgroup")
		}
	}
	// The identity swap: bind then sees a bound cgroup of the next identity
	// and moves it with one write.
	swapped := previous
	swapped.Container = id
	b.active[id.CgroupID] = swapped
	move, moved := b.moves[id.CgroupID]
	err := b.bind(next)
	c, ok := b.active[id.CgroupID]
	switch {
	case ok && c == swapped && err != nil:
		// The undo put the previous entry back: it is old's again, with
		// old's refused move (bind replaced it with next's wish).
		b.active[id.CgroupID] = previous
		if moved {
			b.moves[id.CgroupID] = move
		} else {
			delete(b.moves, id.CgroupID)
		}
	case ok && c == swapped:
		// The kernel value did not change (bind returned early): record
		// next itself, so its other fields (SkipArming) are current.
		b.active[id.CgroupID] = next
	}
	return err
}

// Ready is the final startup boundary.
func (b *Bindings) Ready(operators.GadgetContext) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.ready || b.stopped {
		return fmt.Errorf("binding controller is not running")
	}
	if b.startupError != nil {
		return b.startupError
	}
	b.startupComplete = true
	return nil
}

// recordError is called with mu held. Startup errors stay sticky.
func (b *Bindings) recordError(err error) error {
	b.lastError = err
	if err != nil && !b.startupComplete && b.startupError == nil {
		b.startupError = err
	}
	return err
}

func selector(c ContainerIdentity) execpolicy.Container {
	return execpolicy.Container{Runtime: c.Runtime, ID: c.ID}
}

func (b *Bindings) validate(c Binding) error {
	if c.Slot != PendingSlot && c.Slot >= b.config.Slots {
		return fmt.Errorf("policy slot %d out of range", c.Slot)
	}
	if c.Slot != PendingSlot && c.Strict {
		// A real slot's class is its publication's: a Strict field there
		// would outlive a flip of the slot to Audit.
		return fmt.Errorf("a Strict class on policy slot %d: only a pending binding carries its own class", c.Slot)
	}
	if c.RuntimeHelpers && !c.Subtree {
		return fmt.Errorf("the runtime helper exemption needs a subtree binding")
	}
	if c.Subtree && cgroupLevel(c.Container.CgroupPath) > b.config.SubtreeLevels {
		// The program would not see the binding from its descendants.
		return fmt.Errorf("subtree binding deeper than cgroup level %d", b.config.SubtreeLevels)
	}
	if b.config.SubtreeLevels > 0 && b.classOf(c) &&
		cgroupLevel(c.Container.CgroupPath) > b.config.SubtreeLevels {
		// A task that moves into a child cgroup would not be seen as
		// outside the Strict binding's scope, so it would not be judged.
		return fmt.Errorf("Strict binding deeper than cgroup level %d", b.config.SubtreeLevels)
	}
	return validate(c.Container)
}

// cgroupLevel is the cgroup v2 level of a path ("/a/b" is 2).
func cgroupLevel(path string) int {
	return strings.Count(strings.Trim(path, "/"), "/") + 1
}

// value is the kernel binding value of c.
func (b *Bindings) value(c Binding) bindingValue {
	v := bindingValue{Slot: c.Slot}
	if c.Subtree {
		v.Flags |= bindingSubtree
	}
	if b.classOf(c) {
		v.Flags |= bindingStrict
	}
	if c.RuntimeHelpers {
		v.Flags |= bindingRuntimeHelpers
	}
	return v
}

// classOf is the class of a binding: its own for a PendingSlot binding, else
// its slot's. Called with mu held.
func (b *Bindings) classOf(c Binding) bool {
	if c.Slot == PendingSlot {
		return c.Strict
	}
	return b.strict(c.Slot)
}

// ClassOf reports whether a binding is Strict: Binding.Strict for a
// PendingSlot binding, else the class of its slot (Strict).
func (b *Bindings) ClassOf(c Binding) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.classOf(c)
}

// Entry is a cgroup's kernel binding entry, without bindingRingChecked: a
// bind adds that flag only after its io_uring walk, so it does not tell which
// binding the entry is.
type Entry struct {
	Slot                            uint32
	Subtree, Strict, RuntimeHelpers bool
}

func entryOf(v bindingValue) Entry {
	return Entry{Slot: v.Slot, Subtree: v.Flags&bindingSubtree != 0, Strict: v.Flags&bindingStrict != 0, RuntimeHelpers: v.Flags&bindingRuntimeHelpers != 0}
}

// ReadEntry reads the kernel binding entry of a cgroup, whoever wrote it (an
// active binding, an adopted one, or another instance on the same state); ok
// is false when the cgroup has none.
func (b *Bindings) ReadEntry(cgroup uint64) (e Entry, ok bool, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.members == nil {
		return Entry{}, false, fmt.Errorf("binding controller is not running")
	}
	var v bindingValue
	if err := b.members.Lookup(cgroup, &v); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return Entry{}, false, nil
		}
		return Entry{}, false, fmt.Errorf("reading the binding of cgroup %d: %w", cgroup, err)
	}
	return entryOf(v), true, nil
}

// EntryOf is the kernel entry a bind of c writes (see Entry).
func (b *Bindings) EntryOf(c Binding) Entry {
	b.mu.Lock()
	defer b.mu.Unlock()
	return entryOf(b.value(c))
}

func validate(c ContainerIdentity) error {
	if strings.TrimSpace(c.Runtime) == "" || strings.TrimSpace(c.ID) == "" || c.CgroupID == 0 || c.CgroupPath == "/" || !strings.HasPrefix(c.CgroupPath, "/") {
		return fmt.Errorf("binding requires runtime, full container ID and non-root cgroup v2 identity")
	}
	return nil
}

func (b *Bindings) bind(c Binding) error {
	if err := b.validate(c); err != nil {
		return err
	}
	if b.slotState != nil && c.Slot != PendingSlot {
		// A pending binding has its own class, and its slot is never
		// published: the program finds no policy and decides by the class.
		if r := b.slots[c.Slot]; r == nil || !r.published {
			// The class is unknown and the program would see a slot
			// with no policy.
			return fmt.Errorf("policy slot %d is not published", c.Slot)
		}
	}
	id := c.Container
	previous, bound := b.active[id.CgroupID]
	if bound && previous.Container != id {
		return fmt.Errorf("cgroup identity conflicts with active binding")
	}
	// A bind attempt for a cgroup with a refused start move (moves) is the
	// newer wish: the record goes, whatever the outcome. A refused move
	// below records c instead (see the undo). retryMoves binds the
	// recorded wish itself, which keeps it until it succeeds.
	_, hadMove := b.moves[id.CgroupID]
	if hadMove && b.moves[id.CgroupID] != c {
		delete(b.moves, id.CgroupID)
	}
	// A SkipArming Strict binding never arms, so the walk below never runs
	// for it: a re-bind of the same value while it is unconfirmed checks it
	// without arming (checkOnly). A held ring keeps it unconfirmed (not a
	// failure, as a refresh below); a failed record too (the error).
	if bound && b.value(previous) == b.value(c) && !b.unarmed[id.CgroupID] &&
		!b.uncheckPending[id.CgroupID] && c.SkipArming &&
		b.ringUnconfirmed[id.CgroupID] && b.classOf(c) && b.walksCreds() {
		err := b.checkOnly(c)
		if err != nil && !errors.Is(err, ErrIoUringHeld) {
			return err
		}
		b.active[id.CgroupID] = c
		return nil
	}
	// A Strict binding that is unconfirmed binds again, so the walk can
	// confirm it (a refresh re-binds the same value). A SkipArming binding
	// that becomes one that arms binds again too: its tasks were never armed.
	// So does a binding whose unchecked entry is owed (uncheckPending): the
	// write below publishes it, and the bind fails while it fails.
	if bound && b.value(previous) == b.value(c) && !b.unarmed[id.CgroupID] &&
		!b.uncheckPending[id.CgroupID] &&
		(!previous.SkipArming || c.SkipArming) &&
		!(b.ringUnconfirmed[id.CgroupID] && b.classOf(c) && b.checkable(c)) {
		return nil
	}
	if !bound {
		for _, other := range b.active {
			if selector(other.Container) == selector(id) {
				return fmt.Errorf("container identity already bound to a different cgroup")
			}
		}
		if len(b.active) >= MaxBindings {
			return fmt.Errorf("container binding capacity exceeded")
		}
	}
	adopted, wasAdopted := b.adopted[id.CgroupID]
	if wasAdopted {
		// The entry as the kernel holds it now: an instance next to this
		// one may have rewritten it since the start.
		adopted = b.currentEntry(id.CgroupID, adopted)
		if adopted.Slot == PendingSlot {
			// Never trusted: the instance that wrote it may have owed
			// the write of its unchecked value (uncheckPending) when it
			// was replaced or stopped, since only a Strict pending
			// binding's walk leaves credentials unrecorded. The take-over
			// walks it as a new Strict binding, and a restore below writes
			// it without the check.
			adopted.Flags &^= bindingRingChecked
		}
	}
	// Already checked: an active Strict binding whose io_uring check passed,
	// or an adopted Strict entry with bindingRingChecked when the record kept
	// its credentials (no purge at start). Any other binding that becomes
	// Strict here is checked by the walk (newStrict).
	wasChecked := (bound && b.classOf(previous) && b.ringChecked[id.CgroupID]) ||
		(wasAdopted && adopted.Flags&bindingStrict != 0 && adopted.Flags&bindingRingChecked != 0 && !b.credsPurged)
	strict := b.classOf(c)
	checked := wasChecked && strict
	walked := false
	// A move off a Strict pending entry (it denies what it judges) to a
	// Strict real slot walks first, with the pending entry still installed:
	// the real policy is written only once the check passed, so no task
	// runs under it while the check can still refuse it. Arming marks tasks
	// (armed_tasks, one mark per task, whatever the slot) and the record
	// keys credentials by cgroup, so the walk is the same under either
	// entry. A refused walk writes nothing: the pending entry stays.
	prevPending := (bound && previous.Slot == PendingSlot && b.classOf(previous)) ||
		(wasAdopted && adopted.Slot == PendingSlot && adopted.Flags&bindingStrict != 0)
	// A SkipArming c (a parent cgroup binding) gets the same preflight without
	// arming: its check-only scan (scan), unless the pending binding's check
	// holds already (wasChecked, as an arming c is not refused then).
	prechecked := prevPending && c.Slot != PendingSlot && strict &&
		((b.armed != nil && !c.SkipArming) || (c.SkipArming && !wasChecked && b.walksCreds()))
	if prechecked {
		newStrict := !wasChecked
		// The walk runs with the pending entry's semantics (Strict,
		// PendingSlot), the entry still in force: a credential the record
		// cannot hold (full, over quota) is then an error
		// (ErrCredUnrecorded, pendingRecordFault), never a fault of c's
		// slot that would let the move publish without the credentials.
		probe := c
		probe.Slot, probe.Strict = PendingSlot, true
		check := func() error { return b.arm(probe, newStrict) }
		if c.SkipArming {
			check = func() error { return b.scan(probe) }
		}
		if err := check(); err != nil {
			if errors.Is(err, ErrContainerGone) {
				// Gone: nothing to protect; drop it as a failed fresh bind.
				// A failed delete of its entry is not a benign
				// disappearance: its error does not match
				// ErrContainerGone, so start and retryMoves (which skip a
				// gone container) report it, and the entry and any
				// recorded move stay until a retry removes them
				// (CodeRabbit #1160 4802841890).
				if derr := b.members.Delete(id.CgroupID); derr != nil && !errors.Is(derr, ebpf.ErrKeyNotExist) {
					return fmt.Errorf("removing the binding of a gone container (%v): %w", err, derr)
				}
				delete(b.adopted, id.CgroupID)
				delete(b.active, id.CgroupID)
				delete(b.unarmed, id.CgroupID)
				return errors.Join(err, b.forgetCreds(id.CgroupID))
			}
			// Nothing was published: the pending entry is as it was, now
			// unconfirmed (it walked, the walk refused c or failed), with
			// c as the move a heal retries when a move was deferred.
			if hadMove && (errors.Is(err, ErrIoUringHeld) || errors.Is(err, ErrCredUnrecorded)) {
				b.moves[id.CgroupID] = c
			}
			b.setRingChecked(id.CgroupID, false)
			if b.walksCreds() {
				b.ringUnconfirmed[id.CgroupID] = true
			}
			return err
		}
		walked = b.walksCreds()
		if newStrict && walked {
			checked = true
		}
	}
	if err := b.members.Put(id.CgroupID, b.kernelValue(c, checked)); err != nil {
		return fmt.Errorf("writing container binding: %w", err)
	}
	delete(b.uncheckPending, id.CgroupID) // the entry is written as the state holds it
	delete(b.adopted, id.CgroupID)        // this run owns the entry now
	// A slot move arms again too: a task that the old slot left unarmed (an
	// audit slot allows a fork whose child mark failed) must not escape the
	// new slot. A SkipArming binding never arms.
	if b.armed != nil && !c.SkipArming && !prechecked {
		newStrict := strict && !wasChecked
		if err := b.arm(c, newStrict); err != nil {
			// The walk of this cgroup found tasks whose credentials the
			// record lacks (the program counted nothing: PendingSlot). No
			// pending or adopted entry restored or kept below claims a
			// check (bindingRingChecked); a Strict one is unconfirmed. A
			// previous binding on a real slot keeps its check: its own
			// failed records are counted as faults of its slot.
			unrecorded := errors.Is(err, ErrCredUnrecorded)
			uncheckPrevious := unrecorded && previous.Slot == PendingSlot && b.classOf(previous)
			if checked && unrecorded {
				// The entry written for c carries bindingRingChecked (the
				// previous check), but c's walk found tasks whose
				// credentials the record lacks. If that entry stays (a
				// failed undo, keepFailed), it is unchecked and
				// unconfirmed, and a heal writes the unchecked value
				// (uncheckPending). A successful undo or restore writes
				// the entry it restores and clears uncheckPending.
				checked = false
				b.uncheckPending[id.CgroupID] = true
			}
			if bound && errors.Is(err, ErrIoUringHeld) && b.value(previous) == b.value(c) {
				// A re-bind of the same value (a refresh of an unconfirmed
				// binding): the entry already holds that value, so there is
				// nothing to undo. It stays as the kernel enforces it,
				// armed (arm armed the tasks before the ring check) and
				// unconfirmed, as a heal keeps it (healArm). Not a failure:
				// the caller commits and reports ProtectionUnconfirmed.
				// c, not previous: a SkipArming previous binding is not
				// checkable, yet c armed and found the ring.
				b.markUnchecked(id.CgroupID, c, b.classOf(previous), false)
				delete(b.unarmed, id.CgroupID)
				delete(b.ioUringAudit, id.CgroupID) // a Strict entry
				// c armed: a heal arms it and checks the ring again.
				b.active[id.CgroupID] = c
				return nil
			}
			// A held ring refused c (Strict: on a real slot, or Strict
			// pending) while the entry it replaces is a different
			// unconfirmed Strict one on a real slot (active, or adopted and
			// not trusted): keeping the old policy could be weaker than
			// c's (a Strict pending c denies more than any policy), and
			// the ring exposure is the same for both, so c is installed.
			// Its entry (written above, unchecked) stays; it is active and
			// unconfirmed, and a heal walks it and confirms it once the
			// ring is closed (healArm for a real slot; HealNode or a
			// re-bind for a pending one). Not a failure: the caller
			// commits and reports ProtectionUnconfirmed.
			// Restored below instead, with the error, as before:
			//   - an adopted entry equal to c's (a same-value active one is
			//     the refresh above);
			//   - a Strict pending entry: it denies more than c's policy;
			//   - an Audit entry: Audit to Strict needs a passed check, so
			//     c is not installed. Fail-closed at the owner level: the
			//     bind error makes the owner report the binding as not
			//     committed (unconfirmed) and retry it, so status never
			//     claims c's Strict protection while the cgroup runs the
			//     Audit entry.
			unchecked := adopted
			unchecked.Flags &^= bindingRingChecked
			prevStrictReal := (bound && b.classOf(previous) && previous.Slot != PendingSlot) ||
				(wasAdopted && adopted.Flags&bindingStrict != 0 && adopted.Slot != PendingSlot && unchecked != b.value(c))
			if errors.Is(err, ErrIoUringHeld) && prevStrictReal && b.classOf(c) {
				b.active[id.CgroupID] = c
				delete(b.adopted, id.CgroupID)
				delete(b.unarmed, id.CgroupID)
				delete(b.ioUringAudit, id.CgroupID)
				delete(b.moves, id.CgroupID)
				b.setRingChecked(id.CgroupID, false)
				b.ringUnconfirmed[id.CgroupID] = true
				b.setCredActive()
				return nil
			}
			if bound && !errors.Is(err, ErrContainerGone) {
				// Undo the move, so a retry moves and arms again.
				prevChecked := b.ringChecked[id.CgroupID] && !uncheckPrevious
				if perr := b.members.Put(id.CgroupID, b.kernelValue(previous, prevChecked)); perr != nil {
					b.keepFailed(c, checked)
					return errors.Join(err, perr)
				}
				// The previous entry is back as the state holds it.
				delete(b.uncheckPending, id.CgroupID)
				if hadMove && errors.Is(err, ErrIoUringHeld) && c.Slot != PendingSlot {
					// Still on the kept pending binding: c is the move a
					// heal retries now (retryMoves), not the older wish.
					b.moves[id.CgroupID] = c
				}
				if uncheckPrevious {
					// A Strict pending previous binding is restored
					// unchecked and unconfirmed, also when it does not arm
					// (SkipArming): a re-bind that arms walks it again; a
					// heal cannot (ErrNotHealable).
					b.setRingChecked(id.CgroupID, false)
					b.ringUnconfirmed[id.CgroupID] = true
					return err
				}
				b.markUnchecked(id.CgroupID, previous, b.classOf(previous), b.ringChecked[id.CgroupID])
				return err
			}
			if wasAdopted && !errors.Is(err, ErrContainerGone) {
				// Keep the entry the state had, so the container stays
				// protected until a retry binds it; without the check after
				// an unrecorded walk (unconfirmed by markUnchecked below).
				if unrecorded {
					adopted.Flags &^= bindingRingChecked
				}
				if perr := b.members.Put(id.CgroupID, adopted); perr != nil {
					b.keepFailed(c, checked)
					return errors.Join(err, perr)
				}
				delete(b.uncheckPending, id.CgroupID) // the adopted entry is back
				b.adopted[id.CgroupID] = adopted
				b.markUnchecked(id.CgroupID, c, adopted.Flags&bindingStrict != 0,
					adopted.Flags&bindingRingChecked != 0 && !b.credsPurged)
				return err
			}
			// A fresh bind (not bound, not adopted) that failed, for any
			// reason: remove the entry it wrote, so the cgroup is as before
			// the call and the caller sees the error. A container that is
			// gone needs no protection; a startup replay skips it, and keeps
			// an unrecorded Strict pending binding (see start). A gone
			// container whose entry could not be removed is not skipped:
			// the error does not match ErrContainerGone (CodeRabbit #1160
			// 4802841890). An entry already absent (ErrKeyNotExist: an
			// in-place replacement raced the old instance's unbind of the
			// same cgroup) is removed, as in the preflight.
			if derr := b.members.Delete(id.CgroupID); derr != nil && !errors.Is(derr, ebpf.ErrKeyNotExist) {
				b.keepFailed(c, checked)
				if errors.Is(err, ErrContainerGone) {
					return fmt.Errorf("removing the binding of a gone container (%v): %w", err, derr)
				}
				return errors.Join(err, derr)
			}
			delete(b.active, id.CgroupID)
			delete(b.unarmed, id.CgroupID)
			delete(b.ringChecked, id.CgroupID)
			return errors.Join(err, b.forgetCreds(id.CgroupID))
		}
		walked = b.walksCreds()
		if newStrict && walked {
			// The check passed: mark the entry only now, so an adopter
			// trusts it only after the check. A failed write is not
			// retried: the entry stays without the mark until it is
			// written again, and an adopter checks it again (safe).
			checked = true
			_ = b.members.Put(id.CgroupID, b.kernelValue(c, true))
		}
	}
	delete(b.unarmed, id.CgroupID)
	switch {
	case strict && !checked && !walked && c.SkipArming && b.walksCreds():
		// A Strict binding that does not arm is checked without arming
		// (checkOnly): confirmed when no task holds a ring and every
		// credential is recorded; otherwise it binds unconfirmed (a
		// re-bind or a heal checks it again). Never refused: the walk
		// below would refuse an arming binding, but status reports this
		// one as unconfirmed.
		if b.checkOnly(c) == nil {
			checked = true
		} else {
			b.ringUnconfirmed[id.CgroupID] = true
		}
	case walked || !strict:
		// The walk found no ring that refuses a Strict binding, or the
		// binding is not Strict.
		delete(b.ringUnconfirmed, id.CgroupID)
	}
	b.setRingChecked(id.CgroupID, checked)
	b.active[id.CgroupID] = c
	delete(b.moves, id.CgroupID) // a bind replaces a refused move
	b.setCredActive()
	return nil
}

// kernelValue is the kernel entry of c: its value, with bindingRingChecked
// when checked and the binding is Strict.
func (b *Bindings) kernelValue(c Binding, checked bool) bindingValue {
	v := b.value(c)
	if checked && v.Flags&bindingStrict != 0 {
		v.Flags |= bindingRingChecked
	}
	return v
}

func (b *Bindings) setRingChecked(cgroup uint64, checked bool) {
	if checked {
		b.ringChecked[cgroup] = true
	} else {
		delete(b.ringChecked, cgroup)
	}
}

// keepFailed tracks a binding whose kernel entry stays after a failed bind
// and a failed undo (the entry written for c), so Unbind can remove it and a
// retry arms again. An unchecked Strict entry has no bindingRingChecked, so a
// retry or an adopter checks again, and it is unconfirmed until then.
func (b *Bindings) keepFailed(c Binding, checked bool) {
	id := c.Container.CgroupID
	delete(b.moves, id) // the kernel keeps c's entry: a deferred move is moot
	b.active[id] = c
	b.unarmed[id] = true
	b.setRingChecked(id, checked)
	b.markUnchecked(id, c, b.classOf(c), checked)
}

// checkable reports whether a bind of c walks its tasks for io_uring rings:
// the section keeps a credential record and the binding arms.
func (b *Bindings) checkable(c Binding) bool {
	return b.armed != nil && !c.SkipArming && b.walksCreds()
}

// markUnchecked marks a binding unconfirmed when a failure leaves its kernel
// entry Strict without a passed io_uring check (whatever the error): its
// tasks were not walked, so rings opened before it may run under credentials
// the record lacks. The next bind walks it (see the early return in bind).
func (b *Bindings) markUnchecked(cgroup uint64, c Binding, strictEntry, checked bool) {
	// A SkipArming binding too: its check-only walk (a re-bind, a heal)
	// confirms it, and a heal does not reload for it (see Heal).
	if strictEntry && !checked && b.walksCreds() {
		b.ringUnconfirmed[cgroup] = true
	}
}

// currentEntry reads the kernel entry of an adopted binding at bind time. On a
// failed read it keeps the listed entry without bindingRingChecked (checked
// again, safe).
func (b *Bindings) currentEntry(cgroup uint64, listed bindingValue) bindingValue {
	var current bindingValue
	if b.members.Lookup(cgroup, &current) == nil {
		return current
	}
	listed.Flags &^= bindingRingChecked
	return listed
}

// walksCreds reports whether arm records the tasks' credentials (and finds
// their io_uring rings).
func (b *Bindings) walksCreds() bool { return b.creds != nil || b.recordCreds != nil }

// setCredActive writes the number of bindings for the credential record's
// share check (nothing when the section keeps no record): the entries of the
// pinned binding map, so two instances of this version that share the record
// (an in-place replacement) write the same count, and at least this
// instance's bindings.
// Two writes can still cross (each counted before the other's bind): the
// count then lags by those binds until the next write. A failed write does not
// fail the Bind or Unbind: a stale count only moves the share past the
// pressure level, and a Strict binding still fails closed on a full record.
// CredRecordHealth reports it and retries; so does each later write.
func (b *Bindings) setCredActive() {
	if b.creds == nil {
		return
	}
	n := len(b.active) + len(b.adopted)
	if pinned, err := countBindings(b.members); err == nil && pinned > n {
		n = pinned
	}
	b.credActiveErr = b.creds.setActive(n)
}

// countBindings counts the entries of the binding map with batch lookups (a
// map of MaxBindings entries: one or two calls).
func countBindings(m Map) (int, error) {
	em, ok := m.(*ebpf.Map)
	if !ok {
		return 0, fmt.Errorf("binding map cannot be counted")
	}
	keys := make([]uint64, MaxBindings)
	values := make([]bindingValue, MaxBindings)
	var cursor ebpf.MapBatchCursor
	total := 0
	for {
		n, err := em.BatchLookup(&cursor, keys, values, nil)
		total += n
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return total, nil
		}
		if err != nil {
			return 0, err
		}
	}
}

// RingUnconfirmed returns how many Strict bindings of a slot (adopted or
// active) may run io_uring requests under credentials the record lacks
// (ringUnconfirmed): their protection is unconfirmed until a bind walk finds
// no ring. It also counts a move to the slot that a held ring refused at
// start (moves). And a Strict pending binding kept at start or after a
// purge whose walk could not record every task (ErrCredUnrecorded) until a
// walk records them all.
func (b *Bindings) RingUnconfirmed(slot uint32) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, w := range b.moves {
		if w.Slot == slot {
			n++ // the cgroup is not on this slot yet
		}
	}
	for id := range b.ringUnconfirmed {
		if v, ok := b.adopted[id]; ok {
			if v.Slot == slot {
				n++
			}
		} else if c, ok := b.active[id]; ok && c.Slot == slot {
			n++
		}
	}
	return n
}

// CgroupRingUnconfirmed reports whether the protection of a cgroup's binding
// is not attested: true while its Strict binding (active or adopted) has not
// passed the io_uring check (ringUnconfirmed: a held ring, credentials the
// record lacks, a class change), while the write of its unchecked entry is
// owed (uncheckPending), while a held ring keeps it from its wanted slot
// (moves), and for an adopted Strict pending entry, whose check is never
// trusted (see bind). It is also true for a cgroup this instance does not
// bind (unknown): a caller must never read an absent binding as confirmed.
// It is false only for an active or adopted binding that is Audit (it claims
// no protection) or that passed the check.
func (b *Bindings) CgroupRingUnconfirmed(cgroup uint64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.moves[cgroup]; ok || b.uncheckPending[cgroup] {
		return true
	}
	if v, ok := b.adopted[cgroup]; ok {
		strict := v.Flags&bindingStrict != 0
		return strict && (v.Slot == PendingSlot || b.ringUnconfirmed[cgroup])
	}
	c, ok := b.active[cgroup]
	if !ok {
		return true // unknown: not attested
	}
	return b.classOf(c) && b.ringUnconfirmed[cgroup]
}

func (b *Bindings) unbind(c ContainerIdentity) error {
	if b.desired[selector(c)].Container == c {
		delete(b.desired, selector(c))
	}
	if _, ok := b.adopted[c.CgroupID]; ok {
		// The state's entry for this cgroup that no bind took over.
		if err := b.members.Delete(c.CgroupID); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("removing adopted container binding: %w", err)
		}
		delete(b.adopted, c.CgroupID)
		return b.forgetCreds(c.CgroupID)
	}
	if previous, ok := b.active[c.CgroupID]; !ok || previous.Container != c {
		return nil
	}
	if err := b.members.Delete(c.CgroupID); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("removing container binding: %w", err)
	}
	delete(b.active, c.CgroupID)
	delete(b.unarmed, c.CgroupID)
	return b.forgetCreds(c.CgroupID)
}

// forgetCreds drops the io_uring state of a cgroup that is no longer bound and
// deletes its credential counter (when the section keeps a record).
func (b *Bindings) forgetCreds(cgroup uint64) error {
	delete(b.moves, cgroup)
	delete(b.uncheckPending, cgroup)
	delete(b.ioUringAudit, cgroup)
	delete(b.ringChecked, cgroup)
	delete(b.ringUnconfirmed, cgroup)
	if b.creds == nil {
		return nil
	}
	err := b.creds.forget(cgroup)
	b.setCredActive()
	return err
}

// arm arms the running tasks of a binding (armExisting), then records their
// credentials. The binding is written first, so a credential prepared after
// the walk is recorded by the program.
//
// newStrict is set when the binding becomes Strict here without a check that
// passed before (a new binding, a move from an Audit slot, an entry without
// bindingRingChecked): then a task that holds io_uring rings refuses it
// (ErrIoUringHeld). A checked Strict binding keeps it: its rings were opened
// after the check, under recorded credentials. An Audit binding with rings
// binds and is reported (IoUringHeld).
func (b *Bindings) arm(c Binding, newStrict bool) error {
	if err := b.armExisting(b.armed, c.Container.CgroupPath); err != nil {
		return err
	}
	record := b.recordCreds
	if record == nil {
		if b.creds == nil {
			return nil
		}
		record = b.creds.record
	}
	v := b.value(c)
	ring, err := record(c.Container.CgroupID, c.Container.CgroupPath, v.Flags, v.Slot)
	if err != nil {
		return err
	}
	switch {
	case ring && newStrict:
		return fmt.Errorf("%w (container %s, cgroup %d)", ErrIoUringHeld, c.Container.ID, c.Container.CgroupID)
	case ring && !b.classOf(c):
		b.ioUringAudit[c.Container.CgroupID] = true
	default:
		delete(b.ioUringAudit, c.Container.CgroupID)
	}
	return nil
}

// checkOnly checks an unconfirmed SkipArming Strict binding without arming
// its tasks: it records their credentials and scans their io_uring rings.
// With no ring the binding is confirmed (bindingRingChecked); a ring
// (ErrIoUringHeld) or a failed record keeps it unconfirmed. Called with mu
// held.
func (b *Bindings) checkOnly(c Binding) error {
	if err := b.scan(c); err != nil {
		return err
	}
	id := c.Container.CgroupID
	delete(b.ringUnconfirmed, id)
	b.setRingChecked(id, true)
	_ = b.members.Put(id, b.kernelValue(c, true)) // not retried: an adopter checks again
	return nil
}

// scan records the credentials of c's tasks and scans their io_uring rings,
// without arming them and without changing any state: ErrIoUringHeld when a
// task holds a ring, the record's error when it fails. Called with mu held.
func (b *Bindings) scan(c Binding) error {
	record := b.recordCreds
	if record == nil {
		record = b.creds.record // walksCreds: one of them is set
	}
	v := b.value(c)
	ring, err := record(c.Container.CgroupID, c.Container.CgroupPath, v.Flags, v.Slot)
	if err != nil {
		return err
	}
	if ring {
		return fmt.Errorf("%w (container %s, cgroup %d)", ErrIoUringHeld, c.Container.ID, c.Container.CgroupID)
	}
	return nil
}

// Kept reports whether the kernel holds an entry for the cgroup (an active
// or adopted binding), and whether that entry is Strict: a refused bind
// (ErrIoUringHeld) leaves the previous entry in place, which enforces only
// when it is Strict (an Audit entry only reports).
func (b *Bindings) Kept(cgroup uint64) (kept, strict bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if c, ok := b.active[cgroup]; ok {
		return true, b.classOf(c)
	}
	if v, ok := b.adopted[cgroup]; ok {
		return true, v.Flags&bindingStrict != 0
	}
	return false, false
}

// IoUringHeld reports whether an Audit binding's tasks held io_uring rings
// at its last bind (reported, not refused).
func (b *Bindings) IoUringHeld(cgroup uint64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.ioUringAudit[cgroup]
}

func (b *Bindings) Start(gc operators.GadgetContext) error {
	b.mu.Lock()
	b.gc = gc
	b.mu.Unlock()
	if err := checkBindingsVersion(gc); err != nil {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.recordError(err)
	}
	if err := b.checkTestSwitches(gc); err != nil {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.recordError(err)
	}
	getMap := func(name string) (*ebpf.Map, error) {
		value, _ := gc.GetVar(operators.MapPrefix + name)
		m, ok := value.(*ebpf.Map)
		if !ok || m == nil {
			return nil, fmt.Errorf("missing BPF map %s", name)
		}
		return m, nil
	}
	// The section's pinned maps carry its prefix (../pin.h).
	getPinned := func(name string) (*ebpf.Map, error) { return getMap(b.config.MapPrefix + name) }
	var policy Map
	if b.config.WritePolicy != nil {
		p, err := getMap(b.config.PolicyMap)
		if err != nil {
			return err
		}
		policy = p
	} else {
		state, err := getPinned(SlotStateMap)
		if err != nil {
			return err
		}
		publish := map[string]Map{}
		for _, name := range b.config.PublishMaps {
			if publish[name], err = getPinned(name); err != nil {
				return err
			}
		}
		if err := b.setPublishMaps(state, publish); err != nil {
			return err
		}
	}
	members, err := getPinned(BindingsMap)
	if err != nil {
		return err
	}
	var faults FaultMap
	if b.config.FaultMap != "" {
		if faults, err = getPinned(b.config.FaultMap); err != nil {
			return err
		}
		if faults.Type() != ebpf.Array || faults.KeySize() != 4 || faults.ValueSize() != 8 || faults.MaxEntries() < b.config.Slots {
			return fmt.Errorf("invalid fault map layout")
		}
	}
	var witness FaultMap
	if b.config.WitnessMap != "" {
		if witness, err = getPinned(b.config.WitnessMap); err != nil {
			return err
		}
		if witness.Type() != ebpf.Array || witness.KeySize() != 4 || witness.ValueSize() != 8 || witness.MaxEntries() != armingWitnessCount {
			return fmt.Errorf("invalid witness map layout")
		}
	}
	var armed Map
	if b.config.ArmMap != "" {
		if armed, err = getPinned(b.config.ArmMap); err != nil {
			return err
		}
		if armed.Type() != ebpf.TaskStorage {
			return fmt.Errorf("invalid arming map layout")
		}
	}
	if err := b.counterMaps(getPinned); err != nil {
		return err
	}
	if b.config.CredWalk != "" {
		creds, err := credRecordFrom(gc, b.config)
		if err != nil {
			return err
		}
		b.mu.Lock()
		b.creds = creds
		b.mu.Unlock()
	}
	if err := b.start(policy, members, armed, faults, witness); err != nil {
		return err
	}
	// Telemetry only: a missing or unexpected counters map never fails the
	// instance. VerdictCounters then reports it unavailable.
	if counters, err := getMap("counters"); err == nil && counters.Type() == ebpf.PerCPUArray && counters.KeySize() == 4 && counters.ValueSize() == 8 && counters.MaxEntries() >= verdictCounterBase {
		b.mu.Lock()
		b.counters = counters
		b.counterSlots = min(counters.MaxEntries(), verdictCounterCount)
		b.mu.Unlock()
	}
	// Telemetry only too (summaries.go).
	if summaries, err := getMap("verdict_summaries"); err == nil && summaries.Type() == ebpf.Hash &&
		summaries.KeySize() == summaryKeySize && summaries.ValueSize() == summaryValueSize {
		b.summaryMu.Lock()
		b.summaries = summaries
		b.summaryMu.Unlock()
	}
	return nil
}

// verdictCounterCount is VERDICT_COUNT_MAX in ../verdict.h; verdictCounterBase
// is the count without the summary overflow slot (an image built before it).
const (
	verdictCounterCount = 7
	verdictCounterBase  = 6
)

// VerdictCounters are the counters of ../verdict.h, summed over all CPUs,
// since the instance started.
type VerdictCounters struct {
	Denied    uint64 // deny decisions, audit and enforce
	Submitted uint64 // verdict events written to the ring buffer
	// Dropped: the ring buffer was full. RateLimited: the per-CPU report
	// limit skipped the event. Both are denies with no event.
	Dropped       uint64
	Allowed       uint64
	SectionErrors uint64
	RateLimited   uint64
	// SummaryOverflow: lost denies (dropped or rate limited) that got no
	// summary because the summary map was full.
	SummaryOverflow uint64
}

// VerdictCounters reads the gadget's verdict counters.
func (b *Bindings) VerdictCounters() (VerdictCounters, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.counters == nil {
		return VerdictCounters{}, fmt.Errorf("verdict counters unavailable")
	}
	var totals [verdictCounterCount]uint64
	for i := range totals[:b.counterSlots] {
		var perCPU []uint64
		if err := b.counters.Lookup(uint32(i), &perCPU); err != nil {
			return VerdictCounters{}, fmt.Errorf("reading verdict counter %d: %w", i, err)
		}
		for _, v := range perCPU {
			totals[i] += v
		}
	}
	return VerdictCounters{Denied: totals[0], Submitted: totals[1], Dropped: totals[2], Allowed: totals[3], SectionErrors: totals[4], RateLimited: totals[5], SummaryOverflow: totals[6]}, nil
}

// armingWitnessCount is ARMING_WITNESS_MAX in ../arming.h.
const armingWitnessCount = 2

// ArmingWitness holds the node-wide witness counters of ../arming.h since the
// instance started.
type ArmingWitness struct {
	// NodeFaults: a child mark failed outside a Strict binding, for a child
	// that may start in any cgroup. A nonzero count is a fault of every
	// Strict binding.
	NodeFaults uint64
	// ExemptExecs: execs that the runtime helper exemption left unarmed.
	ExemptExecs uint64
}

// ArmingWitness reads the witness counters.
func (b *Bindings) ArmingWitness() (ArmingWitness, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.witness == nil {
		return ArmingWitness{}, fmt.Errorf("no witness map configured")
	}
	var w [armingWitnessCount]uint64
	for i := range w {
		if err := b.witness.Lookup(uint32(i), &w[i]); err != nil {
			return ArmingWitness{}, fmt.Errorf("reading witness counter %d: %w", i, err)
		}
	}
	// A counter below its base moved backwards (the map was created again):
	// unknown, never zero.
	if w[0] < b.nodeFaultBase {
		return ArmingWitness{}, fmt.Errorf("node fault counter moved backwards (%d below %d)", w[0], b.nodeFaultBase)
	}
	if w[1] < b.exemptSeen {
		return ArmingWitness{}, fmt.Errorf("exempted exec counter moved backwards (%d below %d)", w[1], b.exemptSeen)
	}
	b.exemptSeen = w[1]
	return ArmingWitness{NodeFaults: w[0] - b.nodeFaultBase, ExemptExecs: w[1]}, nil
}

// SlotFaults returns the faults counted for a slot since the instance started
// (see ../arming.h), or, for a published slot, since its first publish or its
// last Heal. A nonzero count means a task of a Strict binding may be outside
// the rules, was refused a fork, or met a slot with no policy.
func (b *Bindings) SlotFaults(slot uint32) (uint64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.faults == nil {
		return 0, fmt.Errorf("no fault map configured")
	}
	if slot == PendingSlot {
		// Not a slot: the kernel counts nothing there. Unknown, never zero.
		return 0, fmt.Errorf("the pending slot has no fault counter")
	}
	var count uint64
	if err := b.faults.Lookup(slot, &count); err != nil {
		return 0, fmt.Errorf("reading tracking faults: %w", err)
	}
	if r := b.slots[slot]; r != nil && r.published {
		if r.faultUnknown {
			return 0, fmt.Errorf("slot %d fault count unknown: its base could not be read", slot)
		}
		// Below the base: the counter moved backwards. Unknown, never zero.
		if count < r.faultBase {
			return 0, fmt.Errorf("slot %d fault counter moved backwards (%d below %d)", slot, count, r.faultBase)
		}
		count -= r.faultBase
	}
	return count, nil
}

// keepUnrecorded installs a startup binding whose walk armed its tasks but
// could not record all their credentials (ErrCredUnrecorded, a Strict pending
// binding), or the binding kept when a take-over of an adopted Strict entry
// whose check is not trusted found a ring (ErrIoUringHeld; c itself, or the
// pending entry's own flags, see start): one binding must not stop the start of the
// whole section, and dropping it would leave its cgroup unprotected. Its
// kernel entry is written without bindingRingChecked (a Strict entry denies
// what it judges), it is active, and it is unconfirmed (RingUnconfirmed), so
// a heal walks it again and confirms it once the record has room and no ring
// is held. A failed write fails the start. Called with mu held.
func (b *Bindings) keepUnrecorded(c Binding) error {
	id := c.Container.CgroupID
	if err := b.members.Put(id, b.kernelValue(c, false)); err != nil {
		return fmt.Errorf("keeping an unrecorded Strict pending binding: %w", err)
	}
	delete(b.uncheckPending, id)
	delete(b.adopted, id)
	if b.creds != nil {
		// A fresh bind's failure path forgot its counter: it counts again.
		delete(b.creds.draining, id)
	}
	b.active[id] = c
	delete(b.unarmed, id)
	delete(b.ioUringAudit, id)
	b.setRingChecked(id, false)
	b.ringUnconfirmed[id] = true
	b.setCredActive()
	return nil
}

// keepRefusedMove keeps the adopted Strict pending entry v when a startup
// move to c (another slot) was refused: the pending entry stays as the kernel
// holds it, never moved before the check passes (it denies more than c's
// policy). It becomes an active Strict pending binding with the entry's
// flags under c's identity, unchecked and unconfirmed, and c is recorded
// (moves): a heal of c's slot (or a node heal) binds c again once the ring is
// closed and the record has room, which moves it (retryMoves); a bind or
// unbind of the cgroup by the owner replaces it. The kernel's flags come from
// the entry (what it enforces); the identity and SkipArming, which the kernel
// does not hold, from c: a binding that must not arm (a parent cgroup binding,
// its runtime helpers exempt) stays one, so a heal takes the check-only path
// for it, never healArm. Called with mu held.
func (b *Bindings) keepRefusedMove(c Binding, v bindingValue) error {
	kept := Binding{Container: c.Container, Slot: PendingSlot, Strict: true, SkipArming: c.SkipArming,
		Subtree: v.Flags&bindingSubtree != 0, RuntimeHelpers: v.Flags&bindingRuntimeHelpers != 0}
	if err := b.keepUnrecorded(kept); err != nil {
		return err
	}
	// The owner records c on its slot: that slot is not healthy until a
	// heal moves the cgroup there.
	b.moves[c.Container.CgroupID] = c
	return nil
}

// start writes and freezes the policy before any binding is written.
func (b *Bindings) start(policy Map, members BindingMap, armed Map, faults, witness FaultMap) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stopped {
		return fmt.Errorf("binding controller already stopped")
	}
	if b.ready {
		return fmt.Errorf("binding controller already started")
	}
	if members == nil || members.Type() != ebpf.Hash || members.KeySize() != 8 || members.ValueSize() != 8 || members.MaxEntries() != MaxBindings {
		return fmt.Errorf("invalid binding map layout")
	}
	if b.config.WritePolicy != nil {
		if err := b.config.WritePolicy(policy); err != nil {
			return err
		}
		if err := policy.Freeze(); err != nil {
			return fmt.Errorf("freezing policy: %w", err)
		}
	}
	b.members, b.armed, b.faults, b.witness = members, armed, faults, witness
	if len(b.config.InitialPublications) > 0 && b.slotState == nil {
		return b.recordError(fmt.Errorf("initial publications need the slot state map"))
	}
	if b.slotState != nil {
		// The state is pinned: start from what the kernel holds.
		if err := b.adopt(); err != nil {
			return b.recordError(err)
		}
	}
	for _, p := range b.config.InitialPublications {
		if err := b.publishSlot(p); err != nil {
			return b.recordError(err)
		}
	}
	if b.creds != nil {
		purged, err := b.creds.prepare()
		b.credsPurged = purged
		if err == nil && purged {
			err = b.recordAdopted()
		}
		if err == nil {
			err = b.creds.drainOrphans(b.members)
		}
		if err == nil {
			b.setCredActive()
			err = b.credActiveErr
		}
		if err != nil {
			return b.recordError(err)
		}
	}
	for _, c := range b.desired {
		v, adopted := b.adopted[c.Container.CgroupID]
		// An adopted Strict entry whose check is not trusted: a pending
		// one (see bind), or one adopt found unconfirmed (no
		// bindingRingChecked). Its take-over walks as a new Strict binding.
		distrusted := adopted && v.Flags&bindingStrict != 0 &&
			(v.Slot == PendingSlot || b.ringUnconfirmed[c.Container.CgroupID])
		err := b.bind(c)
		refused := errors.Is(err, ErrIoUringHeld) || errors.Is(err, ErrCredUnrecorded)
		switch {
		case distrusted && refused && v.Slot == PendingSlot && c.Slot != PendingSlot:
			// A move off an adopted Strict pending entry that the preflight
			// refused (a held ring, or credentials the record cannot
			// hold). Not a start failure: the pending entry is kept and c
			// recorded (keepRefusedMove), never c installed.
			err = b.keepRefusedMove(c, v)
		case errors.Is(err, ErrCredUnrecorded) && c.Slot == PendingSlot:
			// A Strict pending c whose walk could not record every task
			// (only a walk with pending semantics reports it). Never a
			// real-slot c, whatever the case order: keepUnrecorded would
			// install it without its credentials; such an error fails
			// the start (copilot-19 review LOW 3).
			err = b.keepUnrecorded(c)
		case distrusted && errors.Is(err, ErrIoUringHeld) && c.Slot == PendingSlot && c.Strict:
			// The take-over found a ring. Not a start failure: a
			// replacement must not be blocked (the instance it replaces
			// may enforce nothing). c is Strict pending too: kept,
			// unchecked and unconfirmed.
			err = b.keepUnrecorded(c)
		case distrusted && errors.Is(err, ErrIoUringHeld) && v.Slot != PendingSlot:
			// The same for c equal to the adopted Strict real-slot entry
			// (a different one is installed by bind itself): the entry is
			// c's, kept as the kernel holds it, unchecked and unconfirmed;
			// a heal of its slot walks it and confirms it.
			err = b.keepUnrecorded(c)
		}
		if err != nil && !errors.Is(err, ErrContainerGone) {
			return b.recordError(err)
		}
	}
	b.desired = nil
	b.ready = true
	return nil
}

func (b *Bindings) Stop(operators.GadgetContext) error {
	b.stopSummaries()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stopped = true
	b.ready = false
	return nil
}

func (b *Bindings) Close(gc operators.GadgetContext) error { return b.Stop(gc) }
