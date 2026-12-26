// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

// Package runtime is the native owner of the enforce_network gadget. The
// binding controller comes from the common enforcement package; this package
// adds the network policy maps and the operator registration.
package runtime

import (
	"errors"
	"fmt"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/spf13/viper"
	"golang.org/x/sys/unix"

	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-context"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/params"
	"github.com/kubescape/node-agent/pkg/ebpf/gadgets/common/enforcement"
	netpolicy "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_network/policy"
)

const (
	// MapPrefix is SANDBOX_SECTION of ../program.bpf.c: the prefix of the
	// section's pinned maps.
	MapPrefix = "sbx2_net_"
	// LegacyMapPrefix is the egress-only layout (before the listen hooks).
	// Its pins are never opened; an owner removes them with the section's
	// own.
	LegacyMapPrefix = "sbx1_net_"
	operatorName    = "enforce-network"
	annotation      = "annotations.enforce-network"
	configKey       = "enforce-network/config"
	bindingsKey     = "enforce-network/bindings"
)

// Programs maps each LSM program of ../program.bpf.c to its hook: the
// expected live links (every hook; a subset is never Ready) and the hook an
// attach error names.
var Programs = map[string]string{
	"ig_net_connect": "socket_connect",
	"ig_net_sendmsg": "socket_sendmsg",
	"ig_net_bind":    "socket_bind",
	"ig_net_listen":  "socket_listen",
	"ig_net_accept":  "socket_accept",
}

type ContainerIdentity = enforcement.ContainerIdentity

// Hooks lists the int LSM hooks of the gadget with their argument count
// (without `ret`). Each program reads the previous verdict, `ret`, right after
// them, so the counts must match the running kernel.
var Hooks = map[string]int{"socket_connect": 3, "socket_sendmsg": 3, "socket_bind": 3, "socket_listen": 2, "socket_accept": 2}

// checkKernel refuses a kernel whose hook signatures differ from Hooks
// (replaced in tests).
var checkKernel = func() error {
	kernel, err := btf.LoadKernelSpec()
	if err != nil {
		return fmt.Errorf("kernel BTF: %w", err)
	}
	return enforcement.CheckLSMHookArgs(kernel, Hooks)
}

// Config holds the compiled rules and the initial container selection.
type Config struct {
	Policy          netpolicy.Compiled
	InitialBindings []enforcement.Binding
	// FaultInjection admits the test switches (testSwitches); only kernel
	// tests set it.
	FaultInjection bool
}

// testSwitches are the section's fault-injection constants.
var testSwitches = []string{"net_fail_addr_reads"}

func WithConfig(config Config) gadgetcontext.Option {
	p := &config.Policy
	p.Slots = append([]netpolicy.SlotValue(nil), p.Slots...)
	p.Prefixes = append([]netpolicy.PrefixEntry(nil), p.Prefixes...)
	p.Lists = append([]netpolicy.RuleList(nil), p.Lists...)
	config.InitialBindings = append([]enforcement.Binding(nil), config.InitialBindings...)
	return func(gc *gadgetcontext.GadgetContext) { gc.SetVar(configKey, config) }
}

// GetBindings returns the controller of a running instance.
func GetBindings(gc operators.GadgetContext) (*enforcement.Bindings, error) {
	value, _ := gc.GetVar(bindingsKey)
	b, ok := value.(*instance)
	if !ok {
		return nil, fmt.Errorf("network binding controller is unavailable")
	}
	return b.Bindings, nil
}

// GetPublisher returns the function that publishes a one-slot compiled policy
// into a slot of a running instance.
func GetPublisher(gc operators.GadgetContext) (func(slot uint32, p netpolicy.Compiled) error, error) {
	value, _ := gc.GetVar(bindingsKey)
	b, ok := value.(*instance)
	if !ok {
		return nil, fmt.Errorf("network binding controller is unavailable")
	}
	return b.Publish, nil
}

func validateConfig(config Config) error {
	p := config.Policy
	if p.Generation == 0 || len(p.Slots) > netpolicy.KernelMaxSlots ||
		len(p.Prefixes) > netpolicy.KernelMaxPrefixes || len(p.Lists) > netpolicy.KernelMaxLists {
		return fmt.Errorf("invalid compiled network policy")
	}
	for i, s := range p.Slots {
		if s.Generation != p.Generation {
			return fmt.Errorf("slot %d carries another generation", i)
		}
	}
	for _, e := range p.Prefixes {
		if int(e.Key.Slot&^netpolicy.KeyListen) >= len(p.Slots) || int(e.List) >= len(p.Lists) || e.Key.PrefixLen < 32 || e.Key.PrefixLen > 32+128 {
			return fmt.Errorf("invalid prefix entry for slot %d", e.Key.Slot)
		}
	}
	for i, l := range p.Lists {
		if l.Len > netpolicy.KernelListLen {
			return fmt.Errorf("rule list %d is too long", i)
		}
	}
	return nil
}

// checkMap compares a map with its declaration in network_policy.h. Every
// policy map is read-only for the program.
func checkMap(m enforcement.Map, name string, typ ebpf.MapType, key, value, max uint32) error {
	if m == nil || m.Type() != typ || m.KeySize() != key || m.ValueSize() != value || m.MaxEntries() != max || m.Flags()&unix.BPF_F_RDONLY_PROG == 0 {
		return fmt.Errorf("invalid immutable network policy map layout: %s", name)
	}
	return nil
}

// slotPolicy is what one slot publishes: its header, its prefixes (List
// indexes lists) and the rule lists they use.
type slotPolicy struct {
	header   netpolicy.SlotValue
	prefixes []netpolicy.PrefixEntry
	lists    []netpolicy.RuleList
}

// splitSlots splits a compiled policy per slot. The compiler shares a rule
// list between slots; each slot gets its own copy, so a publication never
// depends on another one.
func splitSlots(p netpolicy.Compiled) []slotPolicy {
	out := make([]slotPolicy, len(p.Slots))
	local := make([]map[uint32]uint32, len(p.Slots))
	for i, s := range p.Slots {
		out[i].header = s
		local[i] = map[uint32]uint32{}
	}
	for _, e := range p.Prefixes {
		slot := e.Key.Slot &^ netpolicy.KeyListen
		sp, ids := &out[slot], local[slot]
		id, ok := ids[e.List]
		if !ok {
			id = uint32(len(sp.lists))
			ids[e.List] = id
			sp.lists = append(sp.lists, p.Lists[e.List])
		}
		e.List = id
		sp.prefixes = append(sp.prefixes, e)
	}
	return out
}

// listPool allocates rule list indexes of net_rules to the storage buffers.
// Only the publication that took a storage's lists releases them.
type listPool struct {
	mu   sync.Mutex
	free []uint32
	used map[uint32][]uint32 // storage -> its list indexes
	// owner: the publication that took them (see publication).
	owner map[uint32]*slotPolicy
}

func newListPool() *listPool {
	p := &listPool{used: map[uint32][]uint32{}, owner: map[uint32]*slotPolicy{}}
	for i := netpolicy.KernelMapLists - 1; i >= 0; i-- {
		p.free = append(p.free, uint32(i))
	}
	return p
}

// adoptedLists is the owner of the lists of an adopted publication.
var adoptedLists = &slotPolicy{}

// reserve marks the lists an adopted publication uses at a storage index.
func (p *listPool) reserve(storage uint32, ids []uint32) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.used[storage]; ok {
		return fmt.Errorf("storage %d already holds rule lists", storage)
	}
	taken := map[uint32]bool{}
	for _, id := range ids {
		taken[id] = true
	}
	free := make([]uint32, 0, len(p.free))
	for _, id := range p.free {
		if !taken[id] {
			free = append(free, id)
		}
	}
	if len(p.free)-len(free) != len(taken) {
		return fmt.Errorf("storage %d uses rule lists that another storage holds", storage)
	}
	p.free = free
	p.used[storage], p.owner[storage] = ids, adoptedLists
	return nil
}

func (p *listPool) take(owner *slotPolicy, storage uint32, n int) ([]uint32, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.used[storage]; ok {
		return nil, fmt.Errorf("storage %d already holds rule lists", storage)
	}
	if n > len(p.free) {
		return nil, fmt.Errorf("%d rule lists needed, %d free", n, len(p.free))
	}
	ids := append([]uint32(nil), p.free[len(p.free)-n:]...)
	p.free = p.free[:len(p.free)-n]
	p.used[storage], p.owner[storage] = ids, owner
	return ids, nil
}

// owns reports whether owner took the storage's lists.
func (p *listPool) owns(owner *slotPolicy, storage uint32) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.owner[storage] == owner
}

// release returns the storage's lists when owner took them.
func (p *listPool) release(owner *slotPolicy, storage uint32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.owner[storage] != owner {
		return
	}
	p.free = append(p.free, p.used[storage]...)
	delete(p.used, storage)
	delete(p.owner, storage)
}

// storagePrefixes returns the prefix keys of a storage index and the rule
// lists they use.
func storagePrefixes(maps map[string]enforcement.Map, storage uint32) ([]netpolicy.PrefixKey, []uint32, error) {
	m, ok := maps["net_prefix"].(*ebpf.Map)
	if !ok {
		return nil, nil, fmt.Errorf("network prefix map cannot be listed")
	}
	var (
		key   netpolicy.PrefixKey
		list  uint32
		keys  []netpolicy.PrefixKey
		lists []uint32
		seen  = map[uint32]bool{}
	)
	it := m.Iterate()
	for it.Next(&key, &list) {
		if key.Slot&^netpolicy.KeyListen != storage {
			continue
		}
		keys = append(keys, key)
		if !seen[list] {
			seen[list] = true
			lists = append(lists, list)
		}
	}
	return keys, lists, it.Err()
}

// occupied scans the network maps once for the storage buffers that hold
// entries (a header or prefixes), and reserves the rule lists each one uses,
// so no new publication takes a list that an adopted buffer (active, or
// waiting for its purge) holds.
func (i *instance) occupied(maps map[string]enforcement.Map) (map[uint32]bool, error) {
	slots, ok := maps["net_slots"].(*ebpf.Map)
	if !ok {
		return nil, fmt.Errorf("network slot map cannot be listed")
	}
	prefixes, ok := maps["net_prefix"].(*ebpf.Map)
	if !ok {
		return nil, fmt.Errorf("network prefix map cannot be listed")
	}
	out := map[uint32]bool{}
	var (
		storage uint32
		header  netpolicy.SlotValue
	)
	it := slots.Iterate()
	for it.Next(&storage, &header) {
		if header != (netpolicy.SlotValue{}) {
			out[storage] = true
		}
	}
	if err := it.Err(); err != nil {
		return nil, err
	}
	var (
		key   netpolicy.PrefixKey
		list  uint32
		lists = map[uint32][]uint32{}
		seen  = map[[2]uint32]bool{}
	)
	pit := prefixes.Iterate()
	for pit.Next(&key, &list) {
		storage := key.Slot &^ netpolicy.KeyListen
		out[storage] = true
		if !seen[[2]uint32{storage, list}] {
			seen[[2]uint32{storage, list}] = true
			lists[storage] = append(lists[storage], list)
		}
	}
	if err := pit.Err(); err != nil {
		return nil, err
	}
	for storage, ids := range lists {
		if err := i.lists.reserve(storage, ids); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// classOf reads the class of an adopted publication from its header.
func classOf(maps map[string]enforcement.Map, storage uint32) (bool, error) {
	m, ok := maps["net_slots"].(interface {
		Lookup(key, valueOut interface{}) error
	})
	if !ok {
		return false, fmt.Errorf("network slot map cannot be read")
	}
	var header netpolicy.SlotValue
	if err := m.Lookup(storage, &header); err != nil {
		return false, fmt.Errorf("reading the header of storage %d: %w", storage, err)
	}
	return header.Mode == netpolicy.KernelModeEnforce, nil
}

// purge deletes every entry of a storage index (its prefixes and header)
// and returns its lists to the pool, whoever took them: a buffer an adopted
// state left, whose compiled entries this instance does not know.
func (i *instance) purge(maps map[string]enforcement.Map, storage uint32) error {
	keys, _, err := storagePrefixes(maps, storage)
	if err != nil {
		return err
	}
	errs := []error{maps["net_slots"].Put(storage, netpolicy.SlotValue{})}
	for _, k := range keys {
		if err := maps["net_prefix"].Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	i.lists.mu.Lock()
	owner := i.lists.owner[storage]
	i.lists.mu.Unlock()
	i.lists.release(owner, storage)
	return nil
}

// publication writes one slot at a storage index: rule lists, prefixes, and
// the slot header last (the slot is judged only once its header exists).
func (i *instance) publication(slot uint32, policy slotPolicy) enforcement.Publication {
	sp := &policy
	return enforcement.Publication{Slot: slot, Generation: sp.header.Generation, Strict: sp.header.Mode == netpolicy.KernelModeEnforce,
		Write: func(maps map[string]enforcement.Map, storage uint32) error {
			slots, prefixes, lists := maps["net_slots"], maps["net_prefix"], maps["net_rules"]
			if err := errors.Join(checkMap(slots, "net_slots", ebpf.Array, 4, netpolicy.KernelSlotSize, netpolicy.KernelStorage),
				checkMap(prefixes, "net_prefix", ebpf.LPMTrie, netpolicy.KernelPrefixKeySize, 4, netpolicy.KernelMapPrefixes),
				checkMap(lists, "net_rules", ebpf.Array, 4, netpolicy.KernelListSize, netpolicy.KernelMapLists)); err != nil {
				return err
			}
			ids, err := i.lists.take(sp, storage, len(sp.lists))
			if err != nil {
				return err
			}
			for k, l := range sp.lists {
				if err := lists.Put(ids[k], l); err != nil {
					return fmt.Errorf("writing rule list: %w", err)
				}
			}
			for _, e := range sp.prefixes {
				key := e.Key
				key.Slot = storage | e.Key.Slot&netpolicy.KeyListen
				if err := prefixes.Put(key, ids[e.List]); err != nil {
					return fmt.Errorf("writing prefix: %w", err)
				}
			}
			if err := slots.Put(storage, sp.header); err != nil {
				return fmt.Errorf("writing slot header: %w", err)
			}
			return nil
		},
		Delete: func(maps map[string]enforcement.Map, storage uint32) error {
			if !i.lists.owns(sp, storage) {
				// Write took nothing (its first step), so it wrote nothing.
				return nil
			}
			errs := []error{maps["net_slots"].Put(storage, netpolicy.SlotValue{})}
			for _, e := range sp.prefixes {
				key := e.Key
				key.Slot = storage | e.Key.Slot&netpolicy.KeyListen
				if err := maps["net_prefix"].Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
					errs = append(errs, err)
				}
			}
			if err := errors.Join(errs...); err != nil {
				return err // the lists stay allocated until a delete succeeds
			}
			i.lists.release(sp, storage)
			return nil
		}}
}

// StrictSlots returns the class of each slot: a slot is Strict when its mode
// is enforce (an enforce rule or default, see netpolicy).
func StrictSlots(p netpolicy.Compiled) func(uint32) bool {
	return func(slot uint32) bool {
		return int(slot) < len(p.Slots) && p.Slots[slot].Mode == netpolicy.KernelModeEnforce
	}
}

// instance is the binding controller of a running gadget instance, with the
// rule list pool its publications share.
type instance struct {
	*enforcement.Bindings
	lists *listPool
}

// Publish publishes slot 0 of a compiled policy (one combination) into slot.
func (i *instance) Publish(slot uint32, p netpolicy.Compiled) error {
	if len(p.Slots) != 1 {
		return fmt.Errorf("a publication holds one slot, not %d", len(p.Slots))
	}
	return i.Bindings.Publish(i.publication(slot, splitSlots(p)[0]))
}

type operator struct{}

func New() operators.DataOperator            { return &operator{} }
func init()                                  { operators.RegisterDataOperator(New()) }
func (*operator) Name() string               { return operatorName }
func (*operator) Priority() int              { return 1 }
func (*operator) Init(*params.Params) error  { return nil }
func (*operator) GlobalParams() api.Params   { return nil }
func (*operator) InstanceParams() api.Params { return nil }

func (*operator) InstantiateDataOperator(gc operators.GadgetContext, _ api.ParamValues) (operators.DataOperatorInstance, error) {
	value, _ := gc.GetVar("config")
	metadata, ok := value.(*viper.Viper)
	if !ok || !metadata.GetBool(annotation) {
		return nil, nil
	}
	value, _ = gc.GetVar(configKey)
	config, supplied := value.(Config)
	if !supplied {
		return nil, fmt.Errorf("enforce_network requires native policy configuration; use runtime.WithConfig")
	}
	if err := validateConfig(config); err != nil {
		return nil, err
	}
	// Before the programs are loaded: a wrong argument count would make the
	// program read an argument as the previous verdict.
	if err := checkKernel(); err != nil {
		return nil, fmt.Errorf("enforce_network: %w", err)
	}
	// The test switches are 0 at load unless the Go config admits fault
	// injection (the gadget parameters cannot).
	if !config.FaultInjection {
		if err := enforcement.ForceTestSwitchesOff(gc, testSwitches); err != nil {
			return nil, err
		}
	}
	i := &instance{lists: newListPool()}
	var initial []enforcement.Publication
	for slot, sp := range splitSlots(config.Policy) {
		initial = append(initial, i.publication(uint32(slot), sp))
	}
	b, err := enforcement.New(enforcement.Config{
		Name:                operatorName,
		Generation:          config.Policy.Generation,
		Slots:               netpolicy.KernelMaxSlots,
		InitialBindings:     config.InitialBindings,
		MapPrefix:           MapPrefix,
		PublishMaps:         []string{"net_slots", "net_prefix", "net_rules"},
		Purge:               i.purge,
		ClassOf:             classOf,
		Occupied:            i.occupied,
		InitialPublications: initial,
		FaultMap:            "net_faults",
		AttemptsMap:         "net_attempts",
		UnevaluatedMap:      "net_unevaluated",
		Programs:            Programs,
		StrictSlot:          StrictSlots(config.Policy),
		SubtreeLevels:       enforcement.SubtreeLevels,
		TestSwitches:        testSwitches,
		FaultInjection:      config.FaultInjection,
	})
	if err != nil {
		return nil, err
	}
	i.Bindings = b
	gc.SetVar(bindingsKey, i)
	return i, nil
}
