package igbackend

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/ebpf/gadgets/common/enforcement"
	privpolicy "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_privilege/policy"
	privruntime "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_privilege/runtime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"k8s.io/apimachinery/pkg/types"
)

type fakePrivilegeInstance struct {
	readyErr, stopErr error
	stops             int
	bound             map[uint64]uint32
	faults            map[uint32]uint64
	// published holds the compiled policy of each slot published in place;
	// freed the slots freed (unavailable until clearFreed).
	published  map[uint32]any
	freed      map[uint32]bool
	publishErr error
	freeErr    error
	healErr    error
	// healKeeps: a heal succeeds but leaves slotHealthErr (a binding
	// that stays unconfirmed while a task holds a ring).
	healKeeps bool
	// unconfirmed: the cgroups CgroupRingUnconfirmed reports (bound ones
	// otherwise read as confirmed, unbound ones as unconfirmed).
	unconfirmed map[uint64]bool
	heals       int
	// capacity > 0 limits the slots the instance has.
	capacity int
	// adopted counts the kernel bindings of a restored state per slot;
	// strictSlots marks the Strict slots. adoptedCgroups holds the kernel
	// bindings of a shared state that no bind took over (cgroup -> slot);
	// bindErr fails the bind of a cgroup.
	adopted        map[uint32]int
	strictSlots    map[uint32]bool
	adoptedCgroups map[uint64]uint32
	bindErr        map[uint64]error
	drops, resets  int
	// dropped counts the adopted entries DropAdopted deleted.
	dropped int
	// helpers records the RuntimeHelpers flag of each bound cgroup.
	helpers map[uint64]bool
	// ids maps a binding identity to its cgroup: as enforcement.Bindings,
	// one identity is bound to one cgroup at a time.
	ids map[string]uint64

	slotHealthErr error
}

func (i *fakePrivilegeInstance) Publish(slot uint32, compiled any) error {
	if i.publishErr != nil {
		return i.publishErr
	}
	if i.published == nil {
		i.published = map[uint32]any{}
	}
	i.published[slot] = compiled
	return nil
}
func (i *fakePrivilegeInstance) Free(slot uint32) error {
	if i.freeErr != nil {
		return i.freeErr
	}
	if i.adopted[slot] > 0 {
		return fmt.Errorf("slot %d still has adopted bindings", slot)
	}
	for _, s := range i.bound {
		if s == slot {
			return fmt.Errorf("slot %d is still bound", slot)
		}
	}
	for _, s := range i.adoptedCgroups {
		if s == slot {
			return fmt.Errorf("slot %d still has adopted bindings", slot)
		}
	}
	if i.freed == nil {
		i.freed = map[uint32]bool{}
	}
	i.freed[slot] = true
	delete(i.published, slot)
	return nil
}
func (i *fakePrivilegeInstance) Available(slot uint32) bool {
	if i.capacity > 0 && int(slot) >= i.capacity {
		return false
	}
	_, used := i.published[slot]
	return !used && !i.freed[slot]
}
func (i *fakePrivilegeInstance) Heal(slot uint32) error {
	if i.healErr != nil {
		return i.healErr
	}
	i.heals++
	delete(i.faults, slot)
	if !i.healKeeps {
		i.slotHealthErr = nil
	}
	return nil
}
func (i *fakePrivilegeInstance) Collect() error { return nil }
func (i *fakePrivilegeInstance) PublishedSlots() map[uint32]uint64 {
	out := map[uint32]uint64{}
	for slot, p := range i.published {
		out[slot] = 1
		if c, ok := p.(privpolicy.Compiled); ok {
			out[slot] = c.Generation
		}
	}
	return out
}
func (i *fakePrivilegeInstance) DropAdopted(keep func(uint64, uint32, bool) bool) (int, error) {
	i.drops++
	n := 0
	for slot, c := range i.adopted {
		if keep != nil && keep(0, slot, i.strictSlots[slot]) {
			n += c
			continue
		}
		delete(i.adopted, slot)
	}
	for cgroup, slot := range i.adoptedCgroups {
		if keep != nil && keep(cgroup, slot, i.strictSlots[slot]) {
			n++
			continue
		}
		delete(i.adoptedCgroups, cgroup)
		i.dropped++
	}
	return n, nil
}
func (i *fakePrivilegeInstance) AdoptedBindings() map[uint32]int {
	out := map[uint32]int{}
	for slot, c := range i.adopted {
		out[slot] = c
	}
	for _, slot := range i.adoptedCgroups {
		out[slot]++
	}
	return out
}
func (i *fakePrivilegeInstance) ResetFaults() error { i.resets++; return nil }
func (i *fakePrivilegeInstance) CgroupRingUnconfirmed(cgroup uint64) bool {
	if _, bound := i.bound[cgroup]; !bound {
		return true
	}
	return i.unconfirmed[cgroup]
}

func (i *fakePrivilegeInstance) Ready() error { return i.readyErr }
func (i *fakePrivilegeInstance) SlotHealth(slot uint32) error {
	if i.faults[slot] > 0 {
		return errors.New("tracking fault")
	}
	return i.slotHealthErr
}
func (i *fakePrivilegeInstance) Bind(b enforcement.Binding) error {
	if err := i.bindErr[b.Container.CgroupID]; err != nil {
		return err
	}
	delete(i.adoptedCgroups, b.Container.CgroupID)
	id := b.Container.Runtime + "/" + b.Container.ID
	if cgroup, ok := i.ids[id]; ok && cgroup != b.Container.CgroupID {
		return errors.New("container identity already bound to a different cgroup")
	}
	if i.ids == nil {
		i.ids = map[string]uint64{}
	}
	i.ids[id] = b.Container.CgroupID
	i.bound[b.Container.CgroupID] = b.Slot
	if i.helpers == nil {
		i.helpers = map[uint64]bool{}
	}
	i.helpers[b.Container.CgroupID] = b.RuntimeHelpers
	return nil
}
func (i *fakePrivilegeInstance) Unbind(c enforcement.ContainerIdentity) error {
	delete(i.ids, c.Runtime+"/"+c.ID)
	delete(i.bound, c.CgroupID)
	return nil
}
func (i *fakePrivilegeInstance) Stop(context.Context) error { i.stops++; return i.stopErr }

type fakePrivilegeEngine struct {
	instances []*fakePrivilegeInstance
	configs   []privruntime.Config
	startErr  error
	failIf    func(privruntime.Config) bool
	// shared: a new instance re-opens the state of the last one (pinned
	// maps): its published slots, and its bindings as adopted ones.
	shared  bool
	onStart func(*fakePrivilegeInstance)
	// calls counts every Start call.
	calls int
}

func (e *fakePrivilegeEngine) Start(_ context.Context, _ string, c privruntime.Config) (PrivilegeInstance, error) {
	e.calls++
	if e.startErr != nil {
		return nil, e.startErr
	}
	if e.failIf != nil && e.failIf(c) {
		return nil, errors.New("does not fit")
	}
	i := &fakePrivilegeInstance{bound: map[uint64]uint32{}, ids: map[string]uint64{}}
	for _, b := range c.InitialBindings {
		i.bound[b.Container.CgroupID] = b.Slot
		i.ids[b.Container.Runtime+"/"+b.Container.ID] = b.Container.CgroupID
	}
	if n := len(e.instances); e.shared && n > 0 {
		last := e.instances[n-1]
		i.published, i.adoptedCgroups = map[uint32]any{}, map[uint64]uint32{}
		for slot, p := range last.published {
			i.published[slot] = p
		}
		for cgroup, slot := range last.bound {
			i.adoptedCgroups[cgroup] = slot
		}
		for cgroup, slot := range last.adoptedCgroups {
			i.adoptedCgroups[cgroup] = slot
		}
	}
	if e.onStart != nil {
		e.onStart(i)
	}
	e.instances = append(e.instances, i)
	e.configs = append(e.configs, c)
	return i, nil
}

func privBinding(cgroup uint64) sandboxpolicy.Binding {
	return sandboxpolicy.Binding{Runtime: "containerd", ContainerID: string(rune('a' + cgroup)), CgroupID: cgroup, CgroupPath: "/kubepods/c"}
}

func privPolicy(uid string, def api.Action, rules ...api.PrivilegeRule) sandboxpolicy.CompiledPolicy {
	return sandboxpolicy.CompiledPolicy{Identity: sandboxpolicy.PolicyIdentity{UID: types.UID(uid), Namespace: "ns", Name: uid}, Mode: api.ModeEnforce, Privilege: &api.PrivilegeSection{Default: def, Rules: rules}}
}

func privPlan(revision string, policies ...sandboxpolicy.CompiledPolicy) sandboxpolicy.Plan {
	return sandboxpolicy.Plan{Revision: revision, Policies: policies}
}

var denyMount = api.PrivilegeRule{Rule: api.Rule{Name: "no-mount", Action: api.ActionDeny, Origin: ptr("o")}, Target: api.PrivilegeTarget{Syscall: []string{"mount"}}}

func ptr(s string) *string { return &s }

var allowMount = api.PrivilegeRule{Rule: api.Rule{Name: "mount-ok", Action: api.ActionAllow}, Target: api.PrivilegeTarget{Syscall: []string{"mount"}}}

func TestPrivilegeNodeInstanceSharesSlots(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	plan := privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))
	if r, err := b.Replace(ctx, privBinding(1), plan); err != nil || !r.Committed {
		t.Fatalf("first: %+v %v", r, err)
	}
	if r, err := b.Replace(ctx, privBinding(2), plan); err != nil || !r.Committed {
		t.Fatalf("second: %+v %v", r, err)
	}
	if len(e.instances) != 1 || e.instances[0].bound[2] != e.instances[0].bound[1] {
		t.Fatalf("same combination must share one slot in one instance: %d %+v", len(e.instances), e.instances[0].bound)
	}
	if s := b.Stats(); s.Replaced != 1 || s.Prepared != 1 {
		t.Fatalf("stats %+v", s)
	}
	// Same plan again: attestation, no new instance.
	if r, err := b.Replace(ctx, privBinding(1), plan); err != nil || !r.Committed || len(e.instances) != 1 {
		t.Fatalf("same plan: %+v %v", r, err)
	}
	if err := b.Attest(ctx, privBinding(1), "r1"); err != nil {
		t.Fatal(err)
	}
	// Withdraw is a live unbind.
	if r, err := b.Withdraw(ctx, privBinding(2)); err != nil || !r.Committed {
		t.Fatalf("withdraw: %+v %v", r, err)
	}
	if _, ok := e.instances[0].bound[2]; ok || len(e.instances) != 1 {
		t.Fatal("withdraw must unbind in the running instance")
	}
}

func TestPrivilegeNewCombinationPublishesInPlace(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	if _, err := b.Replace(ctx, privBinding(1), privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Replace(ctx, privBinding(2), privPlan("r2", privPolicy("p2", api.ActionDeny))); err != nil {
		t.Fatal(err)
	}
	i := e.instances[0]
	if len(e.instances) != 1 || i.stops != 0 {
		t.Fatalf("a new combination must not start or stop an instance: %d instances", len(e.instances))
	}
	c, ok := i.published[i.bound[2]].(privpolicy.Compiled)
	if !ok || c.Slots != 1 || c.Generation <= e.configs[0].Policy.Generation || i.bound[2] == i.bound[1] {
		t.Fatalf("published: %+v bound=%v", i.published, i.bound)
	}
	// A failed publish keeps the instance, its slots and bindings.
	i.publishErr = errors.New("capacity")
	if r, err := b.Replace(ctx, privBinding(3), privPlan("r3", privPolicy("p3", api.ActionDeny))); err == nil || r.Committed {
		t.Fatalf("expected failure: %+v", r)
	}
	if i.stops != 0 || b.Attest(ctx, privBinding(1), "r1") != nil || b.Attest(ctx, privBinding(2), "r2") != nil {
		t.Fatal("the instance must keep running with its bindings")
	}
}

func TestPrivilegePrepareCreatesSlotBeforeContainer(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	plan := privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{plan}); err != nil {
		t.Fatal(err)
	}
	// The instance starts empty on the pinned state; the slot is published.
	if len(e.instances) != 1 || e.configs[0].Policy.Slots != 0 || len(e.instances[0].published) != 1 {
		t.Fatalf("prepare must create the slot: %d", len(e.instances))
	}
	if _, err := b.Replace(ctx, privBinding(1), plan); err != nil || len(e.instances) != 1 {
		t.Fatalf("bind after prepare must be live: %v instances=%d", err, len(e.instances))
	}
	if s := b.Stats(); s.Prepared != 1 || s.Replaced != 0 {
		t.Fatalf("stats %+v", s)
	}
	// The same prepare again changes nothing.
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{plan}); err != nil || len(e.instances) != 1 {
		t.Fatalf("repeat prepare: %v", err)
	}
}

func TestPrivilegeMergesPoliciesInOneSlot(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	plan := privPlan("r1", privPolicy("p1", api.ActionDeny, denyMount), privPolicy("p2", api.ActionAllow, allowMount))
	if _, err := b.Replace(context.Background(), privBinding(1), plan); err != nil {
		t.Fatal(err)
	}
	c := e.instances[0].published[e.instances[0].bound[1]].(privpolicy.Compiled)
	names := strings.Join(c.RuleNames, ",")
	if c.Slots != 1 || !strings.Contains(names, "ns/p1/no-mount") || !strings.Contains(names, "ns/p2/mount-ok") {
		t.Fatalf("merged slot: slots=%d names=%s", c.Slots, names)
	}
}

func TestPrivilegeRetriesFailedFree(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	if _, err := b.Replace(ctx, privBinding(1), privPlan("r1", privPolicy("p1", api.ActionAllow))); err != nil {
		t.Fatal(err)
	}
	i := e.instances[0]
	old := i.bound[1]
	i.freeErr = errors.New("busy")
	r, err := b.Replace(ctx, privBinding(1), privPlan("r2", privPolicy("p1", api.ActionDeny)))
	if err == nil || !r.Committed || r.ActiveRevision != "r2" {
		t.Fatalf("committed with cleanup error expected: %+v %v", r, err)
	}
	i.freeErr = nil
	if _, err = b.Replace(ctx, privBinding(1), privPlan("r2", privPolicy("p1", api.ActionDeny))); err != nil || !i.freed[old] {
		t.Fatalf("retry: %v freed=%v", err, i.freed)
	}
}

// An instance that is not ready may still run its programs, so a withdraw
// there stays pending: it is retried, and a new instance never carries it.
func TestPrivilegeWithdrawPendingWhenInstanceNotReady(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	if _, err := b.Replace(ctx, privBinding(1), privPlan("r1", privPolicy("p1", api.ActionAllow))); err != nil {
		t.Fatal(err)
	}
	e.instances[0].readyErr = errors.New("not ready")
	b.lastHeal = time.Now() // no recovery replacement in this part of the test
	if r, err := b.Withdraw(ctx, privBinding(1)); err == nil || r.Committed || !r.ProtectionUnconfirmed {
		t.Fatalf("withdraw on an instance that is not ready must stay pending: %+v %v", r, err)
	}
	// The retry on a ready instance unbinds and commits.
	e.instances[0].readyErr = nil
	if r, err := b.Withdraw(ctx, privBinding(1)); err != nil || !r.Committed {
		t.Fatalf("retry: %+v %v", r, err)
	}
	if _, bound := e.instances[0].bound[1]; bound {
		t.Fatal("the retry must unbind")
	}
	// Pending again, then a new instance replaces the old one: the withdrawn
	// container is not carried, and the next retry commits.
	if _, err := b.Replace(ctx, privBinding(1), privPlan("r1", privPolicy("p1", api.ActionAllow))); err != nil {
		t.Fatal(err)
	}
	e.instances[0].readyErr = errors.New("not ready")
	b.lastHeal = time.Now()
	if r, _ := b.Withdraw(ctx, privBinding(1)); r.Committed {
		t.Fatal("must stay pending")
	}
	if r, err := b.Replace(ctx, privBinding(2), privPlan("r2", privPolicy("p1", api.ActionAllow))); err != nil || !r.Committed {
		t.Fatalf("recovery: %+v %v", r, err)
	}
	if c := e.configs[len(e.configs)-1]; len(c.InitialBindings) > 1 {
		t.Fatalf("the withdrawn container must not be carried: %+v", c.InitialBindings)
	}
	if r, err := b.Withdraw(ctx, privBinding(1)); err != nil || !r.Committed {
		t.Fatalf("after the replacement: %+v %v", r, err)
	}
}

func TestPrivilegeOversizedPrepareDoesNotBlockContainers(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	var plans []sandboxpolicy.Plan
	for i := 0; i < 65; i++ { // one more than the slots per node
		plans = append(plans, privPlan("p", privPolicy(string(rune('A'+i)), api.ActionAllow)))
	}
	// The ones that fit are prepared; the others are logged, not an error.
	// 4 slots stay free for containers.
	if err := b.Prepare(ctx, plans); err != nil || len(e.instances) != 1 || len(e.instances[0].published) != 64-prepareHeadroom || b.unfit != 5 {
		t.Fatalf("too many combinations: %v instances=%d unfit=%d", err, len(e.instances), b.unfit)
	}
	if r, err := b.Replace(ctx, privBinding(1), privPlan("r1", privPolicy("real", api.ActionDeny))); err != nil || !r.Committed {
		t.Fatalf("a real container must still bind: %+v %v", r, err)
	}
}

func TestPrivilegeUnreadyCandidateThatFailsToStopIsRetried(t *testing.T) {
	e := &readyFailEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	if r, err := b.Replace(ctx, privBinding(1), privPlan("r1", privPolicy("p1", api.ActionAllow))); err == nil || r.Committed {
		t.Fatalf("an unready candidate must fail: %+v", r)
	}
	if len(b.retiring) != 1 {
		t.Fatal("a candidate that failed to stop must be kept for retry")
	}
	e.instance.stopErr = nil
	if err := b.Close(ctx); err != nil || e.instance.stops != 2 {
		t.Fatalf("close must retry the stop: %v stops=%d", err, e.instance.stops)
	}
}

type readyFailEngine struct{ instance *fakePrivilegeInstance }

func (e *readyFailEngine) Start(context.Context, string, privruntime.Config) (PrivilegeInstance, error) {
	e.instance = &fakePrivilegeInstance{readyErr: errors.New("not ready"), stopErr: errors.New("busy"), bound: map[uint64]uint32{}}
	return e.instance, nil
}

func TestPrivilegeTrackingFaultUnconfirmsAndHeals(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	plan := privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))
	if _, err := b.Replace(ctx, privBinding(1), plan); err != nil {
		t.Fatal(err)
	}
	e.instances[0].faults = map[uint32]uint64{e.instances[0].bound[1]: 1}
	if b.Attest(ctx, privBinding(1), "r1") == nil {
		t.Fatal("a tracking fault must fail attestation")
	}
	// The same plan again heals in place: the instance arms the slot's
	// tasks again. No reload.
	i := e.instances[0]
	if r, err := b.Replace(ctx, privBinding(1), plan); err != nil || !r.Committed || len(e.instances) != 1 || i.heals != 1 {
		t.Fatalf("heal: %+v %v instances=%d heals=%d", r, err, len(e.instances), i.heals)
	}
	if err := b.Attest(ctx, privBinding(1), "r1"); err != nil {
		t.Fatalf("the healed slot has no fault: %v", err)
	}
	// A fault that recurs at once is not healed again before healRetry.
	i.faults = map[uint32]uint64{i.bound[1]: 1}
	if r, err := b.Replace(ctx, privBinding(1), plan); err == nil || r.Committed || !r.ProtectionUnconfirmed || i.heals != 1 {
		t.Fatalf("heal within healRetry: %+v %v heals=%d", r, err, i.heals)
	}
	b.lastHeal = b.lastHeal.Add(-healRetry)
	if r, err := b.Replace(ctx, privBinding(1), plan); err != nil || !r.Committed || len(e.instances) != 1 || i.heals != 2 {
		t.Fatalf("heal after healRetry: %+v %v instances=%d", r, err, len(e.instances))
	}
}

func TestPrivilegeHealUsesAllHealthCauses(t *testing.T) {
	witness := fmt.Errorf("%w: slot lookup failed", sandboxpolicy.ErrWitnessUnknown)
	nodeFault := fmt.Errorf("%w: tracking fault", ErrNodeFaultsOnly)
	for _, tc := range []struct {
		name      string
		health    error
		sinceHeal time.Duration
		wantHeal  bool
	}{
		{"witness only skips healing", errors.Join(witness, witness), time.Hour, false},
		{"mixed faults use short interval", fmt.Errorf("slot health: %w", errors.Join(witness, nodeFault)), 2 * healRetry, true},
		{"node faults use long interval", errors.Join(nodeFault, nodeFault), 2 * healRetry, false},
		{"node faults heal after long interval", nodeFault, 2 * nodeHealRetry, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := &fakePrivilegeEngine{}
			b, _ := NewPrivilege(e, nil, "n")
			ctx := context.Background()
			binding := privBinding(1)
			plan := privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))
			if _, err := b.Replace(ctx, binding, plan); err != nil {
				t.Fatal(err)
			}
			i := e.instances[0]
			i.slotHealthErr = tc.health
			lastHeal := time.Now().Add(-tc.sinceHeal)
			b.lastHeal = lastHeal

			r, err := b.Replace(ctx, binding, plan)
			if tc.wantHeal {
				if err != nil || !r.Committed || r.ProtectionUnconfirmed || i.heals != 1 || len(e.instances) != 1 {
					t.Fatalf("expected in-place heal: result=%+v err=%v heals=%d instances=%d", r, err, i.heals, len(e.instances))
				}
			} else if !errors.Is(err, tc.health) || r.Committed || !r.ProtectionUnconfirmed ||
				i.heals != 0 || len(e.instances) != 1 || b.lastHeal != lastHeal {
				t.Fatalf("expected unchanged binding and heal timestamp: result=%+v err=%v heals=%d instances=%d", r, err, i.heals, len(e.instances))
			}
		})
	}
}

func testPodBinding(uid string, cgroup uint64, plan sandboxpolicy.Plan) sandboxpolicy.PodBinding {
	return sandboxpolicy.PodBinding{PodUID: types.UID(uid), Namespace: "ns", PodName: uid, CgroupID: cgroup, CgroupPath: "/kubepods/pod" + uid, Plan: plan}
}

func TestPrivilegePodBindings(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	p1 := privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))
	p2 := privPlan("r2", privPolicy("p2", api.ActionDeny))
	// No slot yet: the pod waits for Prepare.
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{testPodBinding("a", 100, p1)}); err != nil || len(e.instances) != 0 {
		t.Fatalf("no slot: %v instances %d", err, len(e.instances))
	}
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{p1}); err != nil {
		t.Fatal(err)
	}
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{testPodBinding("a", 100, p1)}); err != nil {
		t.Fatal(err)
	}
	slot1, ok := e.instances[0].bound[100]
	if !ok {
		t.Fatal("the pod cgroup must be bound once its slot exists")
	}
	// A container of the pod binds to the same slot; the pod binding stays.
	if _, err := b.Replace(ctx, privBinding(1), p1); err != nil || e.instances[0].bound[1] != slot1 || len(e.instances) != 1 {
		t.Fatalf("container bind: %v %+v", err, e.instances[0].bound)
	}
	// A new combination is published in place; the pod binding stays.
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{p1, p2}); err != nil || len(e.instances) != 1 || e.instances[0].bound[100] != slot1 {
		t.Fatalf("prepare p2: %v", err)
	}
	// A changed plan moves the pod to the new slot in place.
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{testPodBinding("a", 100, p2)}); err != nil || e.instances[0].bound[100] == e.instances[0].bound[1] {
		t.Fatalf("plan change: %v %+v", err, e.instances[0].bound)
	}
	// A recreated pod cgroup is a new identity: the old one is removed.
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{testPodBinding("a", 101, p2)}); err != nil {
		t.Fatal(err)
	}
	if _, old := e.instances[0].bound[100]; old {
		t.Fatal("the old pod cgroup must be unbound")
	}
	if _, ok := e.instances[0].bound[101]; !ok {
		t.Fatal("the new pod cgroup must be bound")
	}
	// A pod that is not given any more is unbound; containers stay.
	if err := b.BindPods(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.instances[0].bound[101]; ok {
		t.Fatal("pod binding must be removed")
	}
	if _, ok := e.instances[0].bound[1]; !ok {
		t.Fatal("the container binding must stay")
	}
}

func TestPrivilegePodKeepsLastGoodUntilNewSlotIsReady(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	p1 := privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{p1}); err != nil {
		t.Fatal(err)
	}
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{testPodBinding("a", 100, p1)}); err != nil {
		t.Fatal(err)
	}
	old := e.instances[0].bound[100]
	// An edited policy without a slot yet: the last-good binding stays.
	edited := privPlan("r2", privPolicy("p1", api.ActionDeny))
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{testPodBinding("a", 100, edited)}); err != nil {
		t.Fatal(err)
	}
	if slot, ok := e.instances[0].bound[100]; !ok || slot != old {
		t.Fatal("an edit without a ready slot must keep the last-good pod binding")
	}
	// Incomplete input (an empty plan) keeps it too.
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{testPodBinding("a", 100, sandboxpolicy.Plan{})}); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.instances[0].bound[100]; !ok {
		t.Fatal("incomplete input must keep the pod binding")
	}
	// The new slot is ready: the pod moves to it.
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{p1, edited}); err != nil {
		t.Fatal(err)
	}
	last := e.instances[len(e.instances)-1]
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{testPodBinding("a", 100, edited)}); err != nil {
		t.Fatal(err)
	}
	if b.pods["a"] == nil || b.pods["a"].combination != func() string { c, _ := Combination(edited); return c }() {
		t.Fatal("the pod must move to the new slot once it is ready")
	}
	if _, ok := last.bound[100]; !ok {
		t.Fatal("the pod must be bound in the running instance")
	}
	// An authoritative removal unbinds it.
	if err := b.BindPods(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := last.bound[100]; ok {
		t.Fatal("a pod that is not given must be unbound")
	}
}

// A pod whose cgroup changes keeps its old binding until the new cgroup's slot
// is ready; then it moves (the fake refuses a second cgroup for one identity,
// as enforcement.Bindings does).
func TestPrivilegePodKeepsOldCgroupUntilNewIsBound(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	p1 := privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{p1}); err != nil {
		t.Fatal(err)
	}
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{testPodBinding("a", 100, p1)}); err != nil {
		t.Fatal(err)
	}
	// A new cgroup with a plan that has no slot yet: the old cgroup stays
	// bound.
	edited := privPlan("r2", privPolicy("p1", api.ActionDeny))
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{testPodBinding("a", 200, edited)}); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.instances[0].bound[100]; !ok {
		t.Fatal("the old cgroup must stay bound until the new one can be bound")
	}
	if _, ok := e.instances[0].bound[200]; ok {
		t.Fatal("the new cgroup has no slot yet")
	}
	// The same plan in the new cgroup: the old one is removed and the new
	// one bound.
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{testPodBinding("a", 200, p1)}); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.instances[0].bound[200]; !ok {
		t.Fatal("the new cgroup must be bound")
	}
	if _, ok := e.instances[0].bound[100]; ok {
		t.Fatal("the old cgroup must be unbound when the pod moves")
	}
	if b.pods["a"] == nil || b.pods["a"].pod.CgroupID != 200 {
		t.Fatalf("the pod record must name the new cgroup: %+v", b.pods["a"])
	}
}

// A failed bind of a moved pod's new cgroup, after the old one was unbound,
// keeps a pending record: status reports it faulted, and the next call
// retries even though the pod's containers started.
func TestPrivilegePodMoveRetriesFailedBind(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	p1 := privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{p1}); err != nil {
		t.Fatal(err)
	}
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{testPodBinding("a", 100, p1)}); err != nil {
		t.Fatal(err)
	}
	i := e.instances[0]
	i.bindErr = map[uint64]error{200: errors.New("bind refused")}
	moved := testPodBinding("a", 200, p1)
	moved.ContainersStarted = true // a recreated sandbox
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{moved}); err == nil {
		t.Fatal("the failed bind must be reported")
	}
	if _, ok := i.bound[100]; ok {
		t.Fatal("the old cgroup was unbound before the bind")
	}
	if p := b.pods["a"]; p == nil || !p.bindPending {
		t.Fatalf("a pending record must stay: %+v", p)
	}
	if confirmed, faulted := b.BoundPodPlans(); len(confirmed) != 0 || len(faulted) != 1 {
		t.Fatalf("a pending bind is reported faulted: %d confirmed, %d faulted", len(confirmed), len(faulted))
	}
	i.bindErr = nil
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{moved}); err != nil {
		t.Fatal(err)
	}
	if _, ok := i.bound[200]; !ok || b.pods["a"].bindPending {
		t.Fatal("the next call must bind the new cgroup")
	}
}

// A pod no longer wanted while the instance is not ready keeps its record and
// binding; the next call on a ready instance unbinds it.
func TestPrivilegePodUnbindWaitsForReady(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	p1 := privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{p1}); err != nil {
		t.Fatal(err)
	}
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{testPodBinding("a", 100, p1)}); err != nil {
		t.Fatal(err)
	}
	i := e.instances[0]
	i.readyErr = errors.New("not ready")
	_ = b.BindPods(ctx, nil)
	if p := b.pods["a"]; p == nil || !p.pendingUnbind {
		t.Fatalf("the record must stay while the instance is not ready: %+v", p)
	}
	if _, ok := i.bound[100]; !ok {
		t.Fatal("the binding stays until it can be unbound")
	}
	i.readyErr = nil
	if _, faulted := b.BoundPodPlans(); len(faulted) != 1 {
		t.Fatal("a pending unbind is reported faulted")
	}
	if err := b.BindPods(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := i.bound[100]; ok || b.pods["a"] != nil {
		t.Fatal("the next ready call unbinds it")
	}
}

// A pod with a pending unbind that is wanted again, with a plan whose slot is
// not ready yet, keeps its current binding and is no longer pending.
func TestPrivilegePodWantedAgainLeavesPendingUnbind(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	p1 := privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{p1}); err != nil {
		t.Fatal(err)
	}
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{testPodBinding("a", 100, p1)}); err != nil {
		t.Fatal(err)
	}
	i := e.instances[0]
	i.readyErr = errors.New("not ready")
	_ = b.BindPods(ctx, nil)
	edited := privPlan("r2", privPolicy("p1", api.ActionDeny))
	_ = b.BindPods(ctx, []sandboxpolicy.PodBinding{testPodBinding("a", 100, edited)})
	if p := b.pods["a"]; p == nil || p.pendingUnbind {
		t.Fatalf("a pod wanted again is no longer pending unbind: %+v", p)
	}
	if _, ok := i.bound[100]; !ok {
		t.Fatal("it keeps its current binding until the new slot is ready")
	}
}

// A container that finds no free slot makes room by dropping the slots only
// Prepare wanted (they are freed after the quarantine), never the active pod
// bindings, and the running instance keeps protecting the pods. The retry
// binds.
func TestPrivilegeRetryNeverDropsPodBindings(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	podPlan := privPlan("r1", privPolicy("pod", api.ActionAllow, denyMount))
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{podPlan}); err != nil {
		t.Fatal(err)
	}
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{testPodBinding("a", 100, podPlan)}); err != nil {
		t.Fatal(err)
	}
	i := e.instances[0]
	i.capacity = 2 // room for two slots only
	spare := privPlan("r2", privPolicy("spare", api.ActionDeny))
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{podPlan, spare}); err != nil {
		t.Fatal(err)
	}
	spareKey, _ := Combination(spare)
	spareSlot, ok := b.slots[spareKey]
	if !ok {
		t.Fatal("the spare combination must be prepared")
	}
	// No free slot: the prepared-only slot is freed, the container waits.
	if r, err := b.Replace(ctx, privBinding(1), privPlan("r3", privPolicy("new", api.ActionDeny))); err == nil || r.Committed {
		t.Fatalf("no free slot must be refused for now: %+v %v", r, err)
	}
	if !i.freed[spareSlot] || i.stops != 0 || b.pods["a"] == nil || i.bound[100] != b.slots[mustKey(t, podPlan)] {
		t.Fatalf("only the prepared slot is freed: freed=%v bound=%v", i.freed, i.bound)
	}
	// After the quarantine the retry binds.
	i.freed = nil
	if r, err := b.Replace(ctx, privBinding(1), privPlan("r3", privPolicy("new", api.ActionDeny))); err != nil || !r.Committed {
		t.Fatalf("the retry must bind: %+v %v", r, err)
	}
	if len(e.instances) != 1 {
		t.Fatal("no instance replacement")
	}
}

func mustKey(t *testing.T, plan sandboxpolicy.Plan) string {
	t.Helper()
	key, policies := Combination(plan)
	if len(policies) == 0 {
		t.Fatal("plan has no privilege policy")
	}
	return key
}

func TestPrivilegePrepareStartsInstanceWithoutPlans(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	// A privilege policy exists but no pod uses it yet: load the gadget now,
	// so the first container does not wait for the slow first load.
	if err := b.Prepare(ctx, nil); err != nil || len(e.instances) != 1 || e.configs[0].Policy.Slots != 0 {
		t.Fatalf("first prepare: %v instances=%d", err, len(e.instances))
	}
	if err := b.Prepare(ctx, nil); err != nil || len(e.instances) != 1 {
		t.Fatalf("a running instance must be kept: %v instances=%d", err, len(e.instances))
	}
	plan := privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))
	if _, err := b.Replace(ctx, privBinding(1), plan); err != nil || len(e.instances) != 1 || len(e.instances[0].published) != 1 {
		t.Fatalf("first container: %v instances=%d", err, len(e.instances))
	}
}

func TestPrivilegeEmptyInstanceRetryWaits(t *testing.T) {
	e := &fakePrivilegeEngine{startErr: errors.New("load failed")}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	if err := b.Prepare(ctx, nil); err == nil {
		t.Fatal("the failed start must be reported")
	}
	e.startErr = nil
	if err := b.Prepare(ctx, nil); err != nil || len(e.instances) != 0 {
		t.Fatalf("an empty start must not be retried at once: %v instances=%d", err, len(e.instances))
	}
	// A real plan is not delayed.
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))}); err != nil || len(e.instances) != 1 {
		t.Fatalf("prepare with a plan: %v instances=%d", err, len(e.instances))
	}
}

func TestPrivilegeClearPreparedNeverStartsInstance(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	// No privilege policy is active and no instance runs: clearing must not
	// load the gadget, unlike Prepare with no plans.
	if err := b.ClearPrepared(ctx); err != nil || len(e.instances) != 0 {
		t.Fatalf("clear without instance: %v instances=%d", err, len(e.instances))
	}
	plan := privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{plan}); err != nil || len(b.prepared) != 1 {
		t.Fatalf("prepare: %v prepared=%d", err, len(b.prepared))
	}
	if err := b.ClearPrepared(ctx); err != nil || len(b.prepared) != 0 || len(e.instances) != 1 {
		t.Fatalf("clear: %v prepared=%d instances=%d", err, len(b.prepared), len(e.instances))
	}
}

// Pod bindings live in the shared nodeOwner, so this covers the network and
// file sections too.
func TestNodeOwnerBoundPodPlansFollowBindings(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	gen := func(g int64) sandboxpolicy.Plan {
		p := privPolicy("p1", api.ActionAllow, denyMount)
		p.Identity.Generation = g
		return privPlan(fmt.Sprintf("r%d", g), p)
	}
	if plans, faulted := b.BoundPodPlans(); len(plans)+len(faulted) != 0 {
		t.Fatalf("no instance: %+v", plans)
	}
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{gen(1)}); err != nil {
		t.Fatal(err)
	}
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{testPodBinding("a", 100, gen(1))}); err != nil {
		t.Fatal(err)
	}
	if plans, _ := b.BoundPodPlans(); len(plans) != 1 || plans[0].Policies[0].Identity.Generation != 1 {
		t.Fatalf("bound: %+v", plans)
	}
	// An edit with the same section content keeps the binding and reports the new generation.
	instances := len(e.instances)
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{testPodBinding("a", 100, gen(2))}); err != nil || len(e.instances) != instances {
		t.Fatalf("same content: %v instances %d", err, len(e.instances))
	}
	if plans, _ := b.BoundPodPlans(); len(plans) != 1 || plans[0].Policies[0].Identity.Generation != 2 {
		t.Fatalf("generation not refreshed: %+v", plans)
	}
	if err := b.BindPods(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if plans, faulted := b.BoundPodPlans(); len(plans)+len(faulted) != 0 {
		t.Fatalf("unbound pod still reported: %+v", plans)
	}
}

// A pod plan counts only where the witness counters prove it: the pod was
// bound in the current instance before its containers started, and its slot
// has no fault.
func TestPrivilegePodPlansNeedWitness(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	p1 := privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))
	p2 := privPlan("r2", privPolicy("p2", api.ActionDeny))
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{p1}); err != nil {
		t.Fatal(err)
	}
	started := testPodBinding("s", 200, p1)
	started.ContainersStarted = true
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{testPodBinding("a", 100, p1), started}); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.instances[0].bound[200]; ok {
		t.Fatal("a pod whose containers started must not get a pod binding")
	}
	if plans, faulted := b.BoundPodPlans(); len(plans) != 1 || len(faulted) != 0 {
		t.Fatalf("bound before start: %d confirmed, %d faulted", len(plans), len(faulted))
	}
	// A slot fault: the pod plan is faulted, not confirmed.
	e.instances[0].faults = map[uint32]uint64{e.instances[0].bound[100]: 1}
	if plans, faulted := b.BoundPodPlans(); len(plans) != 0 || len(faulted) != 1 {
		t.Fatalf("slot fault: %d confirmed, %d faulted", len(plans), len(faulted))
	}
	e.instances[0].faults = nil
	// The pod's containers start, then a new combination is published. The
	// instance stays, and so do the marks of the pod's running tasks: the
	// pod plan stays confirmed (no replacement unconfirms it any more).
	running := testPodBinding("a", 100, p1)
	running.ContainersStarted = true
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{running}); err != nil {
		t.Fatal(err)
	}
	if plans, _ := b.BoundPodPlans(); len(plans) != 1 {
		t.Fatal("a pod bound before its containers started stays confirmed in its instance")
	}
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{p1, p2}); err != nil || len(e.instances) != 1 {
		t.Fatalf("prepare p2: %v", err)
	}
	if _, ok := e.instances[0].bound[100]; !ok {
		t.Fatal("the pod binding must stay")
	}
	if plans, faulted := b.BoundPodPlans(); len(plans) != 1 || len(faulted) != 0 {
		t.Fatalf("after a publication: %d confirmed, %d faulted", len(plans), len(faulted))
	}
}

// PrepareReplace creates the slot and binds nothing; the Replace that follows
// is a live map write in the same instance.
func TestPrivilegePrepareReplaceMakesBindLive(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	p1 := privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))
	if err := b.PrepareReplace(ctx, privBinding(1), p1); err != nil || len(e.instances) != 1 {
		t.Fatalf("prepare: %v instances %d", err, len(e.instances))
	}
	if _, bound := e.instances[0].bound[1]; bound {
		t.Fatal("prepare must not bind")
	}
	if r, err := b.Replace(ctx, privBinding(1), p1); err != nil || !r.Committed || len(e.instances) != 1 {
		t.Fatalf("replace: %+v %v instances %d", r, err, len(e.instances))
	}
	if b.Stats().Prepared != 1 || b.Stats().Replaced != 0 {
		t.Fatalf("the bind must be a live write: %+v", b.Stats())
	}
	// A prepared combination needs no new instance.
	if err := b.PrepareReplace(ctx, privBinding(2), p1); err != nil || len(e.instances) != 1 {
		t.Fatalf("second prepare: %v instances %d", err, len(e.instances))
	}
}

// While the instance is not ready, every pod plan is faulted.
func TestPrivilegePodPlansFaultedWhileNotReady(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	p1 := privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{p1}); err != nil {
		t.Fatal(err)
	}
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{testPodBinding("a", 100, p1)}); err != nil {
		t.Fatal(err)
	}
	e.instances[0].readyErr = errors.New("not ready")
	if plans, faulted := b.BoundPodPlans(); len(plans) != 0 || len(faulted) != 1 {
		t.Fatalf("not ready: %d confirmed, %d faulted", len(plans), len(faulted))
	}
}

// A bound pod whose containers started moves to its new slot when its plan
// changes, so a restarted container is never judged by a superseded plan; the
// move is not confirmed.
func TestPrivilegeStartedPodFollowsPlanChange(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	p1 := privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))
	p2 := privPlan("r2", privPolicy("p1", api.ActionDeny))
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{p1, p2}); err != nil {
		t.Fatal(err)
	}
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{testPodBinding("a", 100, p1)}); err != nil {
		t.Fatal(err)
	}
	before := e.instances[0].bound[100]
	moved := testPodBinding("a", 100, p2)
	moved.ContainersStarted = true
	if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{moved}); err != nil {
		t.Fatal(err)
	}
	if e.instances[0].bound[100] == before {
		t.Fatal("the pod binding must move to the new plan's slot")
	}
	if plans, _ := b.BoundPodPlans(); len(plans) != 0 {
		t.Fatal("a move after the containers started is not confirmed")
	}
}

// A Prepare between PrepareReplace and Replace keeps the reserved slot, so the
// Replace stays a live map write.
func TestPrivilegeReservedSlotSurvivesPrepare(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	p1 := privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))
	p2 := privPlan("r2", privPolicy("p2", api.ActionDeny))
	if err := b.PrepareReplace(ctx, privBinding(1), p1); err != nil {
		t.Fatal(err)
	}
	// The pod loop prepares another combination: a publication; the
	// reserved slot is not freed.
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{p2}); err != nil || len(e.instances) != 1 || len(e.instances[0].freed) != 0 {
		t.Fatalf("prepare: %v instances %d", err, len(e.instances))
	}
	if r, err := b.Replace(ctx, privBinding(1), p1); err != nil || !r.Committed || len(e.instances) != 1 || b.Stats().Prepared != 1 {
		t.Fatalf("replace must be live: %+v %v instances %d", r, err, len(e.instances))
	}
}

// After healRetry, a withdraw on an instance that is not ready replaces it;
// the new instance never binds the withdrawn container.
func TestPrivilegePendingWithdrawReplacesInstance(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	if _, err := b.Replace(ctx, privBinding(1), privPlan("r1", privPolicy("p1", api.ActionAllow))); err != nil {
		t.Fatal(err)
	}
	e.instances[0].readyErr = errors.New("not ready")
	if r, err := b.Withdraw(ctx, privBinding(1)); err != nil || !r.Committed || len(e.instances) != 2 {
		t.Fatalf("recovery: %+v %v instances %d", r, err, len(e.instances))
	}
	if _, bound := e.instances[1].bound[1]; bound {
		t.Fatal("the new instance must not bind the withdrawn container")
	}
}

// A PrepareReplace whose combination does not fit reserves nothing, so it
// never blocks another workload's replacement.
func TestPrivilegeFailedPrepareReservesNothing(t *testing.T) {
	big := privPlan("big", privPolicy("big", api.ActionDeny))
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	p1 := privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))
	if _, err := b.Replace(ctx, privBinding(1), p1); err != nil {
		t.Fatal(err)
	}
	e.instances[0].publishErr = errors.New("capacity")
	if err := b.PrepareReplace(ctx, privBinding(2), big); err == nil {
		t.Fatal("a combination that does not fit must fail")
	}
	if len(b.reserved) != 0 {
		t.Fatalf("nothing may be reserved: %v", b.reserved)
	}
}

// A heal that cannot arm every task (a pod binding never arms) falls back to
// a new instance, as before in-place publishing.
func TestPrivilegeHealFallsBackToReload(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	plan := privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))
	if _, err := b.Replace(ctx, privBinding(1), plan); err != nil {
		t.Fatal(err)
	}
	i := e.instances[0]
	i.faults = map[uint32]uint64{i.bound[1]: 1}
	i.healErr = fmt.Errorf("%w: slot has bindings that do not arm", enforcement.ErrNotHealable)
	if r, err := b.Replace(ctx, privBinding(1), plan); err != nil || !r.Committed || len(e.instances) != 2 || i.stops != 1 {
		t.Fatalf("reload: %+v %v instances=%d", r, err, len(e.instances))
	}
}

// A heal that owes an unchecked entry write (ErrUncheckedWriteOwed) and
// cannot arm every task still reloads: the new instance never trusts an
// adopted Strict pending entry's check (enforcement bind), so a replacement
// is never blocked by an owed write, even when the running instance enforces
// nothing.
func TestPrivilegeHealOwedWriteStillReloads(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	plan := privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))
	if _, err := b.Replace(ctx, privBinding(1), plan); err != nil {
		t.Fatal(err)
	}
	i := e.instances[0]
	i.faults = map[uint32]uint64{i.bound[1]: 1}
	i.healErr = errors.Join(fmt.Errorf("%w: map busy", enforcement.ErrUncheckedWriteOwed),
		fmt.Errorf("%w: Strict bindings that do not arm", enforcement.ErrNotHealable))
	if r, err := b.Replace(ctx, privBinding(1), plan); err != nil || !r.Committed || len(e.instances) != 2 || i.stops != 1 {
		t.Fatalf("reload: %+v %v instances=%d", r, err, len(e.instances))
	}
}

// A bind into a slot with faults does not heal it: the result stays
// unconfirmed.
func TestPrivilegeBindOnFaultedSlotStaysUnconfirmed(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	p := privPolicy("p1", api.ActionAllow, denyMount)
	if _, err := b.Replace(ctx, privBinding(1), privPlan("r1", p)); err != nil {
		t.Fatal(err)
	}
	i := e.instances[0]
	i.faults = map[uint32]uint64{i.bound[1]: 1}
	// The same section content under another plan revision: the same slot.
	// The commit returns the fault as its cause (status reads it).
	r, err := b.Replace(ctx, privBinding(1), privPlan("r2", p))
	if err == nil || !strings.Contains(err.Error(), "tracking fault") || !r.Committed || !r.ProtectionUnconfirmed {
		t.Fatalf("a faulted slot must stay unconfirmed: %+v %v", r, err)
	}
	if r, err := b.Replace(ctx, privBinding(2), privPlan("r2", p)); err == nil || !r.Committed || !r.ProtectionUnconfirmed {
		t.Fatalf("a new binding of a faulted slot: %+v %v", r, err)
	}
}

// A reservation belongs to its binding: another binding's Replace does not
// consume it, so the prepared slot is not freed before its own Replace.
func TestPrivilegeReservationPerBinding(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	x := privPlan("rx", privPolicy("x", api.ActionDeny))
	if _, err := b.Replace(ctx, privBinding(2), privPlan("ry", privPolicy("y", api.ActionAllow))); err != nil {
		t.Fatal(err)
	}
	if err := b.PrepareReplace(ctx, privBinding(1), x); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Replace(ctx, privBinding(2), privPlan("rz", privPolicy("z", api.ActionAllow))); err != nil {
		t.Fatal(err)
	}
	if err := b.Prepare(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.slots[mustKey(t, x)]; !ok {
		t.Fatal("another binding's Replace and a Prepare must not free a reserved slot")
	}
	if r, err := b.Replace(ctx, privBinding(1), x); err != nil || !r.Committed || b.Stats().Prepared != 1 {
		t.Fatalf("the reserved slot must be a live bind: %+v %v %+v", r, err, b.Stats())
	}
	if len(b.reserved) != 0 {
		t.Fatalf("the Replace consumes its reservation: %v", b.reserved)
	}
}

// A binding whose last move failed binds again on its next Replace, even
// with the same plan, instead of staying unconfirmed.
func TestPrivilegeFailedMoveBindsAgain(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	p1 := privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))
	if _, err := b.Replace(ctx, privBinding(1), p1); err != nil {
		t.Fatal(err)
	}
	b.bindings[key(privBinding(1))].bindFailed = true
	if r, err := b.Replace(ctx, privBinding(1), p1); err != nil || !r.Committed || r.ProtectionUnconfirmed {
		t.Fatalf("a failed move must bind again: %+v %v", r, err)
	}
	if b.bindings[key(privBinding(1))].bindFailed {
		t.Fatal("a successful bind clears the failure")
	}
}

// An old reservation stops pinning its slot.
func TestPrivilegeReservationExpires(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	if _, err := b.Replace(ctx, privBinding(2), privPlan("ry", privPolicy("y", api.ActionAllow))); err != nil {
		t.Fatal(err)
	}
	x := privPlan("rx", privPolicy("x", api.ActionDeny))
	if err := b.PrepareReplace(ctx, privBinding(1), x); err != nil {
		t.Fatal(err)
	}
	r := b.reserved[key(privBinding(1))]
	r.at = r.at.Add(-reservationTTL - time.Second)
	b.reserved[key(privBinding(1))] = r
	if err := b.Prepare(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.slots[mustKey(t, x)]; ok || len(b.reserved) != 0 {
		t.Fatal("an expired reservation must not keep its slot")
	}
}

// TestPrivilegeInPlaceStartOnSharedState: a start that replaces an instance
// that is not ready runs on the same state. It keeps the slots in use, frees
// the slots only a withdrawn container held once its kernel binding is
// dropped, and restarts the fault count. A ready candidate stays the
// instance even when the bind it was started for fails.
func TestPrivilegeInPlaceStartOnSharedState(t *testing.T) {
	e := &fakePrivilegeEngine{shared: true}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	if _, err := b.Replace(ctx, privBinding(1), privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Replace(ctx, privBinding(2), privPlan("r2", privPolicy("p2", api.ActionDeny))); err != nil {
		t.Fatal(err)
	}
	first := e.instances[0]
	slot1, slot2 := first.bound[1], first.bound[2]

	first.readyErr = errors.New("lost")
	if r, err := b.Withdraw(ctx, privBinding(2)); err != nil || !r.Committed {
		t.Fatalf("withdraw: %+v %v", r, err)
	}
	if len(e.instances) != 2 {
		t.Fatalf("expected a new instance, got %d", len(e.instances))
	}
	second := e.instances[1]
	if second.bound[1] != slot1 || second.published[slot1] == nil {
		t.Fatalf("the slot in use must stay: bound=%v published=%v", second.bound, second.published)
	}
	if !second.freed[slot2] || second.drops != 1 || second.resets != 1 {
		t.Fatalf("the withdrawn container's slot must be freed after the drop: freed=%v drops=%d resets=%d", second.freed, second.drops, second.resets)
	}

	second.readyErr = errors.New("lost")
	e.onStart = func(i *fakePrivilegeInstance) { i.bindErr = map[uint64]error{3: errors.New("map full")} }
	if r, err := b.Replace(ctx, privBinding(3), privPlan("r3", privPolicy("p3", api.ActionDeny))); err == nil || r.Committed {
		t.Fatalf("the bind must fail: %+v", r)
	}
	third := e.instances[2]
	if len(e.instances) != 3 || third.bound[1] != slot1 {
		t.Fatalf("the ready candidate must stay the instance: %d instances, bound=%v", len(e.instances), third.bound)
	}
	third.bindErr = nil
	if r, err := b.Replace(ctx, privBinding(3), privPlan("r3", privPolicy("p3", api.ActionDeny))); err != nil || !r.Committed || len(e.instances) != 3 {
		t.Fatalf("a retry must bind in place: %+v %v instances=%d", r, err, len(e.instances))
	}
	if b.Attest(ctx, privBinding(1), "r1") != nil || b.Attest(ctx, privBinding(3), "r3") != nil {
		t.Fatal("both containers must attest")
	}
}

// A start whose publication for the new container does not fit must not drop
// the state's kernel bindings before the other containers are bound again.
func TestPrivilegeInPlaceStartNoFreeSlotKeepsBindings(t *testing.T) {
	e := &fakePrivilegeEngine{shared: true}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	for i, name := range []string{"p1", "p2"} {
		if _, err := b.Replace(ctx, privBinding(uint64(i+1)), privPlan("r"+name, privPolicy(name, api.ActionDeny))); err != nil {
			t.Fatal(err)
		}
	}
	e.instances[0].readyErr = errors.New("lost")
	e.onStart = func(i *fakePrivilegeInstance) { i.capacity = 2 }
	if r, err := b.Replace(ctx, privBinding(3), privPlan("r3", privPolicy("p3", api.ActionDeny))); err == nil || r.Committed {
		t.Fatalf("no slot is free: %+v %v", r, err)
	}
	second := e.instances[1]
	if second.dropped != 0 {
		t.Fatalf("%d kernel bindings were dropped before their containers were bound", second.dropped)
	}
	if len(second.bound) != 2 || b.Attest(ctx, privBinding(1), "rp1") != nil || b.Attest(ctx, privBinding(2), "rp2") != nil {
		t.Fatalf("both containers must be bound again: %v", second.bound)
	}
}

// The runtime helper exemption needs the host operator's consent (off by
// default); with it, pod bindings carry the flag and status can report them.
func TestPrivilegeHelperExemptionNeedsOperator(t *testing.T) {
	ctx := context.Background()
	p1 := privPlan("r1", privPolicy("p1", api.ActionDeny))
	for _, on := range []bool{false, true} {
		e := &fakePrivilegeEngine{}
		b, _ := NewPrivilege(e, nil, "n")
		b.SetRuntimeHelperExemption(on)
		if err := b.Prepare(ctx, []sandboxpolicy.Plan{p1}); err != nil {
			t.Fatal(err)
		}
		if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{testPodBinding("a", 100, p1)}); err != nil {
			t.Fatal(err)
		}
		i := e.instances[len(e.instances)-1]
		if _, bound := i.bound[100]; !bound || i.helpers[100] != on {
			t.Fatalf("operator setting %v: pod bound %v, RuntimeHelpers=%v", on, bound, i.helpers[100])
		}
		enabled, plans, _, err := b.RuntimeHelperStatus()
		if enabled != on || (on && (len(plans) != 1 || err == nil)) {
			// The fake instance has no witness: the count is unknown, never zero.
			t.Fatalf("status with setting %v: %v %d %v", on, enabled, len(plans), err)
		}
	}
}

// A start refused for attach capacity (E2BIG) is a typed NotReady naming the
// hook; no start is tried before the backoff ends (0.5 s doubling to 30 s),
// and a start that succeeds clears it.
func TestCapacityRefusalBacksOff(t *testing.T) {
	ctx := context.Background()
	e := &fakePrivilegeEngine{startErr: &enforcement.AttachCapacityError{Hook: "capable", Program: "ig_priv_capable", Err: syscall.E2BIG}}
	b, _ := NewPrivilege(e, nil, "n")
	plan := privPlan("r1", privPolicy("p1", api.ActionDeny))
	err := b.Prepare(ctx, []sandboxpolicy.Plan{plan})
	var u *sandboxpolicy.EnforcementUnavailableError
	if !errors.As(err, &u) || u.Reason != "AttachCapacity" || !strings.Contains(u.Detail, "capable") || !errors.Is(err, syscall.E2BIG) {
		t.Fatalf("capacity refusal: %v", err)
	}
	calls := e.calls
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{plan}); !errors.As(err, &u) || e.calls != calls {
		t.Fatalf("a start during the backoff must not be tried: %v (%d -> %d calls)", err, calls, e.calls)
	}
	if b.capacityDelay != capacityMin {
		t.Fatalf("first delay %s", b.capacityDelay)
	}
	for i := 0; i < 10; i++ {
		b.capacityUntil = time.Time{}
		_ = b.Prepare(ctx, []sandboxpolicy.Plan{plan})
	}
	if b.capacityDelay != capacityMax {
		t.Fatalf("the delay doubles up to %s: %s", capacityMax, b.capacityDelay)
	}
	e.startErr, b.capacityUntil = nil, time.Time{}
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{plan}); err != nil || b.capacity != nil {
		t.Fatalf("a start that fits clears the refusal: %v %v", err, b.capacity)
	}
}

// Review 5 M2: an in-place start carries a pod binding that it cannot bind (a
// failed bind, or no slot for its combination). The pod keeps a pending
// record, is reported faulted, and the next BindPods binds it, also when its
// containers have started.
func TestPrivilegeInPlaceStartRetriesCarriedPod(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail func(i *fakePrivilegeInstance)
	}{
		{"failed bind", func(i *fakePrivilegeInstance) { i.bindErr = map[uint64]error{100: errors.New("bind refused")} }},
		// The shared state lost the slot, and the publication fails.
		{"no slot", func(i *fakePrivilegeInstance) {
			i.published, i.publishErr = map[uint32]any{}, errors.New("publish refused")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := &fakePrivilegeEngine{shared: true}
			b, _ := NewPrivilege(e, nil, "n")
			ctx := context.Background()
			p1 := privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))
			if err := b.Prepare(ctx, []sandboxpolicy.Plan{p1}); err != nil {
				t.Fatal(err)
			}
			if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{testPodBinding("a", 100, p1)}); err != nil {
				t.Fatal(err)
			}
			e.instances[0].readyErr = errors.New("lost")
			e.onStart = tc.fail
			_ = b.Prepare(ctx, []sandboxpolicy.Plan{p1})
			if len(e.instances) != 2 {
				t.Fatalf("expected an in-place start, got %d instances", len(e.instances))
			}
			second := e.instances[1]
			if p := b.pods["a"]; p == nil || !p.bindPending {
				t.Fatalf("the carried pod must keep a pending record: %+v", p)
			}
			if confirmed, faulted := b.BoundPodPlans(); len(confirmed) != 0 || len(faulted) != 1 {
				t.Fatalf("the carried pod is reported faulted: %d confirmed, %d faulted", len(confirmed), len(faulted))
			}
			second.bindErr, second.publishErr = nil, nil
			// The next reconcile: Prepare publishes a missing slot, then
			// BindPods binds the pending pod although its containers started.
			if err := b.Prepare(ctx, []sandboxpolicy.Plan{p1}); err != nil {
				t.Fatal(err)
			}
			started := testPodBinding("a", 100, p1)
			started.ContainersStarted = true
			if err := b.BindPods(ctx, []sandboxpolicy.PodBinding{started}); err != nil {
				t.Fatal(err)
			}
			if _, ok := second.bound[100]; !ok || b.pods["a"].bindPending || len(e.instances) != 2 {
				t.Fatalf("the retry must bind the pod in place: bound=%v instances=%d", second.bound, len(e.instances))
			}
			if _, faulted := b.BoundPodPlans(); len(faulted) != 0 {
				t.Fatalf("a bound pod is not faulted: %d", len(faulted))
			}
		})
	}
}

// An instance without a binding controller reports every cgroup as not
// attested: unknown never reads as confirmed.
func TestNativeCgroupRingUnconfirmedUnknown(t *testing.T) {
	if !(&nativeNodeInstance{}).CgroupRingUnconfirmed(42) {
		t.Fatal("no controller: not attested")
	}
}

// A heal that succeeds but leaves the slot unhealthy (a Strict pod binding
// that stays unconfirmed while a task holds a ring: no ErrNotHealable) does
// not reload: the result reports the health error (protection unconfirmed),
// and the next heal waits
// healRetry (no spin). Once the ring is closed a heal confirms it.
func TestPrivilegeHealUnconfirmedRingNoReloadNoSpin(t *testing.T) {
	e := &fakePrivilegeEngine{}
	b, _ := NewPrivilege(e, nil, "n")
	ctx := context.Background()
	plan := privPlan("r1", privPolicy("p1", api.ActionAllow, denyMount))
	if _, err := b.Replace(ctx, privBinding(1), plan); err != nil {
		t.Fatal(err)
	}
	i := e.instances[0]
	i.slotHealthErr = errors.New("1 Strict bindings have not passed the io_uring check")
	i.healKeeps = true
	r, err := b.Replace(ctx, privBinding(1), plan)
	if err == nil || len(e.instances) != 1 || i.stops != 0 || i.heals != 1 || !r.ProtectionUnconfirmed {
		t.Fatalf("no reload: %+v %v instances=%d heals=%d", r, err, len(e.instances), i.heals)
	}
	if _, err := b.Replace(ctx, privBinding(1), plan); err == nil || i.heals != 1 || len(e.instances) != 1 {
		t.Fatalf("rate limited: %v heals=%d", err, i.heals)
	}
	i.healKeeps = false // the ring is closed
	b.lastHeal = time.Time{}
	if r, err := b.Replace(ctx, privBinding(1), plan); err != nil || !r.Committed || i.heals != 2 || len(e.instances) != 1 {
		t.Fatalf("confirmed: %+v %v heals=%d", r, err, i.heals)
	}
}
