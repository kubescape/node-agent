//go:build linux

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	privruntime "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_privilege/runtime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/retirement"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
)

// liftGate sets sectionLiftGated for the test (the build constant and
// sandboxPolicyStartGateEnabled decide it in production).
func liftGate(t *testing.T, on bool) {
	t.Helper()
	saved := sectionLiftGated
	sectionLiftGated = func() bool { return on }
	t.Cleanup(func() { sectionLiftGated = saved })
}

// S6 (gated): with the feature off, node-agent's start keeps the pinned
// sets; without the gate it removes them (main's behaviour).
func TestS6FeatureOffKeepsPinsUnderTheGate(t *testing.T) {
	removed := 0
	saved := removeRestartPins
	removeRestartPins = func() error { removed++; return nil }
	t.Cleanup(func() { removeRestartPins = saved })
	gateway := stubGatewayPins(t, "/bpf/kubescape-sandbox", nil)
	liftGate(t, true)
	if err := RemoveRestartPinsFeatureOff(); !errors.Is(err, ErrRestartPinsKept) || removed != 0 || len(*gateway) != 1 {
		t.Fatalf("gated: %v, removed %d, gateway %v", err, removed, *gateway)
	}
	liftGate(t, false)
	if err := RemoveRestartPinsFeatureOff(); err != nil || removed != 1 || len(*gateway) != 1 {
		t.Fatalf("ungated: %v, removed %d, gateway %v", err, removed, *gateway)
	}
}

// stubGatewayPins sets the pin root and records the removals of the
// gateway redirect's pins (failing with err).
func stubGatewayPins(t *testing.T, root string, err error) *[]string {
	t.Helper()
	var removed []string
	savedRoot, savedGateway := sectionLiftRoot, removeGatewayPins
	sectionLiftRoot = func() string { return root }
	removeGatewayPins = func(r string) error { removed = append(removed, r); return err }
	t.Cleanup(func() { sectionLiftRoot, removeGatewayPins = savedRoot, savedGateway })
	return &removed
}

// S6 (gated): a section that is not configured keeps its pinned sets at
// start, and its status error carries ErrPinnedSetsKept (so the start gate
// cannot clear a previous run's Strict mark), with its not-configured
// reason. Without the gate it loses them (main's behaviour).
func TestS6UnconfiguredSectionKeepsPinsUnderTheGate(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "network/set1"), 0o700); err != nil {
		t.Fatal(err)
	}
	var removed []string
	saved := removeSectionPins
	removeSectionPins = func(_ string, sections ...string) error { removed = append(removed, sections...); return nil }
	t.Cleanup(func() { removeSectionPins = saved })
	sections := map[string]restartSection{
		sandboxpolicy.SectionNetwork: {nil, false}, // off, with a set
		sandboxpolicy.SectionFile:    {nil, false}, // off, nothing pinned
	}
	liftGate(t, true)
	kept := enableRestartSurvivalAt(root, sections, func(err error) { t.Error(err) })
	if !kept[sandboxpolicy.SectionNetwork] || len(kept) != 1 || len(removed) != 0 {
		t.Fatalf("gated: kept %v, removed %v", kept, removed)
	}
	err := keptPins(sandboxpolicy.SectionNetwork, nil, true)
	var unavailable *sandboxpolicy.EnforcementUnavailableError
	if !errors.Is(err, sandboxpolicy.ErrPinnedSetsKept) || !errors.As(err, &unavailable) || unavailable.Reason != "NetworkNotConfigured" {
		t.Fatalf("gated status error: %v", err)
	}
	if err := keptPins(sandboxpolicy.SectionFile, nil, false); err != nil {
		t.Fatalf("nothing kept: %v", err)
	}
	liftGate(t, false)
	kept = enableRestartSurvivalAt(root, sections, func(err error) { t.Error(err) })
	if len(kept) != 0 || len(removed) != 2 {
		t.Fatalf("ungated: kept %v, removed %v", kept, removed)
	}
	if err := keptPins(sandboxpolicy.SectionNetwork, nil, true); err != nil {
		t.Fatalf("ungated status error: %v", err)
	}
}

// S6 (gated): a deleted DaemonSet without an authorized lift keeps the
// sections' pinned sets (and reports it) and removes only the gateway
// redirect's pins; after the lift it removes everything. Without the gate it
// always removes everything (main's behaviour).
func TestS6UninstallRemovesOnlyAfterTheLift(t *testing.T) {
	for _, tc := range []struct {
		name          string
		gated, lifted bool
		wantRemoved   bool
	}{
		{"gated, no lift", true, false, false},
		{"gated, lifted", true, true, true},
		{"ungated", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			removed := 0
			saved := removeRestartPins
			removeRestartPins = func() error { removed++; return nil }
			t.Cleanup(func() { removeRestartPins = saved })
			gateway := stubGatewayPins(t, "/bpf/kubescape-sandbox", nil)
			liftGate(t, tc.gated)
			var reported []error
			s := &Service{options: ServiceOptions{OnError: func(err error) { reported = append(reported, err) }}}
			s.uninstall = true
			s.sectionsLifted.Store(tc.lifted)
			s.removePinsOnUninstall()
			s.removePinsOnUninstall() // once only
			if (removed == 1) != tc.wantRemoved || removed > 1 {
				t.Fatalf("removed %d", removed)
			}
			keptReported := len(reported) == 1 && errors.Is(reported[0], errUninstallPinsKept)
			if keptReported == tc.wantRemoved {
				t.Fatalf("reported %v", reported)
			}
			// The gateway's pins go on every path: on their own only when
			// the sections are kept, else with the whole root.
			if gatewayAlone := len(*gateway) == 1 && (*gateway)[0] == "/bpf/kubescape-sandbox"; gatewayAlone == tc.wantRemoved || len(*gateway) > 1 {
				t.Fatalf("gateway pins removed %v", *gateway)
			}
		})
	}
}

// liftOwner is a section backend with the stop-pinning latch.
type liftOwner struct {
	sectionOwner
	trail *[]string
	mu    *sync.Mutex
	name  string
}

func (o liftOwner) StopPinning() {
	o.mu.Lock()
	defer o.mu.Unlock()
	*o.trail = append(*o.trail, "stop:"+o.name)
}

// liftRig is a Service with two section owners and a pin root in a temp
// dir; remove is the removal (default: RemoveAll of every listed set).
type liftRig struct {
	s      *Service
	root   string
	maps   string
	trail  []string
	mu     sync.Mutex
	remove func(root string) error
}

func newLiftRig(t *testing.T, sets ...string) *liftRig {
	t.Helper()
	dir := t.TempDir()
	r := &liftRig{root: filepath.Join(dir, "kubescape-sandbox"), maps: filepath.Join(dir, "bpf")}
	for _, set := range sets {
		if err := os.MkdirAll(filepath.Join(r.root, set), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	r.s = &Service{sectionOwners: map[string]sectionOwner{
		sandboxpolicy.SectionPrivilege: liftOwner{trail: &r.trail, mu: &r.mu, name: "privilege"},
		sandboxpolicy.SectionFile:      liftOwner{trail: &r.trail, mu: &r.mu, name: "file"},
	}}
	r.remove = r.removeSections
	savedRoot, savedLeft, savedRemove := sectionLiftRoot, sectionPinsLeft, removeSectionPins
	sectionLiftRoot = func() string { return r.root }
	sectionPinsLeft = func(root string) ([]string, error) { return igbackend.RestartPinsLeft(root, r.maps) }
	removeSectionPins = func(root string, sections ...string) error {
		if !slices.Equal(sections, liftedSections) {
			t.Errorf("the lift removes the sections %v, got %v", liftedSections, sections)
		}
		r.mu.Lock()
		r.trail = append(r.trail, "remove")
		r.mu.Unlock()
		return r.remove(root)
	}
	t.Cleanup(func() { sectionLiftRoot, sectionPinsLeft, removeSectionPins = savedRoot, savedLeft, savedRemove })
	return r
}

// removeSections removes the sections' directories under root (as
// igbackend.RemoveRestartPins of the lifted sections does).
func (r *liftRig) removeSections(root string) error {
	for _, section := range liftedSections {
		if err := os.RemoveAll(filepath.Join(root, section)); err != nil {
			return err
		}
	}
	return nil
}

// S6: the lift latches every section backend before it removes anything,
// verifies that nothing is left, and only then sets sectionsLifted. It is
// idempotent.
func TestS6LiftSectionsLatchesRemovesVerifies(t *testing.T) {
	r := newLiftRig(t, "privilege/privilege-1-1", "file/file-1-2", "http/link")
	if err := r.s.liftSections(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !r.s.sectionsLifted.Load() {
		t.Fatal("sectionsLifted not set")
	}
	if len(r.trail) != 3 || r.trail[2] != "remove" || !strings.HasPrefix(r.trail[0], "stop:") || !strings.HasPrefix(r.trail[1], "stop:") {
		t.Fatalf("order %v: every latch before the removal", r.trail)
	}
	for _, section := range liftedSections {
		if _, err := os.Stat(filepath.Join(r.root, section)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s left: %v", section, err)
		}
	}
	// The gateway redirect's pins stay until shutdown.
	if _, err := os.Stat(filepath.Join(r.root, "http/link")); err != nil {
		t.Fatalf("the lift removed the gateway's pins: %v", err)
	}
	// Again: the same steps, the same result.
	if err := r.s.liftSections(t.Context()); err != nil || !r.s.sectionsLifted.Load() || len(r.trail) != 6 {
		t.Fatalf("retry: %v, trail %v", err, r.trail)
	}
}

// S6: a partial lift names what is left and does not set sectionsLifted;
// a retry that removes the rest succeeds.
func TestS6LiftSectionsReportsAPartialLift(t *testing.T) {
	r := newLiftRig(t, "privilege/privilege-1-1", "file/file-1-2")
	stuck := filepath.Join(r.root, "file/file-1-2")
	r.remove = func(string) error {
		_ = os.RemoveAll(filepath.Join(r.root, "privilege"))
		return errors.New("remove file-1-2: device or resource busy")
	}
	err := r.s.liftSections(t.Context())
	if err == nil || !strings.Contains(err.Error(), "section lift partial: 1 pinned entries left: "+stuck) || !strings.Contains(err.Error(), "resource busy") {
		t.Fatalf("partial lift: %v", err)
	}
	if r.s.sectionsLifted.Load() {
		t.Fatal("sectionsLifted set after a partial lift")
	}
	// A state map pin left is partial too.
	r.remove = r.removeSections
	if err := os.MkdirAll(r.maps, 0o700); err != nil {
		t.Fatal(err)
	}
	mapPin := filepath.Join(r.maps, privruntime.MapPrefix+"bindings")
	if err := os.WriteFile(mapPin, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.s.liftSections(t.Context()); err == nil || !strings.Contains(err.Error(), mapPin) || r.s.sectionsLifted.Load() {
		t.Fatalf("state map left: %v", err)
	}
	if err := os.Remove(mapPin); err != nil {
		t.Fatal(err)
	}
	if err := r.s.liftSections(t.Context()); err != nil || !r.s.sectionsLifted.Load() {
		t.Fatalf("retry: %v", err)
	}
}

// S6: no host bpffs, or a verification read error, fails the lift (fail
// closed): nothing is proven gone.
func TestS6LiftSectionsFailsClosed(t *testing.T) {
	r := newLiftRig(t)
	sectionLiftRoot = func() string { return "" }
	if err := r.s.liftSections(t.Context()); !errors.Is(err, errSectionLiftNoRoot) || r.s.sectionsLifted.Load() {
		t.Fatalf("no root: %v", err)
	}
	sectionLiftRoot = func() string { return r.root }
	sectionPinsLeft = func(string) ([]string, error) { return nil, errors.New("permission denied") }
	if err := r.s.liftSections(t.Context()); err == nil || !strings.Contains(err.Error(), "cannot verify") || r.s.sectionsLifted.Load() {
		t.Fatalf("verify error: %v", err)
	}
}

// S6: the consumer's AfterRetire is the lift only under the gate.
func TestS6FenceAfterRetireOnlyUnderTheGate(t *testing.T) {
	r := newLiftRig(t, "privilege/privilege-1-1")
	liftGate(t, false)
	if r.s.fenceAfterRetire() != nil {
		t.Fatal("ungated: an AfterRetire is set")
	}
	liftGate(t, true)
	fn := r.s.fenceAfterRetire()
	if fn == nil {
		t.Fatal("gated: no AfterRetire")
	}
	if err := fn(t.Context()); err != nil || !r.s.sectionsLifted.Load() {
		t.Fatalf("gated AfterRetire: %v", err)
	}
}

// S6 end to end through the real consumer and the real fence manager
// adapter: on a retired graph (a restart during the uninstall), a failing
// lift writes Failed (SectionLiftFailed), never Retired; once it succeeds,
// Retired (AlreadyRetired) follows, and the uninstall then removes.
func TestS6ConsumerLiftsBeforeRetired(t *testing.T) {
	r := newLiftRig(t, "privilege/privilege-1-1")
	liftGate(t, true)
	m := retiredFenceManager(t)
	s, tap, _ := retiredService(t)
	tap.inner = execFenceStatusWriter{inner: &sandboxpolicy.DynamicStatusWriter{Client: s.options.Dynamic}, fence: m}
	s.refresh(t.Context()) // the first listing: the statuses can be rewritten
	r.s.Controller = s.Controller
	log := &entryLog{}
	c, err := retirement.NewConsumer(retirement.Config{Name: rName, ReleaseName: rRelease, Namespace: rNS, PodName: rPod,
		NodeName: "node", NodeUID: "node-uid", Dynamic: dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
			map[schema.GroupVersionResource]string{retirement.GVR: retirement.Kind + "List"}, retireRequest()), Kube: retireKube(),
		Fence: managerFence{m: m, retire: succeedingIG(new(int))}, Statuses: r.s.Controller, Entries: log,
		GraphAbsent: func() bool { return false }, AfterRetire: r.s.fenceAfterRetire()})
	if err != nil {
		t.Fatal(err)
	}
	r.remove = func(string) error { return errors.New("busy") }
	c.Step(t.Context())
	if got := strings.Join(log.phases(), ","); got != retirement.PhaseFailed+"/"+retirement.ReasonSectionLiftFailed || r.s.sectionsLifted.Load() {
		t.Fatalf("entries %v", got)
	}
	r.remove = r.removeSections
	c.Step(t.Context())
	if got := log.phases(); got[len(got)-1] != retirement.PhaseRetired+"/"+retirement.ReasonAlreadyRetired || !r.s.sectionsLifted.Load() {
		t.Fatalf("entries %v", got)
	}
}

// S6: Registration refuses while the lifetime lock (L2) is not held, and
// once the sections were lifted.
func TestS6RegistrationRefusesWithoutL2OrAfterTheLift(t *testing.T) {
	s, backend := nriTestService(t)
	n := s.newNRIGate(backend, "/proc")
	if err := s.enableStartGate(t.Context(), startGateSyscalls()); err != nil {
		t.Fatal(err)
	}
	n.gate = s.gate.Load()
	host := t.TempDir()
	run := filepath.Join(host, "run")
	if err := os.MkdirAll(run, 0o700); err != nil {
		t.Fatal(err)
	}
	var other agentLock // another node-agent on the node holds L2
	if err := other.hold(host, run); err != nil {
		t.Fatal(err)
	}
	n.lifetimeLock = func() error { return s.agentLock.hold(host, run) }
	err := n.Registration()
	if err == nil || !strings.Contains(err.Error(), "lifetime lock (L2) is not held") || !errors.Is(err, errAgentLockHeld) {
		t.Fatalf("L2 held elsewhere: %v", err)
	}
	if s.agentLock.f != nil {
		t.Fatal("a failed hold kept a descriptor")
	}
	// The other one exits: the next attempt takes L2.
	_ = other.f.Close()
	if err := n.Registration(); err != nil && strings.Contains(err.Error(), "L2") {
		t.Fatalf("L2 free: %v", err)
	}
	if s.agentLock.f == nil {
		t.Fatal("L2 not taken")
	}
	s.sectionsLifted.Store(true)
	if err := n.Registration(); err == nil || !strings.Contains(err.Error(), "lifted by an authorized fence retirement") {
		t.Fatalf("after the lift: %v", err)
	}
}

// S6: L2 is held once per process (a second hold is a no-op), contends
// with another holder, and refuses a /run that is not the host /run.
func TestS6AgentLock(t *testing.T) {
	host := t.TempDir()
	run := filepath.Join(host, "run")
	if err := os.MkdirAll(run, 0o700); err != nil {
		t.Fatal(err)
	}
	var a, b agentLock
	if err := a.hold(host, run); err != nil {
		t.Fatal(err)
	}
	if err := a.hold(host, run); err != nil {
		t.Fatalf("second hold: %v", err)
	}
	if err := b.hold(host, run); !errors.Is(err, errAgentLockHeld) {
		t.Fatalf("contention: %v", err)
	}
	if _, err := os.Stat(filepath.Join(run, agentLockName)); err != nil {
		t.Fatal(err)
	}
	// A /run on another filesystem (device) is refused.
	private := filepath.Join(host, "private-run")
	stubFenceStatDev(t, func(string) (uint64, error) { return 0, errors.New("the lock must not use the device-only check") })
	savedID := fenceStatID
	t.Cleanup(func() { fenceStatID = savedID })
	fenceStatID = func(path string) ([2]uint64, error) {
		if path == private {
			return [2]uint64{2, 1}, nil
		}
		return savedID(path)
	}
	var c agentLock
	if err := c.hold(host, private); err == nil || !strings.Contains(err.Error(), "is not the host /run") || c.f != nil {
		t.Fatalf("private /run: %v", err)
	}
	fenceStatID = savedID
	// MEDIUM-1: a subdirectory of the host /run (same device, another
	// inode), as a /run bound from it would be, is refused too.
	sub := filepath.Join(run, "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	var d agentLock
	if err := d.hold(host, sub); err == nil || !strings.Contains(err.Error(), "is not the host /run") || d.f != nil {
		t.Fatalf("subdirectory /run: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sub, agentLockName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a lock file was created in the subdirectory: %v", err)
	}
}

// retiredFenceManager is a fence manager whose adoption was refused because
// the graph is retired (Retired true, Adopted false).
func retiredFenceManager(t *testing.T) *ExecFenceManager {
	t.Helper()
	m := newExecFenceManager(context.Background(), "root", "proc", "cgroup", func(context.Context, string) (execFenceStartup, error) {
		return &startupFenceFake{calls: new([]string), registerErr: rf.ErrRetired}, nil
	})
	if !m.Retired() || m.Adopted() {
		t.Fatalf("manager not retired: %v", m.Refusal())
	}
	return m
}
