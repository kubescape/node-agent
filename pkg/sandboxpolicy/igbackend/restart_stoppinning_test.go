package igbackend

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/kubescape/node-agent/pkg/ebpf/gadgets/common/enforcement"
	netruntime "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_network/runtime"
	privruntime "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_privilege/runtime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// S6: after StopPinning, RestartSurvival (enablePins) pins nothing: no set
// is loaded, restored or removed, and the section reports the latch.
func TestS6StopPinningRefusesEnable(t *testing.T) {
	b, err := NewPrivilege(&pinEngine{pins: &fakePins{dirs: map[string]bool{}}}, nil, "n")
	if err != nil {
		t.Fatal(err)
	}
	b.StopPinning()
	called := false
	load := func(string, string) ([]enforcement.PinnedSet, map[string]error, error) {
		called = true
		return nil, nil, nil
	}
	restore := func(enforcement.PinnedSet) error { called = true; return nil }
	err = b.enablePins("/bpf/privilege", "boot", load, restore, func(string) error { called = true; return nil }, func(string) ([]string, error) { return nil, nil })
	if !errors.Is(err, ErrPinningStopped) || called || b.pins != nil {
		t.Fatalf("enablePins after the latch: %v (called %v, pins %v)", err, called, b.pins != nil)
	}
}

// S6: after StopPinning, no instance starts (the loader would pin the
// section's state maps by name again: CodeRabbit #1234 4816485336), nothing
// is pinned (pin), and the status never claims survival.
func TestS6StopPinningBlocksInstanceStartAndPin(t *testing.T) {
	b, e, pins, _ := newPinned(t, nil, nil, nil)
	b.StopPinning()
	ctx := context.Background()
	if _, err := b.Replace(ctx, privBinding(1), privPlan("r1", privPolicy("p1", api.ActionDeny, denyMount))); !errors.Is(err, ErrPinningStopped) {
		t.Fatalf("Replace after the latch = %v", err)
	}
	if len(e.instances) != 0 || len(pins.dirs) != 0 {
		t.Fatalf("started %d instances, pinned %v after the latch", len(e.instances), pins.dirs)
	}
	if err := b.pin(ctx, nil); !errors.Is(err, ErrPinningStopped) {
		t.Fatalf("pin = %v", err)
	}
	if b.pins.startFailures != 0 {
		t.Fatalf("a refused start counts as a restored-state failure: %d", b.pins.startFailures)
	}
	st, ok := b.RestartStatus()
	if !ok || st.Pinned || !errors.Is(st.Err, ErrPinningStopped) {
		t.Fatalf("status %+v", st)
	}
}

// S6: after StopPinning, a publication in the running instance still
// applies but no longer rewrites the manifest, and a recovery starts no new
// instance (the running one keeps enforcing).
func TestS6StopPinningBlocksManifestAndRecoveryStart(t *testing.T) {
	b, e, pins, _ := newPinned(t, nil, nil, nil)
	ctx := context.Background()
	if _, err := b.Replace(ctx, privBinding(1), privPlan("r1", privPolicy("p1", api.ActionDeny, denyMount))); err != nil {
		t.Fatal(err)
	}
	before := pins.manifest
	first := e.instances[0].dir
	if first == "" || len(before.Slots) != 1 {
		t.Fatalf("not pinned before the latch: %+v", before)
	}
	b.StopPinning()
	started := len(e.instances)
	if _, err := b.Replace(ctx, privBinding(2), privPlan("r2", privPolicy("p2", api.ActionDeny, denyMount))); err != nil {
		t.Fatal(err)
	}
	if len(e.instances) != started {
		t.Fatal("the publication started an instance")
	}
	if !reflect.DeepEqual(pins.manifest, before) {
		t.Fatalf("manifest rewritten after the latch: %+v", pins.manifest)
	}
	if err := b.writeManifest(); err != nil || !reflect.DeepEqual(pins.manifest, before) {
		t.Fatalf("writeManifest = %v, manifest %+v", err, pins.manifest)
	}
	// A recovery would start a new instance: refused.
	e.instances[started-1].readyErr = errors.New("not ready")
	if _, err := b.Withdraw(ctx, privBinding(1)); !errors.Is(err, ErrPinningStopped) {
		t.Fatalf("recovery after the latch: %v", err)
	}
	if len(e.instances) != started {
		t.Fatalf("a recovery instance started after the latch (%d)", len(e.instances))
	}
	for dir := range pins.dirs {
		if dir != first {
			t.Fatalf("new pin %s after the latch", dir)
		}
	}
}

// S6 (CodeRabbit #1234 4816485353): after StopPinning, MarkPod refuses: the
// pinned sets go, so a pending mark would not outlive node-agent.
func TestS6StopPinningRefusesMarkPod(t *testing.T) {
	b, _ := newGate(t)
	mustMark(t, b, strictPlan, seq(5, 5)) // the fixture marks before the latch
	b.StopPinning()
	if err := b.MarkPod(context.Background(), gatePod(strictPlan), seq(6, 6)); !errors.Is(err, ErrPinningStopped) {
		t.Fatalf("MarkPod after the latch = %v", err)
	}
}

// S6: RestartPinsLeft lists every set left in a section directory and the
// sections' state map pins, and nothing else (the gateway redirect's pins,
// other entries); nothing for missing directories; an unreadable section
// directory is an error.
func TestS6RestartPinsLeft(t *testing.T) {
	dir := t.TempDir()
	root, maps := filepath.Join(dir, "kubescape-sandbox"), filepath.Join(dir, "bpf")
	if left, err := RestartPinsLeft(root, maps); err != nil || len(left) != 0 {
		t.Fatalf("missing roots: %v %v", left, err)
	}
	for _, d := range []string{"privilege/privilege-1-1", "network", "file/file-2-3", "http/link"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "stray"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(maps, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{privruntime.MapPrefix + "bindings", "unrelated_map"} {
		if err := os.WriteFile(filepath.Join(maps, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	left, err := RestartPinsLeft(root, maps)
	want := []string{filepath.Join(maps, privruntime.MapPrefix+"bindings"), filepath.Join(root, "file/file-2-3"), filepath.Join(root, "privilege/privilege-1-1")}
	if err != nil || !reflect.DeepEqual(left, want) {
		t.Fatalf("left %v %v, want %v", left, err, want)
	}
	if err := os.RemoveAll(filepath.Join(root, "network")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "network"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RestartPinsLeft(root, maps); err == nil {
		t.Fatal("an unreadable section directory proves nothing: want an error")
	}
}

// The network section's earlier layout (sbx1_net_) is never opened, but its
// pins are reported and removed with the current ones.
func TestRestartPinsLegacyNetworkLayout(t *testing.T) {
	dir := t.TempDir()
	root, maps := filepath.Join(dir, "kubescape-sandbox"), filepath.Join(dir, "bpf")
	if err := os.MkdirAll(maps, 0o700); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(maps, netruntime.LegacyMapPrefix+"net_slots")
	if err := os.WriteFile(legacy, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if left, err := RestartPinsLeft(root, maps); err != nil || !reflect.DeepEqual(left, []string{legacy}) {
		t.Fatalf("left %v %v, want the legacy pin", left, err)
	}
	if netruntime.LegacyMapPrefix == netruntime.MapPrefix {
		t.Fatal("the legacy prefix must differ from the current one: a load would reopen maps of another layout")
	}
	var removed []string
	saved := removePinnedMaps
	removePinnedMaps = func(prefix string) error { removed = append(removed, prefix); return nil }
	defer func() { removePinnedMaps = saved }()
	if err := RemoveRestartPins(root, sandboxpolicy.SectionNetwork); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(removed, []string{netruntime.MapPrefix, netruntime.LegacyMapPrefix}) {
		t.Fatalf("removed prefixes %v", removed)
	}
}
