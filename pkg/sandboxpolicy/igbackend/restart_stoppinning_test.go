package igbackend

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/kubescape/node-agent/pkg/ebpf/gadgets/common/enforcement"
	privruntime "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_privilege/runtime"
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

// S6: after StopPinning, a started instance is not pinned (pinStarted, pin)
// and the status never claims survival.
func TestS6StopPinningBlocksInstancePin(t *testing.T) {
	b, e, pins, _ := newPinned(t, nil, nil, nil)
	b.StopPinning()
	ctx := context.Background()
	if _, err := b.Replace(ctx, privBinding(1), privPlan("r1", privPolicy("p1", api.ActionDeny, denyMount))); err != nil {
		t.Fatal(err)
	}
	if len(e.instances) != 1 || e.instances[0].dir != "" || len(pins.dirs) != 0 {
		t.Fatalf("pinned after the latch: %v", pins.dirs)
	}
	if err := b.pin(ctx, b.instance); !errors.Is(err, ErrPinningStopped) {
		t.Fatalf("pin = %v", err)
	}
	if len(pins.dirs) != 0 {
		t.Fatalf("pin wrote %v", pins.dirs)
	}
	st, ok := b.RestartStatus()
	if !ok || st.Pinned || !errors.Is(st.Err, ErrPinningStopped) {
		t.Fatalf("status %+v", st)
	}
}

// S6: after StopPinning, a publication no longer rewrites the manifest of
// the pinned set, and a replacement instance is not pinned.
func TestS6StopPinningBlocksManifestAndRepin(t *testing.T) {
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
	if _, err := b.Replace(ctx, privBinding(2), privPlan("r2", privPolicy("p2", api.ActionDeny, denyMount))); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(pins.manifest, before) {
		t.Fatalf("manifest rewritten after the latch: %+v", pins.manifest)
	}
	if err := b.writeManifest(); err != nil || !reflect.DeepEqual(pins.manifest, before) {
		t.Fatalf("writeManifest = %v, manifest %+v", err, pins.manifest)
	}
	// A recovery starts a new instance: it is not pinned.
	started := len(e.instances)
	e.instances[started-1].readyErr = errors.New("not ready")
	if _, err := b.Withdraw(ctx, privBinding(1)); err != nil {
		t.Fatal(err)
	}
	if len(e.instances) <= started {
		t.Fatalf("no recovery instance started (%d)", len(e.instances))
	}
	for _, i := range e.instances {
		if i.dir != "" && i.dir != first {
			t.Fatalf("instance pinned after the latch at %s", i.dir)
		}
	}
	for dir := range pins.dirs {
		if dir != first {
			t.Fatalf("new pin %s after the latch", dir)
		}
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
