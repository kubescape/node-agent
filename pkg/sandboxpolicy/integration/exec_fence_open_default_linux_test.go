//go:build linux && !fence_designated_agent

package integration

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
)

// The default build refuses the exec restart fence explicitly, whatever the
// root: no legacy root is opened and no kernel handle exists.
func TestDefaultBuildRefusesExecFence(t *testing.T) {
	root := t.TempDir()
	f, err := openExecFence(t.Context(), root)
	if !errors.Is(err, errExecFenceNotDesignated) || f != nil {
		t.Fatalf("openExecFence() = %v, %v; want the explicit default-build refusal", f, err)
	}
	m := newExecFenceManager(t.Context(), root, "/", "/", openExecFence)
	if !errors.Is(m.Refusal(), errExecFenceNotDesignated) || m.kernel != nil {
		t.Fatalf("manager refusal %v kernel %v", m.Refusal(), m.kernel)
	}
}

// defaultBuildEngine is a product engine stand-in: productEngine must return
// exactly what build returned.
type defaultBuildEngine struct{ igbackend.FullEngine }

// The default build has no exec fence, as before the fence existed: NewService
// constructs no fence manager, and the product engine is always built (no
// fence refusal selects the unavailable engine).
func TestDefaultBuildBuildsProductEngineWithoutFence(t *testing.T) {
	if sandboxpolicy.ExecFenceDesignatedBuild {
		t.Fatal("default build reports the designated fence build")
	}
	want := &defaultBuildEngine{}
	built := 0
	engine, err := productEngine(nil, nil, func() (igbackend.FullEngine, error) {
		built++
		return want, nil
	})
	if err != nil || built != 1 || engine != igbackend.FullEngine(want) {
		t.Fatalf("productEngine() = %T %v, built %d; want the built engine", engine, err, built)
	}
	// A refused manager (as NewExecFenceManager returns in this build) does
	// not select the unavailable engine either.
	refused := newExecFenceManager(t.Context(), t.TempDir(), "/", "/", openExecFence)
	engine, err = productEngine(refused, nil, func() (igbackend.FullEngine, error) {
		built++
		return want, nil
	})
	if err != nil || built != 2 || engine != igbackend.FullEngine(want) {
		t.Fatalf("productEngine(refused) = %T %v, built %d; want the built engine", engine, err, built)
	}
	buildErr := errors.New("engine build failed")
	if _, err := productEngine(nil, nil, func() (igbackend.FullEngine, error) { return nil, buildErr }); !errors.Is(err, buildErr) {
		t.Fatalf("productEngine() error %v, want the build error", err)
	}
}

// Without a fence a failed NewService closes its backends and the runtime,
// as before the fence existed (nothing is armed or retained), and discards
// their errors like main did.
func TestDefaultBuildCleanupClosesWithoutFence(t *testing.T) {
	calls := []string{}
	s := &Service{closeRuntime: func() error { calls = append(calls, "runtime-close"); return nil }}
	b1 := &serviceTestBackend{onClose: func() { calls = append(calls, "backend-close-1") }}
	b2 := &serviceTestBackend{onClose: func() { calls = append(calls, "backend-close-2") }}
	if err := s.cleanupAfterProduct(context.Background(), b1, b2); err != nil {
		t.Fatalf("cleanupAfterProduct() = %v", err)
	}
	if want := []string{"backend-close-1", "backend-close-2", "runtime-close"}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls %v, want %v", calls, want)
	}
	runtimeErr := errors.New("runtime close failed")
	closed := false
	s.closeRuntime = func() error { closed = true; return runtimeErr }
	if err := s.cleanupAfterProduct(context.Background()); err != nil || !closed {
		t.Fatalf("cleanupAfterProduct() = %v (runtime closed %v), want the runtime closed and its error discarded", err, closed)
	}
}
