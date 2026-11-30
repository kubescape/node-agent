//go:build linux && !fence_designated_agent

package integration

import (
	"errors"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
)

// The default build refuses the exec restart fence explicitly, whatever the
// root: no legacy root is opened, no kernel handle exists, and the product
// engine selected under that refusal cannot publish a native route (no real
// engine is built).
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
	built := false
	engine, err := productEngine(m, nil, func() (igbackend.FullEngine, error) {
		built = true
		return nil, errors.New("a real engine must not be built")
	})
	if err != nil || built {
		t.Fatalf("productEngine() = %v, built %v", err, built)
	}
	shared, ok := engine.(*igbackend.SharedEngine)
	if !ok {
		t.Fatalf("engine %T under refusal", engine)
	}
	if h := shared.Health(); h.Started || !errors.Is(h.Unavailable, fullruntime.ErrSharedNativeUnavailable) || !errors.Is(h.Unavailable, errExecFenceNotDesignated) {
		t.Fatalf("refused engine health %+v", h)
	}
}
