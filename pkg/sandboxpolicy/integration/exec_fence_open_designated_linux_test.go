//go:build linux && fence_designated_agent && fence_retirement_helper && go1.27

package integration

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
)

func TestDesignatedExecFenceUsesContextWithoutLegacyFallback(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	// The real fixed loader checks a canceled context before accessing the
	// protected root. The v2 legacy open would instead validate its ELF/path.
	const neverLegacyRoot = "not-a-fence-root"
	manager := newExecFenceManager(ctx, neverLegacyRoot, "/", "/", openExecFence)
	err := manager.Refusal()
	if err == nil || runtime.GOARCH == "amd64" && !errors.Is(err, context.Canceled) {
		t.Fatalf("designated build didn't preserve the refusal: %v", err)
	}
	if strings.Contains(err.Error(), neverLegacyRoot) || manager.kernel != nil {
		t.Fatalf("fallback or a partial kernel handle: %v", err)
	}
}

// In the designated build a refused fence still selects the unavailable
// product engine: build is never called and no native route can publish.
func TestDesignatedRefusedFenceKeepsProductEngineUnavailable(t *testing.T) {
	if !sandboxpolicy.ExecFenceDesignatedBuild {
		t.Fatal("designated build does not report the designated fence build")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	m := newExecFenceManager(ctx, "not-a-fence-root", "/", "/", openExecFence)
	refusal := m.Refusal()
	if refusal == nil {
		t.Fatal("designated fence adopted without enrollment")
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
	if h := shared.Health(); h.Started || !errors.Is(h.Unavailable, fullruntime.ErrSharedNativeUnavailable) || !errors.Is(h.Unavailable, refusal) {
		t.Fatalf("refused engine health %+v", h)
	}
}
