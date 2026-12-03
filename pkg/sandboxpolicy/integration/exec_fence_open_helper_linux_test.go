//go:build linux && fence_retirement_helper && go1.27

package integration

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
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
		t.Fatalf("the fence open didn't preserve the refusal: %v", err)
	}
	if strings.Contains(err.Error(), neverLegacyRoot) || manager.kernel != nil {
		t.Fatalf("fallback or a partial kernel handle: %v", err)
	}
}

// With the active fence every refusal that falls back runs the real product
// engine without the fence (not provisioned, unsupported node, retired,
// orphaned). Only a refusal without fallback (a closed manager) keeps the
// unavailable engine: build is never called.
func TestDesignatedProductEngineByFallback(t *testing.T) {
	if !sandboxpolicy.ExecFenceBuilt {
		t.Fatal("a fence_retirement_helper build does not report fence support")
	}
	stubExecFenceGate(t, sandboxpolicy.ExecFenceGate{Active: true})
	refused := func(err error, probes execFenceProbes) *ExecFenceManager {
		return newExecFenceManagerProbed(t.Context(), "root", "/", "/", func(context.Context, string) (execFenceStartup, error) { return nil, err }, probes)
	}
	closed := refused(errors.New("absent"), fakeExecFenceProbes(true, ""))
	closed.fallback = execFenceNoFallback // as an adopted manager after Close
	for name, tc := range map[string]struct {
		m     *ExecFenceManager
		built bool
	}{
		"not provisioned": {refused(errors.New("absent"), fakeExecFenceProbes(true, "")), true},
		"unsupported":     {refused(errors.New("cgroup v1"), fakeExecFenceProbes(false, "BPF LSM is not active")), true},
		"retired":         {refused(rf.ErrRetired, fakeExecFenceProbes(false, "")), true},
		"orphaned":        {refused(errors.New("enrollment"), fakeExecFenceProbes(false, "")), true},
		"no fallback":     {closed, false},
	} {
		t.Run(name, func(t *testing.T) {
			want := &designatedTestEngine{}
			built := false
			engine, err := productEngine(tc.m, nil, func() (igbackend.FullEngine, error) {
				built = true
				return want, nil
			})
			if err != nil || built != tc.built {
				t.Fatalf("productEngine() = %v, built %v; want built %v", err, built, tc.built)
			}
			if tc.built {
				if engine != igbackend.FullEngine(want) {
					t.Fatalf("engine %T, want the built engine", engine)
				}
				return
			}
			shared, ok := engine.(*igbackend.SharedEngine)
			if !ok {
				t.Fatalf("engine %T under refusal", engine)
			}
			if h := shared.Health(); h.Started || !errors.Is(h.Unavailable, fullruntime.ErrSharedNativeUnavailable) {
				t.Fatalf("refused engine health %+v", h)
			}
		})
	}
}

type designatedTestEngine struct{ igbackend.FullEngine }
