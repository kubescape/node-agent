//go:build linux && !(fence_retirement_helper && go1.27)

package integration

import (
	"errors"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// Without fence support the open refuses explicitly, whatever the root: no
// legacy root is opened and no kernel handle exists. The gate can never be
// active in such a binary.
func TestNoFenceSupportRefusesExecFence(t *testing.T) {
	if sandboxpolicy.ExecFenceBuilt {
		t.Fatal("a build without fence_retirement_helper reports fence support")
	}
	if g := sandboxpolicy.ParseExecFenceGate(func(string) string { return sandboxpolicy.ExecRestartFenceEnabled }, sandboxpolicy.ExecFenceBuilt); g.Active || g.Problem == "" {
		t.Fatalf("gate %+v: want dormant with a problem", g)
	}
	root := t.TempDir()
	f, err := openExecFence(t.Context(), root)
	if !errors.Is(err, errExecFenceNotBuilt) || f != nil {
		t.Fatalf("openExecFence() = %v, %v; want the explicit no-fence-support refusal", f, err)
	}
	m := newExecFenceManager(t.Context(), root, "/", "/", openExecFence)
	if !errors.Is(m.Refusal(), errExecFenceNotBuilt) || m.kernel != nil {
		t.Fatalf("manager refusal %v kernel %v", m.Refusal(), m.kernel)
	}
}
