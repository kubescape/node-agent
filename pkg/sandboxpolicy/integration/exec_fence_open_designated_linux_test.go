//go:build linux && fence_designated_agent && fence_retirement_helper && go1.27

package integration

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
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
