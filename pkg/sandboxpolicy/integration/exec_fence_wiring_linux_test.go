// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// NewService's build-dependent exec fence wiring. The default build has no
// fence: no manager, the status writer unchanged and no controller ExecFence
// (a nil interface, so the controller never coordinates). The designated
// build attaches the fence (here refused: no enrollment, canceled context),
// wraps the status writer with the fence's status and hands the manager to
// the controller.
func TestServiceExecFenceWiringByBuild(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	inner := &sandboxpolicy.DynamicStatusWriter{}
	fence, writer, controllerFence := serviceExecFence(ctx, t.TempDir(), "/", inner)
	if !sandboxpolicy.ExecFenceDesignatedBuild {
		if fence != nil || writer != sandboxpolicy.StatusWriter(inner) || controllerFence != nil {
			t.Fatalf("default build wiring: fence %v, writer %T, controller fence %v; want none", fence, writer, controllerFence)
		}
		return
	}
	if fence == nil || fence.Refusal() == nil || fence.kernel != nil {
		t.Fatalf("designated build fence %v: want a refused manager without enrollment", fence)
	}
	w, ok := writer.(execFenceStatusWriter)
	if !ok || w.inner != sandboxpolicy.StatusWriter(inner) || w.fence != execFenceStatus(fence) {
		t.Fatalf("designated build writer %#v: want the fence status over inner", writer)
	}
	if m, ok := controllerFence.(*ExecFenceManager); !ok || m != fence {
		t.Fatalf("designated build controller fence %T, want the manager", controllerFence)
	}
}
