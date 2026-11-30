//go:build linux && fence_designated_agent && fence_retirement_helper && go1.27

package integration

import (
	"context"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
)

// execFenceDesignatedBuild is true: NewService attaches the exec restart
// fence before it constructs the product engine.
const execFenceDesignatedBuild = true

// The tagged designated build cannot choose a legacy root or create graph
// pins. A refusal stays a refusal and keeps the product engine unavailable.
func openExecFence(ctx context.Context, _ string) (execFenceStartup, error) {
	return rf.OpenDesignated(ctx)
}
