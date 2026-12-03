//go:build linux && fence_retirement_helper && go1.27

package integration

import (
	"context"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
)

// With fence support the active fence cannot choose a legacy root or create
// graph pins (NewService opens only when the runtime gate is active). A refusal stays a refusal for the process; newExecFenceManagerProbed
// classifies it (execFenceFallback). Contrary to IG's "callers must refuse
// readiness", the product engine then runs without the fence where nothing
// can hold exec (Ready, Degraded ExecFenceUnavailable) or where an orphaned
// graph remains (exec NotReady, ExecFenceOrphaned).
func openExecFence(ctx context.Context, _ string) (execFenceStartup, error) {
	return rf.OpenDesignated(ctx)
}

// dormantRetiredFenceGraph is the dormant fence's read-only check of the
// leftover graph in the container's bpffs (IG InspectNodeGraph: it creates,
// writes and locks nothing). Only NodeGraphRetired is retired; an armed graph
// gives "" and anything IG cannot prove gives its error. Replaced in tests.
var dormantRetiredFenceGraph = func(ctx context.Context) (bool, string) {
	state, err := rf.InspectNodeGraph(ctx)
	switch {
	case err != nil:
		return false, err.Error()
	case state == rf.NodeGraphRetired:
		return true, ""
	case state == rf.NodeGraphArmed:
		return false, ""
	default:
		// Absent here, though the presence probe saw a fence-* entry: the
		// two reads disagree, so nothing is proven.
		return false, "the fence graph inspection found " + state.String()
	}
}
