//go:build linux && !(fence_retirement_helper && go1.27)

package integration

import (
	"context"
	"errors"
)

// errExecFenceNotBuilt: this binary has no exec restart fence support.
var errExecFenceNotBuilt = errors.New("exec restart fence refused: this node-agent binary has no exec restart fence support (built without fence_retirement_helper)")

// openExecFence refuses explicitly without fence support: it opens no root
// and creates no pins. NewService never calls it there (the gate cannot be
// active, so the fence is dormant).
func openExecFence(context.Context, string) (execFenceStartup, error) {
	return nil, errExecFenceNotBuilt
}

// dormantRetiredFenceGraph cannot inspect a graph without fence support: a
// leftover graph stays ExecFenceOrphaned. Replaced in tests.
var dormantRetiredFenceGraph = func(context.Context) (bool, string) {
	return false, errExecFenceNotBuilt.Error()
}
