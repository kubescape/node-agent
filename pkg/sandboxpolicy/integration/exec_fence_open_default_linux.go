//go:build linux && !fence_designated_agent

package integration

import (
	"context"
	"errors"
)

// errExecFenceNotDesignated: only the designated agent build attaches the
// exec restart fence.
var errExecFenceNotDesignated = errors.New("exec restart fence refused: this node-agent is not the designated fence agent build (fence_designated_agent)")

// openExecFence refuses explicitly in the default build: it opens no root
// and creates no pins. NewService never calls it there (no fence manager).
func openExecFence(context.Context, string) (execFenceStartup, error) {
	return nil, errExecFenceNotDesignated
}
