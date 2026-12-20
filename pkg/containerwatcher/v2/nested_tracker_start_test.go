package containerwatcher

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime/local"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/containerprofilemanager"
	"github.com/kubescape/node-agent/pkg/containerwatcher"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// nestedTrackerRefs counts the references a ContainerWatcher holds on the
// tracker of nested containers, which is process-wide and reference counted.
type nestedTrackerRefs struct{ refs int }

func (n *nestedTrackerRefs) install(cw *ContainerWatcher) {
	cw.startNested = func() error { n.refs++; return nil }
	cw.stopNested = func() { n.refs-- }
}

func newNestedTestWatcher(n *nestedTrackerRefs) *ContainerWatcher {
	cw := &ContainerWatcher{
		cfg:                     config.Config{NestedContainersEnabled: true},
		containerProfileManager: containerprofilemanager.CreateContainerProfileManagerMock(),
		gadgetRuntime:           local.New(),
		orderedEventQueue:       NewOrderedEventQueue(time.Second, 16),
	}
	cw.prepareHost = func() error { return nil }
	cw.startCollection = func(context.Context) error { return nil }
	cw.startTracing = func(context.Context, <-chan struct{}, time.Time) error { return nil }
	n.install(cw)
	return cw
}

// A Start that fails after the tracker started must give its reference back:
// Stop does nothing for a watcher that never ran, so nobody else would.
func TestStartReleasesNestedTrackerWhenCollectionFails(t *testing.T) {
	refs := &nestedTrackerRefs{}
	cw := newNestedTestWatcher(refs)
	cw.startCollection = func(context.Context) error { return errors.New("no runtime") }

	require.Error(t, cw.Start(t.Context()))
	assert.Equal(t, 0, refs.refs, "the failed Start kept a tracker reference")
	assert.False(t, cw.nestedStarted)

	cw.Stop()
	assert.Equal(t, 0, refs.refs, "Stop released a reference the watcher did not hold")
}

func TestStartReleasesNestedTrackerWhenTracingFails(t *testing.T) {
	refs := &nestedTrackerRefs{}
	cw := newNestedTestWatcher(refs)
	cw.startTracing = func(context.Context, <-chan struct{}, time.Time) error { return errors.New("no tracers") }

	require.Error(t, cw.Start(t.Context()))
	assert.Equal(t, 0, refs.refs, "the failed Start kept a tracker reference")
	assert.False(t, cw.nestedStarted)
}

// A failed Start, a successful retry and a Stop leave no reference behind.
func TestFailedStartRetryAndStopLeaveNoNestedTrackerReference(t *testing.T) {
	refs := &nestedTrackerRefs{}
	cw := newNestedTestWatcher(refs)
	fail := true
	cw.startTracing = func(context.Context, <-chan struct{}, time.Time) error {
		if fail {
			return errors.New("no tracers")
		}
		return nil
	}

	require.Error(t, cw.Start(t.Context()))
	fail = false
	require.NoError(t, cw.Start(t.Context()))
	assert.Equal(t, 1, refs.refs, "a running watcher holds one reference")

	cw.Stop()
	assert.Equal(t, 0, refs.refs)
	assert.False(t, cw.nestedStarted)
}

// With the option off the watcher never touches the tracker.
func TestStartLeavesNestedTrackerAloneWhenDisabled(t *testing.T) {
	refs := &nestedTrackerRefs{}
	cw := newNestedTestWatcher(refs)
	cw.cfg.NestedContainersEnabled = false

	require.NoError(t, cw.Start(t.Context()))
	assert.Equal(t, 0, refs.refs)
	cw.Stop()
	assert.Equal(t, 0, refs.refs)
}

// The tracker attaches syscall tracepoints, which need tracefs. On a node where
// it is not mounted yet, the mount is done by the host preparation, so that
// must run before the tracker starts.
func TestStartPreparesHostBeforeNestedTracker(t *testing.T) {
	refs := &nestedTrackerRefs{}
	cw := newNestedTestWatcher(refs)
	var order []string
	cw.prepareHost = func() error { order = append(order, "host"); return nil }
	cw.startNested = func() error { order = append(order, "tracker"); refs.refs++; return nil }
	cw.startCollection = func(context.Context) error { order = append(order, "collection"); return nil }

	require.NoError(t, cw.Start(t.Context()))
	assert.Equal(t, []string{"host", "tracker", "collection"}, order)
	cw.Stop()
	assert.Equal(t, 0, refs.refs)
}

// Without the host preparation the agent cannot run its gadgets either, so
// Start fails as it did when the collection ran the preparation, and takes no
// tracker reference.
func TestStartFailsWithoutNestedTrackerWhenHostPreparationFails(t *testing.T) {
	refs := &nestedTrackerRefs{}
	cw := newNestedTestWatcher(refs)
	cw.prepareHost = func() error { return errors.New("mounting /sys/kernel/tracing: operation not permitted") }
	collectionStarted := false
	cw.startCollection = func(context.Context) error { collectionStarted = true; return nil }

	err := cw.Start(t.Context())
	require.ErrorIs(t, err, containerwatcher.ErrContainerCollection)
	assert.Equal(t, 0, refs.refs)
	assert.False(t, cw.nestedStarted)
	assert.False(t, collectionStarted)
}
