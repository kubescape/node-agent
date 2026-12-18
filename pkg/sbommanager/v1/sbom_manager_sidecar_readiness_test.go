package v1

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubescape/k8s-interface/names"
	sbomscanner "github.com/kubescape/node-agent/pkg/sbomscanner/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// toggleScannerClient is a sidecar client whose readiness the test flips, as
// NewSBOMScannerClient returns one after its readiness wait times out: not
// ready at first, ready once a late sidecar answers.
type toggleScannerClient struct {
	ready atomic.Bool
	scans atomic.Int32
}

func (c *toggleScannerClient) CreateSBOM(_ context.Context, _ sbomscanner.ScanRequest) (*sbomscanner.ScanResult, error) {
	c.scans.Add(1)
	return nil, errors.New("sidecar scan failed")
}
func (c *toggleScannerClient) ScanHostFilesystem(_ context.Context, _ sbomscanner.HostScanRequest) (*sbomscanner.HostScanResult, error) {
	return nil, errors.New("host path not exercised by these tests")
}
func (c *toggleScannerClient) Ready() bool  { return c.ready.Load() }
func (c *toggleScannerClient) Close() error { return nil }

func pendingCount(mgr *SbomManager) int {
	mgr.pendingMu.Lock()
	defer mgr.pendingMu.Unlock()
	return len(mgr.pendingOrder)
}

// A sidecar that is still not ready when NewSBOMScannerClient stops waiting
// must not stop SBOM generation: container scans run in-process until it has
// been ready once, a late sidecar is then used, and a sidecar that goes away
// after that keeps the existing queue-until-ready handling.
func Test_ContainerScan_SidecarNotReadyAfterStartupWait(t *testing.T) {
	fake := newFakeSbomClient()
	reporter := &recordingFailureReporter{}
	client := &toggleScannerClient{}
	mgr := newBusyTestManager(t, fake, client, reporter)
	mgr.pendingScans = make(map[string]pendingScan)
	defer mgr.pool.StopWait()

	notif, imageStatus, imageTag, _ := testNotifAndImageStatus()
	// Image info the in-process path cannot parse, so an in-process scan fails
	// at once and is counted. The sidecar path only forwards it.
	imageStatus.Info = map[string]string{"info": "not json"}
	scan := func(imageID string) string {
		t.Helper()
		sbomName, err := names.ImageInfoToSlug(imageTag, imageID)
		require.NoError(t, err)
		mgr.processContainerWithMetadata(notif, nil, imageStatus, imageTag, imageID)
		return sbomName
	}

	// Phase 1: the sidecar has never been ready. The scan runs in-process (and
	// fails on the image info above, which is counted) instead of being parked
	// in pendingScans, which only drains once the sidecar is ready.
	first := scan("sha256:1111111111111111111111111111111111111111111111111111111111111111")
	assert.Zero(t, client.scans.Load(), "a sidecar that is not ready must not be called")
	assert.Zero(t, pendingCount(mgr), "an initially unavailable sidecar must not queue scans")
	count, ok := mgr.failureRetries.Get(first)
	assert.True(t, ok && count == 1, "the scan must have run in-process")
	assert.Eventually(t, func() bool { return reporter.count() == 1 }, 2*time.Second, 5*time.Millisecond,
		"the in-process failure must be reported")

	// Phase 2: the sidecar answers after the startup wait. It is used.
	client.ready.Store(true)
	scan("sha256:2222222222222222222222222222222222222222222222222222222222222222")
	assert.Equal(t, int32(1), client.scans.Load(), "a late sidecar must be used once it is ready")
	assert.Zero(t, pendingCount(mgr))

	// Phase 3: the sidecar goes away after it was used. The scan queues for it,
	// as before this change, and is not run in-process.
	client.ready.Store(false)
	third := scan("sha256:3333333333333333333333333333333333333333333333333333333333333333")
	assert.Equal(t, int32(1), client.scans.Load())
	assert.Equal(t, 1, pendingCount(mgr), "a sidecar that failed after scanning started must queue scans")
	_, ranInProcess := mgr.failureRetries.Get(third)
	assert.False(t, ranInProcess, "a queued scan must not also run in-process")

	// The queue drains to the sidecar once it is back.
	client.ready.Store(true)
	mgr.drainPendingScans()
	mgr.pool.StopWait()
	assert.Equal(t, int32(2), client.scans.Load(), "the queued scan must reach the sidecar")
}
