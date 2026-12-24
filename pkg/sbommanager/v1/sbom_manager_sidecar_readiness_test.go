package v1

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubescape/k8s-interface/names"
	sbomscanner "github.com/kubescape/node-agent/pkg/sbomscanner/v1"
	pb "github.com/kubescape/node-agent/pkg/sbomscanner/v1/proto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

// toggleScannerServer is a sidecar whose readiness the test flips and whose
// scans always fail.
type toggleScannerServer struct {
	pb.UnimplementedSBOMScannerServer
	ready atomic.Bool
	scans atomic.Int32
}

func (s *toggleScannerServer) Health(context.Context, *pb.HealthRequest) (*pb.HealthResponse, error) {
	return &pb.HealthResponse{Ready: s.ready.Load()}, nil
}

func (s *toggleScannerServer) CreateSBOM(context.Context, *pb.CreateSBOMRequest) (*pb.CreateSBOMResponse, error) {
	s.scans.Add(1)
	return nil, errors.New("sidecar scan failed")
}

// startSidecar serves sidecar on a Unix socket and connects to it the way
// node-agent does at startup.
func startSidecar(t *testing.T, sidecar *toggleScannerServer, readinessTimeout time.Duration) (*grpc.Server, sbomscanner.SBOMScannerClient) {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "scanner.sock")
	listener, err := net.Listen("unix", socket)
	require.NoError(t, err)
	server := grpc.NewServer()
	pb.RegisterSBOMScannerServer(server, sidecar)
	go server.Serve(listener)
	t.Cleanup(server.Stop)
	client, err := sbomscanner.NewSBOMScannerClient(t.Context(), socket, readinessTimeout)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, client.Close()) })
	return server, client
}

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
	sidecar := &toggleScannerServer{}
	_, client := startSidecar(t, sidecar, 100*time.Millisecond)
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
	assert.Zero(t, sidecar.scans.Load(), "a sidecar that is not ready must not be called")
	assert.Zero(t, pendingCount(mgr), "an initially unavailable sidecar must not queue scans")
	count, ok := mgr.failureRetries.Get(first)
	assert.True(t, ok && count == 1, "the scan must have run in-process")
	assert.Eventually(t, func() bool { return reporter.count() == 1 }, 2*time.Second, 5*time.Millisecond,
		"the in-process failure must be reported")

	// Phase 2: the sidecar answers after the startup wait. It is used.
	sidecar.ready.Store(true)
	scan("sha256:2222222222222222222222222222222222222222222222222222222222222222")
	assert.Equal(t, int32(1), sidecar.scans.Load(), "a late sidecar must be used once it is ready")
	assert.Zero(t, pendingCount(mgr))

	// Phase 3: the sidecar goes away after it was used. The scan queues for it
	// and is not run in-process.
	sidecar.ready.Store(false)
	third := scan("sha256:3333333333333333333333333333333333333333333333333333333333333333")
	assert.Equal(t, int32(1), sidecar.scans.Load())
	assert.Equal(t, 1, pendingCount(mgr), "a sidecar that failed after scanning started must queue scans")
	_, ranInProcess := mgr.failureRetries.Get(third)
	assert.False(t, ranInProcess, "a queued scan must not also run in-process")

	// The queue drains to the sidecar once it is back.
	sidecar.ready.Store(true)
	mgr.drainPendingScans()
	mgr.pool.StopWait()
	assert.Equal(t, int32(2), sidecar.scans.Load(), "the queued scan must reach the sidecar")
}

// A sidecar that passed the health check in NewSBOMScannerClient and went away
// before the first scan has been ready once, even though the manager never saw
// it ready. The scan must queue for it, not run in node-agent.
func Test_ContainerScan_SidecarStoppedBeforeFirstScan(t *testing.T) {
	sidecar := &toggleScannerServer{}
	sidecar.ready.Store(true)
	server, client := startSidecar(t, sidecar, sbomscanner.DefaultReadinessTimeout)
	mgr := newBusyTestManager(t, newFakeSbomClient(), client, &recordingFailureReporter{})
	mgr.pendingScans = make(map[string]pendingScan)
	defer mgr.pool.StopWait()

	server.Stop()

	notif, imageStatus, imageTag, imageID := testNotifAndImageStatus()
	// An in-process scan fails at once on this image info and is counted.
	imageStatus.Info = map[string]string{"info": "not json"}
	sbomName, err := names.ImageInfoToSlug(imageTag, imageID)
	require.NoError(t, err)
	mgr.processContainerWithMetadata(notif, nil, imageStatus, imageTag, imageID)

	assert.Equal(t, 1, pendingCount(mgr), "the scan must queue for the sidecar")
	_, ranInProcess := mgr.failureRetries.Get(sbomName)
	assert.False(t, ranInProcess, "the scan must not run in-process")
}
