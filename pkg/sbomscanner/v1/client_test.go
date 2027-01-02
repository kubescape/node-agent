package v1

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	pb "github.com/kubescape/node-agent/pkg/sbomscanner/v1/proto"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

// An older sidecar can pass its health check without implementing host scans.
type legacyScannerServer struct {
	pb.UnimplementedSBOMScannerServer
}

func (*legacyScannerServer) Health(context.Context, *pb.HealthRequest) (*pb.HealthResponse, error) {
	return &pb.HealthResponse{Ready: true}, nil
}

func TestClient_HostScanUnsupportedFallsBack(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "scanner.sock")
	listener, err := net.Listen("unix", socketPath)
	require.NoError(t, err)
	server := grpc.NewServer()
	pb.RegisterSBOMScannerServer(server, &legacyScannerServer{})
	t.Cleanup(server.Stop)
	go server.Serve(listener)

	client, err := NewSBOMScannerClient(t.Context(), socketPath, DefaultReadinessTimeout)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, client.Close()) })
	require.True(t, client.Ready())

	result, err := client.ScanHostFilesystem(t.Context(), HostScanRequest{SourceName: "host-node-1"})
	require.Nil(t, result)
	require.ErrorIs(t, err, ErrScannerHostScanRejected)
	require.NotErrorIs(t, err, ErrScannerCrashed)
	require.True(t, client.Ready())
}

// newClientWithin runs NewSBOMScannerClient and fails the test if it is still
// waiting after limit, instead of hanging until the sidecar would have answered.
func newClientWithin(t *testing.T, limit time.Duration, ctx context.Context, socketPath string, readinessTimeout time.Duration) (SBOMScannerClient, error) {
	t.Helper()
	type result struct {
		client SBOMScannerClient
		err    error
	}
	done := make(chan result, 1)
	go func() {
		client, err := NewSBOMScannerClient(ctx, socketPath, readinessTimeout)
		done <- result{client, err}
	}()
	select {
	case r := <-done:
		return r.client, r.err
	case <-time.After(limit):
		t.Fatalf("NewSBOMScannerClient still waiting for the sidecar after %s", limit)
	}
	return nil, nil
}

func TestNewSBOMScannerClient_ReadinessWaitIsBounded(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "nobody-listening.sock")

	client, err := newClientWithin(t, 10*time.Second, context.Background(), socketPath, 2*time.Second)
	require.NoError(t, err)
	require.NotNil(t, client)
	t.Cleanup(func() { require.NoError(t, client.Close()) })
	require.False(t, client.Ready())
}

// A sidecar that becomes ready after the initial readiness deadline must still
// be usable through the returned client, not lost until the agent restarts.
func TestNewSBOMScannerClient_SidecarReadyAfterDeadlineIsUsed(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "late.sock")

	client, err := newClientWithin(t, 10*time.Second, context.Background(), socketPath, 500*time.Millisecond)
	require.NoError(t, err)
	require.NotNil(t, client)
	t.Cleanup(func() { require.NoError(t, client.Close()) })
	require.False(t, client.Ready())
	require.False(t, client.SeenReady())

	// The sidecar only starts after the deadline has passed.
	listener, err := net.Listen("unix", socketPath)
	require.NoError(t, err)
	server := grpc.NewServer()
	pb.RegisterSBOMScannerServer(server, &legacyScannerServer{})
	t.Cleanup(server.Stop)
	go server.Serve(listener)

	require.Eventually(t, client.Ready, 20*time.Second, 100*time.Millisecond)

	server.Stop()
	require.False(t, client.Ready())
	require.True(t, client.SeenReady(), "an outage must not clear the readiness history")
}

func TestNewSBOMScannerClient_ReadinessWaitEndsWithCtx(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "nobody-listening.sock")
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	client, err := newClientWithin(t, 10*time.Second, ctx, socketPath, DefaultReadinessTimeout)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Nil(t, client)
}
