package v1

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cenkalti/backoff/v5"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	pb "github.com/kubescape/node-agent/pkg/sbomscanner/v1/proto"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	grpcstats "google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
)

const (
	healthCheckTimeout = 5 * time.Second
	MaxgRPCMessageSize = 128 * 1024 * 1024
	// DefaultReadinessTimeout bounds how long NewSBOMScannerClient waits for the
	// sidecar to report ready.
	DefaultReadinessTimeout = 60 * time.Second
	// readinessMaxInterval caps the backoff between health checks so the wait
	// ends close to the readiness timeout instead of a full interval past it.
	readinessMaxInterval = 5 * time.Second
)

type sbomScannerClient struct {
	conn      *grpc.ClientConn
	client    pb.SBOMScannerClient
	seenReady atomic.Bool
}

// NewSBOMScannerClient connects to the scanner sidecar over its Unix socket and
// waits for its health check to pass. The wait ends after readinessTimeout or
// when ctx is done, whichever comes first, so a sidecar that never answers
// cannot hold up startup.
//
// If only readinessTimeout runs out, the client is still returned (with a nil
// error) and Ready() reports false until the sidecar answers. The gRPC
// connection keeps reconnecting, so a sidecar that starts late is used once it
// answers instead of being lost until restart. Until the sidecar has been ready
// once, the SBOM manager scans containers in-process.
// Only a done ctx (shutdown) is returned as an error. A non-positive
// readinessTimeout skips the wait.
func NewSBOMScannerClient(ctx context.Context, socketPath string, readinessTimeout time.Duration) (SBOMScannerClient, error) {
	target := fmt.Sprintf("unix://%s", socketPath)
	conn, err := grpc.NewClient(target,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithStatsHandler(otelgrpc.NewClientHandler(
			otelgrpc.WithFilter(func(info *grpcstats.RPCTagInfo) bool {
				return info.FullMethodName != pb.SBOMScanner_Health_FullMethodName
			}),
		)),
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(MaxgRPCMessageSize),
			grpc.MaxCallSendMsgSize(MaxgRPCMessageSize),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create gRPC client: %w", err)
	}

	c := &sbomScannerClient{
		conn:   conn,
		client: pb.NewSBOMScannerClient(conn),
	}

	readinessCtx, readinessCancel := context.WithTimeout(ctx, readinessTimeout)
	defer readinessCancel()
	bo := backoff.NewExponentialBackOff()
	bo.MaxInterval = readinessMaxInterval
	_, err = backoff.Retry(readinessCtx, func() (struct{}, error) {
		healthCtx, cancel := context.WithTimeout(readinessCtx, healthCheckTimeout)
		defer cancel()
		resp, err := c.client.Health(healthCtx, &pb.HealthRequest{})
		if err != nil {
			return struct{}{}, fmt.Errorf("health check failed: %w", err)
		}
		if !resp.Ready {
			return struct{}{}, fmt.Errorf("scanner not ready")
		}
		return struct{}{}, nil
	}, backoff.WithBackOff(bo), backoff.WithMaxElapsedTime(readinessTimeout))
	if err != nil {
		if ctx.Err() != nil {
			conn.Close()
			return nil, err
		}
		logger.L().Warning("SBOM scanner sidecar not ready yet, scans stay in-process until it is", helpers.Error(err))
		return c, nil
	}

	c.seenReady.Store(true)
	logger.L().Info("SBOM scanner sidecar connected")
	return c, nil
}

func (c *sbomScannerClient) CreateSBOM(ctx context.Context, req ScanRequest) (*ScanResult, error) {
	pbReq := &pb.CreateSBOMRequest{
		ImageId:             req.ImageID,
		ImageTag:            req.ImageTag,
		LayerPaths:          req.LayerPaths,
		ImageStatus:         req.ImageStatus,
		MaxImageSize:        req.MaxImageSize,
		MaxSbomSize:         req.MaxSBOMSize,
		EnableEmbeddedSboms: req.EnableEmbeddedSBOMs,
		TimeoutSeconds:      int64(req.Timeout.Seconds()),
	}

	resp, err := c.client.CreateSBOM(ctx, pbReq)
	if err != nil {
		st, ok := status.FromError(err)
		if ok && (st.Code() == codes.Unavailable || st.Code() == codes.Aborted) {
			return nil, fmt.Errorf("%w: %v", ErrScannerCrashed, err)
		}
		if ok && isScannerBusyStatus(st) {
			return nil, fmt.Errorf("%w: %v", ErrScannerBusy, err)
		}
		if ok && st.Code() == codes.FailedPrecondition {
			return nil, fmt.Errorf("%w: %v", ErrImageTooLarge, err)
		}
		return nil, err
	}

	var doc v1beta1.SyftDocument
	if err := json.Unmarshal(resp.SbomDocument, &doc); err != nil {
		return nil, fmt.Errorf("failed to deserialize SBOM document: %w", err)
	}

	return &ScanResult{
		SyftDocument: doc,
		SBOMSize:     resp.SbomSize,
	}, nil
}

// isScannerBusyStatus reports whether st is the sidecar's own admission-window
// rejection.
//
// The code alone is not sufficient: gRPC returns ResourceExhausted for its own
// message-size limits too, and misreading one of those as "just busy" would
// make the caller retry a payload that can never fit. The marker is a constant
// shared with the server (see scannerBusyStatusMarker), so the two ends cannot
// drift apart.
func isScannerBusyStatus(st *status.Status) bool {
	return st.Code() == codes.ResourceExhausted && strings.Contains(st.Message(), scannerBusyStatusMarker)
}

// ScanHostFilesystem asks the sidecar to scan its own view of the node root
// filesystem.
//
// Error mapping follows CreateSBOM's pattern, with two host-specific additions:
// ErrScannerBusy (admission window exhausted -- no scan was dispatched, so the
// caller must not count it as a failure) and *HostDocumentTooLargeError (the
// scan succeeded but its document cannot cross the socket, which the caller
// maps onto the same TooLarge/Incomplete branch an oversized in-process scan
// reaches).
func (c *sbomScannerClient) ScanHostFilesystem(ctx context.Context, req HostScanRequest) (*HostScanResult, error) {
	pbReq := &pb.ScanHostFilesystemRequest{
		SourceName:          req.SourceName,
		EnableEmbeddedSboms: req.EnableEmbeddedSBOMs,
		TimeoutSeconds:      int64(req.Timeout.Seconds()),
	}

	resp, err := c.client.ScanHostFilesystem(ctx, pbReq)
	if err != nil {
		st, ok := status.FromError(err)
		if ok && (st.Code() == codes.Unavailable || st.Code() == codes.Aborted) {
			return nil, fmt.Errorf("%w: %v", ErrScannerCrashed, err)
		}
		if ok && isScannerBusyStatus(st) {
			return nil, fmt.Errorf("%w: %v", ErrScannerBusy, err)
		}
		if ok && (st.Code() == codes.InvalidArgument || st.Code() == codes.FailedPrecondition || st.Code() == codes.Unimplemented) {
			// Pre-dispatch rejection (bad source_name, a HOST_ROOT that
			// doesn't resolve, or an older sidecar without the host RPC):
			// no scan work was attempted, so falling back in-process is safe.
			// Unlike busy admission, this configuration or compatibility issue
			// gets its own error so the caller can warn the operator.
			return nil, fmt.Errorf("%w: %v", ErrScannerHostScanRejected, err)
		}
		if ok && st.Code() == codes.OutOfRange && strings.HasPrefix(st.Message(), hostDocTooLargeStatusPrefix) {
			size, convErr := strconv.ParseInt(strings.TrimPrefix(st.Message(), hostDocTooLargeStatusPrefix), 10, 64)
			if convErr != nil {
				// The classification still holds even if the size did not
				// survive; 0 simply means "unknown", which the caller records
				// as-is rather than mistaking for a transient failure.
				size = 0
			}
			return nil, &HostDocumentTooLargeError{Size: size}
		}
		return nil, err
	}

	var doc v1beta1.SyftDocument
	if err := json.Unmarshal(resp.SbomDocument, &doc); err != nil {
		return nil, fmt.Errorf("failed to deserialize host SBOM document: %w", err)
	}

	return &HostScanResult{
		SyftDocument: doc,
		SBOMSize:     resp.SbomSize,
	}, nil
}

func (c *sbomScannerClient) Ready() bool {
	ctx, cancel := context.WithTimeout(context.Background(), healthCheckTimeout)
	defer cancel()
	resp, err := c.client.Health(ctx, &pb.HealthRequest{})
	if err != nil {
		return false
	}
	if resp.Ready {
		c.seenReady.Store(true)
	}
	return resp.Ready
}

func (c *sbomScannerClient) SeenReady() bool {
	return c.seenReady.Load()
}

func (c *sbomScannerClient) Close() error {
	return c.conn.Close()
}
