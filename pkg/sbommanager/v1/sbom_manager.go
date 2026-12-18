package v1

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DmitriyVTitov/size"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/cataloging/pkgcataloging"
	sbomcataloger "github.com/anchore/syft/syft/pkg/cataloger/sbom"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
	"github.com/aquilax/truncate"
	"github.com/armosec/armoapi-go/scanfailure"
	"github.com/cenkalti/backoff/v5"
	securejoin "github.com/cyphar/filepath-securejoin"
	mapset "github.com/deckarep/golang-set/v2"
	"github.com/distribution/distribution/reference"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/hashicorp/golang-lru/v2/expirable"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/k8s-interface/names"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/metricsmanager"
	"github.com/kubescape/node-agent/pkg/objectcache"
	"github.com/kubescape/node-agent/pkg/sbommanager"
	"github.com/kubescape/node-agent/pkg/sbommanager/v1/syftutil"
	sbomscanner "github.com/kubescape/node-agent/pkg/sbomscanner/v1"
	"github.com/kubescape/node-agent/pkg/storage"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/kubescape/workerpool"
	"github.com/moby/sys/mountinfo"
	"github.com/opencontainers/go-digest"
	"github.com/spf13/afero"
	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/validation"
	runtime "k8s.io/cri-api/pkg/apis/runtime/v1"
	_ "modernc.org/sqlite" // required for rpmdb and other features
)

const (
	digestDelim                   = "@"
	NodeNameMetadataKey           = "kubescape.io/node-name"
	ScannerMemoryLimitAnnotation  = "kubescape.io/scanner-memory-limit"
	maxScanRetries                = 3
	scannerReadinessCheckInterval = 5 * time.Second
	maxPendingScans               = 1000
	maxFailureRetryEntries        = 1000
	failureRetryTTL               = 30 * time.Minute
	// maxWaitForSharedContainerData bounds the per-container wait for shared data. It must be
	// >= the producer's budget, else the consumer gives up while the producer is still
	// populating the data and the container silently never gets an SBOM: the producer
	// (ContainerWatcher.setSharedWatchedContainerData) retries via cenkalti/backoff
	// NewExponentialBackOff, whose DefaultMaxElapsedTime is 15m. Waits are cancelled early on
	// container-remove, so this cap is only reached for a container still alive at 15m.
	maxWaitForSharedContainerData = 15 * time.Minute
	// crashLoopRetryTTL is deliberately much longer than failureRetryTTL: a sidecar OOM crash
	// stalls the shared scanner for every image on the node, so a chronically-crashing image
	// with restarts spaced further apart than failureRetryTTL must still eventually be pinned,
	// or it can stall the node's scanning indefinitely.
	crashLoopRetryTTL = 24 * time.Hour
)

// pendingScan holds the data needed to retry a container scan after the sidecar becomes ready.
type pendingScan struct {
	notif       containercollection.PubSubEvent
	mounts      []string
	imageStatus *runtime.ImageStatusResponse
	imageTag    string
	imageID     string
}

type SbomManager struct {
	appFs              afero.Fs
	cfg                config.Config
	ctx                context.Context
	hostRoot           string
	imageServiceClient runtime.ImageServiceClient
	k8sObjectCache     objectcache.K8sObjectCache
	pool               *workerpool.WorkerPool
	procDir            string
	processing         mapset.Set[string]
	storageClient      storage.SbomClient
	version            string
	scannerClient      sbomscanner.SBOMScannerClient
	scannerMemLimit    int64
	// failureRetries is the combined per-sbomName failure budget shared by handleGenericFailure
	// and handleScannerCrash via incrementFailureCount, bounding total mixed-category attempts
	// to maxScanRetries. TTL'd so short-lived images don't leak entries; a failure gap wider than
	// failureRetryTTL resets the count, so this bounds a tight failure cadence, not every possible
	// one. Crossing this threshold alone never produces TooLarge -- see crashLoopRetries.
	failureRetries *expirable.LRU[string, int]
	// crashLoopRetries counts scanner crashes per sbomName (handleScannerCrash only, unaffected
	// by interleaved generic failures), on crashLoopRetryTTL rather than failureRetryTTL, so it
	// is the sole path to a TooLarge classification and survives the wider gaps a slow-cadence
	// crash loop needs.
	crashLoopRetries *expirable.LRU[string, int]
	// hostSidecarFailures counts consecutive POST-DISPATCH sidecar failures for the host
	// SBOM. It is deliberately a separate counter from crashLoopRetries and never feeds it:
	// crashLoopRetries is the one mechanism that can pin an SBOM into the TooLarge one-way
	// door, and it means "this image does not fit the scanner's memory limit". Sidecar
	// connectivity failures say nothing about the host document's size, so routing them
	// through crashLoopRetries would let a flapping sidecar permanently freeze the host SBOM
	// as TooLarge. This counter only drives a degraded-service warning.
	//
	// It is a plain int, not an LRU keyed by sbomName like the container counters: a node has
	// exactly one host SBOM, scanned by one goroutine (hostSbomLoop) strictly sequentially,
	// so there is neither a second key nor a second writer to account for.
	hostSidecarFailures int
	// busyRetries counts the bounded ErrScannerBusy retries per sbomName on the container
	// path. Busy is not a failure, so it gets its own budget rather than consuming
	// failureRetries -- which would let contention alone push an image to Incomplete.
	busyRetries *expirable.LRU[string, int]
	// busyPending reserves each image throughout backoff and worker-pool queuing.
	busyPending     map[string]chan struct{}
	busyMu          sync.Mutex
	pendingScans    map[string]pendingScan
	pendingOrder    []string
	pendingMu       sync.Mutex
	failureReporter sbommanager.SbomFailureReporter
	metrics         metricsmanager.MetricsManager
	// scannerSeenReady is set the first time the sidecar reports ready. Until
	// then a not-ready sidecar is an initial unavailability (it never came up,
	// or came up after NewSBOMScannerClient stopped waiting), and container
	// scans run in-process instead of queueing in pendingScans, which only
	// drains once the sidecar is ready. After it, a not-ready sidecar has
	// failed after scanning started, and scans queue for it as before.
	scannerSeenReady atomic.Bool
	// waitCancels holds the cancel func for each in-flight shared-data wait, keyed by container
	// ID, so a container-remove event cancels the wait immediately instead of leaking a goroutine
	// (retaining notif/mounts/imageStatus) until the timeout (#850).
	waitCancels   map[string]context.CancelFunc
	waitCancelsMu sync.Mutex
	// hostFSPrefix is the mount point of the node's root filesystem inside this
	// pod. It is always set equal to hostRoot (both resolved from HOST_ROOT,
	// falling back to /host) rather than read from pkg/hostsensormanager's own
	// accessor, whose fallback (/host_fs) is a different default for the same
	// env var. Used only by the host SBOM branch.
	hostFSPrefix string
	// hostLoopStarted guards the host SBOM lifecycle so the (possibly repeated)
	// host add-container notification starts exactly one rescan loop.
	hostLoopStarted atomic.Bool
	// hostScanFn is the host scan entry point. It is nil in production (meaning
	// processHostSbom) and exists purely as a test seam, so the rescan ticker can
	// be observed without running a real filesystem scan.
	hostScanFn func(hostID string)
	// hostSyftScanFn is the function processHostSbom calls to run the actual Syft
	// scan. It is nil in production (meaning syft.CreateSBOM) and exists purely as
	// a test seam, so the host scan timeout (hostScanTimeout) can be exercised
	// deterministically with a fake scan that blocks until its context is done,
	// instead of relying on real filesystem timing.
	hostSyftScanFn func(ctx context.Context, src source.Source, cfg *syft.CreateSBOMConfig) (*sbom.SBOM, error)
	// hostScanTimeoutOverride, when non-zero, replaces the hostScanTimeout
	// constant for the host scan's context.WithTimeout. It exists purely as a
	// test seam so the timeout path can be exercised on a bounded test clock
	// instead of waiting out the real 16-minute production value.
	hostScanTimeoutOverride time.Duration
	// busyRetryDelayFn replaces busyRetryDelay for the bounded ErrScannerBusy backoff. It
	// is nil in production and exists purely as a test seam, so the full 22-attempt
	// ceiling can be exercised without ~19 minutes of backoff, excluding admission waits.
	busyRetryDelayFn func(attempt int) time.Duration
}

var _ sbommanager.SbomManagerClient = (*SbomManager)(nil)

// CreateSbomManager builds a SbomManager wired with the given dependencies,
// including the host filesystem root (HOST_ROOT, defaulting to /host) used
// by the separate host SBOM scan branch.
func CreateSbomManager(ctx context.Context, cfg config.Config, socketPath string, storageClient storage.SbomClient, k8sObjectCache objectcache.K8sObjectCache, scannerClient sbomscanner.SBOMScannerClient, failureReporter sbommanager.SbomFailureReporter, metrics metricsmanager.MetricsManager) (*SbomManager, error) {
	if metrics == nil {
		metrics = &metricsmanager.MetricsNoop{}
	}
	// read HOST_ROOT from env
	hostRoot, exists := os.LookupEnv("HOST_ROOT")
	if !exists || hostRoot == "" {
		hostRoot = "/host"
	}
	// use securejoin to join the two, add proc and store in procDir
	procDir, err := securejoin.SecureJoin(hostRoot, "/proc")
	if err != nil {
		return nil, fmt.Errorf("failed to get proc dir: %w", err)
	}
	// connect to CRI socket
	conn, _ := grpc.Dial(
		socketPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
			d := net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(ctx, "unix", socketPath)
		}),
		grpc.WithStatsHandler(otelgrpc.NewClientHandler()),
	)
	var scannerMemLimit int64
	if memStr, ok := os.LookupEnv("SCANNER_MEMORY_LIMIT"); ok {
		scannerMemLimit, _ = strconv.ParseInt(memStr, 10, 64)
	}

	sm := &SbomManager{
		appFs:              afero.NewOsFs(),
		cfg:                cfg,
		ctx:                ctx,
		hostRoot:           hostRoot,
		imageServiceClient: runtime.NewImageServiceClient(conn),
		k8sObjectCache:     k8sObjectCache,
		pool:               workerpool.New(1),
		procDir:            procDir,
		processing:         mapset.NewSet[string](),
		storageClient:      storageClient,
		version:            packageVersion("github.com/anchore/syft"),
		scannerClient:      scannerClient,
		scannerMemLimit:    scannerMemLimit,
		failureRetries:     expirable.NewLRU[string, int](maxFailureRetryEntries, nil, failureRetryTTL),
		crashLoopRetries:   expirable.NewLRU[string, int](maxFailureRetryEntries, nil, crashLoopRetryTTL),
		busyRetries:        expirable.NewLRU[string, int](maxFailureRetryEntries, nil, failureRetryTTL),
		pendingScans:       make(map[string]pendingScan),
		failureReporter:    failureReporter,
		metrics:            metrics,
		waitCancels:        make(map[string]context.CancelFunc),
		// Reuse hostRoot (resolved above from HOST_ROOT, falling back to
		// /host) rather than calling hostsensormanager.HostFSPrefix()
		// separately: that accessor's own fallback is /host_fs, a different
		// default for the same HOST_ROOT env var. With no override set,
		// the two would silently disagree and the host scan would open a
		// path the DaemonSet never mounts.
		hostFSPrefix: hostRoot,
	}
	if scannerClient != nil {
		sm.startScannerReadinessWatcher()
	}
	return sm, nil
}

func (s *SbomManager) getImageStatus(imageID string) (*runtime.ImageStatusResponse, error) {
	return s.imageServiceClient.ImageStatus(context.Background(), &runtime.ImageStatusRequest{
		Image:   &runtime.ImageSpec{Image: imageID},
		Verbose: true,
	})
}

func (s *SbomManager) getMountedVolumes(pid string) ([]string, error) {
	f, err := s.appFs.Open(filepath.Join(s.procDir, pid, "mountinfo"))
	if err != nil {
		return nil, fmt.Errorf("failed to open /proc/%s/mountinfo: %w", pid, err)
	}
	defer func() {
		_ = f.Close()
	}()
	mounts, err := mountinfo.GetMountsFromReader(f, func(info *mountinfo.Info) (skip, stop bool) {
		if info.FSType == "overlay" {
			return false, true
		}
		return true, false
	})
	if err != nil {
		return nil, fmt.Errorf("failed to get mounts: %w", err)
	}
	if len(mounts) == 0 {
		// No overlay mount found — container is using a non-overlay snapshotter (e.g. ZFS, btrfs).
		// /proc/<pid>/root is a kernel-provided path that exposes the container's merged root
		// filesystem on the host regardless of the underlying snapshotter.
		return []string{filepath.Join(s.procDir, pid, "root")}, nil
	}
	var lowerdir, snapshotRoot string
	for option := range strings.SplitSeq(mounts[0].VFSOptions, ",") {
		key, value, _ := strings.Cut(option, "=")
		switch key {
		case "lowerdir":
			lowerdir = value
		case "upperdir", "workdir":
			// Containerd shortens lowerdirs relative to its snapshots directory
			// when mount options exceed a page. The upper/work directory stays
			// absolute at <root>/snapshots/<id>/{fs,work}, including on k3s/RKE2.
			if filepath.IsAbs(value) {
				root := filepath.Dir(filepath.Dir(value))
				if filepath.Base(root) == "snapshots" {
					snapshotRoot = root
				}
			}
		}
	}
	if lowerdir == "" {
		return nil, fmt.Errorf("failed to find lowerdir in %s", mounts[0].VFSOptions)
	}
	var volumes []string
	for volume := range strings.SplitSeq(lowerdir, ":") {
		if !filepath.IsAbs(volume) {
			if snapshotRoot == "" {
				return nil, fmt.Errorf("failed to resolve relative lowerdir %q: no absolute snapshot upperdir or workdir in %s", volume, mounts[0].VFSOptions)
			}
			volume = filepath.Join(snapshotRoot, volume)
		}
		volume = unmapIDMappedLowerdir(volume)
		volume, err = s.resolveLayerLink(filepath.Join(s.hostRoot, volume))
		if err != nil {
			return nil, err
		}
		volumes = append(volumes, volume)
	}
	return volumes, nil
}

// maxLayerLinkHops bounds how many symlinks resolveLayerLink follows.
const maxLayerLinkHops = 8

// resolveLayerLink resolves an overlay lowerdir that is a symlink, like the
// <root>/l/<link> -> ../<id>/diff links containers/storage (CRI-O, Podman)
// uses as lowerdirs, to the layer directory it points to. The layer is
// walked for whiteout and opaque markers, and that walk does not follow a
// symlinked root. Only the lowerdir itself is resolved, one link at a time:
// a relative target is taken relative to the link, and an absolute target is
// a host path, so it is put under hostRoot. Paths that are not symlinks, or
// a filesystem that cannot read links, are returned unchanged.
func (s *SbomManager) resolveLayerLink(volume string) (string, error) {
	lstater, ok := s.appFs.(afero.Lstater)
	if !ok {
		return volume, nil
	}
	reader, ok := s.appFs.(afero.LinkReader)
	if !ok {
		return volume, nil
	}
	for range maxLayerLinkHops {
		info, _, err := lstater.LstatIfPossible(volume)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			// A missing path is reported by the scanner with its own context.
			return volume, nil
		}
		target, err := reader.ReadlinkIfPossible(volume)
		if err != nil {
			return "", fmt.Errorf("failed to read layer link %s: %w", volume, err)
		}
		if filepath.IsAbs(target) {
			volume = filepath.Join(s.hostRoot, target)
		} else {
			volume = filepath.Join(filepath.Dir(volume), target)
		}
		if !isWithin(s.hostRoot, volume) {
			return "", fmt.Errorf("layer link %s points outside the host root", volume)
		}
	}
	return "", fmt.Errorf("too many links resolving layer %s", volume)
}

// isWithin reports whether path is root or below it.
func isWithin(root, path string) bool {
	if root == "" {
		root = "/"
	}
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// unmapIDMappedLowerdir returns the real layer path for a lowerdir that
// containers/storage (CRI-O, Podman) rewrote to go through an idmapped mount.
// For user-namespaced pods (hostUsers: false) it bind-mounts the overlay root
// at <root>/<id>/mapped/<n> and uses <root>/<id>/mapped/<n>/l/<link> as the
// lowerdir, then detaches that mount once the overlay is mounted, so the path
// is empty on the host. The same layer is still reachable as <root>/l/<link>.
// Other paths are returned unchanged.
func unmapIDMappedLowerdir(volume string) string {
	link := filepath.Base(volume)
	linkDir := filepath.Dir(volume)
	if filepath.Base(linkDir) != "l" {
		return volume
	}
	n := filepath.Dir(linkDir)
	if _, err := strconv.ParseUint(filepath.Base(n), 10, 32); err != nil {
		return volume
	}
	mapped := filepath.Dir(n)
	if filepath.Base(mapped) != "mapped" {
		return volume
	}
	root := filepath.Dir(filepath.Dir(mapped))
	if root == "/" || root == "." {
		return volume
	}
	return filepath.Join(root, "l", link)
}

// ContainerCallback handles add/remove container-collection events. Host
// pseudo-container events are routed to the separate host SBOM scan branch
// (startHostSbomLifecycle); everything else follows the image/mount-driven
// container SBOM path.
func (s *SbomManager) ContainerCallback(notif containercollection.PubSubEvent) {
	switch notif.Type {
	case containercollection.EventTypeAddContainer:
		// handled below
	case containercollection.EventTypeRemoveContainer:
		// Cancel any in-flight shared-data wait: the data is deleted on remove, so the wait can
		// no longer succeed and would otherwise park a goroutine until the timeout (#850).
		s.cancelWait(notif.Container.Runtime.ContainerID)
		return
	default:
		return
	}
	if utils.IsHostContainer(notif.Container) {
		// The host is not an image: it has no CRI image status, no overlay
		// mounts and no image name, so everything below this point is
		// inapplicable. It gets its own scan branch (host_sbom.go) instead.
		s.startHostSbomLifecycle(notif)
		return
	}
	if notif.Container.Runtime.ContainerImageName == "" {
		logger.L().Ctx(s.ctx).Debug("SbomManager - skipping container with empty image name",
			helpers.String("namespace", notif.Container.K8s.Namespace),
			helpers.String("pod", notif.Container.K8s.PodName),
			helpers.String("container", notif.Container.K8s.ContainerName),
			helpers.String("container ID", notif.Container.Runtime.ContainerID))
		return
	}
	// check if the container should be ignored
	if s.cfg.IgnoreContainer(notif.Container.K8s.Namespace, notif.Container.K8s.PodName, notif.Container.K8s.PodLabels) {
		return
	}
	// get container mounts
	pid := strconv.Itoa(int(notif.Container.ContainerPid()))
	mounts, err := s.getMountedVolumes(pid)
	if err != nil {
		logger.L().Ctx(s.ctx).Error("SbomManager - failed to get mounted volumes",
			helpers.Error(err),
			helpers.String("namespace", notif.Container.K8s.Namespace),
			helpers.String("pod", notif.Container.K8s.PodName),
			helpers.String("container", notif.Container.K8s.ContainerName))
		return
	}
	// get image layers
	imageStatus, err := s.getImageStatus(notif.Container.Runtime.ContainerImageName) // use original name to ask the CRI
	if err != nil {
		logger.L().Ctx(s.ctx).Error("SbomManager - failed to get image layers",
			helpers.Error(err),
			helpers.String("namespace", notif.Container.K8s.Namespace),
			helpers.String("pod", notif.Container.K8s.PodName),
			helpers.String("container", notif.Container.K8s.ContainerName))
		return
	}
	s.awaitAndSubmit(notif, mounts, imageStatus)
}

// awaitAndSubmit waits off the single-worker pool for the container's shared data and, once it
// is available, submits the actual SBOM work to the pool. It returns immediately; the wait runs
// in a background goroutine bounded by maxWaitForSharedContainerData and cancelled early on
// container-remove. Keeping the wait off the pool is what stops a short-lived container from
// head-of-line-blocking SBOM generation for the whole node (#850).
func (s *SbomManager) awaitAndSubmit(notif containercollection.PubSubEvent, mounts []string, imageStatus *runtime.ImageStatusResponse) {
	containerID := notif.Container.Runtime.ContainerID
	ctx, cancel := context.WithTimeout(s.ctx, maxWaitForSharedContainerData)
	s.registerWaitCancel(containerID, cancel)
	go func() {
		defer cancel()
		defer s.unregisterWaitCancel(containerID)
		sharedData, err := s.waitForSharedContainerData(ctx, containerID)
		if err != nil {
			// Deadline/cancellation is the expected outcome for a container that exits before its
			// shared data lands (#848 noise); only genuinely unexpected failures warrant Error.
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				logger.L().Debug("SbomManager - gave up waiting for shared container data",
					helpers.Error(err),
					helpers.String("namespace", notif.Container.K8s.Namespace),
					helpers.String("pod", notif.Container.K8s.PodName),
					helpers.String("container", notif.Container.K8s.ContainerName),
					helpers.String("container ID", containerID))
				return
			}
			logger.L().Ctx(s.ctx).Error("SbomManager - container not found in shared data",
				helpers.Error(err),
				helpers.String("namespace", notif.Container.K8s.Namespace),
				helpers.String("pod", notif.Container.K8s.PodName),
				helpers.String("container", notif.Container.K8s.ContainerName),
				helpers.String("container ID", containerID))
			return
		}
		// Don't enqueue new work once the manager is shutting down.
		if s.ctx.Err() != nil {
			return
		}
		s.pool.Submit(func() {
			s.processContainerWithMetadata(notif, mounts, imageStatus, sharedData.ImageTag, sharedData.ImageID)
		}, utils.FuncName(s.processContainerWithMetadata))
	}()
}

func (s *SbomManager) registerWaitCancel(containerID string, cancel context.CancelFunc) {
	s.waitCancelsMu.Lock()
	s.waitCancels[containerID] = cancel
	s.waitCancelsMu.Unlock()
}

func (s *SbomManager) unregisterWaitCancel(containerID string) {
	s.waitCancelsMu.Lock()
	delete(s.waitCancels, containerID)
	s.waitCancelsMu.Unlock()
}

// cancelWait cancels and drops the in-flight shared-data wait for containerID, if any.
func (s *SbomManager) cancelWait(containerID string) {
	s.waitCancelsMu.Lock()
	if cancel, ok := s.waitCancels[containerID]; ok {
		cancel()
		delete(s.waitCancels, containerID)
	}
	s.waitCancelsMu.Unlock()
}

func (s *SbomManager) processContainerWithMetadata(notif containercollection.PubSubEvent, mounts []string, imageStatus *runtime.ImageStatusResponse, imageTag, imageID string) {
	// prepare SBOM name
	sbomName, err := names.ImageInfoToSlug(imageTag, imageID)
	if err != nil {
		logger.L().Ctx(s.ctx).Error("SbomManager - failed to generate SBOM name",
			helpers.Error(err),
			helpers.String("namespace", notif.Container.K8s.Namespace),
			helpers.String("pod", notif.Container.K8s.PodName),
			helpers.String("container", notif.Container.K8s.ContainerName),
			helpers.String("imageName", imageTag),
			helpers.String("imageDigest", imageID))
		return
	}
	s.busyMu.Lock()
	_, busyPending := s.busyPending[sbomName]
	s.busyMu.Unlock()
	if busyPending {
		return
	}
	// try to create a SBOM with initializing status to reserve our slot
	normalizedID := normalizeImageID(imageTag, imageID)
	wipSbom := &v1beta1.SBOMSyft{
		Name: sbomName,
		Annotations: map[string]string{
			helpersv1.ImageIDMetadataKey:     normalizedID,
			helpersv1.ImageTagMetadataKey:    imageTag,
			helpersv1.StatusMetadataKey:      helpersv1.Initializing,
			NodeNameMetadataKey:              s.cfg.NodeName,
			helpersv1.ToolVersionMetadataKey: s.version,
		},
		Labels: labelsFromImageID(normalizedID),
	}
	wipSbom, err = s.storageClient.CreateSBOM(wipSbom)
	// wipSbomHadContent is true only when we're about to reprocess an SBOM that previously
	// completed successfully (the Learning case below). It exists solely to keep a
	// content-bearing SBOM from ever being marked TooLarge on the reprocess path: unlike
	// Incomplete, TooLarge is a one-way door in the storage layer -- GuaranteedUpdate
	// silently drops every future write once status=too-large is set, so persisting it here
	// (with the real Spec still attached, since PatchSBOMAnnotations never clears it) would
	// leave the SBOM permanently frozen with its old content, unfixable by any later version.
	// Incomplete has no such short-circuit and stays safely retryable, so it's used instead.
	var wipSbomHadContent bool
	switch {
	case k8serrors.IsAlreadyExists(err):
		// get the existing SBOM metadata and check if it is ready or being processed by another node
		// wipSbom is empty because of the error so we can reuse the pointer
		wipSbom, err = s.storageClient.GetSBOMMeta(sbomName)
		if err != nil {
			logger.L().Ctx(s.ctx).Error("SbomManager - failed to get existing SBOM metadata",
				helpers.Error(err),
				helpers.String("namespace", notif.Container.K8s.Namespace),
				helpers.String("pod", notif.Container.K8s.PodName),
				helpers.String("container", notif.Container.K8s.ContainerName),
				helpers.String("sbomName", sbomName))
			return
		}
		switch {
		case wipSbom.Annotations[helpersv1.StatusMetadataKey] == helpersv1.TooLarge:
			if recordedLimit := wipSbom.Annotations[ScannerMemoryLimitAnnotation]; recordedLimit != "" {
				if recordedLimit != fmt.Sprintf("%d", s.scannerMemLimit) && s.scannerMemLimit > 0 {
					logger.L().Debug("SbomManager - scanner memory limit changed, retrying previously failed SBOM",
						helpers.String("sbomName", sbomName),
						helpers.String("recordedLimit", recordedLimit),
						helpers.Int("currentLimit", int(s.scannerMemLimit)))
					break
				}
			}
			logger.L().Debug("SbomManager - image is too large for SBOM processing, skipping",
				helpers.String("namespace", notif.Container.K8s.Namespace),
				helpers.String("pod", notif.Container.K8s.PodName),
				helpers.String("container", notif.Container.K8s.ContainerName),
				helpers.String("sbomName", sbomName),
				helpers.String("nodeName", wipSbom.Annotations[NodeNameMetadataKey]))
			return
		case wipSbom.Annotations[helpersv1.StatusMetadataKey] == helpersv1.Learning:
			if !s.shouldRetryAtCurrentVersion(wipSbom, sbomName, notif,
				"SBOM is already created, skipping",
				"SBOM was created with an different version of tool, recreating it") {
				return
			}
			wipSbomHadContent = true
			// continue to create SBOM
		case wipSbom.Annotations[helpersv1.StatusMetadataKey] == helpersv1.Incomplete:
			if !s.shouldRetryAtCurrentVersion(wipSbom, sbomName, notif,
				"SBOM generation previously failed with this tool version, skipping",
				"SBOM generation previously failed with a different tool version, retrying") {
				return
			}
			// continue to create SBOM
		case wipSbom.Annotations[NodeNameMetadataKey] != s.cfg.NodeName:
			logger.L().Debug("SbomManager - SBOM is already being processed by another node, skipping",
				helpers.String("namespace", notif.Container.K8s.Namespace),
				helpers.String("pod", notif.Container.K8s.PodName),
				helpers.String("container", notif.Container.K8s.ContainerName),
				helpers.String("sbomName", sbomName),
				helpers.String("nodeName", wipSbom.Annotations[NodeNameMetadataKey]))
			return
		case s.processing.Contains(sbomName):
			logger.L().Debug("SbomManager - SBOM is already being processed by this node, skipping",
				helpers.String("namespace", notif.Container.K8s.Namespace),
				helpers.String("pod", notif.Container.K8s.PodName),
				helpers.String("container", notif.Container.K8s.ContainerName),
				helpers.String("sbomName", sbomName))
			return
		default:
			logger.L().Debug("SbomManager - SBOM processing was interrupted, retrying",
				helpers.String("namespace", notif.Container.K8s.Namespace),
				helpers.String("pod", notif.Container.K8s.PodName),
				helpers.String("container", notif.Container.K8s.ContainerName),
				helpers.String("sbomName", sbomName))
			// continue to create SBOM
		}
	case err != nil:
		logger.L().Ctx(s.ctx).Error("SbomManager - failed to create empty SBOM before processing",
			helpers.Error(err),
			helpers.String("namespace", notif.Container.K8s.Namespace),
			helpers.String("pod", notif.Container.K8s.PodName),
			helpers.String("container", notif.Container.K8s.ContainerName),
			helpers.String("sbomName", sbomName))
		return
	default:
		logger.L().Debug("SbomManager - created empty SBOM, start processing",
			helpers.String("namespace", notif.Container.K8s.Namespace),
			helpers.String("pod", notif.Container.K8s.PodName),
			helpers.String("container", notif.Container.K8s.ContainerName),
			helpers.String("sbomName", sbomName))
		// continue to create SBOM
	}
	// track SBOM as processing in internal state to prevent concurrent processing
	s.processing.Add(sbomName)
	defer s.processing.Remove(sbomName)
	var syftDoc v1beta1.SyftDocument
	scanStart := time.Now()

	if s.scannerReady() {
		s.metrics.SetSBOMScannerReady(true)
		// sidecar path: delegate SBOM creation to the scanner sidecar
		imageStatusBytes, marshalErr := json.Marshal(imageStatus)
		if marshalErr != nil {
			logger.L().Ctx(s.ctx).Error("SbomManager - failed to marshal image status",
				helpers.Error(marshalErr),
				helpers.String("sbomName", sbomName))
			return
		}
		scanTimeout := 16 * time.Minute // slightly longer than server-side timeout as a transport-level safety net
		scanCtx, scanCancel := context.WithTimeout(s.ctx, scanTimeout)
		defer scanCancel()
		result, scanErr := s.scannerClient.CreateSBOM(scanCtx, sbomscanner.ScanRequest{
			ImageID:             normalizedID,
			ImageTag:            imageTag,
			LayerPaths:          mounts,
			ImageStatus:         imageStatusBytes,
			MaxImageSize:        s.cfg.MaxImageSize,
			MaxSBOMSize:         int32(s.cfg.MaxSBOMSize),
			EnableEmbeddedSBOMs: s.cfg.EnableEmbeddedSboms,
			Timeout:             15 * time.Minute,
		})
		if scanErr != nil {
			scanDuration := time.Since(scanStart)
			if errors.Is(scanErr, sbomscanner.ErrScannerBusy) {
				// The sidecar declined to ADMIT this scan: nothing was
				// dispatched, so this is not a scan failure and must not touch
				// reportFailure, failureRetries or crashLoopRetries. It is also
				// not queued in pendingScans, whose drain condition
				// (scannerClient.Ready() == true) a merely-busy sidecar already
				// satisfies -- parking it there would re-submit it immediately
				// and busy-loop. It is retried under the shared bounded backoff
				// instead, and only becomes a real failure once that ceiling is
				// reached.
				if s.scheduleBusyRetry(sbomName, func() {
					s.processContainerWithMetadata(notif, mounts, imageStatus, imageTag, imageID)
				}) {
					s.metrics.ReportSBOMScan("busy", metricsmanager.ScanPathSidecar)
					return
				}
				logger.L().Ctx(s.ctx).Error("SbomManager - scanner sidecar stayed busy through the retry ceiling",
					helpers.Error(scanErr),
					helpers.String("sbomName", sbomName))
				s.metrics.ReportSBOMScan("error", metricsmanager.ScanPathSidecar)
				s.metrics.ObserveSBOMScanDuration("error", metricsmanager.ScanPathSidecar, scanDuration)
				s.handleGenericFailure(sbomName)
				s.reportFailure(notif, imageTag, imageID, scanfailure.ReasonSBOMGenerationFailed, scanErr)
				return
			}
			if errors.Is(scanErr, sbomscanner.ErrScannerCrashed) {
				s.metrics.ReportSBOMScan("oom_killed", metricsmanager.ScanPathSidecar)
				s.metrics.ObserveSBOMScanDuration("oom_killed", metricsmanager.ScanPathSidecar, scanDuration)
				s.metrics.ReportSBOMScannerRestart()
				s.metrics.SetSBOMScannerReady(false)
				s.handleScannerCrash(sbomName, notif, scanErr, imageTag, imageID, wipSbomHadContent)
				return
			}
			if errors.Is(scanErr, sbomscanner.ErrImageTooLarge) {
				s.metrics.ReportSBOMScan("error", metricsmanager.ScanPathSidecar)
				s.metrics.ObserveSBOMScanDuration("error", metricsmanager.ScanPathSidecar, scanDuration)
				logger.L().Ctx(s.ctx).Error("SbomManager - sidecar image too large",
					helpers.Error(scanErr),
					helpers.String("namespace", notif.Container.K8s.Namespace),
					helpers.String("pod", notif.Container.K8s.PodName),
					helpers.String("container", notif.Container.K8s.ContainerName),
					helpers.String("sbomName", sbomName))
				if wipSbomHadContent {
					s.handleGenericFailure(sbomName)
				} else {
					s.markSBOMStatus(sbomName, helpersv1.TooLarge, nil)
				}
				s.reportFailure(notif, imageTag, imageID, scanfailure.ReasonImageTooLarge, scanErr)
				return
			}
			s.metrics.ReportSBOMScan("error", metricsmanager.ScanPathSidecar)
			s.metrics.ObserveSBOMScanDuration("error", metricsmanager.ScanPathSidecar, scanDuration)
			logger.L().Ctx(s.ctx).Error("SbomManager - sidecar scan failed",
				helpers.Error(scanErr),
				helpers.String("namespace", notif.Container.K8s.Namespace),
				helpers.String("pod", notif.Container.K8s.PodName),
				helpers.String("container", notif.Container.K8s.ContainerName),
				helpers.String("sbomName", sbomName))
			s.handleGenericFailure(sbomName)
			s.reportFailure(notif, imageTag, imageID, scanfailure.ReasonSBOMGenerationFailed, scanErr)
			return
		}
		s.metrics.ReportSBOMScan("success", metricsmanager.ScanPathSidecar)
		s.metrics.ObserveSBOMScanDuration("success", metricsmanager.ScanPathSidecar, time.Since(scanStart))
		syftDoc = result.SyftDocument
	} else if s.scannerClient != nil && s.scannerSeenReady.Load() {
		s.metrics.SetSBOMScannerReady(false)
		// sidecar was ready before and is not now — queue for retry when it becomes ready
		logger.L().Debug("SbomManager - scanner sidecar not ready, queuing scan for retry",
			helpers.String("sbomName", sbomName))
		s.pendingMu.Lock()
		key := sbomName + "|" + normalizedID
		if _, ok := s.pendingScans[key]; !ok {
			if len(s.pendingOrder) >= maxPendingScans {
				// evict oldest
				oldestKey := s.pendingOrder[0]
				s.pendingOrder = s.pendingOrder[1:]
				delete(s.pendingScans, oldestKey)
			}
			s.pendingOrder = append(s.pendingOrder, key)
		}
		s.pendingScans[key] = pendingScan{
			notif:       notif,
			mounts:      mounts,
			imageStatus: imageStatus,
			imageTag:    imageTag,
			imageID:     imageID,
		}
		s.pendingMu.Unlock()
		return
	} else {
		// in-process: no sidecar configured, or one that has not been ready yet
		if s.scannerClient != nil {
			s.metrics.SetSBOMScannerReady(false)
			logger.L().Debug("SbomManager - scanner sidecar not ready yet, scanning in-process",
				helpers.String("sbomName", sbomName))
		}
		src, srcErr := syftutil.NewSource(imageTag, imageID, normalizedID, imageStatus, mounts, s.cfg.MaxImageSize)
		if srcErr != nil {
			logger.L().Ctx(s.ctx).Error("SbomManager - failed to create image source",
				helpers.Error(srcErr),
				helpers.String("namespace", notif.Container.K8s.Namespace),
				helpers.String("pod", notif.Container.K8s.PodName),
				helpers.String("container", notif.Container.K8s.ContainerName),
				helpers.String("sbomName", sbomName))
			if errors.Is(srcErr, syftutil.ErrImageTooLarge) {
				if wipSbomHadContent {
					// don't let a content-bearing SBOM reach the TooLarge one-way door; treat
					// it as a generic (retryable, eventually Incomplete) failure instead.
					s.handleGenericFailure(sbomName)
				} else {
					s.markSBOMStatus(sbomName, helpersv1.TooLarge, nil)
				}
				s.reportFailure(notif, imageTag, imageID, scanfailure.ReasonImageTooLarge, srcErr)
			} else {
				s.handleGenericFailure(sbomName)
				s.reportFailure(notif, imageTag, imageID, scanfailure.ReasonSBOMGenerationFailed, srcErr)
			}
			return
		}
		sbomCfg := syft.DefaultCreateSBOMConfig()
		sbomCfg.ToolName = "syft"
		sbomCfg.ToolVersion = s.version
		sbomCfg = sbomCfg.WithCatalogerSelection(
			cataloging.NewSelectionRequest().WithRemovals(
				"file-digest-cataloger",
				"file-metadata-cataloger",
				"file-executable-cataloger",
			),
		)
		if s.cfg.EnableEmbeddedSboms {
			sbomCfg.WithCatalogers(pkgcataloging.NewCatalogerReference(sbomcataloger.NewCataloger(), []string{pkgcataloging.ImageTag}))
		}
		syftSBOM, syftErr := syft.CreateSBOM(context.Background(), src, sbomCfg)
		if syftErr != nil {
			logger.L().Ctx(s.ctx).Error("SbomManager - failed to generate SBOM",
				helpers.Error(syftErr),
				helpers.String("namespace", notif.Container.K8s.Namespace),
				helpers.String("pod", notif.Container.K8s.PodName),
				helpers.String("container", notif.Container.K8s.ContainerName),
				helpers.String("sbomName", sbomName))
			s.handleGenericFailure(sbomName)
			s.reportFailure(notif, imageTag, imageID, scanfailure.ReasonSBOMGenerationFailed, syftErr)
			return
		}
		v1beta1.StripSBOM(syftSBOM)
		syftDoc = syftutil.ToSyftDocument(syftSBOM)
	}

	// prepare the SBOM
	s.failureRetries.Remove(sbomName)
	s.crashLoopRetries.Remove(sbomName)
	s.busyRetries.Remove(sbomName)
	delete(wipSbom.Annotations, NodeNameMetadataKey)
	wipSbom.Spec.Metadata.Report.CreatedAt = wipSbom.CreationTimestamp
	wipSbom.Spec.Metadata.Tool.Name = "syft"
	wipSbom.Spec.Metadata.Tool.Version = s.version
	wipSbom.Spec.Syft = syftDoc
	// check the size of the SBOM
	sz := size.Of(wipSbom)
	wipSbom.Annotations[helpersv1.ResourceSizeMetadataKey] = fmt.Sprintf("%d", sz)
	if sz > s.cfg.MaxSBOMSize {
		logger.L().Debug("SbomManager - SBOM exceeds size limit",
			helpers.String("namespace", notif.Container.K8s.Namespace),
			helpers.String("pod", notif.Container.K8s.PodName),
			helpers.String("container", notif.Container.K8s.ContainerName),
			helpers.String("sbomName", sbomName),
			helpers.Int("maxImageSize", s.cfg.MaxSBOMSize),
			helpers.Int("size", sz))
		wipSbom.Annotations[helpersv1.StatusMetadataKey] = helpersv1.TooLarge
		// clear the spec
		wipSbom.Spec = v1beta1.SBOMSyftSpec{}
		s.reportFailure(notif, imageTag, imageID, scanfailure.ReasonSBOMTooLarge, nil)
	} else {
		wipSbom.Annotations[helpersv1.StatusMetadataKey] = helpersv1.Learning
	}
	// save the SBOM
	_, err = s.storageClient.ReplaceSBOM(wipSbom)
	if err != nil {
		logger.L().Ctx(s.ctx).Error("SbomManager - failed to save SBOM",
			helpers.Error(err),
			helpers.String("namespace", notif.Container.K8s.Namespace),
			helpers.String("pod", notif.Container.K8s.PodName),
			helpers.String("container", notif.Container.K8s.ContainerName),
			helpers.String("sbomName", sbomName))
		s.reportFailure(notif, imageTag, imageID, scanfailure.ReasonSBOMStorageFailed, err)
		return
	}
	logger.L().Debug("SbomManager - saved SBOM after successful processing",
		helpers.String("namespace", notif.Container.K8s.Namespace),
		helpers.String("pod", notif.Container.K8s.PodName),
		helpers.String("container", notif.Container.K8s.ContainerName),
		helpers.String("sbomName", sbomName))
}

func (s *SbomManager) waitForSharedContainerData(ctx context.Context, containerID string) (*objectcache.WatchedContainerData, error) {
	return backoff.Retry(ctx, func() (*objectcache.WatchedContainerData, error) {
		if sharedData := s.k8sObjectCache.GetSharedContainerData(containerID); sharedData != nil {
			return sharedData, nil
		}
		return nil, fmt.Errorf("container %s not found in shared data", containerID)
	}, backoff.WithBackOff(backoff.NewExponentialBackOff()))
}

// handleScannerCrash responds to repeated sidecar OOM crashes while scanning the same image.
// hadContent must be true when the SBOM being reprocessed previously completed successfully
// (see the wipSbomHadContent doc comment in processContainerWithMetadata) -- in that case the
// terminal status is Incomplete rather than TooLarge, since TooLarge is a one-way door in the
// storage layer that would permanently freeze the SBOM's existing content.
//
// TooLarge is only reachable via crashLoopRetries, the dedicated crash-only backstop -- a pin
// triggered by the shared failureRetries budget alone (which may include generic failures) always
// falls back to Incomplete, since a threshold crossing that includes even one non-crash failure
// isn't evidence the image doesn't fit in the scanner's memory limit.
func (s *SbomManager) handleScannerCrash(sbomName string, notif containercollection.PubSubEvent, scanErr error, imageTag, imageID string, hadContent bool) {
	// See handleGenericFailure: a crash is a genuine failure unrelated to
	// admission contention, so any busy-retry count from an earlier cycle
	// must not carry forward.
	if s.busyRetries != nil {
		s.busyRetries.Remove(sbomName)
	}
	retryCount := s.incrementFailureCount(sbomName)
	crashLoopCount := s.incrementCrashLoopCount(sbomName)

	logger.L().Error("SbomManager - SBOM scanner sidecar crashed during scan",
		helpers.Error(scanErr),
		helpers.String("namespace", notif.Container.K8s.Namespace),
		helpers.String("pod", notif.Container.K8s.PodName),
		helpers.String("container", notif.Container.K8s.ContainerName),
		helpers.String("sbomName", sbomName),
		helpers.Int("retryCount", retryCount),
		helpers.Int("crashLoopCount", crashLoopCount),
		helpers.Int("maxRetries", maxScanRetries))

	crashLoopTriggered := crashLoopCount >= maxScanRetries
	if retryCount < maxScanRetries && !crashLoopTriggered {
		return
	}

	if !hadContent && crashLoopTriggered {
		s.markSBOMStatus(sbomName, helpersv1.TooLarge, map[string]any{
			ScannerMemoryLimitAnnotation: fmt.Sprintf("%d", s.scannerMemLimit),
		})
	} else {
		s.markSBOMStatus(sbomName, helpersv1.Incomplete, nil)
	}
	// Report OOM regardless of persist success — the user should know the scan failed
	s.reportFailure(notif, imageTag, imageID, scanfailure.ReasonScannerOOMKilled, scanErr)
}

// scheduleBusyRetry arms one bounded backoff step for a container scan the sidecar declined
// to admit, reporting false once the attempt ceiling is reached (at which point the caller
// treats the busy condition as a real failure).
//
// The wait happens on its own goroutine, NOT as a sleep inside the pool's single worker:
// workerpool.New(1) means one sleeping worker would head-of-line-block every other
// container's SBOM generation on the node for the whole backoff, defeating the point of the
// pool being asynchronous. The timer is selected against s.ctx, so a shutdown drops the
// pending retry immediately instead of firing into a torn-down manager.
func (s *SbomManager) scheduleBusyRetry(sbomName string, retry func()) bool {
	s.busyMu.Lock()
	defer s.busyMu.Unlock()
	if s.ctx.Err() != nil {
		return true
	}
	if _, pending := s.busyPending[sbomName]; pending {
		return true
	}
	attempt, _ := s.busyRetries.Get(sbomName)
	attempt++
	if attempt > busyRetryMaxAttempts {
		s.busyRetries.Remove(sbomName)
		return false
	}
	s.busyRetries.Add(sbomName, attempt)
	if s.busyPending == nil {
		s.busyPending = make(map[string]chan struct{})
	}
	started := make(chan struct{})
	s.busyPending[sbomName] = started
	release := func() {
		s.busyMu.Lock()
		defer s.busyMu.Unlock()
		// A running retry may already have scheduled its next backoff.
		if s.busyPending[sbomName] == started {
			delete(s.busyPending, sbomName)
		}
	}
	delay := s.retryDelay(attempt)

	logger.L().Debug("SbomManager - scanner sidecar busy, scheduling scan retry",
		helpers.String("sbomName", sbomName),
		helpers.Int("attempt", attempt),
		helpers.Int("maxAttempts", busyRetryMaxAttempts),
		helpers.String("delay", delay.String()))

	go func() {
		defer release()
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-s.ctx.Done():
			return
		case <-timer.C:
			if s.ctx.Err() != nil {
				return
			}
			s.pool.Submit(func() {
				release()
				close(started)
				if s.ctx.Err() == nil {
					retry()
				}
			}, utils.FuncName(s.processContainerWithMetadata))
			// Keep the reservation while queued, but release it promptly on shutdown.
			select {
			case <-started:
			case <-s.ctx.Done():
			}
		}
	}()
	return true
}

// scannerReady reports whether the sidecar is configured and ready now, and
// records the first time it is (see scannerSeenReady).
func (s *SbomManager) scannerReady() bool {
	if s.scannerClient == nil || !s.scannerClient.Ready() {
		return false
	}
	s.scannerSeenReady.Store(true)
	return true
}

func (s *SbomManager) startScannerReadinessWatcher() {
	go func() {
		ticker := time.NewTicker(scannerReadinessCheckInterval)
		defer ticker.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				s.pendingMu.Lock()
				hasWork := len(s.pendingOrder) > 0
				s.pendingMu.Unlock()
				if !hasWork || !s.scannerClient.Ready() {
					continue
				}
				s.drainPendingScans()
			}
		}
	}()
}

func (s *SbomManager) drainPendingScans() {
	s.pendingMu.Lock()
	pendingOrder := s.pendingOrder
	pendingScans := s.pendingScans
	s.pendingOrder = nil
	s.pendingScans = make(map[string]pendingScan)
	s.pendingMu.Unlock()

	if len(pendingOrder) == 0 {
		return
	}

	logger.L().Debug("SbomManager - scanner sidecar ready, resubmitting queued scans",
		helpers.Int("count", len(pendingOrder)))

	for _, key := range pendingOrder {
		scan := pendingScans[key]
		s.pool.Submit(func() {
			s.processContainerWithMetadata(scan.notif, scan.mounts, scan.imageStatus, scan.imageTag, scan.imageID)
		}, utils.FuncName(s.processContainerWithMetadata))
	}
}

// markSBOMStatus persists the SBOM's terminal status (e.g. TooLarge, Incomplete) so a later
// container start for the same image is handled by the matching case in
// processContainerWithMetadata instead of retrying and failing indefinitely. It also records
// the currently-running tool version alongside the status, since that's what determined the
// outcome -- the Learning/Incomplete cases' version check relies on this being accurate.
func (s *SbomManager) markSBOMStatus(sbomName, status string, extraAnnotations map[string]any) {
	annotations := map[string]any{
		NodeNameMetadataKey:              nil, // no longer owned by this node
		helpersv1.StatusMetadataKey:      status,
		helpersv1.ToolVersionMetadataKey: s.version,
	}
	maps.Copy(annotations, extraAnnotations)
	if _, err := s.storageClient.PatchSBOMAnnotations(sbomName, annotations); err != nil {
		logger.L().Ctx(s.ctx).Error("SbomManager - failed to persist SBOM status",
			helpers.Error(err),
			helpers.String("sbomName", sbomName),
			helpers.String("status", status))
	}
}

// shouldRetryAtCurrentVersion checks a status-gated SBOM's recorded tool version against the
// running version. If they match, it logs skipMsg and returns false (the caller should skip
// reprocessing). Otherwise it logs retryMsg, updates the tool-version annotation, and returns
// true (the caller should continue to reprocess).
func (s *SbomManager) shouldRetryAtCurrentVersion(wipSbom *v1beta1.SBOMSyft, sbomName string, notif containercollection.PubSubEvent, skipMsg, retryMsg string) bool {
	if wipSbom.Annotations[helpersv1.ToolVersionMetadataKey] == s.version {
		logger.L().Debug(skipMsg,
			helpers.String("namespace", notif.Container.K8s.Namespace),
			helpers.String("pod", notif.Container.K8s.PodName),
			helpers.String("container", notif.Container.K8s.ContainerName),
			helpers.String("sbomName", sbomName))
		return false
	}
	logger.L().Debug(retryMsg,
		helpers.String("namespace", notif.Container.K8s.Namespace),
		helpers.String("pod", notif.Container.K8s.PodName),
		helpers.String("container", notif.Container.K8s.ContainerName),
		helpers.String("sbomName", sbomName),
		helpers.String("got version", wipSbom.Annotations[helpersv1.ToolVersionMetadataKey]),
		helpers.String("expected version", s.version))
	wipSbom.Annotations[helpersv1.ToolVersionMetadataKey] = s.version
	return true
}

// incrementFailureCount increments the shared per-sbomName failure budget (used by both
// handleGenericFailure and handleScannerCrash) and returns the new count. The entry is removed
// once count reaches maxScanRetries so the pin only fires once per threshold crossing -- a fresh
// budget afterward comes from a successful scan (which resets it explicitly on the success path)
// or the TTL simply expiring; a tool-version bump alone does not touch this LRU.
func (s *SbomManager) incrementFailureCount(sbomName string) int {
	count, _ := s.failureRetries.Get(sbomName)
	count++
	if count >= maxScanRetries {
		s.failureRetries.Remove(sbomName)
	} else {
		s.failureRetries.Add(sbomName, count)
	}
	return count
}

// incrementCrashLoopCount increments the long-TTL, crash-only backstop counter for sbomName and
// returns the new count. Every scanner crash increments this alongside incrementFailureCount, but
// unlike that shared budget, this one never mixes in generic failures and never expires within
// the timescale of a typical restart gap, so a crash loop with sparse cadence still accumulates
// to a pin instead of resetting indefinitely.
func (s *SbomManager) incrementCrashLoopCount(sbomName string) int {
	count, _ := s.crashLoopRetries.Get(sbomName)
	count++
	if count >= maxScanRetries {
		s.crashLoopRetries.Remove(sbomName)
	} else {
		s.crashLoopRetries.Add(sbomName, count)
	}
	return count
}

// handleGenericFailure responds to a non-deterministic SBOM-generation failure (source
// construction, syft cataloging, or sidecar scan error). markSBOMStatus only ever patches
// annotations, never Spec, so it's always safe to call regardless of whether the SBOM
// previously had real content -- but the image is only pinned Incomplete after
// maxScanRetries consecutive failures, so a single transient error doesn't lose coverage.
// The retry budget is shared with handleScannerCrash via incrementFailureCount, so failures
// alternating between generic and scanner-crash categories count against the same budget.
func (s *SbomManager) handleGenericFailure(sbomName string) {
	// A genuine (non-busy) failure means the sidecar was reached and actually
	// attempted the scan, which is unrelated to admission contention -- any
	// busy-retry count accumulated on an earlier cycle must not carry forward
	// and silently halve this image's contention tolerance the next time it
	// merely goes busy (busyRetries otherwise only clears on a full success,
	// per its own doc comment, and never on this path). This is also reached
	// from the host path (handleHostSidecarFailure), whose lighter-weight test
	// managers do not construct a busyRetries LRU at all -- nil-safe rather
	// than requiring every such manager (including host_sbom_test.go, frozen
	// by Requirement 3's mechanical check) to carry a field only the
	// container path otherwise uses.
	if s.busyRetries != nil {
		s.busyRetries.Remove(sbomName)
	}
	if s.incrementFailureCount(sbomName) < maxScanRetries {
		return
	}
	s.markSBOMStatus(sbomName, helpersv1.Incomplete, nil)
}

// reportFailure sends a scan failure report to the backend via the failure reporter.
// Fire-and-forget: errors are logged, never propagated. Safe to call with nil reporter.
func (s *SbomManager) reportFailure(notif containercollection.PubSubEvent, imageTag, imageID, reason string, scanErr error) {
	if s.failureReporter == nil {
		return
	}

	report := scanfailure.ScanFailureReport{
		ImageTag:      imageTag,
		ImageHash:     imageID,
		FailureCase:   scanfailure.ScanFailureSBOMGeneration,
		FailureReason: reason,
		Timestamp:     time.Now(),
		Workloads: []scanfailure.WorkloadIdentifier{{
			Namespace:     notif.Container.K8s.Namespace,
			WorkloadKind:  "Pod",
			WorkloadName:  notif.Container.K8s.PodName,
			ContainerName: notif.Container.K8s.ContainerName,
		}},
	}
	if scanErr != nil {
		report.Error = scanErr.Error()
	}

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := s.failureReporter.ReportSbomFailure(ctx, report); err != nil {
			logger.L().Warning("failed to report SBOM failure",
				helpers.Error(err),
				helpers.String("reason", reason),
				helpers.String("imageTag", imageTag))
		}
	}()
}

func labelsFromImageID(imageID string) map[string]string {
	labels := map[string]string{}
	ref, err := reference.Parse(imageID)
	if err != nil {
		return labels
	}
	if named, ok := ref.(reference.Named); ok {
		labels[helpersv1.ImageIDMetadataKey] = sanitize(named.String())
		labels[helpersv1.ImageNameMetadataKey] = sanitize(named.Name())
	}
	if tagged, ok := ref.(reference.Tagged); ok {
		labels[helpersv1.ImageTagMetadataKey] = sanitize(tagged.Tag())
	}
	// prune invalid labels
	for key, value := range labels {
		if errs := validation.IsDNS1123Label(value); len(errs) != 0 {
			delete(labels, key)
		}
	}
	return labels
}

func normalizeImageID(imageName, imageDigest string) string {
	// registry scanning doesn't provide imageID, so we use imageTag as a reference
	if imageDigest == "" {
		return imageName
	}

	// try to parse imageID as a full digest
	if newDigest, err := name.NewDigest(imageDigest); err == nil {
		return newDigest.String()
	}
	// if it's not a full digest, we need to use imageTag as a reference
	tag, err := name.ParseReference(imageName)
	if err != nil {
		return ""
	}

	// and append imageID as a digest
	parts := strings.Split(imageDigest, digestDelim)
	// filter garbage
	if len(parts) > 1 {
		imageDigest = parts[len(parts)-1]
	}
	prefix := digest.Canonical.String() + ":"
	if !strings.HasPrefix(imageDigest, prefix) {
		// add missing prefix
		imageDigest = prefix + imageDigest
	}
	// docker.io is parsed as index.docker.io. Rename only the registry, so
	// a repository that contains "index.docker.io" keeps it.
	repository := tag.Context()
	registry := repository.RegistryStr()
	if registry == name.DefaultRegistry {
		registry = "docker.io"
	}
	return registry + "/" + repository.RepositoryStr() + digestDelim + imageDigest
}

func packageVersion(name string) string {
	bi, ok := debug.ReadBuildInfo()
	if ok {
		for _, dep := range bi.Deps {
			if dep.Path == name {
				return dep.Version
			}
		}
	}
	return "unknown"
}

// offendingChars matches everything a DNS-1123 label may not contain. It is
// applied after lowercasing, so no uppercase reaches it.
var offendingChars = regexp.MustCompile("[^a-z0-9-]")

// sanitize turns s into a DNS-1123 label. labelsFromImageID drops any label
// that still fails validation, so this has to lowercase (an image tag such as
// v1.0-RC1 may contain uppercase) and trim every leading and trailing dash
// (v1_. becomes v1--, and truncation at 63 can land on a run of dashes).
func sanitize(s string) string {
	s2 := truncate.Truncate(offendingChars.ReplaceAllString(strings.ToLower(s), "-"), 63, "", truncate.PositionEnd)
	return strings.Trim(s2, "-")
}
