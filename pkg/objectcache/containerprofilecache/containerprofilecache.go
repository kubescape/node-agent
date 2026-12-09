// Package containerprofilecache provides a unified, container-keyed cache for ContainerProfile objects.
package containerprofilecache

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cenkalti/backoff/v5"
	"github.com/goradd/maps"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/metricsmanager"
	"github.com/kubescape/node-agent/pkg/objectcache"
	"github.com/kubescape/node-agent/pkg/objectcache/callstackcache"
	"github.com/kubescape/node-agent/pkg/resourcelocks"
	"github.com/kubescape/node-agent/pkg/storage"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// defaultReconcileInterval is the fallback refresh cadence when
// config.ProfilesCacheRefreshRate is zero.
// defaultStorageRPCBudget is the per-call timeout applied by refreshRPC when
// config.StorageRPCBudget is zero.
const (
	defaultReconcileInterval = 30 * time.Second
	defaultStorageRPCBudget  = 5 * time.Second
	// defaultRemovalGracePeriod keeps a removed container's entry resolvable
	// long enough for in-flight events (ordered event queue + worker pool) to
	// complete rule evaluation. See ContainerProfileCacheImpl.removalGrace.
	defaultRemovalGracePeriod = 10 * time.Second
)

// namespacedName is a minimal identifier for the user-authored
// ContainerProfile a container's user-defined-profile label resolves to.
type namespacedName struct {
	Namespace string
	Name      string
}

// CachedContainerProfile is the per-container cache entry. One entry per live
// containerID, populated on ContainerCallback (Add) and removed on Remove.
//
// Projected holds the compact projected form built by Apply(). The raw
// ContainerProfile is not retained after projection — only the compact form is
// stored so the raw pointer can be GC'd.
type CachedContainerProfile struct {
	Projected     *objectcache.ProjectedContainerProfile
	SpecHash      string // mirrors Projected.SpecHash; used for staleness checks
	State         *objectcache.ProfileState
	CallStackTree *callstackcache.CallStackSearchTree

	ContainerName string
	PodName       string
	Namespace     string
	PodUID        string
	WorkloadID    string

	// UserCPRef is set when the user-defined-profile label names a single
	// user-authored ContainerProfile (the migrated "new way"), which is used
	// as the authoritative base for the container. It is the only user-defined
	// source — the legacy AP/NN overlay is no longer supported. Used by the
	// reconciler to re-fetch on refresh.
	UserCPRef *namespacedName

	// Retain host metadata for retry when an unbound host has no learned CP yet.
	hostRetry *pendingContainer

	// CPName is the storage name of the ContainerProfile. Populated at
	// addContainer time so the reconciler can re-fetch without re-querying
	// shared data (which may have been evicted from K8sObjectCache by then).
	CPName string

	// WorkloadName is the per-workload slug used to synthesize a CP name when the
	// consolidated ContainerProfile is not yet queryable in storage. Populated at
	// addContainer time.
	WorkloadName string

	RV       string // ContainerProfile resourceVersion at last load
	UserCPRV string // user-defined ContainerProfile (label-referenced) RV at last load, "" if not used

	// Checksum is the content checksum of the learned CP at last load, read
	// from storage.ContainerProfileChecksumAnnotationKey. Best-effort: empty
	// when the source supplies none, which is always the case for the
	// in-cluster CRD-backed client. The reconciler offers it back to the source
	// as a conditional-fetch validator; an empty value simply means every fetch
	// is unconditional. Like RV, it tracks the LEARNED CP (the object CPName
	// points at), never an adopted authored one.
	Checksum string

	// consecutiveUnchanged counts valid ErrProfileUnchanged responses since the
	// last successful learned-profile body. After the bounded allowance the next
	// otherwise-eligible refresh suppresses the validator and forces a full body.
	// It is accessed only while holding this entry's container lock.
	consecutiveUnchanged int

	// terminatedSeenAt is set by the reconciler the first time it observes the
	// container Terminated; eviction happens on a later tick once the removal
	// grace has elapsed. Accessed only from the reconciler goroutine.
	terminatedSeenAt time.Time
}

// pendingContainer captures the minimum state needed to retry the initial
// ContainerProfile GET when the CP is not yet in storage at addContainer time.
// The reconciler iterates pending each tick, re-issues the GET, and promotes
// the entry to `entries` on success. Component-tests regression (PR #788)
// showed the legacy periodic-scan path was load-bearing; this is its
// equivalent in the point-lookup model.
type pendingContainer struct {
	container    *containercollection.Container
	sharedData   *objectcache.WatchedContainerData
	cpName       string
	workloadName string
}

// ContainerProfileCacheImpl is the unified container-keyed cache for ContainerProfile objects.
type ContainerProfileCacheImpl struct {
	cfg            config.Config
	entries        maps.SafeMap[string, *CachedContainerProfile]
	pending        maps.SafeMap[string, *pendingContainer]
	containerLocks *resourcelocks.ResourceLocks
	pendingAdds    utils.PendingAdds
	storageClient  storage.ProfileClient
	k8sObjectCache objectcache.K8sObjectCache
	metricsManager metricsmanager.MetricsManager

	// Installed before Start; nil for sources without Kubernetes Nodes.
	hostLabelSource func(context.Context) (map[string]string, error)

	reconcileEvery time.Duration
	rpcBudget      time.Duration

	// refreshMu protects the trailing-edge single-flight scheduler. A refresh
	// request always sets refreshPending. The active worker clears it before each
	// pass and keeps draining until no request arrived during the preceding pass.
	// Checking pending and handing ownership back are atomic under this mutex, so
	// a request cannot get stranded in the final handoff race.
	refreshMu         sync.Mutex
	refreshInProgress bool
	refreshPending    bool

	// removalGrace is how long an entry stays resolvable after the container's
	// remove callback. Events emitted during the container's life are still in
	// flight through the ordered event queue and worker pool when the remove
	// callback runs; deleting immediately makes ProfileDependency=Required
	// rules suppress the container's terminal events as profile_incomplete
	// (issue #79). The reconciler's terminated-eviction honors the same grace.
	removalGrace time.Duration
	// removalPending marks containers whose remove callback fired and whose
	// deferred deletion is scheduled; reconcileOnce must not evict them early.
	removalPending maps.SafeMap[string, time.Time]
	removalMu      sync.Mutex

	// Projection spec — installed by SetProjectionSpec when rulemanager loads rules.
	currentSpecMu  sync.RWMutex
	currentSpec    *objectcache.RuleProjectionSpec
	specGeneration atomic.Int64  // bumped on each distinct spec hash change
	nudge          chan struct{} // buffered cap 1; signals reconciler on spec change
}

// NewContainerProfileCache creates a new ContainerProfileCacheImpl.
// metricsManager may be nil; internally we substitute a no-op so call sites
// don't need nil checks.
func NewContainerProfileCache(cfg config.Config, storageClient storage.ProfileClient, k8sObjectCache objectcache.K8sObjectCache, metricsManager metricsmanager.MetricsManager) *ContainerProfileCacheImpl {
	reconcileEvery := utils.AddJitter(cfg.ProfilesCacheRefreshRate, 10)
	if cfg.ProfilesCacheRefreshRate <= 0 {
		reconcileEvery = defaultReconcileInterval
	}
	if metricsManager == nil {
		metricsManager = metricsmanager.NewMetricsNoop()
	}
	rpcBudget := cfg.StorageRPCBudget
	if rpcBudget <= 0 {
		rpcBudget = defaultStorageRPCBudget
	}
	c := &ContainerProfileCacheImpl{
		cfg:            cfg,
		containerLocks: resourcelocks.New(),
		storageClient:  storageClient,
		k8sObjectCache: k8sObjectCache,
		metricsManager: metricsManager,
		reconcileEvery: reconcileEvery,
		rpcBudget:      rpcBudget,
		removalGrace:   defaultRemovalGracePeriod,
		nudge:          make(chan struct{}, 1),
	}
	// Pre-initialize SafeMap internal maps: Load() reads m.items == nil without
	// a lock while Set() writes m.items under a write lock, causing a data race
	// on the first concurrent access to a zero-value SafeMap.
	c.entries.Set("", nil)
	c.entries.Delete("")
	c.pending.Set("", nil)
	c.pending.Delete("")
	c.removalPending.Set("", time.Time{})
	c.removalPending.Delete("")
	return c
}

// SetHostLabelSource installs the Kubernetes Node label reader before Start or
// ContainerCallback. Errors preserve the current binding; an empty label map
// removes it. Authored host profiles live in the agent's namespace.
func (c *ContainerProfileCacheImpl) SetHostLabelSource(fn func(context.Context) (map[string]string, error)) {
	c.hostLabelSource = fn
}

func (c *ContainerProfileCacheImpl) hostProfileLabel(ctx context.Context) (string, error) {
	var labels map[string]string
	err := c.refreshRPC(ctx, func(ctx context.Context) error {
		var err error
		labels, err = c.hostLabelSource(ctx)
		return err
	})
	return labels[helpersv1.UserDefinedProfileMetadataKey], err
}

// refreshRPC calls fn with a context bounded by c.rpcBudget, enforcing a
// per-call SLO so a slow API server cannot stall a full reconciler burst.
func (c *ContainerProfileCacheImpl) refreshRPC(ctx context.Context, fn func(context.Context) error) error {
	rpcCtx, cancel := context.WithTimeout(ctx, c.rpcBudget)
	defer cancel()
	return fn(rpcCtx)
}

// Start begins the periodic reconciler goroutine. The loop evicts entries
// whose container is no longer Running and refreshes live entries' base CP +
// user-authored CP. See reconciler.go for the tick loop and RPC-cost
// characterization.
func (c *ContainerProfileCacheImpl) Start(ctx context.Context) {
	go c.tickLoop(ctx)
}

// ContainerCallback handles container lifecycle events (add/remove). Mirrors
// the shape used by the legacy caches.
func (c *ContainerProfileCacheImpl) ContainerCallback(notif containercollection.PubSubEvent) {
	if utils.IsNestedContainer(notif.Container) {
		// Nested containers are not learned or scanned (RegisterNestedContainer).
		return
	}
	isHost := utils.IsHostContainer(notif.Container)
	namespace := notif.Container.K8s.Namespace
	if isHost {
		// The host pseudo-container has no real backing namespace. Use
		// node-agent's own deployment namespace (guaranteed to exist),
		// matching where containerprofilemanager actually creates the CR
		// (hostContainerWithIdentity, lifecycle.go) -- not the synthetic
		// "host" identity label embedded in the Wlid/InstanceID, which is
		// not a real Kubernetes namespace and would make GetContainerProfile
		// below query a namespace that doesn't exist.
		namespace = c.cfg.NamespaceName
	}
	switch notif.Type {
	case containercollection.EventTypeAddContainer:
		if !isHost && c.cfg.IgnoreContainer(namespace, notif.Container.K8s.PodName, notif.Container.K8s.PodLabels) {
			return
		}
		c.removalMu.Lock()
		c.removalPending.Delete(notif.Container.Runtime.ContainerID)
		c.removalMu.Unlock()
		container := notif.Container
		if isHost {
			containerCopy := *notif.Container
			containerCopy.K8s.Namespace = namespace
			container = &containerCopy
		}
		parent, release := c.pendingAdds.Track(container.Runtime.ContainerID)
		go func() {
			defer release()
			c.addContainerWithTimeout(parent, container)
		}()
	case containercollection.EventTypeRemoveContainer:
		c.pendingAdds.Cancel(notif.Container.Runtime.ContainerID)
		// Skip the ignore check on Remove: a container added before its pod
		// labels matched the ignore filter would otherwise leak in the cache.
		// The reconciler eviction path is the safety net, but a Remove event
		// should always clean up regardless of current label state.
		//
		// Deletion is DEFERRED by removalGrace: events emitted during the
		// container's life (its terminal exec in particular) are still in
		// flight through the ordered event queue and worker pool when this
		// callback runs, and the rule engine resolves the projected profile
		// by container ID at evaluation time. Immediate deletion made
		// ProfileDependency=Required rules suppress those events as
		// profile_incomplete (issue #79).
		containerID := notif.Container.Runtime.ContainerID
		removedAt := time.Now()
		c.removalMu.Lock()
		c.removalPending.Set(containerID, removedAt)
		c.removalMu.Unlock()
		time.AfterFunc(c.removalGrace, func() {
			// Registration can wait for shared metadata while holding this lock.
			// Never hold removalMu during that wait: other containers must proceed.
			c.containerLocks.WithLock(containerID, func() {
				c.removalMu.Lock()
				defer c.removalMu.Unlock()
				if current, ok := c.removalPending.Load(containerID); !ok || current != removedAt {
					return // Readmitted while waiting, or a newer removal owns cleanup.
				}
				c.removalPending.Delete(containerID)
				c.entries.Delete(containerID)
				c.pending.Delete(containerID)
			})
			c.metricsManager.SetContainerProfileCacheEntries("container", float64(c.entries.Len()))
			c.metricsManager.SetContainerProfileCacheEntries("pending", float64(c.pending.Len()))
		})
	}
}

// addContainerWithTimeout runs addContainer with a 10-minute cap to prevent
// a stuck storage client from wedging the callback goroutine.
// parent is canceled if the container is removed meanwhile.
func (c *ContainerProfileCacheImpl) addContainerWithTimeout(parent context.Context, container *containercollection.Container) {
	ctx, cancel := context.WithTimeout(parent, 10*time.Minute)
	defer cancel()
	// Removal does not abort the profile fetch: wait for it, up to the deadline.
	deadline, stop := withoutRemoval(ctx)
	defer stop()

	done := make(chan error, 1)
	go func() {
		done <- c.addContainer(container, ctx)
	}()

	select {
	case err := <-done:
		if err != nil {
			utils.AddFailureLogger(ctx)("failed to add container to the container-profile cache", helpers.Error(err))
		}
	case <-deadline.Done():
		utils.AddFailureLogger(ctx)("timeout while adding container to the container-profile cache",
			helpers.String("containerID", container.Runtime.ContainerID),
			helpers.String("containerName", container.Runtime.ContainerName),
			helpers.String("podName", container.K8s.PodName),
			helpers.String("namespace", container.K8s.Namespace))
	}
}

// addContainer builds and stores a cache entry for the container: fetches
// the ContainerProfile from storage, optionally fetches the user-authored
// ContainerProfile the pod label names, projects onto a DeepCopy (or
// fast-paths via shared pointer), and builds the call-stack search tree.
func (c *ContainerProfileCacheImpl) addContainer(container *containercollection.Container, ctx context.Context) error {
	containerID := container.Runtime.ContainerID

	return c.containerLocks.WithLockAndError(containerID, func() error {
		sharedData, err := c.waitForSharedContainerData(containerID, ctx)
		if err != nil {
			// Debug only when the container was removed first (#848).
			utils.AddFailureLogger(ctx)("failed to get shared data for container",
				helpers.String("containerID", containerID),
				helpers.Error(err))
			return err
		}

		// Removal cancels only the wait above. The profile must still load:
		// terminal events need it during the removal grace period.
		fetchCtx, cancel := withoutRemoval(ctx)
		defer cancel()

		// Names we need:
		//   cpName       = per-container stable slug, for the consolidated CP.
		//                  Kept for forward-compat; current storage does not
		//                  publish a queryable consolidated CP at this name,
		//                  so we treat a 404 as "not yet".
		//   workloadName = per-workload stable slug. Used as the synthetic-CP
		//                  name when no consolidated CP has landed yet, so
		//                  downstream state display stays sensible while the
		//                  server-side consolidated-CP plumbing matures.
		cpName, err := sharedData.InstanceID.GetSlug(false)
		if err != nil {
			logger.L().Error("failed to compute container profile slug",
				helpers.String("containerID", containerID),
				helpers.Error(err))
			return err
		}
		workloadName, err := sharedData.InstanceID.GetSlug(true)
		if err != nil {
			logger.L().Error("failed to compute workload profile slug",
				helpers.String("containerID", containerID),
				helpers.Error(err))
			return err
		}

		if populated := c.tryPopulateEntry(fetchCtx, containerID, container, sharedData, cpName, workloadName); !populated {
			// No profile data available yet (no consolidated CP in storage,
			// and no authored CP resolved). Record a pending entry;
			// the reconciler will retry each tick until data shows up or the
			// container stops. This preserves the legacy periodic-scan
			// recovery that kicked in when profiles were created after
			// container-start.
			c.pending.Set(containerID, &pendingContainer{
				container:    container,
				sharedData:   sharedData,
				cpName:       cpName,
				workloadName: workloadName,
			})
			c.metricsManager.SetContainerProfileCacheEntries("pending", float64(c.pending.Len()))
		}
		return nil
	})
}

// withoutRemoval returns a context with ctx's deadline but none of its
// cancellation, so a removal of the container no longer aborts it.
func withoutRemoval(ctx context.Context) (context.Context, context.CancelFunc) {
	if d, ok := ctx.Deadline(); ok {
		return context.WithDeadline(context.WithoutCancel(ctx), d)
	}
	return context.WithCancel(context.WithoutCancel(ctx))
}

// tryPopulateEntry issues the CP GET (plus the authored CP when the pod
// label names one) and installs the cache entry on success. Returns true iff
// an entry was installed. Must be called while holding
// containerLocks.WithLock(id).
func (c *ContainerProfileCacheImpl) tryPopulateEntry(
	ctx context.Context,
	containerID string,
	container *containercollection.Container,
	sharedData *objectcache.WatchedContainerData,
	cpName, workloadName string,
) bool {
	if utils.IsHostContainer(container) && container.Runtime.ContainerName == "" {
		// GetHostAsContainer has no runtime name. Authored sections and later
		// refreshes use the synthetic host name without mutating collection data.
		containerCopy := *container
		containerCopy.Runtime.ContainerName = "host"
		container = &containerCopy
	}
	ns := container.K8s.Namespace

	// Fetch consolidated ContainerProfile. The storage server aggregates the
	// per-tick time-series CPs (written by containerprofilemanager at names
	// ending in a random UUID suffix) into a consolidated CP at the stable
	// name returned by GetSlug(false). Until that aggregation runs the Get
	// returns 404 — we record pending and the reconciler retries on each
	// tick.
	var (
		cp    *v1beta1.ContainerProfile
		cpErr error
	)
	_ = c.refreshRPC(ctx, func(rctx context.Context) error {
		cp, cpErr = c.storageClient.GetContainerProfile(rctx, ns, cpName)
		return cpErr
	})
	if cpErr != nil {
		logger.L().Debug("ContainerProfile not yet available",
			helpers.String("containerID", containerID),
			helpers.String("namespace", ns),
			helpers.String("name", cpName),
			helpers.Error(cpErr))
		cp = nil
	}

	// Fetch the user-authored ContainerProfile when the pod carries the
	// UserDefinedProfileMetadataKey label. Migration (#862/#864) is a HARD
	// cutover: the label now names a single user-authored ContainerProfile —
	// the unified replacement for the legacy AP+NN overlay pair, which is no
	// longer supported. The CP is authoritative and needs no overlay merge. On
	// a fetch error (transient, or the CP hasn't landed yet) it is left nil and
	// the container stays pending; UserCPRef — recorded unconditionally below —
	// drives the reconciler to retry the CP on every tick until it materialises.
	var userDefinedCP *v1beta1.ContainerProfile
	overlayName, hasOverlay := container.K8s.PodLabels[helpersv1.UserDefinedProfileMetadataKey]
	if utils.IsHostContainer(container) && c.hostLabelSource != nil {
		var err error
		overlayName, err = c.hostProfileLabel(ctx)
		if err != nil {
			logger.L().Debug("host Node labels unavailable; deferring profile population", helpers.Error(err))
			return false
		}
		hasOverlay = overlayName != ""
	}
	// resolvedOverlayName is the ContainerProfile name the label ultimately
	// resolves to; it is recorded in entry.UserCPRef so refreshOneEntry re-fetches
	// the SAME object every tick. It defaults to the bare label value — the
	// single-container convention and the safest retry target when the
	// per-container fetch does not cleanly succeed.
	resolvedOverlayName := overlayName
	if hasOverlay && overlayName != "" {
		// Per-container binding (review finding on node-agent#864): a
		// multi-container pod shares one label value but each container is
		// profiled independently, so its authored ContainerProfile is published
		// at "<overlay>-<containerName>". Try that per-container name first; on a
		// genuine NotFound fall back to the bare "<overlay>" (single-container
		// pods). A transient error is NOT a fallback trigger — the CP is left nil
		// for this tick and the bare name stays the retry target.
		perContainerName := overlayName + "-" + container.Runtime.ContainerName
		if utils.IsHostContainer(container) {
			// A Node has one host profile; its label names that object directly.
			perContainerName = overlayName
		}
		var userCPErr error
		_ = c.refreshRPC(ctx, func(rctx context.Context) error {
			userDefinedCP, userCPErr = c.storageClient.GetContainerProfile(rctx, ns, perContainerName)
			return userCPErr
		})
		switch {
		case userCPErr == nil && userDefinedCP != nil:
			resolvedOverlayName = perContainerName
		case apierrors.IsNotFound(userCPErr) && perContainerName != overlayName:
			// Fall back to the bare overlay name (single-container convention).
			userDefinedCP = nil
			var bareErr error
			_ = c.refreshRPC(ctx, func(rctx context.Context) error {
				userDefinedCP, bareErr = c.storageClient.GetContainerProfile(rctx, ns, overlayName)
				return bareErr
			})
			if bareErr != nil {
				logger.L().Debug("user-defined ContainerProfile not available",
					helpers.String("containerID", containerID),
					helpers.String("namespace", ns),
					helpers.String("name", overlayName),
					helpers.Error(bareErr))
				userDefinedCP = nil
			}
		default:
			// Transient error on the per-container fetch: keep probing the bare
			// name on later ticks (the common single-container recovery target).
			logger.L().Debug("user-defined ContainerProfile not available",
				helpers.String("containerID", containerID),
				helpers.String("namespace", ns),
				helpers.String("name", perContainerName),
				helpers.Error(userCPErr))
			userDefinedCP = nil
		}
	}

	userDefinedCP = resolveAuthoredSection(userDefinedCP, container.Runtime.ContainerName, resolvedOverlayName, containerID, ns)

	// Only cache profiles whose status is terminal (Completed or TooLarge).
	// Learning/ready profiles are still being written; caching them would let
	// rules fire against incomplete data. TooLarge is terminal: the manager
	// stopped collecting but the truncated data is still valid for detection.
	// This gate runs AFTER the authored-CP fetch (review finding on
	// node-agent#864): a user-authored CP replaces the learned one outright, so
	// if one was adopted the learned CP's non-terminal status must not block it.
	// Only gate when no authored CP will be used.
	if userDefinedCP == nil && cp != nil && !isTerminalCPStatus(cp.Annotations[helpersv1.StatusMetadataKey]) {
		logger.L().Debug("tryPopulateEntry: CP status not terminal; keeping pending",
			helpers.String("containerID", containerID),
			helpers.String("namespace", ns),
			helpers.String("status", cp.Annotations[helpersv1.StatusMetadataKey]))
		return false
	}

	// Need SOMETHING to cache. If we have nothing, stay pending and retry.
	if cp == nil && userDefinedCP == nil {
		// Visibility for the upgrade path: a workload whose user-defined-profile
		// label is set but resolves to nothing (e.g. still-legacy AP/NN that are
		// no longer read) would otherwise pend forever with only a Debug trace.
		// Warn once — before the container enters `pending` — so the periodic
		// retry doesn't spam.
		if hasOverlay && overlayName != "" && !c.pending.Has(containerID) {
			logger.L().Warning("user-defined-profile label set but no ContainerProfile resolved; container has no profile (legacy ApplicationProfile/NetworkNeighborhood are no longer read)",
				helpers.String("containerID", containerID),
				helpers.String("namespace", ns),
				helpers.String("name", overlayName))
			c.metricsManager.IncUserDefinedProfileUnresolved(ns)
		}
		return false
	}

	// Capture the LEARNED CP's ResourceVersion before cp is repointed at the
	// authored profile. entry.RV must track the object entry.CPName points at
	// (the learned slug). If it held the authored RV instead, refreshOneEntry
	// would compare it against a GET on the learned slug — which 404s for a
	// user-defined container (learning is suppressed) — and read that 404 as a
	// transient error, freezing the entry so authored-CP edits are never picked
	// up (review finding on node-agent#864).
	learnedRV := ""
	learnedChecksum := ""
	if cp != nil {
		learnedRV = cp.ResourceVersion
		// Captured here for the same reason as learnedRV: entry.Checksum is a
		// validator for the object entry.CPName points at (the learned slug),
		// so it must be read before cp is repointed at the authored profile.
		learnedChecksum = checksumOfCP(cp)
	}

	// A user-defined ContainerProfile is authoritative for this container: it is
	// the migrated replacement for the AP+NN overlay pair, so it becomes the
	// base. Learning is suppressed for user-defined containers, so no
	// consolidated CP competes with it. Adoption is logged and counted — the
	// legacy overlay path emitted metrics here and enforcement silently
	// switching to an authored profile should be visible.
	if userDefinedCP != nil {
		cp = userDefinedCP
		logger.L().Info("adopted user-authored ContainerProfile as authoritative base",
			helpers.String("containerID", containerID),
			helpers.String("namespace", ns),
			helpers.String("name", userDefinedCP.Name))
		c.metricsManager.IncUserDefinedProfileAdopted(ns)
	}

	pod := c.k8sObjectCache.GetPod(container.K8s.Namespace, container.K8s.PodName)
	if pod != nil && sharedData.PodUID != "" && string(pod.UID) != sharedData.PodUID {
		logger.L().Debug("pod cache generation differs from shared metadata; deferring profile population",
			helpers.String("containerID", containerID))
		return false
	}
	if pod == nil {
		logger.L().Debug("pod not found in k8s cache; skipping pod-aware merge checks",
			helpers.String("containerID", containerID),
			helpers.String("namespace", container.K8s.Namespace),
			helpers.String("podName", container.K8s.PodName))
	}

	entry := c.buildEntry(cp, pod, container, sharedData)
	// Override CPName with the real consolidated-CP slug. buildEntry sets
	// CPName from cp.Name, but when cp was synthesized above (no consolidated
	// CP in storage yet), cp.Name is the workloadName/overlayName — NOT the
	// GetSlug(false) name refreshOneEntry must GET. Without this override,
	// refresh queries the synthetic name, always 404s, and the fast-skip
	// keeps the synthetic entry forever (stored RV is "" == absent-match).
	entry.CPName = cpName
	// buildEntry derives RV from whatever it projected — the authored CP when one
	// was adopted. refreshOneEntry compares entry.RV against a GET on entry.CPName
	// (the learned slug), so leaving the authored RV here makes the permanent 404
	// on that slug look transient and freezes the entry. Track the learned RV.
	entry.RV = learnedRV
	// Same correction for the conditional-fetch validator: buildEntry derived it
	// from the adopted (possibly authored) cp, but it is offered back on a GET of
	// the learned slug, so it must describe the learned CP or nothing.
	entry.Checksum = learnedChecksum
	// WorkloadName is the synthesize-name source refreshOneEntry uses when it
	// rebuilds an entry whose consolidated CP is not yet in storage.
	entry.WorkloadName = workloadName
	if utils.IsHostContainer(container) {
		entry.hostRetry = &pendingContainer{container: container, sharedData: sharedData, cpName: cpName, workloadName: workloadName}
	}

	// When the overlay label is set, ALWAYS record UserCPRef so the reconciler
	// keeps probing for the user-authored ContainerProfile on every tick — even
	// when this first fetch failed (transient error, or the CP simply hasn't
	// landed yet). refreshOneEntry only re-fetches the user-defined CP
	// `if e.UserCPRef != nil`; without this unconditional assignment a transient
	// error at add time would leave the container without an authored profile
	// until it restarts. There is no legacy AP/NN fallback anymore — the CP is
	// the only user-defined source.
	if hasOverlay && overlayName != "" {
		entry.UserCPRef = &namespacedName{Namespace: ns, Name: resolvedOverlayName}
		if userDefinedCP != nil {
			entry.UserCPRV = userDefinedCP.ResourceVersion
			// A user-authored profile is authoritative and complete by
			// definition — it carries no learning-lifecycle status/completion
			// annotations (those are meaningless on an authored profile). Force
			// the terminal state so the rule engine enforces it (rule_manager
			// gates on Completed+Full).
			entry.State = &objectcache.ProfileState{
				Status:     helpersv1.Completed,
				Completion: helpersv1.Full,
				Name:       userDefinedCP.Name,
			}
		}
	}

	c.entries.Set(containerID, entry)
	c.pending.Delete(containerID)
	c.metricsManager.SetContainerProfileCacheEntries("container", float64(c.entries.Len()))
	c.metricsManager.SetContainerProfileCacheEntries("pending", float64(c.pending.Len()))

	logger.L().Debug("ContainerProfileCache - container added",
		helpers.String("containerID", containerID),
		helpers.String("namespace", container.K8s.Namespace),
		helpers.String("podName", container.K8s.PodName),
		helpers.String("cpName", cpName))
	return true
}

// buildEntry constructs a CachedContainerProfile by applying user overlays then
// projecting the merged profile under the current spec. The raw profile pointer
// is released after projection; only the compact ProjectedContainerProfile is
// stored.
func (c *ContainerProfileCacheImpl) buildEntry(
	cp *v1beta1.ContainerProfile,
	pod *corev1.Pod,
	container *containercollection.Container,
	sharedData *objectcache.WatchedContainerData,
) *CachedContainerProfile {
	entry := &CachedContainerProfile{
		ContainerName: container.Runtime.ContainerName,
		PodName:       container.K8s.PodName,
		Namespace:     container.K8s.Namespace,
		WorkloadID:    sharedData.Wlid + "/" + sharedData.InstanceID.GetTemplateHash(),
		CPName:        cp.Name,
		RV:            cp.ResourceVersion,
		Checksum:      checksumOfCP(cp),
		PodUID:        sharedData.PodUID,
	}
	if entry.PodUID == "" && pod != nil {
		entry.PodUID = string(pod.UID)
	} else if entry.PodUID == "" && container.K8s.PodUID != "" {
		// The pod is not yet in the k8s cache (busy-node watch lag) but the
		// container runtime metadata already carries the pod UID. Without this
		// backfill the entry starts with an empty PodUID, and the reconciler's
		// (Name, PodUID) fallback for pre-running containers cannot match —
		// which historically fed live init containers into the
		// "absent = reaped" eviction path.
		entry.PodUID = container.K8s.PodUID
	}

	// The base is authoritative as-is: a user-defined profile is a whole
	// ContainerProfile adopted directly as `cp` (no AP/NN merge).
	userMerged := cp

	// Build call-stack search tree.
	tree := callstackcache.NewCallStackSearchTree()
	for _, stack := range userMerged.Spec.IdentifiedCallStacks {
		tree.AddCallStack(stack)
	}
	entry.CallStackTree = tree

	// Project under the current spec.
	spec := c.snapshotSpec()
	projected := Apply(spec, userMerged, tree)
	entry.Projected = projected
	entry.SpecHash = projected.SpecHash

	// ProfileState from CP annotations (Completion/Status) + Name.
	entry.State = &objectcache.ProfileState{
		Completion: cp.Annotations[helpersv1.CompletionMetadataKey],
		Status:     cp.Annotations[helpersv1.StatusMetadataKey],
		Name:       cp.Name,
	}

	return entry
}

// deleteContainer removes a container entry. The per-container lock entry is
// intentionally NOT released: Phase-4 review flagged a race where a concurrent
// addContainer can hold a reference to the old mutex while a subsequent
// GetLock creates a new one, breaking mutual exclusion. Memory cost is bounded
// by the node's container-ID churn (live containers + recently-deleted), so
// keeping stale lock entries is cheaper than getting the atomic-release right.
func (c *ContainerProfileCacheImpl) deleteContainer(id string) {
	c.containerLocks.WithLock(id, func() {
		c.entries.Delete(id)
		c.pending.Delete(id)
	})
	c.metricsManager.SetContainerProfileCacheEntries("container", float64(c.entries.Len()))
	c.metricsManager.SetContainerProfileCacheEntries("pending", float64(c.pending.Len()))
}

// GetProjectedContainerProfile returns the projected profile for a container,
// or nil if there is no entry. Reports a cache-hit metric.
func (c *ContainerProfileCacheImpl) GetProjectedContainerProfile(containerID string) *objectcache.ProjectedContainerProfile {
	if entry, ok := c.entries.Load(containerID); ok && entry != nil && entry.Projected != nil {
		c.metricsManager.ReportContainerProfileCacheHit(true)
		return entry.Projected
	}
	c.metricsManager.ReportContainerProfileCacheHit(false)
	return nil
}

// SetProjectionSpec installs a new compiled spec. Idempotent: no-op when the
// spec hash matches the currently-installed one. On change: stores the spec,
// bumps specGeneration, and sends a non-blocking nudge to the reconciler.
// Never blocks on the reconciler (rulemanager calls this inline).
func (c *ContainerProfileCacheImpl) SetProjectionSpec(spec objectcache.RuleProjectionSpec) {
	c.currentSpecMu.Lock()
	if c.currentSpec != nil && c.currentSpec.Hash == spec.Hash {
		c.currentSpecMu.Unlock()
		return
	}
	c.currentSpec = &spec
	c.currentSpecMu.Unlock()

	c.specGeneration.Add(1)

	if c.cfg.ProfileProjection.DetailedMetricsEnabled {
		c.metricsManager.IncProjectionSpecHashChange()
	}

	select {
	case c.nudge <- struct{}{}:
	default:
	}
}

// snapshotSpec returns a pointer to the currently-installed spec under RLock.
// Returns nil when no spec has been installed yet; Apply treats nil as an
// empty spec (all surfaces drop everything).
func (c *ContainerProfileCacheImpl) snapshotSpec() *objectcache.RuleProjectionSpec {
	c.currentSpecMu.RLock()
	defer c.currentSpecMu.RUnlock()
	return c.currentSpec
}

// GetContainerProfileState returns the cached ProfileState for a container
// (completion/status/name). Returns a synthetic error state when the entry
// is missing.
func (c *ContainerProfileCacheImpl) GetContainerProfileState(containerID string) *objectcache.ProfileState {
	if entry, ok := c.entries.Load(containerID); ok && entry != nil && entry.State != nil {
		return entry.State
	}
	return &objectcache.ProfileState{
		Error: fmt.Errorf("container %s not found in container-profile cache", containerID),
	}
}

// GetCallStackSearchTree returns the cached call-stack index for a container,
// or nil if there is no entry or no tree.
func (c *ContainerProfileCacheImpl) GetCallStackSearchTree(containerID string) *callstackcache.CallStackSearchTree {
	if entry, ok := c.entries.Load(containerID); ok && entry != nil {
		return entry.CallStackTree
	}
	return nil
}

// waitForSharedContainerData blocks until K8sObjectCache has shared data for
// the container (populated by containerwatcher) or ctx expires.
func (c *ContainerProfileCacheImpl) waitForSharedContainerData(containerID string, ctx context.Context) (*objectcache.WatchedContainerData, error) {
	return backoff.Retry(ctx, func() (*objectcache.WatchedContainerData, error) {
		if sharedData := c.k8sObjectCache.GetSharedContainerData(containerID); sharedData != nil {
			return sharedData, nil
		}
		return nil, fmt.Errorf("container %s not found in shared data", containerID)
	}, backoff.WithBackOff(backoff.NewExponentialBackOff()))
}

// NotifyContainerCompleted is called by containerprofilemanager when it writes a
// CP with status="completed". If the container is still pending it launches a
// bounded retry goroutine (up to 5 attempts × 3 s) so the cache entry is
// promoted within seconds of the consolidation cycle completing, without waiting
// for the next 30 s reconciler tick.
func (c *ContainerProfileCacheImpl) NotifyContainerCompleted(containerID string) {
	p, pending := c.pending.Load(containerID)
	if !pending {
		return
	}
	go func() {
		for i := range 20 {
			if i > 0 {
				time.Sleep(3 * time.Second)
			}
			if _, still := c.pending.Load(containerID); !still {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), c.rpcBudget)
			var promoted bool
			c.containerLocks.WithLock(containerID, func() {
				if _, still := c.pending.Load(containerID); still {
					promoted = c.tryPopulateEntry(ctx, containerID, p.container, p.sharedData, p.cpName, p.workloadName)
				}
			})
			cancel()
			if promoted {
				return
			}
		}
	}()
}

// isTerminalCPStatus reports whether the CP status annotation value represents
// a terminal state that the cache should accept. Terminal states are:
//   - Completed: learning period finished normally.
//   - TooLarge: manager stopped collecting because the profile grew too large;
//     the truncated data is still valid for rule evaluation.
//
// Learning ("ready") is not terminal — the CP is still being written.
func isTerminalCPStatus(status string) bool {
	return status == helpersv1.Completed || status == helpersv1.TooLarge
}

// Ensure ContainerProfileCacheImpl implements the ContainerProfileCache interface.
var _ objectcache.ContainerProfileCache = (*ContainerProfileCacheImpl)(nil)
