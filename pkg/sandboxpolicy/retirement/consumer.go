// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package retirement

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
)

// ErrGraphLocked marks IG lock contention (another process held the enrolled
// graph's parent lock). Nothing was confirmed or written.
var ErrGraphLocked = errors.New("exec fence graph locked by another operation")

// errRequestChanged marks a recheck refusal: the request changed, went away
// or could not be read under the graph lock.
var errRequestChanged = errors.New("retire request changed under the graph lock")

// Receipt identifies the retired graph (from IG, after the readback).
type Receipt struct {
	Birth  [32]byte
	BootID string
}

// Fence is the node's exec restart fence as the consumer uses it.
type Fence interface {
	// Retire calls the IG owner-retire entry once while holding the fence
	// manager's lock; IG runs recheck under the graph lock immediately
	// before the write. On success it sets the sticky retired flag before
	// it releases the lock. It never waits for the graph lock.
	Retire(ctx context.Context, recheck func(context.Context) error) (Receipt, error)
	// Retired is the sticky flag: lifted by this process, or adoption was
	// refused because the graph is retired.
	Retired() bool
	// Adopted reports whether this process adopted the fence.
	Adopted() bool
}

// StatusRewriter rewrites every current exec-policy node status of this
// node (each then carries Degraded ExecFenceRetired). It must not be called
// while the fence manager's lock is held.
type StatusRewriter interface {
	RewriteExecStatuses(context.Context) error
}

// EntryWriter writes this node's entry of the request's status.
type EntryWriter interface {
	WriteEntry(ctx context.Context, name string, entry Entry) error
}

// Config configures the consumer.
type Config struct {
	// Name is R (env FENCE_RETIREMENT_NAME); ReleaseName env
	// FENCE_RELEASE_NAME; Namespace and PodName are node-agent's own.
	Name, ReleaseName, Namespace, PodName string
	NodeName, NodeUID                     string
	Dynamic                               dynamic.Interface
	Kube                                  kubernetes.Interface
	Fence                                 Fence
	Statuses                              StatusRewriter
	Entries                               EntryWriter
	// GraphAbsent reports ENOENT of the enrolled graph root.
	GraphAbsent func() bool
	// BootID returns this boot's id ("" if unknown).
	BootID func() string
	Report func(error)
	// AfterRetire (optional) runs once the kernel is retired, or no graph
	// exists (NoGraph), before this node's final entry is written. An error
	// writes Failed (SectionLiftFailed) and is retried after Retry; the
	// entry is never Retired or NoGraph while it fails. It must be
	// idempotent. The start-gate build sets it to the section lift.
	AfterRetire func(context.Context) error
	// Retry is the outer retry period while R exists (default 10 s).
	Retry time.Duration
	// LockAttempts and LockDelay bound one attempt's GraphLocked retries
	// (default 20 × 250 ms).
	LockAttempts int
	LockDelay    time.Duration
	// RecheckTimeout bounds the recheck GET, which runs under the manager's
	// lock and IG's graph lock (default 10 s). A timeout refuses.
	RecheckTimeout time.Duration
	Now            func() time.Time
	// Sleep waits d or until ctx ends (tests replace it).
	Sleep func(ctx context.Context, d time.Duration) error
}

// Consumer handles the one request R on this node.
type Consumer struct {
	cfg   Config
	state *requestState
	// failedMu guards failed: the request (UID and generation) whose last
	// attempt this node reported Observed (in flight) or Failed. Watch events
	// of that same request (its own and other nodes' status writes) do not
	// wake Run: a failed attempt is retried after Retry. A new generation, a
	// new UID or a deletion still wakes it.
	failedMu sync.Mutex
	failed   *requestKey
}

type requestKey struct {
	uid        types.UID
	generation int64
}

func (c *Consumer) setFailed(k *requestKey) {
	c.failedMu.Lock()
	defer c.failedMu.Unlock()
	c.failed = k
}

// quiet reports whether a watch event is of the request whose last attempt
// failed (same UID and generation, not a deletion).
func (c *Consumer) quiet(e watch.Event) bool {
	if e.Type == watch.Deleted {
		return false
	}
	obj, ok := e.Object.(metav1.Object)
	if !ok {
		return false
	}
	c.failedMu.Lock()
	defer c.failedMu.Unlock()
	return c.failed != nil && c.failed.uid == obj.GetUID() && c.failed.generation == obj.GetGeneration()
}

type requestState struct {
	uid        types.UID
	generation int64
	receipt    *Receipt
	already    bool
	done       bool
	written    string // phase/reason/kernelRetired of the last written entry
	since      string // its lastTransitionTime
}

// NewConsumer validates cfg and fills defaults.
func NewConsumer(cfg Config) (*Consumer, error) {
	if cfg.Name == "" || cfg.ReleaseName == "" || cfg.Namespace == "" || cfg.PodName == "" || cfg.NodeName == "" {
		return nil, errors.New("fence retirement consumer: name, release, namespace, pod and node are required")
	}
	if cfg.Name != RequestName(cfg.Namespace, cfg.ReleaseName) {
		return nil, fmt.Errorf("fence retirement consumer: %s=%q is not %q", EnvName, cfg.Name, RequestName(cfg.Namespace, cfg.ReleaseName))
	}
	if cfg.Dynamic == nil || cfg.Kube == nil || cfg.Fence == nil || cfg.Statuses == nil || cfg.Entries == nil || cfg.GraphAbsent == nil {
		return nil, errors.New("fence retirement consumer: clients, fence, status rewriter, entry writer and graph probe are required")
	}
	if cfg.Retry <= 0 {
		cfg.Retry = 10 * time.Second
	}
	if cfg.LockAttempts <= 0 {
		cfg.LockAttempts = 20
	}
	if cfg.LockDelay <= 0 {
		cfg.LockDelay = 250 * time.Millisecond
	}
	if cfg.RecheckTimeout <= 0 {
		cfg.RecheckTimeout = 10 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Sleep == nil {
		cfg.Sleep = sleep
	}
	if cfg.BootID == nil {
		cfg.BootID = func() string { return "" }
	}
	if cfg.Report == nil {
		cfg.Report = func(error) {}
	}
	return &Consumer{cfg: cfg}, nil
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Run handles R until ctx ends: on each watch event for R and every Retry.
func (c *Consumer) Run(ctx context.Context) {
	wake := make(chan struct{}, 1)
	go c.watch(ctx, wake)
	for {
		c.Step(ctx)
		t := time.NewTimer(c.cfg.Retry)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-wake:
		case <-t.C:
		}
		t.Stop()
	}
}

// watch turns watch events of R into wake-ups. Events are hints only: Step
// always reads R afresh. A failed watch is retried every Retry. After a failed
// attempt, events of the same request are dropped (see Consumer.failed), so
// status writes never bypass Retry.
func (c *Consumer) watch(ctx context.Context, wake chan<- struct{}) {
	for ctx.Err() == nil {
		w, err := c.cfg.Dynamic.Resource(GVR).Watch(ctx, metav1.ListOptions{FieldSelector: "metadata.name=" + c.cfg.Name})
		if err == nil {
			for e := range w.ResultChan() {
				if c.quiet(e) {
					continue
				}
				select {
				case wake <- struct{}{}:
				default:
				}
			}
			w.Stop()
		}
		if c.cfg.Sleep(ctx, c.cfg.Retry) != nil {
			return
		}
	}
}

// Step reads R once and acts on it. Exported for tests and the M18 VM test.
func (c *Consumer) Step(ctx context.Context) {
	obj, err := c.cfg.Dynamic.Resource(GVR).Get(ctx, c.cfg.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		c.state = nil
		return
	}
	if err != nil {
		c.cfg.Report(fmt.Errorf("fence retirement: get %s: %w", c.cfg.Name, err))
		return
	}
	if c.state == nil || c.state.uid != obj.GetUID() || c.state.generation != obj.GetGeneration() {
		c.state = &requestState{uid: obj.GetUID(), generation: obj.GetGeneration()}
	}
	st := c.state
	// done is this process's own record. R's status (also entries an
	// earlier agent on this node wrote) is never read: a fresh process
	// retires the graph it adopted whenever a valid R exists, which the
	// node-local tombstone reclaim relies on (integration
	// execFenceReclaimGate).
	if st.done {
		return
	}
	// Binding checks first (precedence): a request that fails them is never
	// Retired, even on an already retired graph.
	reason, err := c.check(ctx, obj)
	if err != nil {
		c.cfg.Report(fmt.Errorf("fence retirement: checks: %w", err))
		_ = c.write(ctx, st, PhaseFailed, ReasonAPIError, nil)
		return
	}
	if reason != "" {
		_ = c.write(ctx, st, PhaseRefused, reason, nil)
		return
	}
	if st.receipt == nil {
		if c.cfg.Fence.Retired() {
			st.receipt, st.already = &Receipt{}, true
		} else {
			if err := c.write(ctx, st, PhaseObserved, "", nil); err != nil {
				return // retried; never lift without the Observed entry
			}
			receipt, phase, reason := c.lift(ctx, obj)
			if phase != "" {
				if phase == PhaseNoGraph && !c.afterRetire(ctx, st, nil) {
					return // retried; never NoGraph before AfterRetire succeeds
				}
				if c.write(ctx, st, phase, reason, nil) == nil && phase == PhaseNoGraph {
					st.done = true
				}
				return
			}
			st.receipt = &receipt
		}
	}
	// The kernel is retired (sticky). AfterRetire runs first (retried while
	// it fails), then every exec-policy status says so; only then the entry
	// says Retired.
	if !c.afterRetire(ctx, st, st.receipt) {
		return
	}
	if err := c.cfg.Statuses.RewriteExecStatuses(ctx); err != nil {
		c.cfg.Report(fmt.Errorf("fence retirement: exec-policy statuses not all rewritten: %w", err))
		_ = c.write(ctx, st, PhaseObserved, ReasonStatusWritePending, st.receipt)
		return
	}
	reason = ""
	if st.already {
		reason = ReasonAlreadyRetired
	}
	if c.write(ctx, st, PhaseRetired, reason, st.receipt) == nil {
		st.done = true
	}
}

// afterRetire runs AfterRetire (when set). On an error it reports it,
// writes Failed (SectionLiftFailed) and returns false: the caller writes no
// final entry, and the next Step retries it.
func (c *Consumer) afterRetire(ctx context.Context, st *requestState, receipt *Receipt) bool {
	if c.cfg.AfterRetire == nil {
		return true
	}
	if err := c.cfg.AfterRetire(ctx); err != nil {
		c.cfg.Report(fmt.Errorf("fence retirement: after retire: %w", err))
		_ = c.write(ctx, st, PhaseFailed, ReasonSectionLiftFailed, receipt)
		return false
	}
	return true
}

// check runs §1.4 checks 1-5. A non-empty reason refuses; an error is
// transient (retried, never lifts).
func (c *Consumer) check(ctx context.Context, obj *unstructured.Unstructured) (string, error) {
	if obj.GetName() != c.cfg.Name {
		return ReasonNameMismatch, nil
	}
	if obj.GetDeletionTimestamp() != nil {
		return ReasonDeleting, nil
	}
	spec, err := ParseSpec(obj)
	if err != nil {
		return ReasonInvalidSpec, nil
	}
	if spec.ReleaseNamespace != c.cfg.Namespace || spec.ReleaseName != c.cfg.ReleaseName {
		return ReasonReleaseMismatch, nil
	}
	ns, err := c.cfg.Kube.CoreV1().Namespaces().Get(ctx, c.cfg.Namespace, metav1.GetOptions{})
	if err != nil {
		return "", fmt.Errorf("namespace %s: %w", c.cfg.Namespace, err)
	}
	if ns.UID == "" || string(ns.UID) != spec.NamespaceUID {
		return ReasonNamespaceMismatch, nil
	}
	pod, err := c.cfg.Kube.CoreV1().Pods(c.cfg.Namespace).Get(ctx, c.cfg.PodName, metav1.GetOptions{})
	if err != nil {
		return "", fmt.Errorf("own pod %s: %w", c.cfg.PodName, err)
	}
	owner := metav1.GetControllerOf(pod)
	if owner == nil || owner.Kind != "DaemonSet" || owner.APIVersion != "apps/v1" || owner.UID == "" ||
		owner.Name != spec.DaemonSetName || string(owner.UID) != spec.DaemonSetUID {
		return ReasonDaemonSetMismatch, nil
	}
	cm, err := c.cfg.Kube.CoreV1().ConfigMaps(c.cfg.Namespace).Get(ctx, ReleaseConfigMapName(c.cfg.ReleaseName), metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return ReasonRevisionUnavailable, nil
	}
	if err != nil {
		return "", fmt.Errorf("release ConfigMap: %w", err)
	}
	value, ok := cm.Data[ReleaseConfigMapKey]
	if !ok {
		return ReasonRevisionUnavailable, nil
	}
	revision, err := strconv.ParseInt(value, 10, 64)
	if err != nil || revision <= 0 {
		return ReasonRevisionUnavailable, nil
	}
	if revision != spec.ReleaseRevision {
		return ReasonRevisionMismatch, nil
	}
	return "", nil
}

// recheck is check 6: a fresh quorum GET of R under the graph lock with the
// same UID, no deletion and an identical spec. Only R is re-read under the
// lock: the namespace UID, the DaemonSet UID and the release revision are
// checked before it (check), outside the lock, and a change of one of them
// between that check and the write is not seen here.
func (c *Consumer) recheck(validated *unstructured.Unstructured) func(context.Context) error {
	return func(ctx context.Context) error {
		// It runs while the manager's lock (census, status reads) and IG's
		// graph lock are held: a slow API server must not stall them. An
		// answer after the bound is refused too (fail closed).
		ctx, cancel := context.WithTimeout(ctx, c.cfg.RecheckTimeout)
		defer cancel()
		now, err := c.cfg.Dynamic.Resource(GVR).Get(ctx, c.cfg.Name, metav1.GetOptions{})
		if err == nil {
			err = ctx.Err()
		}
		if err != nil {
			return fmt.Errorf("%w: %w", errRequestChanged, err)
		}
		if now.GetUID() != validated.GetUID() || now.GetDeletionTimestamp() != nil ||
			!apiequality.Semantic.DeepEqual(now.Object["spec"], validated.Object["spec"]) {
			return errRequestChanged
		}
		return nil
	}
}

// lift calls the IG entry with bounded GraphLocked retries. phase is empty
// on success.
func (c *Consumer) lift(ctx context.Context, obj *unstructured.Unstructured) (Receipt, string, string) {
	recheck := c.recheck(obj)
	for attempt := 1; ; attempt++ {
		receipt, err := c.cfg.Fence.Retire(ctx, recheck)
		if err == nil {
			return receipt, "", ""
		}
		if errors.Is(err, ErrGraphLocked) {
			if attempt >= c.cfg.LockAttempts {
				c.cfg.Report(fmt.Errorf("fence retirement: graph locked after %d attempts: %w", attempt, err))
				return Receipt{}, PhaseFailed, ReasonGraphLocked
			}
			if c.cfg.Sleep(ctx, c.cfg.LockDelay) != nil {
				return Receipt{}, PhaseFailed, ReasonGraphLocked
			}
			continue
		}
		c.cfg.Report(fmt.Errorf("fence retirement: %w", err))
		if errors.Is(err, errRequestChanged) {
			return Receipt{}, PhaseFailed, ReasonRequestChanged
		}
		// No graph to lift only when this process never adopted one and the
		// enrolled root is absent.
		if !c.cfg.Fence.Adopted() && c.cfg.GraphAbsent() {
			return Receipt{}, PhaseNoGraph, ""
		}
		return Receipt{}, PhaseFailed, ReasonRetireFailed
	}
}

func (c *Consumer) write(ctx context.Context, st *requestState, phase, reason string, receipt *Receipt) error {
	kernelRetired := c.cfg.Fence.Retired()
	key := fmt.Sprintf("%s/%s/%t", phase, reason, kernelRetired)
	if st.written == key {
		return nil
	}
	since := st.since
	if !strings.HasPrefix(st.written, phase+"/") {
		since = c.cfg.Now().UTC().Format(time.RFC3339)
	}
	e := Entry{Node: c.cfg.NodeName, NodeUID: c.cfg.NodeUID, BootID: c.cfg.BootID(), Phase: phase, Reason: reason,
		RequestUID: string(st.uid), ObservedGeneration: st.generation, KernelRetired: kernelRetired, LastTransitionTime: since}
	if receipt != nil {
		if receipt.Birth != ([32]byte{}) {
			e.GraphBirth = hex.EncodeToString(receipt.Birth[:])
		}
		if receipt.BootID != "" {
			e.BootID = receipt.BootID
		}
	}
	// From the Observed entry of an attempt until a final entry, events of
	// the same request (this write's own included) do not wake Run.
	switch phase {
	case PhaseObserved, PhaseFailed:
		c.setFailed(&requestKey{uid: st.uid, generation: st.generation})
	default:
		c.setFailed(nil)
	}
	if err := c.cfg.Entries.WriteEntry(ctx, c.cfg.Name, e); err != nil {
		c.cfg.Report(fmt.Errorf("fence retirement: write %s entry: %w", phase, err))
		return err
	}
	st.written, st.since = key, since
	return nil
}

// ApplyEntries writes entries by server-side apply on the status
// subresource, field manager "node-agent/<node>", only this node's list-map
// entry.
type ApplyEntries struct{ Client dynamic.Interface }

func (a ApplyEntries) WriteEntry(ctx context.Context, name string, e Entry) error {
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": Group + "/" + Version,
		"kind":       Kind,
		"metadata":   map[string]any{"name": name},
		"status":     map[string]any{"nodes": []any{e.object()}},
	}}
	_, err := a.Client.Resource(GVR).ApplyStatus(ctx, name, obj, metav1.ApplyOptions{FieldManager: "node-agent/" + e.Node, Force: true})
	return err
}
