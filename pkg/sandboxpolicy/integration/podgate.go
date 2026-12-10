package integration

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	"k8s.io/apimachinery/pkg/types"
)

// gateBackend is the pod gate of the section backend
// (sandboxpolicy.SectionBackend): one call reaches every section.
type gateBackend interface {
	MarkPod(ctx context.Context, pod sandboxpolicy.PodBinding, seq sandboxpolicy.Seq) []sandboxpolicy.PodSectionResult
	EnsurePodBound(ctx context.Context, uid types.UID, plan sandboxpolicy.Plan) []sandboxpolicy.PodSectionResult
	ConfirmPod(uid types.UID, cgroupID uint64, plan sandboxpolicy.Plan) []sandboxpolicy.PodSectionConfirmation
	ReleasePod(ctx context.Context, uid types.UID, cgroupID uint64) error
	UnmarkPod(ctx context.Context, uid types.UID, cgroupID uint64, seq sandboxpolicy.Seq) error
	BindPodsAt(ctx context.Context, pods []sandboxpolicy.PodBinding, seq sandboxpolicy.Seq) error
	SetStartGate(enabled bool)
	SetCgroupGone(gone func(cgroup uint64) bool)
}

var _ gateBackend = (*sandboxpolicy.SectionBackend)(nil)

// The gate's own reply errors. None wraps context.DeadlineExceeded or
// context.Canceled. That keeps the handler's answer apart from its own
// context; it is not what keeps a reply from being fatal at the runtime
// (ttrpc sends any handler error as a status, which containerd never takes
// as fatal; the fatal case is a handler that overruns, see
// startgate.ReturnMargin).
var (
	// errWorkDeadline: the work deadline passed before the pod write
	// completed. The worker goes on; its write applies if its sequence is
	// still current.
	errWorkDeadline = errors.New("start gate: the work deadline passed before the pod write completed")
	// errHandlerGone: the handler's context ended before the pod write
	// completed. The worker goes on, as for errWorkDeadline.
	errHandlerGone = errors.New("start gate: the handler stopped waiting before the pod write completed")
	// errNoWorkDeadline: the caller gave no work deadline
	// (startgate.WorkDeadline).
	errNoWorkDeadline = errors.New("start gate: no work deadline")
	// errSandboxRemoved: the sandbox ID is tombstoned (RemovePodSandbox).
	// A removed sandbox is never marked again; a new sandbox of the pod
	// has a new ID.
	// It is startgate.ErrSandboxRemoved, so the plugin can tell it apart.
	errSandboxRemoved = startgate.ErrSandboxRemoved
	// errNotJoined: the pod has no live sandbox in the gate's set.
	errNotJoined = errors.New("start gate: the pod sandbox never joined the gate")
	// errCommittedAfterRead: a hold ended without every section Confirmed,
	// and a write that may change the pod's plan landed after its last
	// read-back, so that read-back may not be the plan in force
	// (HoldUntilConfirmed; CodeRabbit #1176 4810415638).
	errCommittedAfterRead = errors.New("start gate: a write of the pod's plan landed after the last read-back, or is still running")
	// errNotSelected: only a Selected pod with a section plan is marked.
	errNotSelected = errors.New("start gate: only a Selected pod with a section plan is marked")
	// errNoCgroup: the sandbox's pod cgroup was not resolved (cgroup ID 0).
	errNoCgroup = errors.New("start gate: the pod sandbox has no resolved pod cgroup")
	// errGateClosed: the service is closing; no new work is queued.
	errGateClosed = errors.New("start gate: closed")
	// errRefreshBinding: a refresh's pod bind (Service.bindPodPlans) wants
	// or holds podGate.writeMu while a section instance starts (it may be
	// waiting for that start), so a mark, hold or unmark job did not run
	// and wrote nothing (readLock). It wraps
	// sandboxpolicy.ErrSectionStarting: retriable, the kubelet retries.
	errRefreshBinding = fmt.Errorf("start gate: a refresh's pod bind holds the gate's write lock: %w", sandboxpolicy.ErrSectionStarting)
	// errReleaseNotAwaited: a release was not done refreshGrace after it
	// was asked while a section instance starts (awaitRelease). It is
	// queued and runs: the sandbox
	// is tombstoned and released already (no mark of it again), and the
	// pod's worker runs its jobs in order, so a later mark of the pod runs
	// after it.
	errReleaseNotAwaited = errors.New("start gate: release queued, not awaited")
	// errSectionStarting: a section's node instance is starting
	// (sandboxpolicy.ErrSectionStarting), so the create's bind was not
	// tried: the hold refuses at once with no read-back instead of
	// retrying until its work deadline (a start can outlast the whole
	// budget). It wraps the sentinel; the kubelet retries the create.
	errSectionStarting = fmt.Errorf("start gate: the bind was not tried: %w", sandboxpolicy.ErrSectionStarting)
	// errQueuedDuringStart: a mark, hold or unmark job was still queued
	// behind another job of its pod (a release, which is never refused and
	// may wait for the start) refreshGrace after its handler began waiting,
	// while a section instance starts, so it was taken off the queue
	// without running and wrote nothing (podGate.await), as readLock's
	// refusal. It wraps sandboxpolicy.ErrSectionStarting: the kubelet
	// retries.
	errQueuedDuringStart = fmt.Errorf("start gate: queued behind another job of the pod during a start, not run: %w", sandboxpolicy.ErrSectionStarting)
)

// slowWait: a handler's wait for its job at least this long is logged at
// Info (Debug otherwise), so an overrun can be explained from the log.
const slowWait = 500 * time.Millisecond

// refreshGrace: a refresh that held writeMu this long or longer is logged
// at Info, and a release is awaited at least this long (awaitRelease).
const refreshGrace = 100 * time.Millisecond

// refreshPollMax bounds readLock's pause between two tries (1 ms,
// doubling).
const refreshPollMax = 10 * time.Millisecond

// holdRetry is the pause between two bind attempts of a held create.
const holdRetry = 20 * time.Millisecond

// maxTombstones bounds the sandbox tombstones kept without a cgroup-gone
// proof; the oldest go first. A sandbox ID is never reused, so a dropped
// tombstone only matters for a worker still in flight for that sandbox,
// far older than this many removals.
const maxTombstones = 8192

// gateSandbox is one pod sandbox as the NRI payload names it, with its
// resolved pod cgroup.
type gateSandbox struct {
	UID        types.UID
	Namespace  string
	Name       string
	SandboxID  string
	CgroupID   uint64
	CgroupPath string
	// Static: the NRI payload's kubernetes.io/config.source names a source
	// other than the API (a static pod). Only a static pod's entry may be
	// correlated with a mirror pod (Copilot #1165 4797717616): an ordinary
	// pod's name may be reused by a pod that claims its UID as a mirror.
	Static bool
}

// gatePod is an NRI-joined pod in the gate's set.
type gatePod struct {
	sandbox gateSandbox
	// sandboxes are the pod's live joined sandbox IDs (Selected or
	// Unselected), each with its own pod cgroup. Only these count for "the
	// pod's last sandbox".
	sandboxes map[string]uint64
	// plan and seq are the newest classification the gate holds for the
	// pod (a mark's plan; empty for an Unselected join or after an
	// unmark). An NRI-only pod (one the API path never lists) keeps this
	// plan until the next NRI event: the refresh never sends it at a newer
	// sequence (see merge), so S5 must reclassify such pods.
	plan sandboxpolicy.Plan
	seq  sandboxpolicy.Seq
	// unmarked: an UnmarkPod at unmarkSeq completed and no mark, and no
	// refresh bind at a sequence not older (merge), followed.
	unmarked  bool
	unmarkSeq sandboxpolicy.Seq
	// marked are the cgroups the gate's marks of this entry were written
	// to (distinct, the newest last, never truncated): a mark on 77
	// may hold the pod after a newer join on 88 whose mark the backend
	// refused, and after 77's sandbox is removed (Copilot #1165
	// 4796605626). ownersLocked names them; an accepted unmark clears them.
	marked []uint64
	// markedPaths are the cgroup paths of marked, for the pod index
	// (retainedBindings).
	markedPaths map[uint64]string
	// fresh: no classification was recorded yet (a new entry, or one that
	// a recreated sandbox restarted); the next one is taken whatever its
	// sequence.
	fresh bool
	// released: the pod's last sandbox is gone (ReleasePod). releasedAt
	// orders the release against a refresh (podGate.releases).
	released   bool
	releasedAt uint64
	// release is the last release job queued for the pod (a retried
	// removal waits for it).
	release *gateJob
	// releaseOwners are the cgroups the release unbinds (ownersLocked at
	// the release): a refresh may have moved the binding, in some sections
	// only (Copilot #1165 4796305718). afterBind's repeat uses them too.
	releaseOwners []uint64
	// releaseRetryAt and releaseRetries pace the retries of a failed
	// release kept in unreleased (retryUnreleasedLocked).
	releaseRetryAt time.Time
	releaseRetries int
	// commits counts the writes that may have changed the pod's plan in
	// the backend, each counted once it returned: a mark, an unmark, and a
	// refresh's bind that sent the pod (commitLocked). A hold's read-back
	// is current while it is unchanged (HoldUntilConfirmed).
	commits uint64
}

// commitStamp is a pod's commit count as a hold read it, with its entry.
type commitStamp struct {
	entry   *gatePod
	commits uint64
}

type tombstone struct {
	uid      types.UID
	cgroupID uint64
}

// gateJob is one unit of a pod's single-flight worker.
type gateJob struct {
	// key merges a retried request into the queued or running job with
	// the same key. An empty key is never merged (a release that must run
	// again after the running one).
	key string
	run func(ctx context.Context) gateResult
	// refuseBusy: the job (a mark, a hold or an unmark, which a handler
	// waits for) does not wait for writeMu while a section instance starts
	// (readLock): it fails with errRefreshBinding instead. A release waits
	// for writeMu as before.
	refuseBusy bool
	done       chan struct{}
	res        gateResult
	// queued is when the job was queued (set once, under podMu); started
	// is when its run began (UnixNano, 0: not yet), for the wait log.
	queued  time.Time
	started atomic.Int64
}

type gateResult struct {
	sections      []sandboxpolicy.PodSectionResult
	confirmations []sandboxpolicy.PodSectionConfirmation
	err           error
	// stamp is the pod's commit count just before a hold's read-back.
	stamp commitStamp
}

// podWorker runs one pod's jobs in order, one at a time.
type podWorker struct {
	queue   []*gateJob
	current *gateJob
}

// podGate is the start gate's single writer: the set of NRI-joined pods, the
// sandbox tombstones, and a single-flight worker per pod that makes the
// backend calls (MarkPod, EnsurePodBound with ConfirmPod, UnmarkPod,
// ReleasePod). A handler waits for its job until its work deadline and then
// abandons it: the worker goes on, and its write applies when its sequence is
// still current (the backend orders it); the deadline only governs the
// reply.
//
// podMu guards only the set, the tombstones and the queues: no backend call
// and no wait runs under it.
type podGate struct {
	backend gateBackend
	// ctx is the workers' context: they outlive the handlers; close
	// cancels it.
	ctx    context.Context
	cancel context.CancelFunc
	// gone is the cgroup-gone proof (by cgroup ID), or nil. notePath, when
	// set, gives the proof a cgroup's path for its live veto (the checker's
	// notePath).
	gone     func(uint64) bool
	notePath func(id uint64, path string)

	podMu      sync.Mutex
	pods       map[types.UID]*gatePod
	tombstones map[string]tombstone
	tombOrder  []string
	workers    map[types.UID]*podWorker
	// releases counts the releases; a refresh compares it before and
	// after its BindPodsAt.
	releases uint64
	// releasedOrder are the released entries that track no cgroup (prune
	// never drops them), oldest first; bounded by maxTombstones.
	releasedOrder []releasedEntry
	closed        bool
	running       sync.WaitGroup
	// writeMu orders the refresh's write against the workers' (Copilot
	// #1165 4790513541): a refresh holds it from its pod cgroup lookup to
	// its afterBind (Service.bindPodPlans), a worker job holds it shared.
	// So a refresh's snapshot of a pod is written before any lifecycle
	// write decided after it (a release, a new sandbox's mark), never over
	// one. Taken before podMu, never under it. A refresh takes it with
	// lockRefresh; a mark or hold job with readLock.
	writeMu sync.RWMutex
	// refreshSince is when the refresh asked for writeMu (UnixNano; 0:
	// none wants or holds it). Set before writeMu.Lock, cleared after
	// writeMu.Unlock (lockRefresh, unlockRefresh), for the hold log.
	refreshSince atomic.Int64
	// refreshRefused counts the jobs readLock refused since the last
	// unlockRefresh; refusedTotal all of them (logged by unlockRefresh).
	refreshRefused, refusedTotal atomic.Uint64
	// sent are the pods a refresh sent with a plan (merge), by pod UID, with
	// the cgroups sent (distinct, the newest last, never truncated):
	// a refresh may move a pod's binding to another cgroup, in some
	// sections only, so each may hold it (ownersLocked). With the gate's
	// own marks, these are the pods whose binding an authoritative
	// Unselected classification unmarks (unmarkDeselected; owner batch 8,
	// Copilot #1165 4790513686). An entry goes when an unmark is accepted,
	// when the pod is released, or when its cgroups are proven gone.
	sent map[types.UID][]uint64
	// ownerAt is when each cgroup of sent and of an entry's marked was last
	// recorded (ownerGen, counted up on every record), by pod: an accepted
	// unmark retires only the cgroups it covered that no later mark or
	// refresh recorded again (CodeRabbit #1165 4803927724).
	ownerAt  map[types.UID]map[uint64]uint64
	ownerGen uint64
	// unreleased are released entries whose release has not succeeded
	// (gatePod.releasePending) that a new sandbox's join replaced: the
	// backend may still hold their release owners, so the pod index keeps
	// them (CodeRabbit #1165 4806793392). One goes when its release
	// succeeds or prune proves its cgroups gone.
	unreleased map[types.UID][]*gatePod
	// now is the clock of the unreleased retries (replaced in tests).
	now func() time.Time
	// writing counts, by pod UID, the writes that may change the pod's
	// plan in the backend and have started but not returned: a refresh's
	// bind of the pod (beginWrites, endWrites), a mark or an unmark job.
	// A hold that ends unconfirmed refuses its last read-back while one
	// is outstanding (PR #1231 Copilot 4811942032): a call can replace
	// the pod's mark and then block on another pod or section. An entry
	// goes when its count returns to 0.
	writing map[types.UID]int
}

type releasedEntry struct {
	uid types.UID
	e   *gatePod
}

func newPodGate(ctx context.Context, backend gateBackend, gone func(uint64) bool) *podGate {
	ctx, cancel := context.WithCancel(ctx)
	return &podGate{backend: backend, ctx: ctx, cancel: cancel, gone: gone, pods: map[types.UID]*gatePod{}, tombstones: map[string]tombstone{}, workers: map[types.UID]*podWorker{}, sent: map[types.UID][]uint64{}, ownerAt: map[types.UID]map[uint64]uint64{}, now: time.Now}
}

// classificationPlan is the pod plan of a Selected classification: the
// section plans' policies, merged by UID, so every section finds its part
// (the section plans hold one section each).
func classificationPlan(c sandboxpolicy.PodClassification) sandboxpolicy.Plan {
	names := make([]string, 0, len(c.Sections))
	for name := range c.Sections {
		names = append(names, name)
	}
	slices.Sort(names)
	var plan sandboxpolicy.Plan
	at := map[types.UID]int{}
	for _, name := range names {
		for _, p := range c.Sections[name].Plan.Policies {
			i, ok := at[p.Identity.UID]
			if !ok {
				at[p.Identity.UID] = len(plan.Policies)
				plan.Policies = append(plan.Policies, p)
				continue
			}
			q := &plan.Policies[i]
			if p.Privilege != nil {
				q.Privilege = p.Privilege
			}
			if p.Network != nil {
				q.Network = p.Network
			}
			if p.File != nil {
				q.File = p.File
			}
		}
		// The section's start-gate pending class (an Audit policy with an
		// enforce override is Strict) rides on the plan: the backend reads
		// it for the mark and the confirmation (Copilot #1165 4792384813,
		// rev-b MERGE-1).
		for section, strict := range c.Sections[name].Plan.GateStrict {
			if strict {
				if plan.GateStrict == nil {
					plan.GateStrict = map[string]bool{}
				}
				plan.GateStrict[section] = true
			}
		}
	}
	return plan
}

// replyError strips context errors from err's chain: the text stays, the
// identity goes (see errWorkDeadline). An ErrStaleSequence keeps its
// identity: the handler retries on it.
func replyError(err error) error {
	if err == nil || (!errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)) {
		return err
	}
	if errors.Is(err, sandboxpolicy.ErrStaleSequence) {
		return errors.Join(sandboxpolicy.ErrStaleSequence, errors.New(err.Error()))
	}
	return errors.New(err.Error())
}

func replySections(in []sandboxpolicy.PodSectionResult) []sandboxpolicy.PodSectionResult {
	out := slices.Clone(in)
	for i := range out {
		out[i].Err = replyError(out[i].Err)
	}
	return out
}

// notePathLocked hands a cgroup's path to the gone proof's live veto.
// Runs under podMu (notePath takes only the checker's own lock).
func (g *podGate) notePathLocked(id uint64, path string) {
	if g.notePath != nil && id != 0 && path != "" {
		g.notePath(id, path)
	}
}

// tombstonedLocked reports whether sandboxID was removed. Runs under podMu.
func (g *podGate) tombstonedLocked(sandboxID string) bool {
	_, ok := g.tombstones[sandboxID]
	return ok
}

// enqueueLocked adds job to the pod's worker, or returns the queued or
// running job with the same key (a retried handler joins the work in
// flight). Runs under podMu.
func (g *podGate) enqueueLocked(uid types.UID, job *gateJob) *gateJob {
	if g.closed {
		job.done = make(chan struct{})
		job.res = gateResult{err: errGateClosed}
		close(job.done)
		return job
	}
	w := g.workers[uid]
	if w == nil {
		w = &podWorker{}
		g.workers[uid] = w
		g.running.Add(1)
		go g.drain(uid, w)
	}
	if job.key != "" {
		if w.current != nil && w.current.key == job.key {
			return w.current
		}
		for _, queued := range w.queue {
			if queued.key == job.key {
				return queued
			}
		}
	}
	job.done = make(chan struct{})
	job.queued = time.Now()
	w.queue = append(w.queue, job)
	return job
}

// drain runs the pod's jobs until its queue is empty.
func (g *podGate) drain(uid types.UID, w *podWorker) {
	defer g.running.Done()
	for {
		g.podMu.Lock()
		if len(w.queue) == 0 {
			w.current = nil
			delete(g.workers, uid)
			g.podMu.Unlock()
			return
		}
		job := w.queue[0]
		w.queue = w.queue[1:]
		w.current = job
		g.podMu.Unlock()
		if err := g.readLock(job); err != nil {
			job.res = gateResult{err: err} // not run: nothing written
		} else {
			job.started.Store(time.Now().UnixNano())
			job.res = job.run(g.ctx)
			g.writeMu.RUnlock()
		}
		// A finished job is no longer current before its waiters see it
		// done: enqueueLocked joins a request only to a job that has not
		// finished, so a retry after a finished job runs again instead of
		// taking that job's old result.
		g.podMu.Lock()
		w.current = nil
		g.podMu.Unlock()
		close(job.done)
	}
}

// readLock takes writeMu shared for job. A refuseBusy job never blocks in
// RLock: it tries again (1 ms, doubling up to refreshPollMax), and returns
// errRefreshBinding without the lock while a writer wants or holds writeMu
// (a writer that waits blocks new readers too) and a section instance
// starts (sectionStarting): the refresh may be waiting for that start, which
// can outlast the handler's budget. A refresh that is only slow is waited
// for, as before (the handler's await bounds the handler). Lock order is
// unchanged: writeMu, then the backend's locks; podMu is not held here.
func (g *podGate) readLock(job *gateJob) error {
	if !job.refuseBusy {
		g.writeMu.RLock()
		return nil
	}
	for pause := time.Millisecond; ; pause = min(2*pause, refreshPollMax) {
		if g.writeMu.TryRLock() {
			return nil
		}
		if g.sectionStarting() {
			g.refreshRefused.Add(1)
			g.refusedTotal.Add(1)
			return errRefreshBinding
		}
		time.Sleep(pause)
	}
}

// sectionStarting reports whether a section's instance start holds that
// section's lock (sandboxpolicy.SectionStarter; a backend without it: no).
func (g *podGate) sectionStarting() bool {
	st, ok := g.backend.(sandboxpolicy.SectionStarter)
	return ok && st.Starting()
}

// lockRefresh takes writeMu for a refresh (Service.bindPodPlans) and
// records when it asked; unlockRefresh gives it up and logs how long the
// refresh wanted and held it, and how many jobs readLock refused meanwhile
// (Debug; Info from refreshGrace or with a refusal). One refresh at a time
// (the service's loop).
func (g *podGate) lockRefresh() {
	g.refreshSince.Store(time.Now().UnixNano())
	g.writeMu.Lock()
}

func (g *podGate) unlockRefresh() {
	g.writeMu.Unlock()
	since := g.refreshSince.Swap(0)
	refused := g.refreshRefused.Swap(0)
	held := time.Duration(0)
	if since != 0 {
		held = time.Since(time.Unix(0, since))
	}
	log := logger.L().Debug
	if held >= refreshGrace || refused > 0 {
		log = logger.L().Info
	}
	log("sandbox start gate refresh held the write lock", helpers.String("held", held.String()),
		helpers.Int("refusedJobs", int(refused)), helpers.Int("refusedTotal", int(g.refusedTotal.Load())))
}

// await waits for job until deadline or the handler's ctx ends, and logs
// how long it waited and why it stopped (logWait). A refuseBusy job (a
// mark, a hold or an unmark) still queued behind another job of its pod
// refreshGrace after the wait began, while a section instance starts
// (sectionStarting, checked every refreshPollMax), is taken off the queue
// unrun and answers errQueuedDuringStart: the job ahead may be a release,
// which readLock never refuses and which can wait for the start
// (awaitRelease stops waiting for it then). A job taken off is done for
// every waiter that joined it, as with readLock's refusal.
func (g *podGate) await(ctx context.Context, uid types.UID, job *gateJob, deadline time.Time) (gateResult, error) {
	began := time.Now()
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	var poll <-chan time.Time
	if job.refuseBusy {
		tick := time.NewTicker(refreshPollMax)
		defer tick.Stop()
		poll = tick.C
	}
	for {
		select {
		case <-job.done:
			logWait(job, began, "job done", resultReason(job.res))
			return job.res, nil
		case <-timer.C:
			logWait(job, began, "work deadline", errWorkDeadline.Error())
			return gateResult{}, errWorkDeadline
		case <-ctx.Done():
			logWait(job, began, "handler gone", errHandlerGone.Error())
			return gateResult{}, errHandlerGone
		case <-poll:
			if time.Since(began) >= refreshGrace && g.sectionStarting() && g.unqueue(uid, job) {
				logWait(job, began, "not run", errQueuedDuringStart.Error())
				return job.res, nil
			}
		}
	}
}

// unqueue takes job off its pod's queue when the worker has not taken it
// yet, with errQueuedDuringStart as its result, and reports whether it did.
// A job the worker took (running, or refused by readLock) is left to it.
func (g *podGate) unqueue(uid types.UID, job *gateJob) bool {
	g.podMu.Lock()
	defer g.podMu.Unlock()
	w := g.workers[uid]
	if w == nil {
		return false
	}
	i := slices.Index(w.queue, job)
	if i < 0 {
		return false
	}
	w.queue = slices.Delete(w.queue, i, i+1)
	g.refusedTotal.Add(1)
	job.res = gateResult{err: errQueuedDuringStart}
	close(job.done)
	return true
}

// logWait logs a handler's wait for job: how long, why it ended, and where
// the job was (queued behind another job or podGate.writeMu, or running a
// backend call). Debug, or Info from slowWait.
func logWait(job *gateJob, began time.Time, outcome, reason string) {
	waited := time.Since(began)
	stage := "queued, not started"
	if at := job.started.Load(); at != 0 {
		stage = "running for " + time.Since(time.Unix(0, at)).String()
		if !job.queued.IsZero() {
			stage += " after " + time.Unix(0, at).Sub(job.queued).String() + " queued"
		}
	}
	log := logger.L().Debug
	if waited >= slowWait {
		log = logger.L().Info
	}
	log("sandbox start gate wait", helpers.String("job", job.key), helpers.String("waited", waited.String()),
		helpers.String("outcome", outcome), helpers.String("reason", reason), helpers.String("stage", stage))
}

// resultReason is a job result's first error, or "ok".
func resultReason(res gateResult) string {
	if res.err != nil {
		return res.err.Error()
	}
	for _, r := range res.sections {
		if r.Err != nil {
			return r.Section + ": " + r.Err.Error()
		}
	}
	return "ok"
}

// JoinAndMark joins a Selected pod's sandbox to the set and writes its
// pending mark (PodGate.MarkPod) at the classification's sequence. It
// returns each section's result, or an error when no result came: a
// tombstoned sandbox, a pod that is not Selected, or the deadline (the mark
// still goes on). A section result of sandboxpolicy.ErrStaleSequence means
// a newer classification wrote the pod: the caller classifies again (a
// fresh capture) and retries once.
func (g *podGate) JoinAndMark(ctx context.Context, sb gateSandbox, c sandboxpolicy.PodClassification, deadline time.Time) ([]sandboxpolicy.PodSectionResult, error) {
	if deadline.IsZero() {
		return nil, errNoWorkDeadline
	}
	if c.Class != sandboxpolicy.PodSelected || len(c.Sections) == 0 {
		return nil, errNotSelected
	}
	plan := classificationPlan(c)
	g.podMu.Lock()
	if g.tombstonedLocked(sb.SandboxID) {
		g.podMu.Unlock()
		return nil, errSandboxRemoved
	}
	// The sandbox counts for "the pod's last sandbox" even when its cgroup
	// is not resolved: otherwise an old sandbox's removal would release a
	// pod this sandbox keeps alive (S3 review v2 N1).
	p := g.joinLocked(sb)
	if sb.CgroupID == 0 {
		g.podMu.Unlock()
		return nil, errNoCgroup
	}
	g.notePathLocked(sb.CgroupID, sb.CgroupPath)
	p.marked = appendOwner(p.marked, sb.CgroupID)
	g.noteOwnerLocked(sb.UID, sb.CgroupID)
	if p.markedPaths == nil {
		p.markedPaths = map[uint64]string{}
	}
	p.markedPaths[sb.CgroupID] = sb.CgroupPath
	maps.DeleteFunc(p.markedPaths, func(id uint64, _ string) bool { return !slices.Contains(p.marked, id) })
	if p.fresh || c.Seq.Compare(p.seq) == sandboxpolicy.SeqNewer || c.Seq.Compare(p.seq) == sandboxpolicy.SeqEqual {
		p.sandbox, p.plan, p.seq, p.unmarked, p.fresh = sb, plan, c.Seq, false, false
	}
	pod := sandboxpolicy.PodBinding{PodUID: sb.UID, Namespace: sb.Namespace, PodName: sb.Name, CgroupID: sb.CgroupID, CgroupPath: sb.CgroupPath, Plan: plan}
	seq := c.Seq
	job := g.enqueueLocked(sb.UID, &gateJob{
		key:        fmt.Sprintf("mark/%s/%d/%d/%d/%s", sb.SandboxID, sb.CgroupID, seq.Config, seq.Input, planKey(c)),
		refuseBusy: true,
		run: func(ctx context.Context) gateResult {
			// A worker for a sandbox removed meanwhile never marks it again:
			// tombstoned, or no longer a live joined sandbox of the pod's
			// entry with this cgroup (prune may have dropped its tombstone
			// once the cgroup was proven gone: CodeRabbit #1165 4806793378).
			g.podMu.Lock()
			p := g.pods[sb.UID]
			cgroup, joined := uint64(0), false
			if p != nil && !p.released {
				cgroup, joined = p.sandboxes[sb.SandboxID]
			}
			removed := g.tombstonedLocked(sb.SandboxID) || !joined || cgroup != sb.CgroupID
			if !removed {
				g.beginWriteLocked(sb.UID)
			}
			g.podMu.Unlock()
			if removed {
				return gateResult{err: errSandboxRemoved}
			}
			defer g.writeDone(sb.UID) // also when MarkPod panics
			return gateResult{sections: g.backend.MarkPod(ctx, pod, seq)}
		},
	})
	g.podMu.Unlock()
	res, err := g.await(ctx, sb.UID, job, deadline)
	if err != nil {
		return nil, err
	}
	return replySections(res.sections), replyError(res.err)
}

// joinLocked records sb as a live joined sandbox of its pod and returns the
// pod's entry. A new pod, or a recreated sandbox of a released one, starts
// fresh (ReleasePod forgot the pod's order in the backend): its entry has
// no plan and fresh set. Runs under podMu.
func (g *podGate) joinLocked(sb gateSandbox) *gatePod {
	p := g.pods[sb.UID]
	if p == nil || p.released {
		// Only an entry with a cgroup may hold a binding the index needs.
		if p != nil && p.releasePending() && len(p.cgroups()) > 0 {
			if g.unreleased == nil {
				g.unreleased = map[types.UID][]*gatePod{}
			}
			g.unreleased[sb.UID] = append(g.unreleased[sb.UID], p)
		}
		p = &gatePod{sandbox: sb, sandboxes: map[string]uint64{}, fresh: true}
		g.pods[sb.UID] = p
	}
	p.sandboxes[sb.SandboxID] = sb.CgroupID
	return p
}

// JoinUnselected joins a sandbox that the classification found Unselected
// (or exempt): it records the sandbox, so that "the pod's last sandbox" is
// counted over every sandbox of the pod, and writes nothing to the backend.
// S5 calls it (or JoinAndMark) for every sandbox it learns about:
// RunPodSandbox and Synchronize. A pod that is not joined has nothing the
// gate wrote, and its sandbox's removal releases nothing (ReleaseSandbox).
func (g *podGate) JoinUnselected(sb gateSandbox) error {
	g.podMu.Lock()
	defer g.podMu.Unlock()
	if g.tombstonedLocked(sb.SandboxID) {
		return errSandboxRemoved
	}
	// A sandbox whose cgroup is not resolved (0) is recorded too: it counts
	// for "the pod's last sandbox" (S3 review v2 N1).
	// An unresolved sandbox never replaces a known cgroup (S3 review v3
	// R1): the release and the gone proof need it. (JoinAndMark returns
	// before it updates p.sandbox when the cgroup is 0.)
	if p := g.joinLocked(sb); p.fresh && (sb.CgroupID != 0 || p.sandbox.CgroupID == 0) {
		p.sandbox = sb
	}
	g.notePathLocked(sb.CgroupID, sb.CgroupPath)
	return nil
}

// planKey identifies a classification's section plans (their digests).
func planKey(c sandboxpolicy.PodClassification) string {
	names := make([]string, 0, len(c.Sections))
	for name := range c.Sections {
		names = append(names, name)
	}
	slices.Sort(names)
	key := ""
	for _, name := range names {
		key += name + "=" + c.Sections[name].Digest + ";"
	}
	// The digests cover the policies only: the pending class (GateStrict)
	// is part of the key too, so a Strict mark never joins an Audit one.
	for _, section := range slices.Sorted(maps.Keys(classificationPlan(c).GateStrict)) {
		key += "strict:" + section + ";"
	}
	return key
}

// HoldUntilConfirmed is the create hold: it moves the pod to its record's
// plan's slot (PodGate.EnsurePodBound) and reads back each section against
// the caller's own classification (PodGate.ConfirmPod), again every
// holdRetry, until every section is Confirmed or the deadline passes. A
// read-back is current while no write that may change the pod's plan (a
// refresh's bind, a mark or an unmark: gatePod.commits) landed after it,
// none is still outstanding (podGate.writing: it may already have replaced
// the mark), and the pod was not released. It returns an all-Confirmed
// read-back only while it is current, and reads again otherwise (PR #1231
// Copilot 4812211330). At the deadline it returns the last read-back with
// errWorkDeadline (joined with the last bind errors), or none, with
// errCommittedAfterRead, when that read-back is not current. The caller
// decides from the confirmations (a Strict create needs Confirmed,
// or Pending with Strict).
func (g *podGate) HoldUntilConfirmed(ctx context.Context, uid types.UID, sandboxID string, c sandboxpolicy.PodClassification, deadline time.Time) ([]sandboxpolicy.PodSectionConfirmation, error) {
	if deadline.IsZero() {
		return nil, errNoWorkDeadline
	}
	if c.Class != sandboxpolicy.PodSelected || len(c.Sections) == 0 {
		return nil, errNotSelected
	}
	plan := classificationPlan(c)
	key := fmt.Sprintf("hold/%s/%s", sandboxID, planKey(c))
	var last []sandboxpolicy.PodSectionConfirmation
	var stamp commitStamp
	var bindErrs []error
	// unconfirmed ends the hold with the last read-back, or with none when
	// a write of the pod's plan landed after it (CodeRabbit #1176
	// 4810415638): the caller refuses then. The window is the pause
	// between two reads (holdRetry) plus one job.
	// current reports whether the last read-back is still the plan in
	// force: no write of the pod's plan landed after it or is running, and
	// the entry is the same, not released. Every return of a read-back
	// checks it (PR #1231 Copilot 4812211330).
	current := func() bool {
		g.podMu.Lock()
		defer g.podMu.Unlock()
		return g.pods[uid] == stamp.entry && stamp.entry != nil && !stamp.entry.released && stamp.entry.commits == stamp.commits && g.writing[uid] == 0
	}
	unconfirmed := func(err error) ([]sandboxpolicy.PodSectionConfirmation, error) {
		errs := append([]error{err}, bindErrs...)
		if last != nil && !current() {
			return nil, errors.Join(append([]error{errCommittedAfterRead}, errs...)...)
		}
		return last, errors.Join(errs...)
	}
	for {
		g.podMu.Lock()
		if g.tombstonedLocked(sandboxID) {
			g.podMu.Unlock()
			return nil, errSandboxRemoved
		}
		p := g.pods[uid]
		cgroupID, joined := uint64(0), false
		if p != nil && !p.released {
			cgroupID, joined = p.sandboxes[sandboxID]
		}
		if !joined {
			g.podMu.Unlock()
			return nil, errNotJoined
		}
		job := g.enqueueLocked(uid, &gateJob{key: key, refuseBusy: true, run: func(ctx context.Context) gateResult {
			g.podMu.Lock()
			removed := g.tombstonedLocked(sandboxID)
			g.podMu.Unlock()
			if removed {
				return gateResult{err: errSandboxRemoved}
			}
			bound := g.backend.EnsurePodBound(ctx, uid, plan)
			// Taken before the read-back: a write counted after it may
			// not be in it.
			g.podMu.Lock()
			stamp := commitStamp{entry: g.pods[uid]}
			if stamp.entry != nil {
				stamp.commits = stamp.entry.commits
			}
			g.podMu.Unlock()
			return gateResult{sections: bound, confirmations: g.backend.ConfirmPod(uid, cgroupID, plan), stamp: stamp}
		}})
		g.podMu.Unlock()
		res, err := g.await(ctx, uid, job, deadline)
		if err != nil {
			return unconfirmed(err)
		}
		if errors.Is(res.err, errRefreshBinding) || errors.Is(res.err, errQueuedDuringStart) {
			// The job did not run: refused with no read-back (never
			// admitted on an earlier one), naming a write that landed
			// after that read-back too.
			if last != nil && !current() {
				return nil, errors.Join(res.err, errCommittedAfterRead)
			}
			return nil, res.err
		}
		if res.err != nil {
			return nil, replyError(res.err)
		}
		last, stamp, bindErrs = res.confirmations, res.stamp, nil
		starting := false
		for _, r := range res.sections {
			if r.Err != nil {
				bindErrs = append(bindErrs, replyError(r.Err))
				starting = starting || errors.Is(r.Err, sandboxpolicy.ErrSectionStarting)
			}
		}
		// Confirmed is admitted only while it is still current; otherwise
		// it is read again after the pause, and at the deadline the hold
		// refuses (unconfirmed).
		if len(last) > 0 && !slices.ContainsFunc(last, func(c sandboxpolicy.PodSectionConfirmation) bool { return c.State != sandboxpolicy.PodSectionConfirmed }) && current() {
			return last, nil
		}
		if starting {
			// A section's instance is starting: its bind was not tried, and
			// the start can outlast the budget. Refused now, with no
			// read-back (never admitted on one), instead of at the deadline.
			return nil, errors.Join(append([]error{errSectionStarting}, bindErrs...)...)
		}
		wait := time.NewTimer(min(holdRetry, time.Until(deadline)))
		select {
		case <-wait.C:
		case <-ctx.Done():
			wait.Stop()
			return unconfirmed(errHandlerGone)
		}
		if !time.Now().Before(deadline) {
			return unconfirmed(errWorkDeadline)
		}
	}
}

// Unmark removes the pod's start gate binding because a classification at
// seq found it Unselected (PodGate.UnmarkPod). The pod stays in the set
// (only a tombstone, its last sandbox's removal or the cgroup-gone proof
// remove it); once the backend accepts the unmark, the entry has no plan.
// A retry whose UnmarkPod is refused as stale after an unmark at the same or
// a newer sequence completed is done, not failed (S2 review v6, note 1).
func (g *podGate) Unmark(ctx context.Context, sb gateSandbox, seq sandboxpolicy.Seq, deadline time.Time) error {
	if deadline.IsZero() {
		return errNoWorkDeadline
	}
	g.podMu.Lock()
	if g.tombstonedLocked(sb.SandboxID) {
		g.podMu.Unlock()
		return errSandboxRemoved
	}
	cgroups := g.ownersLocked(sb.UID, sb.CgroupID)
	if len(cgroups) == 0 {
		g.podMu.Unlock()
		return errNoCgroup
	}
	job := g.enqueueUnmarkLocked(sb.UID, cgroups, seq)
	g.podMu.Unlock()
	res, err := g.await(ctx, sb.UID, job, deadline)
	if err != nil {
		return err
	}
	return replyError(res.err)
}

// ownersLocked are the cgroups that may hold the pod's binding, the most
// likely first (Copilot #1165 4792384951): those the refresh sent, newest
// first (a move applies per section, and may fail in some), then the gate
// entry's own, then extra. Zero is left out. Runs under podMu.
func (g *podGate) ownersLocked(uid types.UID, extra uint64) []uint64 {
	var out []uint64
	add := func(id uint64) {
		if id != 0 && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	sent := g.sent[uid]
	for i := len(sent) - 1; i >= 0; i-- {
		add(sent[i])
	}
	if p := g.pods[uid]; p != nil && !p.released {
		for i := len(p.marked) - 1; i >= 0; i-- {
			add(p.marked[i])
		}
		add(p.sandbox.CgroupID)
	}
	add(extra)
	return out
}

// noteOwnerLocked records that id was just added to the pod's sent or
// marked (ownerAt). Runs under podMu.
func (g *podGate) noteOwnerLocked(uid types.UID, id uint64) {
	g.ownerGen++
	if g.ownerAt[uid] == nil {
		g.ownerAt[uid] = map[uint64]uint64{}
	}
	g.ownerAt[uid][id] = g.ownerGen
	g.trimOwnersLocked(uid)
}

// trimOwnersLocked keeps in ownerAt only the pod's cgroups still in sent or
// in its entry's marked. Runs under podMu.
func (g *podGate) trimOwnersLocked(uid types.UID) {
	at := g.ownerAt[uid]
	p := g.pods[uid]
	maps.DeleteFunc(at, func(id uint64, _ uint64) bool {
		return !slices.Contains(g.sent[uid], id) && (p == nil || !slices.Contains(p.marked, id))
	})
	if len(at) == 0 {
		delete(g.ownerAt, uid)
	}
}

// retireOwnersLocked removes from the pod's sent and marked the cgroups of
// an accepted unmark (covered) that nothing recorded after it was queued
// (at or before gen): a mark or a refresh queued after the unmark keeps its
// cgroup (CodeRabbit #1165 4803927724). Runs under podMu.
func (g *podGate) retireOwnersLocked(uid types.UID, covered []uint64, gen uint64) {
	at := g.ownerAt[uid]
	retired := func(id uint64) bool { return slices.Contains(covered, id) && at[id] <= gen }
	if sent := slices.DeleteFunc(g.sent[uid], retired); len(sent) == 0 {
		delete(g.sent, uid)
	} else {
		g.sent[uid] = sent
	}
	if p := g.pods[uid]; p != nil && !p.released {
		p.marked = slices.DeleteFunc(p.marked, retired)
		maps.DeleteFunc(p.markedPaths, func(id uint64, _ string) bool { return !slices.Contains(p.marked, id) })
	}
	g.trimOwnersLocked(uid)
}

// appendOwner moves (or adds) id to the end of owners. It never drops an
// owner (Copilot #1165 4797717492, 4799698476): any of them may still hold
// the binding. An owner goes only with an accepted unmark that covered it
// (retireOwnersLocked), a release, or its gone proof (prune), so the list
// is bounded by the pod's cgroups that may still exist.
func appendOwner(owners []uint64, id uint64) []uint64 {
	owners = slices.DeleteFunc(owners, func(o uint64) bool { return o == id })
	return append(owners, id)
}

// enqueueUnmarkLocked queues the pod's UnmarkPod at seq on its worker (the
// handlers' Unmark and the refresh's unmarkDeselected share it). It tries
// each of cgroups (ownersLocked) until one is accepted: a section whose
// record holds another cgroup refuses the call, a section with no record
// (or one an earlier call removed) accepts it, so an accepted call means no
// section holds the pod any more. Each section orders its own record, so
// every cgroup is tried. When none is accepted, the error is what the
// sections said about the cgroup their record holds (a stale refusal, an
// unbind error), not their refusals of the other cgroups (unmarkError).
// Runs under podMu.
func (g *podGate) enqueueUnmarkLocked(uid types.UID, cgroups []uint64, seq sandboxpolicy.Seq) *gateJob {
	gen := g.ownerGen
	return g.enqueueLocked(uid, &gateJob{
		key:        fmt.Sprintf("unmark/%v/%d/%d", cgroups, seq.Config, seq.Input),
		refuseBusy: true,
		run: func(ctx context.Context) gateResult {
			g.podMu.Lock()
			g.beginWriteLocked(uid)
			g.podMu.Unlock()
			err := func() error {
				defer g.writeDone(uid) // also when UnmarkPod panics
				return g.unmarkOwners(ctx, uid, cgroups, seq)
			}()
			g.podMu.Lock()
			defer g.podMu.Unlock()
			p := g.pods[uid]
			if err == nil {
				// Its binding is gone: the cgroups it covered have nothing
				// left to unmark, unless a later write recorded them again.
				g.retireOwnersLocked(uid, cgroups, gen)
			}
			switch {
			case p == nil || p.released:
			case err == nil:
				// Accepted: from now on the pod has no plan (merge never
				// sends it). A loosening takes a strictly newer sequence.
				if seq.Compare(p.seq) == sandboxpolicy.SeqNewer {
					p.plan, p.seq = sandboxpolicy.Plan{}, seq
				}
				// Recorded as done only while no mark is newer: a mark
				// queued after this unmark (JoinAndMark records its plan
				// first) must not be read as unmarked (Copilot #1165
				// 4790513478).
				if len(p.plan.Policies) == 0 && (!p.unmarked || seq.Compare(p.unmarkSeq) == sandboxpolicy.SeqNewer) {
					p.unmarked, p.unmarkSeq = true, seq
				}
			case sandboxpolicy.OnlyStale(err) && p.unmarked:
				if o := seq.Compare(p.unmarkSeq); o == sandboxpolicy.SeqEqual || o == sandboxpolicy.SeqOlder {
					err = nil // done: an unmark at this or a newer sequence completed
				}
			}
			return gateResult{err: err}
		},
	})
}

// unmarkOwners runs UnmarkPod for each of cgroups until one is accepted
// (enqueueUnmarkLocked), and returns nil or unmarkError's result.
func (g *podGate) unmarkOwners(ctx context.Context, uid types.UID, cgroups []uint64, seq sandboxpolicy.Seq) error {
	var tries []error
	for _, id := range cgroups {
		err := g.backend.UnmarkPod(ctx, uid, id, seq)
		if err == nil {
			return nil
		}
		tries = append(tries, err)
	}
	return unmarkError(tries)
}

// unmarkError joins the section errors of tries that are not "the record
// holds another cgroup" (node owner UnmarkPod): those come from the cgroup
// a section's record holds (Copilot #1165 review LOW-1), so an only-stale
// result keeps its meaning. When every one is a mismatch (a cgroup none of
// the tries named), the last try's error is returned.
func unmarkError(tries []error) error {
	if len(tries) == 0 {
		return nil
	}
	var relevant []error
	for _, err := range tries {
		leaves := []error{err}
		if joined, ok := err.(interface{ Unwrap() []error }); ok {
			leaves = joined.Unwrap() // one per section (SectionBackend.UnmarkPod)
		}
		for _, leaf := range leaves {
			if leaf != nil && !strings.Contains(leaf.Error(), recordHoldsOther) {
				relevant = append(relevant, leaf)
			}
		}
	}
	if len(relevant) == 0 {
		return tries[len(tries)-1]
	}
	return errors.Join(relevant...)
}

// recordHoldsOther is the node owner's UnmarkPod refusal of a cgroup its
// record does not hold ("its record holds cgroup X, not Y",
// igbackend/nodeowner.go).
const recordHoldsOther = "its record holds cgroup"

// retainedBindings are the pod cgroups whose binding the backend may still
// hold although a refresh does not send them: the cgroups sent and not yet
// retired (sent), and each live entry's own cgroup when it has a plan. An
// entry's binding is complete (its sandbox's names and path); a sent cgroup
// carries only its pod UID. Retired with sent and the entries: an accepted
// unmark, a release, the gone proof.
func (g *podGate) retainedBindings() map[uint64]sandboxpolicy.Binding {
	g.podMu.Lock()
	defer g.podMu.Unlock()
	out := map[uint64]sandboxpolicy.Binding{}
	for uid, ids := range g.sent {
		for _, id := range ids {
			out[id] = sandboxpolicy.Binding{CgroupID: id, PodUID: uid}
		}
	}
	for uid, p := range g.pods {
		sb := p.sandbox
		if p.released {
			// Its release has not removed the binding yet (queued, running
			// or failed): the backend may still hold every release owner
			// (Copilot #1165 4797717678). Kept until a release succeeds or
			// prune proves the cgroups gone.
			p.exportReleaseOwners(uid, out)
			continue
		}
		// Every cgroup a mark of the entry was written to may hold it (a
		// newer join's mark may have been refused: Copilot #1165
		// 4797461211), and its own sandbox's when it has a plan.
		for _, id := range p.marked {
			out[id] = sandboxpolicy.Binding{CgroupID: id, CgroupPath: p.markedPaths[id], PodUID: uid, Namespace: sb.Namespace, PodName: sb.Name}
		}
		if len(p.plan.Policies) > 0 && sb.CgroupID != 0 {
			out[sb.CgroupID] = sandboxpolicy.Binding{CgroupID: sb.CgroupID, CgroupPath: sb.CgroupPath, PodUID: uid, Namespace: sb.Namespace, PodName: sb.Name}
		}
	}
	for uid, olds := range g.unreleased {
		for _, p := range olds {
			p.exportReleaseOwners(uid, out)
		}
	}
	return out
}

// exportReleaseOwners adds to out the release owners of a released entry
// whose release is pending, with its identity; an identity already in out
// wins. Runs under podMu.
func (p *gatePod) exportReleaseOwners(uid types.UID, out map[uint64]sandboxpolicy.Binding) {
	if !p.released || !p.releasePending() {
		return
	}
	sb := p.sandbox
	for _, id := range p.releaseOwners {
		if _, ok := out[id]; ok {
			continue
		}
		path := p.markedPaths[id]
		if id == sb.CgroupID {
			path = sb.CgroupPath
		}
		out[id] = sandboxpolicy.Binding{CgroupID: id, CgroupPath: path, PodUID: uid, Namespace: sb.Namespace, PodName: sb.Name}
	}
}

// bindingFor is the identity of a cgroup a live or not yet released entry
// may hold (its sandbox's, or a marked one), for verdicts the service's
// index misses.
func (g *podGate) bindingFor(id uint64) (sandboxpolicy.Binding, bool) {
	if id == 0 {
		return sandboxpolicy.Binding{}, false
	}
	g.podMu.Lock()
	defer g.podMu.Unlock()
	for uid, p := range g.pods {
		sb := p.sandbox
		switch {
		case sb.CgroupID == id && (!p.released || p.releasePending()):
			return sandboxpolicy.Binding{CgroupID: id, CgroupPath: sb.CgroupPath, PodUID: uid, Namespace: sb.Namespace, PodName: sb.Name}, true
		case slices.Contains(p.marked, id) && (!p.released || p.releasePending()):
			return sandboxpolicy.Binding{CgroupID: id, CgroupPath: p.markedPaths[id], PodUID: uid, Namespace: sb.Namespace, PodName: sb.Name}, true
		}
	}
	for uid, olds := range g.unreleased {
		for _, p := range olds {
			out := map[uint64]sandboxpolicy.Binding{}
			p.exportReleaseOwners(uid, out)
			if b, ok := out[id]; ok {
				return b, true
			}
		}
	}
	return sandboxpolicy.Binding{}, false
}

// deselectCandidates are the pods that may hold a binding the gate wrote:
// those a refresh sent with a plan and no accepted unmark has removed since
// (sent), and the live entries with a plan of their own (a mark no refresh
// sent yet: Copilot #1165 4792384890).
//
// Each maps to the NRI identity of its live entry (the sandbox's namespace
// and name from the NRI payload), or to the zero identity for a pod only a
// refresh sent: only an NRI identity may be correlated with a mirror pod.
func (g *podGate) deselectCandidates() map[types.UID]nriIdentity {
	g.podMu.Lock()
	defer g.podMu.Unlock()
	out := make(map[types.UID]nriIdentity, len(g.sent))
	for uid := range g.sent {
		out[uid] = nriIdentity{}
	}
	for uid, p := range g.pods {
		if !p.released {
			if len(p.plan.Policies) > 0 {
				out[uid] = nriIdentity{}
			}
			if _, ok := out[uid]; ok {
				out[uid] = nriIdentity{Namespace: p.sandbox.Namespace, Name: p.sandbox.Name, Static: p.sandbox.Static}
			}
		}
	}
	return out
}

// nriIdentity is a pod's namespace and name as the NRI payload gave them.
type nriIdentity struct {
	Namespace, Name string
	// Static: the NRI payload marks the pod static (gateSandbox.Static).
	Static bool
}

// unmarkDeselected queues, without waiting, the UnmarkPod of a pod that an
// authoritative classification at seq found Unselected while it is still
// scheduled (owner batch 8, Copilot #1165 4790513686): the refresh's
// counterpart of Unmark. The backend orders it (a loosening applies only at
// a strictly newer sequence), so a mark or bind at a newer sequence wins
// whichever runs first. An entry whose plan is newer than seq, a released
// pod and a pod with no known cgroup are left alone.
func (g *podGate) unmarkDeselected(uid types.UID, seq sandboxpolicy.Seq) {
	g.podMu.Lock()
	defer g.podMu.Unlock()
	if p := g.pods[uid]; p != nil && (p.released || (len(p.plan.Policies) > 0 && seq.Compare(p.seq) != sandboxpolicy.SeqNewer)) {
		return
	}
	if cgroups := g.ownersLocked(uid, 0); len(cgroups) > 0 {
		g.enqueueUnmarkLocked(uid, cgroups, seq)
	}
}

// ReleaseSandbox is RemovePodSandbox: it tombstones the sandbox ID first, so
// no worker marks it again. When the sandbox was the pod's last live joined
// sandbox, it releases the pod (PodGate.ReleasePod, whatever the sequence)
// on the pod's worker, after any write in flight. A sandbox that never
// joined (an old sandbox the kubelet garbage-collects, one from before
// node-agent, or one S5 did not report) is only tombstoned: the gate wrote
// nothing for it, and releasing would unbind a live pod that another
// sandbox, or the API path, protects (S3 review v1 #1). A recreated sandbox
// has a new ID and starts fresh.
func (g *podGate) ReleaseSandbox(ctx context.Context, sb gateSandbox, deadline time.Time) error {
	if deadline.IsZero() {
		return errNoWorkDeadline
	}
	g.podMu.Lock()
	p := g.pods[sb.UID]
	cgroupID, joined := uint64(0), false
	if p != nil && !p.released {
		cgroupID, joined = p.sandboxes[sb.SandboxID]
	}
	retry := g.tombstonedLocked(sb.SandboxID)
	// A sandbox that never joined keeps its caller's cgroup, for the
	// gone proof that prunes the tombstone.
	g.tombstoneLocked(sb.SandboxID, sb.UID, cmp.Or(cgroupID, sb.CgroupID))
	if !joined {
		// A retried RemovePodSandbox (the runtime timed the first one out)
		// waits for the release the first one queued, while it is queued
		// or running (S3 review v2 N4). A finished release is not waited
		// for again: its result went to the first call, and S2 retries a
		// failed unbind at its next ready bindPods.
		var job *gateJob
		if retry && p != nil && p.released && p.release != nil {
			select {
			case <-p.release.done:
			default:
				job = p.release
			}
		}
		g.podMu.Unlock()
		if job == nil {
			return nil
		}
		return g.awaitRelease(ctx, job, deadline)
	}
	delete(p.sandboxes, sb.SandboxID)
	if len(p.sandboxes) > 0 {
		g.podMu.Unlock()
		return nil
	}
	// A sandbox whose cgroup was not resolved releases the pod's known one.
	p.sandbox.CgroupID = cmp.Or(cgroupID, p.sandbox.CgroupID)
	// Every cgroup that may hold the binding, before sent is forgotten.
	p.releaseOwners = g.ownersLocked(sb.UID, 0)
	g.releases++
	p.released, p.releasedAt = true, g.releases
	delete(g.sent, sb.UID) // the release removes its binding
	delete(g.ownerAt, sb.UID)
	job := g.enqueueReleaseLocked(sb.UID, p.releaseOwners, false)
	p.release = job
	if p.sandbox.CgroupID == 0 {
		g.retireReleasedLocked(releasedEntry{uid: sb.UID, e: p})
	}
	g.podMu.Unlock()
	return g.awaitRelease(ctx, job, deadline)
}

// awaitRelease waits for a release job until deadline, as await does, but
// once refreshGrace has passed it stops waiting while a section instance
// starts (sectionStarting, checked every refreshPollMax): a release is never
// refused (it only removes), and the handler is not held for a start that
// can outlast its budget. It then answers errReleaseNotAwaited; the job runs
// on (see that error). A release behind an ordinary slow refresh is awaited
// as before.
func (g *podGate) awaitRelease(ctx context.Context, job *gateJob, deadline time.Time) error {
	began := time.Now()
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	tick := time.NewTicker(refreshPollMax)
	defer tick.Stop()
	for {
		select {
		case <-job.done:
			logWait(job, began, "job done", resultReason(job.res))
			return replyError(job.res.err)
		case <-timer.C:
			logWait(job, began, "work deadline", errWorkDeadline.Error())
			return errWorkDeadline
		case <-ctx.Done():
			logWait(job, began, "handler gone", errHandlerGone.Error())
			return errHandlerGone
		case <-tick.C:
			if time.Since(began) >= refreshGrace && g.sectionStarting() {
				logWait(job, began, "release not awaited", errReleaseNotAwaited.Error())
				return errReleaseNotAwaited
			}
		}
	}
}

// enqueueReleaseLocked queues the pod's ReleasePod of each of owners (the
// cgroups that may hold its binding; none: whatever the pod holds). The
// node owner releases only a record on the cgroup it is given, so each
// section's record is released by the call that names its cgroup, and the
// result joins every call's error. A release is never merged into the
// running job: it may have deleted the record already, and a later write
// may have bound the pod again (S3 review v1 #2). again: a release that
// must run after every queued job too (afterBind). Runs under podMu.
func (g *podGate) enqueueReleaseLocked(uid types.UID, owners []uint64, again bool) *gateJob {
	if len(owners) == 0 {
		owners = []uint64{0}
	}
	owners = slices.Clone(owners)
	key := fmt.Sprintf("release/%v", owners)
	job := &gateJob{run: func(ctx context.Context) gateResult {
		var errs []error
		for _, id := range owners {
			errs = append(errs, g.backend.ReleasePod(ctx, uid, id))
		}
		return gateResult{err: errors.Join(errs...)}
	}}
	if !again {
		// A queued release that has not started yet runs after this
		// point: share it.
		if w := g.workers[uid]; w != nil {
			for _, queued := range w.queue {
				if queued.key == key {
					return queued
				}
			}
		}
	}
	job = g.enqueueLocked(uid, job)
	job.key = key
	return job
}

// retireReleasedLocked records a released entry that tracks no cgroup, and
// drops the oldest such entries beyond maxTombstones whose release is done
// (Copilot #1165 4790513803): prune can never prove them gone. A dropped
// entry is maxTombstones releases old; only an entry still released and
// still the pod's is dropped. Runs under podMu.
func (g *podGate) retireReleasedLocked(r releasedEntry) {
	g.releasedOrder = append(g.releasedOrder, r)
	for len(g.releasedOrder) > maxTombstones {
		old := g.releasedOrder[0]
		if old.e.release != nil {
			select {
			case <-old.e.release.done:
			default:
				return // its release is still queued or running: kept
			}
		}
		g.releasedOrder = g.releasedOrder[1:]
		if g.pods[old.uid] == old.e && old.e.released {
			delete(g.pods, old.uid)
		}
	}
}

// tombstoneLocked records a removed sandbox ID. Runs under podMu.
func (g *podGate) tombstoneLocked(sandboxID string, uid types.UID, cgroupID uint64) {
	if _, ok := g.tombstones[sandboxID]; ok {
		return
	}
	g.tombstones[sandboxID] = tombstone{uid: uid, cgroupID: cgroupID}
	g.tombOrder = append(g.tombOrder, sandboxID)
	for len(g.tombOrder) > maxTombstones {
		delete(g.tombstones, g.tombOrder[0])
		g.tombOrder = g.tombOrder[1:]
	}
}

// merge is bindPodPlans' set: pods from the API, with the NRI entries
// merged in, for BindPodsAt at seq.
//   - A released pod is left out: its last sandbox is gone, so the API path
//     must not bind it again (only a new sandbox's JoinAndMark does).
//   - An NRI pod the API path does not list (an informer miss, a failed
//     cgroup lookup) is added with its own plan, so its mark moves to its
//     slot (a same-plan bind is sequence-neutral), unless seq is newer than
//     the entry's: then the entry's plan may be older than one the backend
//     holds, and the pod is left out (missing never removes it).
//   - An entry with no plan (unmarked) is never added.
//
// It returns the releases counter for afterBind.
func (g *podGate) merge(pods []sandboxpolicy.PodBinding, seq sandboxpolicy.Seq, started func(types.UID, string) bool) ([]sandboxpolicy.PodBinding, uint64) {
	g.podMu.Lock()
	defer g.podMu.Unlock()
	out := make([]sandboxpolicy.PodBinding, 0, len(pods)+len(g.pods))
	listed := make(map[types.UID]bool, len(pods))
	for _, p := range pods {
		e := g.pods[p.PodUID]
		if e != nil && e.released {
			continue
		}
		// A refresh that binds the pod at a sequence not older than its
		// completed unmark may bind it again: a retry of that unmark is no
		// longer done (Copilot #1165 4790513478).
		if e != nil && e.unmarked && len(p.Plan.Policies) > 0 && seq.Compare(e.unmarkSeq) != sandboxpolicy.SeqOlder {
			e.unmarked = false
		}
		listed[p.PodUID] = true
		out = append(out, p)
	}
	for uid, e := range g.pods {
		if listed[uid] || e.released || len(e.plan.Policies) == 0 || seq.Compare(e.seq) == sandboxpolicy.SeqNewer {
			continue
		}
		out = append(out, sandboxpolicy.PodBinding{PodUID: uid, Namespace: e.sandbox.Namespace, PodName: e.sandbox.Name, CgroupID: e.sandbox.CgroupID, CgroupPath: e.sandbox.CgroupPath,
			Plan: e.plan, ContainersStarted: started != nil && started(uid, e.sandbox.CgroupPath)})
	}
	slices.SortFunc(out, func(a, b sandboxpolicy.PodBinding) int {
		switch {
		case a.PodUID < b.PodUID:
			return -1
		case a.PodUID > b.PodUID:
			return 1
		}
		return 0
	})
	for _, p := range out {
		if len(p.Plan.Policies) > 0 && p.CgroupID != 0 {
			g.sent[p.PodUID] = appendOwner(g.sent[p.PodUID], p.CgroupID)
			g.noteOwnerLocked(p.PodUID, p.CgroupID)
		}
	}
	return out, g.releases
}

// afterBind releases again every pod of sent that was released while the
// BindPodsAt that sent it ran (after releasesBefore): that call may have
// bound it again after its ReleasePod. It runs whatever BindPodsAt
// returned: an ErrStaleSequence never means nothing changed (S2 review v6,
// note 2).
func (g *podGate) afterBind(sent []sandboxpolicy.PodBinding, releasesBefore uint64) {
	g.podMu.Lock()
	defer g.podMu.Unlock()
	for _, p := range sent {
		// The bind returned: a hold's read-back taken before now may
		// predate the plan it committed (HoldUntilConfirmed).
		g.commitLocked(p.PodUID)
		if e := g.pods[p.PodUID]; e != nil && e.released && e.releasedAt > releasesBefore {
			// This call may have moved the binding to the cgroup it sent.
			owners := slices.Clone(e.releaseOwners)
			if p.CgroupID != 0 && !slices.Contains(owners, p.CgroupID) {
				owners = append(owners, p.CgroupID)
			}
			e.release = g.enqueueReleaseLocked(p.PodUID, owners, true)
		}
	}
}

// beginWrites records that a refresh's BindPodsAt of pods starts
// (podGate.writing); endWrites, called once it returned, ends them. The
// refresh calls them around its write (Service.bindGatePodPlans).
func (g *podGate) beginWrites(pods []sandboxpolicy.PodBinding) {
	g.podMu.Lock()
	defer g.podMu.Unlock()
	for _, p := range pods {
		g.beginWriteLocked(p.PodUID)
	}
}

func (g *podGate) endWrites(pods []sandboxpolicy.PodBinding) {
	g.podMu.Lock()
	defer g.podMu.Unlock()
	for _, p := range pods {
		g.endWriteLocked(p.PodUID)
	}
}

// writeDone ends a gate job's write of uid: it counts the commit, then
// ends the write, under one lock, so a hold never sees neither. The jobs
// defer it, so it runs on a panic too.
func (g *podGate) writeDone(uid types.UID) {
	g.podMu.Lock()
	defer g.podMu.Unlock()
	g.commitLocked(uid)
	g.endWriteLocked(uid)
}

// beginWriteLocked and endWriteLocked count one write of uid in and out
// (podGate.writing). Run under podMu.
func (g *podGate) beginWriteLocked(uid types.UID) {
	if g.writing == nil {
		g.writing = map[types.UID]int{}
	}
	g.writing[uid]++
}

func (g *podGate) endWriteLocked(uid types.UID) {
	if g.writing[uid] <= 1 {
		delete(g.writing, uid)
		return
	}
	g.writing[uid]--
}

// commitLocked counts a write that may have changed uid's plan in the
// backend, once it returned (gatePod.commits). Runs under podMu.
func (g *podGate) commitLocked(uid types.UID) {
	if p := g.pods[uid]; p != nil {
		p.commits++
	}
}

// prune removes the entries and tombstones whose cgroups are proven gone
// (by cgroup ID): an entry once every cgroup it tracks (its sandboxes' and
// its own) is gone. The proof is I/O: it runs outside podMu.
// It makes one check per distinct tracked ID on every gate refresh: up to
// the entries plus maxTombstones (S3 review v2 N7; many tombstones name a
// live pod's cgroup and stay). A performance note for S5/S9, not a
// correctness one.
func (g *podGate) prune() {
	g.podMu.Lock()
	g.retryUnreleasedLocked()
	g.podMu.Unlock()
	if g.gone == nil {
		return
	}
	g.podMu.Lock()
	g.trimUnreleasedLocked(nil)
	cgroups := map[uint64]bool{}
	for _, e := range g.pods {
		for _, id := range e.cgroups() {
			cgroups[id] = false
		}
	}
	for _, olds := range g.unreleased {
		for _, e := range olds {
			for _, id := range e.cgroups() {
				cgroups[id] = false
			}
		}
	}
	for _, t := range g.tombstones {
		cgroups[t.cgroupID] = false
	}
	for _, ids := range g.sent {
		for _, id := range ids {
			cgroups[id] = false
		}
	}
	g.podMu.Unlock()
	found := false
	for id := range cgroups {
		if id != 0 && g.gone(id) {
			cgroups[id], found = true, true
		}
	}
	if !found {
		return
	}
	g.podMu.Lock()
	defer g.podMu.Unlock()
	for uid, e := range g.pods {
		// A marked cgroup proven gone holds nothing any more (rev-b LOW-1).
		e.marked = slices.DeleteFunc(e.marked, func(id uint64) bool { return cgroups[id] })
		maps.DeleteFunc(e.markedPaths, func(id uint64, _ string) bool { return cgroups[id] })
		ids := e.cgroups()
		// A joined sandbox whose cgroup is not resolved may be live: it
		// keeps the entry (Copilot #1165 4790513599).
		all := len(ids) > 0 && !slices.Contains(slices.Collect(maps.Values(e.sandboxes)), 0)
		for _, id := range ids {
			all = all && cgroups[id]
		}
		if all {
			delete(g.pods, uid)
		}
	}
	kept := g.tombOrder[:0]
	for _, id := range g.tombOrder {
		if cgroups[g.tombstones[id].cgroupID] {
			delete(g.tombstones, id)
			continue
		}
		kept = append(kept, id)
	}
	g.tombOrder = kept
	for uid, ids := range g.sent {
		if ids = slices.DeleteFunc(ids, func(id uint64) bool { return cgroups[id] }); len(ids) == 0 {
			delete(g.sent, uid)
		} else {
			g.sent[uid] = ids
		}
	}
	for uid := range g.ownerAt {
		g.trimOwnersLocked(uid)
	}
	g.trimUnreleasedLocked(cgroups)
}

// Retries of a failed release kept in unreleased: the first at the next
// gate refresh (prune), then after unreleasedRetryMin, doubling up to
// unreleasedRetryMax, so a release that keeps failing never loops hot.
const (
	unreleasedRetryMin = 5 * time.Second
	unreleasedRetryMax = 5 * time.Minute
)

// retryUnreleasedLocked queues the release again of every unreleased entry
// whose last release failed and whose backoff passed (CodeRabbit #1165
// 4807244573): the retried removal finds the pod's new entry, so nothing
// else would. It releases only the owners the pod's live entry does not
// claim (its sandbox's, marked or sent cgroups): a new sandbox's binding on
// a reused cgroup is never released. The entry stays until its release
// succeeds or the gone proof (trimUnreleasedLocked). Runs under podMu (from
// prune, every gate refresh).
func (g *podGate) retryUnreleasedLocked() {
	now := g.now()
	for uid, olds := range g.unreleased {
		live := map[uint64]bool{}
		for _, id := range g.ownersLocked(uid, 0) {
			live[id] = true
		}
		for _, e := range olds {
			if e.release == nil || now.Before(e.releaseRetryAt) {
				continue
			}
			select {
			case <-e.release.done:
			default:
				continue // queued or running
			}
			if e.release.res.err == nil {
				continue // succeeded: trimmed
			}
			owners := slices.DeleteFunc(slices.Clone(e.releaseOwners), func(id uint64) bool { return live[id] })
			if len(owners) == 0 {
				continue // every owner is the live entry's now: kept until gone
			}
			e.releaseRetries++
			e.releaseRetryAt = now.Add(min(unreleasedRetryMin<<min(e.releaseRetries-1, 10), unreleasedRetryMax))
			e.release = g.enqueueReleaseLocked(uid, owners, true)
		}
	}
}

// trimUnreleasedLocked drops the unreleased entries whose release
// succeeded, and (gone given) those whose cgroups are all proven gone.
// Runs under podMu.
func (g *podGate) trimUnreleasedLocked(gone map[uint64]bool) {
	for uid, olds := range g.unreleased {
		olds = slices.DeleteFunc(olds, func(e *gatePod) bool {
			ids := e.cgroups()
			if !e.releasePending() || len(ids) == 0 {
				return true // released, or nothing it could hold (rev-c LOW)
			}
			all := gone != nil && len(ids) > 0
			for _, id := range ids {
				all = all && gone[id]
			}
			return all
		})
		if len(olds) == 0 {
			delete(g.unreleased, uid)
		} else {
			g.unreleased[uid] = olds
		}
	}
}

// cgroups are the pod cgroups the entry tracks.
// ID 0 (a sandbox whose cgroup was not resolved) is left out: it can never
// be proven gone, and while such a sandbox is joined prune keeps the entry.
// An entry that tracks no cgroup at all is never pruned; once released, it
// is retired by retireReleasedLocked.
func (e *gatePod) cgroups() []uint64 {
	var out []uint64
	// marked too: a cgroup only a mark holds keeps the entry, and its
	// owner, until it is proven gone (Copilot #1165 4796605626). And a
	// released entry's release owners: its index entries go with it.
	ids := append([]uint64{e.sandbox.CgroupID}, slices.Collect(maps.Values(e.sandboxes))...)
	ids = append(ids, e.releaseOwners...)
	for _, id := range append(ids, e.marked...) {
		if id != 0 && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// releasePending reports whether the entry's release has not succeeded:
// its job is queued, running, or failed. Runs under podMu.
func (e *gatePod) releasePending() bool {
	if e.release == nil {
		return false
	}
	select {
	case <-e.release.done:
		return e.release.res.err != nil
	default:
		return true
	}
}

// close stops the gate: no new job is queued, the workers' context is
// canceled, and it waits for the workers (each finishes its current job:
// the backend returns on the canceled context) until ctx ends. The
// service calls it before it closes the backend. Workers that have stopped
// are never reported as running, whatever ctx says (re-merge review v1 F3):
// a worker leaves workers, under podMu, after its last job, and none starts
// once the gate is closed.
func (g *podGate) close(ctx context.Context) error {
	g.stop()
	idle := func() bool {
		g.podMu.Lock()
		defer g.podMu.Unlock()
		return len(g.workers) == 0
	}
	if idle() {
		return nil
	}
	done := make(chan struct{})
	go func() {
		g.running.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		if idle() {
			return nil
		}
		return fmt.Errorf("start gate: workers still running at close: %w", ctx.Err())
	}
}

// stop queues no new job and cancels the workers' context, without waiting
// for them (close joins them). A worker that waits on its context holds
// writeMu shared, so the refresh it blocks can end only after stop
// (Copilot #1165 4792385009). Idempotent.
func (g *podGate) stop() {
	g.podMu.Lock()
	g.closed = true
	g.podMu.Unlock()
	g.cancel()
}

// wait waits for every worker to finish (tests).
func (g *podGate) wait() { g.running.Wait() }
