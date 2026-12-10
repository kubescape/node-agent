package integration

// fu1270 overrun (N5-DIAG): while a section's instance starts, the node
// owner answers the pod gate's calls with sandboxpolicy.ErrSectionStarting
// at once. The gate refuses with that reason in milliseconds, never with
// errWorkDeadline, and never admits on it.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"k8s.io/apimachinery/pkg/types"
)

// startingBackend answers as the node owner does while a section instance
// starts (lockUnlessStarting): its pod gate calls return at once with
// ErrSectionStarting, and ConfirmPod is Faulted with it. markStarting and
// bindStarting choose the calls that do.
type startingBackend struct {
	*fakeGateBackend
	markStarting, bindStarting bool
}

var errOwnerStarting = fmt.Errorf("privilege: %w", sandboxpolicy.ErrSectionStarting)

func (b *startingBackend) MarkPod(ctx context.Context, pod sandboxpolicy.PodBinding, seq sandboxpolicy.Seq) []sandboxpolicy.PodSectionResult {
	if !b.markStarting {
		return b.fakeGateBackend.MarkPod(ctx, pod, seq)
	}
	b.record("MarkPod " + string(pod.PodUID))
	return []sandboxpolicy.PodSectionResult{{Section: sandboxpolicy.SectionPrivilege, Strict: strictPlan(pod.Plan), Err: errOwnerStarting}}
}

func (b *startingBackend) EnsurePodBound(ctx context.Context, uid types.UID, plan sandboxpolicy.Plan) []sandboxpolicy.PodSectionResult {
	if !b.bindStarting {
		return b.fakeGateBackend.EnsurePodBound(ctx, uid, plan)
	}
	b.record("EnsurePodBound " + string(uid))
	return []sandboxpolicy.PodSectionResult{{Section: sandboxpolicy.SectionPrivilege, Strict: strictPlan(plan), Err: errOwnerStarting}}
}

func (b *startingBackend) ConfirmPod(uid types.UID, cgroupID uint64, plan sandboxpolicy.Plan) []sandboxpolicy.PodSectionConfirmation {
	if !b.bindStarting {
		return b.fakeGateBackend.ConfirmPod(uid, cgroupID, plan)
	}
	b.record("ConfirmPod " + string(uid))
	return []sandboxpolicy.PodSectionConfirmation{{Section: sandboxpolicy.SectionPrivilege, State: sandboxpolicy.PodSectionFaulted, Strict: strictPlan(plan), Reason: errOwnerStarting.Error()}}
}

// startingReply is how fast the gate must answer while a start runs; the
// work deadline is far later.
const startingReply = 100 * time.Millisecond

// TestPodGateMarkDuringStartIsRefusedByName: a mark during a start comes
// back at once with the section's ErrSectionStarting (identity kept for the
// plugin's mark judgment, which refuses any section error), not
// errWorkDeadline.
func TestPodGateMarkDuringStartIsRefusedByName(t *testing.T) {
	b := &startingBackend{fakeGateBackend: newFakeGateBackend(), markStarting: true}
	g := newPodGate(t.Context(), b, nil)
	c := selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce))
	began := time.Now()
	res, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), c, time.Now().Add(1750*time.Millisecond))
	if took := time.Since(began); took > startingReply {
		t.Fatalf("the mark took %s during a start", took)
	}
	if errors.Is(err, errWorkDeadline) || err != nil {
		t.Fatalf("JoinAndMark: %v, want the section's result", err)
	}
	if len(res) != 1 || !errors.Is(res[0].Err, sandboxpolicy.ErrSectionStarting) || !strings.Contains(res[0].Err.Error(), "section instance starting; retry") {
		t.Fatalf("results %+v, want the section refused with ErrSectionStarting", res)
	}
	g.wait()
}

// TestPodGateHoldDuringStartRefusesAtOnce: a create hold whose bind meets a
// start refuses at once with errSectionStarting and no read-back (nothing
// admits on it), not after retrying until its work deadline. Once the start
// is over, the same hold confirms.
func TestPodGateHoldDuringStartRefusesAtOnce(t *testing.T) {
	b := &startingBackend{fakeGateBackend: newFakeGateBackend()}
	g := newPodGate(t.Context(), b, nil)
	c := selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce))
	if _, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), c, soon()); err != nil {
		t.Fatal(err)
	}
	b.bindStarting = true // read by the worker only after this write (podMu)
	began := time.Now()
	confs, err := g.HoldUntilConfirmed(t.Context(), "pod-uid", "sb1", c, time.Now().Add(1750*time.Millisecond))
	if took := time.Since(began); took > startingReply {
		t.Fatalf("the hold took %s during a start", took)
	}
	if !errors.Is(err, sandboxpolicy.ErrSectionStarting) || !errors.Is(err, errSectionStarting) || errors.Is(err, errWorkDeadline) {
		t.Fatalf("hold: %v, want errSectionStarting and no errWorkDeadline", err)
	}
	if !strings.Contains(err.Error(), "section instance starting; retry") {
		t.Fatalf("the refusal does not say why: %v", err)
	}
	if confs != nil {
		t.Fatalf("a refused hold returned a read-back: %+v", confs)
	}
	if got := b.count("EnsurePodBound"); got != 1 {
		t.Fatalf("%d binds, want 1 (no retry loop during a start)", got)
	}
	g.wait()

	b.bindStarting = false
	confs, err = g.HoldUntilConfirmed(t.Context(), "pod-uid", "sb1", c, soon())
	if err != nil || len(confs) != 1 || confs[0].State != sandboxpolicy.PodSectionConfirmed {
		t.Fatalf("hold after the start: %+v %v, want Confirmed", confs, err)
	}
	g.wait()
}

// starter adds sandboxpolicy.SectionStarter to a gate backend: starting
// stands for a section instance start in progress.
type starter struct {
	gateBackend
	starting *atomic.Bool
}

func (s starter) Starting() bool { return s.starting.Load() }

// gateWithStarter is a pod gate over the fake whose backend reports
// starting.
func gateWithStarter(t *testing.T, b gateBackend) (*podGate, *atomic.Bool) {
	var starting atomic.Bool
	return newPodGate(t.Context(), starter{gateBackend: b, starting: &starting}, nil), &starting
}

// refreshReply bounds a refusal while a refresh holds writeMu during a
// start: polling slack only, far below the 1.75 s work budget.
const refreshReply = 100 * time.Millisecond

// TestPodGateRefreshDuringStartRefusesMarkHoldUnmark (fu1270 r2,
// N5-DIAG update): while a refresh's pod bind holds writeMu and a section
// instance starts (the refresh may be waiting for it), the mark, the hold
// and the unmark refuse at once with errRefreshBinding (wrapping
// ErrSectionStarting), write nothing and call no backend. Once the refresh
// gave writeMu up, they work.
func TestPodGateRefreshDuringStartRefusesMarkHoldUnmark(t *testing.T) {
	b := newFakeGateBackend()
	g, starting := gateWithStarter(t, b)
	c := selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce))
	fast := func(name string, call func() error) error {
		t.Helper()
		began := time.Now()
		err := call()
		if took := time.Since(began); took > refreshReply {
			t.Errorf("%s took %s during a refresh and a start", name, took)
		}
		if !errors.Is(err, errRefreshBinding) || !errors.Is(err, sandboxpolicy.ErrSectionStarting) || errors.Is(err, errWorkDeadline) {
			t.Errorf("%s: %v, want errRefreshBinding (ErrSectionStarting)", name, err)
		}
		return err
	}

	starting.Store(true)
	g.lockRefresh()
	fast("mark", func() error {
		res, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), c, time.Now().Add(1750*time.Millisecond))
		if res != nil {
			t.Errorf("a refused mark returned results %+v", res)
		}
		return err
	})
	if n := b.count("MarkPod"); n != 0 {
		t.Errorf("a refused mark called MarkPod %d times", n)
	}
	g.unlockRefresh()
	starting.Store(false)
	g.wait()
	if g.refreshSince.Load() != 0 {
		t.Fatal("the refresh's stamp outlived its unlock")
	}
	if _, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), c, soon()); err != nil {
		t.Fatalf("mark after the refresh: %v", err)
	}

	starting.Store(true)
	g.lockRefresh()
	fast("hold", func() error {
		confs, err := g.HoldUntilConfirmed(t.Context(), "pod-uid", "sb1", c, time.Now().Add(1750*time.Millisecond))
		if confs != nil {
			t.Errorf("a refused hold returned a read-back %+v", confs)
		}
		return err
	})
	fast("unmark", func() error {
		return g.Unmark(t.Context(), testSandbox("sb1"), sandboxpolicy.Seq{Config: 2, Input: 2}, time.Now().Add(1750*time.Millisecond))
	})
	if n := b.count("EnsurePodBound") + b.count("ConfirmPod") + b.count("UnmarkPod"); n != 0 {
		t.Errorf("refused jobs made %d backend calls", n)
	}
	if b.records["pod-uid"] == nil {
		t.Error("a refused unmark removed the mark")
	}
	g.unlockRefresh()
	starting.Store(false)
	g.wait()
	confs, err := g.HoldUntilConfirmed(t.Context(), "pod-uid", "sb1", c, soon())
	if err != nil || len(confs) != 1 || confs[0].State != sandboxpolicy.PodSectionConfirmed {
		t.Fatalf("hold after the refresh: %+v %v, want Confirmed", confs, err)
	}
	if err := g.Unmark(t.Context(), testSandbox("sb1"), sandboxpolicy.Seq{Config: 2, Input: 2}, soon()); err != nil {
		t.Fatalf("unmark after the refresh: %v", err)
	}
	g.wait()
}

// TestPodGateSlowRefreshIsWaitedFor (fu1270 r2, MEDIUM-2): a refresh that
// holds writeMu well past refreshGrace while no section starts (an
// ordinary slow refresh) does not refuse a create: the mark waits for it
// and then runs once and succeeds.
func TestPodGateSlowRefreshIsWaitedFor(t *testing.T) {
	b := newFakeGateBackend()
	g, _ := gateWithStarter(t, b)
	c := selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce))
	g.lockRefresh()
	time.AfterFunc(3*refreshGrace, g.unlockRefresh)
	res, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), c, soon())
	if err != nil || len(res) != 1 || res[0].Err != nil {
		t.Fatalf("mark behind a slow refresh: %+v %v", res, err)
	}
	if n := b.count("MarkPod"); n != 1 {
		t.Fatalf("MarkPod calls %d, want 1", n)
	}
	g.wait()
}

// TestPodGateRefreshEndRaceLosesNoMark: marks of many pods race the end of
// a start (then of the refresh that waited for it). Each is refused with no
// backend call while the start runs, or marks its pod with one MarkPod;
// retried until marked, every pod has exactly one MarkPod call and one
// record.
func TestPodGateRefreshEndRaceLosesNoMark(t *testing.T) {
	refusedTotal := 0
	for round := range 10 {
		b := newFakeGateBackend()
		g, starting := gateWithStarter(t, b)
		c := selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce))
		const pods = 12
		starting.Store(true)
		g.lockRefresh()
		startEnds := time.Duration(round) * 3 * time.Millisecond
		time.AfterFunc(startEnds, func() { starting.Store(false) })
		time.AfterFunc(startEnds+time.Duration(round%3)*5*time.Millisecond, g.unlockRefresh)
		var wg sync.WaitGroup
		refused := make([]int, pods)
		errs := make(chan error, pods)
		for n := range pods {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sb := gateSandbox{UID: types.UID(fmt.Sprintf("pod-%d", n)), Namespace: "ns", Name: fmt.Sprintf("pod-%d", n), SandboxID: fmt.Sprintf("sb-%d", n), CgroupID: uint64(100 + n), CgroupPath: fmt.Sprintf("/kubepods/pod%d", n)}
				for {
					res, err := g.JoinAndMark(t.Context(), sb, c, soon())
					if err == nil && len(res) == 1 && res[0].Err == nil {
						return
					}
					if !errors.Is(err, errRefreshBinding) {
						errs <- fmt.Errorf("pod %d: %+v %v", n, res, err)
						return
					}
					refused[n]++
				}
			}()
		}
		wg.Wait()
		g.wait()
		close(errs)
		for err := range errs {
			t.Error(err)
		}
		b.mu.Lock()
		for n := range pods {
			uid := types.UID(fmt.Sprintf("pod-%d", n))
			calls := 0
			for _, call := range b.calls {
				if strings.HasPrefix(call, "MarkPod "+string(uid)+" ") {
					calls++
				}
			}
			if r := b.records[uid]; r == nil || r.cgroup != uint64(100+n) || calls != 1 {
				t.Errorf("round %d pod %d: record %+v, %d MarkPod calls (refused %d times), want one", round, n, r, calls, refused[n])
			}
			refusedTotal += refused[n]
		}
		b.mu.Unlock()
	}
	if refusedTotal == 0 {
		t.Error("no mark met the start: the race was not exercised")
	}
}

// releaseGateBackend holds ReleasePod until release is closed.
type releaseGateBackend struct {
	*fakeGateBackend
	release chan struct{}
}

func (b *releaseGateBackend) ReleasePod(ctx context.Context, uid types.UID, cgroupID uint64) error {
	<-b.release
	return b.fakeGateBackend.ReleasePod(ctx, uid, cgroupID)
}

// TestPodGateReleaseNotAwaitedThenMarkRunsAfter (fu1270 r2, Q5): a release
// whose backend call does not return while a section starts is never
// refused, but it is awaited only about refreshGrace: RemovePodSandbox then
// answers "release queued, not awaited". A new sandbox of the same pod
// marked meanwhile runs after the release (the pod's worker is FIFO):
// ReleasePod returns before MarkPod is called, and the new mark is the pod's
// record.
func TestPodGateReleaseNotAwaitedThenMarkRunsAfter(t *testing.T) {
	b := &releaseGateBackend{fakeGateBackend: newFakeGateBackend(), release: make(chan struct{})}
	unblock := sync.OnceFunc(func() { close(b.release) })
	t.Cleanup(unblock) // a failed test leaves no worker blocked in ReleasePod
	g, starting := gateWithStarter(t, b)
	c := selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce))
	if _, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), c, soon()); err != nil {
		t.Fatal(err)
	}
	starting.Store(true)
	began := time.Now()
	err := g.ReleaseSandbox(t.Context(), testSandbox("sb1"), time.Now().Add(1750*time.Millisecond))
	starting.Store(false)
	if took := time.Since(began); took > refreshGrace+100*time.Millisecond {
		t.Fatalf("the release was awaited %s, want about refreshGrace", took)
	}
	if !errors.Is(err, errReleaseNotAwaited) || !strings.Contains(err.Error(), "release queued, not awaited") {
		t.Fatalf("release: %v, want errReleaseNotAwaited", err)
	}
	// A new sandbox of the pod (another cgroup) marks while the release
	// still runs.
	sb2 := testSandbox("sb2")
	sb2.CgroupID = 88
	type marked struct {
		res []sandboxpolicy.PodSectionResult
		err error
	}
	done := make(chan marked, 1)
	go func() {
		res, err := g.JoinAndMark(t.Context(), sb2, c, soon())
		done <- marked{res, err}
	}()
	waitQueuedKey(t, g, "pod-uid", "mark/sb2/")
	if n := b.count("MarkPod"); n != 1 {
		t.Fatalf("the new mark ran before the release returned (%d MarkPod calls)", n)
	}
	unblock()
	m := <-done
	if m.err != nil || len(m.res) != 1 || m.res[0].Err != nil {
		t.Fatalf("the new sandbox's mark: %+v %v", m.res, m.err)
	}
	g.wait()
	names := b.callNames()
	release, mark := slices.Index(names, "ReleasePod"), -1
	for i, name := range names {
		if name == "MarkPod" {
			mark = i
		}
	}
	if release < 0 || mark < release {
		t.Fatalf("calls %v: the release must run before the new mark", names)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if r := b.records["pod-uid"]; r == nil || r.cgroup != 88 {
		t.Fatalf("record %+v, want the new sandbox's mark on cgroup 88", r)
	}
}

// waitQueuedKey waits until a job whose key begins with prefix is in uid's
// worker queue (queued, not taken), or fails the test after 5 s.
func waitQueuedKey(t *testing.T, g *podGate, uid types.UID, prefix string) {
	t.Helper()
	until := time.Now().Add(5 * time.Second)
	for {
		g.podMu.Lock()
		w := g.workers[uid]
		queued := w != nil && slices.ContainsFunc(w.queue, func(j *gateJob) bool { return strings.HasPrefix(j.key, prefix) })
		g.podMu.Unlock()
		if queued {
			return
		}
		if time.Now().After(until) {
			t.Fatalf("no job %s* queued for %s", prefix, uid)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestPodGateMarkQueuedBehindAReleaseDuringStart (fu1270 CodeRabbit
// r4871329517): a release not awaited during a start stays first on the
// pod's worker. A new sandbox's mark queued behind it, while the start goes
// on, is taken off the queue about refreshGrace after its handler began
// waiting: it answers errQueuedDuringStart (ErrSectionStarting) at once, not
// at the work deadline, and MarkPod is never called for it, also after the
// release returns. The kubelet's retry after the start is marked.
func TestPodGateMarkQueuedBehindAReleaseDuringStart(t *testing.T) {
	b := &releaseGateBackend{fakeGateBackend: newFakeGateBackend(), release: make(chan struct{})}
	unblock := sync.OnceFunc(func() { close(b.release) })
	t.Cleanup(unblock)
	g, starting := gateWithStarter(t, b)
	c := selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce))
	if _, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), c, soon()); err != nil {
		t.Fatal(err)
	}
	starting.Store(true)
	if err := g.ReleaseSandbox(t.Context(), testSandbox("sb1"), soon()); !errors.Is(err, errReleaseNotAwaited) {
		t.Fatalf("release: %v, want errReleaseNotAwaited", err)
	}
	sb2 := testSandbox("sb2")
	sb2.CgroupID = 88
	began := time.Now()
	res, err := g.JoinAndMark(t.Context(), sb2, c, time.Now().Add(1750*time.Millisecond))
	if took := time.Since(began); took > refreshGrace+refreshReply {
		t.Errorf("the queued mark took %s during a start", took)
	}
	if res != nil || !errors.Is(err, errQueuedDuringStart) || !errors.Is(err, sandboxpolicy.ErrSectionStarting) || !strings.Contains(err.Error(), "section instance starting; retry") {
		t.Fatalf("mark queued behind the release during a start: %+v %v, want errQueuedDuringStart", res, err)
	}
	unblock()
	starting.Store(false)
	g.wait()
	if n := b.count("MarkPod"); n != 1 {
		t.Fatalf("the refused mark ran later (%d MarkPod calls)", n)
	}
	if res, err := g.JoinAndMark(t.Context(), sb2, c, soon()); err != nil || len(res) != 1 || res[0].Err != nil {
		t.Fatalf("the retry after the start: %+v %v", res, err)
	}
	g.wait()
	b.mu.Lock()
	defer b.mu.Unlock()
	if r := b.records["pod-uid"]; r == nil || r.cgroup != 88 {
		t.Fatalf("record %+v, want the retry's mark on cgroup 88", r)
	}
}

// pendingOnceBackend answers its first ConfirmPod Pending, and calls
// onFirst there (inside the hold's job).
type pendingOnceBackend struct {
	*fakeGateBackend
	calls   atomic.Int32
	onFirst func()
}

func (b *pendingOnceBackend) ConfirmPod(uid types.UID, cgroupID uint64, plan sandboxpolicy.Plan) []sandboxpolicy.PodSectionConfirmation {
	out := b.fakeGateBackend.ConfirmPod(uid, cgroupID, plan)
	if b.calls.Add(1) == 1 {
		for i := range out {
			out[i].State = sandboxpolicy.PodSectionPending
		}
		b.onFirst()
	}
	return out
}

// TestPodGateHoldQueuedDuringStartNamesTheLaterWrite (fu1270 cr5, revovr
// Y2): a hold whose first read-back was not Confirmed reads again after its
// pause, but its next job is queued behind a newer mark of the pod that is
// still writing (it waits, as a release not awaited may) while a section
// starts. The hold's job is taken off the queue: the hold refuses with no
// read-back, errQueuedDuringStart joined with errCommittedAfterRead (the
// last read-back is no longer the plan in force), not at the deadline.
func TestPodGateHoldQueuedDuringStartNamesTheLaterWrite(t *testing.T) {
	fb := newFakeGateBackend()
	b := &pendingOnceBackend{fakeGateBackend: fb}
	g, starting := gateWithStarter(t, b)
	c := selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce))
	if _, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), c, soon()); err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(gate) })
	t.Cleanup(unblock)
	fb.mu.Lock()
	fb.markGate = gate
	fb.mu.Unlock()
	marked := make(chan error, 1)
	b.onFirst = func() {
		// A newer mark of the pod, queued now (ahead of the hold's next
		// job), that will block in MarkPod.
		go func() {
			_, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), selected(sandboxpolicy.Seq{Config: 1, Input: 2}, gatePolicy("p1", api.ModeEnforce)), soon())
			marked <- err
		}()
		for until := time.Now().Add(5 * time.Second); time.Now().Before(until); time.Sleep(time.Millisecond) {
			g.podMu.Lock()
			w := g.workers["pod-uid"]
			queued := w != nil && slices.ContainsFunc(w.queue, func(j *gateJob) bool { return strings.HasPrefix(j.key, "mark/sb1/") })
			g.podMu.Unlock()
			if queued {
				return
			}
		}
	}
	starting.Store(true)
	began := time.Now()
	confs, err := g.HoldUntilConfirmed(t.Context(), "pod-uid", "sb1", c, time.Now().Add(1750*time.Millisecond))
	took := time.Since(began)
	unblock()
	starting.Store(false)
	if b.calls.Load() != 1 {
		t.Fatalf("%d read-backs, want 1 (the second job must not run)", b.calls.Load())
	}
	if confs != nil || !errors.Is(err, errQueuedDuringStart) || !errors.Is(err, errCommittedAfterRead) || !errors.Is(err, sandboxpolicy.ErrSectionStarting) {
		t.Fatalf("hold queued behind a write during a start: %+v %v, want errQueuedDuringStart joined with errCommittedAfterRead", confs, err)
	}
	if took > holdRetry+refreshGrace+refreshReply {
		t.Errorf("the hold took %s during a start", took)
	}
	if err := <-marked; err != nil {
		t.Fatalf("the newer mark: %v", err)
	}
	g.wait()
}

// TestServiceRefreshStampsAndRefusesDuringStart (fu1270 r2, MEDIUM-3): the
// production refresh (Service.bindPodPlans) takes writeMu through
// lockRefresh, so the hold log is stamped, and a mark that meets its pod
// bind while a section starts is refused at once with no MarkPod. The
// stamp is cleared when bindPodPlans returns.
func TestServiceRefreshStampsAndRefusesDuringStart(t *testing.T) {
	s, backend := nriTestService(t)
	n := readyNRIGate(t, s, backend)
	s.nriGate = n
	var starting atomic.Bool
	n.gate.backend = starter{gateBackend: n.gate.backend, starting: &starting}
	c := n.Classify(t.Context(), fu2Req)
	sb, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	s.podSeq = &c.Seq
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock) // a failed test leaves no refresh blocked in its hook
	var stamped atomic.Bool
	var once sync.Once
	backend.onBindAt = func() {
		once.Do(func() {
			stamped.Store(n.gate.refreshSince.Load() != 0)
			close(entered)
			<-release
		})
	}
	bound := make(chan struct{})
	starting.Store(true)
	go func() {
		defer close(bound)
		s.bindPodPlans(context.Background(), nil, nil, nil, nil, false)
	}()
	select {
	case <-entered:
	case <-bound:
		t.Fatal("bindPodPlans returned without reaching its pod bind")
	case <-time.After(5 * time.Second):
		t.Fatal("bindPodPlans never reached its pod bind")
	}
	marks := backend.count("MarkPod")
	began := time.Now()
	_, err = n.JoinAndMark(t.Context(), sb, c, time.Now().Add(1750*time.Millisecond))
	took := time.Since(began)
	// Counted before the refresh ends: its reclassification marks the
	// NRI-joined pod after it gave writeMu up, by design.
	refusedMarks := backend.count("MarkPod") - marks
	unblock()
	<-bound
	starting.Store(false)
	if !errors.Is(err, errRefreshBinding) {
		t.Fatalf("mark during the refresh's bind and a start: %v, want errRefreshBinding", err)
	}
	if took > refreshReply {
		t.Errorf("the mark took %s", took)
	}
	if n := refusedMarks; n != 0 {
		t.Errorf("a refused mark called MarkPod %d times", n)
	}
	if !stamped.Load() {
		t.Error("bindPodPlans took writeMu without lockRefresh (no stamp)")
	}
	if n.gate.refreshSince.Load() != 0 {
		t.Error("the stamp outlived bindPodPlans")
	}
	if _, err := n.JoinAndMark(t.Context(), sb, c, soon()); err != nil {
		t.Fatalf("mark after the refresh: %v", err)
	}
	n.gate.wait()
}

// TestPodGateReleaseBehindASlowCallIsAwaited (fu1270 r2): with no section
// starting, a release whose backend call takes longer than refreshGrace is
// awaited as before and answers its own result, not "not awaited".
func TestPodGateReleaseBehindASlowCallIsAwaited(t *testing.T) {
	b := &releaseGateBackend{fakeGateBackend: newFakeGateBackend(), release: make(chan struct{})}
	g, _ := gateWithStarter(t, b)
	c := selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce))
	if _, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), c, soon()); err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(3*refreshGrace, func() { close(b.release) })
	if err := g.ReleaseSandbox(t.Context(), testSandbox("sb1"), soon()); err != nil {
		t.Fatalf("release behind a slow call: %v, want its own (nil) result", err)
	}
	g.wait()
}
