package igbackend

// fu1270 overrun (N5-DIAG): a pod gate call never waits for an instance
// start that holds the node owner's lock. MarkPod, EnsurePodBound and
// ConfirmPod answer sandboxpolicy.ErrSectionStarting at once, write nothing,
// and work again once the start returned.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/ebpf/gadgets/common/enforcement"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"k8s.io/apimachinery/pkg/types"
)

// startingBudget is how fast a pod gate call must answer during a start.
const startingBudget = 50 * time.Millisecond

// pinnedGateInstance is a gateInstance that can be pinned, so a replacement
// instance keeps restart survival (a mark needs it).
type pinnedGateInstance struct{ *gateInstance }

func (pinnedGateInstance) Pin(context.Context, string, enforcement.PinManifest) error { return nil }

// heldStart makes the owner's next Prepare a heal (a new instance start)
// whose engine Start blocks until release is called. entered is closed
// once the start holds the owner's lock; done receives Prepare's error.
func heldStart(t *testing.T) (b *PrivilegeBackend, e *gateEngine, entered chan struct{}, release func(), done chan error) {
	t.Helper()
	b, e = newGate(t)
	entered, release, done = heldStartOn(t, b, e)
	return b, e, entered, release, done
}

// heldStartOn is heldStart on an owner the caller set up.
func heldStartOn(t *testing.T, b *PrivilegeBackend, e *gateEngine) (entered chan struct{}, release func(), done chan error) {
	t.Helper()
	e.wrap = func(i *gateInstance) PrivilegeInstance { return pinnedGateInstance{i} }
	e.last().readyErr = errors.New("not ready") // Prepare heals: a new start
	entered, gate := make(chan struct{}), make(chan struct{})
	var once sync.Once
	e.onStart = func(*gateInstance) {
		close(entered)
		<-gate
	}
	release = func() { once.Do(func() { close(gate) }) }
	t.Cleanup(release)
	done = make(chan error, 1)
	go func() { done <- b.Prepare(context.Background(), nil) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the start never began")
	}
	return entered, release, done
}

// within runs call and fails the test when it does not return in budget.
// It returns call's error.
func within(t *testing.T, name string, budget time.Duration, call func() error) error {
	t.Helper()
	out := make(chan error, 1)
	began := time.Now()
	go func() { out <- call() }()
	select {
	case err := <-out:
		if took := time.Since(began); took > budget {
			t.Errorf("%s took %s during a start, want at most %s", name, took, budget)
		}
		return err
	case <-time.After(budget + 2*time.Second):
		t.Fatalf("%s blocked on the start (more than %s)", name, budget)
		return nil
	}
}

// TestMarkPodDuringStartReturnsErrSectionStarting: while Prepare's start
// holds the lock, MarkPod, EnsurePodBound and ConfirmPod answer within 50 ms
// with ErrSectionStarting (ConfirmPod: Faulted, with that reason) and write
// nothing. Once Prepare returned, the same mark, bind and read-back work.
func TestMarkPodDuringStartReturnsErrSectionStarting(t *testing.T) {
	ctx := context.Background()
	b, e, _, release, done := heldStart(t)
	pod := gatePod(strictPlan)

	err := within(t, "MarkPod", startingBudget, func() error { return b.MarkPod(ctx, pod, seq(1, 1)) })
	if !errors.Is(err, sandboxpolicy.ErrSectionStarting) {
		t.Fatalf("MarkPod during a start: %v, want ErrSectionStarting", err)
	}
	if !strings.Contains(err.Error(), "section instance starting; retry") {
		t.Fatalf("MarkPod's refusal does not say why: %v", err)
	}
	err = within(t, "EnsurePodBound", startingBudget, func() error { return b.EnsurePodBound(ctx, pod.PodUID) })
	if !errors.Is(err, sandboxpolicy.ErrSectionStarting) {
		t.Fatalf("EnsurePodBound during a start: %v, want ErrSectionStarting", err)
	}
	var conf sandboxpolicy.PodSectionConfirmation
	_ = within(t, "ConfirmPod", startingBudget, func() error { conf = b.ConfirmPod(pod.PodUID, pod.CgroupID, strictPlan); return nil })
	if conf.State != sandboxpolicy.PodSectionFaulted || !strings.Contains(conf.Reason, sandboxpolicy.ErrSectionStarting.Error()) || !conf.Strict {
		t.Fatalf("ConfirmPod during a start: %+v, want Faulted (Strict) with the starting reason", conf)
	}

	release()
	if err := <-done; err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if b.starting.Load() {
		t.Fatal("starting outlived the start")
	}
	if b.pods[pod.PodUID] != nil {
		t.Fatalf("a refused mark left a record: %+v", b.pods[pod.PodUID])
	}
	i := e.last()
	if n := i.binds[podCgroup]; n != 0 {
		t.Fatalf("a refused mark wrote %d bindings", n)
	}
	if err := b.MarkPod(ctx, pod, seq(1, 1)); err != nil {
		t.Fatalf("MarkPod after the start: %v", err)
	}
	if p := b.pods[pod.PodUID]; p == nil || !p.pendingMark || i.binds[podCgroup] != 1 {
		t.Fatalf("one mark after the start: %+v, writes %d", p, i.binds[podCgroup])
	}
	if c := b.ConfirmPod(pod.PodUID, pod.CgroupID, strictPlan); c.State != sandboxpolicy.PodSectionPending {
		t.Fatalf("read-back of the mark: %+v, want Pending", c)
	}
	if err := b.EnsurePodBound(ctx, pod.PodUID); err != nil {
		t.Fatalf("EnsurePodBound after the start: %v", err)
	}
	if c := b.ConfirmPod(pod.PodUID, pod.CgroupID, strictPlan); c.State != sandboxpolicy.PodSectionConfirmed {
		t.Fatalf("read-back of the bind: %+v, want Confirmed", c)
	}
}

// TestPodGateCallSeesAStartThatBeginsWhileItWaits: a pod gate call that
// found the lock held by a holder that is not a start waits for it, never in
// mu.Lock: when that holder begins a start (a Prepare's checks before its
// replaceInstance), the call answers ErrSectionStarting within 50 ms. A
// holder that never starts is waited for, and the call then succeeds.
func TestPodGateCallSeesAStartThatBeginsWhileItWaits(t *testing.T) {
	ctx := context.Background()
	b, _ := newGate(t)
	pod := gatePod(strictPlan)

	b.mu.Lock() // a holder that is not a start
	out := make(chan error, 1)
	go func() { out <- b.MarkPod(ctx, pod, seq(1, 1)) }()
	time.Sleep(20 * time.Millisecond)
	select {
	case err := <-out:
		b.mu.Unlock()
		t.Fatalf("MarkPod answered while a holder that is not a start had the lock: %v", err)
	default:
	}
	began := time.Now()
	b.starting.Store(true) // the holder begins its start
	select {
	case err := <-out:
		if !errors.Is(err, sandboxpolicy.ErrSectionStarting) {
			t.Errorf("MarkPod when the start began: %v, want ErrSectionStarting", err)
		}
		if took := time.Since(began); took > startingBudget {
			t.Errorf("MarkPod took %s after the start began", took)
		}
	case <-time.After(2 * time.Second):
		b.starting.Store(false)
		b.mu.Unlock()
		<-out
		t.Fatal("MarkPod kept waiting after the start began")
	}
	b.starting.Store(false)
	b.mu.Unlock()
	if b.pods[pod.PodUID] != nil {
		t.Fatal("a refused mark left a record")
	}

	// A holder that never starts: the call waits and then marks.
	b.mu.Lock()
	go func() { out <- b.MarkPod(ctx, pod, seq(1, 1)) }()
	time.Sleep(20 * time.Millisecond)
	b.mu.Unlock()
	if err := <-out; err != nil {
		t.Fatalf("MarkPod after a holder that is not a start: %v", err)
	}
}

// TestFailedStartClearsStarting: a start that fails (the candidate is not
// ready) clears starting on its error return, so a later holder that is
// not a start is waited for, not answered with ErrSectionStarting.
func TestFailedStartClearsStarting(t *testing.T) {
	ctx := context.Background()
	b, e := newGate(t)
	e.last().readyErr = errors.New("not ready")
	e.onStart = func(i *gateInstance) { i.readyErr = errors.New("candidate not ready") }
	if err := b.Prepare(ctx, nil); err == nil {
		t.Fatal("setup: the start did not fail")
	}
	if b.starting.Load() {
		t.Fatal("a failed start left starting set")
	}
	b.mu.Lock() // a holder that is not a start
	out := make(chan error, 1)
	go func() { out <- b.MarkPod(ctx, gatePod(strictPlan), seq(1, 1)) }()
	time.Sleep(20 * time.Millisecond)
	b.mu.Unlock()
	if err := <-out; errors.Is(err, sandboxpolicy.ErrSectionStarting) {
		t.Fatalf("MarkPod after a failed start: %v, want no ErrSectionStarting", err)
	}
}

// TestStartEndRaceLosesNoMark: many pod marks race the end of a start. Each
// call either answers ErrSectionStarting and writes nothing, or marks its
// pod with exactly one write; retried until marked, every pod ends with one
// record and one kernel write. No other answer comes.
func TestStartEndRaceLosesNoMark(t *testing.T) {
	ctx := context.Background()
	met := 0 // refusals over every round: the race was exercised
	defer func() {
		if met == 0 {
			t.Error("no mark met the start: the race was not exercised")
		}
	}()
	for round := range 20 {
		t.Run(fmt.Sprint(round), func(t *testing.T) {
			b, e, _, release, done := heldStart(t)
			const pods = 16
			var wg sync.WaitGroup
			refused := make([]int, pods)
			errs := make(chan error, pods)
			start := make(chan struct{})
			// One deadline for every pod's retries: a start that never ends
			// fails the round with the last refusal instead of hanging.
			until := time.Now().Add(5 * time.Second)
			for n := range pods {
				wg.Add(1)
				go func() {
					defer wg.Done()
					p := testPodBinding(fmt.Sprintf("u%d", n), uint64(1000+n), strictPlan)
					<-start
					for {
						err := b.MarkPod(ctx, p, seq(1, 1))
						if err == nil {
							return
						}
						if !errors.Is(err, sandboxpolicy.ErrSectionStarting) {
							errs <- fmt.Errorf("pod %d: %w", n, err)
							return
						}
						refused[n]++
						if time.Now().After(until) {
							errs <- fmt.Errorf("pod %d: still refused after %d tries, the last: %w", n, refused[n], err)
							return
						}
						time.Sleep(time.Duration(n%3) * 100 * time.Microsecond)
					}
				}()
			}
			close(start)
			time.Sleep(time.Duration(round%5) * time.Millisecond)
			release()
			if err := <-done; err != nil {
				t.Fatalf("Prepare: %v", err)
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Error(err)
			}
			for _, r := range refused {
				met += r
			}
			i := e.last()
			for n := range pods {
				uid, cgroup := types.UID(fmt.Sprintf("u%d", n)), uint64(1000+n)
				p := b.pods[uid]
				if p == nil || !p.pendingMark || p.pod.CgroupID != cgroup {
					t.Errorf("pod %d: record %+v, want one pending mark", n, p)
				}
				if got := i.binds[cgroup]; got != 1 {
					t.Errorf("pod %d: %d kernel writes (refused %d times), want 1", n, got, refused[n])
				}
				if entry := i.entries[cgroup]; entry.Slot != enforcement.PendingSlot || !entry.Strict {
					t.Errorf("pod %d: entry %+v, want a Strict pending mark", n, entry)
				}
			}
			if b.starting.Load() {
				t.Error("starting outlived the start")
			}
		})
	}
}

// TestAdoptedPendingDuringStartAnswersAtOnce: before restart survival is
// settled (adoptedClear unset: a previous run's mark may remain), the
// handler's read of a previous run's pending marks (AdoptedPending, lockBy)
// does not wait for a start until its work deadline: it errs at once with ErrSectionStarting
// (the plugin refuses on any error), and reads again after the start.
func TestAdoptedPendingDuringStartAnswersAtOnce(t *testing.T) {
	b, _, _, release, done := heldStart(t)
	var strict bool
	err := within(t, "AdoptedPending", startingBudget, func() error {
		var err error
		strict, err = b.AdoptedPending(podCgroup, time.Now().Add(1750*time.Millisecond))
		return err
	})
	if strict || !errors.Is(err, sandboxpolicy.ErrSectionStarting) {
		t.Fatalf("AdoptedPending during a start: %v %v, want ErrSectionStarting", strict, err)
	}
	release()
	if err := <-done; err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if strict, err := b.AdoptedPending(podCgroup, time.Now().Add(time.Second)); strict || err != nil {
		t.Fatalf("AdoptedPending after the start: %v %v", strict, err)
	}
}

// TestUnmarkPodDuringStartKeepsTheMark (fu1270 r2, Q5): UnmarkPod during a
// start answers ErrSectionStarting within 50 ms and removes nothing: the
// Strict mark stays and keeps denying. After the start the unmark works.
func TestUnmarkPodDuringStartKeepsTheMark(t *testing.T) {
	ctx := context.Background()
	b, e := newGate(t)
	mustMark(t, b, strictPlan, seq(1, 1))
	_, release, done := heldStartOn(t, b, e)
	err := within(t, "UnmarkPod", startingBudget, func() error { return b.UnmarkPod(ctx, "u", podCgroup, seq(2, 2)) })
	if !errors.Is(err, sandboxpolicy.ErrSectionStarting) {
		t.Fatalf("UnmarkPod during a start: %v, want ErrSectionStarting", err)
	}
	release()
	if err := <-done; err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if p := b.pods["u"]; p == nil || !p.pendingMark || !p.strict {
		t.Fatalf("a refused unmark removed the mark: %+v", p)
	}
	if err := b.UnmarkPod(ctx, "u", podCgroup, seq(2, 2)); err != nil {
		t.Fatalf("UnmarkPod after the start: %v", err)
	}
	if p := b.pods["u"]; p != nil {
		t.Fatalf("the unmark after the start left %+v", p)
	}
}

// TestStartingReportsTheStart (fu1270 r2, prestart): the owner's Starting,
// and SectionBackend.Starting over it, are true while a start holds the
// lock and false before and after.
func TestStartingReportsTheStart(t *testing.T) {
	b, e := newGate(t)
	s, err := sandboxpolicy.NewSectionBackend(b, b, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b.Starting() || s.Starting() {
		t.Fatal("Starting before any start")
	}
	_, release, done := heldStartOn(t, b, e)
	if !b.Starting() || !s.Starting() {
		t.Fatalf("Starting during a start: owner %v, sections %v", b.Starting(), s.Starting())
	}
	release()
	if err := <-done; err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if b.Starting() || s.Starting() {
		t.Fatal("Starting after the start")
	}
}

// TestSettledAdoptedPendingAnswersDuringStart (fu1270 r2, MEDIUM-1): once
// restart survival settled (here settleWithoutPlan: no plan, no old set),
// AdoptedPending answers false, nil within 50 ms during a start, so an
// Unselected or exempt container is not refused for it. Before the
// settlement, a start refuses it (TestAdoptedPendingDuringStartAnswersAtOnce).
func TestSettledAdoptedPendingAnswersDuringStart(t *testing.T) {
	b, e := newGate(t)
	b.mu.Lock()
	b.pins.settled = false
	err := b.settleWithoutPlan()
	settled := b.pins.settled
	b.mu.Unlock()
	if err != nil || !settled {
		t.Fatalf("setup: settleWithoutPlan = %v, settled %v", err, settled)
	}
	_, release, done := heldStartOn(t, b, e)
	var strict bool
	err = within(t, "AdoptedPending", startingBudget, func() error {
		var err error
		strict, err = b.AdoptedPending(podCgroup, time.Now().Add(1750*time.Millisecond))
		return err
	})
	if strict || err != nil {
		t.Fatalf("settled AdoptedPending during a start: %v %v, want false, nil", strict, err)
	}
	release()
	if err := <-done; err != nil {
		t.Fatalf("Prepare: %v", err)
	}
}
