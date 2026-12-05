package igbackend

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/ebpf/gadgets/common/enforcement"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"k8s.io/apimachinery/pkg/types"
)

// unbindRetries runs n refreshes (BindPodsAt with pods at s) and counts the
// ones that retried the owed unbind (they report its failure).
func unbindRetries(t *testing.T, b *PrivilegeBackend, n int, pods []sandboxpolicy.PodBinding, s sandboxpolicy.Seq) int {
	t.Helper()
	tries := 0
	for range n {
		if err := b.BindPodsAt(context.Background(), pods, s); err != nil {
			tries++
		}
	}
	return tries
}

// failedGateUnmark is a start gate record whose UnmarkPod failed in the
// kernel (an owed unbind, pendingUnbind), with the gate as given, a stepped
// clock and the unbind still failing.
func failedGateUnmark(t *testing.T, gate bool) (*PrivilegeBackend, *gateInstance, *time.Time) {
	t.Helper()
	b, e := newGate(t)
	i := e.last()
	b.SetStartGate(gate)
	clock := time.Unix(1_000_000, 0)
	b.now = func() time.Time { return clock }
	mustMark(t, b, strictPlan, seq(5, 5))
	if err := b.EnsurePodBound(context.Background(), "u"); err != nil {
		t.Fatal(err)
	}
	i.unbindErr = errors.New("unbind")
	if err := b.UnmarkPod(context.Background(), "u", podCgroup, seq(6, 6)); err == nil {
		t.Fatal("setup: the unbind fails")
	}
	if p := b.pods["u"]; p == nil || !p.pendingUnbind || p.oldPod == nil || p.unmarkFrom == nil {
		t.Fatalf("setup: record %+v", p)
	}
	return b, i, &clock
}

// TestCR1178UnbindRetryBacksOff (Copilot #1178 4811386247): with the start
// gate on, the owed unbind of a removal UnmarkPod left pending is retried
// by refreshes on the schedule (twice with no time passing, then at +5 s),
// reports only the tries that run, and stays faulted, never confirmed,
// while it waits; with the gate off (main's path) every refresh retries it.
func TestCR1178UnbindRetryBacksOff(t *testing.T) {
	b, i, clock := failedGateUnmark(t, true)
	if tries := unbindRetries(t, b, 5, nil, seq(6, 6)); tries != 2 {
		t.Fatalf("5 refreshes with no time passing: %d unbind tries reported, want 2", tries)
	}
	if p := b.pods["u"]; p == nil || p.oldPod == nil {
		t.Fatalf("a waiting record lost its owed unbind: %+v", p)
	}
	if c := b.ConfirmPod("u", podCgroup, strictPlan); c.State == sandboxpolicy.PodSectionConfirmed {
		t.Fatalf("a waiting owed unbind confirmed: %+v", c)
	}
	*clock = clock.Add(5 * time.Second)
	if tries := unbindRetries(t, b, 3, nil, seq(6, 6)); tries != 1 {
		t.Fatalf("3 refreshes once the retry is due: %d tries, want 1 (then 10 s)", tries)
	}
	i.unbindErr = nil
	*clock = clock.Add(10 * time.Second)
	if tries := unbindRetries(t, b, 1, nil, seq(6, 6)); tries != 0 || b.pods["u"] != nil {
		t.Fatalf("the unbind recovers: %d failures, record %+v", tries, b.pods["u"])
	}

	off, _, _ := failedGateUnmark(t, false)
	if tries := unbindRetries(t, off, 5, nil, seq(6, 6)); tries != 5 {
		t.Fatalf("gate off: %d of 5 refreshes retried, want every one (main's path)", tries)
	}
}

// TestCR1178UnbindTakeBackRetriesAtOnce (Copilot #1178 4811386247): a
// take-back (the pod wanted again with this section's plan) needs the owed
// unbind first, so it retries it at once, mid-backoff.
func TestCR1178UnbindTakeBackRetriesAtOnce(t *testing.T) {
	b, _, _ := failedGateUnmark(t, true)
	if tries := unbindRetries(t, b, 3, nil, seq(6, 6)); tries != 2 {
		t.Fatalf("setup: %d tries, want 2 then waiting", tries)
	}
	if tries := unbindRetries(t, b, 3, []sandboxpolicy.PodBinding{gatePod(strictPlan)}, seq(7, 7)); tries != 3 {
		t.Fatalf("3 take-back refreshes mid-backoff: %d unbind tries, want 3 (never delayed)", tries)
	}
}

// TestCR1178UnbindMoveNeverWaits (Copilot #1178 4811386247): with the gate
// on, the owed unbind of a moved pod's previous cgroup (its target, maybe
// Strict, binds only after it) is retried by every refresh, with the pod in
// the input or missing from it.
func TestCR1178UnbindMoveNeverWaits(t *testing.T) {
	b, e := newGate(t)
	i := e.last()
	b.SetStartGate(true)
	clock := time.Unix(1_000_000, 0)
	b.now = func() time.Time { return clock }
	mustMark(t, b, strictPlan, seq(5, 5))
	if err := b.EnsurePodBound(context.Background(), "u"); err != nil {
		t.Fatal(err)
	}
	i.unbindErr = errors.New("unbind")
	moved := []sandboxpolicy.PodBinding{testPodBinding("u", podCgroup+1, strictPlan)}
	if tries := unbindRetries(t, b, 5, moved, seq(9, 9)); tries != 5 {
		t.Fatalf("5 refreshes of a failed move: %d unbind tries, want 5 (never delayed)", tries)
	}
	if p := b.pods["u"]; p == nil || p.oldPod == nil || p.pendingUnbind {
		t.Fatalf("setup: a failed move: %+v", p)
	}
	// Also while the input misses the pod (an informer miss): a move is
	// not a removal, so it is never scheduled.
	if tries := unbindRetries(t, b, 5, nil, seq(9, 9)); tries != 5 {
		t.Fatalf("5 refreshes of a failed move missing from the input: %d unbind tries, want 5", tries)
	}
}

// scriptedUnbind answers Unbind from script in order (nil: succeed without
// touching the entries), then as the instance does.
type scriptedUnbind struct {
	*gateInstance
	script []error
}

func (s *scriptedUnbind) Unbind(c enforcement.ContainerIdentity) error {
	if len(s.script) > 0 {
		err := s.script[0]
		s.script = s.script[1:]
		return err
	}
	return s.gateInstance.Unbind(c)
}

// TestCR1178UnbindSuccessResetsTheSchedule (rev-c #1178 r2 review LOW 1):
// a due retry of the owed unbind succeeds, and the record's own unbind
// right after fails again (a new owed unbind). The success reset the
// schedule: the new failure's first retry is immediate (2 tries with no
// time passing), not on the old, longer schedule.
func TestCR1178UnbindSuccessResetsTheSchedule(t *testing.T) {
	b, i, clock := failedGateUnmark(t, true)
	if tries := unbindRetries(t, b, 3, nil, seq(6, 6)); tries != 2 {
		t.Fatalf("setup: %d tries, want 2 then waiting", tries)
	}
	*clock = clock.Add(5 * time.Second)
	b.instance = &scriptedUnbind{gateInstance: i, script: []error{nil, errors.New("unbind")}}
	if err := b.BindPodsAt(context.Background(), nil, seq(6, 6)); err == nil {
		t.Fatal("setup: the record's own unbind fails after the owed one succeeded")
	}
	if p := b.pods["u"]; p == nil || p.oldPod == nil || p.unbindFails != 0 || !p.unbindRetryAt.IsZero() {
		t.Fatalf("a successful retry did not clear the schedule: %+v", p)
	}
	if tries := unbindRetries(t, b, 3, nil, seq(6, 6)); tries != 2 {
		t.Fatalf("a new failure after a success: %d tries with no time passing, want 2 (the schedule starts over)", tries)
	}
}

// waitingNRIRemoval is an NRI-only (informer-missed) Audit-marked pod whose
// unmark failed in the kernel, waiting on the owed-unbind schedule after
// refreshes at advancing sequences (7 to 11) that do not list it; the
// kernel unbind still fails.
func waitingNRIRemoval(t *testing.T) (*PrivilegeBackend, *gateInstance) {
	t.Helper()
	ctx := context.Background()
	b, e := newGate(t)
	i := e.last()
	b.SetStartGate(true)
	clock := time.Unix(1_000_000, 0)
	b.now = func() time.Time { return clock }
	mustMark(t, b, privAuditPlan, seq(5, 5))
	i.unbindErr = errors.New("unbind")
	if err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)); err == nil {
		t.Fatal("setup: the unbind fails")
	}
	tries := 0
	for s := uint64(7); s <= 11; s++ {
		if err := b.BindPodsAt(ctx, nil, seq(s, s)); err != nil {
			tries++
		}
	}
	if p := b.pods["u"]; tries != 2 || p == nil || p.unbindFails != 2 || !clock.Before(p.unbindRetryAt) {
		t.Fatalf("setup: %d tries over 5 advancing refreshes, record %+v; want 2 then waiting", tries, p)
	}
	return b, i
}

// TestCR1178StrictMarkReclaimsAWaitingRemoval (Copilot #1178 4811596100,
// CodeRabbit 4811630447): NRI reclassifies a waiting removal's pod Strict,
// mid-backoff, after the kernel recovered: the Strict mark lands at once
// (MarkPod tries the owed unbind now, completes the removal and marks),
// not after the schedule's wait.
func TestCR1178StrictMarkReclaimsAWaitingRemoval(t *testing.T) {
	b, i := waitingNRIRemoval(t)
	i.unbindErr = nil
	if err := b.MarkPod(context.Background(), gatePod(strictPlan), seq(12, 12)); err != nil {
		t.Fatalf("a Strict mark mid-backoff with the kernel recovered: %v, want it written at once", err)
	}
	if entry, ok := i.entries[podCgroup]; !ok || entry.Slot != enforcement.PendingSlot || !entry.Strict {
		t.Fatalf("no Strict pending mark in the kernel: %+v (present %v)", entry, ok)
	}
	if c := b.ConfirmPod("u", podCgroup, strictPlan); c.State != sandboxpolicy.PodSectionPending || !c.Strict {
		t.Fatalf("ConfirmPod after the Strict mark: %+v", c)
	}
}

// TestCR1178ReclaimKeepsOrderAndFailsClosed (Copilot #1178 4811596100): the
// reclaim keeps the sequence order and the unbind-first rule: a mark older
// than the removal stays stale (no unbind tried); while the kernel still
// fails, the mark tries the owed unbind, is refused, and the try counts in
// the schedule.
func TestCR1178ReclaimKeepsOrderAndFailsClosed(t *testing.T) {
	b, _ := waitingNRIRemoval(t)
	ctx := context.Background()
	if err := b.MarkPod(ctx, gatePod(strictPlan), seq(5, 5)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) || b.pods["u"].unbindFails != 2 {
		t.Fatalf("an older Strict mark than the removal: %v (fails %d), want stale with no unbind tried", err, b.pods["u"].unbindFails)
	}
	if err := b.MarkPod(ctx, gatePod(strictPlan), seq(12, 12)); err == nil {
		t.Fatal("a Strict mark while the owed unbind still fails was accepted")
	}
	if p := b.pods["u"]; p == nil || p.unbindFails != 3 || p.oldPod == nil {
		t.Fatalf("the mark's unbind try did not count in the schedule: %+v", p)
	}
}

// TestCR1178FailedReclaimWriteKeepsARetryableRecord (Copilot #1178
// 4811806109): a Strict mark reclaims a waiting removal, the owed unbind
// succeeds, and the mark's kernel write fails. The pod keeps its record
// (faulted, never confirmed), so the API path's refreshes, which list it
// with its containers started (they bind no pod with no record), write
// the Strict mark once the kernel recovers.
func TestCR1178FailedReclaimWriteKeepsARetryableRecord(t *testing.T) {
	b, i := waitingNRIRemoval(t)
	ctx := context.Background()
	i.unbindErr = nil
	i.bindErr = map[uint64]error{podCgroup: errors.New("map full")}
	if err := b.MarkPod(ctx, gatePod(strictPlan), seq(12, 12)); err == nil {
		t.Fatal("setup: the reclaimed mark's write fails")
	}
	if p := b.pods["u"]; p == nil || p.pendingUnbind || !p.bindPending {
		t.Fatalf("a failed reclaim write left no retryable record: %+v", p)
	}
	if c := b.ConfirmPod("u", podCgroup, strictPlan); c.State == sandboxpolicy.PodSectionConfirmed || c.State == sandboxpolicy.PodSectionPending {
		t.Fatalf("a failed write reported protected: %+v", c)
	}
	running := gatePod(strictPlan)
	running.ContainersStarted = true
	_ = b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{running}, seq(13, 13))
	if entry, ok := i.entries[podCgroup]; ok && entry.Strict {
		t.Fatal("setup: the kernel write still fails")
	}
	i.bindErr = nil
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{running}, seq(14, 14)); err != nil {
		t.Fatalf("the API refresh after the kernel recovered: %v", err)
	}
	if entry, ok := i.entries[podCgroup]; !ok || !entry.Strict {
		t.Fatalf("the Strict mark did not land on the API refresh after the kernel recovered: %+v (present %v)", entry, ok)
	}
}

// TestCR1178ReclaimCountsOnlyTheOwedUnbind (CodeRabbit #1178 4811842853):
// the reclaim records the owed unbind's own result in the schedule: when
// it succeeds the history is cleared, whatever the mark's write answers
// after it (a write failure is not an unbind failure).
func TestCR1178ReclaimCountsOnlyTheOwedUnbind(t *testing.T) {
	b, i := waitingNRIRemoval(t)
	i.unbindErr = nil
	i.bindErr = map[uint64]error{podCgroup: errors.New("map full")}
	if err := b.MarkPod(context.Background(), gatePod(strictPlan), seq(12, 12)); err == nil {
		t.Fatal("setup: the reclaimed mark's write fails")
	}
	if p := b.pods["u"]; p == nil || p.unbindFails != 0 || !p.unbindRetryAt.IsZero() {
		t.Fatalf("a successful owed unbind did not clear the schedule: %+v", p)
	}
}

// TestCR1178FailedReclaimOrdersTheTakeBack (rev-c #1178 round 4 review LOW):
// a Strict mark at 12 reclaims a removal pending from an unmark at 6, and
// its kernel write fails. The take-back is ordered at 12 all the same: an
// unmark at 9 (newer than the old unmark, older than the mark) is stale and
// the record stays; an unmark newer than the mark still removes it.
func TestCR1178FailedReclaimOrdersTheTakeBack(t *testing.T) {
	ctx := context.Background()
	b, e := newGate(t)
	i := e.last()
	b.SetStartGate(true)
	mustMark(t, b, privAuditPlan, seq(5, 5))
	i.unbindErr = errors.New("unbind")
	if err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)); err == nil {
		t.Fatal("setup: the unbind fails")
	}
	i.unbindErr = nil
	i.bindErr = map[uint64]error{podCgroup: errors.New("map full")}
	if err := b.MarkPod(ctx, gatePod(strictPlan), seq(12, 12)); err == nil {
		t.Fatal("setup: the reclaimed mark's write fails")
	}
	if err := b.UnmarkPod(ctx, "u", podCgroup, seq(9, 9)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
		t.Fatalf("an unmark older than the failed reclaim's mark: %v, want stale", err)
	}
	if p := b.pods["u"]; p == nil || p.pendingUnbind || !p.bindPending || p.lastSeq != seq(12, 12) {
		t.Fatalf("the reclaimed record after an older unmark: %+v, want it kept at 12", p)
	}
	if err := b.UnmarkPod(ctx, "u", podCgroup, seq(13, 13)); err != nil || b.pods["u"] != nil {
		t.Fatalf("an unmark newer than the mark: %v, record %+v; want it removed", err, b.pods["u"])
	}
}

// TestCR1178ReclaimByAnotherPlanIsDecidedOnce (rev-c #1178 round 4 review
// LOW): a Strict mark's removal pending from an unmark at 6 is reclaimed by
// an Audit mark of another plan at 12. takesBack admits the whole write
// (the take-back with its plan change), so advancing the record to 12
// before the write does not make the same write stale: the Audit mark is
// written.
func TestCR1178ReclaimByAnotherPlanIsDecidedOnce(t *testing.T) {
	ctx := context.Background()
	b, e := newGate(t)
	i := e.last()
	b.SetStartGate(true)
	mustMark(t, b, strictPlan, seq(5, 5))
	i.unbindErr = errors.New("unbind")
	if err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)); err == nil {
		t.Fatal("setup: the unbind fails")
	}
	i.unbindErr = nil
	if err := b.MarkPod(ctx, gatePod(privAuditPlan), seq(12, 12)); err != nil {
		t.Fatalf("an Audit mark of another plan reclaiming the removal: %v, want it written", err)
	}
	if entry, ok := i.entries[podCgroup]; !ok || entry.Slot != enforcement.PendingSlot || entry.Strict {
		t.Fatalf("no Audit pending mark in the kernel: %+v (present %v)", entry, ok)
	}
}

// TestCR1178ReclaimAtTheRemovalsSequenceNeedsTheSameSet (rev-c #1178 round
// 4 review LOW): takesBack decides a reclaim against the removal's own
// sequence under the full batch 16 rule. A Strict mark's removal is pending
// from an unmark at 6. At the same sequence 6, a mark of another plan is
// stale, and nothing is written or unbound:
//   - an Audit mark of another plan (a loosening, never admitted at an
//     equal sequence);
//   - a Strict mark of another set (not a loosening, but an equal sequence
//     admits only the same set, or a raise);
//   - an Audit mark of the same set (a loosening only): the removed mark
//     was Strict through GateStrict on an Audit policy, the new one has
//     no GateStrict. The backend's set (the combination: UID, name, mode
//     and section content) cannot hold one policy as both enforce and
//     audit, so this is the loosening of the same set it can express.
//
// At 7 each is admitted and written.
func TestCR1178ReclaimAtTheRemovalsSequenceNeedsTheSameSet(t *testing.T) {
	gateStrictAudit := privAuditPlan
	gateStrictAudit.GateStrict = map[string]bool{sandboxpolicy.SectionPrivilege: true}
	for _, tc := range []struct {
		name    string
		removed sandboxpolicy.Plan
		plan    sandboxpolicy.Plan
		strict  bool
		sameSet bool
	}{
		{name: "Audit of another plan", removed: strictPlan, plan: privAuditPlan},
		{name: "Strict of another set", removed: strictPlan, plan: strictPlan2, strict: true},
		{name: "Audit of the same set", removed: gateStrictAudit, plan: privAuditPlan, sameSet: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			b, e := newGate(t)
			i := e.last()
			b.SetStartGate(true)
			mustMark(t, b, tc.removed, seq(5, 5))
			i.unbindErr = errors.New("unbind")
			if err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)); err == nil {
				t.Fatal("setup: the unbind fails")
			}
			i.unbindErr = nil
			before := *b.pods["u"]
			next, _ := Combination(tc.plan)
			if !before.strict || (next == before.combination) != tc.sameSet {
				t.Fatalf("setup: removed mark strict %v, same set %v; want true, %v", before.strict, next == before.combination, tc.sameSet)
			}
			if err := b.MarkPod(ctx, gatePod(tc.plan), seq(6, 6)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
				t.Fatalf("%s at the removal's sequence: %v, want stale", tc.name, err)
			}
			p := b.pods["u"]
			if _, ok := i.entries[podCgroup]; ok || p == nil || !p.pendingUnbind || p.oldPod == nil || p.lastSeq != before.lastSeq || p.unbindFails != before.unbindFails {
				t.Fatalf("a refused reclaim wrote or unbound something: entry present %v, record %+v", ok, p)
			}
			if err := b.MarkPod(ctx, gatePod(tc.plan), seq(7, 7)); err != nil {
				t.Fatalf("the same mark at a newer sequence: %v, want it admitted", err)
			}
			if entry, ok := i.entries[podCgroup]; !ok || entry.Slot != enforcement.PendingSlot || entry.Strict != tc.strict {
				t.Fatalf("no pending mark of the new plan after the admitted reclaim: %+v (present %v)", entry, ok)
			}
		})
	}
}

// TestCR1178ReclaimOfASlotBoundRecord (Copilot #1178 4812045908): the
// Audit-marked pod was moved to its slot (EnsurePodBound) before its
// unmark failed in the kernel, and it is informer-missed: the refreshes at
// advancing sequences never list it. NRI reclassifies it Strict mid-backoff:
//   - with the kernel's bind still failing, each Strict MarkPod is refused
//     and status never confirms the pod (no Pending Strict either), but the
//     record stays a pending mark to write;
//   - once the kernel recovers, the next Strict MarkPod writes the mark.
func TestCR1178ReclaimOfASlotBoundRecord(t *testing.T) {
	ctx := context.Background()
	b, e := newGate(t)
	i := e.last()
	b.SetStartGate(true)
	clock := time.Unix(1_000_000, 0)
	b.now = func() time.Time { return clock }
	mustMark(t, b, privAuditPlan, seq(5, 5))
	if err := b.EnsurePodBound(ctx, "u"); err != nil {
		t.Fatal(err)
	}
	if p := b.pods["u"]; p == nil || p.pendingMark {
		t.Fatalf("setup: the record is not on its slot: %+v", p)
	}
	i.unbindErr = errors.New("unbind")
	if err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)); err == nil {
		t.Fatal("setup: the unbind fails")
	}
	for s := uint64(7); s <= 11; s++ {
		_ = b.BindPodsAt(ctx, nil, seq(s, s))
	}
	if p := b.pods["u"]; p == nil || p.unbindFails != 2 || !clock.Before(p.unbindRetryAt) {
		t.Fatalf("setup: the removal is not waiting on its schedule: %+v", p)
	}
	i.unbindErr = nil
	i.bindErr = map[uint64]error{podCgroup: errors.New("map full")}
	for s := uint64(12); s <= 14; s++ {
		if err := b.MarkPod(ctx, gatePod(strictPlan), seq(s, s)); err == nil {
			t.Fatalf("a Strict mark at %d while the kernel bind fails was accepted", s)
		}
		if c := b.ConfirmPod("u", podCgroup, strictPlan); c.State == sandboxpolicy.PodSectionConfirmed || c.State == sandboxpolicy.PodSectionPending {
			t.Fatalf("status at %d with nothing written: %+v", s, c)
		}
		if confirmed, _ := b.BoundPodPlans(); len(confirmed) != 0 {
			t.Fatalf("the node status confirms a pod with nothing written at %d", s)
		}
		if p := b.pods["u"]; p == nil || !p.pendingMark || !p.bindPending || p.pendingUnbind {
			t.Fatalf("the reclaimed record at %d is not a pending mark to write: %+v", s, p)
		}
		_ = b.BindPodsAt(ctx, nil, seq(s, s)) // an informer-missed refresh
	}
	i.bindErr = nil
	if err := b.MarkPod(ctx, gatePod(strictPlan), seq(15, 15)); err != nil {
		t.Fatalf("the Strict mark after the kernel recovered: %v, want it written", err)
	}
	if entry, ok := i.entries[podCgroup]; !ok || entry.Slot != enforcement.PendingSlot || !entry.Strict {
		t.Fatalf("no Strict pending mark in the kernel: %+v (present %v)", entry, ok)
	}
	if c := b.ConfirmPod("u", podCgroup, strictPlan); c.State != sandboxpolicy.PodSectionPending || !c.Strict {
		t.Fatalf("ConfirmPod after the Strict mark: %+v", c)
	}
}

// failedReclaim is a removed mark of plan removed (an unmark at 6 that
// failed in the kernel), reclaimed at 12 by a mark of plan target whose
// kernel write fails: the owed unbind succeeded, the bind still fails.
func failedReclaim(t *testing.T, removed, target sandboxpolicy.Plan) (*PrivilegeBackend, *gateInstance) {
	t.Helper()
	ctx := context.Background()
	b, e := newGate(t)
	i := e.last()
	b.SetStartGate(true)
	mustMark(t, b, removed, seq(5, 5))
	i.unbindErr = errors.New("unbind")
	if err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)); err == nil {
		t.Fatal("setup: the unbind fails")
	}
	i.unbindErr = nil
	i.bindErr = map[uint64]error{podCgroup: errors.New("map full")}
	if err := b.MarkPod(ctx, gatePod(target), seq(12, 12)); err == nil {
		t.Fatal("setup: the reclaim's write fails")
	}
	combination, _ := Combination(target)
	if p := b.pods["u"]; p == nil || !p.pendingMark || !p.bindPending || p.combination != combination || p.lastSeq != seq(12, 12) {
		t.Fatalf("a failed reclaim did not keep its target as a mark to write: %+v", p)
	}
	return b, i
}

// TestCR1178FailedReclaimRetriesItsTargetAtItsSequence (CodeRabbit #1178
// 4812097131): a Strict mark's removal is reclaimed at 12 by an Audit mark
// of another plan whose write fails. The same mark at the same sequence 12
// (the classification's retry) writes it once the kernel recovers; before,
// the record kept the old Strict plan at 12 and the retry was a stale
// loosening.
func TestCR1178FailedReclaimRetriesItsTargetAtItsSequence(t *testing.T) {
	b, i := failedReclaim(t, strictPlan, privAuditPlan)
	i.bindErr = nil
	if err := b.MarkPod(context.Background(), gatePod(privAuditPlan), seq(12, 12)); err != nil {
		t.Fatalf("the reclaim's retry at its own sequence: %v, want it written", err)
	}
	if entry, ok := i.entries[podCgroup]; !ok || entry.Slot != enforcement.PendingSlot || entry.Strict {
		t.Fatalf("no Audit pending mark after the retry: %+v (present %v)", entry, ok)
	}
}

// TestCR1178FailedReclaimRefusesTheOldPlan (Copilot #1178 4812107785): an
// informer-missed Audit-marked pod's removal is reclaimed at 12 by a
// Strict mark whose write fails. An older Audit mark (11) is refused and
// writes nothing; EnsurePodBound never commits the old Audit plan; once the
// kernel recovers, the Strict mark lands (the next MarkPod at 12).
func TestCR1178FailedReclaimRefusesTheOldPlan(t *testing.T) {
	ctx := context.Background()
	b, i := failedReclaim(t, privAuditPlan, strictPlan)
	if err := b.MarkPod(ctx, gatePod(privAuditPlan), seq(11, 11)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
		t.Fatalf("an older Audit mark after the failed reclaim: %v, want stale", err)
	}
	if _, ok := i.entries[podCgroup]; ok {
		t.Fatal("the older Audit mark wrote an entry")
	}
	_ = b.EnsurePodBound(ctx, "u")
	audit, _ := Combination(privAuditPlan)
	if p := b.pods["u"]; p == nil || p.combination == audit || !p.strict {
		t.Fatalf("EnsurePodBound committed the old Audit plan: %+v", p)
	}
	_ = b.BindPodsAt(ctx, nil, seq(13, 13)) // an informer-missed refresh
	i.bindErr = nil
	if err := b.MarkPod(ctx, gatePod(strictPlan), seq(12, 12)); err != nil {
		t.Fatalf("the Strict mark after the kernel recovered: %v, want it written", err)
	}
	if entry, ok := i.entries[podCgroup]; !ok || !entry.Strict {
		t.Fatalf("no Strict entry after the kernel recovered: %+v (present %v)", entry, ok)
	}
}

// TestCR1178ReclaimKeepsTheStartedState (Copilot #1178 4812197527): a
// running pod (its record knows ContainersStarted from the API path) whose
// unmark failed is reclaimed by a Strict MarkPod, whose input has no
// started state; EnsurePodBound then moves it to its slot. A pod binding
// arms no running task (SkipArming), so the record must keep
// ContainersStarted and stay unconfirmed: status never reports it fully
// protected. Both writes keep it: the reclaim's own, and a later MarkPod's
// rewrite after the reclaim's write failed.
func TestCR1178ReclaimKeepsTheStartedState(t *testing.T) {
	for _, failFirst := range []bool{false, true} {
		t.Run(map[bool]string{false: "written at once", true: "written on the retry"}[failFirst], func(t *testing.T) {
			ctx := context.Background()
			b, e := newGate(t)
			i := e.last()
			b.SetStartGate(true)
			mustMark(t, b, privAuditPlan, seq(5, 5))
			if err := b.EnsurePodBound(ctx, "u"); err != nil {
				t.Fatal(err)
			}
			running := gatePod(privAuditPlan)
			running.ContainersStarted = true
			if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{running}, seq(5, 5)); err != nil {
				t.Fatal(err)
			}
			if p := b.pods["u"]; p == nil || !p.pod.ContainersStarted {
				t.Fatalf("setup: the record does not know the pod runs: %+v", p)
			}
			i.unbindErr = errors.New("unbind")
			if err := b.UnmarkPod(ctx, "u", podCgroup, seq(6, 6)); err == nil {
				t.Fatal("setup: the unbind fails")
			}
			i.unbindErr = nil
			if failFirst {
				i.bindErr = map[uint64]error{podCgroup: errors.New("map full")}
				if err := b.MarkPod(ctx, gatePod(strictPlan), seq(12, 12)); err == nil {
					t.Fatal("setup: the reclaim's write fails")
				}
				i.bindErr = nil
			}
			if err := b.MarkPod(ctx, gatePod(strictPlan), seq(12, 12)); err != nil {
				t.Fatalf("the Strict reclaim: %v", err)
			}
			if err := b.EnsurePodBound(ctx, "u"); err != nil {
				t.Fatalf("EnsurePodBound: %v", err)
			}
			p := b.pods["u"]
			if p == nil || !p.pod.ContainersStarted || p.confirmed {
				t.Fatalf("the reclaimed running pod lost its started state or was confirmed: %+v", p)
			}
			if confirmed, _ := b.BoundPodPlans(); len(confirmed) != 0 {
				t.Fatal("status reports a running pod fully protected by a pod binding that arms none of its tasks")
			}
		})
	}
}

// publishSlot makes plan's slot ready through another pod (uid, cgroup):
// its mark moved to the slot by EnsurePodBound.
func publishSlot(t *testing.T, b *PrivilegeBackend, uid string, cgroup uint64, plan sandboxpolicy.Plan) {
	t.Helper()
	if err := b.MarkPod(context.Background(), testPodBinding(uid, cgroup, plan), seq(5, 5)); err != nil {
		t.Fatal(err)
	}
	if err := b.EnsurePodBound(context.Background(), types.UID(uid)); err != nil {
		t.Fatal(err)
	}
}

// TestCR1178SameCgroupBindKeepsTheStartedState (rev-c #1178 round 7 review
// MEDIUM): a running pod (its record knows ContainersStarted) is written
// again on its own cgroup by a bindPods whose input lags (started false),
// in each shape that builds a new record after the bind: its pending mark
// moving to the ready slot, a bindPending record bound again, and a change
// of combination to another ready slot. The record keeps the started
// state, stays unconfirmed, and status confirms nothing for it.
func TestCR1178SameCgroupBindKeepsTheStartedState(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, b *PrivilegeBackend) (sandboxpolicy.Plan, sandboxpolicy.Seq)
	}{
		{name: "pending mark to its slot", setup: func(t *testing.T, b *PrivilegeBackend) (sandboxpolicy.Plan, sandboxpolicy.Seq) {
			publishSlot(t, b, "v", podCgroup+5, strictPlan)
			mustMark(t, b, strictPlan, seq(5, 5))
			return strictPlan, seq(5, 5)
		}},
		{name: "bindPending bound again", setup: func(t *testing.T, b *PrivilegeBackend) (sandboxpolicy.Plan, sandboxpolicy.Seq) {
			mustMark(t, b, strictPlan, seq(5, 5))
			if err := b.EnsurePodBound(ctx, "u"); err != nil {
				t.Fatal(err)
			}
			b.pods["u"].bindPending = true // its bind into a new instance failed
			return strictPlan, seq(5, 5)
		}},
		{name: "combination change", setup: func(t *testing.T, b *PrivilegeBackend) (sandboxpolicy.Plan, sandboxpolicy.Seq) {
			publishSlot(t, b, "v", podCgroup+5, strictPlan2)
			mustMark(t, b, strictPlan, seq(5, 5))
			if err := b.EnsurePodBound(ctx, "u"); err != nil {
				t.Fatal(err)
			}
			return strictPlan2, seq(6, 6)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, _ := newGate(t)
			b.SetStartGate(true)
			plan, s := tc.setup(t, b)
			b.pods["u"].pod.ContainersStarted = true // the API path saw it run
			lagging := gatePod(plan)                 // ContainersStarted false
			if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{lagging}, s); err != nil {
				t.Fatalf("the same-cgroup bind: %v", err)
			}
			combination, _ := Combination(plan)
			p := b.pods["u"]
			if p == nil || p.pendingMark || p.bindPending || p.combination != combination {
				t.Fatalf("setup: the bind did not write the pod's slot: %+v", p)
			}
			if !p.pod.ContainersStarted || p.confirmed {
				t.Fatalf("a lagging input made the running pod's record forget it runs, or confirmed it: %+v", p)
			}
			// The node status confirms only the other pod (v, not started),
			// when it has one.
			others := 0
			if v := b.pods["v"]; v != nil && v.confirmed {
				others = 1
			}
			if confirmed, _ := b.BoundPodPlans(); len(confirmed) != others {
				t.Fatalf("status confirms %d pod plans, want %d: the running pod is reported fully protected", len(confirmed), others)
			}
		})
	}
}

// TestCR1178FailedRewriteStoresTheStartedState (CodeRabbit #1178
// 4812636924): a refresh that reports the pod's containers started tries a
// same-cgroup rewrite of its pending mark, and the kernel write fails (the
// call goes on to the next pod). The record still stores the observation:
// a later EnsurePodBound leaves the pod unconfirmed, and status confirms
// nothing. Both rewrite shapes: a plan change of the pending mark, and the
// rewrite of a pending mark whose last write failed (bindPending).
func TestCR1178FailedRewriteStoresTheStartedState(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, b *PrivilegeBackend) (sandboxpolicy.Plan, sandboxpolicy.Seq)
	}{
		{name: "plan change", setup: func(t *testing.T, b *PrivilegeBackend) (sandboxpolicy.Plan, sandboxpolicy.Seq) {
			mustMark(t, b, privAuditPlan, seq(5, 5))
			return strictPlan, seq(6, 6)
		}},
		{name: "rewrite of a failed mark", setup: func(t *testing.T, b *PrivilegeBackend) (sandboxpolicy.Plan, sandboxpolicy.Seq) {
			mustMark(t, b, strictPlan, seq(5, 5))
			b.pods["u"].bindPending = true // its write into a new instance failed
			return strictPlan, seq(5, 5)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, e := newGate(t)
			i := e.last()
			b.SetStartGate(true)
			plan, s := tc.setup(t, b)
			if p := b.pods["u"]; p == nil || !p.pendingMark || p.pod.ContainersStarted {
				t.Fatalf("setup: %+v", p)
			}
			i.bindErr = map[uint64]error{podCgroup: errors.New("map full")}
			running := gatePod(plan)
			running.ContainersStarted = true
			if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{running}, s); err == nil {
				t.Fatal("setup: the rewrite's kernel write fails")
			}
			if p := b.pods["u"]; p == nil || !p.pod.ContainersStarted {
				t.Fatalf("a failed rewrite dropped the observed started state: %+v", p)
			}
			i.bindErr = nil
			if err := b.EnsurePodBound(ctx, "u"); err != nil {
				t.Fatalf("EnsurePodBound once the kernel recovered: %v", err)
			}
			if p := b.pods["u"]; p == nil || p.pendingMark || p.confirmed {
				t.Fatalf("EnsurePodBound did not bind the slot, or confirmed a running pod: %+v", p)
			}
			if confirmed, _ := b.BoundPodPlans(); len(confirmed) != 0 {
				t.Fatal("status reports the running pod fully protected")
			}
		})
	}
}
