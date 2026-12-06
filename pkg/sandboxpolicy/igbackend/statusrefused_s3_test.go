package igbackend

import (
	"context"
	"errors"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// CodeRabbit #1165 4806793247: a refresh asks for another Strict set at an
// equal sequence (refused, owner batch 16). The pod's binding still
// enforces the old set, so status reports it faulted, never confirmed,
// until a newer call applies the asked set.
func TestRefusedPlanIsNotConfirmed(t *testing.T) {
	ctx := context.Background()
	b, _ := newGate(t)
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{strictPlan, strictPlan2}); err != nil {
		t.Fatal(err)
	}
	mustMark(t, b, strictPlan, seq(5, 5))
	if err := b.EnsurePodBound(ctx, "u"); err != nil {
		t.Fatal(err)
	}
	if confirmed, faulted := b.BoundPodPlans(); len(confirmed) != 1 || len(faulted) != 0 {
		t.Fatalf("setup: bound: confirmed %d faulted %d", len(confirmed), len(faulted))
	}
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan2)}, seq(5, 5)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
		t.Fatalf("setup: another set at an equal sequence must be refused: %v", err)
	}
	if confirmed, faulted := b.BoundPodPlans(); len(confirmed) != 0 || len(faulted) != 1 {
		t.Fatalf("a refused plan change: confirmed %d faulted %d; the old set's binding must not confirm the asked one", len(confirmed), len(faulted))
	}
	// A later listing asks for the record's own set again (the same
	// record, sequence-neutral): the refusal no longer applies, and the
	// pod is confirmed again (rev-c MEDIUM: the clear is tested).
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}, seq(5, 5)); err != nil {
		t.Fatal(err)
	}
	if confirmed, faulted := b.BoundPodPlans(); len(confirmed) != 1 || len(faulted) != 0 {
		t.Fatalf("a listing that the record satisfies: confirmed %d faulted %d", len(confirmed), len(faulted))
	}
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan2)}, seq(5, 5)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
		t.Fatalf("setup: refused again: %v", err)
	}
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan2)}, seq(6, 6)); err != nil {
		t.Fatal(err)
	}
	if confirmed, faulted := b.BoundPodPlans(); len(confirmed) != 1 || len(faulted) != 0 || confirmed[0].Policies[0].Identity != strictPlan2.Policies[0].Identity {
		t.Fatalf("the newer call applied the set: confirmed %+v faulted %d", confirmed, len(faulted))
	}
}

// CodeRabbit #1165 4807244567: a newer listing asks for plan B, whose slot
// is not published yet: the write is admitted but not bound, and the pod
// keeps A's binding. Status reports it faulted until B is applied; asking
// for A again clears it.
func TestUnappliedPlanIsNotConfirmed(t *testing.T) {
	ctx := context.Background()
	b, _ := newGate(t)
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{strictPlan}); err != nil { // no slot for strictPlan2
		t.Fatal(err)
	}
	mustMark(t, b, strictPlan, seq(5, 5))
	if err := b.EnsurePodBound(ctx, "u"); err != nil {
		t.Fatal(err)
	}
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan2)}, seq(6, 6)); err != nil {
		t.Fatalf("setup: the newer listing is admitted: %v", err)
	}
	if b.pods["u"].combination == "" || b.pods["u"].pod.Plan.Policies[0].Identity != strictPlan.Policies[0].Identity {
		t.Fatalf("setup: the pod must keep A's binding: %+v", b.pods["u"])
	}
	if confirmed, faulted := b.BoundPodPlans(); len(confirmed) != 0 || len(faulted) != 1 {
		t.Fatalf("an admitted but unapplied plan: confirmed %d faulted %d", len(confirmed), len(faulted))
	}
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}, seq(7, 7)); err != nil {
		t.Fatal(err)
	}
	if confirmed, faulted := b.BoundPodPlans(); len(confirmed) != 1 || len(faulted) != 0 {
		t.Fatalf("A asked again: confirmed %d faulted %d", len(confirmed), len(faulted))
	}
}

// S3 follow-up (coderabbit-1165-r2-review-s3.md LOW): a MarkPod that leaves
// the record holding its plan, at a sequence newer than the refused
// listing's, clears the fault at once instead of at the next listing. A
// mark at the refused listing's own sequence does not: it may carry the
// input that listing refused (owner batch 16).
func TestMarkPodClearsRefusedPlan(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		bind bool // the record is bound to its slot (else a pending mark)
	}{
		"bound":   {bind: true},
		"pending": {},
	} {
		t.Run(name, func(t *testing.T) {
			b, _ := newGate(t)
			if err := b.Prepare(ctx, []sandboxpolicy.Plan{strictPlan, strictPlan2}); err != nil {
				t.Fatal(err)
			}
			mustMark(t, b, strictPlan, seq(5, 5))
			if tc.bind {
				if err := b.EnsurePodBound(ctx, "u"); err != nil {
					t.Fatal(err)
				}
			}
			if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan2)}, seq(5, 5)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
				t.Fatalf("setup: another set at an equal sequence must be refused: %v", err)
			}
			if _, faulted := b.BoundPodPlans(); len(faulted) != 1 {
				t.Fatalf("setup: the refusal must fault the pod: %d", len(faulted))
			}
			mustMark(t, b, strictPlan, seq(5, 5))
			if _, faulted := b.BoundPodPlans(); len(faulted) != 1 {
				t.Fatal("a mark at the refused listing's own sequence cleared the fault")
			}
			// The refusal itself is kept, not only the fault: a pending mark
			// is faulted anyway (PR #1231 CodeRabbit 4813351894).
			if !b.pods["u"].refusedPlan {
				t.Fatal("a mark at the refused listing's own sequence cleared refusedPlan")
			}
			mustMark(t, b, strictPlan, seq(6, 6))
			if b.pods["u"].refusedPlan {
				t.Fatal("a newer mark applied the record's plan; the fault stays until the next listing")
			}
			// A pending mark is faulted anyway ("pending mark").
			wantConfirmed, wantFaulted := 0, 1
			if tc.bind {
				wantConfirmed, wantFaulted = 1, 0
			}
			if confirmed, faulted := b.BoundPodPlans(); len(confirmed) != wantConfirmed || len(faulted) != wantFaulted {
				t.Fatalf("after the newer mark: confirmed %d faulted %d", len(confirmed), len(faulted))
			}
		})
	}
}
