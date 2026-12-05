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
