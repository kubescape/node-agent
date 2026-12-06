// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package retirement

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

// withAfterRetire sets the rig's AfterRetire to fn, recorded in the trail.
func withAfterRetire(r *rig, fn func() error) {
	r.c.cfg.AfterRetire = func(context.Context) error {
		r.t.add("after")
		return fn()
	}
}

func hasPhase(phases []string, phase string) bool {
	for _, p := range phases {
		if p == phase {
			return true
		}
	}
	return false
}

// S6: AfterRetire runs after the IG retire and before the statuses and the
// Retired entry.
func TestS6AfterRetireRunsBeforeRetired(t *testing.T) {
	r := newRig(t, newKube("3"), testRequest(testSpec(), "r-uid"))
	withAfterRetire(r, func() error { return nil })
	r.c.Step(context.Background())
	want := []string{"entry:Observed/", "retire", "after", "statuses", "entry:Retired/"}
	if got := r.t.list(); !reflect.DeepEqual(got, want) {
		t.Fatalf("order %v, want %v", got, want)
	}
}

// S6: an AfterRetire failure writes Failed (SectionLiftFailed) with the
// kernel retired, never Retired; each later Step retries it (no second IG
// call), and Retired follows only its success.
func TestS6AfterRetireFailureNeverRetiredAndRetries(t *testing.T) {
	r := newRig(t, newKube("3"), testRequest(testSpec(), "r-uid"))
	fails := 2
	withAfterRetire(r, func() error {
		if fails > 0 {
			fails--
			return errors.New("section lift partial: 1 pinned entries left")
		}
		return nil
	})
	r.c.Step(context.Background())
	if e := r.entries.last(); e.Phase != PhaseFailed || e.Reason != ReasonSectionLiftFailed || !e.KernelRetired {
		t.Fatalf("entry %+v", e)
	}
	if r.statuses.calls != 0 {
		t.Fatal("statuses rewritten before the lift succeeded")
	}
	r.c.Step(context.Background())
	if hasPhase(r.phases(), PhaseRetired+"/") || r.entries.last().Phase != PhaseFailed {
		t.Fatalf("Retired while the lift fails: %v", r.phases())
	}
	r.c.Step(context.Background())
	if r.entries.last().Phase != PhaseRetired || r.fence.calls != 1 || fails != 0 {
		t.Fatalf("after success: %v, IG calls %d", r.phases(), r.fence.calls)
	}
	if got := r.t.list(); got[len(got)-3] != "after" || got[len(got)-2] != "statuses" {
		t.Fatalf("order %v", got)
	}
	// Done: no further lift.
	r.c.Step(context.Background())
	if n := len(r.t.list()); r.t.list()[n-1] != "entry:"+PhaseRetired+"/" {
		t.Fatalf("work after done: %v", r.t.list())
	}
}

// S6: an already retired graph (a restart during the uninstall) still runs
// AfterRetire before Retired (AlreadyRetired), and a failure there is
// Failed too.
func TestS6AfterRetireOnAlreadyRetiredGraph(t *testing.T) {
	r := newRig(t, newKube("3"), testRequest(testSpec(), "r-uid"))
	r.fence.retired, r.fence.adopted = true, false
	fail := true
	withAfterRetire(r, func() error {
		if fail {
			return errors.New("lift failed")
		}
		return nil
	})
	r.c.Step(context.Background())
	if got := r.phases(); len(got) != 1 || got[0] != PhaseFailed+"/"+ReasonSectionLiftFailed || r.fence.calls != 0 {
		t.Fatalf("entries %v, IG calls %d", got, r.fence.calls)
	}
	fail = false
	r.c.Step(context.Background())
	want := []string{"after", "entry:Failed/" + ReasonSectionLiftFailed, "after", "statuses", "entry:Retired/" + ReasonAlreadyRetired}
	if got := r.t.list(); !reflect.DeepEqual(got, want) {
		t.Fatalf("order %v, want %v", got, want)
	}
}

// S6: on the NoGraph path AfterRetire runs before the NoGraph entry; a
// failure writes Failed and the next Step tries the whole path again.
func TestS6AfterRetireOnNoGraph(t *testing.T) {
	r := newRig(t, newKube("3"), testRequest(testSpec(), "r-uid"))
	r.fence.adopted, r.absent = false, true
	r.fence.retire = func(context.Context, func(context.Context) error) (Receipt, error) {
		return Receipt{}, errors.New("open enrolled graph: no such file or directory")
	}
	fail := true
	withAfterRetire(r, func() error {
		if fail {
			return errors.New("lift failed")
		}
		return nil
	})
	r.c.Step(context.Background())
	if hasPhase(r.phases(), PhaseNoGraph+"/") || r.entries.last().Reason != ReasonSectionLiftFailed || r.entries.last().KernelRetired {
		t.Fatalf("entries %v", r.phases())
	}
	fail = false
	r.c.Step(context.Background())
	if r.entries.last().Phase != PhaseNoGraph {
		t.Fatalf("entries %v", r.phases())
	}
	if got := r.t.list(); got[len(got)-2] != "after" {
		t.Fatalf("order %v", got)
	}
}

// S6: a refused request never runs AfterRetire.
func TestS6RefusedRequestNeverLifts(t *testing.T) {
	r := newRig(t, newKube("4"), testRequest(testSpec(), "r-uid")) // revision mismatch
	withAfterRetire(r, func() error { return nil })
	r.c.Step(context.Background())
	for _, op := range r.t.list() {
		if op == "after" {
			t.Fatalf("lifted on a refused request: %v", r.t.list())
		}
	}
	if r.entries.last().Phase != PhaseRefused {
		t.Fatalf("entries %v", r.phases())
	}
}
