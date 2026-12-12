package igbackend

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// TestPublicationTable covers every cell of the publication table
// (sharedengine.go, publishLocked): one attempt's outcome (committed,
// definite, unknown) in each context (first, update, resume; a switch or
// not), and the abort of a superseded unknown switch. Each cell checks the
// pending publication, the commit, the binding's confirmation, the guard
// calls (a refence or the class-change guard) and what the fence learns.
func TestPublicationTable(t *testing.T) {
	definite := fmt.Errorf("revise: stage: %w: no free policy object", fullruntime.ErrSharedRetryableRefusal)
	unknown := fmt.Errorf("revise: %w", context.DeadlineExceeded)
	type want struct {
		committed, pending, unconfirmed bool
		// samePending: the pending publication is the one before the
		// attempt (a resume's definite refusal).
		samePending bool
		calls       []string // guard calls of the attempt
		classes     []bool   // NativeCommitted classes of the attempt
		unknowns    int      // NativeOutcomeUnknown calls of the attempt
	}
	for _, tc := range []struct {
		context   string
		switching bool
		outcome   error // nil: committed
		want      want
	}{
		{"first", false, nil, want{committed: true, classes: []bool{false}}},
		{"first", false, definite, want{pending: true, unconfirmed: true}},
		{"first", false, unknown, want{pending: true, unconfirmed: true}},
		{"update", false, nil, want{committed: true, calls: []string{"change"}, classes: []bool{false}}},
		{"update", false, definite, want{unconfirmed: true, calls: []string{"change"}}},
		{"update", false, unknown, want{pending: true, unconfirmed: true, calls: []string{"change"}}},
		{"update", true, nil, want{committed: true, calls: []string{"class:"}, classes: []bool{true}}},
		{"update", true, definite, want{calls: []string{"class:"}}},
		{"update", true, unknown, want{pending: true, calls: []string{"class:"}, unknowns: 1}},
		{"resume", false, nil, want{committed: true, calls: []string{"change"}, classes: []bool{false}}},
		{"resume", false, definite, want{pending: true, samePending: true, unconfirmed: true, calls: []string{"change"}}},
		{"resume", false, unknown, want{pending: true, unconfirmed: true, calls: []string{"change"}}},
		{"resume", true, nil, want{committed: true, calls: []string{"class:"}, classes: []bool{true}}},
		{"resume", true, definite, want{pending: true, samePending: true, calls: []string{"class:"}, unknowns: 1}},
		{"resume", true, unknown, want{pending: true, calls: []string{"class:"}, unknowns: 1}},
	} {
		name := fmt.Sprintf("%s/switch=%v/%v", tc.context, tc.switching, tc.outcome)
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f, _ := switchFixture(t, true)
			guard := &recordingGuard{}
			if err := f.backend.SetNativeChangeGuard(guard); err != nil {
				t.Fatal(err)
			}
			plan := singlePlan()
			if tc.context == "first" {
				attach := f.node.onBind
				f.node.onBind = func(s *fakeSharedSession) { attach(s); s.publishErr = tc.outcome }
			} else {
				if r, err := f.backend.Replace(ctx, f.binding, plan); err != nil || !r.Committed {
					t.Fatalf("Strict publication: %+v %v", r, err)
				}
				plan.Revision += "-next"
				if tc.switching {
					plan = intent(auditPlan())
				}
			}
			var before uint64
			if tc.context == "resume" {
				f.node.sessions[0].publishErr = unknown
				if _, err := f.backend.Replace(ctx, f.binding, plan); !errors.Is(err, sandboxpolicy.ErrPublicationPending) {
					t.Fatalf("setup unknown outcome: %v", err)
				}
				before = f.backend.records[key(f.binding)].instance.PendingGeneration()
			}
			if tc.context != "first" {
				f.node.sessions[0].publishErr = tc.outcome
			}
			guard.calls, guard.committed, guard.unknown = nil, nil, 0
			r, err := f.backend.Replace(ctx, f.binding, plan)
			rec := f.backend.records[key(f.binding)]
			pending := rec.instance.PendingGeneration()
			w := tc.want
			if r.Committed != w.committed || (pending != 0) != w.pending || (rec.pending != 0) != w.pending || r.ProtectionUnconfirmed != w.unconfirmed {
				t.Fatalf("committed %v pending %d/%d unconfirmed %v (err %v), want %+v", r.Committed, pending, rec.pending, r.ProtectionUnconfirmed, err, w)
			}
			if w.samePending && pending != before {
				t.Fatalf("pending %d, want the earlier unknown %d kept", pending, before)
			}
			if w.pending != errors.Is(err, sandboxpolicy.ErrPublicationPending) {
				t.Fatalf("err %v, pending %v", err, w.pending)
			}
			var calls []string
			for _, c := range guard.calls {
				if c == "class:"+plan.Revision {
					c = "class:"
				}
				calls = append(calls, c)
			}
			if !slices.Equal(calls, w.calls) || !slices.Equal(guard.committed, w.classes) || guard.unknown != w.unknowns {
				t.Fatalf("guard calls %v committed %v unknown %d, want %v %v %d", calls, guard.committed, guard.unknown, w.calls, w.classes, w.unknowns)
			}
		})
	}
	// abort: an unknown switch superseded by a newer switch revision is
	// dropped through the class-change guard (no refence); the fence keeps
	// maybeAudit (no NativeCommitted for the dropped publication).
	t.Run("abort/switch", func(t *testing.T) {
		ctx := context.Background()
		f, _ := switchFixture(t, true)
		guard := &recordingGuard{}
		if err := f.backend.SetNativeChangeGuard(guard); err != nil {
			t.Fatal(err)
		}
		if r, err := f.backend.Replace(ctx, f.binding, singlePlan()); err != nil || !r.Committed {
			t.Fatalf("Strict publication: %+v %v", r, err)
		}
		audit := intent(auditPlan())
		f.node.sessions[0].publishErr = unknown
		if _, err := f.backend.Replace(ctx, f.binding, audit); !errors.Is(err, sandboxpolicy.ErrPublicationPending) {
			t.Fatal(err)
		}
		f.node.sessions[0].publishErr = definite
		guard.calls, guard.committed, guard.unknown = nil, nil, 0
		next := audit
		next.Revision += "-next"
		r, err := f.backend.Replace(ctx, f.binding, next)
		rec := f.backend.records[key(f.binding)]
		if r.Committed || r.ProtectionUnconfirmed || rec.pending != 0 || rec.instance.PendingGeneration() != 0 || errors.Is(err, sandboxpolicy.ErrPublicationPending) {
			t.Fatalf("abort then definite: %+v pending %d %v", r, rec.pending, err)
		}
		if !slices.Equal(guard.calls, []string{"class:" + next.Revision, "class:" + next.Revision}) || len(guard.committed) != 0 {
			t.Fatalf("guard calls %v committed %v", guard.calls, guard.committed)
		}
	})
}
