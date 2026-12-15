package igbackend

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// An Audit to Strict revision of a live route with the intent, on a capable
// product object, asks IG for the class change (SUB-10616) and commits; the
// class IG froze becomes Strict, so a later Strict revision is an ordinary
// one. Without the intent IG is not asked and the refusal keeps the
// last-good Audit route (ExecKeepsAuditError). Fails on release A, which
// never sent AllowClassChange strictward.
func TestSharedAuditToStrictClassChange(t *testing.T) {
	ctx := context.Background()
	refusal := fmt.Errorf("revision of route slot 1 changes the execution class: %w", fullruntime.ErrSharedClassChange)
	for _, withIntent := range []bool{false, true} {
		f, fake := switchFixture(t, true)
		if r, err := f.backend.Replace(ctx, f.binding, auditPlan()); err != nil || !r.Committed {
			t.Fatalf("Audit publication: %+v %v", r, err)
		}
		s := f.node.sessions[0]
		s.compileErr = refusal
		next := singlePlan()
		next.ExecClassChange = withIntent
		r, err := f.backend.Replace(ctx, f.binding, next)
		if !withIntent {
			if !errors.As(err, new(*sandboxpolicy.ExecKeepsAuditError)) || fake.allowed != 0 {
				t.Fatalf("no intent: %v (allowed %d), want the keeps-Audit refusal", err, fake.allowed)
			}
			continue
		}
		if err != nil || !r.Committed || fake.allowed != 1 || !s.inputs[len(s.inputs)-1].AllowClassChange {
			t.Fatalf("switch to Strict: %+v %v allowed %d", r, err, fake.allowed)
		}
		inst := f.backend.records[key(f.binding)].instance.(*sharedInstance)
		if sandboxpolicy.ExecPlanAuditOnly(inst.plan) {
			t.Fatal("frozen class still Audit after the committed switch")
		}
		// The route is Strict now: the census is not read for it.
		if _, err := f.backend.ExecStrictEligibility(ctx, f.binding); err == nil {
			t.Fatal("eligibility read for a Strict route")
		}
	}
}

// IG's refusal of the switch for Audit history (its census, or the kernel's
// taint token) is a definite refusal: ExecModeSwitchTaintedError with the
// counts, nothing pending, the last-good Audit route kept, and the next
// Replace publishes again (not a resume). Before, the error fell into the
// "outcome unknown" branch and stayed pending.
func TestSharedAuditToStrictTaintedRefusal(t *testing.T) {
	ctx := context.Background()
	for _, kernel := range []bool{false, true} {
		f, _ := switchFixture(t, true)
		if r, err := f.backend.Replace(ctx, f.binding, auditPlan()); err != nil || !r.Committed {
			t.Fatalf("Audit publication: %+v %v", r, err)
		}
		s := f.node.sessions[0]
		s.compileErr = fmt.Errorf("fake: %w", fullruntime.ErrSharedClassChange)
		s.publishErr = &fullruntime.SharedClassChangeTaintedError{Slot: 1, Kernel: kernel, Census: fullruntime.SharedClassChangeCensus{
			Stamped: true, Tainted: 2, Quarantined: 1, Untracked: 3, Sticky: 1,
		}}
		r, err := f.backend.Replace(ctx, f.binding, intent(singlePlan()))
		var tainted *sandboxpolicy.ExecModeSwitchTaintedError
		if r.Committed || r.ProtectionUnconfirmed || !errors.As(err, &tainted) || errors.Is(err, sandboxpolicy.ErrPublicationPending) {
			t.Fatalf("kernel %v: %+v %v", kernel, r, err)
		}
		// Review round 8 #4: the kernel's refusal is marked (its counts are
		// the census that passed), never read as eligible.
		if want := (sandboxpolicy.ExecStrictCensus{Tainted: 3, Untracked: 3, Sticky: true, KernelMoved: kernel}); tainted.Census != want {
			t.Fatalf("census %+v, want %+v", tainted.Census, want)
		}
		rec := f.backend.records[key(f.binding)]
		if rec.revision != auditPlan().Revision || rec.pending != 0 || rec.instance.PendingGeneration() != 0 {
			t.Fatalf("refusal left a pending publication: %q %d", rec.revision, rec.pending)
		}
		s.publishErr = nil
		if r, err := f.backend.Replace(ctx, f.binding, intent(singlePlan())); err != nil || !r.Committed {
			t.Fatalf("retry after the taint cleared: %+v %v", r, err)
		}
	}
}

// The eligibility read is IG's census of a committed, Audit, unlatched
// route; anything else is unknown (an error), never eligible.
func TestSharedStrictEligibility(t *testing.T) {
	ctx := context.Background()
	f, _ := switchFixture(t, true)
	if _, err := f.backend.ExecStrictEligibility(ctx, f.binding); err == nil {
		t.Fatal("eligibility of a binding with no route")
	}
	if r, err := f.backend.Replace(ctx, f.binding, auditPlan()); err != nil || !r.Committed {
		t.Fatalf("Audit publication: %+v %v", r, err)
	}
	s := f.node.sessions[0]
	s.eligibility = fullruntime.SharedClassChangeEligibility{Eligible: true, Census: fullruntime.SharedClassChangeCensus{Stamped: true}}
	if c, err := f.backend.ExecStrictEligibility(ctx, f.binding); err != nil || !c.Eligible() {
		t.Fatalf("clean route: %+v %v", c, err)
	}
	s.eligibility = fullruntime.SharedClassChangeEligibility{Census: fullruntime.SharedClassChangeCensus{Stamped: true, Untracked: 1}}
	if c, err := f.backend.ExecStrictEligibility(ctx, f.binding); err != nil || c.Eligible() || c.Untracked != 1 {
		t.Fatalf("live untracked task: %+v %v", c, err)
	}
	// IG's verdict says eligible while its counts do not (or the reverse):
	// never eligible on a doubt.
	s.eligibility = fullruntime.SharedClassChangeEligibility{Eligible: true, Census: fullruntime.SharedClassChangeCensus{Stamped: true, Tainted: 1}}
	if c, err := f.backend.ExecStrictEligibility(ctx, f.binding); err != nil || c.Eligible() {
		t.Fatalf("disagreeing verdict: %+v %v", c, err)
	}
	s.eligibilityErr = fmt.Errorf("census: %w", fullruntime.ErrSharedRetryableRefusal)
	if _, err := f.backend.ExecStrictEligibility(ctx, f.binding); err == nil {
		t.Fatal("census error read as a census")
	}
}

// Review round 7 #2: a resume of an Audit to Strict publication whose
// outcome is unknown meets IG's taint refusal. The earlier publication
// stays pending (it may have committed Strict): the refusal is reported
// pending (ErrPublicationPending), never as a definite tainted refusal.
// A fresh publication's refusal stays definite (TestSharedAuditToStrictTaintedRefusal).
func TestSharedAuditToStrictTaintedOnResume(t *testing.T) {
	ctx := context.Background()
	f, _ := switchFixture(t, true)
	if r, err := f.backend.Replace(ctx, f.binding, auditPlan()); err != nil || !r.Committed {
		t.Fatalf("Audit publication: %+v %v", r, err)
	}
	s := f.node.sessions[0]
	s.compileErr = fmt.Errorf("fake: %w", fullruntime.ErrSharedClassChange)
	s.publishErr = errors.New("reply lost")
	if _, err := f.backend.Replace(ctx, f.binding, intent(singlePlan())); !errors.Is(err, sandboxpolicy.ErrPublicationPending) {
		t.Fatalf("unclassified error: %v, want pending", err)
	}
	pending := f.backend.records[key(f.binding)].pending
	s.publishErr = &fullruntime.SharedClassChangeTaintedError{Slot: 1, Census: fullruntime.SharedClassChangeCensus{Stamped: true, Untracked: 1}}
	r, err := f.backend.Replace(ctx, f.binding, intent(singlePlan()))
	if r.Committed || !errors.Is(err, sandboxpolicy.ErrPublicationPending) || errors.As(err, new(*sandboxpolicy.ExecModeSwitchTaintedError)) {
		t.Fatalf("resume refused for taint: %+v %v, want pending and not a definite tainted refusal", r, err)
	}
	if rec := f.backend.records[key(f.binding)]; pending == 0 || rec.pending != pending || rec.instance.PendingGeneration() == 0 {
		t.Fatalf("pending %d -> %d (instance %d), want the earlier publication kept", pending, rec.pending, rec.instance.PendingGeneration())
	}
}

// IG's census could not read the route's history at the publication
// (ErrSharedClassChangeUnstamped, not committed): a definite refusal with no
// history claimed and nothing pending. Without IG's not-committed proof the
// outcome stays unknown, and a resume keeps the earlier unknown publication.
func TestSharedAuditToStrictUnstampedRefusal(t *testing.T) {
	ctx := context.Background()
	unstamped := fmt.Errorf("revise slot 1: class-change census: setns stash recursion misses 1: %w", fullruntime.ErrSharedClassChangeUnstamped)
	notCommitted := fmt.Errorf("%w: %w", unstamped, fullruntime.ErrSharedRevisionNotCommitted)
	for name, tc := range map[string]struct {
		err              error
		resume, definite bool
	}{
		"not committed": {err: notCommitted, definite: true},
		"no proof":      {err: unstamped},
		"resume":        {err: notCommitted, resume: true},
	} {
		t.Run(name, func(t *testing.T) {
			f, _ := switchFixture(t, true)
			if r, err := f.backend.Replace(ctx, f.binding, auditPlan()); err != nil || !r.Committed {
				t.Fatalf("Audit publication: %+v %v", r, err)
			}
			s := f.node.sessions[0]
			s.compileErr = fmt.Errorf("fake: %w", fullruntime.ErrSharedClassChange)
			if tc.resume {
				s.publishErr = errors.New("reply lost")
				if _, err := f.backend.Replace(ctx, f.binding, intent(singlePlan())); !errors.Is(err, sandboxpolicy.ErrPublicationPending) {
					t.Fatalf("unclassified error: %v, want pending", err)
				}
			}
			s.publishErr = tc.err
			r, err := f.backend.Replace(ctx, f.binding, intent(singlePlan()))
			var refused *sandboxpolicy.ExecModeSwitchTaintedError
			if r.Committed || !errors.Is(err, fullruntime.ErrSharedClassChangeUnstamped) || errors.As(err, &refused) != tc.definite {
				t.Fatalf("refusal: %+v %v, want definite %v", r, err, tc.definite)
			}
			if tc.definite && refused.Census != (sandboxpolicy.ExecStrictCensus{Unstamped: true}) {
				t.Fatalf("census %+v, want unstamped only", refused.Census)
			}
			if pending := f.backend.records[key(f.binding)].instance.PendingGeneration() != 0; pending == tc.definite {
				t.Fatalf("pending %v, want %v", pending, !tc.definite)
			}
		})
	}
}

// Review round 13 #2(a): IG's sticky history lasts the route incarnation's
// life, so a sticky census is read once and kept (never eligible again); a
// census without it is read at each call.
func TestSharedStrictEligibilityStickyMemo(t *testing.T) {
	ctx := context.Background()
	f, _ := switchFixture(t, true)
	if r, err := f.backend.Replace(ctx, f.binding, auditPlan()); err != nil || !r.Committed {
		t.Fatalf("Audit publication: %+v %v", r, err)
	}
	s := f.node.sessions[0]
	s.eligibility = fullruntime.SharedClassChangeEligibility{Census: fullruntime.SharedClassChangeCensus{Stamped: true, Untracked: 1}}
	for range 2 {
		if _, err := f.backend.ExecStrictEligibility(ctx, f.binding); err != nil {
			t.Fatal(err)
		}
	}
	if s.eligibilityReads != 2 {
		t.Fatalf("non-sticky census read %d times, want 2", s.eligibilityReads)
	}
	s.eligibility = fullruntime.SharedClassChangeEligibility{Census: fullruntime.SharedClassChangeCensus{Stamped: true, Sticky: 1}}
	s.eligibilityReads = 0
	for i := range 3 {
		c, err := f.backend.ExecStrictEligibility(ctx, f.binding)
		if err != nil || c.Eligible() || !c.Sticky || (i > 0) != c.CountsUnread {
			t.Fatalf("read %d: %+v %v", i, c, err)
		}
	}
	if s.eligibilityReads != 1 {
		t.Fatalf("sticky census read %d times over 3 refreshes, want 1", s.eligibilityReads)
	}
}

// Review round 20 #2: an unstamped census (IG's history cell of another
// incarnation, after a slot recycle) is unknown for its read only: its
// sticky bit is never kept as the container's lasting history. A later
// stamped clean census makes the route eligible.
func TestSharedStrictEligibilityUnstampedStickyNotKept(t *testing.T) {
	ctx := context.Background()
	f, _ := switchFixture(t, true)
	if r, err := f.backend.Replace(ctx, f.binding, auditPlan()); err != nil || !r.Committed {
		t.Fatalf("Audit publication: %+v %v", r, err)
	}
	s := f.node.sessions[0]
	s.eligibility = fullruntime.SharedClassChangeEligibility{Census: fullruntime.SharedClassChangeCensus{Stamped: false, Sticky: 1}}
	if c, err := f.backend.ExecStrictEligibility(ctx, f.binding); err != nil || c.Eligible() || !c.Unstamped || c.Sticky {
		t.Fatalf("unstamped read: %+v %v, want unknown (not eligible, unstamped, no history claimed)", c, err)
	}
	s.eligibility = fullruntime.SharedClassChangeEligibility{Eligible: true, Census: fullruntime.SharedClassChangeCensus{Stamped: true}}
	c, err := f.backend.ExecStrictEligibility(ctx, f.binding)
	if err != nil || !c.Eligible() || c.Sticky || s.eligibilityReads != 2 {
		t.Fatalf("stamped clean read: %+v %v (reads %d), want eligible", c, err, s.eligibilityReads)
	}
}

// A failed attestation of the committed Audit route says whether IG withdrew
// the binding (ExecBindingTerminalError): the fence's rollback then never
// attests, and the controller releases the child or reports it ended.
func TestAttestCommittedAuditNamesWithdrawal(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		read error
		want bool
	}{
		{fmt.Errorf("fake: %w", fullruntime.ErrSharedBindingWithdrawn), true},
		{errors.New("fake: map read"), false},
		{nil, false},
	} {
		f, _ := switchFixture(t, true)
		if r, err := f.backend.Replace(ctx, f.binding, auditPlan()); err != nil && !r.Committed {
			t.Fatalf("Audit publication: %+v %v", r, err)
		}
		s := f.node.sessions[0]
		s.eligibilityErr = tc.read
		s.status = func(st *fullruntime.SharedBindingStatus) { st.Fault = errors.New("route slot 1 is not last-good") }
		_, err := f.backend.AttestCommittedAuditGeneration(ctx, f.binding)
		if err == nil || errors.As(err, new(*sandboxpolicy.ExecBindingTerminalError)) != tc.want {
			t.Fatalf("census read %v: %v, want terminal %v", tc.read, err, tc.want)
		}
	}
}

// PR 1297 review: the withdrawal read after an attestation that ran into the
// caller's deadline never waits for the instance, which a native update holds
// for its whole publication.
func TestAttestCommittedAuditWithdrawalReadBounded(t *testing.T) {
	f, _ := switchFixture(t, true)
	if r, err := f.backend.Replace(context.Background(), f.binding, auditPlan()); err != nil || !r.Committed {
		t.Fatalf("Audit publication: %+v %v", r, err)
	}
	instance := f.backend.records[key(f.binding)].instance.(*sharedInstance)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.node.sessions[0].status = func(st *fullruntime.SharedBindingStatus) {
		instance.mu.Lock() // the update, for longer than the deadline
		cancel()
		st.Fault = errors.New("route slot 1 is not last-good")
	}
	done := make(chan error, 1)
	go func() {
		_, err := f.backend.AttestCommittedAuditGeneration(ctx, f.binding)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("attested a faulted route")
		}
	case <-time.After(5 * time.Second):
		t.Error("the withdrawal read waited for the instance past the deadline")
	}
	instance.mu.Unlock()
}
