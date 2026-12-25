package igbackend

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	goruntime "runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime/local"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2/content/memory"
)

// Without the exec fence, IG refuses an Audit to Strict revision of a live
// route (ErrSharedClassChange at Compile, before any command). The refusal
// is named like the fence's (ExecKeepsAuditError), so the status reports
// the same reason, and the last-good Audit route stays committed. A Strict
// to Audit refusal is not that refusal.
func TestSharedAuditToStrictClassChangeKeepsAudit(t *testing.T) {
	ctx := context.Background()
	refusal := fmt.Errorf("revision of route slot 1 changes the execution class: %w", fullruntime.ErrSharedClassChange)
	for _, tc := range []struct {
		name        string
		first, next sandboxpolicy.Plan
		keepsAudit  bool
	}{
		{"audit to strict", auditPlan(), singlePlan(), true},
		{"strict to audit", singlePlan(), auditPlan(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProductFixture(t)
			if r, err := f.backend.Replace(ctx, f.binding, tc.first); err != nil || !r.Committed {
				t.Fatalf("first publication: %+v %v", r, err)
			}
			s := f.node.sessions[0]
			s.compileErr = refusal
			r, err := f.backend.Replace(ctx, f.binding, tc.next)
			if err == nil || r.Committed {
				t.Fatalf("class change committed: %+v %v", r, err)
			}
			var kept *sandboxpolicy.ExecKeepsAuditError
			if errors.As(err, &kept) != tc.keepsAudit || !errors.Is(err, fullruntime.ErrSharedClassChange) {
				t.Fatalf("refusal %v: keeps-Audit %v, want %v", err, errors.As(err, &kept), tc.keepsAudit)
			}
			if tc.keepsAudit && !errors.Is(err, sandboxpolicy.ErrExecKeepsAudit) {
				t.Fatalf("refusal does not unwrap to ErrExecKeepsAudit: %v", err)
			}
			rec := f.backend.records[key(f.binding)]
			if rec == nil || rec.instance == nil || rec.revision != tc.first.Revision || rec.pending != 0 || len(s.removedAt) != 0 {
				t.Fatalf("last-good route not kept: %+v removed %v", rec, s.removedAt)
			}
		})
	}
}

var errFakeDraining = errors.New("fake: revision drain timed out (ErrSharedRevisionDraining)")

// fakeClassChange stands in for the IG class-change API: a capable
// product object whose Allow makes the session accept the
// class change (it clears the session's ErrSharedClassChange refusal), and
// whose drain refusal is errFakeDraining.
type fakeClassChange struct {
	supported bool
	session   func() *fakeSharedSession
	allowed   int
}

func (f *fakeClassChange) Supported() bool { return f.supported }
func (f *fakeClassChange) Allow(p *fullruntime.SharedBindingPolicy) {
	p.AllowClassChange = true // as nodeClassChange: the input asks IG
	f.allowed++
	if s := f.session(); s != nil && errors.Is(s.compileErr, fullruntime.ErrSharedClassChange) {
		s.compileErr = nil
	}
}
func (f *fakeClassChange) Draining(err error) bool { return errors.Is(err, errFakeDraining) }

func switchFixture(t *testing.T, supported bool) (*sharedFixture, *fakeClassChange) {
	t.Helper()
	f := newProductFixture(t)
	fake := &fakeClassChange{supported: supported, session: func() *fakeSharedSession {
		if len(f.node.sessions) == 0 {
			return nil
		}
		return f.node.sessions[0]
	}}
	f.engine.classChange = fake
	return f, fake
}

func intent(p sandboxpolicy.Plan) sandboxpolicy.Plan {
	p.ExecClassChange = true
	return p
}

// A Strict to Audit revision of a live route with the intent, on a capable
// product object, asks IG for the class change and commits; the class IG
// froze becomes Audit, so a later Strict revision is the Audit to Strict
// refusal (ExecKeepsAuditError). Without the capability (an older product object) or
// without the intent, IG is not asked and refuses as before.
func TestSharedStrictToAuditClassChange(t *testing.T) {
	ctx := context.Background()
	refusal := fmt.Errorf("revision of route slot 1 changes the execution class: %w", fullruntime.ErrSharedClassChange)
	for _, tc := range []struct {
		name              string
		supported, intent bool
		commit            bool
	}{
		{"capable with intent", true, true, true},
		{"older object with intent", false, true, false},
		{"capable without intent", true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, fake := switchFixture(t, tc.supported)
			if got := f.backend.ExecModeSwitchSupported(); got != tc.supported {
				t.Fatalf("ExecModeSwitchSupported %v", got)
			}
			if r, err := f.backend.Replace(ctx, f.binding, singlePlan()); err != nil || !r.Committed {
				t.Fatalf("Strict publication: %+v %v", r, err)
			}
			s := f.node.sessions[0]
			s.compileErr = refusal
			next := auditPlan()
			next.ExecClassChange = tc.intent
			r, err := f.backend.Replace(ctx, f.binding, next)
			if r.Committed != tc.commit || (fake.allowed > 0) != tc.commit {
				t.Fatalf("committed %v (allowed %d): %v", r.Committed, fake.allowed, err)
			}
			if !tc.commit {
				if !errors.Is(err, fullruntime.ErrSharedClassChange) || errors.As(err, new(*sandboxpolicy.ExecKeepsAuditError)) {
					t.Fatalf("refusal %v, want IG's class-change refusal as today", err)
				}
				return
			}
			if err != nil || r.ProtectionUnconfirmed {
				t.Fatalf("switch: %+v %v", r, err)
			}
			// The frozen class is Audit now.
			s.compileErr = refusal
			if _, err := f.backend.Replace(ctx, f.binding, singlePlan()); !errors.As(err, new(*sandboxpolicy.ExecKeepsAuditError)) {
				t.Fatalf("Strict after the switch: %v, want the Audit to Strict refusal", err)
			}
		})
	}
}

// IG's drain refusal of a class change (at Compile or at the commit) is
// ExecModeSwitchDrainingError: nothing is pending, the last-good Strict
// route stays committed, and the next attempt commits.
func TestSharedStrictToAuditDraining(t *testing.T) {
	ctx := context.Background()
	for _, at := range []string{"compile", "publish"} {
		t.Run(at, func(t *testing.T) {
			f, _ := switchFixture(t, true)
			if r, err := f.backend.Replace(ctx, f.binding, singlePlan()); err != nil || !r.Committed {
				t.Fatalf("Strict publication: %+v %v", r, err)
			}
			s := f.node.sessions[0]
			if at == "compile" {
				s.compileErr = errFakeDraining
			} else {
				s.publishErr = errFakeDraining
			}
			r, err := f.backend.Replace(ctx, f.binding, intent(auditPlan()))
			var draining *sandboxpolicy.ExecModeSwitchDrainingError
			if r.Committed || !errors.As(err, &draining) {
				t.Fatalf("drain refusal: %+v %v", r, err)
			}
			rec := f.backend.records[key(f.binding)]
			if rec.revision != singlePlan().Revision || rec.instance.PendingGeneration() != 0 || r.ProtectionUnconfirmed {
				t.Fatalf("last-good not kept: revision %q pending %d unconfirmed %v", rec.revision, rec.instance.PendingGeneration(), r.ProtectionUnconfirmed)
			}
			s.compileErr, s.publishErr = nil, nil
			if r, err := f.backend.Replace(ctx, f.binding, intent(auditPlan())); err != nil || !r.Committed {
				t.Fatalf("retry: %+v %v", r, err)
			}
		})
	}
}

// classGuard records which guard call each native change used.
type classGuard struct{ calls []string }

func (g *classGuard) BeforeNativeChange(context.Context, sandboxpolicy.Binding) error {
	g.calls = append(g.calls, "change")
	return nil
}
func (g *classGuard) BeforeNativeClassChange(_ context.Context, _ sandboxpolicy.Binding, revision string) (bool, error) {
	g.calls = append(g.calls, "class:"+revision)
	return true, nil
}

// Only a publication with the switch intent asks the fence's class-change
// guard (which keeps the Strict handover for a switching binding); every
// other native update asks BeforeNativeChange (a refence).
func TestFullBackendClassChangeGuard(t *testing.T) {
	ctx := context.Background()
	f, _ := switchFixture(t, true)
	guard := &classGuard{}
	if err := f.backend.SetNativeChangeGuard(guard); err != nil {
		t.Fatal(err)
	}
	if _, err := f.backend.Replace(ctx, f.binding, singlePlan()); err != nil {
		t.Fatal(err)
	}
	second := singlePlan()
	second.Revision = "strict-2"
	second.Policies[0].Exec.Default = "allow"
	if _, err := f.backend.Replace(ctx, f.binding, second); err != nil {
		t.Fatal(err)
	}
	if _, err := f.backend.Replace(ctx, f.binding, intent(auditPlan())); err != nil {
		t.Fatal(err)
	}
	want := []string{"change", "class:" + auditPlan().Revision}
	if fmt.Sprint(guard.calls) != fmt.Sprint(want) {
		t.Fatalf("guard calls %v, want %v", guard.calls, want)
	}
}

// capableNode is a started node whose product object advertises the class
// change (realSharedNode forwards NodeEnforcer.SupportsClassChange).
type capableNode struct{ sharedNode }

func (capableNode) SupportsClassChange() bool { return true }

// capableFixture uses the real nodeClassChange on a node that advertises the
// capability once started.
func capableFixture(t *testing.T) *sharedFixture {
	t.Helper()
	f := newProductFixture(t)
	start := f.engine.start
	f.engine.start = func(ctx context.Context) (sharedNode, error) {
		n, err := start(ctx)
		if err != nil {
			return nil, err
		}
		return capableNode{n}, nil
	}
	return f
}

// How IG's refusals of a class change map (release A). Only a real drain
// (ErrSharedRevisionDraining: the route busy past the drain timeout, or a
// retiring record still held) is ExecModeSwitchDrainingError. Every other
// retryable refusal (ErrSharedRetryableRefusal alone: no free policy object,
// a kernel retry) is a plain publication error: last-good kept, retried at
// the next refresh, reported ExecModeSwitching by the controller. Matched
// with errors.Is on IG's sentinels, never on the message.
func TestSharedClassChangeRefusalMapping(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		err      error
		draining bool
	}{
		{"route busy past the drain timeout", fmt.Errorf("revise: route busy: %w", fullruntime.ErrSharedRevisionDraining), true},
		{"class change did not drain", fmt.Errorf("class change of route slot 1: the route did not drain within 10s: %w", fullruntime.ErrSharedRevisionDraining), true},
		{"retiring record held", fullruntime.ErrSharedRevisionDraining, true},
		{"no free policy object", fmt.Errorf("stage: %w: no free policy object for 4 cells until a retired object's pins drain", fullruntime.ErrSharedRetryableRefusal), false},
		{"kernel retry", fmt.Errorf("revise: %w", fullruntime.ErrSharedRetryableRefusal), false},
		{"not a drain, message says drain", errors.New("route busy: the route did not drain"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := (nodeClassChange{}).Draining(tc.err); got != tc.draining {
				t.Fatalf("Draining %v", got)
			}
			f := capableFixture(t)
			if r, err := f.backend.Replace(ctx, f.binding, singlePlan()); err != nil || !r.Committed {
				t.Fatalf("Strict publication: %+v %v", r, err)
			}
			if !f.backend.ExecModeSwitchSupported() {
				t.Fatal("capable node not supported")
			}
			s := f.node.sessions[0]
			s.publishErr = tc.err
			r, err := f.backend.Replace(ctx, f.binding, intent(auditPlan()))
			if r.Committed || !errors.Is(err, tc.err) {
				t.Fatalf("refusal: %+v %v", r, err)
			}
			if got := errors.As(err, new(*sandboxpolicy.ExecModeSwitchDrainingError)); got != tc.draining {
				t.Fatalf("ExecModeSwitchDrainingError %v: %v", got, err)
			}
			if last := s.inputs[len(s.inputs)-1]; !last.AllowClassChange {
				t.Fatal("switch publication without AllowClassChange")
			}
			if rec := f.backend.records[key(f.binding)]; rec.revision != singlePlan().Revision {
				t.Fatalf("last-good not kept: %q", rec.revision)
			}
			s.publishErr = nil
			if r, err := f.backend.Replace(ctx, f.binding, intent(auditPlan())); err != nil || !r.Committed {
				t.Fatalf("retry: %+v %v", r, err)
			}
		})
	}
	// The capability is the started node's: none before a start, none on a
	// node that does not advertise it.
	f := newProductFixture(t)
	if f.backend.ExecModeSwitchSupported() {
		t.Fatal("supported before the node started")
	}
	if _, err := f.backend.Replace(ctx, f.binding, singlePlan()); err != nil {
		t.Fatal(err)
	}
	if f.backend.ExecModeSwitchSupported() {
		t.Fatal("supported on a node without the capability")
	}
}

// IG's drain wait for a busy route must end before FullBackend's operation
// timeout does: otherwise the context ends it, and a Strict to Audit switch
// that waits for an exec fails with the context error and a pending
// publication instead of ErrSharedRevisionDraining. Before, the agent left
// the drain timeout 0 (IG's default, 10 s, above the 5 s operation bound).
func TestSharedRevisionDrainTimeoutBelowOperationTimeout(t *testing.T) {
	if got := (SharedEngineConfig{}).nodeConfig().RevisionDrainTimeout; got <= 0 || got >= FullOperationTimeout {
		t.Fatalf("revision drain timeout %s, want in (0, %s)", got, FullOperationTimeout)
	}
	if got := (SharedEngineConfig{RevisionDrainTimeout: time.Second}).nodeConfig().RevisionDrainTimeout; got != time.Second {
		t.Fatalf("explicit drain timeout replaced: %s", got)
	}
}

// An ordinary revision (Strict to Strict, no intent) that IG refuses for a
// drain (ErrSharedRevisionDraining: staged object discarded, nothing
// published) is a refusal with nothing pending: the last-good route stays,
// the binding is not unconfirmed, and the next Replace publishes again
// instead of resuming an unknown outcome (which refences the fence child).
// Before, only a switch's drain refusal was mapped; any other revision kept
// it pending ("requires finalization").
func TestSharedOrdinaryRevisionDrainRefusalNotPending(t *testing.T) {
	ctx := context.Background()
	f, _ := switchFixture(t, true)
	guard := &classGuard{}
	if err := f.backend.SetNativeChangeGuard(guard); err != nil {
		t.Fatal(err)
	}
	first := singlePlan()
	if r, err := f.backend.Replace(ctx, f.binding, first); err != nil || !r.Committed {
		t.Fatalf("Strict publication: %+v %v", r, err)
	}
	next := singlePlan()
	next.Revision = first.Revision + "-next"
	s := f.node.sessions[0]
	s.publishErr = fmt.Errorf("revise: route busy: %w", fullruntime.ErrSharedRevisionDraining)
	// The guard refenced the child before the update (BeforeNativeChange):
	// with nothing committed it has no handover, so the binding is
	// unconfirmed, never "last-good enforced".
	r, err := f.backend.Replace(ctx, f.binding, next)
	if r.Committed || !r.ProtectionUnconfirmed || !errors.Is(err, fullruntime.ErrSharedRevisionDraining) || errors.As(err, new(*sandboxpolicy.ExecModeSwitchDrainingError)) {
		t.Fatalf("drain refusal: %+v %v", r, err)
	}
	rec := f.backend.records[key(f.binding)]
	if rec.revision != first.Revision || rec.instance.PendingGeneration() != 0 || rec.pending != 0 {
		t.Fatalf("drain refusal left a pending publication: revision %q pending %d/%d", rec.revision, rec.instance.PendingGeneration(), rec.pending)
	}
	s.publishErr = nil
	guard.calls = nil
	if r, err := f.backend.Replace(ctx, f.binding, next); err != nil || !r.Committed || r.ActiveRevision != next.Revision {
		t.Fatalf("retry: %+v %v", r, err)
	}
	if len(guard.calls) != 1 {
		t.Fatalf("retry native changes %v, want one publication (no resume)", guard.calls)
	}
}

// recordingGuard is classGuard that also records each committed class.
type recordingGuard struct {
	classGuard
	committed []bool
	unknown   int
}

func (g *recordingGuard) NativeOutcomeUnknown(sandboxpolicy.Binding) { g.unknown++ }

func (g *recordingGuard) NativeCommitted(_ sandboxpolicy.Binding, audit bool) {
	g.committed = append(g.committed, audit)
}

// FullBackend reports the exec class of each committed publication to the
// guard (NativeClassRecorder) inside Replace, before the caller runs any
// fence step: the Strict revision as Strict, a switch's Audit commit as
// Audit, and nothing for a refused revision. The fence's custody class
// then follows the route, whatever later fence step fails.
func TestFullBackendReportsCommittedClass(t *testing.T) {
	ctx := context.Background()
	f, _ := switchFixture(t, true)
	guard := &recordingGuard{}
	if err := f.backend.SetNativeChangeGuard(guard); err != nil {
		t.Fatal(err)
	}
	if r, err := f.backend.Replace(ctx, f.binding, singlePlan()); err != nil || !r.Committed {
		t.Fatalf("Strict publication: %+v %v", r, err)
	}
	s := f.node.sessions[0]
	s.publishErr = errFakeDraining
	if r, _ := f.backend.Replace(ctx, f.binding, intent(auditPlan())); r.Committed {
		t.Fatal("drain refusal committed")
	}
	s.publishErr = nil
	if r, err := f.backend.Replace(ctx, f.binding, intent(auditPlan())); err != nil || !r.Committed {
		t.Fatalf("switch: %+v %v", r, err)
	}
	if want := []bool{false, true}; len(guard.committed) != 2 || guard.committed[0] != want[0] || guard.committed[1] != want[1] {
		t.Fatalf("committed classes %v, want %v (Strict, then the switch's Audit)", guard.committed, want)
	}
}

// A definite pre-commit retryable refusal other than a drain (IG's "stage: no
// free policy object", a RETRY command result) leaves nothing pending: IG
// discarded the staged object. The next refresh then never resumes it, so it
// never refences the last-good Strict child: a switch retries through the
// class-change guard only, and a return to the last-good plan touches no
// guard at all.
func TestSharedRetryableRefusalNotPending(t *testing.T) {
	stageRefusal := fmt.Errorf("revise slot 1: stage: %w: no free policy object for 4 cells until a retired object's pins drain", fullruntime.ErrSharedRetryableRefusal)
	retryRefusal := fmt.Errorf("revise: %w", fullruntime.ErrSharedRetryableRefusal)
	for _, refusal := range []error{stageRefusal, retryRefusal} {
		t.Run("switch/"+refusal.Error(), func(t *testing.T) {
			ctx := context.Background()
			f, _ := switchFixture(t, true)
			guard := &classGuard{}
			if err := f.backend.SetNativeChangeGuard(guard); err != nil {
				t.Fatal(err)
			}
			if r, err := f.backend.Replace(ctx, f.binding, singlePlan()); err != nil || !r.Committed {
				t.Fatalf("Strict publication: %+v %v", r, err)
			}
			s := f.node.sessions[0]
			s.publishErr = refusal
			audit := intent(auditPlan())
			r, err := f.backend.Replace(ctx, f.binding, audit)
			if r.Committed || r.ProtectionUnconfirmed || !errors.Is(err, fullruntime.ErrSharedRetryableRefusal) {
				t.Fatalf("refusal: %+v %v", r, err)
			}
			rec := f.backend.records[key(f.binding)]
			if rec.instance.PendingGeneration() != 0 || rec.pending != 0 {
				t.Fatalf("refusal left a pending publication: %d/%d", rec.instance.PendingGeneration(), rec.pending)
			}
			s.publishErr = nil
			guard.calls = nil
			if r, err := f.backend.Replace(ctx, f.binding, audit); err != nil || !r.Committed {
				t.Fatalf("retry: %+v %v", r, err)
			}
			if want := []string{"class:" + audit.Revision}; !reflect.DeepEqual(guard.calls, want) {
				t.Fatalf("retry native changes %v, want %v (no refence)", guard.calls, want)
			}
		})
		t.Run("strict/"+refusal.Error(), func(t *testing.T) {
			ctx := context.Background()
			f, _ := switchFixture(t, true)
			guard := &classGuard{}
			if err := f.backend.SetNativeChangeGuard(guard); err != nil {
				t.Fatal(err)
			}
			first := singlePlan()
			if r, err := f.backend.Replace(ctx, f.binding, first); err != nil || !r.Committed {
				t.Fatalf("Strict publication: %+v %v", r, err)
			}
			next := singlePlan()
			next.Revision = first.Revision + "-next"
			s := f.node.sessions[0]
			s.publishErr = refusal
			if r, err := f.backend.Replace(ctx, f.binding, next); r.Committed || !r.ProtectionUnconfirmed || !errors.Is(err, fullruntime.ErrSharedRetryableRefusal) {
				t.Fatalf("refusal: %+v %v", r, err)
			}
			s.publishErr = nil
			guard.calls = nil
			if r, err := f.backend.Replace(ctx, f.binding, first); err != nil || !r.Committed || r.ActiveRevision != first.Revision {
				t.Fatalf("last-good plan: %+v %v", r, err)
			}
			if len(guard.calls) != 0 {
				t.Fatalf("last-good plan native changes %v, want none (no refence, no abort)", guard.calls)
			}
		})
	}
}

// A retryable refusal of the first publication keeps the binding: there is
// no live route, so the publication stays pending and resumes on the same
// session. Stopping it would make IG refuse the cgroup's rebind
// (ErrSharedBindingWithdrawn) for the container's life.
func TestSharedFirstPublicationRetryableRefusalKeepsBinding(t *testing.T) {
	ctx := context.Background()
	f, _ := switchFixture(t, true)
	attach := f.node.onBind
	f.node.onBind = func(s *fakeSharedSession) {
		attach(s)
		s.publishErr = fmt.Errorf("publish: stage: %w: no free policy object", fullruntime.ErrSharedRetryableRefusal)
	}
	plan := singlePlan()
	if r, err := f.backend.Replace(ctx, f.binding, plan); r.Committed || !errors.Is(err, fullruntime.ErrSharedRetryableRefusal) {
		t.Fatalf("refused first publication: %+v %v", r, err)
	}
	if len(f.node.sessions) != 1 {
		t.Fatalf("binding sessions %d, want 1", len(f.node.sessions))
	}
	f.node.sessions[0].publishErr = nil
	if r, err := f.backend.Replace(ctx, f.binding, plan); err != nil || !r.Committed {
		t.Fatalf("retry: %+v %v", r, err)
	}
	if len(f.node.sessions) != 1 {
		t.Fatalf("retry rebound the cgroup: %d sessions, want 1", len(f.node.sessions))
	}
}

// A switch publication whose outcome is unknown stays pending, and the
// guard learns the route may run Audit (NativeOutcomeUnknown). This covers
// an error IG does not classify (here a context error): IG's session stays
// publishable, so the next refresh resumes it, or aborts it for a newer
// switch revision, through the class-change guard: no refence, which would
// deny every exec until the weaken. An undecidable revise
// (ErrSharedPublishUnknown) latches IG's session instead:
// TestSharedSwitchUndecidableRevisionEndsBinding.
func TestSharedSwitchUnknownOutcomeKeepsHandover(t *testing.T) {
	for _, superseded := range []bool{false, true} {
		ctx := context.Background()
		f, _ := switchFixture(t, true)
		guard := &recordingGuard{}
		if err := f.backend.SetNativeChangeGuard(guard); err != nil {
			t.Fatal(err)
		}
		if r, err := f.backend.Replace(ctx, f.binding, singlePlan()); err != nil || !r.Committed {
			t.Fatalf("Strict publication: %+v %v", r, err)
		}
		s := f.node.sessions[0]
		s.publishErr = fmt.Errorf("revise: %w", context.DeadlineExceeded)
		audit := intent(auditPlan())
		r, err := f.backend.Replace(ctx, f.binding, audit)
		if r.Committed || !errors.Is(err, sandboxpolicy.ErrPublicationPending) || guard.unknown != 1 || s.withdrawn {
			t.Fatalf("unknown outcome: %+v %v, unknown reports %d, session withdrawn %v", r, err, guard.unknown, s.withdrawn)
		}
		s.publishErr = nil
		guard.calls = nil
		next := audit
		if superseded {
			next.Revision += "-next"
		}
		if r, err := f.backend.Replace(ctx, f.binding, next); err != nil || !r.Committed {
			t.Fatalf("superseded %v: finalize: %+v %v", superseded, r, err)
		}
		for _, call := range guard.calls {
			if call != "class:"+next.Revision {
				t.Fatalf("superseded %v: native changes %v, want only class:%s (no refence)", superseded, guard.calls, next.Revision)
			}
		}
		if len(guard.calls) == 0 {
			t.Fatalf("superseded %v: no class-change guard call", superseded)
		}
	}
}

// IG #80: a Strict to Audit switch revise whose read-back cannot decide
// (ErrSharedPublishUnknown) latches IG's session withdrawn, so the next
// refresh's resume is refused (ErrSharedBindingWithdrawn) and the binding
// ends. The route may run either class until it is withdrawn, so:
//   - R1: the guard is told the route may be Audit and never told a commit
//     (NativeCommitted is the only call that clears the fence's
//     maybeAudit), and no native change refences the child (only the
//     class-change guard, which keeps the handover, is asked);
//   - R4: the terminal binding is never Audit (IG froze the route Strict),
//     so Check runs on every refresh: when the kernel route moved it fails
//     and the binding is unconfirmed; when it still reads the last-good
//     Strict tuple the Strict claim rests on that read, and the error
//     still names the ended binding (the controller is never Ready:
//     TestInvariants "switch/unknown, then terminal");
//   - the route may run the undecided revision for the container's life,
//     so its verdicts still decode with its provenance, also after a
//     newer revision superseded (aborted) it.
func TestSharedSwitchUndecidableRevisionEndsBinding(t *testing.T) {
	for _, tc := range []struct{ moved, superseded bool }{{true, false}, {false, false}, {false, true}} {
		moved := tc.moved
		t.Run(fmt.Sprintf("kernel route moved %v superseded %v", tc.moved, tc.superseded), func(t *testing.T) {
			ctx := context.Background()
			f, _ := switchFixture(t, true)
			guard := &recordingGuard{}
			if err := f.backend.SetNativeChangeGuard(guard); err != nil {
				t.Fatal(err)
			}
			if r, err := f.backend.Replace(ctx, f.binding, singlePlan()); err != nil || !r.Committed {
				t.Fatalf("Strict publication: %+v %v", r, err)
			}
			s := f.node.sessions[0]
			inspects := 0
			s.status = func(st *fullruntime.SharedBindingStatus) {
				inspects++
				st.Attached = true
				if moved {
					st.Fault = errors.New("route slot 1 is not the last-good tuple")
				}
			}
			s.publishErr = fmt.Errorf("revise: %w", &fullruntime.ErrSharedPublishUnknown{Slot: 1, Cgroup: 19, Scope: 0x5c09e, Err: errors.New("read-back failed")})
			audit := intent(auditPlan())
			latched := s.route + 1 // the undecided revision's route generation
			r, err := f.backend.Replace(ctx, f.binding, audit)
			if r.Committed || !errors.Is(err, sandboxpolicy.ErrPublicationPending) || !errors.Is(err, sandboxpolicy.ErrPublicationLatched) || guard.unknown != 1 || !s.withdrawn ||
				strings.Contains(err.Error(), "finalized at the next refresh") || strings.Contains(err.Error(), "requires finalization") {
				t.Fatalf("undecidable revise: %+v %v, unknown reports %d, session withdrawn %v", r, err, guard.unknown, s.withdrawn)
			}
			committed := len(guard.committed)
			guard.calls = nil
			next := audit
			if tc.superseded {
				next.Revision += "-next"
			}
			for i := range 3 {
				before := inspects
				r, err := f.backend.Replace(ctx, f.binding, next)
				var terminal *sandboxpolicy.ExecBindingTerminalError
				if !errors.As(err, &terminal) || terminal.Audit || !errors.Is(err, fullruntime.ErrSharedBindingWithdrawn) {
					t.Fatalf("refresh %d: want a Strict terminal withdrawn binding, got %v", i, err)
				}
				if r.Committed || inspects == before || r.ProtectionUnconfirmed != moved {
					t.Fatalf("refresh %d: %+v, Check ran %v (route moved %v)", i, r, inspects != before, moved)
				}
				rec := f.backend.records[key(f.binding)]
				if rec.pending != 0 || rec.instance.PendingGeneration() != 0 {
					t.Fatalf("refresh %d: pending %d/%d after the end", i, rec.pending, rec.instance.PendingGeneration())
				}
			}
			if len(guard.committed) != committed {
				t.Fatalf("NativeCommitted after the undecidable revise: %v (would clear the fence's maybeAudit)", guard.committed[committed:])
			}
			for _, call := range guard.calls {
				if !strings.HasPrefix(call, "class:") {
					t.Fatalf("native changes %v, want only class-change guard calls (no refence)", guard.calls)
				}
			}
			// The kernel may run the undecided revision: its verdicts decode
			// with its provenance, for the binding's life.
			f.receiver.verdicts, f.errs = nil, nil
			ev := sharedEvent(s.scope, latched)
			ev.Mode, ev.ExecClass = 1, 1 // an Audit route's would-deny
			f.engine.route(ev)
			if len(f.receiver.verdicts) != 1 || len(f.errs) != 0 || f.receiver.verdicts[0].Revision != audit.Revision {
				t.Fatalf("verdict at the latched generation %d: verdicts %+v errors %v", latched, f.receiver.verdicts, f.errs)
			}
		})
	}
}

// After an agent restart the fence refuses every publication of an
// interrupted switch, so no binding starts the node: the capability comes
// from the image (its config's class-change annotation, read at agent
// start), or the controller would skip ExecModeSwitchInterrupted and report
// ProtectionUnconfirmed. The started node's answer replaces it.
func TestExecModeSwitchSupportedBeforeNodeStart(t *testing.T) {
	ctx := context.Background()
	const ref = "ghcr.io/inspektor-gadget/gadget/shared:abi3-development"
	withSharedProductKernel(t, func() (fullruntime.KernelIdentity, error) { return testProductKernel, nil })
	profile := writeTestProfile(t, testSharedProductProfile)
	for _, tc := range []struct {
		name, config string
		supported    bool
		refused      bool
	}{
		{"advertised", "annotations:\n  " + fullruntime.SharedClassChangeAnnotation + ": \"1\"\n", true, false},
		{"not advertised", "annotations:\n  other: x\n", false, false},
		{"malformed", "annotations:\n  " + fullruntime.SharedClassChangeAnnotation + ": \"2\"\n", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, manifest := testImageStoreConfig(t, ref, []byte(tc.config))
			e, err := NewSharedProductEngine(ctx, local.New(), SharedProductConfig{Image: SharedProductImage{Image: ref, ProfileFile: profile, ManifestDigest: manifest}, Store: store}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if (e.unavailable != nil) != tc.refused {
				t.Fatalf("unavailable %v, want refused %v", e.unavailable, tc.refused)
			}
			if e.node != nil {
				t.Fatal("node started")
			}
			if got := e.ExecModeSwitchSupported(); got != tc.supported {
				t.Fatalf("ExecModeSwitchSupported before the node starts: %v, want %v", got, tc.supported)
			}
		})
	}
}

// testImageStoreConfig is testImageStore with config as the manifest's
// config blob (IG's gadget metadata).
func testImageStoreConfig(t *testing.T, ref string, config []byte) (*memory.Store, string) {
	t.Helper()
	ctx := context.Background()
	store := memory.New()
	push := func(mediaType string, data []byte) ocispec.Descriptor {
		desc := ocispec.Descriptor{MediaType: mediaType, Digest: digest.FromBytes(data), Size: int64(len(data))}
		if err := store.Push(ctx, desc, bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		return desc
	}
	cfg := push(ocispec.MediaTypeImageConfig, config)
	layer := push("application/vnd.gadget.ebpf.program.v1+binary", []byte("elf"))
	data, err := json.Marshal(ocispec.Manifest{Versioned: specs.Versioned{SchemaVersion: 2}, MediaType: ocispec.MediaTypeImageManifest, Config: cfg, Layers: []ocispec.Descriptor{layer}})
	if err != nil {
		t.Fatal(err)
	}
	m := push(ocispec.MediaTypeImageManifest, data)
	m.Platform = &ocispec.Platform{OS: "linux", Architecture: goruntime.GOARCH}
	data, err = json.Marshal(ocispec.Index{Versioned: specs.Versioned{SchemaVersion: 2}, MediaType: ocispec.MediaTypeImageIndex, Manifests: []ocispec.Descriptor{m}})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Tag(ctx, push(ocispec.MediaTypeImageIndex, data), ref); err != nil {
		t.Fatal(err)
	}
	return store, m.Digest.String()
}

// The end of the publication's time stopped the revision: the binding's check
// must not fail on that same ended context. IG proved the revision not
// committed, so the check looks at the route: the last-good Strict one is
// confirmed, another generation is not. An error without that proof, or a
// resume whose earlier outcome is unknown, stays unconfirmed.
func TestSharedRevisionEndedByTimeoutKeepsLastGood(t *testing.T) {
	notCommitted := fmt.Errorf("revise slot 1: %w: %w", context.DeadlineExceeded, fullruntime.ErrSharedRevisionNotCommitted)
	for name, tc := range map[string]struct {
		err                          error
		moved, unconfirmed, unproven bool
		resume                       bool
	}{
		"not committed":              {err: notCommitted},
		"not committed, route moved": {err: notCommitted, moved: true, unconfirmed: true},
		"not committed, on a resume": {err: notCommitted, resume: true, unconfirmed: true, unproven: true},
		"no proof":                   {err: context.DeadlineExceeded, unconfirmed: true, unproven: true},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f, _ := switchFixture(t, true)
			if r, err := f.backend.Replace(ctx, f.binding, singlePlan()); err != nil || !r.Committed {
				t.Fatalf("Strict publication: %+v %v", r, err)
			}
			s := f.node.sessions[0]
			if tc.resume {
				s.publishErr = errors.New("reply lost")
				if _, err := f.backend.Replace(ctx, f.binding, intent(auditPlan())); !errors.Is(err, sandboxpolicy.ErrPublicationPending) {
					t.Fatalf("unclassified error: %v, want pending", err)
				}
				s.publishErr = nil
			}
			f.backend.operationTimeout = 20 * time.Millisecond
			s.publishErrFor = func(fullruntime.SharedBindingPolicy) error {
				time.Sleep(2 * f.backend.operationTimeout) // past the publication's end
				if tc.moved {
					s.route++
				}
				return tc.err
			}
			r, err := f.backend.Replace(ctx, f.binding, intent(auditPlan()))
			if r.Committed || r.ProtectionUnconfirmed != tc.unconfirmed || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, sandboxpolicy.ErrPublicationPending) != tc.unproven {
				t.Fatalf("%+v %v, want unconfirmed %v, pending %v", r, err, tc.unconfirmed, tc.unproven)
			}
		})
	}
}

// The renewed check of the last-good route (the test above) still ends: one
// that outlives its own deadline confirms nothing, and neither does one for a
// binding that Withdraw or Close drains, or for a caller that cancelled or
// whose own deadline passed, also after the internal timeout. The clock is
// synctest's, so every case is exact.
func TestSharedLastGoodCheckEnds(t *testing.T) {
	type env struct {
		backend *FullBackend
		cancel  context.CancelFunc // the caller's context
		drain   func(withdraw bool)
	}
	expire := func(e env) { time.Sleep(2 * e.backend.operationTimeout) }
	// The revision that expires ends at 2 timeouts, a half check at 2.5.
	half := func(e env) { time.Sleep(e.backend.operationTimeout / 2) }
	for name, tc := range map[string]struct {
		revision, check func(env)     // run during the revision, and during the check after it
		deadline        time.Duration // the caller's own (0: none)
		confirmed       bool
	}{
		"in time":                                 {revision: expire, check: half, confirmed: true},
		"in time, caller's deadline later":        {revision: expire, check: half, deadline: 3 * FullOperationTimeout, confirmed: true},
		"slow inspection":                         {revision: expire, check: expire},
		"withdraw during the revision":            {revision: func(e env) { e.drain(true) }},
		"withdraw after the revision's time":      {revision: func(e env) { expire(e); e.drain(true) }},
		"withdraw during the check":               {revision: expire, check: func(e env) { e.drain(true) }},
		"close during the revision":               {revision: func(e env) { e.drain(false) }},
		"close during the check":                  {revision: expire, check: func(e env) { e.drain(false) }},
		"caller cancelled during the revision":    {revision: func(e env) { e.cancel() }},
		"caller cancelled after internal timeout": {revision: func(e env) { expire(e); e.cancel() }},
		"caller cancelled during the check":       {revision: expire, check: func(e env) { e.cancel() }},
		"caller's deadline before the check":      {revision: expire, deadline: FullOperationTimeout * 3 / 2},
		"caller's deadline during the check":      {revision: expire, check: half, deadline: FullOperationTimeout * 9 / 4},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f, _ := switchFixture(t, true)
				if r, err := f.backend.Replace(t.Context(), f.binding, singlePlan()); err != nil || !r.Committed {
					t.Fatalf("Strict publication: %+v %v", r, err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tc.deadline != 0 {
					var end context.CancelFunc
					ctx, end = context.WithTimeout(ctx, tc.deadline)
					defer end()
				}
				var drained chan error
				e := env{backend: f.backend, cancel: cancel, drain: func(withdraw bool) {
					drained = make(chan error, 1)
					go func() {
						if !withdraw {
							drained <- f.backend.Close(context.Background())
							return
						}
						r, err := f.backend.Withdraw(context.Background(), f.binding)
						if err == nil && !r.Committed {
							err = errors.New("withdrawal not committed")
						}
						drained <- err
					}()
					synctest.Wait() // it drains the record and waits for its lock
				}}
				s := f.node.sessions[0]
				checks := 0
				s.publishErrFor = func(fullruntime.SharedBindingPolicy) error {
					tc.revision(e)
					healthy := s.status
					s.status = func(st *fullruntime.SharedBindingStatus) {
						s.status = healthy // the check's inspection only, not the withdrawal's
						healthy(st)
						checks++
						if tc.check != nil {
							tc.check(e)
						}
					}
					return fmt.Errorf("revise slot 1: context ended: %w", fullruntime.ErrSharedRevisionNotCommitted)
				}
				r, err := f.backend.Replace(ctx, f.binding, intent(auditPlan()))
				if r.Committed || r.ProtectionUnconfirmed == tc.confirmed || !errors.Is(err, fullruntime.ErrSharedRevisionNotCommitted) {
					t.Errorf("%+v %v, want confirmed %v", r, err, tc.confirmed)
				}
				if tc.check != nil && checks != 1 {
					t.Errorf("%d inspections by the check, want 1", checks)
				}
				if drained != nil {
					if err := <-drained; err != nil {
						t.Errorf("drain: %v", err)
					}
				}
			})
		})
	}
}

// A fence attestation whose reading ends after its deadline returns no
// generation.
func TestSharedFenceAttestationEndsLate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, _ := switchFixture(t, true)
		plan := singlePlan()
		if r, err := f.backend.Replace(t.Context(), f.binding, plan); err != nil || !r.Committed {
			t.Fatalf("Strict publication: %+v %v", r, err)
		}
		if g, err := f.backend.AttestFenceGeneration(t.Context(), f.binding, plan.Revision); err != nil || g == 0 {
			t.Fatalf("attestation in time: %d %v", g, err)
		}
		s := f.node.sessions[0]
		healthy := s.status
		s.status = func(st *fullruntime.SharedBindingStatus) {
			healthy(st)
			time.Sleep(2 * f.backend.operationTimeout)
		}
		if g, err := f.backend.AttestFenceGeneration(t.Context(), f.binding, plan.Revision); g != 0 || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("late attestation: %d %v", g, err)
		}
	})
}

// A revision IG proved not committed (IG #80: the route read back at the
// expected generation after a lost reply, or a command that never ran) is
// definite: nothing stays pending, the guard is not told the route may be
// Audit, and the last-good Strict route stays. Before, any such error was
// kept pending as an unknown outcome (ErrPublicationPending,
// NativeOutcomeUnknown).
func TestSharedRevisionNotCommittedIsDefinite(t *testing.T) {
	for name, refusal := range map[string]error{
		"lost reply": fmt.Errorf("revise: revise slot 1: reply lost: %w", fullruntime.ErrSharedRevisionNotCommitted),
		"not run":    fmt.Errorf("revise: revise slot 1: command not run: context canceled: %w", fullruntime.ErrSharedRevisionNotCommitted),
		// IG #86: the end of the context before the publish, or after a refused one.
		"context ended": fmt.Errorf("revise slot 1: %w: %w", context.DeadlineExceeded, fullruntime.ErrSharedRevisionNotCommitted),
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f, _ := switchFixture(t, true)
			guard := &recordingGuard{}
			if err := f.backend.SetNativeChangeGuard(guard); err != nil {
				t.Fatal(err)
			}
			if r, err := f.backend.Replace(ctx, f.binding, singlePlan()); err != nil || !r.Committed {
				t.Fatalf("Strict publication: %+v %v", r, err)
			}
			s := f.node.sessions[0]
			s.publishErr = refusal
			audit := intent(auditPlan())
			r, err := f.backend.Replace(ctx, f.binding, audit)
			if r.Committed || r.ProtectionUnconfirmed || errors.Is(err, sandboxpolicy.ErrPublicationPending) || !errors.Is(err, fullruntime.ErrSharedRevisionNotCommitted) {
				t.Fatalf("not committed: %+v %v", r, err)
			}
			rec := f.backend.records[key(f.binding)]
			if rec.instance.PendingGeneration() != 0 || rec.pending != 0 || guard.unknown != 0 {
				t.Fatalf("not committed left an unknown outcome: pending %d/%d, unknown reports %d", rec.instance.PendingGeneration(), rec.pending, guard.unknown)
			}
			s.publishErr = nil
			guard.calls = nil
			if r, err := f.backend.Replace(ctx, f.binding, audit); err != nil || !r.Committed {
				t.Fatalf("retry: %+v %v", r, err)
			}
			if want := []string{"class:" + audit.Revision}; !reflect.DeepEqual(guard.calls, want) {
				t.Fatalf("retry native changes %v, want %v (no refence)", guard.calls, want)
			}
		})
	}
}
