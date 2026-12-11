package igbackend

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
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

// fakeClassChange stands in for the IG class-change API the pinned IG
// lacks: a capable product object whose Allow makes the session accept the
// class change (it clears the session's ErrSharedClassChange refusal), and
// whose drain refusal is errFakeDraining.
type fakeClassChange struct {
	supported bool
	session   func() *fakeSharedSession
	allowed   int
}

func (f *fakeClassChange) Supported() bool { return f.supported }
func (f *fakeClassChange) Allow(*fullruntime.SharedBindingPolicy) {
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
// refusal (ExecKeepsAuditError). Without the capability (the pinned IG) or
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
		{"pinned IG with intent", false, true, false},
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
func (g *classGuard) BeforeNativeClassChange(_ context.Context, _ sandboxpolicy.Binding, revision string) error {
	g.calls = append(g.calls, "class:"+revision)
	return nil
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
