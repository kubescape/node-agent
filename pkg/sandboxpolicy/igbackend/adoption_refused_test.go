package igbackend

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// auditPlan is singlePlan in Audit only: Audit mode, every exec rule Audit.
func auditPlan() sandboxpolicy.Plan {
	p := singlePlan()
	p.Revision = "audit-revision"
	p.Policies[0].Mode = api.ModeAudit
	rules := append([]api.ExecRule(nil), p.Policies[0].Exec.Rules...)
	for i := range rules {
		rules[i].Mode = api.RuleAudit
	}
	p.Policies[0].Exec.Rules = rules
	return p
}

// adoptionFixture binds a product session whose first publication IG refuses
// at the root-task adoption with the given class; inspects counts Inspect
// calls (Check reads the binding's status through it).
func adoptionFixture(t *testing.T, igAudit bool) (*sharedFixture, *int) {
	t.Helper()
	f := newProductFixture(t)
	inspects := new(int)
	refused := &fullruntime.ErrSharedAdoptionRefused{Reason: fullruntime.AdoptionCloneRefused, Slot: 1, Cgroup: 19, Audit: igAudit, Err: errors.New("2 fork/exec attempts refused while adopting")}
	f.node.onBind = func(s *fakeSharedSession) {
		s.status = func(st *fullruntime.SharedBindingStatus) { st.Attached = true; *inspects++ }
		s.publishErr = fmt.Errorf("publish route slot 1: %w", refused)
	}
	return f, inspects
}

// checkTerminal asserts a terminal adoption refusal: typed, Audit as wanted,
// nothing pending, the instance kept, ProtectionUnconfirmed exactly when not
// Audit.
func checkTerminal(t *testing.T, f *sharedFixture, step string, audit bool, r sandboxpolicy.ReplaceResult, err error) {
	t.Helper()
	var terminal *sandboxpolicy.ExecBindingTerminalError
	if !errors.As(err, &terminal) || terminal.Audit != audit || !errors.As(err, new(*fullruntime.ErrSharedAdoptionRefused)) {
		t.Fatalf("%s: want a terminal adoption refusal (audit %v), got %v", step, audit, err)
	}
	if strings.Contains(err.Error(), "requires finalization") {
		t.Fatalf("%s: terminal refusal left a pending publication: %v", step, err)
	}
	if strings.Contains(err.Error(), "exec coverage ended") != audit {
		t.Fatalf("%s: message %q (audit %v)", step, err, audit)
	}
	if r.Committed || r.ProtectionUnconfirmed != !audit {
		t.Fatalf("%s: result %+v (audit %v)", step, r, audit)
	}
	rec := f.backend.records[key(f.binding)]
	if rec == nil || rec.instance == nil || rec.pending != 0 || rec.instance.PendingGeneration() != 0 {
		t.Fatalf("%s: record %+v", step, rec)
	}
}

// After an agent restart IG refuses a first publication whose root-task
// adoption saw a fork or exec (AdoptionCloneRefused) and withdraws the
// cgroup's route for its lifetime; every later publication is
// ErrSharedBindingWithdrawn. The binding is terminal: no publication stays
// pending ("requires finalization"), and later Replaces never compile again.
// Only an Audit-only plan with an Audit refusal drops ProtectionUnconfirmed
// and skips Check; IG's class alone never makes it Audit (a Strict plan, or
// AdoptionRefusedIdentity which never reports Audit, stays unconfirmed).
func TestSharedAdoptionRefusedIsTerminal(t *testing.T) {
	for _, tc := range []struct {
		name             string
		plan             sandboxpolicy.Plan
		igAudit, wantAud bool
	}{
		{"audit plan, audit refusal", auditPlan(), true, true},
		{"strict plan, strict refusal", singlePlan(), false, false},
		{"strict plan, audit refusal", singlePlan(), true, false},
		{"audit plan, strict refusal", auditPlan(), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			f, inspects := adoptionFixture(t, tc.igAudit)
			r, err := f.backend.Replace(ctx, f.binding, tc.plan)
			checkTerminal(t, f, "replace 1", tc.wantAud, r, err)
			s := f.node.sessions[0]
			compiles := s.compiles
			s.publishErr, s.compileErr = fullruntime.ErrSharedBindingWithdrawn, fullruntime.ErrSharedBindingWithdrawn
			for i := 2; i <= 5; i++ {
				before := *inspects
				r, err = f.backend.Replace(ctx, f.binding, tc.plan)
				checkTerminal(t, f, fmt.Sprintf("replace %d", i), tc.wantAud, r, err)
				// Check reads the status: skipped only for Audit.
				if checked := *inspects != before; checked == tc.wantAud {
					t.Fatalf("replace %d: Check ran %v (audit %v)", i, checked, tc.wantAud)
				}
			}
			if s.compiles != compiles || len(f.node.sessions) != 1 || len(s.removedAt) != 0 {
				t.Fatalf("terminal binding republished: compiles %d -> %d, sessions %d, removed %v", compiles, s.compiles, len(f.node.sessions), s.removedAt)
			}
			// The container's end still withdraws the binding.
			if _, err := f.backend.Withdraw(ctx, f.binding); err != nil {
				t.Fatal(err)
			}
			if f.backend.records[key(f.binding)] != nil || len(s.removedAt) != 1 {
				t.Fatalf("withdraw: record %+v removed %v", f.backend.records[key(f.binding)], s.removedAt)
			}
		})
	}
}

// Review HIGH: Audit follows the current plan. An Audit refusal is
// ExecBindingTerminal; after an Audit to Strict edit the same terminal
// binding is Strict (ProtectionUnconfirmed, Check runs, the neutral
// message), and it never becomes Audit again from IG's latched class.
func TestSharedAdoptionRefusedFollowsPlanMode(t *testing.T) {
	ctx := context.Background()
	f, inspects := adoptionFixture(t, true)
	r, err := f.backend.Replace(ctx, f.binding, auditPlan())
	checkTerminal(t, f, "audit", true, r, err)
	s := f.node.sessions[0]
	compiles := s.compiles
	before := *inspects
	r, err = f.backend.Replace(ctx, f.binding, singlePlan())
	checkTerminal(t, f, "strict edit", false, r, err)
	if *inspects == before || s.compiles != compiles {
		t.Fatalf("strict edit: Check ran %v, compiles %d -> %d", *inspects != before, compiles, s.compiles)
	}
	r, err = f.backend.Replace(ctx, f.binding, auditPlan())
	checkTerminal(t, f, "back to audit", true, r, err)
}

// A first publication with an unknown outcome stays pending; IG then
// answers every publication with ErrSharedBindingWithdrawn (the cgroup is
// terminal). Resume latches it: nothing stays pending and nothing is compiled
// again. A Strict plan stays ProtectionUnconfirmed (the latched route may
// enforce). An Audit-only plan (first and current) is Audit: the latched
// route can only audit, so it reports the neutral ExecBindingTerminal (IG's
// cause was an unconfirmed publication, not a refused adoption; review N6).
func TestSharedWithdrawnAfterUnknownIsTerminal(t *testing.T) {
	for _, tc := range []struct {
		name  string
		plan  sandboxpolicy.Plan
		audit bool
	}{
		{"strict", singlePlan(), false},
		{"audit", auditPlan(), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			f := newProductFixture(t)
			inspects := 0
			f.node.onBind = func(s *fakeSharedSession) {
				s.status = func(st *fullruntime.SharedBindingStatus) { st.Attached = true; inspects++ }
				s.scope = 0
				s.publishErr = fmt.Errorf("publish route slot 0: %w", &fullruntime.ErrSharedPublishUnknown{Slot: 0, Cgroup: 19, Scope: 0x5c09e, Err: errors.New("reply lost")})
			}
			if _, err := f.backend.Replace(ctx, f.binding, tc.plan); err == nil || !strings.Contains(err.Error(), "requires finalization") {
				t.Fatalf("unknown outcome: want pending, got %v", err)
			}
			s := f.node.sessions[0]
			s.compileErr = fmt.Errorf("compile: %w", fullruntime.ErrSharedBindingWithdrawn)
			compiles := s.compiles
			for i := 2; i <= 4; i++ {
				before := inspects
				r, err := f.backend.Replace(ctx, f.binding, tc.plan)
				var terminal *sandboxpolicy.ExecBindingTerminalError
				if !errors.As(err, &terminal) || terminal.Audit != tc.audit || !errors.Is(err, fullruntime.ErrSharedBindingWithdrawn) || strings.Contains(err.Error(), "requires finalization") {
					t.Fatalf("replace %d: want terminal withdrawn (audit %v), got %v", i, tc.audit, err)
				}
				rec := f.backend.records[key(f.binding)]
				if r.Committed || r.ProtectionUnconfirmed == tc.audit || rec.pending != 0 || rec.instance.PendingGeneration() != 0 {
					t.Fatalf("replace %d: %+v record pending %d", i, r, rec.pending)
				}
				if checked := inspects != before; checked == tc.audit {
					t.Fatalf("replace %d: Check ran %v (audit %v)", i, checked, tc.audit)
				}
			}
			if s.compiles != compiles+1 {
				t.Fatalf("compiles %d, want %d (one Resume, then none)", s.compiles, compiles+1)
			}
		})
	}
}

// Review N1: IG freezes a route's class at its first publication. A Strict
// first publication with an unknown outcome, superseded by an Audit plan
// whose publication IG answers ErrSharedBindingWithdrawn, latches a route
// that may be Strict: never Audit (ProtectionUnconfirmed, Check runs), even
// though the refused and the current plan are Audit-only.
func TestSharedTerminalAuditNeedsAuditFirstPlan(t *testing.T) {
	ctx := context.Background()
	f := newProductFixture(t)
	inspects := 0
	f.node.onBind = func(s *fakeSharedSession) {
		s.status = func(st *fullruntime.SharedBindingStatus) { st.Attached = true; inspects++ }
		s.scope = 0
		s.publishErr = fmt.Errorf("publish route slot 0: %w", &fullruntime.ErrSharedPublishUnknown{Slot: 0, Cgroup: 19, Scope: 0x5c09e, Err: errors.New("reply lost")})
	}
	if _, err := f.backend.Replace(ctx, f.binding, singlePlan()); err == nil || !strings.Contains(err.Error(), "requires finalization") {
		t.Fatalf("unknown outcome: want pending, got %v", err)
	}
	s := f.node.sessions[0]
	s.compileErr = fmt.Errorf("compile: %w", fullruntime.ErrSharedBindingWithdrawn)
	for i := range 3 {
		before := inspects
		r, err := f.backend.Replace(ctx, f.binding, auditPlan())
		var terminal *sandboxpolicy.ExecBindingTerminalError
		if !errors.As(err, &terminal) || terminal.Audit || !errors.Is(err, fullruntime.ErrSharedBindingWithdrawn) {
			t.Fatalf("audit edit %d: want a Strict terminal, got %v", i, err)
		}
		if r.Committed || !r.ProtectionUnconfirmed || inspects == before {
			t.Fatalf("audit edit %d: %+v, Check ran %v", i, r, inspects != before)
		}
	}
}

// A record still holding a candidate the terminal instance already
// discarded aborts it from the catalog on the next Replace. A failed abort
// latches a protocol fault, which keeps even an Audit terminal
// ProtectionUnconfirmed (review L3), and is retried by the next Replace.
func TestSharedTerminalAbortsRecordPending(t *testing.T) {
	ctx := context.Background()
	f, _ := adoptionFixture(t, true)
	r, err := f.backend.Replace(ctx, f.binding, auditPlan())
	checkTerminal(t, f, "refusal", true, r, err)
	rec := f.backend.records[key(f.binding)]
	program, err := CompileFull(f.binding, auditPlan(), 77, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.catalog.Stage(77, auditPlan(), program); err != nil {
		t.Fatal(err)
	}
	rec.pending, rec.pendingRevision = 77, "audit-revision"
	r, err = f.backend.Replace(ctx, f.binding, auditPlan())
	checkTerminal(t, f, "abort", true, r, err)
	if rec.protocolFault || rec.pendingRevision != "" {
		t.Fatalf("abort: fault %v revision %q", rec.protocolFault, rec.pendingRevision)
	}
	// A pending generation the catalog does not hold cannot be aborted.
	rec.pending = 78
	for i := range 2 {
		r, err = f.backend.Replace(ctx, f.binding, auditPlan())
		var terminal *sandboxpolicy.ExecBindingTerminalError
		if !errors.As(err, &terminal) || !terminal.Audit || !strings.Contains(err.Error(), "not pending") || !r.ProtectionUnconfirmed || !rec.protocolFault || rec.pending != 78 {
			t.Fatalf("failed abort %d: %+v %v fault %v pending %d", i, r, err, rec.protocolFault, rec.pending)
		}
	}
	// With nothing left to abort, the latched protocol fault still keeps
	// the Audit terminal unconfirmed.
	rec.pending, rec.pendingRevision = 0, ""
	r, err = f.backend.Replace(ctx, f.binding, auditPlan())
	var terminal *sandboxpolicy.ExecBindingTerminalError
	if !errors.As(err, &terminal) || !terminal.Audit || !r.ProtectionUnconfirmed {
		t.Fatalf("latched fault: %+v %v", r, err)
	}
}

// Review L1: a binding withdrawn while its container lives and selected
// again is refused by IG at Bind (ErrSharedBindingWithdrawn). It is the
// typed terminal error, never Audit (no latched route of this agent vouches
// for it), and ProtectionUnconfirmed.
func TestSharedRebindOfWithdrawnCgroupIsTerminal(t *testing.T) {
	ctx := context.Background()
	f, _ := adoptionFixture(t, true)
	if _, err := f.backend.Replace(ctx, f.binding, auditPlan()); err == nil {
		t.Fatal("refusal expected")
	}
	if _, err := f.backend.Withdraw(ctx, f.binding); err != nil {
		t.Fatal(err)
	}
	f.node.bindErr, f.node.preAcquire = fmt.Errorf("bind: %w", fullruntime.ErrSharedBindingWithdrawn), true
	for i := range 2 {
		r, err := f.backend.Replace(ctx, f.binding, auditPlan())
		var terminal *sandboxpolicy.ExecBindingTerminalError
		if !errors.As(err, &terminal) || terminal.Audit || !errors.Is(err, fullruntime.ErrSharedBindingWithdrawn) || r.Committed || !r.ProtectionUnconfirmed {
			t.Fatalf("rebind %d: %+v %v", i, r, err)
		}
	}
}

// IG's root contract refusals (the init chrooted, or is not in the host user
// namespace, at the adoption finish) are terminal like every adoption
// refusal and carry their exec reason in the backend error at the refusal and
// at every later refresh, in either mode. The controller reports it as the
// Ready reason (over ExecBindingTerminal) only under an Audit-only plan; a
// Strict binding is ProtectionUnconfirmed (TestExecRootContractRefusalReadyReason
// in package sandboxpolicy).
func TestSharedRootContractRefusalKeepsReason(t *testing.T) {
	for igReason, want := range map[string]string{fullruntime.AdoptionRootRefused: ExecContainerRootMoved, fullruntime.AdoptionUserNamespaceNotHost: ExecUserNamespaceNotHost} {
		for name, plan := range map[string]sandboxpolicy.Plan{"audit": auditPlan(), "strict": singlePlan()} {
			t.Run(igReason+"/"+name, func(t *testing.T) {
				ctx := context.Background()
				f := newProductFixture(t)
				refused := &fullruntime.ErrSharedAdoptionRefused{Reason: igReason, Slot: 1, Cgroup: 19, Audit: name == "audit", Err: errors.New("finish")}
				f.node.onBind = func(s *fakeSharedSession) {
					s.status = func(st *fullruntime.SharedBindingStatus) { st.Attached = true }
					s.publishErr = fmt.Errorf("publish route slot 1: %w", refused)
				}
				for i := 1; i <= 3; i++ {
					r, err := f.backend.Replace(ctx, f.binding, plan)
					var reason *sandboxpolicy.BindingRefusedError
					if !errors.As(err, &reason) || reason.Reason != want || reason.Section != "exec" {
						t.Fatalf("replace %d: want reason %s, got %v", i, want, err)
					}
					checkTerminal(t, f, fmt.Sprintf("replace %d", i), name == "audit", r, err)
					if i == 1 {
						s := f.node.sessions[0]
						s.publishErr, s.compileErr = fullruntime.ErrSharedBindingWithdrawn, fullruntime.ErrSharedBindingWithdrawn
					}
				}
			})
		}
	}
}

// A committed binding that turns terminal (IG answers a later publication
// ErrSharedBindingWithdrawn) leaves ExecRootStatus: its policy reports the
// terminal reason, never RootNotAnchored next to it.
func TestSharedTerminalClearsRootStatus(t *testing.T) {
	ctx := context.Background()
	f := newProductFixture(t)
	f.node.onBind = func(s *fakeSharedSession) {
		s.status = func(st *fullruntime.SharedBindingStatus) { st.Attached = true }
	}
	plan := singlePlan()
	uid := plan.Policies[0].Identity.UID
	if r, err := f.backend.Replace(ctx, f.binding, plan); !r.Committed {
		t.Fatalf("first replace %+v %v", r, err)
	}
	if report, ok := f.backend.ExecRootStatus(uid); !ok || report.Bindings != 1 {
		t.Fatalf("committed: report %+v ok %v", report, ok)
	}
	s := f.node.sessions[0]
	s.publishErr, s.compileErr = fullruntime.ErrSharedBindingWithdrawn, fullruntime.ErrSharedBindingWithdrawn
	next := singlePlan()
	next.Revision, next.Policies[0].Revision = "next", "policy-next"
	for i := range 2 {
		_, err := f.backend.Replace(ctx, f.binding, next)
		if !errors.As(err, new(*sandboxpolicy.ExecBindingTerminalError)) {
			t.Fatalf("replace %d: want terminal, got %v", i, err)
		}
		if report, ok := f.backend.ExecRootStatus(uid); ok {
			t.Fatalf("replace %d: terminal binding still reported %+v", i, report)
		}
	}
}

// outsideTerminal lists the leaf causes of err not reached through an
// ExecBindingTerminalError (the controller's terminalOnly reads the same).
func outsideTerminal(err error) []string {
	var out []string
	var walk func(error)
	walk = func(e error) {
		switch u := e.(type) {
		case nil:
		case *sandboxpolicy.ExecBindingTerminalError:
		case interface{ Unwrap() []error }:
			for _, inner := range u.Unwrap() {
				walk(inner)
			}
		default:
			if inner := errors.Unwrap(e); inner != nil {
				walk(inner)
			} else {
				out = append(out, e.Error())
			}
		}
	}
	walk(err)
	return out
}

// A Strict adoption refusal as on a live node (an exec section added to a
// pod that already forked): IG's status then reports the refused adoption,
// the route at generation 1 with nothing committed, and a Fault wrapping
// the refusal. Those faults are the refusal's own: they go inside the
// terminal error, so the policy can name ExecBindingTerminal. A node that is
// not Ready, or a Fault of another cause, stays beside it
// (ProtectionUnconfirmed).
func TestSharedStrictTerminalHealthIsTheRefusal(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ready   error
		fault   func(refused error) error
		outside string
		// unread: IG could not read the route back (not published, no
		// generation).
		unread bool
	}{
		{"refusal only", nil, func(refused error) error {
			return fmt.Errorf("route slot 1 holds {Generation:1} from a failed first publication: %w", refused)
		}, "", false},
		{"node not ready", errors.New("shared node not ready"), func(refused error) error {
			return fmt.Errorf("route slot 1 holds {Generation:1} from a failed first publication: %w", refused)
		}, "shared node not ready", false},
		{"other fault", nil, func(error) error { return errors.New("receipt lost") }, "receipt lost", false},
		// Two causes in one Fault (IG's unconfirmedFirstRoute): the route
		// read error is not the refusal's, so the route state is unknown.
		{"refusal and route read error", nil, func(refused error) error {
			return fmt.Errorf("route slot 1 unknown after a failed first publication (%w): %w", refused, errors.New("route read failed"))
		}, "route read failed", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProductFixture(t)
			f.node.ready = tc.ready
			refused := &fullruntime.ErrSharedAdoptionRefused{Reason: fullruntime.AdoptionRefusedIdentity, Slot: 1, Cgroup: 19, Err: errors.New("pass 1 found tasks that are not the init's")}
			f.node.onBind = func(s *fakeSharedSession) {
				s.status = func(st *fullruntime.SharedBindingStatus) {
					st.Attached, st.RoutePublished, st.Generation = true, !tc.unread, map[bool]uint64{false: 1, true: 0}[tc.unread]
					st.Adoption = &fullruntime.SharedAdoptionStatus{Reason: fullruntime.AdoptionRefusedIdentity, Slot: 1, Cgroup: 19}
					st.Fault = tc.fault(refused)
				}
				s.publishErr = fmt.Errorf("publish route slot 1: %w", refused)
			}
			for i := range 2 {
				r, err := f.backend.Replace(context.Background(), f.binding, singlePlan())
				var terminal *sandboxpolicy.ExecBindingTerminalError
				if !errors.As(err, &terminal) || terminal.Audit || !r.ProtectionUnconfirmed || r.Committed {
					t.Fatalf("replace %d: %+v %v", i, r, err)
				}
				if !strings.Contains(err.Error(), "binding root-task adoption refused: AdoptionIdentity") {
					t.Fatalf("replace %d: the status faults are gone from the error: %v", i, err)
				}
				// Only the refusal's own faults are inside the terminal error.
				if tc.outside != "" && strings.Contains(terminal.Err.Error(), tc.outside) {
					t.Fatalf("replace %d: %q is inside the terminal error: %v", i, tc.outside, terminal.Err)
				}
				out := outsideTerminal(err)
				if tc.outside == "" && len(out) != 0 || tc.outside != "" && !slices.ContainsFunc(out, func(s string) bool { return strings.Contains(s, tc.outside) }) {
					t.Fatalf("replace %d: causes outside the terminal error %q, want %q", i, out, tc.outside)
				}
			}
		})
	}
}

// A terminal Audit binding skips the health check (nothing enforces), but a
// protocol fault its record latched is a cause of its own: it stays beside
// the terminal error and the result is unconfirmed, so the policy reports
// ProtectionUnconfirmed, not ExecBindingTerminal. Without one, the terminal
// error is the only cause.
func TestSharedAuditTerminalProtocolFaultStaysBeside(t *testing.T) {
	for _, fault := range []bool{false, true} {
		t.Run(fmt.Sprintf("protocolFault=%v", fault), func(t *testing.T) {
			ctx := context.Background()
			f, _ := adoptionFixture(t, true)
			r, err := f.backend.Replace(ctx, f.binding, auditPlan())
			checkTerminal(t, f, "first", true, r, err)
			f.backend.records[key(f.binding)].protocolFault = fault
			r, err = f.backend.Replace(ctx, f.binding, auditPlan())
			if out := outsideTerminal(err); r.ProtectionUnconfirmed != fault || (len(out) != 0) != fault {
				t.Fatalf("result %+v, causes outside the terminal error %q (protocol fault %v)", r, out, fault)
			}
		})
	}
}

// refusalOnly: every branch must reach the refusal or the withdrawal.
func TestRefusalOnly(t *testing.T) {
	refused := &fullruntime.ErrSharedAdoptionRefused{Reason: fullruntime.AdoptionRefusedIdentity}
	other := errors.New("route read failed")
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"refusal":            {refused, true},
		"wrapped refusal":    {fmt.Errorf("slot 1: %w", refused), true},
		"wrapped withdrawal": {fmt.Errorf("slot 1: %w", fullruntime.ErrSharedBindingWithdrawn), true},
		"both":               {fmt.Errorf("(%w): %w", refused, fullruntime.ErrSharedBindingWithdrawn), true},
		"refusal and other":  {fmt.Errorf("(%w): %w", refused, other), false},
		"joined other":       {errors.Join(refused, other), false},
		"other":              {other, false},
	} {
		if got := refusalOnly(tc.err); got != tc.want {
			t.Errorf("%s: refusalOnly %v, want %v", name, got, tc.want)
		}
	}
}

// IG's first-pass refusal (AdoptionRefusedIdentity: tasks besides the init's,
// the workload forked before the bind) marks the terminal error
// ForkedBeforeBind, at the refusal and at every later refresh, in either
// mode: a restart repeats it (ExecForkedBeforeBind). Another adoption refusal
// does not: a restart ends it (ExecBindingTerminal).
func TestSharedIdentityRefusalIsForkedBeforeBind(t *testing.T) {
	for igReason, want := range map[string]bool{fullruntime.AdoptionRefusedIdentity: true, fullruntime.AdoptionCloneRefused: false} {
		for name, plan := range map[string]sandboxpolicy.Plan{"audit": auditPlan(), "strict": singlePlan()} {
			t.Run(igReason+"/"+name, func(t *testing.T) {
				f := newProductFixture(t)
				refused := &fullruntime.ErrSharedAdoptionRefused{Reason: igReason, Slot: 1, Cgroup: 19, Audit: name == "audit", Err: errors.New("pass 1")}
				f.node.onBind = func(s *fakeSharedSession) {
					s.status = func(st *fullruntime.SharedBindingStatus) { st.Attached = true }
					s.publishErr = fmt.Errorf("publish route slot 1: %w", refused)
				}
				for i := 1; i <= 3; i++ {
					r, err := f.backend.Replace(context.Background(), f.binding, plan)
					var terminal *sandboxpolicy.ExecBindingTerminalError
					if !errors.As(err, &terminal) || terminal.ForkedBeforeBind != want {
						t.Fatalf("replace %d: want ForkedBeforeBind %v, got %+v (%v)", i, want, terminal, err)
					}
					checkTerminal(t, f, fmt.Sprintf("replace %d", i), name == "audit", r, err)
				}
			})
		}
	}
}
