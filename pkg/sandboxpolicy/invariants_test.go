package sandboxpolicy

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic/fake"
)

// invWorld is the controller state a cell of TestInvariants leaves behind,
// with what the cell knows about the kernel side.
type invWorld struct {
	c      *Controller
	routes *igRoutes
	sr     *switchRoutes
	fence  *switchFence // nil: no exec restart fence
	// strict: the Audit to Strict fence fake (R1: no rollback or release
	// while a switch to Strict is unknown); nil without one.
	strict *strictFence
	// releaseLost: the world set a lost release (execSwitch.releaseLost):
	// until its rollback state clears, the status never says released.
	releaseLost bool
	writer      *fakeWriter
	uids        []string
	// denyAll: the fence keeps the child Strict over no route of this
	// agent, so it denies every exec (R7: the most serious claim).
	denyAll bool
	// weakenCause: a pending weaken's cause the status must name (R7).
	weakenCause string
	// terminalWeaken: the binding ended while the fence weaken was pending:
	// the child stays Strict, so nothing may claim Ready or "enforced", and
	// the state must say so.
	terminalWeaken bool
	// terminal: the binding ended; nothing is retried, so no switch reason
	// or state may claim a retry (R7: the status claims nothing false).
	terminal bool
	// terminalUnknown: the binding ended while a switch's outcome was
	// unknown: the route may run Audit, so the status says so and claims
	// neither Ready nor a retained last-good binding (R3, R4).
	terminalUnknown bool
	// client: the policy store (cells that edit a policy mid-way).
	client *fake.FakeDynamicClient
	// adopted, adoptedRoutes: an Audit route over a previous agent's Strict
	// child (adoption-time release). R1: while its publication is pending,
	// the fence step (attest, refence, release) never runs.
	adopted       *adoptedFence
	adoptedRoutes *pendingRoutes
}

// mayBeAudit: the route may be Audit over a Strict child (the fence's R1
// state: committed Audit before the weaken, or a switch of unknown outcome).
func (w *invWorld) mayBeAudit(key string) bool {
	return w.fence != nil && w.fence.strict[key] && (w.routes.class[key] == "audit" || w.sr.lastUnknown)
}

// watchRefences gives the fake fence the real fence's R1 contract
// (ExecFenceManager.Refence refuses, TestFenceInvariantR1): every caller
// then sees the refusal, as in production.
func (w *invWorld) watchRefences() {
	if w.fence != nil {
		w.fence.refusesRefence = w.mayBeAudit
	}
}

// invSwitch is switchSetup as an invWorld (one Strict exec policy, edited to
// Audit, not refreshed yet).
func invSwitch(t *testing.T) (*invWorld, *switchCase) {
	s := switchSetup(t, true, true)
	w := &invWorld{c: s.c, routes: s.routes.igRoutes, sr: s.routes, fence: s.fence, writer: s.writer, uids: []string{"exec"}}
	w.watchRefences()
	return w, s
}

// invSections runs an exec+network Strict policy through a SectionBackend
// (exec: switchRoutes), edited to Audit, not refreshed yet.
func invSections(t *testing.T) (*invWorld, *switchRoutes, *fakeBackend) {
	both := execPolicy("exec", api.ModeEnforce)
	both.Spec.Network = netSpec(api.ActionDeny).Network
	c, routes, writer, client, _ := holdSetup(t, time.Minute, both)
	sr := &switchRoutes{igRoutes: routes, supported: true}
	network := &fakeBackend{plans: map[string]Plan{}}
	sections, err := NewSectionBackend(sr, &fakeBackend{plans: map[string]Plan{}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.backend = sections.WithNetwork(network, nil)
	fence := &switchFence{reconcileFenceProbe: &reconcileFenceProbe{backend: routes.fakeBackend}, weaken: true, strict: map[string]bool{}}
	c.options.ExecFence = fence
	w := &invWorld{c: c, routes: routes, sr: sr, fence: fence, writer: writer, uids: []string{"exec"}, client: client}
	w.watchRefences()
	if err := c.Refresh(t.Context(), discover(binding())); err != nil || !fence.strict[bindingKey(binding())] {
		t.Fatalf("Strict publication: %v", err)
	}
	audit := execPolicy("exec", api.ModeAudit)
	audit.Spec.Network = netSpec(api.ActionDeny).Network
	updatePolicy(t, client, audit)
	return w, sr, network
}

// invRestart is a fresh controller (an agent restart) whose policy is now
// Audit while the fence keeps the child Strict over no route of this agent
// (an interrupted switch), with or without a network section.
func invRestart(t *testing.T, network bool) *invWorld {
	p := execPolicy("exec", api.ModeAudit)
	if network {
		p.Spec.Network = netSpec(api.ActionDeny).Network
	}
	c, routes, writer, _, _ := holdSetup(t, time.Minute, p)
	sr := &switchRoutes{igRoutes: routes, supported: true}
	c.backend = sr
	if network {
		sections, err := NewSectionBackend(sr, &fakeBackend{plans: map[string]Plan{}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c.backend = sections.WithNetwork(&fakeBackend{plans: map[string]Plan{}}, nil)
	}
	probe := &reconcileFenceProbe{backend: routes.fakeBackend, replaceError: keepsStrictRefusal(false)}
	fence := &switchFence{reconcileFenceProbe: probe, weaken: true, strict: map[string]bool{}}
	c.options.ExecFence = fence
	w := &invWorld{c: c, routes: routes, sr: sr, fence: fence, writer: writer, uids: []string{"exec"}, denyAll: true}
	w.watchRefences()
	return w
}

// TestInvariants drives the live switch through every state the controller
// can reach with its fakes (the publication table's outcomes as the
// backend reports them, plus held, partial commit, attestation and weaken
// failures, and an agent restart) and checks the controller's rules on each
// (docs/features/sandbox-policy.md, "Live switch invariants"):
//
//   - R1: the controller never refences a binding whose route may be Audit.
//   - R3: Ready only after the committed route attested (or a bound,
//     pending weaken).
//   - R4: no "last-good Strict exec policy enforced" claim for a binding
//     that is unknown, held or unconfirmed, or whose route is not Strict.
//   - R5: each binding's committed exec class (installed.committedExec) is
//     the class of the route the exec engine runs.
//   - R7: the message stays within 512 runes, a deny-all binding gets the
//     deny-all reason, and a pending weaken names its cause.
//
// R2 and R6 are the engine's (TestPublicationInvariants in igbackend); R1 is
// also checked on the real fence (TestFenceInvariantR1 in integration).
// TestInvariantR7SwitchCauses drives the policy status (c.report) through
// every combination of switch refusals (0 to 3 route variants), a pending
// weaken and the keeps-Audit and keeps-Strict refusals (one container, and
// the longest multi-container texts), each cause long. R7: the message
// stays within the bound, every refusal stays whole, and every cause is in
// the message or, when its part is dropped under "+N more", in the status
// error.
func TestInvariantR7SwitchCauses(t *testing.T) {
	cause := func(tag string) string { return tag + strings.Repeat("x", 400) }
	type refusals struct {
		name   string
		errs   func() []error
		wholes []string
	}
	keepsStrict := func(owned, unowned, unknown int) []error {
		var errs []error
		for range owned {
			errs = append(errs, &keepsStrictError{err: ErrExecFenceKeepsStrict, owned: true})
		}
		for range unowned {
			errs = append(errs, &keepsStrictError{err: ErrExecFenceKeepsStrict})
		}
		for range unknown {
			errs = append(errs, &keepsStrictError{err: ErrExecFenceKeepsStrict, unknown: true})
		}
		return errs
	}
	keepsAudit := func(n int) []error {
		var errs []error
		for range n {
			errs = append(errs, &ExecKeepsAuditError{})
		}
		return errs
	}
	for _, r := range []refusals{
		{"none", func() []error { return nil }, nil},
		{"keeps-Audit", func() []error { return keepsAudit(1) }, []string{keepsAuditStatusMessage(1, 0)}},
		{"keeps-Audit x3", func() []error { return keepsAudit(3) }, []string{keepsAuditStatusMessage(3, 0)}},
		{"keeps-Strict", func() []error { return keepsStrict(0, 1, 0) }, []string{keepsStrictMessage(0, 1, 0)}},
		{"keeps-Strict 1,2,1", func() []error { return keepsStrict(1, 2, 1) }, []string{keepsStrictMessage(1, 2, 1)}},
		{"both", func() []error { return append(keepsAudit(1), keepsStrict(0, 1, 0)...) }, []string{keepsAuditStatusMessage(1, 0), keepsStrictMessage(0, 1, 0)}},
		// Both longest texts exceed the bound together: the deny-all one
		// (first) stays whole.
		{"both longest", func() []error { return append(keepsAudit(5), keepsStrict(1, 2, 1)...) }, []string{keepsStrictMessage(1, 2, 1)}},
	} {
		for variants := 0; variants <= len(switchRouteOrder); variants++ {
			for _, weaken := range []bool{false, true} {
				if variants == 0 && !weaken {
					continue
				}
				t.Run(fmt.Sprintf("variants=%d/weaken=%v/refusal=%s", variants, weaken, r.name), func(t *testing.T) {
					c, _, _, _ := setup(t, execPolicy("exec", api.ModeAudit))
					p := parsePolicy(mustUnstructured(t, execPolicy("exec", api.ModeAudit)))
					errs := []error{errors.New("publish failed")}
					var tags []string
					for i := range variants {
						tag := fmt.Sprintf("sw%d:", i)
						tags = append(tags, tag)
						errs = append(errs, &execModeSwitchState{reason: ExecModeSwitching, route: switchRouteOrder[i], cause: cause(tag)})
						// As in execSwitchOutcome: the cause is the backend
						// error, joined next to the state.
						errs = append(errs, errors.New(cause(tag)))
					}
					if weaken {
						compiled := CompiledPolicy{Identity: p.identity}
						compiled.Exec.Default = "allow"
						c.active["other"] = installed{plan: Plan{Policies: []CompiledPolicy{compiled}}, execWeakenPending: true, execWeakenCause: cause("wk:")}
						tags = append(tags, "wk:")
					}
					errs = append(errs, r.errs()...)
					status := c.report(p, errors.Join(errs...)).Status
					msg := status.Conditions[0].Message
					if n := utf8.RuneCountInString(msg); n > api.MaxStatusDiagnosticLength {
						t.Errorf("R7: %d runes", n)
					}
					for _, whole := range r.wholes {
						if !strings.Contains(msg, whole) {
							t.Errorf("R7: refusal cut: %q in %q", whole, msg)
						}
					}
					more := strings.Contains(msg, "more (see the status error)")
					// Known limit: the status error is bounded too
					// (MaxStatusErrorLength), so with many long causes the
					// last ones in its sorted text can be cut there.
					errorFull := utf8.RuneCountInString(status.Error) >= api.MaxStatusErrorLength
					for _, tag := range tags {
						if !strings.Contains(msg, tag) && !(more && (strings.Contains(status.Error, tag) || errorFull)) {
							t.Errorf("R7: cause %q neither in the message nor (under +N more) in the status error: %q", tag, msg)
						}
					}
				})
			}
		}
	}
}

// rateSwitchRoutes is switchRoutes with a fail-closed rate breach.
type rateSwitchRoutes struct {
	*switchRoutes
	report RateReport
}

func (r *rateSwitchRoutes) SampleRates(time.Time) {}
func (r *rateSwitchRoutes) PolicyRates(types.UID, time.Time) (RateReport, bool) {
	return r.report, true
}

func policyUIDs(policies []CompiledPolicy) []string {
	var uids []string
	for _, p := range policies {
		uids = append(uids, string(p.Identity.UID))
	}
	return uids
}

func TestInvariants(t *testing.T) {
	refresh := func(t *testing.T, w *invWorld) {
		t.Helper()
		_ = w.c.Refresh(t.Context(), discover(binding()))
	}
	cells := []struct {
		name string
		run  func(t *testing.T) *invWorld
	}{
		{"switch/committed", func(t *testing.T) *invWorld { w, _ := invSwitch(t); refresh(t, w); return w }},
		{"switch/definite refusal", func(t *testing.T) *invWorld {
			w, s := invSwitch(t)
			s.routes.refuse = errors.New("no free policy object")
			refresh(t, w)
			return w
		}},
		{"switch/drain", func(t *testing.T) *invWorld { w, s := invSwitch(t); s.routes.drains = 1; refresh(t, w); return w }},
		{"switch/unknown", func(t *testing.T) *invWorld {
			w, s := invSwitch(t)
			s.routes.refuse = fmt.Errorf("publication 2 pending: %w", ErrPublicationPending)
			refresh(t, w)
			return w
		}},
		{"switch/unknown then second Audit policy", func(t *testing.T) *invWorld {
			w, s := invSwitch(t)
			s.routes.refuse = fmt.Errorf("publication 2 pending: %w", ErrPublicationPending)
			refresh(t, w)
			createPolicy(t, s.client, execPolicy("exec-b", api.ModeAudit), "uid-exec-b")
			w.uids = append(w.uids, "uid-exec-b")
			refresh(t, w)
			return w
		}},
		{"switch/unknown then refusal after abort", func(t *testing.T) *invWorld {
			w, s := invSwitch(t)
			s.routes.refuse = fmt.Errorf("publication 2 pending: %w", ErrPublicationPending)
			refresh(t, w)
			s.routes.refuse = errors.New("route busy")
			refresh(t, w)
			return w
		}},
		{"switch/refusal unconfirmed", func(t *testing.T) *invWorld {
			w, s := invSwitch(t)
			s.routes.refuse, s.routes.refuseUnconfirmed = errors.New("superseded pending publication cannot be safely aborted"), true
			refresh(t, w)
			return w
		}},
		{"switch/long cause", func(t *testing.T) *invWorld {
			w, s := invSwitch(t)
			s.routes.refuse = errors.New(strings.Repeat("refused ", 300))
			refresh(t, w)
			return w
		}},
		{"switch/weaken pending", func(t *testing.T) *invWorld {
			w, s := invSwitch(t)
			s.fence.weakenFails = 1
			w.weakenCause = "fence row busy"
			refresh(t, w)
			return w
		}},
		{"switch/attestation failure", func(t *testing.T) *invWorld {
			w, s := invSwitch(t)
			s.fence.attestFails = 1
			refresh(t, w)
			return w
		}},
		{"switch/committed, check failed", func(t *testing.T) *invWorld {
			w, s := invSwitch(t)
			s.routes.commitUnconfirmed = true
			refresh(t, w)
			if slices.Contains(s.metrics.results, "strict_to_audit/weaken_pending") {
				t.Errorf("metrics: a failed check counted as weaken_pending: %v", s.metrics.results)
			}
			return w
		}},
		{"switch/committed, check failed, then retry", func(t *testing.T) *invWorld {
			w, s := invSwitch(t)
			s.routes.commitUnconfirmed = true
			refresh(t, w)
			s.routes.commitUnconfirmed = false
			refresh(t, w)
			if w.fence.strict[bindingKey(binding())] {
				t.Errorf("state: weaken not retried after a commit whose check failed")
			}
			return w
		}},
		{"switch/unknown, unconfirmed", func(t *testing.T) *invWorld {
			w, s := invSwitch(t)
			s.routes.refuse, s.routes.refuseUnconfirmed = fmt.Errorf("publication 2 pending: %w", ErrPublicationPending), true
			refresh(t, w)
			return w
		}},
		{"unconfirmed from an earlier refresh, then switch drain", func(t *testing.T) *invWorld {
			c, routes, writer, client, _ := holdSetup(t, time.Minute, execPolicy("exec", api.ModeEnforce))
			sr := &switchRoutes{igRoutes: routes, supported: true}
			c.backend = sr
			fence := &switchFence{reconcileFenceProbe: &reconcileFenceProbe{backend: routes.fakeBackend}, weaken: true, strict: map[string]bool{}}
			c.options.ExecFence = fence
			w := &invWorld{c: c, routes: routes, sr: sr, fence: fence, writer: writer, uids: []string{"exec"}}
			w.watchRefences()
			refresh(t, w)
			routes.fakeBackend.protectionUnconfirmed = true // the Strict route's check fails: refenced
			refresh(t, w)
			routes.fakeBackend.protectionUnconfirmed = false
			updatePolicy(t, client, execPolicy("exec", api.ModeAudit))
			sr.drains = 1
			refresh(t, w)
			return w
		}},
		{"no fence/unknown, then Strict commit, then selection change", func(t *testing.T) *invWorld {
			c, routes, writer, client, _ := holdSetup(t, time.Minute, execPolicy("exec", api.ModeEnforce))
			sr := &switchRoutes{igRoutes: routes, supported: true}
			c.backend = sr
			w := &invWorld{c: c, routes: routes, sr: sr, writer: writer, uids: []string{"exec"}}
			refresh(t, w)
			updatePolicy(t, client, execPolicy("exec", api.ModeAudit))
			sr.refuse = fmt.Errorf("publication 2 pending: %w", ErrPublicationPending)
			refresh(t, w)
			sr.refuse = nil
			updatePolicy(t, client, execPolicy("exec", api.ModeEnforce))
			refresh(t, w) // the Strict revision commits: the class is known
			updatePolicy(t, client, execPolicy("exec", api.ModeAudit))
			createPolicy(t, client, execPolicy("exec-b", api.ModeAudit), "uid-exec-b")
			w.uids = append(w.uids, "uid-exec-b")
			refresh(t, w)
			return w
		}},
		{"switch/terminal", func(t *testing.T) *invWorld {
			w, s := invSwitch(t)
			s.routes.refuse = &ExecBindingTerminalError{Err: errors.New("binding withdrawn")}
			refresh(t, w)
			w.terminal = true
			return w
		}},
		// IG #80: after an undecidable revise IG latches the session
		// withdrawn, so the resume is terminal. The route may still run
		// Audit (the fence's maybeAudit stays), whether the terminal
		// binding's Check fails (the kernel moved) or passes (the route
		// read back equals the last-good Strict tuple).
		{"switch/unknown, then terminal", func(t *testing.T) *invWorld {
			w, s := invSwitch(t)
			s.routes.refuse = fmt.Errorf("publication 2 pending: %w", ErrPublicationPending)
			refresh(t, w)
			s.routes.refuse, s.routes.refuseUnconfirmed = &ExecBindingTerminalError{Err: errors.New("shared binding withdrawn")}, true
			refresh(t, w)
			w.terminalUnknown = true
			return w
		}},
		{"switch/unknown, then terminal, check passes", func(t *testing.T) *invWorld {
			w, s := invSwitch(t)
			s.routes.refuse = fmt.Errorf("publication 2 pending: %w", ErrPublicationPending)
			refresh(t, w)
			s.routes.refuse = &ExecBindingTerminalError{Err: errors.New("shared binding withdrawn")}
			refresh(t, w)
			refresh(t, w)
			w.terminalUnknown = true
			return w
		}},
		// The latched unknown outcome is reported at once: IG publishes
		// nothing more, so nothing is finalized at the next refresh.
		{"switch/unknown, latched", func(t *testing.T) *invWorld {
			w, s := invSwitch(t)
			// As FullBackend returns it: the engine's latched error and
			// the record's pending publication.
			s.routes.refuse = errors.Join(fmt.Errorf("revise: publication outcome unknown: %w", ErrPublicationLatched), &PublicationLatchedError{Generation: 2})
			refresh(t, w)
			w.terminalUnknown = true
			return w
		}},
		// After the end, a Strict edit is refused by the fence (the route
		// may be Audit): the binding stays ended, restart required.
		{"switch/unknown, then terminal, then a Strict edit", func(t *testing.T) *invWorld {
			w, s := invSwitch(t)
			s.routes.refuse = fmt.Errorf("publication 2 pending: %w", ErrPublicationPending)
			refresh(t, w)
			s.routes.refuse = &ExecBindingTerminalError{Err: errors.New("shared binding withdrawn")}
			refresh(t, w)
			updatePolicy(t, s.client, execPolicy("exec", api.ModeEnforce))
			s.fence.replaceErrors = map[string]error{bindingKey(binding()): &ExecKeepsAuditError{}}
			refresh(t, w)
			w.terminalUnknown = true
			return w
		}},
		{"switch/unknown, then a Strict edit", func(t *testing.T) *invWorld {
			w, s := invSwitch(t)
			s.routes.refuse = fmt.Errorf("publication 2 pending: %w", ErrPublicationPending)
			refresh(t, w)
			updatePolicy(t, s.client, execPolicy("exec", api.ModeEnforce))
			// The real fence refuses a Strict plan while the route may be
			// Audit (beforeReplace, routeAudit): ExecKeepsAuditError.
			s.fence.replaceErrors = map[string]error{bindingKey(binding()): &ExecKeepsAuditError{}}
			refresh(t, w)
			return w
		}},
		{"switch/weaken pending, then terminal", func(t *testing.T) *invWorld {
			w, s := invSwitch(t)
			s.fence.weakenFails = 10
			refresh(t, w) // the switch commits, its weaken stays pending
			s.routes.terminal = &ExecBindingTerminalError{Audit: true, Err: errors.New("shared binding withdrawn")}
			refresh(t, w)
			w.terminalWeaken = true
			return w
		}},
		{"switch/fence unreadable, then refused", func(t *testing.T) *invWorld {
			w, s := invSwitch(t)
			s.fence.notSwitchable, s.fence.unknown = true, true
			refresh(t, w)
			return w
		}},
		{"switch/weaken pending, then a refusal reads the child bound", func(t *testing.T) *invWorld {
			w, s := invSwitch(t)
			s.fence.weakenFails = 10
			refresh(t, w) // the switch commits, its weaken stays pending
			// A transient read dropped the switch (the old fence): the
			// next census refuses it as keeps-Strict with the child bound.
			s.fence.notSwitchable = true
			refresh(t, w)
			return w
		}},
		{"unsupported/refenced child (deny-all)", func(t *testing.T) *invWorld {
			s := switchSetup(t, false, true)
			w := &invWorld{c: s.c, routes: s.routes.igRoutes, sr: s.routes, fence: s.fence, writer: s.writer, uids: []string{"exec"}, client: s.client}
			w.watchRefences()
			s.fence.unowned = true
			refresh(t, w)
			return w
		}},
		{"switch/weaken fails while bound, then the child is unbound", func(t *testing.T) *invWorld {
			w, s := invSwitch(t)
			s.fence.weakenFails = 10
			refresh(t, w) // the switch commits, its weaken fails, the child bound
			// The next refresh finds the handover gone: the census refuses
			// the revision with the child unbound (owner's repro, #1283).
			s.fence.notSwitchable, s.fence.unowned = true, true
			refresh(t, w)
			return w
		}},
		{"switch/weaken pending, identity NotEnforceable", func(t *testing.T) *invWorld {
			w, s := invSwitch(t)
			s.fence.weakenFails = 10
			w.weakenCause = "fence row busy"
			// The Audit edit also carries an enforce file deny on fsType,
			// which the gadget cannot judge: Ready is False (NotEnforceable).
			audit := execPolicy("exec", api.ModeAudit)
			audit.Spec.File = &api.FileSection{Default: api.ActionAllow, Rules: []api.FileRule{{
				Rule:   api.Rule{Name: "tmp", Action: api.ActionDeny, Mode: api.RuleEnforce},
				Target: api.FileTarget{PathTarget: api.PathTarget{Path: []string{"/tmp/x"}, FSType: []string{"tmpfs"}}}}}}
			updatePolicy(t, s.client, audit)
			refresh(t, w)
			if r := w.writer.reports["exec"].Status.Conditions[0]; r.Reason != "NotEnforceable" || !w.c.active[bindingKey(binding())].execWeakenPending {
				t.Fatalf("setup: reason %s, weaken pending %v", r.Reason, w.c.active[bindingKey(binding())].execWeakenPending)
			}
			return w
		}},
		{"switch/weaken pending, FailClosedRate", func(t *testing.T) *invWorld {
			w, s := invSwitch(t)
			s.fence.weakenFails = 10
			w.weakenCause = "fence row busy"
			w.c.backend = &rateSwitchRoutes{switchRoutes: s.routes, report: RateReport{NotReady: true, Message: "fail-closed denies 12/s"}}
			refresh(t, w)
			if r := w.writer.reports["exec"].Status.Conditions[0]; r.Reason != "FailClosedRate" || !w.c.active[bindingKey(binding())].execWeakenPending {
				t.Fatalf("setup: reason %s, weaken pending %v", r.Reason, w.c.active[bindingKey(binding())].execWeakenPending)
			}
			return w
		}},
		{"switch/weaken pending, WitnessUnknown with a long error", func(t *testing.T) *invWorld {
			w, s := invSwitch(t)
			s.fence.weakenFails = 10
			w.weakenCause = "fence row busy"
			long := errors.New("counter read failed: " + strings.Repeat("e", 700))
			w.c.backend = &rateSwitchRoutes{switchRoutes: s.routes, report: RateReport{Unknown: long}}
			refresh(t, w)
			if r := w.writer.reports["exec"].Status; r.Conditions[0].Reason != "WitnessUnknown" || !strings.Contains(r.Error, "fence row busy") {
				t.Fatalf("setup: reason %s; the status error must carry the weaken cause: %q", r.Conditions[0].Reason, r.Error)
			}
			return w
		}},
		{"held/drain", func(t *testing.T) *invWorld { return invHeld(t, true) }},
		{"held/definite refusal", func(t *testing.T) *invWorld { return invHeld(t, false) }},
		{"partial commit/drain", func(t *testing.T) *invWorld {
			w, sr, _ := invSections(t)
			sr.drains = 1
			refresh(t, w)
			return w
		}},
		{"partial commit/drain then retry", func(t *testing.T) *invWorld {
			w, sr, _ := invSections(t)
			sr.drains = 1
			refresh(t, w)
			refresh(t, w)
			if w.routes.class[bindingKey(binding())] != "audit" {
				t.Errorf("R5: switch not retried after a partial commit (class %q)", w.routes.class[bindingKey(binding())])
			}
			return w
		}},
		{"partial commit/weaken pending, network unconfirmed", func(t *testing.T) *invWorld {
			w, _, network := invSections(t)
			network.fail = true
			w.fence.weakenFails = 1
			w.weakenCause = "fence row busy"
			refresh(t, w)
			return w
		}},
		{"partial commit/weaken pending, then exec refused while network commits", func(t *testing.T) *invWorld {
			w, _, _ := invSections(t)
			w.fence.weakenFails = 10
			w.weakenCause = "fence row busy"
			refresh(t, w) // the switch commits, its weaken stays pending
			w.routes.fakeBackend.fail = true
			edited := execPolicy("exec", api.ModeAudit)
			edited.Spec.Network = netSpec(api.ActionAllow).Network
			updatePolicy(t, w.client, edited)
			refresh(t, w) // exec refused, the network edit commits
			return w
		}},
		{"partial commit/weaken pending, then a second Audit exec policy refused while network commits", func(t *testing.T) *invWorld {
			w, _, _ := invSections(t)
			w.fence.weakenFails = 10
			w.weakenCause = "fence row busy"
			refresh(t, w) // the switch commits, its weaken stays pending
			w.routes.fakeBackend.fail = true
			second := execPolicy("exec-3", api.ModeAudit)
			second.Spec.Network = netSpec(api.ActionAllow).Network
			createPolicy(t, w.client, second, "uid-exec-3")
			w.uids = append(w.uids, "uid-exec-3")
			refresh(t, w) // exec refused, the network section commits
			if a := w.c.active[bindingKey(binding())]; !a.execSplit {
				t.Fatalf("setup: no split (plan %v)", policyUIDs(a.plan.Policies))
			}
			return w
		}},
		{"restart/exec only", func(t *testing.T) *invWorld { w := invRestart(t, false); refresh(t, w); return w }},
		{"restart/exec and network", func(t *testing.T) *invWorld { w := invRestart(t, true); refresh(t, w); return w }},
	}
	// Toward Strict (SUB-10616): an Audit route edited to Strict.
	toStrict := func(setup func(s *strictCase), refreshes int) func(t *testing.T) *invWorld {
		return func(t *testing.T) *invWorld {
			w, s := invStrict(t)
			setup(s)
			for range refreshes {
				refresh(t, w)
			}
			return w
		}
	}
	cells = append(cells, []struct {
		name string
		run  func(t *testing.T) *invWorld
	}{
		{"to strict/committed", toStrict(func(*strictCase) {}, 1)},
		{"to strict/ineligible", toStrict(func(s *strictCase) { s.routes.census = ExecStrictCensus{Tainted: 1} }, 1)},
		{"to strict/census unreadable", toStrict(func(s *strictCase) { s.routes.censusErr = errors.New("census failed") }, 1)},
		{"to strict/tainted at publish", toStrict(func(s *strictCase) { s.routes.tainted = &ExecStrictCensus{Untracked: 1} }, 1)},
		{"to strict/drain", toStrict(func(s *strictCase) { s.routes.drains = 1 }, 1)},
		{"to strict/definite refusal", toStrict(func(s *strictCase) { s.routes.refuse = errors.New("no free policy object") }, 1)},
		{"to strict/refusal, rollback failed", toStrict(func(s *strictCase) {
			s.routes.refuse, s.fence.rollbackFails = errors.New("no free policy object"), 1
		}, 1)},
		// Review round 16 #2: a pending rollback, then the binding goes
		// over the policy cap (no publication, no execSwitchOutcome): the
		// rollback is still stated.
		// Review round 18 #2: a rollback pending, then a later switch to
		// Strict of unknown outcome, then an edit back to Audit: no
		// rollback (weaken) nor release while unknown.
		{"to strict/rollback pending, unknown, then an Audit edit", func(t *testing.T) *invWorld {
			w, s := invStrict(t)
			key := bindingKey(s.b)
			f := &releaseFence{strictFence: s.fence, released: map[string]bool{}}
			s.c.options.ExecFence = f
			s.c.execSwitches = map[string]execSwitch{key: {toStrict: true, unknown: true, rollbackPending: true, rollbackUnbound: true, rollbackCause: "unbound"}}
			s.fence.strict[key] = true
			// IG's Strict publication is still in flight.
			s.routes.lastUnknown, s.routes.refuse = true, fmt.Errorf("publication 3 pending: %w", ErrPublicationPending)
			updatePolicy(t, s.client, execPolicy("exec", api.ModeAudit))
			_ = w.c.Refresh(t.Context(), discover(binding()))
			_ = w.c.Refresh(t.Context(), discover(binding()))
			return w
		}},
		// Review round 19 #2: a lost release, then the plan is Audit again
		// and its publication commits without the intent (strictwardOutcome
		// drops the switch): the restored rollback keeps the lost release.
		{"to strict/release lost, then an Audit commit", func(t *testing.T) *invWorld {
			w, s := invStrict(t)
			key := bindingKey(s.b)
			s.c.options.ExecFence = &releaseFence{strictFence: s.fence, released: map[string]bool{}}
			s.c.execSwitches = map[string]execSwitch{key: {toStrict: true, execRollback: execRollback{rollbackPending: true, rollbackUnbound: true, released: true, releaseLost: true, rollbackCause: "unbound"}}}
			// The fake fence lets the Audit publication commit (no
			// keeps-Strict refusal), so strictwardOutcome drops the switch.
			s.fence.strict[key] = false
			w.releaseLost = true
			updatePolicy(t, s.client, execPolicy("exec", api.ModeAudit))
			_ = w.c.Refresh(t.Context(), discover(binding()))
			_ = w.c.Refresh(t.Context(), discover(binding()))
			return w
		}},
		// Review round 21 #1: a pending rollback (unbound: deny-all), then a
		// pre-publish census that reads no history (unstamped): the unread
		// cause goes into the rollback state, never a last-good Audit part.
		// Adoption-time release: a previous agent's Strict child under
		// this agent's Audit publication of unknown outcome: no fence step
		// (R1), no Audit route claimed, the release state never shown.
		{"adopted/audit publication pending", func(t *testing.T) *invWorld {
			c, routes, writer, client, _ := holdSetup(t, time.Minute, execPolicy("exec", api.ModeAudit))
			pr := &pendingRoutes{switchRoutes: &switchRoutes{igRoutes: routes, supported: true}, pending: fmt.Errorf("full publication 1 requires finalization: %w", ErrPublicationPending)}
			c.backend = pr
			probe := &reconcileFenceProbe{backend: routes.fakeBackend, moveError: &ExecFenceAdoptedError{Released: true}}
			// The fence admits the Audit publication over the adopted child
			// (beforeReplace) and refuses its refence (refusesRefence).
			f := &adoptedFence{switchFence: &switchFence{reconcileFenceProbe: probe, weaken: true, strict: map[string]bool{}}}
			c.options.ExecFence = f
			f.adopted = map[string]bool{bindingKey(binding()): true}
			w := &invWorld{c: c, routes: routes, sr: pr.switchRoutes, fence: f.switchFence, writer: writer, uids: []string{"exec"}, client: client, adopted: f, adoptedRoutes: pr}
			f.refusesRefence = func(string) bool { return true }
			_ = c.Refresh(t.Context(), discover(binding()))
			_ = c.Refresh(t.Context(), discover(binding()))
			return w
		}},
		{"to strict/rollback pending, then an unstamped census", func(t *testing.T) *invWorld {
			w, s := invStrict(t)
			key := bindingKey(s.b)
			s.c.execSwitches = map[string]execSwitch{key: {toStrict: true, execRollback: execRollback{rollbackPending: true, rollbackUnbound: true, rollbackCause: "unbound"}}}
			s.fence.strict[key] = true
			s.fence.rollbackFails, s.fence.rollbackErr = 100, fmt.Errorf("%w: route not protected", ErrExecFenceChildUnbound)
			s.routes.census = ExecStrictCensus{Unstamped: true}
			_ = w.c.Refresh(t.Context(), discover(binding()))
			return w
		}},
		{"to strict/rollback pending then over the policy cap", func(t *testing.T) *invWorld {
			w, s := invStrict(t)
			s.routes.refuse, s.fence.rollbackFails = errors.New("no free policy object"), 100
			_ = w.c.Refresh(t.Context(), discover(binding()))
			for i := range MaxPoliciesPerBinding {
				name := fmt.Sprintf("extra-%d", i)
				createPolicy(t, s.client, execPolicy(name, api.ModeAudit), types.UID("uid-"+name))
			}
			_ = w.c.Refresh(t.Context(), discover(binding()))
			return w
		}},
		{"to strict/unknown then keeps-Audit at the resume", func(t *testing.T) *invWorld {
			w, s := invStrict(t)
			s.routes.refuse = fmt.Errorf("publication 2 pending: %w", ErrPublicationPending)
			_ = w.c.Refresh(t.Context(), discover(binding()))
			s.routes.refuse = &ExecKeepsAuditError{Err: errors.New("child refenced")}
			_ = w.c.Refresh(t.Context(), discover(binding()))
			return w
		}},
		{"to strict/strengthened then terminal", toStrict(func(s *strictCase) {
			s.routes.refuse, s.fence.rollbackFails = &ExecBindingTerminalError{Err: errors.New("route withdrawn")}, 100
		}, 2)},
		{"to strict/uncommitted, rollback failed", toStrict(func(s *strictCase) {
			s.routes.uncommitted, s.fence.rollbackFails = true, 10
		}, 2)},
		{"to strict/rollback failed then retried", toStrict(func(s *strictCase) {
			s.routes.refuse, s.fence.rollbackFails = errors.New("no free policy object"), 1
		}, 2)},
		{"to strict/unknown", toStrict(func(s *strictCase) {
			s.routes.refuse = fmt.Errorf("publication 2 pending: %w", ErrPublicationPending)
		}, 1)},
		{"to strict/latched", toStrict(func(s *strictCase) { s.routes.unknown = true }, 2)},
		{"to strict/unsupported fence", toStrict(func(s *strictCase) { s.fence.strengthen = false }, 1)},
		{"to strict/pending, then resumed", func(t *testing.T) *invWorld {
			w, s := invStrict(t)
			s.routes.refuse = fmt.Errorf("publication 2 pending: %w", ErrPublicationPending)
			refresh(t, w)
			checkInvariants(t, w)
			s.routes.refuse = nil
			refresh(t, w)
			return w
		}},
		{"to strict/pending, then edited back to Audit", func(t *testing.T) *invWorld {
			w, s := invStrict(t)
			s.routes.refuse = fmt.Errorf("publication 2 pending: %w", ErrPublicationPending)
			refresh(t, w)
			updatePolicy(t, s.client, execPolicy("exec", api.ModeAudit))
			refresh(t, w)
			return w
		}},
		{"to strict/rollback failed, then ineligible", func(t *testing.T) *invWorld {
			// Review round 3: the census reads Audit history while the
			// rollback is still pending (the child Strict over the Audit
			// route): no claim of a kept last-good Audit route.
			w, s := invStrict(t)
			s.routes.refuse, s.fence.rollbackFails = errors.New("no free policy object"), 10
			refresh(t, w)
			checkInvariants(t, w)
			s.routes.refuse, s.routes.census = nil, ExecStrictCensus{Tainted: 1}
			refresh(t, w)
			return w
		}},
		{"to strict/rollback failed, then a second Strict exec policy", func(t *testing.T) *invWorld {
			// Review round 4: no markStrictward (two exec policies), the
			// fence still refuses as keeps-Audit while the rollback is
			// pending: no kept Audit claim.
			w, s := invStrict(t)
			s.routes.refuse, s.fence.rollbackFails = errors.New("no free policy object"), 10
			refresh(t, w)
			checkInvariants(t, w)
			s.routes.refuse = nil
			createPolicy(t, s.client, execPolicy("exec-2", api.ModeEnforce), "uid-exec-2")
			w.uids = append(w.uids, "uid-exec-2")
			refresh(t, w)
			return w
		}},
		{"to strict/pending twice", toStrict(func(s *strictCase) {
			s.routes.refuse = fmt.Errorf("publication 2 pending: %w", ErrPublicationPending)
		}, 2)},
	}...)
	for _, cell := range cells {
		t.Run(cell.name, func(t *testing.T) {
			w := cell.run(t)
			checkInvariants(t, w)
		})
	}
}

// invStrict is strictSetup as an invWorld (one Audit exec policy, edited to
// Strict, not refreshed yet).
func invStrict(t *testing.T) (*invWorld, *strictCase) {
	s := strictSetup(t)
	w := &invWorld{c: s.c, routes: s.routes.igRoutes, sr: s.routes.switchRoutes, fence: s.fence.switchFence, writer: s.writer, uids: []string{"exec"}, client: s.client, strict: s.fence}
	w.watchRefences()
	return w, s
}

// invHeld deletes the Strict policy of a running container (the allow-all
// hold runs), then brings an Audit policy back while the switch is refused.
func invHeld(t *testing.T, drain bool) *invWorld {
	c, routes, writer, client, _ := holdSetup(t, time.Minute, execPolicy("exec", api.ModeEnforce))
	sr := &switchRoutes{igRoutes: routes, supported: true}
	c.backend = sr
	fence := &switchFence{reconcileFenceProbe: &reconcileFenceProbe{backend: routes.fakeBackend, inherited: true}, weaken: true, strict: map[string]bool{}}
	c.options.ExecFence = fence
	w := &invWorld{c: c, routes: routes, sr: sr, fence: fence, writer: writer, uids: []string{"exec-2"}}
	w.watchRefences()
	b := binding()
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	deletePolicy(t, client, "exec")
	if err := c.Refresh(t.Context(), discover(b)); err != nil {
		t.Fatal(err)
	}
	if drain {
		sr.drains = 1
	} else {
		sr.refuse = errors.New("no free policy object")
	}
	createPolicy(t, client, execPolicy("exec", api.ModeAudit), "exec-2")
	_ = c.Refresh(t.Context(), discover(b))
	return w
}

func checkInvariants(t *testing.T, w *invWorld) {
	// Review round 21 #1: never a last-good Audit claim next to the
	// deny-all wording.
	for _, uid := range w.uids {
		if r := w.writer.reports[uid]; r != nil && len(r.Status.Conditions) > 0 {
			msg := r.Status.Conditions[0].Message + " " + r.Status.Error // a cut part is in the error
			if strings.Contains(msg, "last-good Audit exec policy enforced") && strings.Contains(msg, "every exec in it is denied now") {
				t.Errorf("R4: %s claims the last-good Audit route next to every exec denied: %q", uid, msg)
			}
		}
	}
	// R1: no weaken (a rollback) or release of the strengthened child
	// while a switch to Strict has an unknown outcome (IG may commit
	// Strict on the route).
	if w.adopted != nil && w.adoptedRoutes.pending != nil && (len(w.adopted.lastMove) > 0 || w.adopted.releases > 0) {
		t.Errorf("R1: the adopted child's fence step ran (moves %v, releases %d) while its Audit publication was pending", w.adopted.lastMove, w.adopted.releases)
	}
	if w.adopted != nil && w.adoptedRoutes.pending != nil {
		// R7: the kept Strict child denies every exec: said, never Ready,
		// never the Audit route claimed.
		for _, uid := range w.uids {
			ready := w.writer.reports[uid].Status.Conditions[0]
			if ready.Status == metav1.ConditionTrue || !strings.Contains(ready.Message, "every exec in it is denied") || strings.Contains(ready.Message, "Audit exec policy enforced") {
				t.Errorf("R7: %s keeps a previous agent's Strict child, status %s %q", uid, ready.Reason, ready.Message)
			}
		}
	}
	if w.strict != nil && w.strict.whileUnknown > 0 {
		t.Errorf("R1: %d rollbacks or releases asked while a switch to Strict had an unknown outcome", w.strict.whileUnknown)
	}
	t.Helper()
	key := bindingKey(binding())
	inst, installed := w.c.active[key]
	h, hasHold := w.c.execHolds[key]
	held := hasHold && h.end == execHoldActive
	sw := w.c.execSwitches[key]
	unconfirmed := installed && inst.protectionUnconfirmed
	for _, uid := range w.uids {
		report := w.writer.reports[uid]
		if report == nil || len(report.Status.Conditions) == 0 {
			t.Fatalf("%s: no status", uid)
		}
		ready := report.Status.Conditions[0]
		msg := ready.Message
		// R5: an exec-route claim (the weaken note: "the Audit exec policy
		// is enforced") only for a policy that exec committed.
		if strings.Contains(msg, "until its weaken step succeeds") {
			active, ok := w.c.active[bindingKey(binding())]
			if !ok || !slices.ContainsFunc(active.committedExec(), func(c CompiledPolicy) bool { return string(c.Identity.UID) == uid }) {
				t.Errorf("R5: %s carries the weaken note but is not on the exec route (committed exec %v)", uid, policyUIDs(active.committedExec()))
			}
		}
		// R3/R4, Audit side: "the Audit exec policy is enforced" only on
		// current evidence of the handover (not unconfirmed now).
		if strings.Contains(msg, auditClaimPhrase) && (unconfirmed || ready.Status != metav1.ConditionTrue) {
			t.Errorf("R3/R4: %s claims Audit enforced without a confirmed handover (Ready %s, unconfirmed %v): %q", uid, ready.Status, unconfirmed, msg)
		}
		// R3.
		if ready.Status == metav1.ConditionTrue && w.fence != nil {
			move := w.fence.lastMove[key]
			if (move != nil && !errors.As(move, new(*ExecFenceWeakenPendingError))) || sw.unknown || unconfirmed || w.mayBeAudit(key) && !sw.weakenPending {
				t.Errorf("R3: %s Ready with last fence step %v, unknown %v, unconfirmed %v", uid, move, sw.unknown, unconfirmed)
			}
		}
		// R4, every Strict claim (strictClaimPhrases, message and error):
		// only for a confirmed Strict route of this agent.
		confirmed := installed && w.routes.class[key] == "strict" && !held && !sw.mayBeAudit() && !w.mayBeAudit(key) && !unconfirmed &&
			(w.fence == nil || !w.fence.unknown && !w.fence.unowned)
		for _, phrase := range strictClaimPhrases {
			if !confirmed && (strings.Contains(msg, phrase) || strings.Contains(report.Status.Error, phrase)) {
				t.Errorf("R4: %s claims Strict (%q) with route %q, held %v, maybe Audit %v, unconfirmed %v, fence unknown/unowned: %q / %q", uid, phrase, w.routes.class[key], held, sw.mayBeAudit(), unconfirmed, msg, report.Status.Error)
			}
		}
		if strings.Contains(msg, "last-good Strict exec policy enforced") {
			if w.routes.class[key] != "strict" || held || sw.unknown || unconfirmed {
				t.Errorf("R4: %s claims Strict with route %q, held %v, unknown %v, unconfirmed %v: %q", uid, w.routes.class[key], held, sw.unknown, unconfirmed, msg)
			}
		}
		// R3/R4, Audit side, toward Strict: a last-good Audit claim only for
		// a confirmed Audit route the fence does not keep Strict (rollback).
		// Every wording: "... enforced", "keeps its ...", "keep their ...
		// policy" and "... policies".
		if strings.Contains(msg, "last-good Audit exec polic") {
			if w.routes.class[key] != "audit" || sw.unknown || sw.rollbackPending || unconfirmed {
				t.Errorf("R4: %s claims the last-good Audit route with route %q, unknown %v, rollback pending %v, unconfirmed %v: %q", uid, w.routes.class[key], sw.unknown, sw.rollbackPending, unconfirmed, msg)
			}
		}
		rollbackTail := execSwitchRollbackTail
		if sw.rollbackUnbound {
			rollbackTail = execSwitchRollbackUnboundTail
		}
		if sw.rollbackEnded {
			rollbackTail = execSwitchRollbackEndedMessage
		}
		if sw.released {
			rollbackTail = "pending republish"
		}
		if sw.releaseLost {
			rollbackTail = "no longer Audit"
		}
		// Review round 17 #3: an Audit to Strict state with no confirmed
		// last-good Audit route (a pending rollback, an unknown outcome)
		// never comes with the generic "retaining existing last-good" head.
		if sw.toStrict && (sw.rollbackPending || sw.unknown) && strings.Contains(msg, retainingLastGoodClause) {
			t.Errorf("R4: %s claims retained last-good bindings with rollback pending %v, unknown %v: %q", uid, sw.rollbackPending, sw.unknown, msg)
		}
		if sw.unknown {
			rollbackTail = "outcome is unknown" // a pending rollback waits: stated with the unknown wording
		}
		// Review round 19 #2: a lost release is never stated as released
		// (no exec denied) again until the rollback state clears.
		if (sw.releaseLost || w.releaseLost && sw.rollbackPending) && (strings.Contains(msg, "no exec in it is denied") || !strings.Contains(msg, "no longer Audit")) {
			t.Errorf("R7: %s release lost (the child may deny every exec) but the status says otherwise: %q", uid, msg)
		}
		if sw.rollbackPending && (ready.Status == metav1.ConditionTrue || !strings.Contains(msg, rollbackTail)) {
			t.Errorf("R7: %s rollback pending (child Strict) but the status does not say so: %s %q", uid, ready.Status, msg)
		}
		// R4, Audit side: no last-good Audit claim while the outcome is
		// unknown (IG may run Strict).
		if sw.unknown && strings.Contains(msg, "keeps its last-good Audit exec policy") {
			t.Errorf("R4: %s claims the last-good Audit route while the outcome is unknown: %q", uid, msg)
		}
		if sw.unknown && !strings.Contains(msg, "outcome is unknown") {
			t.Errorf("R4: %s outcome unknown but the status does not say so: %s %q", uid, ready.Reason, msg)
		}
		// R7.
		if n := utf8.RuneCountInString(msg); n > api.MaxStatusDiagnosticLength {
			t.Errorf("R7: %s message of %d runes", uid, n)
		}
		if w.denyAll && ready.Reason != ExecModeSwitchInterrupted {
			t.Errorf("R7: %s denies every exec but reports %s: %q", uid, ready.Reason, msg)
		}
		if w.terminalWeaken && (ready.Status == metav1.ConditionTrue || strings.Contains(msg, "exec policy is enforced") || !strings.Contains(msg, "before the exec restart fence weakened the child")) {
			t.Errorf("R3/R7: %s binding ended with the weaken pending: %s %s %q", uid, ready.Status, ready.Reason, msg)
		}
		// R4: an ended binding whose route may be Audit says so, and never
		// claims Ready or the retained last-good bindings.
		if w.terminalUnknown && w.mayBeAudit(key) && (ready.Status == metav1.ConditionTrue || ready.Reason != ExecModeSwitchRestartRequired && ready.Reason != "ProtectionUnconfirmed" ||
			!strings.Contains(msg, execEndedMayBeAuditPhrase) || strings.Contains(msg, "retaining existing last-good") || strings.Contains(msg, "retried at the next refresh") ||
			strings.Contains(msg, "finalized at the next refresh") || strings.Contains(msg, "edit the policy back to Audit")) {
			t.Errorf("R4: %s ended while the route may be Audit: %s %s %q", uid, ready.Status, ready.Reason, msg)
		}
		if w.terminalUnknown && (strings.Contains(report.Status.Error, "finalized at the next refresh") || strings.Contains(report.Status.Error, "requires finalization") ||
			strings.Contains(report.Status.Error, "edit the policy back to Audit")) {
			t.Errorf("R4: %s ended while the route may be Audit, but status.error promises finalization: %q", uid, report.Status.Error)
		}
		if w.terminal && (strings.HasPrefix(ready.Reason, "ExecModeSwitch") || strings.Contains(msg, "retried at the next refresh")) {
			t.Errorf("R7: %s ended binding claims a retried switch: %s %q", uid, ready.Reason, msg)
		}
		onExecRoute := slices.ContainsFunc(w.c.active[bindingKey(binding())].committedExec(), func(c CompiledPolicy) bool { return string(c.Identity.UID) == uid })
		if w.weakenCause != "" && onExecRoute && !strings.Contains(msg, w.weakenCause) {
			t.Errorf("R7: %s pending weaken without its cause %q: %s %q", uid, w.weakenCause, ready.Reason, msg)
		}
	}
	// State: a route that runs Audit while the fence keeps the child Strict
	// stays driven by the switch (its weaken is retried), and the switch
	// claims an unknown outcome only while the engine's last outcome is.
	if w.fence != nil && w.routes.class[key] == "audit" && w.fence.strict[key] && !sw.mayBeAudit() && !sw.rollbackPending {
		t.Errorf("state: route Audit, fence child Strict, no switch state left to weaken it")
	}
	if _, has := w.c.execSwitches[key]; has && w.terminal {
		t.Errorf("state: switch state outlives an ended binding")
	}
	if sw.unknown && !w.sr.lastUnknown {
		t.Errorf("state: switch outcome still unknown after a known commit")
	}
	// R5.
	if installed && !held && w.routes.class[key] != "" {
		if got := probeExecClass(Plan{Policies: inst.committedExec()}); got != w.routes.class[key] {
			t.Errorf("R5: committed exec class %q, route class %q", got, w.routes.class[key])
		}
	}
}
