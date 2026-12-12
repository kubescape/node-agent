package sandboxpolicy

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// invWorld is the controller state a cell of TestInvariants leaves behind,
// with what the cell knows about the kernel side.
type invWorld struct {
	c      *Controller
	routes *igRoutes
	fence  *switchFence
	writer *fakeWriter
	uids   []string
	// denyAll: the fence keeps the child Strict over no route of this
	// agent, so it denies every exec (R7: the most serious claim).
	denyAll bool
	// weakenCause: a pending weaken's cause the status must name (R7).
	weakenCause string
	r1          []string // R1 violations seen by the fence
}

func (w *invWorld) mayBeAudit(key string) bool {
	return (w.routes.class[key] == "audit" && w.fence.strict[key]) || w.c.execSwitches[key].unknown
}

func (w *invWorld) watchRefences() {
	w.fence.onRefence = func(key string) {
		if w.mayBeAudit(key) {
			w.r1 = append(w.r1, "R1: refence of "+key+" while the route may be Audit")
		}
	}
}

// invSwitch is switchSetup as an invWorld (one Strict exec policy, edited to
// Audit, not refreshed yet).
func invSwitch(t *testing.T) (*invWorld, *switchCase) {
	s := switchSetup(t, true, true)
	w := &invWorld{c: s.c, routes: s.routes.igRoutes, fence: s.fence, writer: s.writer, uids: []string{"exec"}}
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
	w := &invWorld{c: c, routes: routes, fence: fence, writer: writer, uids: []string{"exec"}}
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
	w := &invWorld{c: c, routes: routes, fence: fence, writer: writer, uids: []string{"exec"}, denyAll: true}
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
		{"restart/exec only", func(t *testing.T) *invWorld { w := invRestart(t, false); refresh(t, w); return w }},
		{"restart/exec and network", func(t *testing.T) *invWorld { w := invRestart(t, true); refresh(t, w); return w }},
	}
	for _, cell := range cells {
		t.Run(cell.name, func(t *testing.T) {
			w := cell.run(t)
			checkInvariants(t, w)
		})
	}
}

// invHeld deletes the Strict policy of a running container (the allow-all
// hold runs), then brings an Audit policy back while the switch is refused.
func invHeld(t *testing.T, drain bool) *invWorld {
	c, routes, writer, client, _ := holdSetup(t, time.Minute, execPolicy("exec", api.ModeEnforce))
	sr := &switchRoutes{igRoutes: routes, supported: true}
	c.backend = sr
	fence := &switchFence{reconcileFenceProbe: &reconcileFenceProbe{backend: routes.fakeBackend, inherited: true}, weaken: true, strict: map[string]bool{}}
	c.options.ExecFence = fence
	w := &invWorld{c: c, routes: routes, fence: fence, writer: writer, uids: []string{"exec-2"}}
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
	t.Helper()
	key := bindingKey(binding())
	for _, v := range w.r1 {
		t.Error(v)
	}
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
		// R3.
		if ready.Status == metav1.ConditionTrue {
			move := w.fence.lastMove[key]
			if (move != nil && !errors.As(move, new(*ExecFenceWeakenPendingError))) || sw.unknown || unconfirmed {
				t.Errorf("R3: %s Ready with last fence step %v, unknown %v, unconfirmed %v", uid, move, sw.unknown, unconfirmed)
			}
		}
		// R4.
		if strings.Contains(msg, "last-good Strict exec policy enforced") {
			if w.routes.class[key] != "strict" || held || sw.unknown || unconfirmed {
				t.Errorf("R4: %s claims Strict with route %q, held %v, unknown %v, unconfirmed %v: %q", uid, w.routes.class[key], held, sw.unknown, unconfirmed, msg)
			}
		}
		// R7.
		if n := utf8.RuneCountInString(msg); n > api.MaxStatusDiagnosticLength {
			t.Errorf("R7: %s message of %d runes", uid, n)
		}
		if w.denyAll && ready.Reason != ExecModeSwitchInterrupted {
			t.Errorf("R7: %s denies every exec but reports %s: %q", uid, ready.Reason, msg)
		}
		if w.weakenCause != "" && !strings.Contains(msg, w.weakenCause) {
			t.Errorf("R7: %s pending weaken without its cause %q: %s %q", uid, w.weakenCause, ready.Reason, msg)
		}
	}
	// R5.
	if installed && !held && w.routes.class[key] != "" {
		if got := probeExecClass(Plan{Policies: inst.committedExec()}); got != w.routes.class[key] {
			t.Errorf("R5: committed exec class %q, route class %q", got, w.routes.class[key])
		}
	}
}
