package startgate

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"k8s.io/apimachinery/pkg/types"
)

func statusOf(p *Plugin, uid types.UID) (PodStatus, bool) {
	for _, s := range p.Status() {
		if s.UID == uid {
			return s, true
		}
	}
	return PodStatus{}, false
}

// TestS8aStrictExecNeedsActiveFence (OD-2(a)): without the active fence a
// Strict pod with exec rules is refused at every handler with the owner's
// message, and no exec bind is tried.
func TestS8aStrictExecNeedsActiveFence(t *testing.T) {
	g := &fakeGate{classes: []sandboxpolicy.PodClassification{withExec(sel(true))}, marks: [][]sandboxpolicy.PodSectionResult{ok()}, confs: conf(sandboxpolicy.PodSectionConfirmed, true)}
	var alerts []Alert
	p := configured(t, g, &alerts)
	errs := []error{p.RunPodSandbox(t.Context(), testPod("sb7"))}
	_, _, err := p.CreateContainer(t.Context(), testPod("sb7"), testContainer("app"))
	errs = append(errs, err, p.StartContainer(t.Context(), testPod("sb7"), testContainer("app")))
	for i, err := range errs {
		noFatal(t, err)
		if err == nil || !strings.Contains(err.Error(), "requires the exec restart fence") {
			t.Fatalf("handler %d: err = %v", i, err)
		}
	}
	if n := g.count("BindExec"); n != 0 {
		t.Fatalf("BindExec called %d times: %v", n, g.calls)
	}
}

// TestS8aStrictExecWithFence: with the fence active, CreateContainer does
// not bind; StartContainer admits only on a confirmed bind, after the
// sections confirmed, and refuses on any other outcome.
func TestS8aStrictExecWithFence(t *testing.T) {
	tests := []struct {
		name    string
		bind    ExecBindResult
		bindErr error
		wantErr string
	}{
		{name: "confirmed", bind: ExecBindResult{Confirmed: true}},
		{name: "error", bindErr: errors.New("the exec route was not committed"), wantErr: "exec not bound before start"},
		{name: "nil error, unconfirmed", wantErr: "not confirmed"},
		{name: "capacity", bind: ExecBindResult{Reason: sandboxpolicy.ExecBindingCapacityExhausted}, bindErr: errors.New("exec binding refused"), wantErr: sandboxpolicy.ExecBindingCapacityExhausted},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := &fakeGate{classes: []sandboxpolicy.PodClassification{withExec(sel(true))}, marks: [][]sandboxpolicy.PodSectionResult{ok()}, confs: conf(sandboxpolicy.PodSectionConfirmed, true), fenceActive: true, bind: tc.bind, bindErr: tc.bindErr}
			var alerts []Alert
			p := configured(t, g, &alerts)
			if _, _, err := p.CreateContainer(t.Context(), testPod("sb7"), testContainer("app")); err != nil {
				t.Fatalf("create: %v", err)
			}
			if n := g.count("BindExec"); n != 0 {
				t.Fatalf("CreateContainer bound exec: %v", g.calls)
			}
			err := p.StartContainer(t.Context(), testPod("sb7"), testContainer("app"))
			noFatal(t, err)
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			calls := strings.Join(g.calls, ",")
			if hold, bind := strings.LastIndex(calls, "Hold sb7"), strings.LastIndex(calls, "BindExec sb7 app"); bind < 0 || hold < 0 || bind < hold {
				t.Fatalf("calls %v: want the hold, then the bind", g.calls)
			}
			if g.bindRuntime != "containerd" {
				t.Fatalf("runtime %q", g.bindRuntime)
			}
			st, listed := statusOf(p, "pod-uid")
			if tc.wantErr == "" && listed || tc.wantErr != "" && (!listed || st.State != StateFaulted) {
				t.Fatalf("status %+v (listed %v)", st, listed)
			}
		})
	}
}

// TestS8aStrictBindDeadline: a bind that does not answer is refused, and the
// handler replies before the runtime's request timeout (2 s).
func TestS8aStrictBindDeadline(t *testing.T) {
	g := &fakeGate{classes: []sandboxpolicy.PodClassification{withExec(sel(true))}, confs: conf(sandboxpolicy.PodSectionConfirmed, true), fenceActive: true, bind: ExecBindResult{Confirmed: true}, bindDelay: time.Minute}
	var alerts []Alert
	p := configured(t, g, &alerts)
	start := time.Now()
	err := p.StartContainer(t.Context(), testPod("sb7"), testContainer("app"))
	elapsed := time.Since(start)
	noFatal(t, err)
	if err == nil {
		t.Fatal("a bind past the deadline admitted a Strict container")
	}
	if elapsed >= 2*time.Second-ReturnMargin/2 {
		t.Fatalf("the reply took %v (request timeout 2s, margin %v)", elapsed, ReturnMargin)
	}
}

// TestS8aAuditExecNeverBlocks (OD-4(b)): an Audit pod's refused bind is
// admitted and reported, with the reason in its status; a confirmed one
// leaves no status entry. Both with and without pod sections.
func TestS8aAuditExecNeverBlocks(t *testing.T) {
	classes := map[string]sandboxpolicy.PodClassification{
		"sections":      withExec(sel(false)),
		"exec only":     noSections(withExec(sel(false))),
		"audit sources": withExec(withShape(sel(false), sandboxpolicy.ShapeSources)),
	}
	outcomes := []struct {
		name    string
		bind    ExecBindResult
		bindErr error
		reason  string
	}{
		{name: "confirmed", bind: ExecBindResult{Confirmed: true}},
		{name: "capacity", bind: ExecBindResult{Reason: sandboxpolicy.ExecBindingCapacityExhausted}, bindErr: errors.New("exec binding refused: full"), reason: sandboxpolicy.ExecBindingCapacityExhausted},
		{name: "terminal", bind: ExecBindResult{Reason: sandboxpolicy.ExecBindingTerminal}, bindErr: errors.New("IG refused the adoption"), reason: sandboxpolicy.ExecBindingTerminal},
		{name: "error", bindErr: errors.New("pod cgroup not resolved"), reason: "exec not bound before start"},
		{name: "unconfirmed", reason: "not confirmed"},
	}
	for cname, class := range classes {
		for _, o := range outcomes {
			t.Run(cname+"/"+o.name, func(t *testing.T) {
				g := &fakeGate{classes: []sandboxpolicy.PodClassification{class}, confs: conf(sandboxpolicy.PodSectionConfirmed, false), bind: o.bind, bindErr: o.bindErr}
				var alerts []Alert
				var reported []error
				p := configured(t, g, &alerts)
				p.opts.OnError = func(err error) { reported = append(reported, err) }
				err := p.StartContainer(t.Context(), testPod("sb7"), testContainer("app"))
				if err != nil {
					t.Fatalf("an Audit container was refused: %v", err)
				}
				if g.count("BindExec") != 1 {
					t.Fatalf("calls %v", g.calls)
				}
				st, listed := statusOf(p, "pod-uid")
				if o.reason == "" {
					if listed || len(reported) != 0 {
						t.Fatalf("confirmed bind: status %+v, reported %v", st, reported)
					}
					return
				}
				if !listed || st.State != StateNotStartGated || !strings.Contains(st.Reason, o.reason) || len(reported) != 1 {
					t.Fatalf("status %+v (listed %v), reported %v", st, listed, reported)
				}
			})
		}
	}
}

// TestS8aNoExecNoBind: a pod without exec rules never binds, and
// CreateContainer never binds.
func TestS8aNoExecNoBind(t *testing.T) {
	for _, class := range []sandboxpolicy.PodClassification{sel(true), sel(false), noSections(sel(false)), unselected} {
		g := &fakeGate{classes: []sandboxpolicy.PodClassification{class}, marks: [][]sandboxpolicy.PodSectionResult{ok()}, confs: conf(sandboxpolicy.PodSectionConfirmed, class.Strict), fenceActive: true}
		var alerts []Alert
		p := configured(t, g, &alerts)
		_ = p.StartContainer(t.Context(), testPod("sb7"), testContainer("app"))
		if g.count("BindExec") != 0 {
			t.Fatalf("class %+v: %v", class, g.calls)
		}
	}
	g := &fakeGate{classes: []sandboxpolicy.PodClassification{withExec(sel(false))}, marks: [][]sandboxpolicy.PodSectionResult{ok()}, confs: conf(sandboxpolicy.PodSectionConfirmed, false)}
	var alerts []Alert
	p := configured(t, g, &alerts)
	if _, _, err := p.CreateContainer(t.Context(), testPod("sb7"), testContainer("app")); err != nil || g.count("BindExec") != 0 {
		t.Fatalf("create: %v, %v", err, g.calls)
	}
}

// TestS8aRemoveContainer: the handler forgets the container's prestart
// binding and never fails.
func TestS8aRemoveContainer(t *testing.T) {
	g := &fakeGate{}
	p := newPlugin(g, Options{})
	if err := p.RemoveContainer(t.Context(), testPod("sb7"), testContainer("app")); err != nil {
		t.Fatal(err)
	}
	if g.count("RemoveContainer c-app") != 1 {
		t.Fatalf("calls %v", g.calls)
	}
}

// TestS8aNotSelectedAdmits (rev-c MEDIUM-1): a container that no exec policy
// selects (an excluded init container or sidecar) is admitted with nothing
// bound and nothing reported, Strict and Audit; an ambiguous selection
// (BindExec's error) still refuses Strict.
func TestS8aNotSelectedAdmits(t *testing.T) {
	for _, strict := range []bool{true, false} {
		for _, name := range []string{"init", "sidecar"} {
			g := &fakeGate{classes: []sandboxpolicy.PodClassification{withExec(sel(strict))}, confs: conf(sandboxpolicy.PodSectionConfirmed, strict), fenceActive: true, bind: ExecBindResult{NotSelected: true}}
			var alerts []Alert
			var reported []error
			p := configured(t, g, &alerts)
			p.opts.OnError = func(err error) { reported = append(reported, err) }
			if err := p.StartContainer(t.Context(), testPod("sb7"), testContainer(name)); err != nil {
				t.Fatalf("strict %v %s: %v", strict, name, err)
			}
			if st, listed := statusOf(p, "pod-uid"); listed || len(reported) != 0 || g.count("BindExec") != 1 {
				t.Fatalf("strict %v %s: status %+v, reported %v, calls %v", strict, name, st, reported, g.calls)
			}
		}
	}
	g := &fakeGate{classes: []sandboxpolicy.PodClassification{withExec(sel(true))}, confs: conf(sandboxpolicy.PodSectionConfirmed, true), fenceActive: true, bindErr: errors.New("the container's policies do not compile")}
	var alerts []Alert
	p := configured(t, g, &alerts)
	if err := p.StartContainer(t.Context(), testPod("sb7"), testContainer("sidecar")); err == nil {
		t.Fatal("an ambiguous selection admitted a Strict container")
	}
}

// TestS8bStrictExecOnlyUnderFence (owner decision 2026-12-27, reversing
// the S8b ruling): a Strict pod whose only Strict section is exec is
// admitted by every handler while the exec restart fence is active, and
// its container starts only on a confirmed exec bind. Without the fence it
// is refused (D2); with a gate-Strict policy that is not Strict for exec
// (StrictNotExec) it stays refused (D1), with no bind tried.
func TestS8bStrictExecOnlyUnderFence(t *testing.T) {
	execOnly := noSections(withExec(sel(true)))
	handlers := func(p *Plugin) []error {
		errs := []error{p.RunPodSandbox(t.Context(), testPod("sb7"))}
		_, _, err := p.CreateContainer(t.Context(), testPod("sb7"), testContainer("app"))
		return append(errs, err, p.StartContainer(t.Context(), testPod("sb7"), testContainer("app")))
	}
	var alerts []Alert

	g := &fakeGate{classes: []sandboxpolicy.PodClassification{execOnly}, fenceActive: true, bind: ExecBindResult{Confirmed: true}}
	p := configured(t, g, &alerts)
	for i, err := range handlers(p) {
		if err != nil {
			t.Fatalf("fence active: handler %d: %v", i, err)
		}
	}
	if g.count("BindExec") != 1 {
		t.Fatalf("fence active: calls %v, want one BindExec at StartContainer", g.calls)
	}
	if st, listed := statusOf(p, "pod-uid"); listed {
		t.Fatalf("fence active: a confirmed bind left the pod listed: %+v", st)
	}

	// Two Strict exec containers (#1457 review): the pod stays listed until
	// both binds confirm, not only the first one's.
	g = &fakeGate{classes: []sandboxpolicy.PodClassification{execOnly}, fenceActive: true, bind: ExecBindResult{Confirmed: true}}
	p = configured(t, g, &alerts)
	if err := p.RunPodSandbox(t.Context(), testPod("sb7")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "b"} {
		if _, _, err := p.CreateContainer(t.Context(), testPod("sb7"), testContainer(name)); err != nil {
			t.Fatalf("two containers: create %s: %v", name, err)
		}
	}
	if err := p.StartContainer(t.Context(), testPod("sb7"), testContainer("a")); err != nil {
		t.Fatal(err)
	}
	if st, listed := statusOf(p, "pod-uid"); !listed || st.State != StateNotStartGated {
		t.Fatalf("two containers: after a's bind, status %+v listed %v, want NotStartGated while b is pending", st, listed)
	}
	if err := p.StartContainer(t.Context(), testPod("sb7"), testContainer("b")); err != nil {
		t.Fatal(err)
	}
	if st, listed := statusOf(p, "pod-uid"); listed {
		t.Fatalf("two containers: after both binds the pod is still listed: %+v", st)
	}
	// A pending container that is removed before its start clears too.
	g = &fakeGate{classes: []sandboxpolicy.PodClassification{execOnly}, fenceActive: true, bind: ExecBindResult{Confirmed: true}}
	p = configured(t, g, &alerts)
	for _, name := range []string{"a", "b"} {
		if _, _, err := p.CreateContainer(t.Context(), testPod("sb7"), testContainer(name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.RemoveContainer(t.Context(), testPod("sb7"), testContainer("b")); err != nil {
		t.Fatal(err)
	}
	if err := p.StartContainer(t.Context(), testPod("sb7"), testContainer("a")); err != nil {
		t.Fatal(err)
	}
	if st, listed := statusOf(p, "pod-uid"); listed {
		t.Fatalf("two containers, b removed: the pod is still listed: %+v", st)
	}

	g = &fakeGate{classes: []sandboxpolicy.PodClassification{execOnly}, fenceActive: true, bindErr: errors.New("capacity")}
	p = configured(t, g, &alerts)
	if err := p.StartContainer(t.Context(), testPod("sb7"), testContainer("app")); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("fence active, bind failed: StartContainer %v, want a refusal", err)
	}
	if st, _ := statusOf(p, "pod-uid"); st.State != StateFaulted {
		t.Fatalf("fence active, bind failed: status %+v, want Faulted", st)
	}

	for _, tc := range []struct {
		name  string
		class sandboxpolicy.PodClassification
		fence bool
		want  string
	}{
		{name: "no fence", class: execOnly, want: "(D2)"},
		{name: "strict beyond exec", class: func() sandboxpolicy.PodClassification { c := execOnly; c.StrictNotExec = true; return c }(), fence: true, want: "(D1)"},
	} {
		g := &fakeGate{classes: []sandboxpolicy.PodClassification{tc.class}, fenceActive: tc.fence, bind: ExecBindResult{Confirmed: true}}
		p := configured(t, g, &alerts)
		for i, err := range handlers(p) {
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%s: handler %d: %v, want %s", tc.name, i, err, tc.want)
			}
		}
		if g.count("BindExec") != 0 {
			t.Fatalf("%s: calls %v", tc.name, g.calls)
		}
	}
}

// TestS8aAuditExecFailureIsNotStartGated (CodeRabbit #1236 4816844634): a
// failed Audit exec bind is NotStartGated even when a section is pending;
// the section's state stays in the reason.
func TestS8aAuditExecFailureIsNotStartGated(t *testing.T) {
	g := &fakeGate{classes: []sandboxpolicy.PodClassification{withExec(sel(false))}, confs: conf(sandboxpolicy.PodSectionPending, false), bindErr: errors.New("capacity")}
	var alerts []Alert
	p := configured(t, g, &alerts)
	if err := p.StartContainer(t.Context(), testPod("sb7"), testContainer("app")); err != nil {
		t.Fatal(err)
	}
	st, listed := statusOf(p, "pod-uid")
	if !listed || st.State != StateNotStartGated || !strings.Contains(st.Reason, "sections: "+string(StateAuditDegraded)) {
		t.Fatalf("status %+v", st)
	}
	// A confirmed bind keeps the sections' state.
	g = &fakeGate{classes: []sandboxpolicy.PodClassification{withExec(sel(false))}, confs: conf(sandboxpolicy.PodSectionPending, false), bind: ExecBindResult{Confirmed: true}}
	p = configured(t, g, &alerts)
	if err := p.StartContainer(t.Context(), testPod("sb7"), testContainer("app")); err != nil {
		t.Fatal(err)
	}
	if st, listed := statusOf(p, "pod-uid"); !listed || st.State != StateAuditDegraded {
		t.Fatalf("status %+v", st)
	}
}

// TestS8aStaleBindReadmits (CodeRabbit #1236 4817100376): a bind refused as
// stale is admitted again on a fresh classification: an Audit pod that
// became Strict with exec is then refused (no active fence) instead of being
// admitted on its old Audit class. A second stale bind is decided by one
// final classification, without a bind: Audit (or anything not Strict) is
// admitted unbound (NotStartGated, recorded, reported); Strict and Unknown
// are refused (rev-c M3: a change that made the pod Strict refuses it).
func TestS8aStaleBindReadmits(t *testing.T) {
	stale := fmt.Errorf("the policy configuration changed: %w", sandboxpolicy.ErrStaleSequence)
	g := &fakeGate{classes: []sandboxpolicy.PodClassification{withExec(sel(false)), withExec(sel(true))}, confs: conf(sandboxpolicy.PodSectionConfirmed, false), bindErrs: []error{stale}, bind: ExecBindResult{Confirmed: true}}
	var alerts []Alert
	p := configured(t, g, &alerts)
	err := p.StartContainer(t.Context(), testPod("sb7"), testContainer("app"))
	if err == nil || !strings.Contains(err.Error(), "requires the exec restart fence") || g.count("BindExec") != 1 {
		t.Fatalf("err = %v, calls %v", err, g.calls)
	}
	// Still Audit on the retry: bound and admitted.
	g = &fakeGate{classes: []sandboxpolicy.PodClassification{withExec(sel(false))}, confs: conf(sandboxpolicy.PodSectionConfirmed, false), bindErrs: []error{stale}, bind: ExecBindResult{Confirmed: true}}
	p = configured(t, g, &alerts)
	// The stale bind's registry entry is released (CodeRabbit #1236
	// 4817874305); the new bind registers it again.
	if err := p.StartContainer(t.Context(), testPod("sb7"), testContainer("app")); err != nil || g.count("BindExec") != 2 || g.count("RemoveContainer") != 1 {
		t.Fatalf("err = %v, calls %v", err, g.calls)
	}
	// Stale twice: one final classification, judged by every ordinary step
	// (its sections' read-back included: CodeRabbit #1236 4817874308), no
	// third bind, decides. final is the final read-back (nil: as the
	// classification's sections, Confirmed).
	auditConfirmed := conf(sandboxpolicy.PodSectionConfirmed, false)
	strictConfirmed := conf(sandboxpolicy.PodSectionConfirmed, true)
	cases := []struct {
		name    string
		classes []sandboxpolicy.PodClassification
		fence   bool
		final   []sandboxpolicy.PodSectionConfirmation
		admit   bool
		reason  string
	}{
		{"audit stays audit", []sandboxpolicy.PodClassification{withExec(sel(false))}, false, nil, true, ""},
		{"audit becomes strict", []sandboxpolicy.PodClassification{withExec(sel(false)), withExec(sel(false)), withExec(sel(true))}, false, nil, false, ""},
		{"audit becomes unknown", []sandboxpolicy.PodClassification{withExec(sel(false)), withExec(sel(false)), unknownCls}, false, nil, false, ""},
		{"strict stays strict", []sandboxpolicy.PodClassification{withExec(sel(true))}, true, nil, false, ""},
		{"strict becomes audit", []sandboxpolicy.PodClassification{withExec(sel(true)), withExec(sel(true)), withExec(sel(false))}, true, auditConfirmed, true, ""},
		// The read-back still shows the Strict mark: the D9(a) residual.
		{"strict becomes audit, strict read-back", []sandboxpolicy.PodClassification{withExec(sel(true)), withExec(sel(true)), withExec(sel(false))}, true, strictConfirmed, false, ""},
		{"audit, final section unavailable", []sandboxpolicy.PodClassification{withExec(sel(false))}, false, conf(sandboxpolicy.PodSectionUnavailable, false), false, ""},
		{"audit, final section pending", []sandboxpolicy.PodClassification{withExec(sel(false))}, false, conf(sandboxpolicy.PodSectionPending, false), true, "sections: AuditDegraded (pending: " + priv + ")"},
	}
	// Each case that starts Audit also runs on the "no section" path (a
	// Selected pod with no section a pod mark can hold, exec only; rev-d
	// LOW-2). A Strict pod with no section is refused before any bind (D1).
	for _, tc := range cases {
		for _, sections := range []bool{true, false} {
			name, classes := tc.name, tc.classes
			if !sections {
				// A final read-back needs a section.
				if tc.classes[0].Strict || tc.final != nil {
					continue
				}
				name, classes = tc.name+", no sections", nil
				for _, c := range tc.classes {
					classes = append(classes, noSections(c))
				}
			}
			strict := classes[0].Strict
			confs := conf(sandboxpolicy.PodSectionConfirmed, strict)
			final := confs
			if tc.final != nil {
				final = tc.final
			}
			g = &fakeGate{classes: classes, confs: final, confsSeq: [][]sandboxpolicy.PodSectionConfirmation{confs, confs}, fenceActive: tc.fence, bindErrs: []error{stale, stale}, bind: ExecBindResult{Confirmed: true}}
			p = configured(t, g, &alerts)
			var reported []error
			p.opts.OnError = func(err error) { reported = append(reported, err) }
			err := p.StartContainer(t.Context(), testPod("sb7"), testContainer("app"))
			if n := g.count("BindExec"); n != 2 {
				t.Fatalf("%s: %d binds, want 2 (the final classification does not bind)", name, n)
			}
			if n := g.count("RemoveContainer"); n != 2 {
				t.Fatalf("%s: %d registry releases, want 2 (one per stale bind)", name, n)
			}
			st, _ := statusOf(p, "pod-uid")
			if tc.admit {
				if err != nil || st.State != StateNotStartGated || !strings.Contains(st.Reason, "container app: exec not bound before start (the policy configuration or the pod's labels changed twice") || !strings.Contains(st.Reason, tc.reason) || len(reported) != 1 {
					t.Fatalf("%s: err %v, status %+v, reported %v", name, err, st, reported)
				}
				continue
			}
			if err == nil {
				t.Fatalf("%s: admitted (status %+v)", name, st)
			}
		}
	}
}

// TestS8aExecFailurePerContainer (CodeRabbit #1236 4817100399): one
// container's failed Audit exec bind keeps the pod listed NotStartGated
// while another container is created and started confirmed or NotSelected;
// it clears on that container's own success or removal, and with the pod.
func TestS8aExecFailurePerContainer(t *testing.T) {
	g := &fakeGate{classes: []sandboxpolicy.PodClassification{withExec(sel(false))}, marks: [][]sandboxpolicy.PodSectionResult{ok()}, confs: conf(sandboxpolicy.PodSectionConfirmed, false), bindErr: errors.New("capacity")}
	var alerts []Alert
	p := configured(t, g, &alerts)
	if err := p.StartContainer(t.Context(), testPod("sb7"), testContainer("app")); err != nil {
		t.Fatal(err)
	}
	g.bindErr, g.bind = nil, ExecBindResult{NotSelected: true}
	if _, _, err := p.CreateContainer(t.Context(), testPod("sb7"), testContainer("sidecar")); err != nil {
		t.Fatal(err)
	}
	if err := p.StartContainer(t.Context(), testPod("sb7"), testContainer("sidecar")); err != nil {
		t.Fatal(err)
	}
	st, listed := statusOf(p, "pod-uid")
	if !listed || st.State != StateNotStartGated || !strings.Contains(st.Reason, "container app: exec not bound before start") || strings.Contains(st.Reason, "sidecar") {
		t.Fatalf("status %+v (listed %v)", st, listed)
	}
	// The app's own removal clears it; the next decision drops the entry.
	if err := p.RemoveContainer(t.Context(), testPod("sb7"), testContainer("app")); err != nil {
		t.Fatal(err)
	}
	if err := p.StartContainer(t.Context(), testPod("sb7"), testContainer("sidecar")); err != nil {
		t.Fatal(err)
	}
	if st, listed := statusOf(p, "pod-uid"); listed {
		t.Fatalf("status %+v still listed", st)
	}
	// A failure goes with the pod's last sandbox.
	g.bind, g.bindErr = ExecBindResult{}, errors.New("capacity")
	if err := p.StartContainer(t.Context(), testPod("sb7"), testContainer("app")); err != nil {
		t.Fatal(err)
	}
	if err := p.removePodSandbox(t.Context(), testPod("sb7")); err != nil {
		t.Fatal(err)
	}
	if st, listed := statusOf(p, "pod-uid"); listed {
		t.Fatalf("status %+v after the pod's removal", st)
	}
}

// TestS8aStaleBindAfterFailedUnmark (rev-d LOW-R3-2): on the no-section path
// whose older Audit mark cannot be removed (admitted by unmarkFailed), a
// double stale bind is decided by the final classification without a third
// bind (execUnbound), as on the other paths.
func TestS8aStaleBindAfterFailedUnmark(t *testing.T) {
	stale := fmt.Errorf("the policy configuration changed: %w", sandboxpolicy.ErrStaleSequence)
	busy := errors.New("instance not ready")
	g := &fakeGate{classes: []sandboxpolicy.PodClassification{noSections(withExec(sel(false)))}, unmarkErrs: []error{busy, busy, busy, busy}, bindErrs: []error{stale, stale}, bind: ExecBindResult{Confirmed: true}}
	var alerts []Alert
	p := configured(t, g, &alerts)
	err := p.StartContainer(t.Context(), testPod("sb7"), testContainer("app"))
	if n := g.count("BindExec"); n != 2 {
		t.Fatalf("%d binds, want 2 (the final classification does not bind); calls %v", n, g.calls)
	}
	st, _ := statusOf(p, "pod-uid")
	if err != nil || st.State != StateNotStartGated || !strings.Contains(st.Reason, "container app: exec not bound before start (the policy configuration or the pod's labels changed twice") {
		t.Fatalf("err %v, status %+v", err, st)
	}
	if n := g.count("Unmark"); n != 3 {
		t.Fatalf("%d unmarks, want 3 (one per classification)", n)
	}
}

// TestS8bAuditUnboundCensus (LOW-P1): every Audit container admitted
// without its exec bind (a failed bind, or a bind stale twice) gets its own
// exec fence census row (PrepareUnbound) before it is admitted, so the
// pod's Strict fence fallback never denies its exec; a bound, NotSelected
// or Strict container does not. A census row that cannot be written still
// admits the Audit container (Audit never blocks), reported and named in
// the status.
func TestS8bAuditUnboundCensus(t *testing.T) {
	stale := fmt.Errorf("the policy configuration changed: %w", sandboxpolicy.ErrStaleSequence)
	cases := []struct {
		name     string
		classes  []sandboxpolicy.PodClassification
		fence    bool
		bindErrs []error
		bindErr  error
		bind     ExecBindResult
		admit    bool
		census   int
	}{
		{name: "audit, bind failed", classes: []sandboxpolicy.PodClassification{withExec(sel(false))}, bindErr: errors.New("capacity"), admit: true, census: 1},
		{name: "audit, bind unconfirmed", classes: []sandboxpolicy.PodClassification{withExec(sel(false))}, admit: true, census: 1},
		{name: "audit, stale twice", classes: []sandboxpolicy.PodClassification{withExec(sel(false))}, bindErrs: []error{stale, stale}, bind: ExecBindResult{Confirmed: true}, admit: true, census: 1},
		{name: "audit, no sections, stale twice", classes: []sandboxpolicy.PodClassification{noSections(withExec(sel(false)))}, bindErrs: []error{stale, stale}, bind: ExecBindResult{Confirmed: true}, admit: true, census: 1},
		{name: "audit, bound", classes: []sandboxpolicy.PodClassification{withExec(sel(false))}, bind: ExecBindResult{Confirmed: true}, admit: true},
		{name: "audit, stale once then bound", classes: []sandboxpolicy.PodClassification{withExec(sel(false))}, bindErrs: []error{stale}, bind: ExecBindResult{Confirmed: true}, admit: true},
		{name: "audit, not selected", classes: []sandboxpolicy.PodClassification{withExec(sel(false))}, bind: ExecBindResult{NotSelected: true}, admit: true},
		{name: "strict, bind failed", classes: []sandboxpolicy.PodClassification{withExec(sel(true))}, fence: true, bindErr: errors.New("capacity")},
		{name: "strict, stale twice", classes: []sandboxpolicy.PodClassification{withExec(sel(true))}, fence: true, bindErrs: []error{stale, stale}, bind: ExecBindResult{Confirmed: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := &fakeGate{classes: tc.classes, confs: conf(sandboxpolicy.PodSectionConfirmed, tc.classes[0].Strict), fenceActive: tc.fence, bindErrs: tc.bindErrs, bindErr: tc.bindErr, bind: tc.bind}
			var alerts []Alert
			p := configured(t, g, &alerts)
			err := p.StartContainer(t.Context(), testPod("sb7"), testContainer("app"))
			if (err == nil) != tc.admit {
				t.Fatalf("admitted %v, want %v: %v", err == nil, tc.admit, err)
			}
			if len(g.unbound) != tc.census || tc.census > 0 && g.unbound[0] != "sb7 app" {
				t.Fatalf("census rows %v, want %d", g.unbound, tc.census)
			}
		})
	}
	// The row cannot be written: still admitted, reported, and the status
	// says why its exec may be denied until it is bound.
	for name, bindErrs := range map[string][]error{"bind failed": {errors.New("capacity")}, "stale twice": {stale, stale}} {
		t.Run("census refused, "+name, func(t *testing.T) {
			g := &fakeGate{classes: []sandboxpolicy.PodClassification{withExec(sel(false))}, confs: conf(sandboxpolicy.PodSectionConfirmed, false), bindErrs: bindErrs, bindErr: bindErrs[len(bindErrs)-1], unboundErr: errors.New("fence refused")}
			var alerts []Alert
			p := configured(t, g, &alerts)
			var reported []error
			p.opts.OnError = func(err error) { reported = append(reported, err) }
			if err := p.StartContainer(t.Context(), testPod("sb7"), testContainer("app")); err != nil {
				t.Fatalf("an Audit container was refused: %v", err)
			}
			st, _ := statusOf(p, "pod-uid")
			note := "census row was not written, so the pod's fence fallback may deny its exec until it is bound after start: fence refused"
			if len(g.unbound) != 1 || st.State != StateNotStartGated || !strings.Contains(st.Reason, note) || len(reported) != 1 || !strings.Contains(reported[0].Error(), note) {
				t.Fatalf("census %v, status %+v, reported %v", g.unbound, st, reported)
			}
		})
	}
}

// TestS8aStartRefusedWhenMovedToStrict: the exec route was bound and
// confirmed Audit, then the configuration moved the pod to Strict before the
// reply (DESIGN 5, Q8): the start is refused (kubelet retries, the new
// container starts Strict) and nothing else is published. A move toward
// Audit, no move, or a Strict bind starts as before. Before, every confirmed
// bind started.
func TestS8aStartRefusedWhenMovedToStrict(t *testing.T) {
	digest := func(b byte) [32]byte { return [32]byte{b} }
	at := func(c sandboxpolicy.PodClassification, d byte) sandboxpolicy.PodClassification {
		c.ConfigDigest = digest(d)
		return c
	}
	// execAt: a pod with exec rules whose container's exec class is execStrict and
	// whose pod-wide gate class is gate (another section, a network
	// policy, may make it gate-Strict).
	execAt := func(gate, execStrict bool, d byte) sandboxpolicy.PodClassification {
		c := at(withExec(sel(gate)), d)
		c.ContainerExecStrict, c.StartRetried = execStrict, true
		return c
	}
	// notRetried: kubelet does not retry the container's start (an
	// ephemeral container, a restartPolicy Never pod).
	notRetried := func(c sandboxpolicy.PodClassification) sandboxpolicy.PodClassification {
		c.StartRetried = false
		return c
	}
	// relabeled: a pod or namespace label change (the policy config is
	// unchanged): only LabelsDigest moves.
	relabeled := func(c sandboxpolicy.PodClassification) sandboxpolicy.PodClassification {
		c.LabelsDigest = [32]byte{0xaa}
		return c
	}
	for _, tc := range []struct {
		name      string
		from, to  sandboxpolicy.PodClassification
		execAudit bool
		refused   bool
		reason    string
		alert     string
		// reported: the not-retried admission is reported (OnError).
		reported bool
	}{
		{name: "audit to strict", from: execAt(false, false, 1), to: execAt(true, true, 2), execAudit: true, refused: true},
		{name: "no move", from: execAt(false, false, 1), to: execAt(false, false, 1), execAudit: true},
		// Review round 10: a label change flips the container's exec class
		// to Strict with the same config digest: refused where kubelet
		// retries, admitted and reported where it does not.
		{name: "relabeled to strict", from: execAt(false, false, 1), to: relabeled(execAt(true, true, 1)), execAudit: true, refused: true},
		{name: "relabeled to strict, start not retried", from: notRetried(execAt(false, false, 1)), to: notRetried(relabeled(execAt(true, true, 1))), execAudit: true, reported: true},
		{name: "relabeled, no flip", from: execAt(false, false, 1), to: relabeled(execAt(false, false, 1)), execAudit: true},
		{name: "strict bind", from: execAt(true, true, 1), to: execAt(true, true, 2)},
		{name: "toward audit", from: execAt(true, true, 1), to: execAt(false, false, 2)},
		// Review round 2: a gate-Strict pod (an enforce network policy)
		// with an Audit exec plan; another edit moves the digest only.
		{name: "gate strict, exec audit, digest moved", from: execAt(true, false, 1), to: execAt(true, false, 2), execAudit: true},
		{name: "gate strict, exec moved to strict", from: execAt(true, false, 1), to: execAt(true, true, 2), execAudit: true, refused: true},
		// Review round 3: the container's exec class was already Strict at
		// admission (a sibling's enforce exec policy does not make it so:
		// TestClassifyExecStrict): no move, the start goes on.
		{name: "exec strict before and after", from: execAt(true, true, 1), to: execAt(true, true, 2), execAudit: true},
		// Review round 6: kubelet would not retry the start: admitted on
		// the Audit route (reported), left to the live switch.
		{name: "moved to strict, start not retried", from: notRetried(execAt(false, false, 1)), to: notRetried(execAt(true, true, 2)), execAudit: true, reported: true},
		// Review round 4: Unknown after the Audit bind is admitted (an
		// Audit binding never blocks, OD-4(b)) and alerted.
		{name: "unknown after the bind", from: execAt(false, false, 1), to: brokenCls, execAudit: true, alert: AlertBrokenPolicy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &fakeGate{classes: []sandboxpolicy.PodClassification{tc.from, tc.to}, marks: [][]sandboxpolicy.PodSectionResult{ok()}, confs: conf(sandboxpolicy.PodSectionConfirmed, tc.from.Strict), fenceActive: true, bind: ExecBindResult{Confirmed: true, ExecAudit: tc.execAudit}}
			var alerts []Alert
			p := configured(t, g, &alerts)
			var reports []error
			p.opts.OnError = func(err error) { reports = append(reports, err) }
			err := p.StartContainer(t.Context(), testPod("sb7"), testContainer("app"))
			noFatal(t, err)
			if reported := slices.ContainsFunc(reports, func(e error) bool { return strings.Contains(e.Error(), "kubelet does not retry") }); reported != tc.reported {
				t.Fatalf("reports %v, want the not-retried report %v", reports, tc.reported)
			}
			reason := tc.reason
			if reason == "" {
				reason = "moved to Strict"
			}
			if refused := err != nil && strings.Contains(err.Error(), reason); refused != tc.refused || !tc.refused && err != nil {
				t.Fatalf("err = %v, want refused %v", err, tc.refused)
			}
			if tc.alert != "" && !slices.ContainsFunc(alerts, func(a Alert) bool { return a.Kind == tc.alert }) {
				t.Fatalf("alerts %+v, want %s", alerts, tc.alert)
			}
			// Review round 19: the admission on doubt is reported, not only
			// alerted (the agent's diagnostic log names it).
			if tc.alert != "" && !slices.ContainsFunc(reports, func(e error) bool { return strings.Contains(e.Error(), "admitted on its Audit exec route") }) {
				t.Fatalf("reports %v, want the Audit admission on doubt reported", reports)
			}
			// Review round 5: a refused start removes the binding its bind
			// registered; an admitted one keeps it.
			if removed := g.count("RemoveContainer"); tc.refused != (removed == 1) || removed > 1 {
				t.Fatalf("RemoveContainer called %d times, refused %v: %v", removed, tc.refused, g.calls)
			}
			if n := g.count("BindExec"); n != 1 {
				t.Fatalf("BindExec called %d times: %v", n, g.calls)
			}
		})
	}
}

// TestExecPendingPerInstance (#1457 review): a pending exec bind is tracked
// per container instance (ID). Removing the last pending container clears
// the pod's pending-only status (a recorded failure keeps it listed), and
// the removal of an earlier instance of a restarted container's name clears
// neither its replacement's pending bind nor its exec bind failure.
func TestExecPendingPerInstance(t *testing.T) {
	execOnly := noSections(withExec(sel(true)))
	instance := func(name, id string) *api.Container { c := testContainer(name); c.Id = id; return c }
	var alerts []Alert
	setup := func(t *testing.T, class sandboxpolicy.PodClassification, bindErrs ...error) *Plugin {
		t.Helper()
		g := &fakeGate{classes: []sandboxpolicy.PodClassification{class}, fenceActive: true, bind: ExecBindResult{Confirmed: true}, bindErrs: bindErrs}
		p := configured(t, g, &alerts)
		if err := p.RunPodSandbox(t.Context(), testPod("sb7")); err != nil {
			t.Fatal(err)
		}
		return p
	}
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	create := func(t *testing.T, p *Plugin, c *api.Container) {
		t.Helper()
		_, _, err := p.CreateContainer(t.Context(), testPod("sb7"), c)
		must(t, err)
	}
	listed := func(p *Plugin) bool { _, ok := statusOf(p, "pod-uid"); return ok }

	t.Run("start a, then remove b", func(t *testing.T) {
		// Start A, then remove B before it starts: unlisted.
		p := setup(t, execOnly)
		create(t, p, testContainer("a"))
		create(t, p, testContainer("b"))
		must(t, p.StartContainer(t.Context(), testPod("sb7"), testContainer("a")))
		if !listed(p) {
			t.Fatal("start a: unlisted while b is pending")
		}
		must(t, p.RemoveContainer(t.Context(), testPod("sb7"), testContainer("b")))
		if st, ok := statusOf(p, "pod-uid"); ok {
			t.Fatalf("b removed: the pod is still listed: %+v", st)
		}

	})
	t.Run("failure recorded", func(t *testing.T) {
		// The same with a recorded exec bind failure: still listed.
		p := setup(t, execOnly)
		create(t, p, testContainer("a"))
		create(t, p, testContainer("b"))
		must(t, p.StartContainer(t.Context(), testPod("sb7"), testContainer("a")))
		p.setExecFailure("pod-uid", testContainer("c"), "capacity")
		must(t, p.RemoveContainer(t.Context(), testPod("sb7"), testContainer("b")))
		if !listed(p) {
			t.Fatal("b removed with a failure recorded: unlisted")
		}

	})
	t.Run("restarted b pending", func(t *testing.T) {
		// A restarted b: the old instance's removal keeps the new one pending.
		p := setup(t, execOnly)
		create(t, p, instance("b", "c-b-1"))
		must(t, p.StartContainer(t.Context(), testPod("sb7"), instance("b", "c-b-1")))
		create(t, p, instance("b", "c-b-2"))
		create(t, p, testContainer("a"))
		must(t, p.RemoveContainer(t.Context(), testPod("sb7"), instance("b", "c-b-1")))
		must(t, p.StartContainer(t.Context(), testPod("sb7"), testContainer("a")))
		if !listed(p) {
			t.Fatal("old b removed, a started: unlisted while the new b is pending")
		}
		must(t, p.StartContainer(t.Context(), testPod("sb7"), instance("b", "c-b-2")))
		if st, ok := statusOf(p, "pod-uid"); ok {
			t.Fatalf("new b bound: the pod is still listed: %+v", st)
		}

	})
	t.Run("restarted b failure", func(t *testing.T) {
		// An Audit b whose two instances' binds failed: the old instance's
		// removal keeps the new one's failure, so a's bind does not unlist it.
		capacity := errors.New("capacity")
		p := setup(t, noSections(withExec(sel(false))), capacity, capacity, nil)
		must(t, p.StartContainer(t.Context(), testPod("sb7"), instance("b", "c-b-1")))
		must(t, p.StartContainer(t.Context(), testPod("sb7"), instance("b", "c-b-2")))
		must(t, p.RemoveContainer(t.Context(), testPod("sb7"), instance("b", "c-b-1")))
		must(t, p.StartContainer(t.Context(), testPod("sb7"), testContainer("a")))
		if st, ok := statusOf(p, "pod-uid"); !ok || !strings.Contains(st.Reason, "container b: ") {
			t.Fatalf("old b removed: status %+v listed %v, want the new b's failure", st, ok)
		}
	})
}

// TestExecFailureNoteLeavesWithTheFailure (#1457 review): the shown reason
// names only the exec bind failures recorded now. A's Audit bind failed; its
// policy moved to Strict exec under the fence; the replacement A binds while
// sibling B is pending: the pod stays listed NotStartGated with its own
// reason and no longer names A's old failure, and goes once B is removed.
func TestExecFailureNoteLeavesWithTheFailure(t *testing.T) {
	g := &fakeGate{classes: []sandboxpolicy.PodClassification{noSections(withExec(sel(false)))}, fenceActive: true, bind: ExecBindResult{Confirmed: true}, bindErrs: []error{errors.New("capacity")}}
	var alerts []Alert
	p := configured(t, g, &alerts)
	pod := testPod("sb7")
	old, replacement := testContainer("a"), testContainer("a")
	replacement.Id = "c-a-2"
	if err := p.RunPodSandbox(t.Context(), pod); err != nil {
		t.Fatal(err)
	}
	if err := p.StartContainer(t.Context(), pod, old); err != nil {
		t.Fatal(err)
	}
	if st, _ := statusOf(p, "pod-uid"); !strings.Contains(st.Reason, "container a: ") {
		t.Fatalf("Audit a failed: status %+v, want its failure named", st)
	}
	g.mu.Lock()
	g.classes, g.classified = []sandboxpolicy.PodClassification{noSections(withExec(sel(true)))}, 0
	g.mu.Unlock()
	for _, c := range []*api.Container{replacement, testContainer("b")} {
		if _, _, err := p.CreateContainer(t.Context(), pod, c); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.StartContainer(t.Context(), pod, replacement); err != nil {
		t.Fatal(err)
	}
	if st, ok := statusOf(p, "pod-uid"); !ok || st.State != StateNotStartGated || st.Reason != reasonNoMarkSection {
		t.Fatalf("replacement a bound, b pending: status %+v listed %v, want NotStartGated %q", st, ok, reasonNoMarkSection)
	}
	if err := p.RemoveContainer(t.Context(), pod, testContainer("b")); err != nil {
		t.Fatal(err)
	}
	if st, ok := statusOf(p, "pod-uid"); ok {
		t.Fatalf("b removed: the pod is still listed: %+v", st)
	}
}

// TestExecPendingClearedByStartWithoutExec (CodeRabbit #1457): a Strict
// exec-only container is pending from its CreateContainer; the policy then
// swaps exec for a section a pod mark holds, and the container starts on
// the marked path, which binds no exec. Its start ends its pending bind: the
// pod is unlisted once no sibling is pending.
func TestExecPendingClearedByStartWithoutExec(t *testing.T) {
	for _, n := range []int{1, 2} {
		t.Run(fmt.Sprintf("%d containers", n), func(t *testing.T) {
			g := &fakeGate{classes: []sandboxpolicy.PodClassification{noSections(withExec(sel(true)))}, fenceActive: true, bind: ExecBindResult{Confirmed: true}, confs: conf(sandboxpolicy.PodSectionConfirmed, true)}
			var alerts []Alert
			p := configured(t, g, &alerts)
			pod := testPod("sb7")
			if err := p.RunPodSandbox(t.Context(), pod); err != nil {
				t.Fatal(err)
			}
			names := []string{"a", "b"}[:n]
			for _, name := range names {
				if _, _, err := p.CreateContainer(t.Context(), pod, testContainer(name)); err != nil {
					t.Fatal(err)
				}
			}
			g.mu.Lock()
			g.classes, g.classified = []sandboxpolicy.PodClassification{sel(true)}, 0
			g.mu.Unlock()
			for i, name := range names {
				if err := p.StartContainer(t.Context(), pod, testContainer(name)); err != nil {
					t.Fatal(err)
				}
				st, listed := statusOf(p, "pod-uid")
				if last := i == n-1; listed == last {
					t.Fatalf("%s started (last %v): status %+v listed %v", name, last, st, listed)
				}
			}
			if g.count("BindExec") != 0 {
				t.Fatalf("calls %v, want no exec bind", g.calls)
			}
		})
	}
}

// TestExecPendingStartKeepsItsOwnStatus (CodeRabbit #1457): a pending exec
// container whose policy became HTTP-only (no exec, no section a pod mark
// holds, not gate-Strict) before its start is admitted as NotStartGated,
// the status that classification gets directly. Ending the pending wait
// keeps it; only a status the wait alone kept goes.
func TestExecPendingStartKeepsItsOwnStatus(t *testing.T) {
	g := &fakeGate{classes: []sandboxpolicy.PodClassification{noSections(withExec(sel(true)))}, fenceActive: true, bind: ExecBindResult{Confirmed: true}}
	var alerts []Alert
	p := configured(t, g, &alerts)
	pod := testPod("sb7")
	if err := p.RunPodSandbox(t.Context(), pod); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.CreateContainer(t.Context(), pod, testContainer("a")); err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	g.classes, g.classified = []sandboxpolicy.PodClassification{noSections(sel(false))}, 0
	g.mu.Unlock()
	if err := p.StartContainer(t.Context(), pod, testContainer("a")); err != nil {
		t.Fatal(err)
	}
	if st, ok := statusOf(p, "pod-uid"); !ok || st.State != StateNotStartGated || st.Reason != reasonNoMarkSection {
		t.Fatalf("HTTP-only start: status %+v listed %v, want NotStartGated %q", st, ok, reasonNoMarkSection)
	}
	if len(p.execPending) != 0 {
		t.Fatalf("pending %v, want the start to end the wait", p.execPending)
	}
	// Direct HTTP-only admission, for comparison: listed the same.
	g = &fakeGate{classes: []sandboxpolicy.PodClassification{noSections(sel(false))}}
	p = configured(t, g, &alerts)
	if err := p.StartContainer(t.Context(), pod, testContainer("a")); err != nil {
		t.Fatal(err)
	}
	if st, ok := statusOf(p, "pod-uid"); !ok || st.State != StateNotStartGated {
		t.Fatalf("direct HTTP-only start: status %+v listed %v", st, ok)
	}
}
