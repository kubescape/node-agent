package startgate

import (
	"errors"
	"strings"
	"testing"
	"time"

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

// TestS8bStrictExecOnlyStaysRefused (owner ruling): a Strict pod whose only
// enforcement is exec stays refused (D1) even with the fence active; no
// bind is tried.
func TestS8bStrictExecOnlyStaysRefused(t *testing.T) {
	g := &fakeGate{classes: []sandboxpolicy.PodClassification{noSections(withExec(sel(true)))}, fenceActive: true, bind: ExecBindResult{Confirmed: true}}
	var alerts []Alert
	p := configured(t, g, &alerts)
	errs := []error{p.RunPodSandbox(t.Context(), testPod("sb7"))}
	_, _, err := p.CreateContainer(t.Context(), testPod("sb7"), testContainer("app"))
	errs = append(errs, err, p.StartContainer(t.Context(), testPod("sb7"), testContainer("app")))
	for i, err := range errs {
		if err == nil || !strings.Contains(err.Error(), "(D1)") {
			t.Fatalf("handler %d: %v", i, err)
		}
	}
	if g.count("BindExec") != 0 {
		t.Fatalf("calls %v", g.calls)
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
