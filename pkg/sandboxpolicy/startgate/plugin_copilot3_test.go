package startgate

import (
	"errors"
	"strings"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// TestCopilot3SectionlessSelectedUnmarksFirst (Copilot #1176 4792357641,
// D9(a)): a Selected pod that is not Strict and has no section a pod mark
// holds (http only, or Audit with sources) is admitted NotStartGated only
// after an older mark (a Strict one) is removed at its classification's
// sequence. A stale unmark is retried once with a new classification; any
// other unmark failure refuses (fail-closed: the old Strict mark would still
// deny while the pod runs as not start-gated). RunPodSandbox, CreateContainer
// and StartContainer alike.
func TestCopilot3SectionlessSelectedUnmarksFirst(t *testing.T) {
	busy := errors.New("unmark: busy")
	tests := []struct {
		name       string
		class      sandboxpolicy.PodClassification
		unmark     []error
		wantErr    string
		unmarks    int
		classified int
		state      PodState
		// held is the mark the gate holds: "audit" (default), "strict" or
		// "unknown" (round 3b).
		held     string
		reported bool
	}{
		{name: "http only", class: noSections(sel(false)), unmarks: 1, classified: 1, state: StateNotStartGated},
		{name: "audit sources", class: withShape(sel(false), sandboxpolicy.ShapeSources), unmarks: 1, classified: 1, state: StateNotStartGated},
		{name: "stale unmark retried once", class: noSections(sel(false)), unmark: []error{sandboxpolicy.ErrStaleSequence}, unmarks: 2, classified: 2, state: StateNotStartGated},
		{name: "stale twice, Strict held, refuses", class: noSections(sel(false)), unmark: []error{sandboxpolicy.ErrStaleSequence, sandboxpolicy.ErrStaleSequence}, held: "strict", wantErr: "holds a Strict mark; removing it failed", unmarks: 2, classified: 2, state: StateFaulted},
		{name: "unmark failure, Strict held (enforce mode), refuses", class: noSections(sel(false)), unmark: []error{busy}, held: "strict", wantErr: "holds a Strict mark; removing it failed", unmarks: 1, classified: 1, state: StateFaulted},
		{name: "unmark failure, held mark unknown, refuses", class: noSections(sel(false)), unmark: []error{busy}, held: "unknown", wantErr: "cannot tell is Audit", unmarks: 1, classified: 1, state: StateFaulted},
		{name: "unmark failure, Audit held, admits (D9(a))", class: noSections(sel(false)), unmark: []error{busy}, held: "audit", unmarks: 1, classified: 1, state: StateNotStartGated, reported: true},
		{name: "audit sources, unmark failure, Audit held, admits", class: withShape(sel(false), sandboxpolicy.ShapeSources), unmark: []error{busy}, held: "audit", unmarks: 1, classified: 1, state: StateNotStartGated, reported: true},
	}
	for _, tc := range tests {
		for _, hook := range []string{"run", "create", "start"} {
			t.Run(tc.name+"/"+hook, func(t *testing.T) {
				g := &fakeGate{classes: []sandboxpolicy.PodClassification{tc.class}, unmarkErrs: tc.unmark, heldStrict: tc.held == "strict", heldUnknown: tc.held == "unknown"}
				var alerts []Alert
				p := configured(t, g, &alerts)
				var reported []error
				p.opts.OnError = func(err error) { reported = append(reported, err) }
				var err error
				switch hook {
				case "run":
					err = p.RunPodSandbox(t.Context(), testPod("sb7"))
				case "create":
					_, _, err = p.CreateContainer(t.Context(), testPod("sb7"), testContainer("app"))
				default:
					err = p.StartContainer(t.Context(), testPod("sb7"), testContainer("app"))
				}
				noFatal(t, err)
				if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				if g.count("Unmark") != tc.unmarks || g.count("Classify") != tc.classified || g.count("JoinAndMark") != 0 || g.count("Hold") != 0 {
					t.Fatalf("calls = %v, want %d unmarks and %d classifications", g.calls, tc.unmarks, tc.classified)
				}
				st := p.Status()
				if len(st) != 1 || st[0].State != tc.state {
					t.Fatalf("status = %v, want %s", st, tc.state)
				}
				if got := len(reported) == 1 && strings.Contains(reported[0].Error(), "older Audit mark failed") && strings.Contains(st[0].Reason, "older Audit mark failed"); got != tc.reported {
					t.Fatalf("reported %v, status reason %q; want the failed unmark reported: %v", reported, st[0].Reason, tc.reported)
				}
			})
		}
	}
}
