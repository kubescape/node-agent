package igbackend

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// imageOnlyPlan is singlePlan with an image-only exec section: default deny,
// and its one allow rule's target has fromImage: true.
func imageOnlyPlan() sandboxpolicy.Plan {
	p := singlePlan()
	yes := true
	p.Policies[0].Exec.Default = api.ActionDeny
	for i := range p.Policies[0].Exec.Rules {
		if p.Policies[0].Exec.Rules[i].Action == api.ActionAllow {
			p.Policies[0].Exec.Rules[i].Target.FromImage = &yes
		}
	}
	return p
}

// denyAllPlan is an exec section with no allow rule: default deny and only
// deny rules. It counts as image-only (no allow rule lacks fromImage), so it
// gets the gate.
func denyAllPlan() sandboxpolicy.Plan {
	p := imageOnlyPlan()
	var rules []api.ExecRule
	for _, r := range p.Policies[0].Exec.Rules {
		if r.Action != api.ActionAllow {
			rules = append(rules, r)
		}
	}
	p.Policies[0].Exec.Rules = rules
	return p
}

// The executable-mapping gate is on only for an image-only exec section, in
// the same publish as the policy. Every other exec section publishes
// without it and reports no condition, also on a node with no image index.
func TestSharedEngineTurnsExecMapGateOn(t *testing.T) {
	defaultAllow := singlePlan()
	defaultAllow.Policies[0].Exec.Default = api.ActionAllow
	pathAllow := imageOnlyPlan()
	pathAllow.Policies[0].Exec.Rules[0].Target.FromImage = nil
	for _, tc := range []struct {
		name string
		plan sandboxpolicy.Plan
		gate bool
	}{
		{"image-only", imageOnlyPlan(), true},
		{"deny-all (no allow rule)", denyAllPlan(), true},
		{"default allow", defaultAllow, false},
		{"default deny, one allow without fromImage", pathAllow, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, index := range []bool{true, false} {
				f := newSharedFixture(t)
				if !index {
					f.node.onBind = func(s *fakeSharedSession) {
						s.publishErrFor = func(p fullruntime.SharedBindingPolicy) error {
							if p.ExecMap.Judge {
								return fmt.Errorf("%w: no sealed image set", fullruntime.ErrSharedImageIndexUnavailable)
							}
							return nil
						}
					}
				}
				r, _ := f.backend.Replace(context.Background(), f.binding, tc.plan)
				s := f.node.sessions[0]
				if !r.Committed || r.ExecMappingsNotEnforceable != (tc.gate && !index) || len(s.inputs) == 0 {
					t.Fatalf("index %v: replace %+v, inputs %+v", index, r, s.inputs)
				}
				if first := s.inputs[0].ExecMap; first.Judge != tc.gate || first.DenyAnonymous {
					t.Fatalf("index %v: first input %+v", index, first)
				}
				if !tc.gate && len(s.inputs) != 1 {
					t.Fatalf("index %v: published again: %+v", index, s.inputs)
				}
			}
		})
	}
}

// No image index on the node: the publisher refuses the gate of an
// image-only section before any commit. The policy is published again
// without it, and the result says the mappings are not enforceable.
func TestSharedEngineExecMapWithoutImageIndex(t *testing.T) {
	f := newSharedFixture(t)
	f.node.onBind = func(s *fakeSharedSession) {
		s.publishErrFor = func(p fullruntime.SharedBindingPolicy) error {
			if p.ExecMap.Judge {
				return fmt.Errorf("publish slot 0: executable-mapping gate: %w: the binding has no sealed image set", fullruntime.ErrSharedImageIndexUnavailable)
			}
			return nil
		}
	}
	r, _ := f.backend.Replace(context.Background(), f.binding, imageOnlyPlan())
	if !r.Committed || r.ActiveRevision != "combined-revision" || !r.ExecMappingsNotEnforceable {
		t.Fatalf("replace %+v", r)
	}
	s := f.node.sessions[0]
	last := s.inputs[len(s.inputs)-1]
	if last.ExecMap.Judge || s.route != 10 {
		t.Fatalf("last input %+v, route %d", last.ExecMap, s.route)
	}
	// A revision tries the gate again and falls back again: IG keeps the
	// binding's image set for the container's life, so the index stays absent.
	next := imageOnlyPlan()
	next.Revision, next.Policies[0].Revision = "next", "policy-next"
	before := len(s.inputs)
	r, _ = f.backend.Replace(context.Background(), f.binding, next)
	if !r.Committed || !r.ExecMappingsNotEnforceable || !s.inputs[before].ExecMap.Judge {
		t.Fatalf("revision %+v, inputs %+v", r, s.inputs[before:])
	}
	// Another refusal is not a reason to drop the gate.
	f2 := newSharedFixture(t)
	f2.node.onBind = func(s *fakeSharedSession) {
		s.publishErrFor = func(fullruntime.SharedBindingPolicy) error { return errors.New("boom") }
	}
	if r, err := f2.backend.Replace(context.Background(), f2.binding, imageOnlyPlan()); r.Committed || err == nil {
		t.Fatalf("unrelated refusal committed: %+v %v", r, err)
	}
	for _, in := range f2.node.sessions[0].inputs {
		if !in.ExecMap.Judge {
			t.Fatalf("gate dropped on an unrelated refusal: %+v", f2.node.sessions[0].inputs)
		}
	}
}

// A deny-all section (no allow rule) on a node with no image index: it is
// image-only, so it asks for the gate, falls back to a publish without it,
// and reports the condition. IG refuses a fromImage allow without an index,
// so this is the realistic way to reach ExecMappingsNotEnforceable.
func TestSharedEngineExecMapDenyAllWithoutImageIndex(t *testing.T) {
	f := newSharedFixture(t)
	f.node.onBind = func(s *fakeSharedSession) {
		s.publishErrFor = func(p fullruntime.SharedBindingPolicy) error {
			if p.ExecMap.Judge {
				return fmt.Errorf("%w: no sealed image set", fullruntime.ErrSharedImageIndexUnavailable)
			}
			return nil
		}
	}
	r, _ := f.backend.Replace(context.Background(), f.binding, denyAllPlan())
	s := f.node.sessions[0]
	if !r.Committed || !r.ExecMappingsNotEnforceable || len(s.inputs) != 2 {
		t.Fatalf("replace %+v, inputs %+v", r, s.inputs)
	}
	if !s.inputs[0].ExecMap.Judge || s.inputs[1].ExecMap.Judge {
		t.Fatalf("inputs %+v", s.inputs)
	}
}

// The same binding republished from image-only to not image-only: the next
// publish has no gate, and the condition clears.
func TestSharedEngineExecMapGateOffWhenNoLongerImageOnly(t *testing.T) {
	for _, index := range []bool{true, false} {
		f := newSharedFixture(t)
		if !index {
			f.node.onBind = func(s *fakeSharedSession) {
				s.publishErrFor = func(p fullruntime.SharedBindingPolicy) error {
					if p.ExecMap.Judge {
						return fmt.Errorf("%w: no sealed image set", fullruntime.ErrSharedImageIndexUnavailable)
					}
					return nil
				}
			}
		}
		r, _ := f.backend.Replace(context.Background(), f.binding, imageOnlyPlan())
		s := f.node.sessions[0]
		if !r.Committed || r.ExecMappingsNotEnforceable == index || !s.inputs[0].ExecMap.Judge {
			t.Fatalf("index %v: image-only %+v, inputs %+v", index, r, s.inputs)
		}
		next := imageOnlyPlan()
		next.Revision, next.Policies[0].Revision = "next", "policy-next"
		next.Policies[0].Exec.Default = api.ActionAllow
		before := len(s.inputs)
		r, _ = f.backend.Replace(context.Background(), f.binding, next)
		if !r.Committed || r.ExecMappingsNotEnforceable || r.ActiveRevision != "next" || len(f.node.sessions) != 1 || len(s.inputs) != before+1 || s.inputs[before].ExecMap.Judge {
			t.Fatalf("index %v: not image-only %+v, inputs %+v", index, r, s.inputs[before:])
		}
	}
}

// A transient kernel refusal (retryable) is tried once more with the gate
// before the fallback.
func TestSharedEngineExecMapRetryableRefusal(t *testing.T) {
	f := newSharedFixture(t)
	refusals := 0
	f.node.onBind = func(s *fakeSharedSession) {
		s.publishErrFor = func(p fullruntime.SharedBindingPolicy) error {
			if p.ExecMap.Judge && refusals == 0 {
				refusals++
				return fmt.Errorf("image refused: %w: %w", fullruntime.ErrSharedImageIndexUnavailable, fullruntime.ErrSharedRetryableRefusal)
			}
			return nil
		}
	}
	r, _ := f.backend.Replace(context.Background(), f.binding, imageOnlyPlan())
	s := f.node.sessions[0]
	if !r.Committed || r.ExecMappingsNotEnforceable || refusals != 1 || !s.inputs[len(s.inputs)-1].ExecMap.Judge {
		t.Fatalf("replace %+v refusals %d inputs %+v", r, refusals, s.inputs)
	}
}

// A retryable refusal that comes again falls back once; nothing else is
// tried with the gate in that Replace.
func TestSharedEngineExecMapRetryableRefusalTwice(t *testing.T) {
	f := newSharedFixture(t)
	refusals := 0
	f.node.onBind = func(s *fakeSharedSession) {
		s.publishErrFor = func(p fullruntime.SharedBindingPolicy) error {
			if p.ExecMap.Judge {
				refusals++
				return fmt.Errorf("image refused: %w: %w", fullruntime.ErrSharedImageIndexUnavailable, fullruntime.ErrSharedRetryableRefusal)
			}
			return nil
		}
	}
	r, _ := f.backend.Replace(context.Background(), f.binding, imageOnlyPlan())
	s := f.node.sessions[0]
	if !r.Committed || !r.ExecMappingsNotEnforceable || refusals != 2 || s.inputs[len(s.inputs)-1].ExecMap.Judge {
		t.Fatalf("replace %+v refusals %d inputs %+v", r, refusals, s.inputs)
	}
}

// An outcome-unknown publish never drops the gate, even when its cause is the
// image index: the kernel may have committed, so the work stays pending.
func TestSharedEngineExecMapUnknownOutcomeKeepsGate(t *testing.T) {
	f := newSharedFixture(t)
	f.node.onBind = func(s *fakeSharedSession) {
		s.publishErrFor = func(fullruntime.SharedBindingPolicy) error {
			return &fullruntime.ErrSharedPublishUnknown{Err: fmt.Errorf("commit: %w", fullruntime.ErrSharedImageIndexUnavailable)}
		}
	}
	if r, err := f.backend.Replace(context.Background(), f.binding, imageOnlyPlan()); r.Committed || err == nil || r.ExecMappingsNotEnforceable {
		t.Fatalf("unknown outcome: %+v %v", r, err)
	}
	for _, in := range f.node.sessions[0].inputs {
		if !in.ExecMap.Judge {
			t.Fatalf("gate dropped on an unknown outcome: %+v", f.node.sessions[0].inputs)
		}
	}
}

// After a fallback, a revision that the gate accepts clears the state. (IG at
// the pin never accepts it for the same binding: a revision keeps the image
// set. node-agent still asks for the gate on every publish of an
// image-only section.)
func TestSharedEngineExecMapGateReturns(t *testing.T) {
	f := newSharedFixture(t)
	index := false
	f.node.onBind = func(s *fakeSharedSession) {
		s.publishErrFor = func(p fullruntime.SharedBindingPolicy) error {
			if p.ExecMap.Judge && !index {
				return fmt.Errorf("%w: no sealed image set", fullruntime.ErrSharedImageIndexUnavailable)
			}
			return nil
		}
	}
	if r, _ := f.backend.Replace(context.Background(), f.binding, imageOnlyPlan()); !r.Committed || !r.ExecMappingsNotEnforceable {
		t.Fatalf("fallback %+v", r)
	}
	index = true
	next := imageOnlyPlan()
	next.Revision, next.Policies[0].Revision = "next", "policy-next"
	r, _ := f.backend.Replace(context.Background(), f.binding, next)
	s := f.node.sessions[0]
	if !r.Committed || r.ExecMappingsNotEnforceable || !s.inputs[len(s.inputs)-1].ExecMap.Judge {
		t.Fatalf("revision %+v inputs %+v", r, s.inputs)
	}
}

// A terminal refusal (IG withdrew or latched the route) wins over the
// image-index fallback, also when the error wraps both: the route is never
// published again without the gate.
func TestSharedEngineExecMapTerminalBeatsFallback(t *testing.T) {
	f := newSharedFixture(t)
	f.node.onBind = func(s *fakeSharedSession) {
		s.publishErrFor = func(fullruntime.SharedBindingPolicy) error {
			return fmt.Errorf("publish slot 0: %w: %w", fullruntime.ErrSharedBindingWithdrawn, fullruntime.ErrSharedImageIndexUnavailable)
		}
	}
	r, err := f.backend.Replace(context.Background(), f.binding, imageOnlyPlan())
	var terminal *sandboxpolicy.ExecBindingTerminalError
	if r.Committed || r.ExecMappingsNotEnforceable || !errors.As(err, &terminal) {
		t.Fatalf("terminal refusal: %+v %v", r, err)
	}
	for _, in := range f.node.sessions[0].inputs {
		if !in.ExecMap.Judge {
			t.Fatalf("published without the gate after a terminal refusal: %+v", f.node.sessions[0].inputs)
		}
	}
}

func execMapEvent(scope, route uint64, class, reason uint32) RawFullVerdict {
	return RawFullVerdict{RawVerdict: RawVerdict{Generation: route, Cgroup: 19, Deny: 1, Mode: class, PID: 7, Path: "/tmp/evil.so", PathResult: int32(len("/tmp/evil.so") + 1)}, Shared: true, ExecClass: class, Scope: scope, LoadEpoch: 0x5eed, Mapping: true, Hook: 1, MapReason: reason, Ino: 42, Dev: 0x2a}
}

// A denied (Strict) or would-deny (Audit) mapping is an exec verdict with
// the mapping's hook and reason, attributed only to its binding's scope.
func TestSharedEngineRoutesExecMapVerdicts(t *testing.T) {
	f := newSharedFixture(t)
	if _, err := f.backend.Replace(context.Background(), f.binding, imageOnlyPlan()); !errors.Is(err, fullruntime.ErrSharedNativeUnavailable) {
		t.Fatal(err)
	}
	s := f.node.sessions[0]
	f.engine.route(execMapEvent(s.scope, 10, 2, 3))
	audit := execMapEvent(s.scope, 10, 1, 4)
	audit.Deny, audit.Hook, audit.Path, audit.PathResult = 0, 2, "", 0
	f.engine.route(audit)
	f.engine.route(execMapEvent(s.scope+1, 10, 2, 3)) // another binding's scope
	if len(f.receiver.verdicts) != 2 || len(f.errs) != 1 {
		t.Fatalf("verdicts %+v errors %v", f.receiver.verdicts, f.errs)
	}
	v := f.receiver.verdicts[0]
	if v.Verdict != api.ActionDeny || v.WouldDeny || v.Mode != api.RuleEnforce || v.Reason != "mapping_not_from_image" || v.MappingHook != "mmap_file" || v.TargetPath != "/tmp/evil.so" || v.Revision != "combined-revision" || v.LoadEpoch == nil || v.ExecClass == nil || *v.ExecClass != 2 {
		t.Fatalf("strict mapping verdict %+v", v)
	}
	v = f.receiver.verdicts[1]
	if v.Verdict != api.ActionDeny || !v.WouldDeny || v.Mode != api.RuleAudit || v.Reason != "mapping_unknown" || v.MappingHook != "file_mprotect" || v.TargetPath != "" {
		t.Fatalf("audit mapping verdict %+v", v)
	}
}

func TestExecMapVerdictReasons(t *testing.T) {
	for reason, want := range map[uint32]string{3: "mapping_not_from_image", 4: "mapping_unknown", 5: "mapping_anonymous", 6: "mapping_written", 11: "mapping_anonymous", 12: "mapping_anonymous"} {
		if got := execMapReason(reason); got != want {
			t.Errorf("reason %d: %q, want %q", reason, got, want)
		}
	}
	if got := execMapReason(99); got != "mapping_other" {
		t.Errorf("unknown reason: %q", got)
	}
}
