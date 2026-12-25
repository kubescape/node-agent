// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

type reconcileFenceProbe struct {
	backend      *fakeBackend
	prepared     []ExecFenceCandidate
	prepareError error
	// held: pods whose census is held (Prepare's per-pod result).
	held         map[types.UID]error
	replaceError error
	// replaceErrors: BeforeReplace's refusal for these binding keys only.
	replaceErrors map[string]error
	inherited     bool
	moveError     error
	// sealed: PrepareWithdrawal ran for the binding (key) before Withdrawn.
	sealed map[string]bool
	// withdrawalAsked lists the bindings PrepareWithdrawal was called for.
	withdrawalAsked []string
	moved           []string
	removed         []string
	refenced        []string
	refenceError    error
	withdrawnError  error
	deactivated     []string
	// beforeReplaced lists the bindings BeforeReplace was called for.
	beforeReplaced []string
	// fenced: bindings whose native custody names a fence child (as
	// ExecFenceManager's receipt): set by a handover, or by a committed
	// census while the route exists; gone with the route.
	fenced map[string]bool
	// podPrepared lists PreparePod's candidates; preparePodError refuses.
	podPrepared     []ExecFenceCandidate
	preparePodError error
	// requireOff: PrepareWithdrawal requires an Off census classification.
	requireOff bool
}

func (p *reconcileFenceProbe) NativeOnly(_ context.Context, b Binding) bool {
	key := bindingKey(b)
	if _, live := p.backend.plans[key]; !live {
		delete(p.fenced, key)
		return true
	}
	return !p.fenced[key]
}

func (p *reconcileFenceProbe) fence(key string) {
	if p.fenced == nil {
		p.fenced = map[string]bool{}
	}
	p.fenced[key] = true
}

func (p *reconcileFenceProbe) Prepare(_ context.Context, all []ExecFenceCandidate) (map[types.UID]error, error) {
	p.prepared = slices.Clone(all)
	if p.prepareError != nil {
		return nil, p.prepareError
	}
	for _, c := range all {
		if _, live := p.backend.plans[bindingKey(c.Binding)]; live && p.held[c.Binding.PodUID] == nil {
			p.fence(bindingKey(c.Binding))
		}
	}
	return p.held, nil
}

// PreparePod adds the candidate to the census (preparePodError refuses it).
func (p *reconcileFenceProbe) PreparePod(_ context.Context, c ExecFenceCandidate) error {
	p.podPrepared = append(p.podPrepared, c)
	if p.preparePodError != nil {
		return p.preparePodError
	}
	p.prepared = append(p.prepared, c)
	return nil
}

// BeforeReplace admits only the exact revision of the census candidate.
func (p *reconcileFenceProbe) BeforeReplace(_ context.Context, b Binding, revision string) error {
	p.beforeReplaced = append(p.beforeReplaced, b.ContainerID)
	if p.replaceError != nil {
		return p.replaceError
	}
	if err := p.replaceErrors[bindingKey(b)]; err != nil {
		return err
	}
	for _, c := range p.prepared {
		if bindingKey(c.Binding) == bindingKey(b) && c.Plan.Revision == revision && revision != "" {
			return nil
		}
	}
	return fmt.Errorf("native publication of revision %q outside the census", revision)
}

// PrepareWithdrawal, with requireOff, refuses as ExecFenceManager.withdrawal
// does a binding whose last census classification is not Off (a Known
// removed or empty-exec candidate).
func (p *reconcileFenceProbe) PrepareWithdrawal(_ context.Context, b Binding) (bool, error) {
	p.withdrawalAsked = append(p.withdrawalAsked, b.ContainerID)
	if err := p.offClassified(b); err != nil {
		return false, err
	}
	if p.inherited {
		if p.sealed == nil {
			p.sealed = map[string]bool{}
		}
		p.sealed[bindingKey(b)] = true
	}
	return p.inherited, nil
}

func (p *reconcileFenceProbe) VerifyAndMove(_ context.Context, b Binding, revision string) error {
	if p.backend.plans[bindingKey(b)].Revision != revision || revision == "" {
		return fmt.Errorf("attempted release before exact backend commit")
	}
	if p.moveError != nil {
		return p.moveError
	}
	for _, c := range p.prepared {
		if bindingKey(c.Binding) == bindingKey(b) && c.Known && c.Plan.Revision == revision {
			p.moved = append(p.moved, b.ContainerID)
			p.fence(bindingKey(b))
			return nil
		}
	}
	return fmt.Errorf("attempted release outside known census")
}

// offClassified, with requireOff, refuses as ExecFenceManager.withdrawal
// does (PrepareWithdrawal and Withdrawn) a binding whose last census
// classification is not Off.
func (p *reconcileFenceProbe) offClassified(b Binding) error {
	for i := len(p.prepared) - 1; p.requireOff && i >= 0; i-- {
		c := p.prepared[i]
		if bindingKey(c.Binding) != bindingKey(b) {
			continue
		}
		if !c.Known || (!c.NoExec && len(c.Plan.Policies) != 0) {
			return errors.New("withdrawal lacks authoritative Off classification")
		}
		break
	}
	return nil
}

func (p *reconcileFenceProbe) Withdrawn(_ context.Context, b Binding) error {
	if p.withdrawnError != nil {
		return p.withdrawnError
	}
	if err := p.offClassified(b); err != nil {
		return err
	}
	if _, live := p.backend.plans[bindingKey(b)]; live {
		return fmt.Errorf("attempted Off before native withdrawal commit")
	}
	if p.inherited && !p.sealed[bindingKey(b)] {
		return fmt.Errorf("attempted Off before the child was sealed")
	}
	p.removed = append(p.removed, b.ContainerID)
	return nil
}

func (p *reconcileFenceProbe) Refence(_ context.Context, b Binding) error {
	p.refenced = append(p.refenced, b.ContainerID)
	return p.refenceError
}

// Classified: a candidate of this identity was prepared (PreparePod, or
// Prepare for a pod that is not held).
func (p *reconcileFenceProbe) Classified(_ context.Context, b Binding) bool {
	for _, c := range p.prepared {
		if bindingKey(c.Binding) == bindingKey(b) && p.held[c.Binding.PodUID] == nil {
			return true
		}
	}
	return false
}

func (p *reconcileFenceProbe) Deactivate(_ context.Context, b Binding) error {
	p.deactivated = append(p.deactivated, b.ContainerID)
	return nil
}

func TestExecFenceStagesCensusBeforeAnyProductMutation(t *testing.T) {
	ctx := context.Background()
	strict := policy("strict", "ns")
	strict.Spec.Mode, strict.Spec.Containers = api.ModeEnforce, []string{"app"}
	audit := policy("audit", "ns")
	audit.Spec.Mode, audit.Spec.Containers = api.ModeAudit, []string{"audit"}
	c, backend, _, _ := setup(t, strict, audit)
	probe := &reconcileFenceProbe{backend: backend, prepareError: errors.New("census not committed")}
	c.options.ExecFence = probe
	app, sibling, off := binding(), binding(), binding()
	sibling.ContainerID, sibling.ContainerName, sibling.CgroupID = "audit-id", "audit", 14
	off.ContainerID, off.ContainerName, off.CgroupID = "off-id", "unselected", 15
	read := func(context.Context, func(Binding) bool) ([]Binding, error) {
		return []Binding{app, sibling, off}, nil
	}
	if err := c.Refresh(ctx, read); !errors.Is(err, probe.prepareError) {
		t.Fatalf("expected census refusal: %v", err)
	}
	if backend.replacements != 0 || len(probe.moved) != 0 {
		t.Fatal("product mutated despite refused census")
	}
	probe.prepareError = nil
	if err := c.Refresh(ctx, read); err != nil {
		t.Fatal(err)
	}
	if len(probe.prepared) != 3 || len(probe.moved) != 2 || backend.replacements != 2 {
		t.Fatalf("expected complete census and separate handovers: %+v, moved=%v", probe.prepared, probe.moved)
	}
	for _, candidate := range probe.prepared {
		if !candidate.Scope || !candidate.MayStrict || !candidate.Known {
			t.Fatalf("mixed pod cannot use an Audit fallback or lose known sibling census: %+v", candidate)
		}
	}
}

func TestExecFenceDiscoveryLossIsNotOff(t *testing.T) {
	ctx := context.Background()
	policy := policy("selected", "ns")
	c, backend, _, cl := setup(t, policy)
	probe := &reconcileFenceProbe{backend: backend}
	c.options.ExecFence = probe
	b := binding()
	if err := c.Refresh(ctx, func(context.Context, func(Binding) bool) ([]Binding, error) { return []Binding{b}, nil }); err != nil {
		t.Fatal(err)
	}
	if err := c.Refresh(ctx, func(context.Context, func(Binding) bool) ([]Binding, error) { return []Binding{}, nil }); err != nil {
		t.Fatal(err)
	}
	if len(probe.removed) != 0 || backend.withdrawals != 1 {
		t.Fatalf("missing discovery was treated as policy withdrawal: %v", probe.removed)
	}
	if err := cl.Resource(PolicyGVR).Namespace("ns").Delete(ctx, "selected", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	probe.inherited = true
	if err := c.Refresh(ctx, func(context.Context, func(Binding) bool) ([]Binding, error) { return []Binding{b}, nil }); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(probe.removed, []string{b.ContainerID}) || backend.withdrawals != 2 {
		t.Fatalf("authoritative deletion did not publish Off: %v", probe.removed)
	}
}

func TestExecFenceRejectsCandidateBeforeNativePublication(t *testing.T) {
	c, backend, writer, _ := setup(t, policy("new-class", "ns"))
	probe := &reconcileFenceProbe{backend: backend, replaceError: errors.New("retained class differs")}
	c.options.ExecFence = probe
	err := c.Refresh(t.Context(), func(context.Context, func(Binding) bool) ([]Binding, error) {
		return []Binding{binding()}, nil
	})
	if !errors.Is(err, probe.replaceError) || backend.replacements != 0 || len(probe.moved) != 0 {
		t.Fatalf("candidate reached native publication or handoff: replacements=%d moved=%v err=%v", backend.replacements, probe.moved, err)
	}
	if got := writer.reports["new-class"].Status.Conditions[0]; got.Status != metav1.ConditionFalse {
		t.Fatalf("unpublished candidate reported Ready: %+v", got)
	}
}

func TestExecFenceRecognizesSelectedEmptyExecPolicy(t *testing.T) {
	p := policy("empty", "ns")
	p.Spec.Exec = nil
	c, backend, _, _ := setup(t, p)
	probe := &reconcileFenceProbe{backend: backend}
	c.options.ExecFence = probe
	if err := c.Refresh(t.Context(), func(context.Context, func(Binding) bool) ([]Binding, error) {
		return []Binding{binding()}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(probe.prepared) != 1 || !probe.prepared[0].NoExec || probe.prepared[0].Scope || backend.replacements != 1 {
		t.Fatalf("empty exec native policy was not preserved: census=%+v replacements=%d", probe.prepared, backend.replacements)
	}
}

func TestExecFenceStopReportOnlyClaimsAttestedArm(t *testing.T) {
	for _, fenced := range []bool{true, false} {
		t.Run(fmt.Sprint(fenced), func(t *testing.T) {
			ctx := context.Background()
			p := policy("selected", "ns")
			c, _, writer, _ := setup(t, p)
			if err := c.InitialSync(ctx); err != nil {
				t.Fatal(err)
			}
			if err := c.StopReportingFenced(ctx, fenced); err != nil {
				t.Fatal(err)
			}
			got := writer.reports[string(p.UID)].Status
			if got.AppliedGeneration != 0 || got.Conditions[0].Status != metav1.ConditionFalse {
				t.Fatalf("stop claimed product readiness: %+v", got)
			}
			if fenced {
				// Neutral: the node's fence is armed; it does not claim that
				// this policy's containers were in a committed census.
				if got.Conditions[0].Reason != AgentStoppingReason || got.Conditions[0].Message != agentStoppingFencedMessage ||
					!strings.Contains(got.Conditions[0].Message, "only containers of a committed census") {
					t.Fatalf("attested stop did not report fencing: %+v", got.Conditions[0])
				}
			} else if got.Conditions[0].Reason != AgentStoppingUnconfirmedReason {
				t.Fatalf("unattested stop claimed fencing: %+v", got.Conditions[0])
			}
		})
	}
}

// StopReporting (no fence attestation) writes main's AgentStopping with the
// fence dormant, as before the fence, and AgentStoppingUnconfirmed with the
// fence active (Options.ExecRestartFence). StopReportingFenced is the same in
// both modes.
func TestStopReportingWithoutFenceByMode(t *testing.T) {
	for _, active := range []bool{false, true} {
		t.Run(fmt.Sprintf("active=%v", active), func(t *testing.T) {
			ctx := context.Background()
			p := policy("selected", "ns")
			c, _, writer, _ := setup(t, p)
			c.options.ExecRestartFence = active
			if err := c.InitialSync(ctx); err != nil {
				t.Fatal(err)
			}
			if err := c.StopReporting(ctx); err != nil {
				t.Fatal(err)
			}
			got := writer.reports[string(p.UID)].Status
			if got.AppliedGeneration != 0 || got.Conditions[0].Status != metav1.ConditionFalse {
				t.Fatalf("stop claimed readiness: %+v", got)
			}
			wantReason, wantMessage := AgentStoppingReason, "node-agent is stopping; enforcement is withdrawn until it restarts"
			if active {
				wantReason, wantMessage = AgentStoppingUnconfirmedReason, "node-agent is stopping; active exec restart fencing is not attested"
			}
			if c := got.Conditions[0]; c.Reason != wantReason || c.Message != wantMessage {
				t.Fatalf("stop %s %q, want %s %q", c.Reason, c.Message, wantReason, wantMessage)
			}
		})
	}
}

// StopReportingWithdrawn writes the withdrawn AgentStopping in either mode
// (a dormant fence, or an active one without an adopted fence).
func TestStopReportingWithdrawnInEitherMode(t *testing.T) {
	ctx := context.Background()
	p := policy("selected", "ns")
	c, _, writer, _ := setup(t, p)
	if err := c.InitialSync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.StopReportingWithdrawn(ctx, ""); err != nil {
		t.Fatal(err)
	}
	got := writer.reports[string(p.UID)].Status
	if c := got.Conditions[0]; got.AppliedGeneration != 0 || c.Status != metav1.ConditionFalse ||
		c.Reason != AgentStoppingReason || c.Message != agentStoppingWithdrawnMessage {
		t.Fatalf("stop %+v", got)
	}
	// A note (an orphaned fence that keeps denying) is appended.
	c, _, writer, _ = setup(t, p)
	if err := c.InitialSync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.StopReportingWithdrawn(ctx, "an orphaned fence keeps denying"); err != nil {
		t.Fatal(err)
	}
	if got := writer.reports[string(p.UID)].Status.Conditions[0]; got.Reason != AgentStoppingReason ||
		got.Message != agentStoppingWithdrawnMessage+"; an orphaned fence keeps denying" {
		t.Fatalf("stop %+v", got)
	}
}
