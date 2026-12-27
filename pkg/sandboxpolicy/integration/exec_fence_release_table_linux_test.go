//go:build linux

package integration

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	dynamicfake "k8s.io/client-go/dynamic/fake"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// rowKernel is one pod's fence row with restartfence's own transition rules
// (pod_linux.go: mergeCensus, refencePodChild, movePodChild,
// withdrawPodChild, strengthenPodChild, weakenPodChild, DeactivateExecScope).
// It outlives an agent: restart only changes live.
type rowKernel struct {
	row  restartfence.PodState
	live uint64
	// snapshotErr fails the fence's reads of whether a child is bound.
	snapshotErr error
}

func (k *rowKernel) child() *restartfence.ChildState {
	if len(k.row.Children) == 0 {
		return nil
	}
	return &k.row.Children[0]
}

func (k *rowKernel) ReadPod(uint64) (restartfence.PodState, bool, error) {
	row := k.row
	row.Children = append([]restartfence.ChildState(nil), k.row.Children...)
	return row, row.Revision != 0, nil
}

func (k *rowKernel) PublishCensus(_ *os.File, uid, revision uint64, fallback restartfence.Mode, members []restartfence.PodMember) (restartfence.PodRef, error) {
	if revision != k.row.Revision {
		return restartfence.PodRef{}, restartfence.ErrStalePod
	}
	for _, m := range members {
		c := k.child()
		switch {
		case c == nil:
			k.row.Children = []restartfence.ChildState{{ChildRef: restartfence.ChildRef{ID: 11, Identity: m.Identity}, Mode: m.Mode}}
		case c.Mode == m.Mode:
		case c.Mode == restartfence.Off:
			c.Mode = m.Mode
		case c.Mode == restartfence.Audit && m.Mode == restartfence.Strict:
			if fallback != restartfence.Strict || c.Owner != 0 {
				return restartfence.PodRef{}, errors.New("strengthening requires a refenced child and a Strict fallback")
			}
			c.Mode = m.Mode
		default:
			return restartfence.PodRef{}, errors.New("classification must retain last-good mode until explicit committed withdrawal")
		}
	}
	if c := k.child(); c != nil && c.Mode == restartfence.Strict && fallback == restartfence.Audit {
		return restartfence.PodRef{}, errors.New("audit fallback would hide a retained Strict classification")
	}
	k.row.PodRef = restartfence.PodRef{ID: 10, UIDHash: uid, Revision: revision + 1}
	k.row.Fallback, k.row.Inactive = fallback, false
	return k.row.PodRef, nil
}

func (k *rowKernel) mutate(p restartfence.PodRef, f func(*restartfence.ChildState) error) (restartfence.PodRef, error) {
	if p != k.row.PodRef || k.child() == nil {
		return restartfence.PodRef{}, restartfence.ErrStalePod
	}
	if err := f(k.child()); err != nil {
		return restartfence.PodRef{}, err
	}
	k.row.Revision++
	return k.row.PodRef, nil
}

func (k *rowKernel) RefenceChild(p restartfence.PodRef, _ restartfence.ChildRef) (restartfence.PodRef, error) {
	return k.mutate(p, func(c *restartfence.ChildState) error { c.Owner, c.Generation = 0, 0; return nil })
}

func (k *rowKernel) MoveChild(p restartfence.PodRef, _ restartfence.ChildRef, g uint64) (restartfence.PodRef, error) {
	return k.mutate(p, func(c *restartfence.ChildState) error {
		if c.Mode == restartfence.Off || g == 0 {
			return errors.New("handover requires a managed child")
		}
		c.Owner, c.Generation = k.live, g
		return nil
	})
}

func (k *rowKernel) CommitPolicyWithdrawal(p restartfence.PodRef, _ restartfence.ChildRef) (restartfence.PodRef, error) {
	return k.mutate(p, func(c *restartfence.ChildState) error {
		if c.Owner != 0 {
			return errors.New("publishing Off requires a refenced child")
		}
		c.Mode = restartfence.Off
		return nil
	})
}

func (k *rowKernel) StrengthenChild(p restartfence.PodRef, _ restartfence.ChildRef) (restartfence.PodRef, error) {
	return k.mutate(p, func(c *restartfence.ChildState) error {
		if c.Mode == restartfence.Off || k.row.Fallback != restartfence.Strict {
			return errors.New("strengthening requires a managed Audit child and a Strict fallback")
		}
		c.Mode = restartfence.Strict
		return nil
	})
}

func (k *rowKernel) CommitClassWeaken(p restartfence.PodRef, _ restartfence.ChildRef, g uint64) (restartfence.PodRef, error) {
	return k.mutate(p, func(c *restartfence.ChildState) error {
		if c.Mode == restartfence.Off || g == 0 {
			return errors.New("class weaken requires a managed child")
		}
		c.Mode, c.Owner, c.Generation = restartfence.Audit, k.live, g
		return nil
	})
}

func (k *rowKernel) DeactivateExecScope(restartfence.PodRef) (restartfence.PodRef, error) {
	if c := k.child(); c != nil && c.Mode != restartfence.Off {
		return restartfence.PodRef{}, errors.New("pod still contains a managed exec child")
	}
	k.row.Children, k.row.Inactive = nil, true
	k.row.Revision++
	return k.row.PodRef, nil
}

func (k *rowKernel) Arm() error { k.live = 0; return nil }
func (k *rowKernel) Snapshot() (restartfence.Snapshot, error) {
	if k.snapshotErr != nil {
		return restartfence.Snapshot{}, k.snapshotErr
	}
	return restartfence.Snapshot{LiveIncarnation: k.live, Owner: k.live}, nil
}
func (k *rowKernel) Close() error { return nil }

var errWithdrawn = errors.New("IG withdrew the cgroup")

// routeBackend is one container's exec route with FullBackend's guard
// calls in FullBackend's order. withdrawn: IG refuses the cgroup for the
// container's life; it outlives an agent, the route does not.
type routeBackend struct {
	guard     *ExecFenceManager
	live      bool // a committed route (its custody held) of this agent
	audit     bool
	revision  string
	release   func()
	gen       uint64
	withdrawn bool
	// terminal: a publication on the live route got IG's withdrawal.
	terminal, terminalAudit bool

	refuse  error // IG refuses the next class change
	unknown bool  // IG cannot tell the outcome of the next Audit revision
	// unknownPending: the same, but IG's session is not latched, so a later
	// publication may commit.
	unknownPending bool
	// unknownFirst: the same for the first publication. FullBackend keeps
	// the record, with no committed plan.
	unknownFirst, latched bool
	attestErr             error
	census                sandboxpolicy.ExecStrictCensus
}

func (r *routeBackend) commit(plan sandboxpolicy.Plan, b sandboxpolicy.Binding) sandboxpolicy.ReplaceResult {
	r.gen++
	r.live, r.audit, r.revision = true, sandboxpolicy.ExecPlanAuditOnly(plan), plan.Revision
	r.guard.NativeCommitted(b, r.audit)
	return sandboxpolicy.ReplaceResult{Committed: true, ActiveRevision: plan.Revision}
}

// Replace is FullBackend.Replace: its publication, then the health check of
// the live route, skipped for an Audit-only plan over an Audit route that
// IG ended.
func (r *routeBackend) Replace(ctx context.Context, b sandboxpolicy.Binding, plan sandboxpolicy.Plan) (sandboxpolicy.ReplaceResult, error) {
	result, err := r.publish(ctx, b, plan)
	var terminal *sandboxpolicy.ExecBindingTerminalError
	if errors.As(err, &terminal) && !r.live {
		result.ProtectionUnconfirmed = true
	}
	if r.live && (terminal == nil || !terminal.Audit) {
		_, health := r.attest()
		result.ProtectionUnconfirmed = result.ProtectionUnconfirmed || health != nil
		err = errors.Join(err, health)
	}
	return result, err
}

func (r *routeBackend) publish(ctx context.Context, b sandboxpolicy.Binding, plan sandboxpolicy.Plan) (sandboxpolicy.ReplaceResult, error) {
	audit := sandboxpolicy.ExecPlanAuditOnly(plan)
	if r.latched {
		return sandboxpolicy.ReplaceResult{ProtectionUnconfirmed: true}, &sandboxpolicy.ExecBindingTerminalError{Audit: audit, Err: errWithdrawn}
	}
	if !r.live {
		release, err := r.guard.RetainNativeBinding(ctx, b, plan.Revision)
		if err != nil {
			return sandboxpolicy.ReplaceResult{}, err
		}
		if r.withdrawn {
			err := r.guard.BeforeNativeChange(ctx, b)
			release()
			return sandboxpolicy.ReplaceResult{}, errors.Join(&sandboxpolicy.ExecBindingTerminalError{Err: errWithdrawn}, err)
		}
		r.release = release
		if r.unknownFirst {
			r.latched = true
			r.guard.NativeOutcomeUnknown(b)
			return sandboxpolicy.ReplaceResult{ProtectionUnconfirmed: true}, errors.New("publication outcome unknown")
		}
		return r.commit(plan, b), nil
	}
	if r.terminal {
		return sandboxpolicy.ReplaceResult{}, &sandboxpolicy.ExecBindingTerminalError{Audit: r.terminalAudit && audit, Err: errWithdrawn}
	}
	if r.revision == plan.Revision {
		// Nothing is published, so IG's withdrawal shows only as a health
		// error.
		return sandboxpolicy.ReplaceResult{Committed: true, ActiveRevision: plan.Revision}, nil
	}
	change := plan.ExecClassChange
	dropped := true
	if change {
		kept, err := r.guard.BeforeNativeClassChange(ctx, b, plan.Revision)
		if err != nil {
			return sandboxpolicy.ReplaceResult{ProtectionUnconfirmed: true}, err
		}
		change, dropped = kept, !kept
	} else if err := r.guard.BeforeNativeUpdate(ctx, b); err != nil {
		return sandboxpolicy.ReplaceResult{ProtectionUnconfirmed: true}, err
	}
	if r.withdrawn {
		// Only IG's publish tells, after the guard ran; latched.
		r.terminal, r.terminalAudit = true, r.audit && audit
		return sandboxpolicy.ReplaceResult{ProtectionUnconfirmed: dropped}, &sandboxpolicy.ExecBindingTerminalError{Audit: r.terminalAudit, Err: errWithdrawn}
	}
	if r.unknownPending && audit {
		r.guard.NativeOutcomeUnknown(b)
		return sandboxpolicy.ReplaceResult{ProtectionUnconfirmed: true}, errors.New("publication outcome unknown")
	}
	if r.unknown && audit {
		// IG latches the session: nothing is published on it again.
		r.guard.NativeOutcomeUnknown(b)
		r.terminal = true
		return sandboxpolicy.ReplaceResult{ProtectionUnconfirmed: true}, errors.New("publication outcome unknown")
	}
	if audit != r.audit {
		if !change {
			return sandboxpolicy.ReplaceResult{ProtectionUnconfirmed: dropped}, errors.New("class change on a live route refused")
		}
		if r.refuse != nil {
			// The route's health check breaks with the refusal, so the
			// rollback cannot attest it either.
			r.attestErr = errors.New("route not attested")
			return sandboxpolicy.ReplaceResult{}, r.refuse
		}
	}
	return r.commit(plan, b), nil
}

func (r *routeBackend) Withdraw(ctx context.Context, b sandboxpolicy.Binding) (sandboxpolicy.WithdrawResult, error) {
	if !r.live {
		return sandboxpolicy.WithdrawResult{Committed: true}, nil
	}
	if err := r.guard.BeforeNativeChange(ctx, b); err != nil {
		return sandboxpolicy.WithdrawResult{ProtectionUnconfirmed: true}, err
	}
	r.release()
	r.live, r.withdrawn = false, true
	return sandboxpolicy.WithdrawResult{Committed: true}, nil
}
func (r *routeBackend) Close(context.Context) error { return nil }

func (r *routeBackend) attest() (uint64, error) {
	switch {
	case !r.live:
		return 0, errors.New("binding has no attestable enforcement owner")
	case r.withdrawn:
		return 0, errors.New("route slot is not last-good")
	case r.attestErr != nil:
		return 0, r.attestErr
	}
	return r.gen, nil
}

func (r *routeBackend) Attest(context.Context, sandboxpolicy.Binding, string) error {
	_, err := r.attest()
	return err
}

func (r *routeBackend) AttestFenceGeneration(_ context.Context, _ sandboxpolicy.Binding, revision string) (uint64, error) {
	if r.revision != revision {
		return 0, errors.New("active revision does not match attestation")
	}
	return r.attest()
}

func (r *routeBackend) AttestCommittedAuditGeneration(context.Context, sandboxpolicy.Binding) (uint64, error) {
	if !r.audit {
		return 0, errors.New("binding's committed exec route is not Audit")
	}
	generation, err := r.attest()
	if r.live && r.withdrawn {
		err = errors.Join(err, &sandboxpolicy.ExecBindingTerminalError{Err: errWithdrawn})
	}
	return generation, err
}
func (r *routeBackend) ExecModeSwitchSupported() bool { return true }
func (r *routeBackend) ExecStrictEligibility(context.Context, sandboxpolicy.Binding) (sandboxpolicy.ExecStrictCensus, error) {
	if r.withdrawn {
		return sandboxpolicy.ExecStrictCensus{}, errWithdrawn
	}
	return r.census, nil
}

// networkBackend is a section that always commits (the "no exec" plan's).
type networkBackend struct{}

func (networkBackend) Replace(_ context.Context, _ sandboxpolicy.Binding, p sandboxpolicy.Plan) (sandboxpolicy.ReplaceResult, error) {
	return sandboxpolicy.ReplaceResult{Committed: true, ActiveRevision: p.Revision}, nil
}
func (networkBackend) Withdraw(context.Context, sandboxpolicy.Binding) (sandboxpolicy.WithdrawResult, error) {
	return sandboxpolicy.WithdrawResult{Committed: true}, nil
}
func (networkBackend) Close(context.Context) error { return nil }

// heldCensus holds the pod's census while held (a lease error).
type heldCensus struct{ held *bool }

func (v heldCensus) Acquire(context.Context, sandboxpolicy.Binding) (igbackend.Lease, error) {
	if *v.held {
		return nil, errors.New("transient lease error")
	}
	return fenceTestLease{}, nil
}

// releaseRig is one container under the real Controller and the real
// ExecFenceManager, over rowKernel and routeBackend.
type releaseRig struct {
	t      *testing.T
	client dynamic.Interface
	kernel *rowKernel
	routes *routeBackend
	fence  *ExecFenceManager
	c      *sandboxpolicy.Controller
	status *capturingStatusWriter
	held   bool
	unread bool          // rigFence
	hold   time.Duration // Options.ExecHoldGrace (0: no exec binding hold)
	now    time.Time
	b      sandboxpolicy.Binding
}

// rigFence fails the read of the child's row in BeforeReplace (unread).
type rigFence struct {
	*ExecFenceManager
	g *releaseRig
}

func (f rigFence) BeforeReplace(ctx context.Context, b sandboxpolicy.Binding, revision string) error {
	if f.g.unread {
		f.g.kernel.snapshotErr = errors.New("row not read")
		defer func() { f.g.kernel.snapshotErr = nil }()
	}
	return f.ExecFenceManager.BeforeReplace(ctx, b, revision)
}

const (
	cellAudit  = "audit"
	cellStrict = "strict"
	cellNone   = "none"

	// Audit policies with one enforce override: an exec rule makes the exec
	// class Strict, another section does not, and an exec default (not
	// supported by IG) does not compile.
	cellRuleStrict    = "audit, exec rule enforce"
	cellOtherStrict   = "audit, network enforce"
	cellDefaultStrict = "audit, exec default enforce"
)

func newReleaseRig(t *testing.T, plan string) *releaseRig {
	t.Helper()
	return newHoldRig(t, plan, 0)
}

func newHoldRig(t *testing.T, plan string, hold time.Duration) *releaseRig {
	t.Helper()
	g := &releaseRig{t: t, hold: hold, kernel: &rowKernel{}, now: time.Unix(1_800_000_000, 0), b: serviceBinding()}
	g.b.CgroupID = 11
	g.client = dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{sandboxpolicy.PolicyGVR: "SandboxPolicyList", sandboxpolicy.ClusterPolicyGVR: "ClusterSandboxPolicyList", sandboxpolicy.ClassesGVR: "SandboxPolicyClassesList"})
	if _, err := g.client.Resource(sandboxpolicy.PolicyGVR).Namespace("ns").Create(t.Context(), releasePolicy(plan), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	g.start()
	return g
}

func releasePolicy(plan string) *unstructured.Unstructured {
	mode := "enforce"
	switch plan {
	case cellAudit, cellRuleStrict, cellOtherStrict, cellDefaultStrict:
		mode = "audit"
	}
	spec := map[string]any{"selector": map[string]any{"podSelector": map[string]any{}}, "mode": mode, "containers": []any{"app"}, "network": map[string]any{"default": map[string]any{"egress": "deny", "listen": "allow"}}}
	if plan != cellNone {
		spec["exec"] = map[string]any{"default": "deny", "rules": []any{map[string]any{"name": "shell", "action": "allow", "target": map[string]any{"path": []any{"/bin/sh"}}}}}
	}
	switch plan {
	case cellRuleStrict:
		spec["exec"].(map[string]any)["rules"].([]any)[0].(map[string]any)["mode"] = "enforce"
	case cellOtherStrict:
		spec["network"].(map[string]any)["defaultMode"] = map[string]any{"egress": "enforce"}
	case cellDefaultStrict:
		spec["exec"].(map[string]any)["defaultMode"] = "enforce"
	}
	return &unstructured.Unstructured{Object: map[string]any{"apiVersion": api.SchemeGroupVersion.String(), "kind": "SandboxPolicy", "metadata": map[string]any{"name": "test", "namespace": "ns", "uid": "policy-uid", "generation": int64(1)}, "spec": spec}}
}

// start is an agent start: a new fence incarnation, controller and native
// engine over the same row and the same cgroup.
func (g *releaseRig) start() {
	g.t.Helper()
	g.kernel.live += 100
	m := &ExecFenceManager{kernel: g.kernel, validator: heldCensus{&g.held}, pods: map[uint64]restartfence.PodRef{}, bindings: map[uint64]fenceBinding{}, scope: map[uint64]bool{}}
	m.open = func(b sandboxpolicy.Binding) (*FenceCgroups, error) {
		return &FenceCgroups{PodID: 10, ContainerID: b.CgroupID}, nil
	}
	routes := &routeBackend{guard: m}
	if g.routes != nil {
		routes.gen, routes.withdrawn = g.routes.gen, g.routes.withdrawn
	}
	m.SetAttester(routes)
	sections, err := sandboxpolicy.NewSectionBackend(routes, nil, nil)
	if err != nil {
		g.t.Fatal(err)
	}
	g.fence, g.routes, g.status = m, routes, &capturingStatusWriter{}
	g.c, err = sandboxpolicy.NewController(g.client, sections.WithNetwork(networkBackend{}, nil), nil, g.status, sandboxpolicy.Options{Node: api.NodeReference{Name: "node", UID: "node-uid"}, AgentNamespace: "agent", ExecFence: rigFence{m, g}, ExecHoldGrace: g.hold, Now: func() time.Time { return g.now }})
	if err != nil {
		g.t.Fatal(err)
	}
}

func (g *releaseRig) edit(plan string) {
	g.t.Helper()
	if _, err := g.client.Resource(sandboxpolicy.PolicyGVR).Namespace("ns").Update(g.t.Context(), releasePolicy(plan), metav1.UpdateOptions{}); err != nil {
		g.t.Fatal(err)
	}
}

// refresh runs n refreshes a retry backoff apart.
func (g *releaseRig) refresh(n int) {
	for range n {
		g.now = g.now.Add(10 * time.Minute)
		_ = g.c.Refresh(g.t.Context(), func(context.Context, func(sandboxpolicy.Binding) bool) ([]sandboxpolicy.Binding, error) {
			return []sandboxpolicy.Binding{g.b}, nil
		})
	}
}

// heldRefresh is one refresh whose census holds the pod.
func (g *releaseRig) heldRefresh() { g.held = true; g.refresh(1); g.held = false }

// child is the row's child as "mode/owner": owner us, dead or none.
func (g *releaseRig) child() string {
	c := g.kernel.child()
	if c == nil {
		return "none"
	}
	owner := "unbound"
	if c.Owner == g.kernel.live {
		owner = "us"
	} else if c.Owner != 0 {
		owner = "dead"
	}
	return map[restartfence.Mode]string{restartfence.Off: "off", restartfence.Audit: "audit", restartfence.Strict: "strict"}[c.Mode] + "/" + owner
}

// denied: the container runs no exec at all: its child is Strict and not
// bound to the live agent. For a bound one the fence defers to IG's route,
// and a withdrawn route allows every exec unevaluated.
func (g *releaseRig) denied() bool {
	c := g.kernel.child()
	return c != nil && c.Mode == restartfence.Strict && c.Owner != g.kernel.live
}

// outcome is what an exec in the container meets: denied by the fence,
// judged by IG's live route, or unchecked.
func (g *releaseRig) outcome() string {
	switch {
	case g.denied():
		return "denied"
	case g.routes.live && !g.routes.withdrawn:
		return "judged"
	}
	return "unchecked"
}

func (g *releaseRig) condition(name string) metav1.Condition {
	for _, c := range g.status.got.Status.Conditions {
		if c.Type == name {
			return c
		}
	}
	return metav1.Condition{}
}

func (g *releaseRig) ready() metav1.Condition { return g.condition("Ready") }

// releaseState brings a container to a child state. want is the row right
// before the table's plan. setup ends with the route live.
type releaseState struct {
	name, want string
	// restarts: the state is found by an agent start, so the first census is
	// the one that meets the plan.
	restarts bool
	start    string // the policy at the first census
	// impossible: why the state has no live route ("" it can).
	impossible string
	// hold: the exec policy is removed first, so the setup and the plan
	// meet an allow-all Audit hold, over a container with Audit history.
	hold  bool
	setup func(*releaseRig)
}

// strengthen fails an Audit to Strict switch after the fence strengthened
// the child, with a rollback that cannot attest.
func strengthen(g *releaseRig) {
	g.refresh(1)
	g.routes.refuse = errors.New("IG refused the publication")
	g.edit(cellStrict)
	g.refresh(1)
}

func refenced(g *releaseRig) {
	strengthen(g)
	if _, err := g.kernel.RefenceChild(g.kernel.row.PodRef, restartfence.ChildRef{}); err != nil {
		g.t.Fatal(err)
	}
	g.refresh(1)
}

// adoptedUnreleased: this agent's Audit route committed over a previous
// agent's Strict child, and the fence step did not release it.
func adoptedUnreleased(notReleased func(*releaseRig)) func(*releaseRig) {
	return func(g *releaseRig) {
		g.refresh(1)
		g.start()
		g.edit(cellAudit)
		notReleased(g)
		if !g.routes.live || !g.routes.audit {
			g.t.Fatal("setup left no committed Audit route")
		}
	}
}

func attestFails(g *releaseRig) { g.routes.attestErr = errors.New("route not attested"); g.refresh(1) }

var releaseStates = []releaseState{
	{name: "strict adopted, audit route not attested", want: "strict/dead", start: cellStrict, setup: adoptedUnreleased(attestFails)},
	{name: "strict adopted, audit route before a census", want: "strict/dead", start: cellStrict, setup: adoptedUnreleased((*releaseRig).heldRefresh)},
	// A new agent, whose custody knows no class for the route.
	{name: "audit first outcome unknown", impossible: "IG latches the session, so nothing is published on it again", want: "none", start: cellAudit, setup: func(g *releaseRig) {
		g.start()
		g.routes.unknownFirst = true
		g.heldRefresh()
	}},
	{name: "strict bound", want: "strict/us", start: cellStrict, setup: func(g *releaseRig) { g.refresh(1) }},
	{name: "strengthened bound", want: "strict/us", start: cellAudit, setup: strengthen},
	{name: "strengthened unbound", want: "strict/unbound", start: cellAudit, setup: refenced},
	{name: "strengthened unbound, held", want: "strict/unbound", start: cellAudit, hold: true, setup: func(g *releaseRig) {
		g.refresh(1)
		g.edit(cellNone)
		refenced(g)
		g.routes.census = sandboxpolicy.ExecStrictCensus{Tainted: 1}
	}},
	{name: "strict dead agent", want: "strict/dead", start: cellStrict, restarts: true},
	{name: "off never exec", want: "none", start: cellNone, setup: func(g *releaseRig) { g.refresh(1) }},
	{name: "off released", want: "off/unbound", start: cellAudit, setup: func(g *releaseRig) {
		refenced(g)
		g.edit(cellAudit)
		g.refresh(1)
		g.heldRefresh()
	}},
	{name: "off released, known withdrawn", impossible: "IG withdrew it before the release", want: "off/unbound", start: cellAudit, setup: func(g *releaseRig) {
		refenced(g)
		g.routes.withdrawn = true
		g.refresh(1) // the rollback reads the withdrawal
		g.edit(cellAudit)
		g.refresh(1)
		g.heldRefresh()
	}},
	{name: "off withdrawn", impossible: "IG withdraws the cgroup with the exec plan and refuses it for the container's life", want: "none", start: cellAudit, setup: func(g *releaseRig) { g.refresh(1); g.edit(cellNone); g.refresh(2) }},
	{name: "audit released", want: "audit/unbound", start: cellAudit, setup: func(g *releaseRig) {
		refenced(g)
		g.edit(cellAudit)
		g.refresh(2)
	}},
	{name: "audit released bound", want: "audit/us", start: cellAudit, setup: func(g *releaseRig) {
		refenced(g)
		g.edit(cellAudit)
		g.refresh(2)
		g.routes.refuse, g.routes.attestErr = nil, nil
		g.refresh(1)
	}},
	{name: "audit released lost", impossible: "its route is gone by definition", want: "audit/unbound", start: cellAudit, setup: func(g *releaseRig) {
		refenced(g)
		g.edit(cellAudit)
		g.refresh(2)
		// The engine retired the route's record: its custody ends too.
		g.routes.release()
		g.routes.live, g.routes.withdrawn = false, true
	}},
	{name: "off released none", impossible: "as off withdrawn", want: "none", start: cellAudit, setup: func(g *releaseRig) {
		refenced(g)
		g.edit(cellNone)
		g.refresh(2)
	}},
	{name: "audit withdrawn", impossible: "as off withdrawn", want: "audit/unbound", start: cellAudit, setup: func(g *releaseRig) {
		g.refresh(1)
		g.edit(cellNone)
		g.refresh(2)
		g.edit(cellAudit)
		g.refresh(1)
	}},
	{name: "audit dead agent", want: "audit/dead", start: cellAudit, restarts: true},
	{name: "audit no census yet", want: "none", start: cellAudit, setup: (*releaseRig).heldRefresh},
	{name: "audit bound", want: "audit/us", start: cellAudit, setup: func(g *releaseRig) { g.refresh(1) }},
}

// run brings the container to s, withdraws its route (gone), applies plan
// and settles. held: how many times the agent's first census is held.
func (s releaseState) run(t *testing.T, plan string, gone bool, held int) (*releaseRig, string) {
	t.Helper()
	g := newReleaseRig(t, s.start)
	if s.hold {
		g = newHoldRig(t, s.start, 48*time.Hour)
	}
	if s.restarts {
		g.refresh(2)
		g.start()
	} else {
		for range held {
			g.heldRefresh()
		}
		s.setup(g)
	}
	start := g.child()
	g.routes.refuse, g.routes.attestErr = nil, nil
	if gone {
		g.routes.withdrawn = true
	}
	g.edit(plan)
	for range held {
		if s.restarts {
			g.heldRefresh()
		}
	}
	g.refresh(5)
	return g, start
}

// saysDenied: the status says that execs are denied now, not that none is,
// or that a later outage or agent restart would deny them.
func saysDenied(message string) bool {
	message = strings.NewReplacer("no exec in it is denied", "", "(an agent outage denies every exec in it)", "", "an agent restart before then denies every exec in it", "").Replace(message)
	return strings.Contains(message, "denied") || strings.Contains(message, "denies")
}

// releaseCell is what a cell ends in: the child, what an exec meets
// (releaseRig.outcome), Ready's status and reason, and how the status's
// "denied" differs from the outcome:
//   - vague: every exec is denied and the status does not say so: this
//     agent's Strict route withdrawn by IG under an unchanged plan;
//     origin/main does the same (b4da1318), so it is pinned, not claimed
//     right.
//   - hedged: unchecked, and the status says denied or unchecked: the child
//     is Strict and bound to a route IG withdrew.
type releaseCell struct{ child, outcome, ready, note string }

// releaseCells by state, then plan, then route (live, gone). A state with
// no live route has one cell per plan. The first census, ok or held once
// or twice, never changes a cell, except a terminalReady cell after an
// agent restart.
var releaseCells = map[string]map[string][]releaseCell{
	"strict adopted, audit route not attested": {
		cellAudit:  {{"audit/us", "judged", "True/Reconciled", ""}, {"strict/dead", "denied", "False/ProtectionUnconfirmed", ""}},
		cellNone:   {{"none", "unchecked", "True/Reconciled", ""}, {"none", "unchecked", "True/Reconciled", ""}},
		cellStrict: {{"strict/us", "judged", "True/Reconciled", ""}, {"strict/dead", "denied", "False/ProtectionUnconfirmed", ""}},
	},
	"strict adopted, audit route before a census": {
		cellAudit:  {{"audit/us", "judged", "True/Reconciled", ""}, {"strict/dead", "denied", "False/ProtectionUnconfirmed", ""}},
		cellNone:   {{"none", "unchecked", "True/Reconciled", ""}, {"none", "unchecked", "True/Reconciled", ""}},
		cellStrict: {{"strict/us", "judged", "True/Reconciled", ""}, {"strict/dead", "denied", "False/ProtectionUnconfirmed", ""}},
	},
	"audit first outcome unknown": {
		cellAudit:  {{"audit/unbound", "unchecked", "False/ProtectionUnconfirmed", ""}},
		cellNone:   {{"none", "unchecked", "True/Reconciled", ""}},
		cellStrict: {{"strict/unbound", "denied", "False/ProtectionUnconfirmed", ""}},
	},
	"strict bound": {
		cellAudit:  {{"audit/us", "judged", "True/Reconciled", ""}, {"strict/unbound", "denied", "False/ProtectionUnconfirmed", ""}},
		cellNone:   {{"none", "unchecked", "True/Reconciled", ""}, {"none", "unchecked", "True/Reconciled", ""}},
		cellStrict: {{"strict/us", "judged", "True/Reconciled", ""}, {"strict/unbound", "denied", "False/ProtectionUnconfirmed", "vague"}},
	},
	"strengthened bound": {
		cellAudit:  {{"audit/us", "judged", "True/Reconciled", ""}, {"audit/unbound", "unchecked", "False/ProtectionUnconfirmed", ""}},
		cellNone:   {{"none", "unchecked", "True/Reconciled", ""}, {"none", "unchecked", "True/Reconciled", ""}},
		cellStrict: {{"strict/us", "judged", "True/Reconciled", ""}, {"strict/us", "unchecked", "False/ProtectionUnconfirmed", "hedged"}},
	},
	"strengthened unbound": {
		cellAudit:  {{"audit/us", "judged", "True/Reconciled", ""}, {"audit/unbound", "unchecked", "False/ProtectionUnconfirmed", ""}},
		cellNone:   {{"none", "unchecked", "True/Reconciled", ""}, {"none", "unchecked", "True/Reconciled", ""}},
		cellStrict: {{"strict/us", "judged", "True/Reconciled", ""}, {"strict/unbound", "denied", "False/ProtectionUnconfirmed", ""}},
	},
	// No exec policy, or an ineligible Strict one: the allow-all hold.
	"strengthened unbound, held": {
		cellAudit:  {{"audit/us", "judged", "True/Reconciled", ""}, {"audit/unbound", "unchecked", "False/ProtectionUnconfirmed", ""}},
		cellNone:   {{"audit/us", "judged", "True/Reconciled", ""}, {"audit/unbound", "unchecked", "False/ProtectionUnconfirmed", ""}},
		cellStrict: {{"audit/us", "judged", "False/ExecModeSwitchRestartRequired", ""}, {"strict/unbound", "denied", "False/ProtectionUnconfirmed", ""}},
	},
	"strict dead agent": {
		cellAudit:  {{"audit/us", "judged", "True/Reconciled", ""}, {"strict/unbound", "denied", "False/ProtectionUnconfirmed", ""}},
		cellNone:   {{"none", "unchecked", "True/Reconciled", ""}, {"none", "unchecked", "True/Reconciled", ""}},
		cellStrict: {{"strict/us", "judged", "True/Reconciled", ""}, {"strict/unbound", "denied", "False/ProtectionUnconfirmed", ""}},
	},
	"off never exec": {
		cellAudit:  {{"audit/us", "judged", "True/Reconciled", ""}, {"audit/unbound", "unchecked", "False/ProtectionUnconfirmed", ""}},
		cellNone:   {{"none", "unchecked", "True/Reconciled", ""}, {"none", "unchecked", "True/Reconciled", ""}},
		cellStrict: {{"strict/us", "judged", "True/Reconciled", ""}, {"strict/unbound", "denied", "False/ProtectionUnconfirmed", ""}},
	},
	"off released": {
		cellAudit:  {{"audit/us", "judged", "True/Reconciled", ""}, {"audit/unbound", "unchecked", "False/ProtectionUnconfirmed", ""}},
		cellNone:   {{"none", "unchecked", "True/Reconciled", ""}, {"none", "unchecked", "True/Reconciled", ""}},
		cellStrict: {{"strict/us", "judged", "True/Reconciled", ""}, {"audit/unbound", "unchecked", "False/ProtectionUnconfirmed", ""}},
	},
	"off released, known withdrawn": {
		cellAudit:  {{"audit/unbound", "unchecked", "False/ProtectionUnconfirmed", ""}},
		cellNone:   {{"none", "unchecked", "True/Reconciled", ""}},
		cellStrict: {{"strict/unbound", "denied", "False/ProtectionUnconfirmed", ""}},
	},
	"off withdrawn": {
		cellAudit:  {{"audit/unbound", "unchecked", "False/ProtectionUnconfirmed", ""}},
		cellNone:   {{"none", "unchecked", "True/Reconciled", ""}},
		cellStrict: {{"strict/unbound", "denied", "False/ProtectionUnconfirmed", ""}},
	},
	"audit released": {
		cellAudit:  {{"audit/us", "judged", "True/Reconciled", ""}, {"audit/unbound", "unchecked", "False/ProtectionUnconfirmed", ""}},
		cellNone:   {{"none", "unchecked", "True/Reconciled", ""}, {"none", "unchecked", "True/Reconciled", ""}},
		cellStrict: {{"strict/us", "judged", "True/Reconciled", ""}, {"audit/unbound", "unchecked", "False/ProtectionUnconfirmed", ""}},
	},
	"audit released bound": {
		cellAudit:  {{"audit/us", "judged", "True/Reconciled", ""}, {"audit/unbound", "unchecked", "False/ProtectionUnconfirmed", ""}},
		cellNone:   {{"none", "unchecked", "True/Reconciled", ""}, {"none", "unchecked", "True/Reconciled", ""}},
		cellStrict: {{"strict/us", "judged", "True/Reconciled", ""}, {"strict/us", "unchecked", "False/ProtectionUnconfirmed", "hedged"}},
	},
	"audit released lost": {
		cellAudit:  {{"audit/unbound", "unchecked", "False/ProtectionUnconfirmed", ""}},
		cellNone:   {{"none", "unchecked", "True/Reconciled", ""}},
		cellStrict: {{"strict/unbound", "denied", "False/ProtectionUnconfirmed", ""}},
	},
	"off released none": {
		cellAudit:  {{"audit/unbound", "unchecked", "False/ProtectionUnconfirmed", ""}},
		cellNone:   {{"none", "unchecked", "True/Reconciled", ""}},
		cellStrict: {{"strict/unbound", "denied", "False/ProtectionUnconfirmed", ""}},
	},
	"audit withdrawn": {
		cellAudit:  {{"audit/unbound", "unchecked", "False/ProtectionUnconfirmed", ""}},
		cellNone:   {{"none", "unchecked", "True/Reconciled", ""}},
		cellStrict: {{"strict/unbound", "denied", "False/ProtectionUnconfirmed", ""}},
	},
	"audit dead agent": {
		cellAudit:  {{"audit/us", "judged", "True/Reconciled", ""}, {"audit/unbound", "unchecked", "False/ProtectionUnconfirmed", ""}},
		cellNone:   {{"none", "unchecked", "True/Reconciled", ""}, {"none", "unchecked", "True/Reconciled", ""}},
		cellStrict: {{"strict/us", "judged", "True/Reconciled", ""}, {"strict/unbound", "denied", "False/ProtectionUnconfirmed", ""}},
	},
	"audit no census yet": {
		cellAudit:  {{"audit/us", "judged", "True/Reconciled", ""}, {"audit/unbound", "unchecked", "False/ProtectionUnconfirmed", ""}},
		cellNone:   {{"none", "unchecked", "True/Reconciled", ""}, {"none", "unchecked", "True/Reconciled", ""}},
		cellStrict: {{"strict/us", "judged", "True/Reconciled", ""}, {"audit/unbound", "unchecked", "False/ProtectionUnconfirmed", ""}},
	},
	"audit bound": {
		cellAudit:  {{"audit/us", "judged", "True/Reconciled", ""}, {"audit/unbound", "unchecked", "False/ProtectionUnconfirmed", ""}},
		cellNone:   {{"none", "unchecked", "True/Reconciled", ""}, {"none", "unchecked", "True/Reconciled", ""}},
		cellStrict: {{"strict/us", "judged", "True/Reconciled", ""}, {"audit/unbound", "unchecked", "False/ProtectionUnconfirmed", ""}},
	},
}

// terminalReady: the gone cells, by state and plan, whose only unconfirmed
// cause is the terminal exec binding (IG withdrew the route): Ready reads
// ExecBindingTerminal in place of the cell's ProtectionUnconfirmed. After an
// agent restart only without a held census: a held census is a cause of its
// own. A cell left out keeps another cause (an earlier unconfirmed state
// that nothing attested since, a kept Strict child, an outcome unknown).
var terminalReady = map[string]bool{
	"audit dead agent/audit":                             true,
	"audit dead agent/audit, exec rule enforce":          true,
	"audit dead agent/audit, network enforce":            true,
	"audit dead agent/strict":                            true,
	"audit first outcome unknown/audit, network enforce": true,
	"audit first outcome unknown/strict":                 true,
	"audit released lost/audit, network enforce":         true,
	"audit released lost/strict":                         true,
	"audit withdrawn/audit":                              true,
	"audit withdrawn/audit, exec rule enforce":           true,
	"audit withdrawn/audit, network enforce":             true,
	"audit withdrawn/strict":                             true,
	"off never exec/audit":                               true,
	"off never exec/audit, exec rule enforce":            true,
	"off never exec/audit, network enforce":              true,
	"off never exec/strict":                              true,
	"off released none/audit":                            true,
	"off released none/audit, exec rule enforce":         true,
	"off released none/audit, network enforce":           true,
	"off released none/strict":                           true,
	"off withdrawn/audit":                                true,
	"off withdrawn/audit, exec rule enforce":             true,
	"off withdrawn/audit, network enforce":               true,
	"off withdrawn/strict":                               true,
	"strengthened unbound, held/audit":                   true,
	"strengthened unbound, held/audit, network enforce":  true,
	"strict dead agent/audit, exec rule enforce":         true,
	"strict dead agent/strict":                           true,
}

// The release and adoption state machine (review round 26): each child
// state, met by each plan, with its route live or withdrawn by IG, after a
// first census that committed or was held. An Audit policy with an enforce
// override has the cells of its exec class.
func TestExecFenceReleaseTable(t *testing.T) {
	class := map[string]string{cellRuleStrict: cellStrict, cellOtherStrict: cellAudit}
	for _, s := range releaseStates {
		for _, plan := range []string{cellAudit, cellNone, cellStrict, cellRuleStrict, cellOtherStrict} {
			cells := releaseCells[s.name][cmp.Or(class[plan], plan)]
			if want := 2; len(cells) != want && (s.impossible == "" || len(cells) != 1) {
				t.Fatalf("%s, %s: %d cells", s.name, plan, len(cells))
			}
			for i, want := range cells {
				gone := i == 1 || s.impossible != ""
				if class[plan] != "" && want.note == "vague" {
					want.note = "" // vague only under an unchanged plan: this one is an edit
				}
				for held := range 3 {
					want := want
					if gone && terminalReady[s.name+"/"+plan] && (!s.restarts || held == 0) {
						want.ready = "False/" + sandboxpolicy.ExecBindingTerminal
					}
					t.Run(fmt.Sprintf("%s/%s/gone=%v/held=%d", s.name, plan, gone, held), func(t *testing.T) {
						g, start := s.run(t, plan, gone, held)
						if start != s.want {
							t.Fatalf("setup left child %s, want %s", start, s.want)
						}
						r := g.ready()
						got := releaseCell{g.child(), g.outcome(), string(r.Status) + "/" + r.Reason, ""}
						switch says := saysDenied(r.Message); {
						case says && got.outcome != "denied":
							got.note = "hedged"
						case !says && got.outcome == "denied":
							got.note = "vague"
						}
						if got != want {
							t.Fatalf("got %+v, want %+v: %s", got, want, r.Message)
						}
						if e := g.status.got.Status.Error; got.outcome == "denied" && strings.Contains(e, "keeps its Audit exec route") {
							t.Fatalf("every exec is denied, and the error says the Audit route serves: %s", e)
						}
						if e := g.condition(sandboxpolicy.ExecStrictEligible); e.Status == metav1.ConditionTrue {
							t.Fatalf("not switched, and ExecStrictEligible is True: %s", e.Message)
						}
					})
				}
			}
		}
	}
}

// PR 1297 review: an Audit hold's allow-all plan is no Audit request. The
// Strict policy is back and eligible, the fence strengthens the child, IG
// refuses the publication and the rollback cannot attest; the container then
// reads Audit history, so the hold stays. The child stays Strict while the
// Strict policy is selected and the status says what it denies; an edit to
// Audit releases it.
func TestExecFenceHeldStrictNeverReleased(t *testing.T) {
	for _, plan := range []string{cellStrict, cellRuleStrict, cellDefaultStrict} {
		for _, withdrawn := range []bool{false, true} {
			for _, unbound := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/withdrawn=%v/unbound=%v", plan, withdrawn, unbound), func(t *testing.T) {
					g := newHoldRig(t, cellAudit, 48*time.Hour)
					g.refresh(1)
					g.edit(cellNone)
					if unbound {
						refenced(g)
					} else {
						strengthen(g)
					}
					g.edit(plan)
					g.routes.withdrawn = withdrawn
					g.routes.census = sandboxpolicy.ExecStrictCensus{Tainted: 1}
					for n := range 4 {
						g.refresh(1)
						r := g.ready()
						if c := g.kernel.child(); c.Mode != restartfence.Strict || r.Status != metav1.ConditionFalse || strings.Contains(r.Message, "held allow-all") {
							t.Fatalf("refresh %d: child %s, status %s %s: %s", n, g.child(), r.Status, r.Reason, r.Message)
						}
						if (withdrawn || unbound) && (!saysDenied(r.Message) || !strings.Contains(r.Message, "restart the container")) {
							t.Fatalf("refresh %d: child %s, the status does not say what is denied: %s", n, g.child(), r.Message)
						}
					}
					if !withdrawn && !unbound {
						return // bound over a live route: only its rollback binds it Audit
					}
					g.edit(cellAudit)
					g.refresh(2)
					if c := g.kernel.child(); c.Mode != restartfence.Audit {
						t.Fatalf("Audit edit: child %s, want released", g.child())
					}
				})
			}
		}
	}
}

// PR 1297 review: a Strict edit over an unbound Strict child (every exec
// denied) whose binding cannot be read: unknown, never a kept Audit policy.
func TestExecFenceStrictEditChildUnread(t *testing.T) {
	g := newReleaseRig(t, cellStrict)
	adoptedUnreleased(attestFails)(g)
	g.edit(cellStrict)
	g.unread = true
	for range 2 {
		g.refresh(1)
		r := g.ready()
		if !g.denied() || r.Status != metav1.ConditionFalse || strings.Contains(r.Message, "keeps its last-good Audit") || strings.Contains(r.Message, "keep their last-good Audit") || strings.Contains(r.Message, "last-good Audit exec policy enforced") || !strings.Contains(r.Message, "the fence may deny every exec in them") {
			t.Fatalf("child %s, status %s %s: %s", g.child(), r.Status, r.Reason, r.Message)
		}
	}
	g.unread = false
	g.refresh(1)
	if r := g.ready(); !g.denied() || !strings.Contains(r.Message, "denies every exec in them") {
		t.Fatalf("read again: child %s: %s", g.child(), r.Message)
	}
}

// A previous agent's Strict child met first by a held census under a Strict
// plan (its route published native-only), then by an edit to Audit: a known
// limit, denied until the container restarts, and the status says so.
func TestExecFenceReleaseHeldStrictThenAudit(t *testing.T) {
	for held := 1; held <= 2; held++ {
		g := newReleaseRig(t, cellStrict)
		g.refresh(1)
		g.start()
		for range held {
			g.heldRefresh()
		}
		g.edit(cellAudit)
		for n := range 4 {
			g.refresh(1)
			// Never adopted: this agent's route is Strict, so no Audit
			// commit releases the child.
			if r := g.ready(); g.child() != "strict/dead" || !saysDenied(r.Message) || strings.Contains(r.Message, "until the release after the Audit commit") || r.Status != metav1.ConditionFalse {
				t.Fatalf("held %d, refresh %d: child %s, status %s %s: %s", held, n, g.child(), r.Status, r.Reason, r.Message)
			}
		}
	}
}

// This agent's Audit route over a previous agent's Strict child commits and
// fails its health check: every exec stays denied and the status says so,
// until the route attests and the child is released.
func TestExecFenceReleaseAdoptedUnhealthy(t *testing.T) {
	g := newReleaseRig(t, cellStrict)
	g.refresh(1)
	g.start()
	g.edit(cellAudit)
	g.routes.attestErr = errors.New("route not attested")
	for range 3 {
		g.refresh(1)
		if r := g.ready(); g.child() != "strict/dead" || !g.routes.live || !saysDenied(r.Message) || r.Status != metav1.ConditionFalse {
			t.Fatalf("child %s, status %s %s: %s", g.child(), r.Status, r.Reason, r.Message)
		}
	}
	g.routes.attestErr = nil
	g.refresh(3)
	if r := g.ready(); g.child() != "audit/us" || r.Status != metav1.ConditionTrue {
		t.Fatalf("healed: child %s, status %s %s: %s", g.child(), r.Status, r.Reason, r.Message)
	}
}

// A Strict edit over an Audit child that a failed attestation left unbound:
// never reported eligible while the route does not attest, never denied,
// and switched once it does.
func TestExecFenceStrictEditOverUnboundAudit(t *testing.T) {
	g := newReleaseRig(t, cellAudit)
	g.refresh(1)
	g.routes.attestErr = errors.New("route not attested")
	g.refresh(1)
	if g.child() != "audit/unbound" {
		t.Fatalf("setup left child %s", g.child())
	}
	g.edit(cellStrict)
	for range 3 {
		g.refresh(1)
		e := g.condition(sandboxpolicy.ExecStrictEligible)
		if r := g.ready(); g.child() != "audit/unbound" || r.Status != metav1.ConditionFalse || e.Status != metav1.ConditionUnknown || !strings.Contains(e.Message, "route not attested") {
			t.Fatalf("child %s, Ready %s, ExecStrictEligible %s: %s", g.child(), r.Status, e.Status, e.Message)
		}
	}
	g.routes.attestErr = nil
	g.refresh(1)
	if r := g.ready(); g.child() != "strict/us" || r.Status != metav1.ConditionTrue {
		t.Fatalf("healed: child %s, status %s %s: %s", g.child(), r.Status, r.Reason, r.Message)
	}
}

// An Audit container whose first censuses were held (its route published
// native-only, no fence child), then a Strict edit: the first child is
// Audit like the committed route, never Strict and unbound.
func TestExecFenceHeldCensusThenStrict(t *testing.T) {
	for held := 1; held <= 2; held++ {
		start := func(t *testing.T) *releaseRig {
			g := newReleaseRig(t, cellAudit)
			for range held {
				g.heldRefresh()
			}
			if g.child() != "none" || !g.routes.live {
				t.Fatalf("setup left child %s, route live %v", g.child(), g.routes.live)
			}
			return g
		}
		// deniedSaid: every exec denied, Ready False, and the status says so.
		deniedSaid := func(t *testing.T, g *releaseRig) {
			t.Helper()
			if r := g.ready(); g.child() != "strict/unbound" || r.Status != metav1.ConditionFalse || !saysDenied(r.Message) || strings.Contains(r.Message, "last-good Audit") {
				t.Fatalf("child %s, status %s %s: %s", g.child(), r.Status, r.Reason, r.Message)
			}
			if e := g.condition(sandboxpolicy.ExecStrictEligible); e.Status == metav1.ConditionTrue {
				t.Fatalf("denied, and ExecStrictEligible is True: %s", e.Message)
			}
		}
		t.Run(fmt.Sprintf("held=%d/switches", held), func(t *testing.T) {
			g := start(t)
			g.edit(cellStrict)
			g.refresh(1)
			if g.denied() {
				t.Fatalf("child %s: every exec denied", g.child())
			}
			g.refresh(1)
			if r := g.ready(); g.child() != "strict/us" || r.Status != metav1.ConditionTrue {
				t.Fatalf("child %s, status %s %s: %s", g.child(), r.Status, r.Reason, r.Message)
			}
		})
		// Audit history: stays Audit and asks for a restart.
		t.Run(fmt.Sprintf("held=%d/tainted", held), func(t *testing.T) {
			g := start(t)
			g.routes.census = sandboxpolicy.ExecStrictCensus{Tainted: 1}
			g.edit(cellStrict)
			for range 3 {
				g.refresh(1)
				r, e := g.ready(), g.condition(sandboxpolicy.ExecStrictEligible)
				if !strings.HasPrefix(g.child(), "audit/") || r.Status != metav1.ConditionFalse || r.Reason != sandboxpolicy.ExecModeSwitchRestartRequired || !strings.Contains(r.Message, "restart them to apply Strict") || e.Status != metav1.ConditionFalse {
					t.Fatalf("child %s, Ready %s %s, ExecStrictEligible %s: %s", g.child(), r.Status, r.Reason, e.Status, r.Message)
				}
			}
		})
		// An Audit revision of unknown outcome: the route is not proven
		// Audit, so the child is Strict (R1) and the status says denied,
		// also after an edit back to Audit.
		for _, latched := range []bool{true, false} {
			t.Run(fmt.Sprintf("held=%d/unknown/latched=%v", held, latched), func(t *testing.T) {
				g := start(t)
				revised := releasePolicy(cellAudit)
				if err := unstructured.SetNestedField(revised.Object, "allow", "spec", "exec", "default"); err != nil {
					t.Fatal(err)
				}
				if _, err := g.client.Resource(sandboxpolicy.PolicyGVR).Namespace("ns").Update(t.Context(), revised, metav1.UpdateOptions{}); err != nil {
					t.Fatal(err)
				}
				g.routes.unknown, g.routes.unknownPending = latched, !latched
				g.heldRefresh()
				if !g.fence.native[fenceBindingID(g.b)].maybeAudit {
					t.Fatal("setup left no unknown outcome")
				}
				// IG takes publications again when it latched nothing: the
				// fence refuses them over the Strict child before they reach it.
				g.routes.unknownPending = false
				for _, plan := range []string{cellStrict, cellAudit} {
					g.edit(plan)
					for range 3 {
						g.refresh(1)
						deniedSaid(t, g)
					}
				}
			})
		}
		// The container re-created in the same pod under a Strict policy:
		// a new cgroup takes nothing from the old container's Audit custody.
		t.Run(fmt.Sprintf("held=%d/recreated", held), func(t *testing.T) {
			g := start(t)
			old := fenceBindingID(g.b)
			g.b.ContainerID, g.b.CgroupID, g.b.PID = strings.Repeat("e", 64), 12, g.b.PID+1
			g.routes.live = false // the old route's custody stays
			g.edit(cellStrict)
			g.refresh(1)
			if fenceBindingID(g.b) == old || g.fence.native[old] == nil {
				t.Fatal("setup: no old Audit custody next to a new container")
			}
			if r := g.ready(); g.child() != "strict/us" || r.Status != metav1.ConditionTrue {
				t.Fatalf("child %s, status %s %s: %s", g.child(), r.Status, r.Reason, r.Message)
			}
		})
	}
}

// A previous agent's Strict child over this agent's committed Audit route,
// not released when the plan becomes Strict again: the child is bound to
// that route, Audit, once it attests, and then switches, or stays Audit for
// its history. Until then every exec is denied and the status says so.
func TestExecFenceAdoptedThenStrict(t *testing.T) {
	for name, notReleased := range map[string]func(*releaseRig){"not attested": attestFails, "before a census": (*releaseRig).heldRefresh} {
		for _, failing := range []bool{false, true} {
			for _, tainted := range []bool{false, true} {
				for held := range 3 {
					t.Run(fmt.Sprintf("%s/failing=%v/tainted=%v/held=%d", name, failing, tainted, held), func(t *testing.T) {
						g := newReleaseRig(t, cellStrict)
						adoptedUnreleased(notReleased)(g)
						if tainted {
							g.routes.census = sandboxpolicy.ExecStrictCensus{Tainted: 1}
						}
						g.edit(cellStrict)
						g.routes.attestErr = nil
						if failing {
							g.routes.attestErr = errors.New("route not attested")
							for range 3 {
								g.refresh(1)
								if r := g.ready(); g.child() != "strict/dead" || r.Status != metav1.ConditionFalse || !saysDenied(r.Message) {
									t.Fatalf("not attested: child %s, Ready %s %s: %s", g.child(), r.Status, r.Reason, r.Message)
								}
							}
							g.routes.attestErr = nil
						}
						for range held {
							g.heldRefresh()
						}
						g.refresh(2)
						r, e := g.ready(), g.condition(sandboxpolicy.ExecStrictEligible)
						if !tainted {
							if g.child() != "strict/us" || r.Status != metav1.ConditionTrue {
								t.Fatalf("child %s, Ready %s %s: %s", g.child(), r.Status, r.Reason, r.Message)
							}
							return
						}
						if g.child() != "audit/us" || r.Status != metav1.ConditionFalse || saysDenied(r.Message) || !strings.Contains(r.Message, "restart them to apply Strict") || e.Status != metav1.ConditionFalse {
							t.Fatalf("child %s, Ready %s %s, ExecStrictEligible %s: %s", g.child(), r.Status, r.Reason, e.Status, r.Message)
						}
					})
				}
			}
		}
	}
}

// A child this agent strengthened may be over a route IG switched to Strict
// (R1), so BindCommittedAudit never weakens it, also when the route attests.
func TestExecFenceBindNeverWeakensStrengthened(t *testing.T) {
	g := newReleaseRig(t, cellAudit)
	refenced(g)
	g.routes.attestErr = nil
	if err := g.fence.BindCommittedAudit(t.Context(), g.b); err == nil || g.child() != "strict/unbound" {
		t.Fatalf("bind: %v, child %s, want refused and strict/unbound", err, g.child())
	}
}

// changingAttester runs change while the fence waits for the attestation.
type changingAttester struct {
	*routeBackend
	change func()
}

func (a changingAttester) AttestCommittedAuditGeneration(ctx context.Context, b sandboxpolicy.Binding) (uint64, error) {
	generation, err := a.routeBackend.AttestCommittedAuditGeneration(ctx, b)
	a.change()
	return generation, err
}

// BindCommittedAudit attests outside the fence's lock: custody or an epoch
// that changed meanwhile (the route may be Strict now, R1) refuses the bind,
// for an Audit child (a move) and a Strict one (a weaken).
func TestExecFenceBindRefusedWhenChangedDuringAttestation(t *testing.T) {
	children := map[string]func(*testing.T) *releaseRig{
		"audit/unbound": func(t *testing.T) *releaseRig {
			g := newReleaseRig(t, cellAudit)
			g.refresh(1)
			attestFails(g)
			return g
		},
		"strict/dead": func(t *testing.T) *releaseRig {
			g := newReleaseRig(t, cellStrict)
			adoptedUnreleased(attestFails)(g)
			return g
		},
	}
	changes := map[string]func(*ExecFenceManager, uint64){
		"none":             func(*ExecFenceManager, uint64) {},
		"epoch":            func(m *ExecFenceManager, _ uint64) { m.nativeEpoch++ },
		"receipt":          func(m *ExecFenceManager, key uint64) { m.native[key].maybeAudit = true },
		"receipt replaced": func(m *ExecFenceManager, key uint64) { r := *m.native[key]; m.native[key] = &r },
		"receipt gone":     func(m *ExecFenceManager, key uint64) { delete(m.native, key) },
	}
	for child, setup := range children {
		for name, change := range changes {
			t.Run(child+"/"+name, func(t *testing.T) {
				g := setup(t)
				if g.child() != child {
					t.Fatalf("setup left child %s", g.child())
				}
				g.routes.attestErr = nil
				before, ran := *g.kernel.child(), false
				g.fence.SetAttester(changingAttester{g.routes, func() {
					ran = true
					g.fence.mu.Lock()
					defer g.fence.mu.Unlock()
					change(g.fence, fenceBindingID(g.b))
				}})
				err := g.fence.BindCommittedAudit(t.Context(), g.b)
				if !ran {
					t.Fatalf("the route was not attested: %v", err)
				}
				if name == "none" {
					if err != nil || g.child() != "audit/us" {
						t.Fatalf("unchanged: %v, child %s, want bound", err, g.child())
					}
					return
				}
				if err == nil || *g.kernel.child() != before {
					t.Fatalf("bind %v, child %+v, want refused and unchanged %+v", err, *g.kernel.child(), before)
				}
			})
		}
	}
}

// DeniesExec is true only for a Strict child bound to no route: for a bound
// one IG's route decides.
func TestExecFenceDeniesExec(t *testing.T) {
	g := newReleaseRig(t, cellStrict)
	g.refresh(1)
	if g.child() != "strict/us" || g.fence.DeniesExec(t.Context(), g.b) {
		t.Fatalf("child %s: denies, want not for a bound Strict child", g.child())
	}
	if _, err := g.kernel.RefenceChild(g.kernel.row.PodRef, restartfence.ChildRef{}); err != nil {
		t.Fatal(err)
	}
	if g.child() != "strict/unbound" || !g.fence.DeniesExec(t.Context(), g.b) {
		t.Fatalf("child %s: does not deny, want an unbound Strict child to", g.child())
	}
	a := newReleaseRig(t, cellAudit)
	a.refresh(1)
	if a.child() != "audit/us" || a.fence.DeniesExec(t.Context(), a.b) {
		t.Fatalf("child %s: denies, want not for Audit", a.child())
	}
}
