package sandboxpolicy

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"k8s.io/apimachinery/pkg/types"
)

func prestartBinding() Binding {
	b := binding()
	b.Runtime, b.ContainerID, b.CgroupPath, b.PID, b.MountNamespace = "containerd", strings.Repeat("c", 64), "/kubepods/pod/c", 42, 4026531999
	return b
}

func startedController(t *testing.T) (*Controller, *fakeBackend, *fakeWriter) {
	t.Helper()
	c, b, w, _ := setup(t, policy("policy", "ns"))
	if err := c.InitialSync(context.Background()); err != nil {
		t.Fatal(err)
	}
	return c, b, w
}

// TestS8aBindStartingConfirmsWithoutStatusWrite: a committed exec route is
// confirmed; the binding is owned at the plan's revision; no status write
// happens during the hold.
func TestS8aBindStartingConfirmsWithoutStatusWrite(t *testing.T) {
	c, b, w := startedController(t)
	writes := len(w.reports)
	w.reports = map[string]*api.SandboxPolicyNodeStatus{}
	res, err := c.BindStarting(context.Background(), prestartBinding(), time.Now().Add(time.Second))
	if err != nil || !res.Confirmed {
		t.Fatalf("BindStarting = %+v, %v", res, err)
	}
	key := bindingKey(prestartBinding())
	if _, ok := b.plans[key]; !ok || b.replacements != 1 {
		t.Fatalf("backend plans %v, replacements %d", b.plans, b.replacements)
	}
	if _, ok := c.bindings[key]; !ok {
		t.Fatal("binding not kept in the controller's bindings")
	}
	if len(w.reports) != 0 {
		t.Fatalf("status written during the hold (%d before): %v", writes, w.reports)
	}
}

// TestS8aBindStartingLockDeadline: while a refresh holds the controller lock
// BindStarting gives up at its deadline, without touching the backend.
func TestS8aBindStartingLockDeadline(t *testing.T) {
	c, b, _ := startedController(t)
	c.mu.Lock()
	defer c.mu.Unlock()
	start := time.Now()
	res, err := c.BindStarting(context.Background(), prestartBinding(), start.Add(30*time.Millisecond))
	if err == nil || res.Confirmed || !strings.Contains(err.Error(), "work deadline") {
		t.Fatalf("BindStarting = %+v, %v", res, err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("BindStarting overran its deadline: %v", elapsed)
	}
	if b.replacements != 0 {
		t.Fatal("backend touched without the lock")
	}
}

// TestS8aBindStartingRefusals: every fault is an error with an unconfirmed
// result: a backend failure, unconfirmed protection, a refused fence census
// (S8b), a stopped controller, a broken configuration, an incomplete binding and a
// container bound with another identity.
func TestS8aBindStartingRefusals(t *testing.T) {
	deadline := func() time.Time { return time.Now().Add(time.Second) }
	cases := map[string]func(*Controller, *fakeBackend) Binding{
		"backend fails": func(_ *Controller, b *fakeBackend) Binding { b.fail = true; return prestartBinding() },
		"unconfirmed":   func(_ *Controller, b *fakeBackend) Binding { b.protectionUnconfirmed = true; return prestartBinding() },
		"fence census refused": func(c *Controller, b *fakeBackend) Binding {
			c.options.ExecFence = &reconcileFenceProbe{backend: b, preparePodError: errors.New("pod row stale")}
			return prestartBinding()
		},
		"stopped": func(c *Controller, _ *fakeBackend) Binding { c.stopped.Store(true); return prestartBinding() },
		"config": func(c *Controller, _ *fakeBackend) Binding {
			c.configError = errors.New("list failed")
			return prestartBinding()
		},
		"incomplete": func(*Controller, *fakeBackend) Binding { x := prestartBinding(); x.CgroupID = 0; return x },
		"other identity": func(c *Controller, _ *fakeBackend) Binding {
			old := prestartBinding()
			old.PID = 41
			c.bindings[bindingKey(old)] = old
			return prestartBinding()
		},
	}
	for name, prepare := range cases {
		t.Run(name, func(t *testing.T) {
			c, b, _ := startedController(t)
			x := prepare(c, b)
			res, err := c.BindStarting(context.Background(), x, deadline())
			if err == nil || res.Confirmed {
				t.Fatalf("BindStarting = %+v, %v", res, err)
			}
			if name == "fence census refused" && b.replacements != 0 {
				t.Fatalf("published without a committed census: %d", b.replacements)
			}
		})
	}
}

// TestS8aBindStartingCapacityReason: a section refusal carries its Ready
// reason (OD-4: Audit over capacity is admitted with it).
func TestS8aBindStartingCapacityReason(t *testing.T) {
	c, b, _ := startedController(t)
	b.fail, b.failErr = true, &BindingRefusedError{Section: "exec", Reason: ExecBindingCapacityExhausted, Detail: "full"}
	res, err := c.BindStarting(context.Background(), prestartBinding(), time.Now().Add(time.Second))
	if err == nil || res.Confirmed || res.Reason != ExecBindingCapacityExhausted {
		t.Fatalf("BindStarting = %+v, %v", res, err)
	}
}

// TestS8aReplaceExecReportsZeroOnRefusal: a replace that commits nothing
// reports no exec commit.
func TestS8aReplaceExecReportsZeroOnRefusal(t *testing.T) {
	c, b, _ := startedController(t)
	b.fail = true
	var exec ExecSectionResult
	if err := c.replaceExec(context.Background(), prestartBinding(), Plan{Revision: "r", Policies: []CompiledPolicy{{}}}, nil, &exec); err == nil {
		t.Fatal("a failing replace returned nil")
	}
	if exec.Committed {
		t.Fatalf("exec result %+v", exec)
	}
}

// TestS8aBindStartingNotSelected (rev-c MEDIUM-1): a container that no exec
// policy selects (an init container under "*", a sidecar outside the
// policy's container list) is NotSelected: no error, nothing bound, and the
// controller keeps no binding of it. An invalid policy in scope makes the
// selection unknown: an error, never NotSelected.
func TestS8aBindStartingNotSelected(t *testing.T) {
	initC := prestartBinding()
	initC.ContainerName, initC.Kind = "init", "init"
	sidecar := prestartBinding()
	sidecar.ContainerName = "sidecar"
	only := policy("only-app", "ns")
	only.Spec.Containers = []string{"app"}
	for name, tc := range map[string]struct {
		policy *api.SandboxPolicy
		b      Binding
	}{"init under *": {policy("policy", "ns"), initC}, "sidecar": {only, sidecar}} {
		t.Run(name, func(t *testing.T) {
			c, b, w, _ := setup(t, tc.policy)
			if err := c.InitialSync(context.Background()); err != nil {
				t.Fatal(err)
			}
			w.reports = map[string]*api.SandboxPolicyNodeStatus{}
			res, err := c.BindStarting(context.Background(), tc.b, time.Now().Add(time.Second))
			if err != nil || !res.NotSelected || res.Confirmed {
				t.Fatalf("BindStarting = %+v, %v", res, err)
			}
			if b.replacements != 0 || len(c.bindings) != 0 || len(w.reports) != 0 {
				t.Fatalf("replacements %d, bindings %v, reports %v", b.replacements, c.bindings, w.reports)
			}
		})
	}
	t.Run("ambiguous: invalid policy in scope", func(t *testing.T) {
		broken := policy("broken", "ns")
		broken.Spec.Containers = nil
		c, b, _, _ := setup(t, only, broken)
		_ = c.InitialSync(context.Background())
		res, err := c.BindStarting(context.Background(), sidecar, time.Now().Add(time.Second))
		if err == nil || res.NotSelected || res.Confirmed || b.replacements != 0 {
			t.Fatalf("BindStarting = %+v, %v (replacements %d)", res, err, b.replacements)
		}
	})
}

// failingAttest is fakeBackend whose read-only attestation fails.
type failingAttest struct{ *fakeBackend }

func (failingAttest) Attest(context.Context, Binding, string) error {
	return errors.New("route not protected")
}

func fencedController(t *testing.T) (*Controller, *fakeBackend, *reconcileFenceProbe) {
	t.Helper()
	c, b, _ := startedController(t)
	probe := &reconcileFenceProbe{backend: b}
	c.options.ExecFence = probe
	return c, b, probe
}

// TestS8bBindStartingWithFence: with the exec restart fence the bind runs
// PreparePod for this container (a Known candidate), then BeforeReplace,
// the publication and VerifyAndMove (the fence's attested handover), then a
// read-only attestation, and only then confirms.
func TestS8bBindStartingWithFence(t *testing.T) {
	c, b, probe := fencedController(t)
	attests := b.attestations
	res, err := c.BindStarting(context.Background(), prestartBinding(), time.Now().Add(time.Second))
	if err != nil || !res.Confirmed {
		t.Fatalf("BindStarting = %+v, %v", res, err)
	}
	id := prestartBinding().ContainerID
	if len(probe.podPrepared) != 1 || !probe.podPrepared[0].Known || bindingKey(probe.podPrepared[0].Binding) != bindingKey(prestartBinding()) || probe.podPrepared[0].Plan.Revision == "" {
		t.Fatalf("PreparePod candidates %+v", probe.podPrepared)
	}
	if !slices.Equal(probe.beforeReplaced, []string{id}) || !slices.Equal(probe.moved, []string{id}) || b.replacements != 1 || b.attestations != attests+1 {
		t.Fatalf("before %v, moved %v, replacements %d, attestations %d", probe.beforeReplaced, probe.moved, b.replacements, b.attestations-attests)
	}
}

// TestS8bBindStartingFenceFaults: every missed step refuses: nothing is
// published past a refused census, a refused handover leaves the binding
// unconfirmed, and a route that does not attest after the bind is marked
// unconfirmed and refenced.
func TestS8bBindStartingFenceFaults(t *testing.T) {
	t.Run("census refused", func(t *testing.T) {
		c, b, probe := fencedController(t)
		probe.preparePodError = errors.New("stale pod row")
		if res, err := c.BindStarting(context.Background(), prestartBinding(), time.Now().Add(time.Second)); err == nil || res.Confirmed || b.replacements != 0 || len(probe.beforeReplaced) != 0 {
			t.Fatalf("BindStarting = %+v, %v; replacements %d", res, err, b.replacements)
		}
	})
	t.Run("handover refused", func(t *testing.T) {
		c, _, probe := fencedController(t)
		probe.moveError = errors.New("generation not attested")
		// The manager's VerifyAndMove refences on its own failure.
		if res, err := c.BindStarting(context.Background(), prestartBinding(), time.Now().Add(time.Second)); err == nil || res.Confirmed || !c.active[bindingKey(prestartBinding())].protectionUnconfirmed {
			t.Fatalf("BindStarting = %+v, %v", res, err)
		}
	})
	t.Run("attestation after the bind fails", func(t *testing.T) {
		c, b, probe := fencedController(t)
		c.backend = failingAttest{b}
		res, err := c.BindStarting(context.Background(), prestartBinding(), time.Now().Add(time.Second))
		if err == nil || res.Confirmed || !slices.Contains(probe.refenced, prestartBinding().ContainerID) {
			t.Fatalf("BindStarting = %+v, %v; refenced %v", res, err, probe.refenced)
		}
		if !c.active[bindingKey(prestartBinding())].protectionUnconfirmed {
			t.Fatal("the binding is not marked unconfirmed")
		}
	})
	t.Run("attestation fails without the fence", func(t *testing.T) {
		c, b, _ := startedController(t)
		c.backend = failingAttest{b}
		if res, err := c.BindStarting(context.Background(), prestartBinding(), time.Now().Add(time.Second)); err == nil || res.Confirmed {
			t.Fatalf("BindStarting = %+v, %v", res, err)
		}
	})
}

// TestS8bNotSelectedPreparedOff: under the fence a container no exec policy
// selects is still put into its pod's census (an empty exec plan: Off),
// before NotSelected, so the pod's Strict fallback does not deny it; if
// that census is refused, it is an error (a Strict pod refuses it).
func TestS8bNotSelectedPreparedOff(t *testing.T) {
	sidecar := prestartBinding()
	sidecar.ContainerName = "sidecar"
	only := policy("only-app", "ns")
	only.Spec.Containers = []string{"app"}
	for _, refuse := range []bool{false, true} {
		c, b, _, _ := setup(t, only)
		if err := c.InitialSync(context.Background()); err != nil {
			t.Fatal(err)
		}
		probe := &reconcileFenceProbe{backend: b}
		if refuse {
			probe.preparePodError = errors.New("census refused")
		}
		c.options.ExecFence = probe
		res, err := c.BindStarting(context.Background(), sidecar, time.Now().Add(time.Second))
		if len(probe.podPrepared) != 1 || !probe.podPrepared[0].Known || len(probe.podPrepared[0].Plan.Policies) != 0 || !probe.podPrepared[0].Scope {
			t.Fatalf("refuse %v: PreparePod candidates %+v", refuse, probe.podPrepared)
		}
		if refuse && (err == nil || res.NotSelected) || !refuse && (err != nil || !res.NotSelected) {
			t.Fatalf("refuse %v: BindStarting = %+v, %v", refuse, res, err)
		}
		if b.replacements != 0 || len(c.bindings) != 0 {
			t.Fatalf("refuse %v: replacements %d, bindings %v", refuse, b.replacements, c.bindings)
		}
	}
}

// TestS8bMixedPodCensusIsPodLevel (rev-a MEDIUM): the census candidate's
// MayStrict, which decides the pod's fence fallback, is the pod-level
// proof: every exec policy that selects the pod, not only the container
// being bound. In a pod with an Audit policy for "app", an enforce policy
// for "sidecar" and an unselected init container, every candidate carries
// MayStrict and Scope, whatever its own class, so no PreparePod can publish
// an Audit fallback for the pod. Only a pod whose every exec policy is Audit
// proves Audit.
func TestS8bMixedPodCensusIsPodLevel(t *testing.T) {
	audit := policy("audit-app", "ns")
	audit.Spec.Mode, audit.Spec.Containers = api.ModeAudit, []string{"app"}
	enforce := policy("enforce-sidecar", "ns")
	enforce.Spec.Containers = []string{"sidecar"}
	app := prestartBinding()
	sidecar := prestartBinding()
	sidecar.ContainerName, sidecar.ContainerID, sidecar.CgroupID, sidecar.CgroupPath, sidecar.PID = "sidecar", strings.Repeat("d", 64), 13, "/kubepods/pod/d", 43
	initC := prestartBinding()
	initC.ContainerName, initC.Kind, initC.ContainerID, initC.CgroupID, initC.CgroupPath, initC.PID = "init", "init", strings.Repeat("e", 64), 14, "/kubepods/pod/e", 44

	c, b, _, _ := setup(t, audit, enforce)
	if err := c.InitialSync(context.Background()); err != nil {
		t.Fatal(err)
	}
	probe := &reconcileFenceProbe{backend: b}
	c.options.ExecFence = probe
	// The Audit child first, then the Strict sibling, then the unselected
	// init container.
	want := []struct {
		b           Binding
		notSelected bool
		policies    int
	}{{app, false, 1}, {sidecar, false, 1}, {initC, true, 0}}
	for _, w := range want {
		res, err := c.BindStarting(context.Background(), w.b, time.Now().Add(time.Second))
		if err != nil || res.NotSelected != w.notSelected || res.Confirmed == w.notSelected {
			t.Fatalf("%s: BindStarting = %+v, %v", w.b.ContainerName, res, err)
		}
	}
	if len(probe.podPrepared) != 3 {
		t.Fatalf("PreparePod candidates %+v", probe.podPrepared)
	}
	for i, cand := range probe.podPrepared {
		if !cand.Known || !cand.Scope || !cand.MayStrict || len(cand.Plan.Policies) != want[i].policies {
			t.Fatalf("%s: candidate Known %v Scope %v MayStrict %v policies %d", want[i].b.ContainerName, cand.Known, cand.Scope, cand.MayStrict, len(cand.Plan.Policies))
		}
	}
	if mode := probe.podPrepared[0].Plan.Policies[0].Mode; mode != api.ModeAudit {
		t.Fatalf("the app child's own plan is %s, want audit", mode)
	}

	// Every exec policy of the pod Audit: the pod-level proof holds, and only
	// then is MayStrict false.
	c, b, _, _ = setup(t, audit)
	if err := c.InitialSync(context.Background()); err != nil {
		t.Fatal(err)
	}
	probe = &reconcileFenceProbe{backend: b}
	c.options.ExecFence = probe
	if res, err := c.BindStarting(context.Background(), app, time.Now().Add(time.Second)); err != nil || !res.Confirmed {
		t.Fatalf("all-Audit pod: %+v, %v", res, err)
	}
	if len(probe.podPrepared) != 1 || probe.podPrepared[0].MayStrict || !probe.podPrepared[0].Scope {
		t.Fatalf("all-Audit pod candidate %+v", probe.podPrepared)
	}

	// An invalid policy in the pod's scope: the proof cannot be established.
	broken := policy("broken", "ns")
	broken.Spec.Containers = nil
	c, b, _, _ = setup(t, audit, broken)
	_ = c.InitialSync(context.Background())
	probe = &reconcileFenceProbe{backend: b}
	c.options.ExecFence = probe
	if res, err := c.BindStarting(context.Background(), app, time.Now().Add(time.Second)); err == nil || res.Confirmed || len(probe.podPrepared) != 0 {
		t.Fatalf("invalid policy in scope: %+v, %v, candidates %+v", res, err, probe.podPrepared)
	}
}

// TestS8aBindStartingUsesBuiltPlans (CodeRabbit #1236 4816844621): the bind
// compiles with the network and file plans of its own configuration build,
// never the controller's cached ones, which lag when a reconcile stopped
// early: a stale cached plan is not inserted.
func TestS8aBindStartingUsesBuiltPlans(t *testing.T) {
	c, b, _ := startedController(t)
	c.networkPlans = map[types.UID]*NetworkPlan{"policy": {}}
	c.filePlans = map[types.UID]*FilePlan{"policy": {}}
	res, err := c.BindStarting(context.Background(), prestartBinding(), time.Now().Add(time.Second))
	if err != nil || !res.Confirmed {
		t.Fatalf("BindStarting = %+v, %v", res, err)
	}
	plan := b.plans[bindingKey(prestartBinding())]
	if len(plan.Policies) != 1 || plan.Policies[0].Network != nil || plan.Policies[0].File != nil {
		t.Fatalf("stale cached plans inserted: %+v", plan.Policies)
	}
}
