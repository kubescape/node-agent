package sandboxpolicy

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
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
	res, err := c.BindStarting(context.Background(), prestartBinding(), classOf(c, prestartBinding()), time.Now().Add(time.Second))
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
	res, err := c.BindStarting(context.Background(), prestartBinding(), classOf(c, prestartBinding()), start.Add(30*time.Millisecond))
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
			res, err := c.BindStarting(context.Background(), x, classOf(c, x), deadline())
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
	res, err := c.BindStarting(context.Background(), prestartBinding(), classOf(c, prestartBinding()), time.Now().Add(time.Second))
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
			res, err := c.BindStarting(context.Background(), tc.b, classOf(c, tc.b), time.Now().Add(time.Second))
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
		res, err := c.BindStarting(context.Background(), sidecar, classOf(c, sidecar), time.Now().Add(time.Second))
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
	res, err := c.BindStarting(context.Background(), prestartBinding(), classOf(c, prestartBinding()), time.Now().Add(time.Second))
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
		if res, err := c.BindStarting(context.Background(), prestartBinding(), classOf(c, prestartBinding()), time.Now().Add(time.Second)); err == nil || res.Confirmed || b.replacements != 0 || len(probe.beforeReplaced) != 0 {
			t.Fatalf("BindStarting = %+v, %v; replacements %d", res, err, b.replacements)
		}
	})
	t.Run("handover refused", func(t *testing.T) {
		c, _, probe := fencedController(t)
		probe.moveError = errors.New("generation not attested")
		// The manager's VerifyAndMove refences on its own failure.
		if res, err := c.BindStarting(context.Background(), prestartBinding(), classOf(c, prestartBinding()), time.Now().Add(time.Second)); err == nil || res.Confirmed || !c.active[bindingKey(prestartBinding())].protectionUnconfirmed {
			t.Fatalf("BindStarting = %+v, %v", res, err)
		}
	})
	t.Run("attestation after the bind fails", func(t *testing.T) {
		c, b, probe := fencedController(t)
		c.backend = failingAttest{b}
		res, err := c.BindStarting(context.Background(), prestartBinding(), classOf(c, prestartBinding()), time.Now().Add(time.Second))
		if err == nil || res.Confirmed || !slices.Contains(probe.refenced, prestartBinding().ContainerID) {
			t.Fatalf("BindStarting = %+v, %v; refenced %v", res, err, probe.refenced)
		}
		if !c.active[bindingKey(prestartBinding())].protectionUnconfirmed {
			t.Fatal("the binding is not marked unconfirmed")
		}
	})
	t.Run("attestation and refence fail", func(t *testing.T) {
		// CodeRabbit #1237 4818455203: neither the route nor the fence is
		// established; the bind is an error (a Strict start is refused) and
		// the binding stays marked unconfirmed, never protected.
		c, b, probe := fencedController(t)
		c.backend = failingAttest{b}
		probe.refenceError = errors.New("fence child not sealed")
		res, err := c.BindStarting(context.Background(), prestartBinding(), classOf(c, prestartBinding()), time.Now().Add(time.Second))
		var refence *execRefenceError
		if err == nil || res.Confirmed || !errors.As(err, &refence) || !slices.Contains(probe.refenced, prestartBinding().ContainerID) {
			t.Fatalf("BindStarting = %+v, %v; refenced %v", res, err, probe.refenced)
		}
		if !c.active[bindingKey(prestartBinding())].protectionUnconfirmed {
			t.Fatal("the binding is not marked unconfirmed")
		}
	})
	t.Run("attestation fails without the fence", func(t *testing.T) {
		c, b, _ := startedController(t)
		c.backend = failingAttest{b}
		if res, err := c.BindStarting(context.Background(), prestartBinding(), classOf(c, prestartBinding()), time.Now().Add(time.Second)); err == nil || res.Confirmed {
			t.Fatalf("BindStarting = %+v, %v", res, err)
		}
	})
}

// TestS8bStaleBindPreparesNothing: under the fence a stale bind (another
// configuration, a relist that failed after the classification, other
// labels, or a Strict selection on a non-Strict classification) is refused with ErrStaleSequence before PreparePod, so
// nothing enters the census and nothing is published.
func TestS8bStaleBindPreparesNothing(t *testing.T) {
	relabeled := prestartBinding()
	relabeled.PodLabels = map[string]string{"app": "test", "tier": "new"}
	cases := map[string]func(*Controller) (Binding, PodClassification){
		"config digest": func(c *Controller) (Binding, PodClassification) {
			return prestartBinding(), withDigest(classOf(c, prestartBinding()), [32]byte{1})
		},
		"relist failed after the classification": func(c *Controller) (Binding, PodClassification) {
			class := classOf(c, prestartBinding())
			c.configError = errors.New("list failed")
			return prestartBinding(), class
		},
		"labels digest": func(c *Controller) (Binding, PodClassification) {
			return relabeled, classOf(c, prestartBinding())
		},
		"Strict selection, Audit class": func(c *Controller) (Binding, PodClassification) {
			class := classOf(c, prestartBinding())
			class.Strict = false
			return prestartBinding(), class
		},
	}
	for name, stale := range cases {
		t.Run(name, func(t *testing.T) {
			c, b, probe := fencedController(t)
			binding, class := stale(c)
			res, err := c.BindStarting(context.Background(), binding, class, time.Now().Add(time.Second))
			if !errors.Is(err, ErrStaleSequence) || !OnlyStale(err) || res.Confirmed || res.NotSelected {
				t.Fatalf("BindStarting = %+v, %v", res, err)
			}
			if len(probe.podPrepared) != 0 || len(probe.beforeReplaced) != 0 || len(probe.moved) != 0 || b.replacements != 0 || len(c.bindings) != 0 {
				t.Fatalf("stale bind reached the fence or published: prepared %+v, before %v, moved %v, replacements %d, bindings %v", probe.podPrepared, probe.beforeReplaced, probe.moved, b.replacements, c.bindings)
			}
		})
	}
}

// TestS8bPrepareStartingUnbound (LOW-P1): an Audit container admitted
// without its exec bind gets its own exact census row (an Audit plan) after
// a sibling prepared the pod with a Strict fallback (an Audit policy with
// ContainerProfile sources is possibly-Strict for the fence), so the
// fallback never applies to it; nothing is published. A container whose
// bind got past PreparePod is not prepared again; a refused census is an
// error; without the fence nothing happens.
func TestS8bPrepareStartingUnbound(t *testing.T) {
	ctx := context.Background()
	deadline := func() time.Time { return time.Now().Add(time.Second) }
	sourced := execPolicy("sourced", api.ModeAudit)
	sourced.Spec.Sources = []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}
	fenced := func(t *testing.T) (*Controller, *fakeBackend, *reconcileFenceProbe) {
		t.Helper()
		c, b, _, _ := setup(t, sourced)
		c.resolver = containerResolver{}
		if err := c.InitialSync(ctx); err != nil {
			t.Fatal(err)
		}
		probe := &reconcileFenceProbe{backend: b}
		c.options.ExecFence = probe
		return c, b, probe
	}
	app := prestartBinding()
	sidecar := prestartBinding()
	sidecar.ContainerName, sidecar.ContainerID, sidecar.CgroupID, sidecar.CgroupPath, sidecar.PID = "sidecar", strings.Repeat("d", 64), 13, "/kubepods/pod/d", 43
	audit := func(c *Controller, b Binding) PodClassification {
		class := classOf(c, b)
		class.Strict = false
		return class
	}
	t.Run("audit row after a sibling, nothing published", func(t *testing.T) {
		c, b, probe := fenced(t)
		if res, err := c.BindStarting(ctx, sidecar, audit(c, sidecar), deadline()); err != nil || !res.Confirmed {
			t.Fatalf("sibling: BindStarting = %+v, %v", res, err)
		}
		if len(probe.podPrepared) != 1 || !probe.podPrepared[0].MayStrict {
			t.Fatalf("the sibling's census does not carry the Strict fallback: %+v", probe.podPrepared)
		}
		replacements := b.replacements
		if err := c.PrepareStartingUnbound(ctx, app, deadline()); err != nil {
			t.Fatal(err)
		}
		if len(probe.podPrepared) != 2 {
			t.Fatalf("no census row for the unbound container: %+v", probe.podPrepared)
		}
		row := probe.podPrepared[1]
		// The pod-level MayStrict reaches the fence (rev-d LOW-Q2): the row
		// never weakens the pod's Strict fallback.
		if bindingKey(row.Binding) != bindingKey(app) || !row.Known || !row.Scope || !row.MayStrict || len(row.Plan.Policies) != 1 || row.Plan.Policies[0].Mode != api.ModeAudit {
			t.Fatalf("row %+v: want the container's exact Audit classification", row)
		}
		if b.replacements != replacements || slices.Contains(probe.beforeReplaced, app.ContainerID) {
			t.Fatalf("published: replacements %d, before %v", b.replacements-replacements, probe.beforeReplaced)
		}
		if _, bound := c.bindings[bindingKey(app)]; bound {
			t.Fatal("the unbound container is in the controller's bindings")
		}
	})
	t.Run("bind got past PreparePod", func(t *testing.T) {
		c, _, probe := fenced(t)
		if res, err := c.BindStarting(ctx, app, audit(c, app), deadline()); err != nil || !res.Confirmed {
			t.Fatalf("BindStarting = %+v, %v", res, err)
		}
		if err := c.PrepareStartingUnbound(ctx, app, deadline()); err != nil || len(probe.podPrepared) != 1 {
			t.Fatalf("prepared again: %v, %+v", err, probe.podPrepared)
		}
	})
	t.Run("in the bindings, census held", func(t *testing.T) {
		// CodeRabbit #1237 4818645947: Refresh puts the Created container
		// into the controller's bindings (the prestart registry feeds it)
		// before its census, which is held for the pod (a binding with no
		// fence child is even published natively then); its bind's
		// PreparePod then fails. Neither the bindings nor c.active is a
		// census row: the unbound container is prepared.
		c, _, probe := fenced(t)
		probe.held = map[types.UID]error{app.PodUID: errors.New("container not acquired")}
		_ = c.Refresh(ctx, readBindings(app))
		if _, in := c.bindings[bindingKey(app)]; !in {
			t.Fatal("the refresh did not put the container into the bindings (the test needs it)")
		}
		probe.preparePodError = errors.New("census refused")
		if res, err := c.BindStarting(ctx, app, audit(c, app), deadline()); err == nil || res.Confirmed {
			t.Fatalf("BindStarting = %+v, %v", res, err)
		}
		probe.preparePodError = nil
		prepared := len(probe.podPrepared)
		if err := c.PrepareStartingUnbound(ctx, app, deadline()); err != nil || len(probe.podPrepared) != prepared+1 || bindingKey(probe.podPrepared[prepared].Binding) != bindingKey(app) {
			t.Fatalf("PrepareStartingUnbound = %v, candidates %+v", err, probe.podPrepared[prepared:])
		}
	})
	t.Run("census refused", func(t *testing.T) {
		c, b, probe := fenced(t)
		probe.preparePodError = errors.New("census refused")
		if err := c.PrepareStartingUnbound(ctx, app, deadline()); err == nil || len(probe.podPrepared) != 1 || b.replacements != 0 {
			t.Fatalf("PrepareStartingUnbound = %v, candidates %+v, replacements %d", err, probe.podPrepared, b.replacements)
		}
	})
	t.Run("without the fence", func(t *testing.T) {
		// Nothing to do, and the controller lock is not taken (rev-d
		// LOW-Q1): with a refresh holding it, the call still returns nil at
		// once, so the start gate adds no "fallback may deny" note.
		c, b, _ := startedController(t)
		c.mu.Lock()
		start := time.Now()
		err := c.PrepareStartingUnbound(ctx, app, time.Now().Add(100*time.Millisecond))
		elapsed := time.Since(start)
		c.mu.Unlock()
		if err != nil || elapsed > 50*time.Millisecond || b.replacements != 0 || len(c.bindings) != 0 {
			t.Fatalf("PrepareStartingUnbound = %v after %v, replacements %d", err, elapsed, b.replacements)
		}
	})
}

// TestS8bNotSelectedPreparedOff: under the fence a container no exec policy
// selects is still put into its pod's census (an empty exec plan: Off),
// before NotSelected, so the pod's Strict fallback does not deny it; if
// that census is refused, it is an error (a Strict pod refuses it). Both
// exclusions count: a sidecar outside the policy's containers list, and an
// init container excluded by its kind (rev-d LOW-P2).
func TestS8bNotSelectedPreparedOff(t *testing.T) {
	sidecar := prestartBinding()
	sidecar.ContainerName = "sidecar"
	only := policy("only-app", "ns")
	only.Spec.Containers = []string{"app"}
	initC := prestartBinding()
	initC.ContainerName, initC.Kind = "init", "init"
	for _, tc := range []struct {
		name    string
		policy  *api.SandboxPolicy
		binding Binding
	}{
		{"sidecar outside the containers list", only, sidecar},
		{"init container by kind", policy("policy", "ns"), initC},
	} {
		for _, refuse := range []bool{false, true} {
			c, b, _, _ := setup(t, tc.policy)
			if err := c.InitialSync(context.Background()); err != nil {
				t.Fatal(err)
			}
			probe := &reconcileFenceProbe{backend: b}
			if refuse {
				probe.preparePodError = errors.New("census refused")
			}
			c.options.ExecFence = probe
			res, err := c.BindStarting(context.Background(), tc.binding, classOf(c, tc.binding), time.Now().Add(time.Second))
			if len(probe.podPrepared) != 1 || !probe.podPrepared[0].Known || len(probe.podPrepared[0].Plan.Policies) != 0 || !probe.podPrepared[0].Scope {
				t.Fatalf("%s, refuse %v: PreparePod candidates %+v", tc.name, refuse, probe.podPrepared)
			}
			if refuse && (err == nil || res.NotSelected) || !refuse && (err != nil || !res.NotSelected) {
				t.Fatalf("%s, refuse %v: BindStarting = %+v, %v", tc.name, refuse, res, err)
			}
			if b.replacements != 0 || len(c.bindings) != 0 {
				t.Fatalf("%s, refuse %v: replacements %d, bindings %v", tc.name, refuse, b.replacements, c.bindings)
			}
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
		res, err := c.BindStarting(context.Background(), w.b, classOf(c, w.b), time.Now().Add(time.Second))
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
	if res, err := c.BindStarting(context.Background(), app, classOf(c, app), time.Now().Add(time.Second)); err != nil || !res.Confirmed {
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
	if res, err := c.BindStarting(context.Background(), app, classOf(c, app), time.Now().Add(time.Second)); err == nil || res.Confirmed || len(probe.podPrepared) != 0 {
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
	res, err := c.BindStarting(context.Background(), prestartBinding(), classOf(c, prestartBinding()), time.Now().Add(time.Second))
	if err != nil || !res.Confirmed {
		t.Fatalf("BindStarting = %+v, %v", res, err)
	}
	plan := b.plans[bindingKey(prestartBinding())]
	if len(plan.Policies) != 1 || plan.Policies[0].Network != nil || plan.Policies[0].File != nil {
		t.Fatalf("stale cached plans inserted: %+v", plan.Policies)
	}
}

// TestS8aBindStartingStaleClassification (CodeRabbit #1236 4817100376): a
// bind for a classification older than the controller's configuration is
// refused as stale (ErrStaleSequence) before anything is published.
func TestS8aBindStartingStaleClassification(t *testing.T) {
	c, b, _ := startedController(t)
	res, err := c.BindStarting(context.Background(), prestartBinding(), withDigest(classOf(c, prestartBinding()), [32]byte{1}), time.Now().Add(time.Second))
	if !errors.Is(err, ErrStaleSequence) || !OnlyStale(err) || res.Confirmed || b.replacements != 0 || len(c.bindings) != 0 {
		t.Fatalf("BindStarting = %+v, %v (replacements %d)", res, err, b.replacements)
	}
}

// TestS8aBindStartingConfigErrorAfterClassification (CodeRabbit #1236
// 4817874299): a relist that fails after the classification makes the bind
// stale (the caller reclassifies on the error snapshot: Unknown), not an
// ordinary configuration error the plugin would admit Audit on; a caller
// classified on the error keeps the configuration error. Neither publishes.
func TestS8aBindStartingConfigErrorAfterClassification(t *testing.T) {
	c, b, _ := startedController(t)
	before := classOf(c, prestartBinding())
	c.configError = errors.New("list failed")
	res, err := c.BindStarting(context.Background(), prestartBinding(), before, time.Now().Add(time.Second))
	if !errors.Is(err, ErrStaleSequence) || !OnlyStale(err) || res.Confirmed {
		t.Fatalf("classified before the failed relist: BindStarting = %+v, %v", res, err)
	}
	res, err = c.BindStarting(context.Background(), prestartBinding(), classOf(c, prestartBinding()), time.Now().Add(time.Second))
	if err == nil || errors.Is(err, ErrStaleSequence) || !strings.Contains(err.Error(), "policy configuration unavailable") || res.Confirmed {
		t.Fatalf("classified on the error: BindStarting = %+v, %v", res, err)
	}
	if b.replacements != 0 || len(c.bindings) != 0 {
		t.Fatalf("published: replacements %d, bindings %d", b.replacements, len(c.bindings))
	}
}

// TestS8aBindStartingDigestOnlyMovesOnChange (rev-c HIGH on CodeRabbit r2
// #2): a refresh that relists an unchanged configuration (which bumps
// configSeq) does not make a classification stale; a real policy change
// does, and the classification made after it binds.
func TestS8aBindStartingDigestOnlyMovesOnChange(t *testing.T) {
	ctx := context.Background()
	c, _, _, client := setup(t, policy("policy", "ns"))
	if err := c.InitialSync(ctx); err != nil {
		t.Fatal(err)
	}
	classify := func() PodClassification {
		return c.ClassifyPod(ctx, ClassifyRequest{}, PodSource{Lookup: func(string, string) (PodFacts, bool) { return PodFacts{}, false }})
	}
	refresh := func() {
		t.Helper()
		if err := c.Refresh(ctx, func(context.Context, func(Binding) bool) ([]Binding, error) { return nil, nil }); err != nil {
			t.Fatal(err)
		}
	}
	before := classify()
	seq := c.configSeq
	refresh()
	refresh()
	if c.configSeq == seq {
		t.Fatal("the refreshes did not bump configSeq (the test needs them to)")
	}
	if res, err := c.BindStarting(ctx, prestartBinding(), withDigest(classOf(c, prestartBinding()), before.ConfigDigest), time.Now().Add(time.Second)); err != nil || !res.Confirmed {
		t.Fatalf("unchanged configuration: BindStarting = %+v, %v", res, err)
	}
	// A real change: the policy's spec moves (a new generation).
	obj, err := client.Resource(PolicyGVR).Namespace("ns").Get(ctx, "policy", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	obj.SetGeneration(2)
	if err := unstructured.SetNestedField(obj.Object, "audit", "spec", "mode"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Resource(PolicyGVR).Namespace("ns").Update(ctx, obj, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	refresh()
	other := prestartBinding()
	other.ContainerID, other.CgroupID, other.CgroupPath, other.PID = strings.Repeat("f", 64), 15, "/kubepods/pod/f", 45
	if res, err := c.BindStarting(ctx, other, withDigest(classOf(c, other), before.ConfigDigest), time.Now().Add(time.Second)); !errors.Is(err, ErrStaleSequence) || res.Confirmed {
		t.Fatalf("changed configuration: BindStarting = %+v, %v", res, err)
	}
	if res, err := c.BindStarting(ctx, other, withDigest(classOf(c, other), classify().ConfigDigest), time.Now().Add(time.Second)); err != nil || !res.Confirmed {
		t.Fatalf("fresh classification: BindStarting = %+v, %v", res, err)
	}
}

// classOf is a Strict classification of b's pod at the controller's current
// configuration and b's labels (the test policies are enforce).
func classOf(c *Controller, b Binding) PodClassification {
	return PodClassification{Class: PodSelected, Strict: true, Exec: true, ConfigDigest: c.effectiveConfigDigest(), LabelsDigest: LabelsDigest(b.PodLabels, b.NamespaceLabels)}
}

func withDigest(class PodClassification, digest [32]byte) PodClassification {
	class.ConfigDigest = digest
	return class
}

// TestS8aDigestIgnoresStatus (rev-c M1): the agent's own status writes, or
// any status-only change relisted by a refresh, do not make a bind stale.
func TestS8aDigestIgnoresStatus(t *testing.T) {
	ctx := context.Background()
	c, _, _, client := setup(t, policy("policy", "ns"))
	if err := c.InitialSync(ctx); err != nil {
		t.Fatal(err)
	}
	class := classOf(c, prestartBinding())
	obj, err := client.Resource(PolicyGVR).Namespace("ns").Get(ctx, "policy", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := unstructured.SetNestedField(obj.Object, int64(7), "status", "observedGeneration"); err != nil {
		t.Fatal(err)
	}
	obj.SetAnnotations(map[string]string{"touched": "yes"})
	if _, err := client.Resource(PolicyGVR).Namespace("ns").Update(ctx, obj, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := c.Refresh(ctx, func(context.Context, func(Binding) bool) ([]Binding, error) { return nil, nil }); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := unstructured.NestedInt64(c.objects[objectKey(obj)].Object, "status", "observedGeneration"); got != 7 {
		t.Fatalf("the refresh did not relist the status change (observedGeneration %d)", got)
	}
	if res, err := c.BindStarting(ctx, prestartBinding(), class, time.Now().Add(time.Second)); err != nil || !res.Confirmed {
		t.Fatalf("status-only change: BindStarting = %+v, %v", res, err)
	}
}

// TestS8aDigestCoversSpecAndCIDRs (rev-d LOW-1): a policy spec change at
// the same generation, or a cluster CIDR change, makes a classification
// taken before it stale, and nothing is published.
func TestS8aDigestCoversSpecAndCIDRs(t *testing.T) {
	ctx := context.Background()
	deadline := func() time.Time { return time.Now().Add(time.Second) }
	t.Run("spec at the same generation", func(t *testing.T) {
		c, b, _, client := setup(t, policy("policy", "ns"))
		if err := c.InitialSync(ctx); err != nil {
			t.Fatal(err)
		}
		class := classOf(c, prestartBinding())
		obj, err := client.Resource(PolicyGVR).Namespace("ns").Get(ctx, "policy", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if err := unstructured.SetNestedField(obj.Object, "audit", "spec", "mode"); err != nil {
			t.Fatal(err)
		}
		if _, err := client.Resource(PolicyGVR).Namespace("ns").Update(ctx, obj, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := c.Refresh(ctx, func(context.Context, func(Binding) bool) ([]Binding, error) { return nil, nil }); err != nil {
			t.Fatal(err)
		}
		listed := c.objects[objectKey(obj)]
		if mode, _, _ := unstructured.NestedString(listed.Object, "spec", "mode"); mode != "audit" || listed.GetGeneration() != 1 {
			t.Fatalf("the refresh did not relist the spec change at generation 1 (mode %q, generation %d)", mode, listed.GetGeneration())
		}
		replacements := b.replacements
		if res, err := c.BindStarting(ctx, prestartBinding(), class, deadline()); !errors.Is(err, ErrStaleSequence) || res.Confirmed {
			t.Fatalf("spec changed: BindStarting = %+v, %v", res, err)
		}
		if b.replacements != replacements || len(c.bindings) != 0 {
			t.Fatalf("published on a stale classification: replacements %d, bindings %v", b.replacements, c.bindings)
		}
	})
	t.Run("cluster CIDRs", func(t *testing.T) {
		c, b, _ := startedController(t)
		class := classOf(c, prestartBinding())
		if !c.SetClusterCIDRs(ClusterCIDRs{Pods: []string{"10.0.0.0/16"}}) {
			t.Fatal("CIDRs unchanged")
		}
		if res, err := c.BindStarting(ctx, prestartBinding(), class, deadline()); !errors.Is(err, ErrStaleSequence) || res.Confirmed {
			t.Fatalf("CIDRs changed: BindStarting = %+v, %v", res, err)
		}
		if b.replacements != 0 || len(c.bindings) != 0 {
			t.Fatalf("published on a stale classification: replacements %d, bindings %v", b.replacements, c.bindings)
		}
		if res, err := c.BindStarting(ctx, prestartBinding(), classOf(c, prestartBinding()), deadline()); err != nil || !res.Confirmed {
			t.Fatalf("fresh classification: BindStarting = %+v, %v", res, err)
		}
	})
}

// TestS8aBindStartingLabelsAndStrictness (rev-c M2): the bind is stale when
// the pod's or namespace's labels differ from the ones the classification
// selected with, in either direction, and when the container's selection is
// gate-Strict while the classification is not.
func TestS8aBindStartingLabelsAndStrictness(t *testing.T) {
	ctx := context.Background()
	deadline := func() time.Time { return time.Now().Add(time.Second) }
	c, b, _ := startedController(t)
	relabeled := prestartBinding()
	relabeled.PodLabels = map[string]string{"app": "test", "tier": "new"}
	if res, err := c.BindStarting(ctx, relabeled, classOf(c, prestartBinding()), deadline()); !errors.Is(err, ErrStaleSequence) || res.Confirmed {
		t.Fatalf("pod labels changed: %+v, %v", res, err)
	}
	renamespaced := prestartBinding()
	renamespaced.NamespaceLabels = map[string]string{"team": "blue"}
	if res, err := c.BindStarting(ctx, renamespaced, classOf(c, prestartBinding()), deadline()); !errors.Is(err, ErrStaleSequence) || res.Confirmed {
		t.Fatalf("namespace labels changed: %+v, %v", res, err)
	}
	audit := classOf(c, prestartBinding())
	audit.Strict = false
	if res, err := c.BindStarting(ctx, prestartBinding(), audit, deadline()); !errors.Is(err, ErrStaleSequence) || res.Confirmed {
		t.Fatalf("Strict selection on a non-Strict classification: %+v, %v", res, err)
	}
	if b.replacements != 0 || len(c.bindings) != 0 {
		t.Fatalf("published on a stale classification: replacements %d, bindings %v", b.replacements, c.bindings)
	}
	// nil and empty labels are the same labels.
	empty := prestartBinding()
	empty.PodLabels = map[string]string{}
	class := classOf(c, prestartBinding())
	class.LabelsDigest = LabelsDigest(nil, empty.NamespaceLabels)
	if res, err := c.BindStarting(ctx, empty, class, deadline()); errors.Is(err, ErrStaleSequence) {
		t.Fatalf("empty and nil labels differ: %+v, %v", res, err)
	}
}
