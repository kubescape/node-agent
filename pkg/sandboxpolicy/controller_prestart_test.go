package sandboxpolicy

import (
	"context"
	"errors"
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
// result: a backend failure, unconfirmed protection, the exec fence (S8b),
// a stopped controller, a broken configuration, an incomplete binding and a
// container bound with another identity.
func TestS8aBindStartingRefusals(t *testing.T) {
	deadline := func() time.Time { return time.Now().Add(time.Second) }
	cases := map[string]func(*Controller, *fakeBackend) Binding{
		"backend fails": func(_ *Controller, b *fakeBackend) Binding { b.fail = true; return prestartBinding() },
		"unconfirmed":   func(_ *Controller, b *fakeBackend) Binding { b.protectionUnconfirmed = true; return prestartBinding() },
		"fence": func(c *Controller, _ *fakeBackend) Binding {
			c.options.ExecFence = struct{ ExecFence }{}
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
			if name == "fence" && !errors.Is(err, ErrBindStartingNeedsFenceCensus) {
				t.Fatalf("fence refusal = %v", err)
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
