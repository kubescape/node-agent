package sandboxpolicy

import (
	"context"
	"errors"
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
			res, err := c.BindStarting(context.Background(), x, classOf(c, x), deadline())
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

// TestS8aNotSelectedBeforeFenceRefusal (CodeRabbit #1236 4817100372): with
// the exec fence configured (S8a refuses its binds), a container no exec
// policy selects is still NotSelected, not refused; a selected one is
// refused.
func TestS8aNotSelectedBeforeFenceRefusal(t *testing.T) {
	c, _, _ := startedController(t)
	c.options.ExecFence = struct{ ExecFence }{}
	initC := prestartBinding()
	initC.ContainerName, initC.Kind = "init", "init"
	if res, err := c.BindStarting(context.Background(), initC, classOf(c, initC), time.Now().Add(time.Second)); err != nil || !res.NotSelected {
		t.Fatalf("excluded container: %+v, %v", res, err)
	}
	if res, err := c.BindStarting(context.Background(), prestartBinding(), classOf(c, prestartBinding()), time.Now().Add(time.Second)); !errors.Is(err, ErrBindStartingNeedsFenceCensus) || res.Confirmed {
		t.Fatalf("selected container: %+v, %v", res, err)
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
