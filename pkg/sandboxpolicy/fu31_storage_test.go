package sandboxpolicy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// FU-N3-1: node-agent starts the sandbox policy service (and its start gate)
// before storage is ready. The gate's decision reads no storage: a pod
// selected by a policy with a ContainerProfile source classifies without the
// resolver. The container's binding resolves the source and, while storage
// is unavailable, refuses (no plan carries the policy). Storage arriving
// later lets a reconcile install it, and the classification is unchanged.
func TestFU31GateDecisionNeedsNoStorage(t *testing.T) {
	ctx := context.Background()
	p := policy("sourced", "ns")
	p.Spec.Sources = []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}
	c, b, _, _ := setup(t, p)
	var calls atomic.Int32
	var storageUp atomic.Bool
	c.resolver = resolverFunc(func(context.Context, string, string, string) ([]api.ExecRule, error) {
		calls.Add(1)
		if !storageUp.Load() {
			return nil, errors.New("read ContainerProfile ns/profile: the server is currently unable to handle the request")
		}
		return []api.ExecRule{{Rule: api.Rule{Name: "profile-exec", Action: api.ActionAllow}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/bin/ls"}}}}}, nil
	})
	_ = c.InitialSync(ctx)

	pod, facts := testPod("ns", "pod")
	before := classifyOne(t, c, pod, facts)
	if before.Class != PodSelected || before.Shape != ShapeSources || calls.Load() != 0 {
		t.Fatalf("classification %+v with %d resolver calls, want Selected/ShapeSources and none", before, calls.Load())
	}

	if err := c.SetBindings(ctx, []Binding{binding()}); err == nil || !strings.Contains(err.Error(), "unable to handle the request") {
		t.Fatalf("binding with storage unavailable: err %v, want the source failure", err)
	}
	if calls.Load() == 0 {
		t.Fatal("the binding did not resolve the source")
	}
	if planHas(b.plans[bindingKey(binding())], "sourced") {
		t.Fatalf("a policy whose source is unavailable was installed: %+v", b.plans[bindingKey(binding())])
	}

	storageUp.Store(true)
	if err := c.Reconcile(ctx); err != nil {
		t.Fatalf("reconcile with storage up: %v", err)
	}
	if !planHas(b.plans[bindingKey(binding())], "sourced") {
		t.Fatalf("storage up: the policy was not installed: %+v", b.plans[bindingKey(binding())])
	}
	if after := classifyOne(t, c, pod, facts); after.Class != before.Class || after.Shape != before.Shape {
		t.Fatalf("storage arriving changed the classification: %+v, was %+v", after, before)
	}
}

func planHas(plan Plan, name string) bool {
	for _, p := range plan.Policies {
		if p.Identity.Name == name {
			return true
		}
	}
	return false
}

// FU-N3-1, owner option (a): after an in-place restart (no active plan in
// this process) with storage not yet ready, a binding selecting a sourced
// policy A and a plain policy B must not replace what the previous run left
// pinned (A and B) with a plan of B alone. Once storage is ready, the full
// plan installs.
func TestFU31RestartKeepsPinsUntilStorageReady(t *testing.T) {
	ctx := context.Background()
	sourced := policy("sourced", "ns")
	sourced.Spec.Sources = []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}
	plain := policy("plain", "ns")
	c, b, w, _ := setup(t, sourced, plain)
	var storageUp atomic.Bool
	c.resolver = resolverFunc(func(context.Context, string, string, string) ([]api.ExecRule, error) {
		if !storageUp.Load() {
			return nil, fmt.Errorf("profile: %w", ErrSourcesNotReady)
		}
		return []api.ExecRule{{Rule: api.Rule{Name: "profile-exec", Action: api.ActionAllow}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/bin/ls"}}}}}, nil
	})
	pre := binding()
	pre.PreExisting = true // running at the service's start: may hold pins
	key := bindingKey(pre)
	// What the previous run pinned: both policies.
	pinned := Plan{Revision: "previous-run", Policies: []CompiledPolicy{{Identity: PolicyIdentity{Kind: "SandboxPolicy", Namespace: "ns", Name: "sourced", UID: "sourced"}}, {Identity: PolicyIdentity{Kind: "SandboxPolicy", Namespace: "ns", Name: "plain", UID: "plain"}}}}
	b.plans[key] = pinned
	_ = c.InitialSync(ctx)

	if err := c.SetBindings(ctx, []Binding{pre}); !errors.Is(err, ErrSourcesNotReady) {
		t.Fatalf("binding with storage not ready: err %v, want ErrSourcesNotReady", err)
	}
	if got := b.plans[key]; got.Revision != pinned.Revision || len(got.Policies) != 2 {
		t.Fatalf("storage not ready: the pinned plan was replaced by %+v", got)
	}
	// Neither policy is enforced by this process on the binding: no status
	// claims it (the plain one included).
	for _, uid := range []string{"sourced", "plain"} {
		r := w.reports[uid]
		if r == nil || len(r.Status.Conditions) == 0 || r.Status.Conditions[0].Status == metav1.ConditionTrue {
			t.Fatalf("storage not ready: policy %s reported %+v, want not Ready", uid, r)
		}
	}

	storageUp.Store(true)
	if err := c.Reconcile(ctx); err != nil {
		t.Fatalf("reconcile with storage ready: %v", err)
	}
	if got := b.plans[key]; got.Revision == pinned.Revision || !planHas(got, "sourced") || !planHas(got, "plain") {
		t.Fatalf("storage ready: plan %+v, want the full plan", got)
	}
}

// FU-N3-1b: a container created after the service started cannot hold a
// previous run's pins. While storage is not ready it gets its partial plan
// at once: the source-free Strict (Enforce) policy is installed, the sourced
// one is reported failed and installed once storage is ready.
func TestFU31bNewContainerGetsSourceFreePoliciesWhileStorageDown(t *testing.T) {
	ctx := context.Background()
	sourced := policy("sourced", "ns")
	sourced.Spec.Sources = []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}
	plain := policy("plain", "ns") // Enforce: Strict
	c, b, w, _ := setup(t, sourced, plain)
	var storageUp atomic.Bool
	c.resolver = resolverFunc(func(context.Context, string, string, string) ([]api.ExecRule, error) {
		if !storageUp.Load() {
			return nil, fmt.Errorf("profile: %w", ErrSourcesNotReady)
		}
		return []api.ExecRule{{Rule: api.Rule{Name: "profile-exec", Action: api.ActionAllow}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/bin/ls"}}}}}, nil
	})
	_ = c.InitialSync(ctx)
	fresh := binding() // PreExisting false: created after the start
	key := bindingKey(fresh)

	if err := c.SetBindings(ctx, []Binding{fresh}); !errors.Is(err, ErrSourcesNotReady) {
		t.Fatalf("binding with storage not ready: err %v, want ErrSourcesNotReady", err)
	}
	if got := b.plans[key]; !planHas(got, "plain") || planHas(got, "sourced") {
		t.Fatalf("storage not ready: plan %+v, want the source-free Strict policy only", got)
	}
	if r := w.reports["sourced"]; r == nil || len(r.Status.Conditions) == 0 || r.Status.Conditions[0].Status == metav1.ConditionTrue {
		t.Fatalf("storage not ready: the sourced policy reported %+v, want not Ready", r)
	}

	storageUp.Store(true)
	if err := c.Reconcile(ctx); err != nil {
		t.Fatalf("reconcile with storage ready: %v", err)
	}
	if got := b.plans[key]; !planHas(got, "sourced") || !planHas(got, "plain") {
		t.Fatalf("storage ready: plan %+v, want the full plan", got)
	}
}
