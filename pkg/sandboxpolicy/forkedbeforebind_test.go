package sandboxpolicy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
)

// A refusal of IG's first adoption pass (ForkedBeforeBind) reports
// ExecForkedBeforeBind in either mode, Ready False, with a message that
// names the start gate and says a restart repeats it; any other terminal
// refusal beside it keeps ExecBindingTerminal and its restart advice.
func TestExecForkedBeforeBindReason(t *testing.T) {
	for _, audit := range []bool{true, false} {
		for _, mixed := range []bool{false, true} {
			t.Run(fmt.Sprintf("audit=%v/mixed=%v", audit, mixed), func(t *testing.T) {
				c, _, _, _ := setup(t)
				p := parseTypedPolicy(t, policy("policy", "ns"))
				failure := error(&ExecBindingTerminalError{Audit: audit, ForkedBeforeBind: true, Err: errors.New("adoption refused (AdoptionIdentity)")})
				if mixed {
					failure = errors.Join(failure, &ExecBindingTerminalError{Audit: audit, Err: errors.New("route withdrawn")})
				}
				if !audit {
					// Strict: the latched route is unconfirmed (FullBackend).
					failure = &protectionError{errors.Join(failure, errProtectionUnconfirmed)}
				}
				ready := c.report(p, failure).Status.Conditions[0]
				want := map[bool]string{false: ExecForkedBeforeBind, true: ExecBindingTerminal}[mixed]
				if ready.Status != metav1.ConditionFalse || ready.Reason != want {
					t.Fatalf("ready %+v, want %s", ready, want)
				}
				restart := strings.Contains(ready.Message, "kubectl rollout restart")
				gate := strings.Contains(ready.Message, "a restart repeats this") && strings.Contains(ready.Message, "sandboxPolicyStartGateEnabled")
				if mixed == gate || mixed != restart {
					t.Fatalf("message %q (restart advice %v, start gate %v)", ready.Message, restart, gate)
				}
			})
		}
	}
}

// F1: a container refused ForkedBeforeBind that crash-loops has no binding
// between restarts; its policy keeps ExecForkedBeforeBind (never Ready True
// "No selected running containers") until the pod is gone. The record is
// dropped on a clean bind of that container, when its pod is gone (also a
// new pod of the same name: another UID), and when its policy is gone.
func TestForkRefusalKeptWhilePodExists(t *testing.T) {
	for _, audit := range []bool{false, true} {
		t.Run(fmt.Sprintf("audit=%v", audit), func(t *testing.T) {
			ctx := context.Background()
			c, b, w, client := setup(t, policy("policy", "ns"))
			pods := map[types.UID]bool{"pod": true}
			c.options.PodPresent = func(_ context.Context, _, _ string, uid types.UID) (map[string]string, map[string]string, bool, error) {
				return map[string]string{"app": "test"}, teamRed, pods[uid], nil
			}
			refused := binding()
			b.failKeys = map[string]bool{bindingKey(refused): true}
			b.failErr = fmt.Errorf("exec section: %w", &ExecBindingTerminalError{Audit: audit, ForkedBeforeBind: true, Err: errors.New("adoption refused (AdoptionIdentity)")})
			b.protectionUnconfirmed = !audit
			ready := func(bindings ...Binding) metav1.Condition {
				t.Helper()
				_ = c.Refresh(ctx, func(context.Context, func(Binding) bool) ([]Binding, error) { return bindings, nil })
				return w.reports["policy"].Status.Conditions[0]
			}
			if r := ready(refused); r.Reason != ExecForkedBeforeBind {
				t.Fatalf("refused: %+v", r)
			}
			// Between restarts: no binding, the pod exists.
			for i := range 3 {
				if r := ready(); r.Status != metav1.ConditionFalse || r.Reason != ExecForkedBeforeBind || !strings.Contains(r.Message, "1 container(s)") {
					t.Fatalf("restarting %d: %+v", i, r)
				}
			}
			// The restarted container is refused again: counted once.
			restarted := refused
			restarted.ContainerID, restarted.CgroupID = "container-2", 13
			b.failKeys[bindingKey(restarted)] = true
			if r := ready(restarted); r.Reason != ExecForkedBeforeBind || !strings.Contains(r.Message, "1 container(s)") {
				t.Fatalf("refused again: %+v", r)
			}
			// A new pod of the same name has another UID: the old pod is gone.
			delete(pods, "pod")
			if r := ready(); r.Status != metav1.ConditionTrue || len(c.forkRefusals) != 0 {
				t.Fatalf("pod gone: %+v, records %v", r, c.forkRefusals)
			}
			// A clean bind of the container drops its record.
			pods["pod"] = true
			if r := ready(refused); r.Reason != ExecForkedBeforeBind || len(c.forkRefusals) != 1 {
				t.Fatalf("refused: %+v", r)
			}
			clean := refused
			clean.ContainerID, clean.CgroupID = "container-3", 14
			b.protectionUnconfirmed = false
			if r := ready(clean); r.Status != metav1.ConditionTrue || len(c.forkRefusals) != 0 {
				t.Fatalf("clean bind: %+v, records %v", r, c.forkRefusals)
			}
			// The policy is gone: its records too.
			b.protectionUnconfirmed = !audit
			if r := ready(refused); r.Reason != ExecForkedBeforeBind {
				t.Fatalf("refused: %+v", r)
			}
			if err := client.Resource(PolicyGVR).Namespace("ns").Delete(ctx, "policy", metav1.DeleteOptions{}); err != nil {
				t.Fatal(err)
			}
			_ = c.Refresh(ctx, func(context.Context, func(Binding) bool) ([]Binding, error) { return nil, nil })
			if len(c.forkRefusals) != 0 {
				t.Fatalf("policy gone: records %v", c.forkRefusals)
			}
		})
	}
}

// Without PodPresent nothing bounds a record: none is kept, and the policy
// reports what its live bindings say.
func TestForkRefusalNotKeptWithoutPodPresent(t *testing.T) {
	ctx := context.Background()
	c, b, w, _ := setup(t, policy("policy", "ns"))
	refused := binding()
	b.failKeys = map[string]bool{bindingKey(refused): true}
	b.failErr = fmt.Errorf("exec section: %w", &ExecBindingTerminalError{ForkedBeforeBind: true, Err: errors.New("adoption refused (AdoptionIdentity)")})
	b.protectionUnconfirmed = true
	_ = c.Refresh(ctx, func(context.Context, func(Binding) bool) ([]Binding, error) { return []Binding{refused}, nil })
	_ = c.Refresh(ctx, func(context.Context, func(Binding) bool) ([]Binding, error) { return nil, nil })
	if r := w.reports["policy"].Status.Conditions[0]; r.Status != metav1.ConditionTrue || len(c.forkRefusals) != 0 {
		t.Fatalf("%+v, records %v", r, c.forkRefusals)
	}
}

// A record made under Audit reports the Strict message as soon as its policy
// is Strict for exec, before the container's next bind refreshes it (a
// crash-looping container binds again only after its backoff).
func TestForkRefusalFollowsPolicyMoveToStrict(t *testing.T) {
	ctx := context.Background()
	p := policy("policy", "ns")
	p.Spec.Mode = api.ModeAudit
	c, b, w, client := setup(t, p)
	c.options.PodPresent = func(context.Context, string, string, types.UID) (map[string]string, map[string]string, bool, error) {
		return map[string]string{"app": "test"}, teamRed, true, nil
	}
	refused := binding()
	b.failKeys = map[string]bool{bindingKey(refused): true}
	b.failErr = fmt.Errorf("exec section: %w", &ExecBindingTerminalError{Audit: true, ForkedBeforeBind: true, Err: errors.New("adoption refused (AdoptionIdentity)")})
	ready := func(bindings ...Binding) metav1.Condition {
		t.Helper()
		_ = c.Refresh(ctx, func(context.Context, func(Binding) bool) ([]Binding, error) { return bindings, nil })
		return w.reports["policy"].Status.Conditions[0]
	}
	if r := ready(refused); r.Reason != ExecForkedBeforeBind || !strings.Contains(r.Message, "exec coverage ended") {
		t.Fatalf("Audit refusal: %+v", r)
	}
	obj, err := client.Resource(PolicyGVR).Namespace("ns").Get(ctx, "policy", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	obj.SetGeneration(2)
	if err := unstructured.SetNestedField(obj.Object, "enforce", "spec", "mode"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Resource(PolicyGVR).Namespace("ns").Update(ctx, obj, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if r := ready(); r.Reason != ExecForkedBeforeBind || strings.Contains(r.Message, "exec coverage ended") || !strings.Contains(r.Message, "fail closed") {
		t.Fatalf("moved to Strict, between restarts: %+v", r)
	}
}

// CodeRabbit #1456: the reverse move. A Strict refusal whose policy moves
// to Audit during the backoff reports the Audit message, not "fail closed".
func TestForkRefusalFollowsPolicyMoveToAudit(t *testing.T) {
	ctx := context.Background()
	c, b, w, client := setup(t, policy("policy", "ns"))
	c.options.PodPresent = func(context.Context, string, string, types.UID) (map[string]string, map[string]string, bool, error) {
		return map[string]string{"app": "test"}, teamRed, true, nil
	}
	refused := binding()
	b.failKeys = map[string]bool{bindingKey(refused): true}
	b.failErr = fmt.Errorf("exec section: %w", &ExecBindingTerminalError{ForkedBeforeBind: true, Err: errors.New("adoption refused (AdoptionIdentity)")})
	b.protectionUnconfirmed = true
	ready := func(bindings ...Binding) metav1.Condition {
		t.Helper()
		_ = c.Refresh(ctx, func(context.Context, func(Binding) bool) ([]Binding, error) { return bindings, nil })
		return w.reports["policy"].Status.Conditions[0]
	}
	if r := ready(refused); r.Reason != ExecForkedBeforeBind || !strings.Contains(r.Message, "fail closed") {
		t.Fatalf("Strict refusal: %+v", r)
	}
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
	b.protectionUnconfirmed = false
	if r := ready(); r.Reason != ExecForkedBeforeBind || strings.Contains(r.Message, "fail closed") || !strings.Contains(r.Message, "exec coverage ended") {
		t.Fatalf("moved to Audit, between restarts: %+v", r)
	}
}

// #1456 review (High): the binding snapshot lists pods from the API, a
// cache can lag it. A refusal recorded in this pass is never dropped in the
// same pass, so a PodPresent that missed the pod during the refused bind
// does not turn Ready True on the next pass, when the container is in its
// backoff and the pod is found.
func TestForkRefusalSurvivesLaggingPodPresent(t *testing.T) {
	ctx := context.Background()
	c, b, w, _ := setup(t, policy("policy", "ns"))
	found := false
	c.options.PodPresent = func(context.Context, string, string, types.UID) (map[string]string, map[string]string, bool, error) {
		return map[string]string{"app": "test"}, teamRed, found, nil
	}
	refused := binding()
	b.failKeys = map[string]bool{bindingKey(refused): true}
	b.failErr = fmt.Errorf("exec section: %w", &ExecBindingTerminalError{ForkedBeforeBind: true, Err: errors.New("adoption refused (AdoptionIdentity)")})
	b.protectionUnconfirmed = true
	ready := func(bindings ...Binding) metav1.Condition {
		t.Helper()
		_ = c.Refresh(ctx, func(context.Context, func(Binding) bool) ([]Binding, error) { return bindings, nil })
		return w.reports["policy"].Status.Conditions[0]
	}
	if r := ready(refused); r.Reason != ExecForkedBeforeBind {
		t.Fatalf("refused while the cache lags: %+v", r)
	}
	found = true
	if r := ready(); r.Status != metav1.ConditionFalse || r.Reason != ExecForkedBeforeBind {
		t.Fatalf("backoff after the lag: %+v, records %v", r, c.forkRefusals)
	}
}

// #1456 review (Medium): a policy edited so that it no longer selects the
// refused container (spec.containers moved to another container) drops the
// record: no later bind of that container would clear it.
func TestForkRefusalDroppedWhenPolicyStopsSelecting(t *testing.T) {
	ctx := context.Background()
	c, b, w, client := setup(t, policy("policy", "ns"))
	c.options.PodPresent = func(context.Context, string, string, types.UID) (map[string]string, map[string]string, bool, error) {
		return map[string]string{"app": "test"}, teamRed, true, nil
	}
	refused := binding()
	b.failKeys = map[string]bool{bindingKey(refused): true}
	b.failErr = fmt.Errorf("exec section: %w", &ExecBindingTerminalError{ForkedBeforeBind: true, Err: errors.New("adoption refused (AdoptionIdentity)")})
	b.protectionUnconfirmed = true
	ready := func(bindings ...Binding) metav1.Condition {
		t.Helper()
		_ = c.Refresh(ctx, func(context.Context, func(Binding) bool) ([]Binding, error) { return bindings, nil })
		return w.reports["policy"].Status.Conditions[0]
	}
	if r := ready(refused); r.Reason != ExecForkedBeforeBind {
		t.Fatalf("refused: %+v", r)
	}
	obj, err := client.Resource(PolicyGVR).Namespace("ns").Get(ctx, "policy", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	obj.SetGeneration(2)
	if err := unstructured.SetNestedStringSlice(obj.Object, []string{"sidecar"}, "spec", "containers"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Resource(PolicyGVR).Namespace("ns").Update(ctx, obj, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if r := ready(); r.Reason == ExecForkedBeforeBind || len(c.forkRefusals) != 0 {
		t.Fatalf("retargeted to sidecar: %+v, records %v", r, c.forkRefusals)
	}
	// Selection by labels: the pod's current labels no longer match.
	obj.SetGeneration(3)
	if err := unstructured.SetNestedStringSlice(obj.Object, []string{"*"}, "spec", "containers"); err != nil {
		t.Fatal(err)
	}
	if err := unstructured.SetNestedStringMap(obj.Object, map[string]string{"app": "test"}, "spec", "selector", "podSelector", "matchLabels"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Resource(PolicyGVR).Namespace("ns").Update(ctx, obj, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if r := ready(refused); r.Reason != ExecForkedBeforeBind {
		t.Fatalf("refused again: %+v", r)
	}
	c.options.PodPresent = func(context.Context, string, string, types.UID) (map[string]string, map[string]string, bool, error) {
		return map[string]string{"app": "relabelled"}, teamRed, true, nil
	}
	if r := ready(); r.Reason == ExecForkedBeforeBind || len(c.forkRefusals) != 0 {
		t.Fatalf("relabelled pod: %+v, records %v", r, c.forkRefusals)
	}
}

// #1456 review: PodPresent reads the API under the controller lock. During an
// outage every kept record would wait its own timeout; one deadline bounds
// the whole pass, and every record whose read failed is kept.
func TestForkRefusalPassSharesOneDeadline(t *testing.T) {
	ctx := context.Background()
	c, b, w, _ := setup(t, policy("policy", "ns"))
	c.options.PodPresent = func(ctx context.Context, _, _ string, _ types.UID) (map[string]string, map[string]string, bool, error) {
		<-ctx.Done()
		return nil, nil, false, ctx.Err()
	}
	b.failKeys = map[string]bool{}
	b.failErr = fmt.Errorf("exec section: %w", &ExecBindingTerminalError{ForkedBeforeBind: true, Err: errors.New("adoption refused (AdoptionIdentity)")})
	b.protectionUnconfirmed = true
	var refused []Binding
	for i := range 4 {
		r := binding()
		r.ContainerID, r.CgroupID, r.PodUID, r.PodName = fmt.Sprintf("container-%d", i), uint64(20+i), types.UID(fmt.Sprintf("pod-%d", i)), fmt.Sprintf("pod-%d", i)
		b.failKeys[bindingKey(r)] = true
		refused = append(refused, r)
	}
	_ = c.Refresh(ctx, func(context.Context, func(Binding) bool) ([]Binding, error) { return refused, nil })
	if len(c.forkRefusals) != len(refused) {
		t.Fatalf("records %v", c.forkRefusals)
	}
	start := time.Now()
	_ = c.Refresh(ctx, func(context.Context, func(Binding) bool) ([]Binding, error) { return nil, nil })
	if d := time.Since(start); d > forkRefusalPassTimeout+time.Second {
		t.Fatalf("the pass took %v for %d records, want about one deadline (%v)", d, len(refused), forkRefusalPassTimeout)
	}
	if r := w.reports["policy"].Status.Conditions[0]; len(c.forkRefusals) != len(refused) || r.Reason != ExecForkedBeforeBind {
		t.Fatalf("%+v, records %v", r, c.forkRefusals)
	}
}

// #1456 reviews: the selection recheck of a kept refusal uses the pod's and
// the namespace's labels read from the API in that pass, never the
// refusal's own or a cache's, which can be older than an edit either way. A
// Strict cluster policy (app=old, team=red) refused a container next to a
// healthy sibling; during its backoff the policy's selectors, the pod or the
// namespace move. A match on the current labels keeps the record (pod and
// selector, or namespace and selector, moved together), a mismatch drops it
// (no later bind of the container would), and a read error keeps it.
func TestForkRefusalSelectionOnAPILabels(t *testing.T) {
	appOld, appNew := map[string]string{"app": "old"}, map[string]string{"app": "new"}
	teamBlue, teamGreen := map[string]string{"team": "blue"}, map[string]string{"team": "green"}
	for _, tc := range []struct {
		name                       string
		podSelector, nsSelector    map[string]string
		podLabels, namespaceLabels map[string]string
		err                        error
		kept                       bool
	}{
		{name: "pod and selector moved", podSelector: appNew, podLabels: appNew, namespaceLabels: teamRed, kept: true},
		{name: "namespace and selector moved", nsSelector: teamBlue, podLabels: appOld, namespaceLabels: teamBlue, kept: true},
		{name: "read error after a selector edit", podSelector: appNew, err: errors.New("api down"), kept: true},
		{name: "namespace read error", nsSelector: teamBlue, err: errors.New("namespace ns: api down"), kept: true},
		{name: "only the pod selector moved", podSelector: appNew, podLabels: appOld, namespaceLabels: teamRed},
		{name: "only the namespace selector moved", nsSelector: teamBlue, podLabels: appOld, namespaceLabels: teamRed},
		{name: "only the namespace relabelled", podLabels: appOld, namespaceLabels: teamGreen},
		{name: "only the pod relabelled", podLabels: appNew, namespaceLabels: teamRed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			cluster := clusterPolicy("cluster")
			cluster.Spec.Selector.PodSelector = metav1.LabelSelector{MatchLabels: appOld}
			cluster.Spec.Selector.NamespaceSelector = &metav1.LabelSelector{MatchLabels: teamRed}
			c, b, w, client := setup(t, cluster)
			c.options.PodPresent = func(context.Context, string, string, types.UID) (map[string]string, map[string]string, bool, error) {
				return appOld, teamRed, true, nil
			}
			refused, sibling := binding(), binding()
			refused.PodLabels, sibling.PodLabels = appOld, appOld
			sibling.ContainerID, sibling.CgroupID, sibling.PodUID, sibling.PodName = "sibling", 30, "pod-2", "pod-2"
			b.failKeys = map[string]bool{bindingKey(refused): true}
			b.failErr = fmt.Errorf("exec section: %w", &ExecBindingTerminalError{ForkedBeforeBind: true, Err: errors.New("adoption refused (AdoptionIdentity)")})
			b.protectionUnconfirmed = true
			_ = c.Refresh(ctx, func(context.Context, func(Binding) bool) ([]Binding, error) { return []Binding{refused, sibling}, nil })
			if len(c.forkRefusals) != 1 {
				t.Fatalf("records %v", c.forkRefusals)
			}
			b.protectionUnconfirmed = false
			if tc.podSelector != nil || tc.nsSelector != nil {
				obj, err := client.Resource(ClusterPolicyGVR).Get(ctx, "cluster", metav1.GetOptions{})
				if err != nil {
					t.Fatal(err)
				}
				obj.SetGeneration(2)
				for field, labels := range map[string]map[string]string{"podSelector": tc.podSelector, "namespaceSelector": tc.nsSelector} {
					if labels == nil {
						continue
					}
					if err := unstructured.SetNestedStringMap(obj.Object, labels, "spec", "selector", field, "matchLabels"); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := client.Resource(ClusterPolicyGVR).Update(ctx, obj, metav1.UpdateOptions{}); err != nil {
					t.Fatal(err)
				}
			}
			c.options.PodPresent = func(context.Context, string, string, types.UID) (map[string]string, map[string]string, bool, error) {
				if tc.err != nil {
					return nil, nil, false, tc.err
				}
				return tc.podLabels, tc.namespaceLabels, true, nil
			}
			healthy := sibling
			if tc.namespaceLabels != nil {
				healthy.NamespaceLabels = tc.namespaceLabels
			}
			_ = c.Refresh(ctx, func(context.Context, func(Binding) bool) ([]Binding, error) { return []Binding{healthy}, nil })
			// The record count and the reason separately: a record kept
			// but not reported must fail a drop case too.
			want := 0
			if tc.kept {
				want = 1
			}
			if len(c.forkRefusals) != want {
				t.Fatalf("records %v, want %d", c.forkRefusals, want)
			}
			if r := w.reports["cluster"].Status.Conditions[0]; (r.Reason == ExecForkedBeforeBind) != tc.kept {
				t.Fatalf("reason %s, want ExecForkedBeforeBind %v: %+v", r.Reason, tc.kept, r)
			}
		})
	}
}

// teamRed is binding()'s namespace labels.
var teamRed = map[string]string{"team": "red"}

// CodeRabbit #1456 (Major): a restarted container whose sourced policy fails
// to prepare (no previous plan of its new binding) is not bound by that
// pass; its refusal record is kept and reported, also once the container is
// gone from the snapshot, never dropped as if the bind had succeeded.
func TestForkRefusalKeptWhenPolicyFailsToPrepare(t *testing.T) {
	ctx := context.Background()
	p := policy("policy", "ns")
	p.Spec.Sources = []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}
	c, b, w, _ := setup(t, p)
	missing := false
	c.resolver = resolverFunc(func(context.Context, string, string, string) ([]api.ExecRule, error) {
		if missing {
			return nil, errors.New("missing profile")
		}
		return []api.ExecRule{{Rule: api.Rule{Name: "profile", Action: api.ActionAllow}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/bin/ls"}}}}}, nil
	})
	c.options.PodPresent = func(context.Context, string, string, types.UID) (map[string]string, map[string]string, bool, error) {
		return map[string]string{"app": "test"}, teamRed, true, nil
	}
	refused := binding()
	b.failKeys = map[string]bool{bindingKey(refused): true}
	b.failErr = fmt.Errorf("exec section: %w", &ExecBindingTerminalError{ForkedBeforeBind: true, Err: errors.New("adoption refused (AdoptionIdentity)")})
	b.protectionUnconfirmed = true
	ready := func(bindings ...Binding) metav1.Condition {
		t.Helper()
		_ = c.Refresh(ctx, func(context.Context, func(Binding) bool) ([]Binding, error) { return bindings, nil })
		return w.reports["policy"].Status.Conditions[0]
	}
	if r := ready(refused); r.Reason != ExecForkedBeforeBind {
		t.Fatalf("refused: %+v", r)
	}
	missing = true
	restarted := refused
	restarted.ContainerID, restarted.CgroupID = "container-2", 13
	ready(restarted)
	if len(c.forkRefusals) != 1 {
		t.Fatalf("restarted, prepare failed: records %v, want the refusal kept", c.forkRefusals)
	}
	r := ready()
	if len(c.forkRefusals) != 1 {
		t.Fatalf("container gone: records %v, want the refusal kept", c.forkRefusals)
	}
	if r.Reason != ExecForkedBeforeBind {
		t.Fatalf("container gone: %+v, want ExecForkedBeforeBind", r)
	}
}
