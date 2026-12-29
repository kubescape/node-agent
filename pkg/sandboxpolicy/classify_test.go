package sandboxpolicy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	filepolicy "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_file/policy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ktesting "k8s.io/client-go/testing"
)

const testExemptionKey = "sandbox.kubescape.io/exempt"

// fakePods is the informer view of the pods, for a PodSource.
type fakePods struct {
	pods    map[string]PodFacts
	epoch   atomic.Uint64
	lookups atomic.Int64
	// fetched, when set, is what Fetch returns.
	fetched *PodFacts
	fetches atomic.Int64
}

func newFakePods(pods map[string]PodFacts) *fakePods { return &fakePods{pods: pods} }

func (f *fakePods) source() PodSource {
	src := PodSource{
		ExemptionKey: testExemptionKey,
		InputEpoch:   f.epoch.Load,
		Lookup: func(namespace, name string) (PodFacts, bool) {
			f.lookups.Add(1)
			p, ok := f.pods[namespace+"/"+name]
			return p, ok
		},
	}
	if f.fetched != nil {
		src.Fetch = func(context.Context, string, string) (PodFacts, bool) {
			f.fetches.Add(1)
			return *f.fetched, true
		}
	}
	return src
}

// testPod returns the NRI view and the informer view of a pod with one
// regular container "app" and the label app=test.
func testPod(namespace, name string) (NRIPod, PodFacts) {
	uid := types.UID(namespace + "-" + name + "-uid")
	return NRIPod{UID: uid, Namespace: namespace, Name: name, Annotations: map[string]string{ConfigSourceAnnotation: "api"}},
		PodFacts{UID: uid, Labels: map[string]string{"app": "test"}, Containers: []PodContainer{{Name: "app", Kind: "regular"}}, NamespaceLabels: map[string]string{"team": "red"}}
}

func classifyOne(t *testing.T, c *Controller, pod NRIPod, facts PodFacts) PodClassification {
	t.Helper()
	pods := newFakePods(map[string]PodFacts{pod.Namespace + "/" + pod.Name: facts})
	return c.ClassifyPod(context.Background(), ClassifyRequest{Pod: pod}, pods.source())
}

func classifyContainer(t *testing.T, c *Controller, pod NRIPod, facts PodFacts, container string) PodClassification {
	t.Helper()
	pods := newFakePods(map[string]PodFacts{pod.Namespace + "/" + pod.Name: facts})
	return c.ClassifyPod(context.Background(), ClassifyRequest{Pod: pod, Container: container}, pods.source())
}

func syncedController(t *testing.T, objects ...runtime.Object) *Controller {
	t.Helper()
	c, _, _, _ := setup(t, objects...)
	_ = c.InitialSync(context.Background())
	return c
}

func privPolicy(name, namespace string) *api.SandboxPolicy {
	p := policy(name, namespace)
	p.Spec.Privilege = privilegeSection(api.ActionDeny)
	return p
}

func TestClassifyNilSnapshotIsUnknown(t *testing.T) {
	c, _, _, _ := setup(t, privPolicy("priv", "ns"))
	pod, facts := testPod("ns", "pod")
	got := classifyOne(t, c, pod, facts)
	if got.Class != PodUnknown || !strings.Contains(got.Reason, "snapshot") {
		t.Fatalf("before the first reconcile: %+v", got)
	}
	if plans, ok := c.PodPlans([]Binding{{PodUID: facts.UID, Namespace: "ns", PodName: "pod", ContainerName: "app", Kind: "regular"}}); ok || plans != nil {
		t.Fatalf("PodPlans before the first reconcile: %+v %v", plans, ok)
	}
	var zero PodClassification
	if zero.Class != PodUnknown {
		t.Fatal("the zero classification must be Unknown")
	}
}

// v5.1 addendum item 1: a policy added while bindingError is set is visible
// to ClassifyPod (reconcile returns early, its defer still publishes).
func TestClassifySnapshotPublishedWhileBindingErrorIsSet(t *testing.T) {
	ctx := context.Background()
	c := syncedController(t)
	if err := c.ReportBindingFailure(ctx, errors.New("discovery incomplete")); err == nil {
		t.Fatal("binding failure hidden")
	}
	c.mu.Lock()
	before := c.configSeq
	c.mu.Unlock()
	pod, facts := testPod("ns", "pod")
	if got := classifyOne(t, c, pod, facts); got.Class != PodUnselected {
		t.Fatalf("no policy yet: %+v", got)
	}
	c.AddHandler(ctx, privPolicy("added", "ns"))
	c.mu.Lock()
	bindingErr, after := c.bindingError, c.configSeq
	c.mu.Unlock()
	if bindingErr == nil || after != before+1 {
		t.Fatalf("bindingError %v, configSeq %d -> %d", bindingErr, before, after)
	}
	got := classifyOne(t, c, pod, facts)
	plan, ok := got.Sections[SectionPrivilege]
	if got.Class != PodSelected || !ok || len(plan.Plan.Policies) != 1 || plan.Plan.Policies[0].Identity.Name != "added" || got.Seq.Config != after {
		t.Fatalf("a policy added under bindingError: %+v", got)
	}
}

// A configuration error publishes a snapshot that classifies every pod
// Unknown; the recovery publishes a usable one.
func TestClassifySnapshotPublishedOnConfigError(t *testing.T) {
	ctx := context.Background()
	c, _, _, client := setup(t, privPolicy("priv", "ns"))
	if err := c.InitialSync(ctx); err != nil {
		t.Fatal(err)
	}
	pod, facts := testPod("ns", "pod")
	if got := classifyOne(t, c, pod, facts); got.Class != PodSelected {
		t.Fatalf("synced: %+v", got)
	}
	failing := true
	client.PrependReactor("list", "clustersandboxpolicies", func(ktesting.Action) (bool, runtime.Object, error) {
		if failing {
			return true, nil, errors.New("disconnected")
		}
		return false, nil, nil
	})
	if err := c.Refresh(ctx, nil); err == nil {
		t.Fatal("hidden listing failure")
	}
	got := classifyOne(t, c, pod, facts)
	if got.Class != PodUnknown || !strings.Contains(got.Reason, "configuration unavailable") {
		t.Fatalf("configuration error: %+v", got)
	}
	if _, ok := c.PodPlans([]Binding{{PodUID: facts.UID, Namespace: "ns", PodName: "pod", ContainerName: "app", Kind: "regular"}}); ok {
		t.Fatal("PodPlans under a configuration error")
	}
	failing = false
	if err := c.InitialSync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := classifyOne(t, c, pod, facts); got.Class != PodSelected {
		t.Fatalf("recovered: %+v", got)
	}
}

// A CIDR write bumps configSeq at once; the snapshot keeps its own configSeq
// and CIDRs until the next reconcile republishes.
func TestClassifySnapshotClusterCIDRs(t *testing.T) {
	ctx := context.Background()
	c := syncedController(t, privPolicy("priv", "ns"))
	first := c.classify.Load()
	cidrs := ClusterCIDRs{Pods: []string{"10.0.0.0/16"}}
	if !c.SetClusterCIDRs(cidrs) {
		t.Fatal("CIDRs unchanged")
	}
	c.mu.Lock()
	seq := c.configSeq
	c.mu.Unlock()
	if seq != first.configSeq+1 || c.classify.Load() != first {
		t.Fatalf("configSeq %d, snapshot %d replaced early", seq, first.configSeq)
	}
	if err := c.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	next := c.classify.Load()
	if next.configSeq != seq || len(next.clusterCIDRs.Pods) != 1 {
		t.Fatalf("republished snapshot: %d %+v", next.configSeq, next.clusterCIDRs)
	}
	// A reconcile without a write keeps the configSeq.
	if err := c.Reconcile(ctx); err != nil || c.classify.Load().configSeq != seq {
		t.Fatalf("unchanged reconcile: %v", err)
	}
}

func TestClassifyExemption(t *testing.T) {
	c := syncedController(t, privPolicy("priv", "ns"))
	unsynced, _, _, _ := setup(t)
	for _, tc := range []struct {
		name        string
		annotations map[string]string
		container   string
		want        PodClass
		exempt      bool
	}{
		{"none", nil, "", PodSelected, false},
		{"key", map[string]string{testExemptionKey: "true"}, "", PodUnselected, true},
		{"pod form", map[string]string{testExemptionKey + "/pod": "true"}, "", PodUnselected, true},
		{"pod form before the key", map[string]string{testExemptionKey + "/pod": "false", testExemptionKey: "true"}, "", PodSelected, false},
		{"container form at create", map[string]string{testExemptionKey + "/container.app": "true"}, "app", PodUnselected, true},
		{"container form before the pod form", map[string]string{testExemptionKey + "/container.app": "false", testExemptionKey + "/pod": "true"}, "app", PodSelected, false},
		{"container form does not exempt the sandbox", map[string]string{testExemptionKey + "/container.app": "true"}, "", PodSelected, false},
		{"another container's form", map[string]string{testExemptionKey + "/container.other": "true"}, "app", PodSelected, false},
		{"not a boolean", map[string]string{testExemptionKey: "yes please"}, "", PodUnknown, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pod, facts := testPod("ns", "pod")
			for k, v := range tc.annotations {
				pod.Annotations[k] = v
			}
			pods := newFakePods(map[string]PodFacts{"ns/pod": facts})
			pods.fetched = &facts
			got := c.ClassifyPod(context.Background(), ClassifyRequest{Pod: pod, Container: tc.container}, pods.source())
			if got.Class != tc.want || got.Exempt != tc.exempt {
				t.Fatalf("got %+v", got)
			}
			if tc.exempt {
				// The exemption never waits for the API (no Fetch; the cache
				// Lookup only flags ExemptButSelected), and it holds before
				// the first snapshot.
				if pods.fetches.Load() != 0 {
					t.Fatal("an exempt pod was fetched")
				}
				if got := unsynced.ClassifyPod(context.Background(), ClassifyRequest{Pod: pod, Container: tc.container}, pods.source()); got.Class != PodUnselected || !got.Exempt {
					t.Fatalf("exempt without a snapshot: %+v", got)
				}
			}
		})
	}
	// No key configured: no exemption.
	pod, facts := testPod("ns", "pod")
	pod.Annotations[testExemptionKey] = "true"
	pods := newFakePods(map[string]PodFacts{"ns/pod": facts})
	src := pods.source()
	src.ExemptionKey = ""
	if got := c.ClassifyPod(context.Background(), ClassifyRequest{Pod: pod}, src); got.Class != PodSelected {
		t.Fatalf("no key: %+v", got)
	}
}

func TestClassifyStaticPods(t *testing.T) {
	c := syncedController(t, privPolicy("priv", "kube-system"))
	pod, facts := testPod("kube-system", "etcd-node")
	pod.UID = "static-hash"
	pod.Annotations = map[string]string{ConfigSourceAnnotation: "file"}
	mirror := facts
	mirror.UID = "mirror-uid"
	for _, tc := range []struct {
		name   string
		mirror map[string]string
		want   PodClass
	}{
		{"mirror names the static UID", map[string]string{configMirrorAnnotation: "static-hash"}, PodSelected},
		{"mirror names another UID", map[string]string{configMirrorAnnotation: "other"}, PodUnknown},
		{"no mirror annotation", nil, PodUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := mirror
			m.Annotations = tc.mirror
			if got := classifyOne(t, c, pod, m); got.Class != tc.want {
				t.Fatalf("got %+v", got)
			}
		})
	}
	pods := newFakePods(nil)
	if got := c.ClassifyPod(context.Background(), ClassifyRequest{Pod: pod}, pods.source()); got.Class != PodUnknown || !strings.Contains(got.Reason, "mirror") {
		t.Fatalf("no mirror pod: %+v", got)
	}
	// A pod whose UID equals the mirror's would match only as an API pod.
	apiPod := pod
	apiPod.Annotations = map[string]string{ConfigSourceAnnotation: "api"}
	m := mirror
	m.Annotations = map[string]string{configMirrorAnnotation: "static-hash"}
	if got := classifyOne(t, c, apiPod, m); got.Class != PodUnknown {
		t.Fatalf("an API pod is not matched through a mirror annotation: %+v", got)
	}
}

func TestClassifyInformerMiss(t *testing.T) {
	c := syncedController(t, privPolicy("priv", "ns"))
	pod, facts := testPod("ns", "pod")
	pods := newFakePods(nil)
	if got := c.ClassifyPod(context.Background(), ClassifyRequest{Pod: pod}, pods.source()); got.Class != PodUnknown || !strings.Contains(got.Reason, "not known") {
		t.Fatalf("informer miss: %+v", got)
	}
	// A pod recreated under the same name: the informer's UID differs.
	stale := facts
	stale.UID = "old"
	if got := classifyOne(t, c, pod, stale); got.Class != PodUnknown {
		t.Fatalf("UID mismatch: %+v", got)
	}
	// The hook (S5's bounded GET) is asked on a miss only.
	pods.fetched = &facts
	if got := c.ClassifyPod(context.Background(), ClassifyRequest{Pod: pod}, pods.source()); got.Class != PodSelected || pods.fetches.Load() != 1 {
		t.Fatalf("fetched: %+v after %d fetches", got, pods.fetches.Load())
	}
	pods.pods = map[string]PodFacts{"ns/pod": facts}
	if got := c.ClassifyPod(context.Background(), ClassifyRequest{Pod: pod}, pods.source()); got.Class != PodSelected || pods.fetches.Load() != 1 {
		t.Fatalf("informer hit: %+v after %d fetches", got, pods.fetches.Load())
	}
	// A fetched pod with another UID is still a miss.
	pods.pods = nil
	pods.fetched = &stale
	if got := c.ClassifyPod(context.Background(), ClassifyRequest{Pod: pod}, pods.source()); got.Class != PodUnknown {
		t.Fatalf("fetched UID mismatch: %+v", got)
	}
	// A source without its required functions is Unknown.
	if got := c.ClassifyPod(context.Background(), ClassifyRequest{Pod: pod}, PodSource{}); got.Class != PodUnknown {
		t.Fatalf("empty source: %+v", got)
	}
}

// An errored ClusterSandboxPolicy is in scope for every pod; an errored
// SandboxPolicy only for its own namespace, whatever its selector.
func TestClassifyErroredPolicyInScope(t *testing.T) {
	brokenCluster := clusterPolicy("broken-cluster")
	brokenCluster.Spec.Containers = nil
	brokenCluster.Spec.Selector.PodSelector = metav1.LabelSelector{MatchLabels: map[string]string{"never": "matches"}}
	c := syncedController(t, brokenCluster)
	for _, ns := range []string{"ns", "other", "kube-system"} {
		pod, facts := testPod(ns, "pod")
		if got := classifyOne(t, c, pod, facts); got.Class != PodUnknown || !strings.Contains(got.Reason, "broken-cluster") {
			t.Fatalf("%s: %+v", ns, got)
		}
	}
	brokenNs := policy("broken", "ns")
	brokenNs.Spec.Containers = nil
	brokenNs.Spec.Selector.PodSelector = metav1.LabelSelector{MatchLabels: map[string]string{"never": "matches"}}
	c = syncedController(t, brokenNs, privPolicy("priv", "other"))
	pod, facts := testPod("ns", "pod")
	if got := classifyOne(t, c, pod, facts); got.Class != PodUnknown || !strings.Contains(got.Reason, "broken") {
		t.Fatalf("own namespace: %+v", got)
	}
	pod, facts = testPod("other", "pod")
	if got := classifyOne(t, c, pod, facts); got.Class != PodSelected {
		t.Fatalf("other namespace: %+v", got)
	}
	pod, facts = testPod("third", "pod")
	if got := classifyOne(t, c, pod, facts); got.Class != PodUnselected {
		t.Fatalf("unrelated namespace: %+v", got)
	}
}

// A selecting policy with a class or compile error is Unknown; one that
// does not select the pod is not.
func TestClassifyClassAndCompileErrors(t *testing.T) {
	dependent := policy("dependent", "ns")
	dependent.Spec.Exec.Rules[0].Target.PathClass = []string{"broken"}
	dependent.Spec.Selector.PodSelector = metav1.LabelSelector{MatchLabels: map[string]string{"role": "dependent"}}
	classes := &api.SandboxPolicyClasses{TypeMeta: metav1.TypeMeta{APIVersion: api.SchemeGroupVersion.String(), Kind: "SandboxPolicyClasses"}, ObjectMeta: metav1.ObjectMeta{Name: "classes", UID: "classes"}, Spec: api.PolicyClasses{PathClasses: map[string][]string{"broken": {"/bin/one"}}}}
	duplicate := classes.DeepCopy()
	duplicate.Name, duplicate.UID = "duplicate", "duplicate"
	missing := policy("missing-class", "ns")
	missing.Spec.Exec.Rules[0].Target.PathClass = []string{"missing"}
	missing.Spec.Selector.PodSelector = metav1.LabelSelector{MatchLabels: map[string]string{"role": "missing"}}
	c := syncedController(t, dependent, missing, classes, duplicate)
	for role, reason := range map[string]string{"dependent": "class error", "missing": "does not compile"} {
		pod, facts := testPod("ns", role)
		facts.Labels = map[string]string{"role": role}
		if got := classifyOne(t, c, pod, facts); got.Class != PodUnknown || !strings.Contains(got.Reason, reason) {
			t.Fatalf("%s: %+v", role, got)
		}
	}
	pod, facts := testPod("ns", "plain")
	if got := classifyOne(t, c, pod, facts); got.Class != PodUnselected {
		t.Fatalf("not selected by the broken policies: %+v", got)
	}
	// A ContainerProfile source does not hide the class error (an Audit
	// Sources pod may start; an Unknown one is refused).
	sourced := dependent.DeepCopy()
	sourced.Name, sourced.UID = "sourced", "sourced"
	sourced.Spec.Mode = api.ModeAudit
	sourced.Spec.Sources = []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}
	sourced.Spec.Selector.PodSelector = metav1.LabelSelector{MatchLabels: map[string]string{"role": "sourced"}}
	pod, facts = testPod("ns", "sourced")
	facts.Labels = map[string]string{"role": "sourced"}
	if got := classifyOne(t, syncedController(t, sourced, classes, duplicate), pod, facts); got.Class != PodUnknown || !strings.Contains(got.Reason, "class error") {
		t.Fatalf("sources with a class error: %+v", got)
	}
}

func TestClassifyTooManyPolicies(t *testing.T) {
	var objects []runtime.Object
	for i := 0; i <= MaxPoliciesPerBinding; i++ {
		objects = append(objects, privPolicy(fmt.Sprintf("priv-%d", i), "ns"))
	}
	c := syncedController(t, objects...)
	pod, facts := testPod("ns", "pod")
	if got := classifyOne(t, c, pod, facts); got.Class != PodUnknown || !strings.Contains(got.Reason, "65 policies") {
		t.Fatalf("over the limit: %+v", got)
	}
	c = syncedController(t, objects[:MaxPoliciesPerBinding]...)
	if got := classifyOne(t, c, pod, facts); got.Class != PodSelected || len(got.Sections[SectionPrivilege].Plan.Policies) != MaxPoliciesPerBinding {
		t.Fatalf("at the limit: %+v", got)
	}
}

func TestClassifySelectedAndUnselected(t *testing.T) {
	priv := privPolicy("priv", "ns")
	priv.Spec.Mode = api.ModeAudit
	priv.Spec.Exec = nil
	net := policy("net", "ns")
	net.Spec.PolicySpec = netSpec(api.ActionDeny)
	off := privPolicy("off", "ns")
	off.Spec.Mode = api.ModeOff
	off.Spec.Selector.PodSelector = metav1.LabelSelector{MatchLabels: map[string]string{"role": "off"}}
	c := syncedController(t, priv, net, off)
	pod, facts := testPod("ns", "pod")
	got := classifyOne(t, c, pod, facts)
	if got.Class != PodSelected || got.Shape != 0 || !got.Strict || got.Exec || len(got.Sections) != 2 {
		t.Fatalf("selected: %+v", got)
	}
	p, n := got.Sections[SectionPrivilege], got.Sections[SectionNetwork]
	if p.Strict || !n.Strict || p.Digest == "" || p.Digest != SectionDigest(p.Plan, SectionPrivilege) || n.Digest != SectionDigest(n.Plan, SectionNetwork) || p.Digest == n.Digest {
		t.Fatalf("sections: %+v %+v", p, n)
	}
	// Each section's plan holds only that section.
	if p.Plan.Policies[0].Network != nil || n.Plan.Policies[0].Privilege != nil || n.Plan.Policies[0].Network == nil {
		t.Fatalf("section contents: %+v %+v", p.Plan.Policies, n.Plan.Policies)
	}
	// The digest is stable, and follows a policy edit.
	if again := classifyOne(t, c, pod, facts); again.Sections[SectionPrivilege].Digest != p.Digest {
		t.Fatal("digest not stable")
	}
	edited := priv.DeepCopy()
	edited.Generation = 2
	edited.Spec.Privilege = privilegeSection(api.ActionAllow)
	c.ModifyHandler(context.Background(), edited)
	if next := classifyOne(t, c, pod, facts); next.Sections[SectionPrivilege].Digest == p.Digest || next.Sections[SectionNetwork].Digest != n.Digest {
		t.Fatalf("digest after an edit: %+v", next)
	}
	// Only an Off policy selects: Unselected, authoritatively.
	pod, facts = testPod("ns", "off")
	facts.Labels = map[string]string{"role": "off"}
	c = syncedController(t, off)
	if got := classifyOne(t, c, pod, facts); got.Class != PodUnselected || got.Reason != "unselected" {
		t.Fatalf("Off only: %+v", got)
	}
	// An exec-only policy selects the pod with no section plan.
	c = syncedController(t, policy("exec", "ns"))
	if got := classifyOne(t, c, pod, facts); got.Class != PodSelected || !got.Exec || !got.Strict || len(got.Sections) != 0 || got.Shape != 0 {
		t.Fatalf("exec only: %+v", got)
	}
}

func TestClassifyShapes(t *testing.T) {
	t.Run("sources", func(t *testing.T) {
		sourced := privPolicy("sourced", "ns")
		sourced.Spec.Sources = []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}
		c := syncedController(t, sourced, privPolicy("plain", "ns"))
		pod, facts := testPod("ns", "pod")
		got := classifyOne(t, c, pod, facts)
		if got.Class != PodSelected || got.Shape != ShapeSources || len(got.Sections) != 0 || !got.Exec {
			t.Fatalf("sources: %+v", got)
		}
	})
	t.Run("init container under *", func(t *testing.T) {
		net := policy("net", "ns")
		net.Spec.PolicySpec = netSpec(api.ActionDeny)
		net.Spec.Containers = []string{"app", "setup"}
		c := syncedController(t, privPolicy("priv", "ns"), net)
		pod, facts := testPod("ns", "pod")
		facts.Containers = append(facts.Containers, PodContainer{Name: "setup", Kind: "init"})
		got := classifyOne(t, c, pod, facts)
		// "*" selects regular containers only: the init container lacks
		// the privilege policy. The network policy names both.
		if got.Class != PodSelected || got.Shape != ShapeDifferentSets {
			t.Fatalf("init container: %+v", got)
		}
		if _, ok := got.Sections[SectionPrivilege]; ok {
			t.Fatal("a section with different sets has no plan")
		}
		if n, ok := got.Sections[SectionNetwork]; !ok || len(n.Plan.Policies) != 1 {
			t.Fatalf("the uniform section keeps its plan: %+v", got.Sections)
		}
	})
	t.Run("different sets among regular containers", func(t *testing.T) {
		web := privPolicy("web-only", "ns")
		web.Spec.Containers = []string{"web"}
		c := syncedController(t, privPolicy("all", "ns"), web)
		pod, facts := testPod("ns", "pod")
		facts.Containers = append(facts.Containers, PodContainer{Name: "web", Kind: "regular"})
		if got := classifyOne(t, c, pod, facts); got.Shape != ShapeDifferentSets || len(got.Sections) != 0 {
			t.Fatalf("different sets: %+v", got)
		}
	})
	t.Run("container in the pod cgroup", func(t *testing.T) {
		c := syncedController(t, privPolicy("priv", "ns"))
		pod, facts := testPod("ns", "pod")
		pods := newFakePods(map[string]PodFacts{"ns/pod": facts})
		got := c.ClassifyPod(context.Background(), ClassifyRequest{Pod: pod, Container: "app", ContainerInPodCgroup: true}, pods.source())
		if got.Class != PodSelected || got.Shape != ShapeContainerInPodCgroup || len(got.Sections) != 1 {
			t.Fatalf("container in the pod cgroup: %+v", got)
		}
		// An unselected pod has no shape.
		other, otherFacts := testPod("elsewhere", "pod")
		pods = newFakePods(map[string]PodFacts{"elsewhere/pod": otherFacts})
		if got := c.ClassifyPod(context.Background(), ClassifyRequest{Pod: other, Container: "app", ContainerInPodCgroup: true}, pods.source()); got.Class != PodUnselected || got.Shape != 0 {
			t.Fatalf("unselected: %+v", got)
		}
		// A container the pod spec does not declare is Unknown.
		pods = newFakePods(map[string]PodFacts{"ns/pod": facts})
		if got := c.ClassifyPod(context.Background(), ClassifyRequest{Pod: pod, Container: "debug"}, pods.source()); got.Class != PodUnknown {
			t.Fatalf("undeclared container: %+v", got)
		}
	})
	t.Run("no container", func(t *testing.T) {
		c := syncedController(t, privPolicy("priv", "ns"))
		pod, facts := testPod("ns", "pod")
		facts.Containers = nil
		if got := classifyOne(t, c, pod, facts); got.Class != PodUnknown {
			t.Fatalf("no container: %+v", got)
		}
	})
}

// The classification carries the snapshot's configSeq and the input epoch
// of the lookup, retried once when a bump races it.
func TestClassifySeq(t *testing.T) {
	c := syncedController(t, privPolicy("priv", "ns"))
	pod, facts := testPod("ns", "pod")
	pods := newFakePods(map[string]PodFacts{"ns/pod": facts})
	pods.epoch.Store(7)
	src := pods.source()
	got := c.ClassifyPod(context.Background(), ClassifyRequest{Pod: pod}, src)
	if got.Seq != (Seq{Config: c.classify.Load().configSeq, Input: 7}) || pods.lookups.Load() != 1 {
		t.Fatalf("seq %+v after %d lookups", got.Seq, pods.lookups.Load())
	}
	lookup := src.Lookup
	bumped := false
	src.Lookup = func(namespace, name string) (PodFacts, bool) {
		if !bumped {
			bumped = true
			pods.epoch.Add(1)
		}
		return lookup(namespace, name)
	}
	got = c.ClassifyPod(context.Background(), ClassifyRequest{Pod: pod}, src)
	if got.Seq.Input != 8 || pods.lookups.Load() != 3 || got.Class != PodSelected {
		t.Fatalf("raced: %+v after %d lookups", got, pods.lookups.Load())
	}
}

// ClassifyPod and PodPlans read the snapshot only: they finish while c.mu is
// held (as Refresh holds it across the API listings).
func TestClassifyNeverWaitsForControllerLock(t *testing.T) {
	c := syncedController(t, privPolicy("priv", "ns"))
	pod, facts := testPod("ns", "pod")
	pods := newFakePods(map[string]PodFacts{"ns/pod": facts})
	c.mu.Lock()
	defer c.mu.Unlock()
	done := make(chan PodClassification, 1)
	go func() {
		got := c.ClassifyPod(context.Background(), ClassifyRequest{Pod: pod}, pods.source())
		_, _ = c.PodPlans([]Binding{{PodUID: facts.UID, Namespace: "ns", PodName: "pod", ContainerName: "app", Kind: "regular"}})
		done <- got
	}()
	select {
	case got := <-done:
		if got.Class != PodSelected {
			t.Fatalf("classified under c.mu: %+v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ClassifyPod or PodPlans waited for c.mu")
	}
}

// Concurrent classification while reconciles publish snapshots (run with
// -race).
func TestClassifyConcurrentWithReconcile(t *testing.T) {
	ctx := context.Background()
	c := syncedController(t, privPolicy("priv", "ns"))
	pod, facts := testPod("ns", "pod")
	pods := newFakePods(map[string]PodFacts{"ns/pod": facts})
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		var last uint64
		for {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			got := c.ClassifyPod(ctx, ClassifyRequest{Pod: pod}, pods.source())
			if got.Class != PodSelected {
				done <- fmt.Errorf("classified %+v", got)
				return
			}
			if got.Seq.Config < last {
				done <- fmt.Errorf("configSeq went back: %d after %d", got.Seq.Config, last)
				return
			}
			last = got.Seq.Config
		}
	}()
	for i := 0; i < 20; i++ {
		edited := privPolicy("priv", "ns")
		edited.Generation = int64(i + 2)
		c.ModifyHandler(ctx, edited)
		c.SetClusterCIDRs(ClusterCIDRs{Pods: []string{fmt.Sprintf("10.%d.0.0/16", i)}})
		_ = c.Reconcile(ctx)
	}
	close(stop)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// Finding 1: ClassifyPod's section digest is the one of the PodPlans plan of
// the same pod, and the SectionBackend's section revision.
func TestClassifySectionDigestMatchesPodPlans(t *testing.T) {
	priv := privPolicy("priv", "ns")
	net := policy("net", "ns")
	net.Spec.PolicySpec = netSpec(api.ActionDeny)
	both := privPolicy("both", "ns")
	both.Spec.Mode = api.ModeAudit
	both.Spec.Network = netSpec(api.ActionAllow).Network
	file := policy("file", "ns")
	file.Spec.File = &api.FileSection{Default: api.ActionDeny}
	c := syncedController(t, priv, net, both, file)
	pod, facts := testPod("ns", "pod")
	got := classifyOne(t, c, pod, facts)
	plans, ok := c.PodPlans([]Binding{{PodUID: facts.UID, Namespace: "ns", PodName: "pod", ContainerName: "app", Kind: "regular", PodLabels: facts.Labels, NamespaceLabels: facts.NamespaceLabels}})
	if !ok || got.Class != PodSelected || len(got.Sections) != 3 {
		t.Fatalf("classified %+v, plans %+v", got, plans)
	}
	backend, err := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	split := func(plan Plan, section string) string {
		out := backend.split(plan)
		for i, sec := range backend.sections {
			if sec.name == section {
				return out.other[i].Revision
			}
		}
		return ""
	}
	for _, sec := range []string{SectionPrivilege, SectionNetwork, SectionFile} {
		want := SectionDigest(plans[facts.UID], sec)
		if want == "" || got.Sections[sec].Digest != want {
			t.Fatalf("%s: classified %q, PodPlans %q", sec, got.Sections[sec].Digest, want)
		}
		if rev := split(plans[facts.UID], sec); rev != want {
			t.Fatalf("%s: section revision %q, SectionDigest %q", sec, rev, want)
		}
	}
	if SectionDigest(Plan{Policies: []CompiledPolicy{{Identity: PolicyIdentity{UID: "x"}}}}, SectionNetwork) != "" || SectionDigest(plans[facts.UID], "exec") != "" {
		t.Fatal("no section policy (or an unknown section) has no digest")
	}
	// A generation bump with an unchanged section keeps that section's
	// digest; a change of the section changes it.
	edited := priv.DeepCopy()
	edited.Generation = 5
	c.ModifyHandler(context.Background(), edited)
	if next := classifyOne(t, c, pod, facts); next.Sections[SectionPrivilege].Digest != got.Sections[SectionPrivilege].Digest {
		t.Fatal("a generation bump changed the digest")
	}
	edited = edited.DeepCopy()
	edited.Generation = 6
	edited.Spec.Privilege = privilegeSection(api.ActionAllow)
	c.ModifyHandler(context.Background(), edited)
	next := classifyOne(t, c, pod, facts)
	if next.Sections[SectionPrivilege].Digest == got.Sections[SectionPrivilege].Digest || next.Sections[SectionNetwork].Digest != got.Sections[SectionNetwork].Digest {
		t.Fatalf("after a privilege edit: %+v", next.Sections)
	}
}

// Finding 2: an exempt pod that a policy selects stays exempt, flagged.
func TestClassifyExemptButSelected(t *testing.T) {
	c := syncedController(t, privPolicy("priv", "ns"))
	pod, facts := testPod("ns", "pod")
	pod.Annotations[testExemptionKey] = "true"
	got := classifyOne(t, c, pod, facts)
	if got.Class != PodUnselected || !got.Exempt || !got.ExemptButSelected || !strings.Contains(got.Reason, "SandboxPolicy ns/priv") {
		t.Fatalf("exempt and selected: %+v", got)
	}
	other, otherFacts := testPod("elsewhere", "pod")
	other.Annotations[testExemptionKey] = "true"
	if got := classifyOne(t, c, other, otherFacts); got.Class != PodUnselected || !got.Exempt || got.ExemptButSelected {
		t.Fatalf("exempt, not selected: %+v", got)
	}
	// Not cached, or no snapshot: exempt, without the flag and without a
	// Fetch.
	pods := newFakePods(nil)
	pods.fetched = &facts
	if got := c.ClassifyPod(context.Background(), ClassifyRequest{Pod: pod}, pods.source()); !got.Exempt || got.ExemptButSelected || pods.fetches.Load() != 0 {
		t.Fatalf("exempt, not cached: %+v after %d fetches", got, pods.fetches.Load())
	}
	unsynced, _, _, _ := setup(t, privPolicy("priv", "ns"))
	if got := classifyOne(t, unsynced, pod, facts); !got.Exempt || got.ExemptButSelected {
		t.Fatalf("exempt, no snapshot: %+v", got)
	}
}

// Finding 3: the cap is per container. Two containers with 40 distinct
// policies each (80 for the pod) are classified.
func TestClassifyPolicyCapPerContainer(t *testing.T) {
	var objects []runtime.Object
	for _, container := range []string{"app", "web"} {
		for i := 0; i < 40; i++ {
			p := privPolicy(fmt.Sprintf("%s-%d", container, i), "ns")
			p.Spec.Containers = []string{container}
			objects = append(objects, p)
		}
	}
	c := syncedController(t, objects...)
	pod, facts := testPod("ns", "pod")
	facts.Containers = append(facts.Containers, PodContainer{Name: "web", Kind: "regular"})
	if got := classifyOne(t, c, pod, facts); got.Class != PodSelected || got.Shape != ShapeDifferentSets {
		t.Fatalf("40 per container: %+v", got)
	}
}

// Finding 7(c): a container kind other than regular, init or ephemeral.
func TestClassifyInvalidContainerKind(t *testing.T) {
	c := syncedController(t, privPolicy("priv", "ns"))
	pod, facts := testPod("ns", "pod")
	for _, kind := range []string{"", "Regular", "sidecar"} {
		facts.Containers = []PodContainer{{Name: "app", Kind: kind}}
		if got := classifyOne(t, c, pod, facts); got.Class != PodUnknown || !strings.Contains(got.Reason, "invalid kind") {
			t.Fatalf("kind %q: %+v", kind, got)
		}
	}
}

// Finding 6: concurrent PodPlans calls (run with -race).
func TestPodPlansConcurrentCalls(t *testing.T) {
	c := syncedController(t, privPolicy("priv", "ns"))
	b := Binding{PodUID: "pod", Namespace: "ns", PodName: "pod", ContainerName: "app", Kind: "regular", PodLabels: map[string]string{"app": "test"}}
	done := make(chan bool)
	for i := 0; i < 4; i++ {
		go func() {
			plans, ok := c.PodPlans([]Binding{b})
			done <- ok && len(plans["pod"].Policies) == 1
		}()
	}
	for i := 0; i < 4; i++ {
		if !<-done {
			t.Fatal("concurrent PodPlans")
		}
	}
}

// Finding C: PodPlansAt returns the configSeq of the snapshot it read.
func TestPodPlansAtReturnsSnapshotSeq(t *testing.T) {
	c := syncedController(t, privPolicy("priv", "ns"))
	b := Binding{PodUID: "pod", Namespace: "ns", PodName: "pod", ContainerName: "app", Kind: "regular", PodLabels: map[string]string{"app": "test"}}
	for i := 0; i < 3; i++ {
		snap := c.classify.Load()
		plans, seq, ok := c.PodPlansAt([]Binding{b})
		if !ok || seq != snap.configSeq || seq == 0 || len(plans["pod"].Policies) != 1 {
			t.Fatalf("seq %d, snapshot %d, plans %+v", seq, snap.configSeq, plans)
		}
		// A configSeq bump without a reconcile does not move the plans' seq.
		c.SetClusterCIDRs(ClusterCIDRs{Pods: []string{fmt.Sprintf("10.%d.0.0/16", i)}})
		if _, again, _ := c.PodPlansAt([]Binding{b}); again != snap.configSeq {
			t.Fatalf("unpublished bump leaked: %d, snapshot %d", again, snap.configSeq)
		}
		_ = c.Reconcile(context.Background())
		if next := c.classify.Load().configSeq; next <= seq {
			t.Fatalf("the reconcile did not publish a newer snapshot: %d after %d", next, seq)
		}
	}
	unsynced, _, _, _ := setup(t)
	if _, seq, ok := unsynced.PodPlansAt([]Binding{b}); ok || seq != 0 {
		t.Fatalf("no snapshot: %d %v", seq, ok)
	}
}

// Finding E: a container-form exemption at CreateContainer is flagged only
// for a policy that selects that container.
func TestClassifyExemptButSelectedContainerForm(t *testing.T) {
	web := privPolicy("web-only", "ns")
	web.Spec.Containers = []string{"web"}
	c := syncedController(t, web)
	pod, facts := testPod("ns", "pod")
	facts.Containers = append(facts.Containers, PodContainer{Name: "web", Kind: "regular"})
	pods := newFakePods(map[string]PodFacts{"ns/pod": facts})
	pod.Annotations[testExemptionKey+"/container.app"] = "true"
	if got := c.ClassifyPod(context.Background(), ClassifyRequest{Pod: pod, Container: "app"}, pods.source()); !got.Exempt || got.ExemptButSelected {
		t.Fatalf("app is exempt and not selected: %+v", got)
	}
	pod.Annotations[testExemptionKey+"/container.web"] = "true"
	if got := c.ClassifyPod(context.Background(), ClassifyRequest{Pod: pod, Container: "web"}, pods.source()); !got.Exempt || !got.ExemptButSelected || !strings.Contains(got.Reason, "ns/web-only") {
		t.Fatalf("web is exempt and selected: %+v", got)
	}
	// A pod-form exemption still checks every container.
	delete(pod.Annotations, testExemptionKey+"/container.app")
	pod.Annotations[testExemptionKey+"/pod"] = "true"
	if got := c.ClassifyPod(context.Background(), ClassifyRequest{Pod: pod, Container: "app"}, pods.source()); !got.Exempt || !got.ExemptButSelected {
		t.Fatalf("pod form: %+v", got)
	}
}

// TestClassifyPoliciesForStatus: a Selected classification names every
// selecting policy, sorted by UID (S5's status attributes a pod's
// start-gate state to them); a mode-off policy is not one.
func TestClassifyPoliciesForStatus(t *testing.T) {
	priv := privPolicy("priv", "ns")
	net := policy("net", "ns")
	net.Spec.PolicySpec = netSpec(api.ActionDeny)
	off := privPolicy("off", "ns")
	off.Spec.Mode = api.ModeOff
	c := syncedController(t, priv, net, off)
	pod, facts := testPod("ns", "pod")
	got := classifyOne(t, c, pod, facts)
	if got.Class != PodSelected || len(got.Policies) != 2 || got.Policies[0].UID != "net" || got.Policies[1].UID != "priv" || got.Policies[1].Kind != "SandboxPolicy" {
		t.Fatalf("policies: %+v", got.Policies)
	}
	if got := classifyOne(t, syncedController(t, off), pod, facts); got.Class != PodUnselected || got.Policies != nil {
		t.Fatalf("unselected: %+v", got)
	}
}

// The start gate does not gate http (batch 7 F2): an enforce policy whose
// only section is http selects the pod without making it Strict, so the gate
// lets it start and the gateway binds it later. http next to a markable
// section keeps the pod Strict.
func TestClassifyHTTPOnlyIsNotGateStrict(t *testing.T) {
	httpOnly := policy("http", "ns")
	httpOnly.Spec.Exec = nil
	httpOnly.Spec.HTTP = httpSection("")
	pod, facts := testPod("ns", "pod")
	got := classifyOne(t, syncedController(t, httpOnly), pod, facts)
	if got.Class != PodSelected || got.Strict || got.Exec || len(got.Sections) != 0 || got.Shape != 0 {
		t.Fatalf("http only: %+v", got)
	}
	withNet := policy("http-net", "ns")
	withNet.Spec.PolicySpec = netSpec(api.ActionDeny)
	withNet.Spec.HTTP = httpSection("")
	got = classifyOne(t, syncedController(t, withNet), pod, facts)
	if got.Class != PodSelected || !got.Strict || !got.Sections[SectionNetwork].Strict {
		t.Fatalf("http and network: %+v", got)
	}
	audit := privPolicy("priv", "ns")
	audit.Spec.Mode = api.ModeAudit
	audit.Spec.Exec = nil
	got = classifyOne(t, syncedController(t, httpOnly, audit), pod, facts)
	if got.Class != PodSelected || got.Strict || got.Sections[SectionPrivilege].Strict || len(got.Sections) != 1 {
		t.Fatalf("http only and Audit privilege: %+v", got)
	}
	// An enforce policy with no section at all stays Strict (refused by the gate, D1).
	empty := policy("empty", "ns")
	empty.Spec.Exec = nil
	if got = classifyOne(t, syncedController(t, empty), pod, facts); !got.Strict {
		t.Fatalf("no section: %+v", got)
	}
}

// An Audit policy whose rule or default overrides its mode to enforce makes
// the pod and that section Strict, as the exec fence does for an enforce exec
// rule (igbackend.ExecFenceMode, controller fenceCandidate). Audit overrides
// leave it Audit.
func TestClassifyAuditPolicyWithEnforceOverrideIsStrict(t *testing.T) {
	pod, facts := testPod("ns", "pod")
	audit := func(name string, spec api.PolicySpec) *api.SandboxPolicy {
		p := policy(name, "ns")
		p.Spec.PolicySpec = spec
		p.Spec.Mode = api.ModeAudit
		return p
	}
	execRule := execSpec()
	execRule.Exec.Rules[0].Action, execRule.Exec.Rules[0].Mode = api.ActionDeny, api.RuleEnforce
	priv := api.PolicySpec{Containers: []string{"*"}, Privilege: privilegeSection(api.ActionAllow)}
	priv.Privilege.Rules[0].Mode = api.RuleEnforce
	privDefault := api.PolicySpec{Containers: []string{"*"}, Privilege: &api.PrivilegeSection{Default: api.ActionDeny, DefaultMode: api.RuleEnforce}}
	netDefault := netSpec(api.ActionDeny)
	netDefault.Network.DefaultMode = &api.NetworkDefaultModes{Egress: api.RuleEnforce}
	fileRule := fileSpec(api.ActionAllow, api.FileRule{Rule: api.Rule{Name: "no-etc", Action: api.ActionDeny, Mode: api.RuleEnforce}, Target: api.FileTarget{PathTarget: api.PathTarget{Path: []string{"/etc/**"}}, Access: []string{"write"}}})
	for _, tc := range []struct {
		name    string
		spec    api.PolicySpec
		section string
	}{
		{"exec rule", execRule, ""},
		{"privilege rule", priv, SectionPrivilege},
		{"privilege default", privDefault, SectionPrivilege},
		{"network default", netDefault, SectionNetwork},
		{"file rule", fileRule, SectionFile},
	} {
		got := classifyOne(t, syncedController(t, audit("p", tc.spec)), pod, facts)
		if got.Class != PodSelected || !got.Strict {
			t.Errorf("%s: pod not Strict: %+v", tc.name, got)
		}
		if tc.section != "" && !got.Sections[tc.section].Strict {
			t.Errorf("%s: section %s not Strict: %+v", tc.name, tc.section, got.Sections)
		}
	}
	auditRule := execSpec()
	auditRule.Exec.Rules[0].Mode = api.RuleAudit
	privAudit := api.PolicySpec{Containers: []string{"*"}, Privilege: privilegeSection(api.ActionDeny)}
	privAudit.Privilege.Rules[0].Mode = api.RuleAudit
	privAudit.Privilege.DefaultMode = api.RuleAudit
	got := classifyOne(t, syncedController(t, audit("a", auditRule), audit("b", privAudit)), pod, facts)
	if got.Class != PodSelected || got.Strict || got.Sections[SectionPrivilege].Strict {
		t.Fatalf("audit overrides: %+v", got)
	}
}

// ExecStrict is the exec class only: another section's enforce (a network
// policy, an enforce override of privilege) leaves an Audit exec plan
// Audit, while the pod-wide Strict follows it (SUB-10616 review round 2).
func TestClassifyExecStrict(t *testing.T) {
	pod, facts := testPod("ns", "pod")
	mode := func(name string, m api.PolicyMode, spec api.PolicySpec) *api.SandboxPolicy {
		p := policy(name, "ns")
		p.Spec.PolicySpec = spec
		p.Spec.Mode = m
		return p
	}
	execRule := execSpec()
	execRule.Exec.Rules[0].Action, execRule.Exec.Rules[0].Mode = api.ActionDeny, api.RuleEnforce
	priv := api.PolicySpec{Containers: []string{"*"}, Privilege: privilegeSection(api.ActionAllow)}
	priv.Privilege.Rules[0].Mode = api.RuleEnforce
	facts.Containers = append(facts.Containers, PodContainer{Name: "side", Kind: "regular"})
	sideSpec := execSpec()
	sideSpec.Containers = []string{"side"}
	sibling := mode("s", api.ModeEnforce, sideSpec)
	for _, tc := range []struct {
		name               string
		policies           []runtime.Object
		strict, execStrict bool
		// notExec: StrictNotExec, a gate-Strict policy that is not Strict
		// for exec (the start gate's D1 for a pod with no section).
		notExec bool
	}{
		{"audit exec", []runtime.Object{mode("e", api.ModeAudit, execSpec())}, false, false, false},
		{"enforce exec", []runtime.Object{mode("e", api.ModeEnforce, execSpec())}, true, true, false},
		{"audit exec, enforce exec rule", []runtime.Object{mode("e", api.ModeAudit, execRule)}, true, true, false},
		{"audit exec, enforce network", []runtime.Object{mode("e", api.ModeAudit, execSpec()), mode("n", api.ModeEnforce, netSpec(api.ActionDeny))}, true, false, true},
		{"audit exec, enforce privilege override", []runtime.Object{mode("e", api.ModeAudit, execSpec()), mode("p", api.ModeAudit, priv)}, true, false, true},
		{"enforce network, no exec", []runtime.Object{mode("n", api.ModeEnforce, netSpec(api.ActionDeny))}, true, false, true},
		// Round 3: a sibling container's enforce exec policy is not this
		// container's exec class.
		{"audit exec, sibling enforce exec", []runtime.Object{mode("e", api.ModeAudit, execSpec()), sibling}, true, false, false},
	} {
		got := classifyContainer(t, syncedController(t, tc.policies...), pod, facts, "app")
		if got.Class != PodSelected || got.Strict != tc.strict || got.ContainerExecStrict != tc.execStrict || got.StrictNotExec != tc.notExec {
			t.Errorf("%s: Strict %v ContainerExecStrict %v StrictNotExec %v, want %v %v %v: %+v", tc.name, got.Strict, got.ContainerExecStrict, got.StrictNotExec, tc.strict, tc.execStrict, tc.notExec, got)
		}
	}
}

// StartRetried: kubelet retries a refused start of the request's container
// unless it is ephemeral or the pod's restartPolicy is Never (a sidecar init
// container is restarted anyway). Review round 6.
func TestClassifyStartRetried(t *testing.T) {
	pod, facts := testPod("ns", "pod")
	facts.Containers = append(facts.Containers, PodContainer{Name: "debug", Kind: "ephemeral"}, PodContainer{Name: "init", Kind: "init"}, PodContainer{Name: "side", Kind: "init", RestartPolicy: "Always"},
		// Review round 12: a container's own restartPolicy overrides the pod's.
		PodContainer{Name: "app-never", Kind: "regular", RestartPolicy: "Never"}, PodContainer{Name: "app-onfailure", Kind: "regular", RestartPolicy: "OnFailure"}, PodContainer{Name: "app-always", Kind: "regular", RestartPolicy: "Always"}, PodContainer{Name: "init-never", Kind: "init", RestartPolicy: "Never"})
	c := syncedController(t, policy("p", "ns"))
	for _, tc := range []struct {
		container string
		never     bool
		want      bool
	}{
		{"app", false, true}, {"app", true, false}, {"debug", false, false}, {"init", false, true}, {"init", true, false}, {"side", true, true},
		{"app-never", false, false}, {"app-onfailure", true, true}, {"app-always", true, true}, {"init-never", false, false},
	} {
		facts.RestartNever = tc.never
		if got := classifyContainer(t, c, pod, facts, tc.container); got.Class != PodSelected || got.StartRetried != tc.want {
			t.Errorf("%s, restartPolicy Never %v: StartRetried %v, want %v (%+v)", tc.container, tc.never, got.StartRetried, tc.want, got)
		}
	}
}

// expandIdentity removes the identity section before classification, so the
// gate reads what it requested from identityStatus: an identity default with an
// enforce override makes an Audit policy Strict, and identity next to http is
// not an http-only policy.
func TestClassifyIdentityDefaultSurvivesExpansion(t *testing.T) {
	pod, facts := testPod("ns", "pod")
	withIdentity := func(name string, mode api.PolicyMode, id api.IdentitySection) *api.SandboxPolicy {
		p := policy(name, "ns")
		p.Spec.Exec = nil
		p.Spec.Mode = mode
		p.Spec.Identity = &id
		return p
	}
	got := classifyOne(t, syncedController(t, withIdentity("audit-enforce", api.ModeAudit, api.IdentitySection{Default: api.ActionDeny, DefaultMode: api.RuleEnforce})), pod, facts)
	if got.Class != PodSelected || !got.Strict {
		t.Errorf("Audit identity default enforce: %+v", got)
	}
	httpAndIdentity := withIdentity("http-identity", api.ModeEnforce, api.IdentitySection{Default: api.ActionDeny})
	httpAndIdentity.Spec.HTTP = httpSection("")
	got = classifyOne(t, syncedController(t, httpAndIdentity), pod, facts)
	if got.Class != PodSelected || !got.Strict {
		t.Errorf("enforce http and identity: %+v", got)
	}
	no := false
	imdsFalse := api.IdentitySection{Default: api.ActionAllow, Rules: []api.IdentityRule{{Rule: api.Rule{Name: "imds", Action: api.ActionDeny, Mode: api.RuleEnforce}, Target: api.IdentityTarget{IMDS: &no}}}}
	got = classifyOne(t, syncedController(t, withIdentity("audit-rule", api.ModeAudit, imdsFalse)), pod, facts)
	if got.Class != PodSelected || !got.Strict {
		t.Errorf("Audit identity rule enforce (imds false): %+v", got)
	}
	got = classifyOne(t, syncedController(t, withIdentity("audit", api.ModeAudit, api.IdentitySection{Default: api.ActionDeny})), pod, facts)
	if got.Class != PodSelected || got.Strict {
		t.Fatalf("Audit identity default: %+v", got)
	}
}

// PodPlansAt names in GateStrict a section that an Audit policy enforces
// through a rule or default override, so a refresh does not bring a Strict
// pending mark down to Audit. A section that a policy enforces by its mode,
// or that only Audit modes cover, is not named.
func TestPodPlansAtGateStrict(t *testing.T) {
	b := Binding{PodUID: "pod", Namespace: "ns", PodName: "pod", ContainerName: "app", Kind: "regular", PodLabels: map[string]string{"app": "test"}}
	audit := policy("audit", "ns")
	audit.Spec.PolicySpec = fileSpec(api.ActionAllow, api.FileRule{Rule: api.Rule{Name: "no-etc", Action: api.ActionDeny, Mode: api.RuleEnforce}, Target: api.FileTarget{PathTarget: api.PathTarget{Path: []string{"/etc/**"}}, Access: []string{"write"}}})
	audit.Spec.Mode = api.ModeAudit
	audit.Spec.Privilege = privilegeSection(api.ActionAllow)
	audit.Spec.HTTP = httpSection("")
	plans, _, ok := syncedController(t, audit).PodPlansAt([]Binding{b})
	if got := plans["pod"].GateStrict; !ok || len(got) != 1 || !got[SectionFile] {
		t.Fatalf("Audit policy with an enforce file rule: %v %+v", ok, plans["pod"])
	}
	enforce := policy("enforce", "ns")
	enforce.Spec.PolicySpec = fileSpec(api.ActionAllow, api.FileRule{Rule: api.Rule{Name: "no-etc", Action: api.ActionDeny, Mode: api.RuleEnforce}, Target: api.FileTarget{PathTarget: api.PathTarget{Path: []string{"/etc/**"}}, Access: []string{"write"}}})
	plans, _, ok = syncedController(t, enforce).PodPlansAt([]Binding{b})
	if got := plans["pod"].GateStrict; !ok || len(plans["pod"].Policies) != 1 || len(got) != 0 {
		t.Fatalf("enforce policy: %v %+v", ok, plans["pod"])
	}
	// A last-good version kept for a policy that now fails keeps the class
	// recorded while it was valid: a pure Audit version stays Audit
	// (Copilot 4796305669), an override stays Strict.
	broken := func(p *api.SandboxPolicy) *api.SandboxPolicy {
		out := p.DeepCopy()
		out.Generation = 2
		out.Spec.Containers = nil
		return out
	}
	priv := privPolicy("priv", "ns")
	priv.Spec.Mode = api.ModeAudit
	priv.Spec.Exec = nil
	c := syncedController(t, priv)
	if plans, _, ok = c.PodPlansAt([]Binding{b}); !ok || len(plans["pod"].Policies) != 1 || len(plans["pod"].GateStrict) != 0 {
		t.Fatalf("Audit privilege: %v %+v", ok, plans["pod"])
	}
	c.ModifyHandler(context.Background(), broken(priv))
	for i := 0; i < 2; i++ { // the record survives more than one refresh
		plans, _, ok = c.PodPlansAt([]Binding{b})
		if got := plans["pod"]; !ok || len(got.Policies) != 1 || got.Policies[0].Identity.Generation != 1 || len(got.GateStrict) != 0 {
			t.Fatalf("pure Audit last-good version, refresh %d: %v %+v", i, ok, got)
		}
	}
	override := privPolicy("override", "ns")
	override.Spec.Mode = api.ModeAudit
	override.Spec.Exec = nil
	override.Spec.Privilege.Rules[0].Mode = api.RuleEnforce
	c = syncedController(t, override)
	if plans, _, ok = c.PodPlansAt([]Binding{b}); !ok || !plans["pod"].GateStrict[SectionPrivilege] {
		t.Fatalf("Audit privilege with an enforce rule: %v %+v", ok, plans["pod"])
	}
	c.ModifyHandler(context.Background(), broken(override))
	plans, _, ok = c.PodPlansAt([]Binding{b})
	if got := plans["pod"]; !ok || len(got.Policies) != 1 || got.Policies[0].Identity.Generation != 1 || len(got.GateStrict) != 1 || !got.GateStrict[SectionPrivilege] {
		t.Fatalf("overriding last-good version: %v %+v", ok, got)
	}
	// A kept version with no record (not reachable through PodPlansAt):
	// the pod keeps its current binding and class (an empty plan), neither
	// raised to Strict nor lowered to Audit; the last-good plan stays.
	c = syncedController(t, priv)
	if _, _, ok = c.PodPlansAt([]Binding{b}); !ok {
		t.Fatal("first refresh")
	}
	c.ModifyHandler(context.Background(), broken(priv))
	// Forces a branch normal operation never reaches: every kept version is
	// recorded when it enters podLastGood.
	c.podOverrides = nil
	for i := 0; i < 2; i++ {
		plans, _, ok = c.PodPlansAt([]Binding{b})
		if got, listed := plans["pod"]; !ok || !listed || len(got.Policies) != 0 || len(got.GateStrict) != 0 || len(c.podLastGood["pod"].Policies) != 1 {
			t.Fatalf("unrecorded last-good version, refresh %d: %v %+v %+v", i, ok, got, c.podLastGood)
		}
	}
}

// ClassifyPod's section plan carries the same GateStrict as PodPlansAt: an
// Audit policy's enforce file rule names file, in the file plan only.
func TestClassifySectionPlanGateStrict(t *testing.T) {
	audit := policy("audit", "ns")
	audit.Spec.PolicySpec = fileSpec(api.ActionAllow, api.FileRule{Rule: api.Rule{Name: "no-etc", Action: api.ActionDeny, Mode: api.RuleEnforce}, Target: api.FileTarget{PathTarget: api.PathTarget{Path: []string{"/etc/**"}}, Access: []string{"write"}}})
	audit.Spec.Mode = api.ModeAudit
	audit.Spec.Privilege = privilegeSection(api.ActionAllow)
	pod, facts := testPod("ns", "pod")
	got := classifyOne(t, syncedController(t, audit), pod, facts)
	f, p := got.Sections[SectionFile], got.Sections[SectionPrivilege]
	if got.Class != PodSelected || !f.Strict || len(f.Plan.GateStrict) != 1 || !f.Plan.GateStrict[SectionFile] || p.Strict || len(p.Plan.GateStrict) != 0 {
		t.Fatalf("section plans: file %+v privilege %+v", f, p)
	}
	enforce := audit.DeepCopy()
	enforce.Spec.Mode = api.ModeEnforce
	got = classifyOne(t, syncedController(t, enforce), pod, facts)
	if f := got.Sections[SectionFile]; !f.Strict || len(f.Plan.GateStrict) != 0 {
		t.Fatalf("enforce policy: %+v", f)
	}
}

// The override record of a policy version does not depend on which pod's
// copy recorded it: podPlan strips a section per pod, so a copy without the
// file part must not erase the file override another pod's copy keeps (rev-c
// HIGH on round 4). The iteration order of the pods is random, so the check
// runs on fresh controllers.
func TestPodPlansAtOverrideRecordIsPodIndependent(t *testing.T) {
	p := privPolicy("p", "ns")
	p.Spec.Mode = api.ModeAudit
	p.Spec.Exec = nil
	p.Spec.Privilege = privilegeSection(api.ActionAllow)
	p.Spec.File = fileSpec(api.ActionAllow, api.FileRule{Rule: api.Rule{Name: "no-etc", Action: api.ActionDeny, Mode: api.RuleEnforce}, Target: api.FileTarget{PathTarget: api.PathTarget{Path: []string{"/etc/**"}}, Access: []string{"write"}}}).File
	p.Spec.Containers = []string{"app", "side"}
	q := policy("q", "ns")
	q.Spec.PolicySpec = fileSpec(api.ActionAllow)
	q.Spec.Mode = api.ModeAudit
	q.Spec.Containers = []string{"side"}
	bind := func(pod, container string) Binding {
		return Binding{PodUID: types.UID(pod), Namespace: "ns", PodName: pod, ContainerName: container, Kind: "regular", PodLabels: map[string]string{"app": "test"}}
	}
	// Pod a: app and side, its file sets differ (q selects side only), so
	// a's copy of p has no file part. Pod b: app only, file kept.
	bindings := []Binding{bind("a", "app"), bind("a", "side"), bind("b", "app")}
	broken := p.DeepCopy()
	broken.Generation = 2
	broken.Spec.Containers = nil
	for i := 0; i < 30; i++ {
		c := syncedController(t, p, q)
		plans, _, ok := c.PodPlansAt(bindings)
		if !ok || plans["a"].Policies[0].File != nil || len(plans["a"].GateStrict) != 0 || !plans["b"].GateStrict[SectionFile] {
			t.Fatalf("before the edit: %v a=%+v b=%+v", ok, plans["a"], plans["b"])
		}
		c.ModifyHandler(context.Background(), broken)
		plans, _, ok = c.PodPlansAt(bindings)
		b := plans["b"]
		if !ok || len(b.Policies) != 1 || b.Policies[0].Identity.Generation != 1 || !b.GateStrict[SectionFile] {
			t.Fatalf("run %d: pod b's kept version lost GateStrict[file]: %v %+v", i, ok, b)
		}
		// Pod a's kept copy has no file part: the record never names a
		// section the pod's plan does not have.
		if a := plans["a"]; len(a.Policies) != 1 || a.Policies[0].File != nil || len(a.GateStrict) != 0 {
			t.Fatalf("run %d: pod a: %+v", i, a)
		}
	}
}

// A ContainerProfile source does not hide a compile failure of the authored
// rules (Copilot 4796581741): a missing path class is Unknown with or
// without a source. Valid authored rules with a source, or a source alone,
// stay Selected/ShapeSources.
func TestClassifySourcesDoNotHideCompileErrors(t *testing.T) {
	source := []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}
	pod, facts := testPod("ns", "pod")
	missing := policy("missing", "ns")
	missing.Spec.Mode = api.ModeAudit
	missing.Spec.Exec.Rules[0].Target.PathClass = []string{"nowhere"}
	missing.Spec.Sources = source
	if got := classifyOne(t, syncedController(t, missing), pod, facts); got.Class != PodUnknown || !strings.Contains(got.Reason, "does not compile") || !strings.Contains(got.Reason, "nowhere") {
		t.Fatalf("missing class with a source: %+v", got)
	}
	valid := policy("valid", "ns")
	valid.Spec.Mode = api.ModeAudit
	valid.Spec.Sources = source
	if got := classifyOne(t, syncedController(t, valid), pod, facts); got.Class != PodSelected || got.Shape != ShapeSources {
		t.Fatalf("valid authored rules with a source: %+v", got)
	}
	only := policy("only", "ns")
	only.Spec.Mode = api.ModeAudit
	only.Spec.Exec = nil
	only.Spec.Sources = source
	if got := classifyOne(t, syncedController(t, only), pod, facts); got.Class != PodSelected || got.Shape != ShapeSources {
		t.Fatalf("source only: %+v", got)
	}
	onlyEmptyExec := only.DeepCopy()
	onlyEmptyExec.Name, onlyEmptyExec.UID = "only-exec", "only-exec"
	onlyEmptyExec.Spec.Exec = &api.ExecSection{Default: api.ActionAllow}
	if got := classifyOne(t, syncedController(t, onlyEmptyExec), pod, facts); got.Class != PodSelected || got.Shape != ShapeSources {
		t.Fatalf("source with an empty exec section: %+v", got)
	}
}

// Past the per-container cap, classification compiles no further policy
// (Copilot 4797461119): a policy after the 65th that does not compile is
// never compiled, so the result is the cap's Unknown with the full count,
// not its compile error. Policies are in object-key order, so "zz-broken"
// is the last one.
func TestClassifyStopsCompilingPastPolicyCap(t *testing.T) {
	var objects []runtime.Object
	for i := 0; i <= MaxPoliciesPerBinding; i++ {
		objects = append(objects, privPolicy(fmt.Sprintf("priv-%02d", i), "ns"))
	}
	broken := policy("zz-broken", "ns")
	broken.Spec.Exec.Rules[0].Target.PathClass = []string{"nowhere"}
	objects = append(objects, broken)
	pod, facts := testPod("ns", "pod")
	got := classifyOne(t, syncedController(t, objects...), pod, facts)
	want := fmt.Sprintf("%d policies select one container of the pod (at most %d)", MaxPoliciesPerBinding+2, MaxPoliciesPerBinding)
	if got.Class != PodUnknown || got.Reason != want {
		t.Fatalf("got %+v, want reason %q", got, want)
	}
	// Under the cap, the same broken policy is compiled and reported.
	got = classifyOne(t, syncedController(t, objects[0], broken), pod, facts)
	if got.Class != PodUnknown || !strings.Contains(got.Reason, "does not compile") {
		t.Fatalf("under the cap: %+v", got)
	}
}

// A replacement spec that parses but does not compile, at the same
// PolicyIdentity (no generation bump), leaves the retained version in the
// plan; the gate class follows the retained version's override, never the
// rejected spec's (CodeRabbit 4803846302).
func TestPodPlansAtRejectedSpecKeepsRetainedOverride(t *testing.T) {
	b := Binding{PodUID: "pod", Namespace: "ns", PodName: "pod", ContainerName: "app", Kind: "regular", PodLabels: map[string]string{"app": "test"}}
	p := privPolicy("p", "ns")
	p.Spec.Mode = api.ModeAudit
	p.Spec.Exec = nil
	p.Spec.Privilege.Rules[0].Mode = api.RuleEnforce
	c := syncedController(t, p)
	if plans, _, ok := c.PodPlansAt([]Binding{b}); !ok || !plans["pod"].GateStrict[SectionPrivilege] {
		t.Fatalf("before: %v %+v", ok, plans["pod"])
	}
	// Same generation: no override any more, and an exec rule on a
	// missing class, so Compile fails and the retained version stays.
	rejected := p.DeepCopy()
	rejected.Spec.Privilege.Rules[0].Mode = ""
	rejected.Spec.Exec = execSpec().Exec
	rejected.Spec.Exec.Rules[0].Target.PathClass = []string{"nowhere"}
	c.ModifyHandler(context.Background(), rejected)
	for i := 0; i < 2; i++ {
		plans, _, ok := c.PodPlansAt([]Binding{b})
		got := plans["pod"]
		if !ok || len(got.Policies) != 1 || got.Policies[0].Privilege.Rules[0].Mode != api.RuleEnforce || !got.GateStrict[SectionPrivilege] {
			t.Fatalf("refresh %d: the retained enforce override lost its class: %v %+v", i, ok, got)
		}
	}
}

// While binding discovery fails, ClassifyPod sees a newly added policy, but
// PodPlansAt keeps main's PodPlans result: the reconcile that would
// translate it did not run, so no pod plan comes from it (CodeRabbit
// 4803846295). After discovery recovers, both see it.
func TestPodPlansAtIgnoresClassifyOnlyTranslations(t *testing.T) {
	ctx := context.Background()
	c := syncedController(t)
	if err := c.ReportBindingFailure(ctx, errors.New("discovery incomplete")); err == nil {
		t.Fatal("binding failure hidden")
	}
	net := policy("net", "ns")
	net.Spec.PolicySpec = netSpec(api.ActionDeny)
	c.AddHandler(ctx, net)
	pod, facts := testPod("ns", "pod")
	if got := classifyOne(t, c, pod, facts); got.Class != PodSelected || len(got.Sections[SectionNetwork].Plan.Policies) != 1 {
		t.Fatalf("ClassifyPod under bindingError: %+v", got)
	}
	b := Binding{PodUID: pod.UID, Namespace: "ns", PodName: "pod", ContainerName: "app", Kind: "regular", PodLabels: facts.Labels, NamespaceLabels: facts.NamespaceLabels}
	// No plan from a classify-only translation: at most the start gate's
	// keep entry (no policy, no section absent) for an uncertain pod (PR
	// #1231 rev-b MEDIUM-2), which binds nothing.
	plans, _, ok := c.PodPlansAt([]Binding{b})
	if got, listed := plans[pod.UID]; !ok || listed && (len(got.Policies) != 0 || len(got.Absent) != 0) {
		t.Fatalf("PodPlansAt under bindingError: %v %+v", ok, plans)
	}
	if err := c.SetBindings(ctx, nil); err != nil {
		t.Fatal(err)
	}
	plans, _, ok = c.PodPlansAt([]Binding{b})
	if !ok || len(plans[pod.UID].Policies) != 1 || plans[pod.UID].Policies[0].Network == nil {
		t.Fatalf("PodPlansAt after recovery: %v %+v", ok, plans)
	}
}

// ClassifyPod's section plans do not share the snapshot's network and file
// documents: a caller that edits one does not change a later classification
// at the same Seq (CodeRabbit 4803846279).
func TestClassifySectionPlansDoNotAliasSnapshot(t *testing.T) {
	net := policy("net", "ns")
	net.Spec.PolicySpec = netSpec(api.ActionDeny)
	file := policy("file", "ns")
	file.Spec.PolicySpec = fileSpec(api.ActionAllow, api.FileRule{Rule: api.Rule{Name: "no-etc", Action: api.ActionDeny}, Target: api.FileTarget{PathTarget: api.PathTarget{Path: []string{"/etc/**"}}, Access: []string{"write"}}})
	c := syncedController(t, net, file)
	pod, facts := testPod("ns", "pod")
	first := classifyOne(t, c, pod, facts)
	n, f := first.Sections[SectionNetwork], first.Sections[SectionFile]
	if len(n.Plan.Policies) != 1 || len(f.Plan.Policies) != 1 {
		t.Fatalf("sections: %+v", first.Sections)
	}
	snap := c.classify.Load()
	// The copies have the snapshot's JSON form, which the digests and the
	// backends' combination keys use; they are not the same objects.
	if digest(n.Plan.Policies[0].Network) != digest(snap.networkPlans["net"]) || digest(f.Plan.Policies[0].File) != digest(snap.filePlans["file"]) ||
		n.Plan.Policies[0].Network == snap.networkPlans["net"] || f.Plan.Policies[0].File == snap.filePlans["file"] {
		t.Fatal("the returned documents are not copies of the snapshot's")
	}
	n.Plan.Policies[0].Network.Egress.Policy.Egress.Default = "allow"
	n.Plan.Policies[0].Network.Report.Rules = 99
	f.Plan.Policies[0].File.Doc.Policy.File.Rules[0].Action = "allow"
	f.Plan.Policies[0].File.Doc.Policy.File.Defaults["read"] = filepolicy.Default{Action: "deny"}
	second := classifyOne(t, c, pod, facts)
	if second.Seq != first.Seq || second.Sections[SectionNetwork].Digest != n.Digest || second.Sections[SectionFile].Digest != f.Digest {
		t.Fatalf("digests moved: %+v", second.Sections)
	}
	n2, f2 := second.Sections[SectionNetwork].Plan.Policies[0], second.Sections[SectionFile].Plan.Policies[0]
	if n2.Network.Egress.Policy.Egress.Default != "deny" || n2.Network.Report.Rules == 99 || f2.File.Doc.Policy.File.Rules[0].Action != "deny" || f2.File.Doc.Policy.File.Defaults["read"].Action != "allow" {
		t.Fatalf("an edit of a returned document reached the snapshot: %+v %+v", n2.Network, f2.File)
	}
}
