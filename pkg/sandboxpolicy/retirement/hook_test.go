// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package retirement

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
)

// cluster is a fake apiserver plus agents that act on each hook wait.
type cluster struct {
	t       *testing.T
	kube    *fake.Clientset
	dyn     *dynamicfake.FakeDynamicClient
	now     time.Time
	waits   int
	onWait  func(c *cluster)
	created int
}

func newCluster(t *testing.T, nodes []string, desired int32, existing ...runtime.Object) *cluster {
	objs := []runtime.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNS, UID: testNSUID}},
		&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: DaemonSetName, Namespace: testNS, UID: testDSUID},
			Status: appsv1.DaemonSetStatus{DesiredNumberScheduled: desired}},
	}
	c := &cluster{t: t, kube: fake.NewSimpleClientset(objs...), dyn: newDynamic(existing...), now: time.Unix(1700000000, 0)}
	for _, n := range nodes {
		c.addPod(n, testDSUID)
	}
	// The fake tracker assigns no UID: the "apiserver" does.
	c.dyn.PrependReactor("create", Resource, func(a clienttesting.Action) (bool, runtime.Object, error) {
		obj := a.(clienttesting.CreateAction).GetObject().(*unstructured.Unstructured)
		c.created++
		obj.SetUID(types.UID("hook-uid-" + string(rune('0'+c.created))))
		obj.SetGeneration(1)
		return false, nil, nil
	})
	return c
}

func (c *cluster) addPod(node, owner string) {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "node-agent-" + node + "-" + owner, Namespace: testNS,
		Labels:          map[string]string{"app": DaemonSetName},
		OwnerReferences: []metav1.OwnerReference{controllerRef("DaemonSet", "apps/v1", DaemonSetName, owner)}},
		Spec: corev1.PodSpec{NodeName: node}}
	if err := c.kube.Tracker().Add(pod); err != nil {
		c.t.Fatal(err)
	}
}

func (c *cluster) request() *unstructured.Unstructured {
	obj, err := c.dyn.Resource(GVR).Get(context.Background(), testName, metav1.GetOptions{})
	if err != nil {
		return nil
	}
	return obj
}

// report writes node entries for the current request as agents would.
func (c *cluster) report(entries ...Entry) {
	r := c.request()
	if r == nil {
		return
	}
	var list []any
	for _, e := range entries {
		if e.RequestUID == "" {
			e.RequestUID = string(r.GetUID())
		}
		if e.ObservedGeneration == 0 {
			e.ObservedGeneration = r.GetGeneration()
		}
		list = append(list, e.object())
	}
	r.Object["status"] = map[string]any{"nodes": list}
	if err := c.dyn.Tracker().Update(GVR, r, ""); err != nil {
		c.t.Fatal(err)
	}
}

func (c *cluster) run(budget time.Duration) (int, HookSummary, string) {
	var out bytes.Buffer
	code := RunHook(context.Background(), HookConfig{Name: testName, ReleaseName: testRelease, ReleaseNamespace: testNS,
		Revision: 3, Kube: c.kube, Dynamic: c.dyn, Out: &out, Budget: budget,
		Now: func() time.Time { return c.now },
		Sleep: func(ctx context.Context, d time.Duration) error {
			c.now = c.now.Add(d)
			c.waits++
			if c.waits > 10000 {
				return context.DeadlineExceeded
			}
			if c.onWait != nil {
				c.onWait(c)
			}
			if c.now.Sub(time.Unix(1700000000, 0)) >= budget {
				return context.DeadlineExceeded
			}
			return ctx.Err()
		}})
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 1 {
		c.t.Fatalf("want one JSON line, got %q", out.String())
	}
	var s HookSummary
	if err := json.Unmarshal([]byte(lines[0]), &s); err != nil {
		c.t.Fatal(err)
	}
	return code, s, lines[0]
}

func retired(node string) Entry { return Entry{Node: node, Phase: PhaseRetired, GraphBirth: "aa"} }

func (c *cluster) deletes() []clienttesting.DeleteActionImpl {
	var out []clienttesting.DeleteActionImpl
	for _, a := range c.dyn.Actions() {
		if d, ok := a.(clienttesting.DeleteActionImpl); ok {
			out = append(out, d)
		}
	}
	return out
}

func TestHookAllRetiredExitsZero(t *testing.T) {
	c := newCluster(t, []string{"n1", "n2"}, 2)
	c.onWait = func(c *cluster) { c.report(retired("n1"), Entry{Node: "n2", Phase: PhaseNoGraph}) }
	code, s, line := c.run(240 * time.Second)
	if code != 0 || s.Result != "retired" || len(s.Nodes) != 2 || s.UID == "" {
		t.Fatalf("code %d %s", code, line)
	}
	if len(c.deletes()) != 0 || c.request() == nil {
		t.Fatal("success deleted the request")
	}
	spec, err := ParseSpec(c.request())
	if err != nil || spec != testSpec() {
		t.Fatalf("created spec %+v %v", spec, err)
	}
	// Two identical snapshots at least 2 s apart.
	if c.now.Sub(time.Unix(1700000000, 0)) < 4*time.Second {
		t.Fatalf("done after %s", c.now.Sub(time.Unix(1700000000, 0)))
	}
}

func failedWithDelete(t *testing.T, c *cluster, code int, s HookSummary, line string) {
	t.Helper()
	if code != 1 || s.Result != "failed" {
		t.Fatalf("code %d %s", code, line)
	}
	ds := c.deletes()
	if len(ds) != 1 || ds[0].GetName() != testName || ds[0].GetDeleteOptions().Preconditions == nil ||
		*ds[0].GetDeleteOptions().Preconditions.UID != types.UID(s.UID) {
		t.Fatalf("best-effort DELETE R with the uid precondition: %+v", ds)
	}
	if c.request() != nil {
		t.Fatal("request left behind after a failed hook")
	}
}

func TestHookPartialFailsAndDeletes(t *testing.T) {
	c := newCluster(t, []string{"n1", "n2"}, 2)
	c.onWait = func(c *cluster) { c.report(retired("n1")) }
	code, s, line := c.run(240 * time.Second)
	failedWithDelete(t, c, code, s, line)
	if !strings.Contains(line, `"node":"n2","phase":"Missing"`) {
		t.Fatalf("table %s", line)
	}
}

func TestHookRefusedOrFailedEntryFails(t *testing.T) {
	for _, phase := range []string{PhaseRefused, PhaseFailed, PhaseObserved} {
		c := newCluster(t, []string{"n1"}, 1)
		c.onWait = func(c *cluster) { c.report(Entry{Node: "n1", Phase: phase, Reason: "X"}) }
		code, s, line := c.run(30 * time.Second)
		failedWithDelete(t, c, code, s, line)
	}
}

// Forged or stale entries: wrong request UID or generation never count.
func TestHookForgedEntryNeverCounts(t *testing.T) {
	for name, e := range map[string]Entry{
		"other request uid": {Node: "n1", Phase: PhaseRetired, RequestUID: "stale-uid"},
		"old generation":    {Node: "n1", Phase: PhaseRetired, ObservedGeneration: 7},
		"unknown phase":     {Node: "n1", Phase: "retired"},
	} {
		t.Run(name, func(t *testing.T) {
			c := newCluster(t, []string{"n1"}, 1)
			c.onWait = func(c *cluster) { c.report(e) }
			code, s, line := c.run(30 * time.Second)
			failedWithDelete(t, c, code, s, line)
		})
	}
	// A duplicate list-map key is never trusted.
	c := newCluster(t, []string{"n1"}, 1)
	c.onWait = func(c *cluster) { c.report(retired("n1"), retired("n1")) }
	code, s, line := c.run(30 * time.Second)
	failedWithDelete(t, c, code, s, line)
}

// A node that joins during the wait must report too.
func TestHookJoinerIsIncluded(t *testing.T) {
	c := newCluster(t, []string{"n1"}, 1)
	c.onWait = func(c *cluster) {
		c.report(retired("n1"))
		if c.waits == 2 {
			c.addPod("n2", testDSUID)
			obj, _ := c.kube.AppsV1().DaemonSets(testNS).Get(context.Background(), DaemonSetName, metav1.GetOptions{})
			obj.Status.DesiredNumberScheduled = 2
			if _, err := c.kube.AppsV1().DaemonSets(testNS).UpdateStatus(context.Background(), obj, metav1.UpdateOptions{}); err != nil {
				c.t.Fatal(err)
			}
		}
	}
	code, s, line := c.run(30 * time.Second)
	failedWithDelete(t, c, code, s, line)

	c = newCluster(t, []string{"n1"}, 1)
	c.onWait = func(c *cluster) {
		if c.waits >= 2 {
			c.addPodOnce("n2")
			c.report(retired("n1"), retired("n2"))
		} else {
			c.report(retired("n1"))
		}
	}
	if code, _, line := c.run(30 * time.Second); code != 0 {
		t.Fatalf("joiner that retired: %s", line)
	}
}

func (c *cluster) addPodOnce(node string) {
	if _, err := c.kube.CoreV1().Pods(testNS).Get(context.Background(), "node-agent-"+node+"-"+testDSUID, metav1.GetOptions{}); err == nil {
		return
	}
	c.addPod(node, testDSUID)
}

// Fewer targets than desiredNumberScheduled never completes; pods of other
// controllers are not targets.
func TestHookDesiredCountAndOwnerFilter(t *testing.T) {
	c := newCluster(t, []string{"n1"}, 2)
	c.addPod("n9", "other-ds")
	c.onWait = func(c *cluster) { c.report(retired("n1")) }
	code, s, line := c.run(30 * time.Second)
	failedWithDelete(t, c, code, s, line)
	for _, n := range s.Nodes {
		if n.Node == "n9" {
			t.Fatal("pod of another controller is a target")
		}
	}
}

// An unscheduled DaemonSet pod blocks completion.
func TestHookUnscheduledPodBlocks(t *testing.T) {
	c := newCluster(t, []string{"n1"}, 1)
	c.addPod("", testDSUID)
	c.onWait = func(c *cluster) { c.report(retired("n1")) }
	code, s, line := c.run(30 * time.Second)
	failedWithDelete(t, c, code, s, line)
}

// A stale R (other install/revision) is deleted with its uid precondition
// and replaced; an identical R is adopted.
func TestHookReplacesStaleAndAdoptsIdentical(t *testing.T) {
	stale := testSpec()
	stale.ReleaseRevision = 2
	c := newCluster(t, []string{"n1"}, 1, testRequest(stale, "stale-uid"))
	c.onWait = func(c *cluster) { c.report(retired("n1")) }
	code, s, line := c.run(240 * time.Second)
	if code != 0 || s.UID == "stale-uid" {
		t.Fatalf("code %d %s", code, line)
	}
	ds := c.deletes()
	if len(ds) != 1 || *ds[0].GetDeleteOptions().Preconditions.UID != "stale-uid" {
		t.Fatalf("stale delete %+v", ds)
	}
	if spec, _ := ParseSpec(c.request()); spec.ReleaseRevision != 3 {
		t.Fatalf("replacement spec %+v", spec)
	}

	c = newCluster(t, []string{"n1"}, 1, testRequest(testSpec(), "same-uid"))
	c.onWait = func(c *cluster) { c.report(retired("n1")) }
	code, s, line = c.run(240 * time.Second)
	if code != 0 || s.UID != "same-uid" || len(c.deletes()) != 0 {
		t.Fatalf("adopt: code %d %s deletes %d", code, line, len(c.deletes()))
	}
}

// A stale R that does not go away within DeleteWait fails without creating.
func TestHookStaleNotDeletedFails(t *testing.T) {
	stale := testSpec()
	stale.NamespaceUID = "old"
	c := newCluster(t, []string{"n1"}, 1, testRequest(stale, "stale-uid"))
	c.dyn.PrependReactor("delete", Resource, func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, nil // accepted, but a finalizer keeps it
	})
	code, s, line := c.run(240 * time.Second)
	if code != 1 || c.created != 1 || c.request().GetUID() != "stale-uid" || s.UID != "" || !strings.Contains(s.Reason, "not deleted") {
		t.Fatalf("code %d create attempts %d %s", code, c.created, line)
	}
}

// 403 (RBAC propagation) is retried for at most 10 s; then exit 1 without
// creating the request.
func TestHookForbiddenPropagation(t *testing.T) {
	c := newCluster(t, []string{"n1"}, 1)
	forbidden := 3
	c.kube.PrependReactor("get", "namespaces", func(clienttesting.Action) (bool, runtime.Object, error) {
		if forbidden > 0 {
			forbidden--
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "namespaces"}, testNS, nil)
		}
		return false, nil, nil
	})
	c.onWait = func(c *cluster) { c.report(retired("n1")) }
	if code, _, line := c.run(240 * time.Second); code != 0 {
		t.Fatalf("transient 403: %s", line)
	}

	c = newCluster(t, []string{"n1"}, 1)
	c.kube.PrependReactor("get", "daemonsets", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "apps", Resource: "daemonsets"}, DaemonSetName, nil)
	})
	code, s, line := c.run(240 * time.Second)
	if code != 1 || c.created != 0 || len(c.deletes()) != 0 || !strings.Contains(s.Reason, "forbidden") {
		t.Fatalf("lasting 403: code %d created %d %s", code, c.created, line)
	}
	if elapsed := c.now.Sub(time.Unix(1700000000, 0)); elapsed < 10*time.Second || elapsed > 11*time.Second {
		t.Fatalf("403 retried for %s", elapsed)
	}
}

func TestHookDaemonSetNotFound(t *testing.T) {
	c := newCluster(t, []string{"n1"}, 1)
	if err := c.kube.Tracker().Delete(schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "daemonsets"}, testNS, DaemonSetName); err != nil {
		t.Fatal(err)
	}
	code, s, line := c.run(240 * time.Second)
	if code != 1 || c.created != 0 || !strings.Contains(s.Reason, "no node-agent") {
		t.Fatalf("code %d %s", code, line)
	}
	// Only 403 is retried: a 404 fails at once.
	if c.waits != 0 {
		t.Fatalf("404 retried (%d waits)", c.waits)
	}
}

// The DaemonSet replaced during the wait (another install) fails.
func TestHookDaemonSetReplacedDuringWait(t *testing.T) {
	c := newCluster(t, []string{"n1"}, 1)
	c.onWait = func(c *cluster) {
		c.report(retired("n1"))
		gvr := schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "daemonsets"}
		obj, err := c.kube.Tracker().Get(gvr, testNS, DaemonSetName)
		if err != nil {
			c.t.Fatal(err)
		}
		ds := obj.(*appsv1.DaemonSet).DeepCopy()
		ds.UID = "new-ds-uid"
		if err := c.kube.Tracker().Update(gvr, ds, testNS); err != nil {
			c.t.Fatal(err)
		}
	}
	code, s, line := c.run(240 * time.Second)
	failedWithDelete(t, c, code, s, line)
	if !strings.Contains(line, "replaced") {
		t.Fatalf("reason %s", line)
	}
}

// The two identical done snapshots must be at least Stable apart, even when
// polling is faster.
func TestHookStableWindowWithFastPolling(t *testing.T) {
	c := newCluster(t, []string{"n1"}, 1)
	c.onWait = func(c *cluster) { c.report(retired("n1")) }
	var out bytes.Buffer
	start := c.now
	code := RunHook(context.Background(), HookConfig{Name: testName, ReleaseName: testRelease, ReleaseNamespace: testNS,
		Revision: 3, Kube: c.kube, Dynamic: c.dyn, Out: &out, Budget: time.Minute, Poll: 500 * time.Millisecond, Stable: 2 * time.Second,
		Now: func() time.Time { return c.now },
		Sleep: func(ctx context.Context, d time.Duration) error {
			c.now = c.now.Add(d)
			c.waits++
			c.onWait(c)
			return nil
		}})
	// First done snapshot after the first wait (0.5 s); done again only at >= 2.5 s.
	if code != 0 || c.now.Sub(start) < 2500*time.Millisecond {
		t.Fatalf("code %d after %s: %s", code, c.now.Sub(start), out.String())
	}
}

// Done needs two consecutive identical done snapshots: a flapping node
// that is never done twice in a row never completes.
func TestHookFlappingNodeNeverCompletes(t *testing.T) {
	c := newCluster(t, []string{"n1"}, 1)
	c.onWait = func(c *cluster) {
		if c.waits%2 == 1 {
			c.report(retired("n1"))
		} else {
			c.report(Entry{Node: "n1", Phase: PhaseObserved})
		}
	}
	code, s, line := c.run(30 * time.Second)
	failedWithDelete(t, c, code, s, line)
}

// R replaced or deleted during the wait fails (and never adopts the new one).
func TestHookRequestReplacedDuringWait(t *testing.T) {
	c := newCluster(t, []string{"n1"}, 1)
	c.onWait = func(c *cluster) {
		r := c.request()
		r.SetUID("intruder")
		if err := c.dyn.Tracker().Update(GVR, r, ""); err != nil {
			c.t.Fatal(err)
		}
	}
	code, _, line := c.run(240 * time.Second)
	if code != 1 || !strings.Contains(line, "replaced") {
		t.Fatalf("code %d %s", code, line)
	}
}

func TestHookConfigFromEnv(t *testing.T) {
	env := map[string]string{EnvName: testName, EnvReleaseName: testRelease, EnvReleaseNamespace: testNS, EnvReleaseRevision: "3"}
	cfg, err := HookConfigFromEnv(func(k string) string { return env[k] })
	if err != nil || cfg.Revision != 3 || cfg.Name != testName {
		t.Fatalf("%+v %v", cfg, err)
	}
	for key, bad := range map[string]string{EnvReleaseRevision: "x", EnvName: "other.ks", EnvReleaseNamespace: ""} {
		saved := env[key]
		env[key] = bad
		if _, err := HookConfigFromEnv(func(k string) string { return env[k] }); err == nil {
			t.Fatalf("%s=%q accepted", key, bad)
		}
		env[key] = saved
	}
	env[EnvReleaseRevision] = "0"
	if _, err := HookConfigFromEnv(func(k string) string { return env[k] }); err == nil {
		t.Fatal("revision 0 accepted")
	}
}

// A Create of R that fails with an error other than AlreadyExists has an
// unknown outcome: the request may have been persisted. The failed hook then
// deletes R only when it is the request it would have created (same spec),
// by that object's UID; never another install's request.
func TestHookUnknownCreateCleansUpOnlyItsOwnRequest(t *testing.T) {
	for _, tc := range []struct {
		name      string
		persisted bool   // the failed Create still stored R
		existing  string // another install's request already there (namespace UID)
		wantGone  bool   // R does not exist after the hook
		wantDel   bool   // the hook deleted R by its UID
	}{
		{"persisted despite the error", true, "", true, true},
		{"not persisted", false, "", true, false},
		{"another install's request", false, "other-ns-uid", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var existing []runtime.Object
			if tc.existing != "" {
				other := testSpec()
				other.NamespaceUID = tc.existing
				existing = append(existing, testRequest(other, "other-uid"))
			}
			c := newCluster(t, []string{"n1"}, 1, existing...)
			c.dyn.PrependReactor("create", Resource, func(a clienttesting.Action) (bool, runtime.Object, error) {
				if tc.persisted {
					obj := a.(clienttesting.CreateAction).GetObject().(*unstructured.Unstructured).DeepCopy()
					obj.SetUID("persisted-uid")
					obj.SetGeneration(1)
					if err := c.dyn.Tracker().Create(GVR, obj, ""); err != nil {
						t.Fatal(err)
					}
				}
				return true, nil, apierrors.NewTimeoutError("create timed out", 1)
			})
			code, s, line := c.run(240 * time.Second)
			if code != 1 || s.Result != "failed" || s.UID != "" {
				t.Fatalf("unknown create: code %d %s", code, line)
			}
			deletes := c.deletes()
			if gone := c.request() == nil; gone != tc.wantGone {
				t.Fatalf("request gone %v, want %v (deletes %+v)", gone, tc.wantGone, deletes)
			}
			if tc.wantDel {
				if len(deletes) != 1 || deletes[0].GetDeleteOptions().Preconditions == nil || *deletes[0].GetDeleteOptions().Preconditions.UID != "persisted-uid" {
					t.Fatalf("delete %+v, want one by the persisted UID", deletes)
				}
			} else if len(deletes) != 0 {
				t.Fatalf("deleted %+v without its own request", deletes)
			}
		})
	}
}
