// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package retirement

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clienttesting "k8s.io/client-go/testing"
)

// A valid request: Observed, then the IG call (with the recheck inside it),
// then every exec-policy status, then Retired with the receipt.
func TestValidRequestLiftsInOrder(t *testing.T) {
	r := newRig(t, newKube("3"), testRequest(testSpec(), "r-uid"))
	r.c.Step(context.Background())
	want := []string{"entry:Observed/", "retire", "statuses", "entry:Retired/"}
	if got := r.t.list(); !reflect.DeepEqual(got, want) {
		t.Fatalf("order %v, want %v", got, want)
	}
	e := r.entries.last()
	if e.Phase != PhaseRetired || e.RequestUID != "r-uid" || e.ObservedGeneration != 1 || e.Node != testNode ||
		e.GraphBirth != "ab"+fmt.Sprintf("%062d", 0) || e.BootID != "boot-r" || !e.KernelRetired || e.NodeUID != "node-uid" {
		t.Fatalf("entry %+v", e)
	}
	// Done: later steps neither call IG nor rewrite.
	r.c.Step(context.Background())
	if r.fence.calls != 1 || r.statuses.calls != 1 || len(r.entries.entries) != 2 {
		t.Fatalf("repeat work: calls=%d statuses=%d entries=%d", r.fence.calls, r.statuses.calls, len(r.entries.entries))
	}
}

func withSpec(mutate func(map[string]any)) *unstructured.Unstructured {
	obj := testRequest(testSpec(), "r-uid")
	mutate(obj.Object["spec"].(map[string]any))
	return obj
}

// Every §1.4 check: one failing case each -> Refused (reason), no IG call,
// never Retired.
func TestEachCheckRefusesWithoutIG(t *testing.T) {
	deleting := testRequest(testSpec(), "r-uid")
	now := metav1.Now()
	deleting.SetDeletionTimestamp(&now)
	deleting.SetFinalizers([]string{"x"})
	cases := []struct {
		name     string
		obj      *unstructured.Unstructured
		kube     func() runtime.Object // replaces one kube object
		revision string
		reason   string
	}{
		{"deleting", deleting, nil, "3", ReasonDeleting},
		{"spec missing member", withSpec(func(m map[string]any) { delete(m, "daemonSetUID") }), nil, "3", ReasonInvalidSpec},
		{"spec extra member", withSpec(func(m map[string]any) { m["extra"] = "x" }), nil, "3", ReasonInvalidSpec},
		{"spec revision string", withSpec(func(m map[string]any) { m["releaseRevision"] = "3" }), nil, "3", ReasonInvalidSpec},
		{"spec revision zero", withSpec(func(m map[string]any) { m["releaseRevision"] = int64(0) }), nil, "3", ReasonInvalidSpec},
		{"spec empty string", withSpec(func(m map[string]any) { m["namespaceUID"] = "" }), nil, "3", ReasonInvalidSpec},
		{"release namespace", withSpec(func(m map[string]any) { m["releaseNamespace"] = "other" }), nil, "3", ReasonReleaseMismatch},
		{"release name", withSpec(func(m map[string]any) { m["releaseName"] = "other" }), nil, "3", ReasonReleaseMismatch},
		{"namespace uid", withSpec(func(m map[string]any) { m["namespaceUID"] = "old-ns" }), nil, "3", ReasonNamespaceMismatch},
		{"daemonset uid", withSpec(func(m map[string]any) { m["daemonSetUID"] = "old-ds" }), nil, "3", ReasonDaemonSetMismatch},
		{"daemonset name", withSpec(func(m map[string]any) { m["daemonSetName"] = "node-agent-2" }), nil, "3", ReasonDaemonSetMismatch},
		{"pod without controller", testRequest(testSpec(), "r-uid"), func() runtime.Object {
			return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: testPod, Namespace: testNS}}
		}, "3", ReasonDaemonSetMismatch},
		{"pod controlled by a ReplicaSet", testRequest(testSpec(), "r-uid"), func() runtime.Object {
			return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: testPod, Namespace: testNS,
				OwnerReferences: []metav1.OwnerReference{controllerRef("ReplicaSet", "apps/v1", DaemonSetName, testDSUID)}}}
		}, "3", ReasonDaemonSetMismatch},
		{"pod controller other group", testRequest(testSpec(), "r-uid"), func() runtime.Object {
			return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: testPod, Namespace: testNS,
				OwnerReferences: []metav1.OwnerReference{controllerRef("DaemonSet", "extensions/v1beta1", DaemonSetName, testDSUID)}}}
		}, "3", ReasonDaemonSetMismatch},
		{"configmap missing", testRequest(testSpec(), "r-uid"), nil, "", ReasonRevisionUnavailable},
		{"configmap key missing", testRequest(testSpec(), "r-uid"), func() runtime.Object {
			return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: ReleaseConfigMapName(testRelease), Namespace: testNS}, Data: map[string]string{"other": "3"}}
		}, "3", ReasonRevisionUnavailable},
		{"configmap not an integer", testRequest(testSpec(), "r-uid"), nil, "3a", ReasonRevisionUnavailable},
		{"configmap zero", testRequest(testSpec(), "r-uid"), nil, "0", ReasonRevisionUnavailable},
		{"revision mismatch (helm upgrade after a failed uninstall)", testRequest(testSpec(), "r-uid"), nil, "4", ReasonRevisionMismatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kube := newKube(tc.revision)
			if tc.kube != nil {
				obj := tc.kube()
				gvr := schema.GroupVersionResource{Version: "v1", Resource: "pods"}
				if _, ok := obj.(*corev1.ConfigMap); ok {
					gvr.Resource = "configmaps"
				}
				if err := kube.Tracker().Update(gvr, obj, testNS); err != nil {
					t.Fatal(err)
				}
			}
			for _, retired := range []bool{false, true} {
				r := newRig(t, kube, tc.obj)
				r.fence.retired = retired
				r.c.Step(context.Background())
				r.c.Step(context.Background())
				if r.fence.calls != 0 || r.statuses.calls != 0 {
					t.Fatalf("retired=%v: IG calls %d, status rewrites %d", retired, r.fence.calls, r.statuses.calls)
				}
				if got := r.phases(); !reflect.DeepEqual(got, []string{PhaseRefused + "/" + tc.reason}) {
					t.Fatalf("retired=%v: entries %v, want Refused/%s once", retired, got, tc.reason)
				}
				// Precedence: the kernel state is reported apart, never as Retired.
				if r.entries.last().KernelRetired != retired {
					t.Fatalf("kernelRetired %v, want %v", r.entries.last().KernelRetired, retired)
				}
			}
		})
	}
}

func TestParseSpecRoundTrip(t *testing.T) {
	got, err := ParseSpec(testSpec().Object(testName))
	if err != nil || got != testSpec() {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := ParseSpec(&unstructured.Unstructured{Object: map[string]any{}}); err == nil {
		t.Fatal("no spec accepted")
	}
}

// A transient API error during the checks never lifts.
func TestTransientCheckErrorNeverLifts(t *testing.T) {
	for _, resource := range []string{"namespaces", "pods", "configmaps"} {
		kube := newKube("3")
		kube.PrependReactor("get", resource, func(clienttesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewServiceUnavailable("etcd")
		})
		r := newRig(t, kube, testRequest(testSpec(), "r-uid"))
		r.c.Step(context.Background())
		if r.fence.calls != 0 || !reflect.DeepEqual(r.phases(), []string{PhaseFailed + "/" + ReasonAPIError}) {
			t.Fatalf("%s: calls=%d entries=%v", resource, r.fence.calls, r.phases())
		}
	}
}

// Restart on a retired graph: no IG call; statuses first, then Retired
// (AlreadyRetired).
func TestAlreadyRetiredValidRequest(t *testing.T) {
	r := newRig(t, newKube("3"), testRequest(testSpec(), "r-uid"))
	r.fence.retired, r.fence.adopted = true, false
	r.c.Step(context.Background())
	if r.fence.calls != 0 {
		t.Fatal("IG called on an already retired graph")
	}
	if got, want := r.t.list(), []string{"statuses", "entry:Retired/" + ReasonAlreadyRetired}; !reflect.DeepEqual(got, want) {
		t.Fatalf("order %v, want %v", got, want)
	}
}

// (a) A failed status write never yields Retired; the retry writes it after
// success, without a second IG write.
func TestStatusWriteFailureNeverRetired(t *testing.T) {
	r := newRig(t, newKube("3"), testRequest(testSpec(), "r-uid"))
	r.statuses.err = errors.New("one policy status write failed")
	for range 3 {
		r.c.Step(context.Background())
	}
	for _, p := range r.phases() {
		if p == PhaseRetired+"/" {
			t.Fatalf("Retired written while statuses failed: %v", r.phases())
		}
	}
	if got := r.entries.last(); got.Phase != PhaseObserved || got.Reason != ReasonStatusWritePending || !got.KernelRetired {
		t.Fatalf("pending entry %+v", got)
	}
	r.statuses.err = nil
	r.c.Step(context.Background())
	if r.entries.last().Phase != PhaseRetired || r.entries.last().Reason != "" || r.fence.calls != 1 {
		t.Fatalf("after success: %v, IG calls %d", r.phases(), r.fence.calls)
	}
}

// A failed entry write is retried; Retired is never claimed by memory alone.
func TestEntryWriteFailureRetries(t *testing.T) {
	r := newRig(t, newKube("3"), testRequest(testSpec(), "r-uid"))
	r.entries.err = errors.New("apply failed")
	r.c.Step(context.Background())
	if r.fence.calls != 0 {
		t.Fatal("lifted without the Observed entry")
	}
	r.entries.err = nil
	r.c.Step(context.Background())
	if r.entries.last().Phase != PhaseRetired {
		t.Fatalf("entries %v", r.phases())
	}
}

// GraphLocked: exactly 20 attempts, 19 waits of 250 ms, then Failed:
// GraphLocked; the outer retry starts a new bounded attempt.
func TestGraphLockedExactlyTwentyAttempts(t *testing.T) {
	r := newRig(t, newKube("3"), testRequest(testSpec(), "r-uid"))
	r.fence.retire = func(context.Context, func(context.Context) error) (Receipt, error) {
		return Receipt{}, fmt.Errorf("%w: %w", ErrGraphLocked, errors.New("resource temporarily unavailable"))
	}
	r.c.Step(context.Background())
	if r.fence.calls != 20 || len(r.sleeps) != 19 {
		t.Fatalf("attempts %d, waits %d", r.fence.calls, len(r.sleeps))
	}
	for _, d := range r.sleeps {
		if d != 250*time.Millisecond {
			t.Fatalf("wait %s", d)
		}
	}
	if got := r.entries.last(); got.Phase != PhaseFailed || got.Reason != ReasonGraphLocked || got.KernelRetired {
		t.Fatalf("entry %+v", got)
	}
	r.c.Step(context.Background())
	if r.fence.calls != 40 {
		t.Fatalf("outer retry attempts %d", r.fence.calls)
	}
	// Success on the last allowed attempt still lifts.
	n := 0
	r2 := newRig(t, newKube("3"), testRequest(testSpec(), "r-uid"))
	r2.fence.retire = func(ctx context.Context, recheck func(context.Context) error) (Receipt, error) {
		if n++; n < 20 {
			return Receipt{}, ErrGraphLocked
		}
		return Receipt{BootID: "b"}, recheck(ctx)
	}
	r2.c.Step(context.Background())
	if r2.fence.calls != 20 || r2.entries.last().Phase != PhaseRetired {
		t.Fatalf("20th attempt: calls %d entries %v", r2.fence.calls, r2.phases())
	}
}

// The recheck inside the IG call refuses a changed, deleted or replaced
// request: no lift.
func TestRecheckRefusesChangedRequest(t *testing.T) {
	cases := map[string]func(r *rig){
		"spec changed": func(r *rig) {
			r.set(t, withSpec(func(m map[string]any) { m["daemonSetUID"] = "x" }))
		},
		"replaced": func(r *rig) { r.set(t, testRequest(testSpec(), "other-uid")) },
		"deleted": func(r *rig) {
			if err := r.dyn.Tracker().Delete(GVR, "", testName); err != nil {
				t.Fatal(err)
			}
		},
		"deleting": func(r *rig) {
			obj := testRequest(testSpec(), "r-uid")
			now := metav1.Now()
			obj.SetDeletionTimestamp(&now)
			r.set(t, obj)
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, newKube("3"), testRequest(testSpec(), "r-uid"))
			r.fence.retire = func(ctx context.Context, recheck func(context.Context) error) (Receipt, error) {
				change(r)
				if err := recheck(ctx); err != nil {
					return Receipt{}, err
				}
				return Receipt{}, nil
			}
			r.c.Step(context.Background())
			if r.fence.retired || r.statuses.calls != 0 || r.entries.last().Phase != PhaseFailed || r.entries.last().Reason != ReasonRequestChanged {
				t.Fatalf("retired=%v statuses=%d entries=%v", r.fence.retired, r.statuses.calls, r.phases())
			}
		})
	}
}

// NoGraph only when this process never adopted a fence and the enrolled
// root is absent; anything else is Failed.
func TestNoGraphOnlyForAbsentRootWithoutAdoption(t *testing.T) {
	for _, tc := range []struct {
		adopted, absent bool
		want            string
	}{
		{false, true, PhaseNoGraph + "/"},
		{true, true, PhaseFailed + "/" + ReasonRetireFailed},
		{false, false, PhaseFailed + "/" + ReasonRetireFailed},
		{true, false, PhaseFailed + "/" + ReasonRetireFailed},
	} {
		r := newRig(t, newKube("3"), testRequest(testSpec(), "r-uid"))
		r.fence.adopted, r.absent = tc.adopted, tc.absent
		r.fence.retire = func(context.Context, func(context.Context) error) (Receipt, error) {
			return Receipt{}, errors.New("open enrolled graph: no such file or directory")
		}
		r.c.Step(context.Background())
		if got := r.phases(); got[len(got)-1] != tc.want || r.statuses.calls != 0 {
			t.Fatalf("adopted=%v absent=%v: %v", tc.adopted, tc.absent, got)
		}
	}
}

// The tombstone reclaim (node-agent passes fence-provision -reclaim-retired)
// relies on this: a request whose status already lists this node as done
// (Retired, NoGraph or AlreadyRetired, same UID and generation, from an
// earlier agent on this node) still retires the graph a fresh agent adopted.
// The consumer decides from R's spec and the fence, never from R's status.
func TestAdoptedGraphRetiredEvenIfStatusListsNodeDone(t *testing.T) {
	for _, phase := range []string{PhaseRetired, PhaseNoGraph, PhaseRefused} {
		obj := testRequest(testSpec(), "r-uid")
		done := Entry{Node: testNode, NodeUID: "node-uid", BootID: "boot-1", Phase: phase, RequestUID: "r-uid", ObservedGeneration: 1, KernelRetired: phase == PhaseRetired}
		if err := unstructured.SetNestedSlice(obj.Object, []any{done.object()}, "status", "nodes"); err != nil {
			t.Fatal(err)
		}
		if got := Entries(obj); len(got) != 1 || got[0].Phase != phase {
			t.Fatalf("fixture status %+v", got)
		}
		r := newRig(t, newKube("3"), obj)
		r.fence.adopted = true
		r.c.Step(context.Background())
		want := []string{"entry:Observed/", "retire", "statuses", "entry:Retired/"}
		if got := r.t.list(); !reflect.DeepEqual(got, want) || r.fence.calls != 1 || !r.fence.retired {
			t.Fatalf("status %s: order %v calls %d, want %v", phase, got, r.fence.calls, want)
		}
	}
}

// A crash or restart never calls the retire entry without a request.
func TestNoRequestNeverCallsIG(t *testing.T) {
	r := newRig(t, newKube("3"))
	for range 3 {
		r.c.Step(context.Background())
	}
	r.fence.retired = true // restarted on a retired graph
	r.c.Step(context.Background())
	if r.fence.calls != 0 || r.statuses.calls != 0 || len(r.entries.entries) != 0 {
		t.Fatalf("calls=%d statuses=%d entries=%d", r.fence.calls, r.statuses.calls, len(r.entries.entries))
	}
	// A GET error is not a request either.
	r.dyn.PrependReactor("get", Resource, func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewServiceUnavailable("x")
	})
	r.fence.retired = false
	r.c.Step(context.Background())
	if r.fence.calls != 0 || len(r.entries.entries) != 0 {
		t.Fatal("acted on a failed read")
	}
}

// A new request (new UID) after a Retired one is evaluated afresh.
func TestNewRequestIsEvaluatedAfresh(t *testing.T) {
	r := newRig(t, newKube("3"), testRequest(testSpec(), "r-uid"))
	r.c.Step(context.Background())
	r.set(t, testRequest(testSpec(), "r2"))
	r.c.Step(context.Background())
	if got := r.entries.last(); got.RequestUID != "r2" || got.Reason != ReasonAlreadyRetired || r.fence.calls != 1 {
		t.Fatalf("entry %+v calls %d", got, r.fence.calls)
	}
}

func TestNewConsumerRefusesInconsistentConfig(t *testing.T) {
	base := Config{Name: testName, ReleaseName: testRelease, Namespace: testNS, PodName: testPod, NodeName: testNode,
		Dynamic: newDynamic(), Kube: newKube("3"), Fence: &fakeFence{}, Statuses: &fakeStatuses{}, Entries: &fakeEntries{},
		GraphAbsent: func() bool { return false }}
	if _, err := NewConsumer(base); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Config){
		"name not ns.release": func(c *Config) { c.Name = "other.ks" },
		"no pod":              func(c *Config) { c.PodName = "" },
		"no fence":            func(c *Config) { c.Fence = nil },
		"no graph probe":      func(c *Config) { c.GraphAbsent = nil },
	} {
		cfg := base
		mutate(&cfg)
		if _, err := NewConsumer(cfg); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

// Run watches only R and stops with its context.
func TestRunWatchesOnlyTheRequestAndStops(t *testing.T) {
	r := newRig(t, newKube("3"), testRequest(testSpec(), "r-uid"))
	r.c.cfg.Sleep = sleep
	r.c.cfg.Retry = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.c.Run(ctx); close(done) }()
	deadline := time.After(5 * time.Second)
	for !slices.ContainsFunc(r.dyn.Actions(), func(a clienttesting.Action) bool { return a.GetVerb() == "watch" }) {
		select {
		case <-deadline:
			t.Fatal("no watch")
		case <-time.After(5 * time.Millisecond):
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
	for _, a := range r.dyn.Actions() {
		if w, ok := a.(clienttesting.WatchActionImpl); ok {
			if fs := w.GetWatchRestrictions().Fields.String(); fs != "metadata.name="+testName {
				t.Fatalf("watch field selector %q", fs)
			}
		}
	}
}

// The SSA writer applies only this node's entry with its own field manager.
func TestApplyEntriesFieldManager(t *testing.T) {
	dyn := newDynamic(testRequest(testSpec(), "r-uid"))
	var got clienttesting.PatchActionImpl
	dyn.PrependReactor("patch", Resource, func(a clienttesting.Action) (bool, runtime.Object, error) {
		got = a.(clienttesting.PatchActionImpl)
		return true, testRequest(testSpec(), "r-uid"), nil
	})
	if err := (ApplyEntries{Client: dyn}).WriteEntry(context.Background(), testName, Entry{Node: testNode, Phase: PhaseRetired, RequestUID: "r-uid", ObservedGeneration: 1}); err != nil {
		t.Fatal(err)
	}
	if got.GetSubresource() != "status" || got.GetPatchType() != "application/apply-patch+yaml" || got.GetName() != testName {
		t.Fatalf("patch %+v", got)
	}
	if body := string(got.GetPatch()); !strings.Contains(body, `"node":"node-1"`) || strings.Contains(body, `"spec"`) {
		t.Fatalf("patch body %s", body)
	}
}

// The recheck GET runs under the manager's lock and IG's graph lock, so it
// has its own bound (default 10 s): an answer after it refuses, with no
// lift, also when the client does not stop at the deadline.
func TestRecheckTimeoutRefuses(t *testing.T) {
	if r := newRig(t, newKube("3")); r.c.cfg.RecheckTimeout != 10*time.Second {
		t.Fatalf("default recheck timeout %v", r.c.cfg.RecheckTimeout)
	}
	r := newRig(t, newKube("3"), testRequest(testSpec(), "r-uid"))
	r.c.cfg.RecheckTimeout = time.Millisecond
	r.fence.retire = func(ctx context.Context, recheck func(context.Context) error) (Receipt, error) {
		// A slow API server: the GET answers after the bound.
		r.dyn.PrependReactor("get", Resource, func(clienttesting.Action) (bool, runtime.Object, error) {
			time.Sleep(20 * time.Millisecond)
			return false, nil, nil
		})
		if err := recheck(ctx); err != nil {
			return Receipt{}, err
		}
		return Receipt{}, nil
	}
	r.c.Step(context.Background())
	if r.fence.retired || r.statuses.calls != 0 || r.entries.last().Phase != PhaseFailed || r.entries.last().Reason != ReasonRequestChanged {
		t.Fatalf("retired=%v statuses=%d entries=%v", r.fence.retired, r.statuses.calls, r.phases())
	}
}
