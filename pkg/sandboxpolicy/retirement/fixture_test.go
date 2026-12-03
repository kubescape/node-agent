// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package retirement

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
)

const (
	testNS      = "kubescape"
	testRelease = "ks"
	testName    = "kubescape.ks"
	testNSUID   = "ns-uid"
	testDSUID   = "ds-uid"
	testPod     = "node-agent-abc"
	testNode    = "node-1"
)

func testSpec() Spec {
	return Spec{ReleaseNamespace: testNS, ReleaseName: testRelease, ReleaseRevision: 3, NamespaceUID: testNSUID,
		DaemonSetName: DaemonSetName, DaemonSetUID: testDSUID}
}

func testRequest(spec Spec, uid types.UID) *unstructured.Unstructured {
	obj := spec.Object(testName)
	obj.SetUID(uid)
	obj.SetGeneration(1)
	return obj
}

func newDynamic(objects ...runtime.Object) *dynamicfake.FakeDynamicClient {
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{GVR: Kind + "List"}, objects...)
}

func controllerRef(kind, apiVersion, name, uid string) metav1.OwnerReference {
	yes := true
	return metav1.OwnerReference{Kind: kind, APIVersion: apiVersion, Name: name, UID: types.UID(uid), Controller: &yes}
}

func newKube(revision string) *fake.Clientset {
	objs := []runtime.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNS, UID: testNSUID}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: testPod, Namespace: testNS, Labels: map[string]string{"app": DaemonSetName},
			OwnerReferences: []metav1.OwnerReference{controllerRef("DaemonSet", "apps/v1", DaemonSetName, testDSUID)}}, Spec: corev1.PodSpec{NodeName: testNode}},
		&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: DaemonSetName, Namespace: testNS, UID: testDSUID}},
	}
	if revision != "" {
		objs = append(objs, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: ReleaseConfigMapName(testRelease), Namespace: testNS},
			Data: map[string]string{ReleaseConfigMapKey: revision}})
	}
	return fake.NewSimpleClientset(objs...)
}

// trail records the order of fence, status and entry operations.
type trail struct {
	mu  sync.Mutex
	ops []string
}

func (t *trail) add(op string) { t.mu.Lock(); t.ops = append(t.ops, op); t.mu.Unlock() }
func (t *trail) list() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.ops...)
}

type fakeFence struct {
	t                *trail
	retired, adopted bool
	calls            int
	// retire is the IG behaviour; nil runs recheck and succeeds.
	retire func(ctx context.Context, recheck func(context.Context) error) (Receipt, error)
}

func (f *fakeFence) Retire(ctx context.Context, recheck func(context.Context) error) (Receipt, error) {
	f.calls++
	f.t.add("retire")
	fn := f.retire
	if fn == nil {
		fn = func(ctx context.Context, recheck func(context.Context) error) (Receipt, error) {
			if err := recheck(ctx); err != nil {
				return Receipt{}, err
			}
			return Receipt{Birth: [32]byte{0xab}, BootID: "boot-r"}, nil
		}
	}
	r, err := fn(ctx, recheck)
	if err == nil {
		f.retired = true
	}
	return r, err
}
func (f *fakeFence) Retired() bool { return f.retired }
func (f *fakeFence) Adopted() bool { return f.adopted }

type fakeStatuses struct {
	t     *trail
	err   error
	calls int
	block chan struct{}
}

func (s *fakeStatuses) RewriteExecStatuses(ctx context.Context) error {
	s.calls++
	s.t.add("statuses")
	if s.block != nil {
		<-s.block
	}
	return s.err
}

type fakeEntries struct {
	t       *trail
	err     error
	entries []Entry
}

func (w *fakeEntries) WriteEntry(_ context.Context, name string, e Entry) error {
	if name != testName {
		return fmt.Errorf("entry for %q", name)
	}
	if w.err != nil {
		w.t.add("entry-failed:" + e.Phase)
		return w.err
	}
	w.t.add("entry:" + e.Phase + "/" + e.Reason)
	w.entries = append(w.entries, e)
	return nil
}

func (w *fakeEntries) last() Entry {
	if len(w.entries) == 0 {
		return Entry{}
	}
	return w.entries[len(w.entries)-1]
}

type rig struct {
	t        *trail
	fence    *fakeFence
	statuses *fakeStatuses
	entries  *fakeEntries
	dyn      *dynamicfake.FakeDynamicClient
	kube     *fake.Clientset
	absent   bool
	sleeps   []time.Duration
	c        *Consumer
}

func newRig(tb testing.TB, kube *fake.Clientset, objects ...runtime.Object) *rig {
	tb.Helper()
	tr := &trail{}
	r := &rig{t: tr, fence: &fakeFence{t: tr, adopted: true}, statuses: &fakeStatuses{t: tr}, entries: &fakeEntries{t: tr},
		dyn: newDynamic(objects...), kube: kube}
	c, err := NewConsumer(Config{Name: testName, ReleaseName: testRelease, Namespace: testNS, PodName: testPod,
		NodeName: testNode, NodeUID: "node-uid", Dynamic: r.dyn, Kube: kube, Fence: r.fence, Statuses: r.statuses,
		Entries: r.entries, GraphAbsent: func() bool { return r.absent }, BootID: func() string { return "boot-1" },
		Now:    func() time.Time { return time.Unix(1700000000, 0) },
		Sleep:  func(_ context.Context, d time.Duration) error { r.sleeps = append(r.sleeps, d); return nil },
		Report: func(error) {}})
	if err != nil {
		tb.Fatal(err)
	}
	r.c = c
	return r
}

func (r *rig) phases() []string {
	var out []string
	for _, e := range r.entries.entries {
		out = append(out, e.Phase+"/"+e.Reason)
	}
	return out
}

// set replaces R in the fake (tests only).
func (r *rig) set(tb testing.TB, obj *unstructured.Unstructured) {
	tb.Helper()
	if err := r.dyn.Tracker().Update(GVR, obj, ""); err != nil {
		tb.Fatal(err)
	}
}
