package cache

import (
	"context"
	"sync"
	"testing"
	"time"

	mapset "github.com/deckarep/golang-set/v2"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/node-agent/pkg/rulebindingmanager"
	typesv1 "github.com/kubescape/node-agent/pkg/rulebindingmanager/types/v1"
	"github.com/kubescape/node-agent/pkg/watcher"
	"github.com/kubescape/node-agent/pkg/watcher/dynamicwatcher"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

// The watch queue keeps only the last event per namespace/name. When an object is
// deleted and recreated within the cooldown, the handlers never see the deletion.
// The tests below hand the cache exactly the events that are left.

func testPod(name, uid, app string) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: "default", Name: name, UID: types.UID(uid), ResourceVersion: "1",
		Labels: map[string]string{"app": app},
	}}
}

// testBinding selects pods by the label app and binds one rule, which is named after
// the binding. Without an app it selects every pod.
func testBinding(name, uid, app string) *unstructured.Unstructured {
	podSelector := map[string]any{}
	if app != "" {
		podSelector["matchLabels"] = map[string]any{"app": app}
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubescape.io/v1",
		"kind":       "RuntimeRuleAlertBinding",
		"metadata":   map[string]any{"name": name, "uid": uid, "resourceVersion": "1"},
		"spec": map[string]any{
			"podSelector": podSelector,
			"rules":       []any{map[string]any{"ruleID": name}},
		},
	}}
}

// testCache returns a cache whose API server holds the given pods.
func testCache(pods ...runtime.Object) *RBCache {
	c := NewCacheMock("")
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default"}}
	c.k8sClient = &k8sinterface.KubernetesApi{KubernetesClient: k8sfake.NewClientset(append(pods, ns)...)}
	return c
}

func ruleIDs(c *RBCache, pod string) []string {
	ids := []string{}
	for _, rule := range c.ListRulesForPod("default", pod) {
		ids = append(ids, rule.ID)
	}
	return ids
}

// assertBindings checks the rules of a pod and both directions of its memberships.
func assertBindings(t *testing.T, c *RBCache, pod string, want ...string) {
	t.Helper()
	assert.ElementsMatch(t, want, ruleIDs(c, pod), "rules of %s", pod)
	assertMemberships(t, c, pod, want...)
}

// assertMemberships ignores the rules: they stay cached for a moment after a deletion.
func assertMemberships(t *testing.T, c *RBCache, pod string, want ...string) {
	t.Helper()
	got := []string{}
	if names, ok := c.podToRBNames.Load("default/" + pod); ok {
		got = names.ToSlice()
	}
	wantNames := []string{}
	for _, name := range want {
		wantNames = append(wantNames, "/"+name)
	}
	assert.ElementsMatch(t, wantNames, got, "bindings of %s", pod)
	for _, rbName := range c.rbNameToPods.Keys() {
		assert.Equal(t, mapset.NewSet(wantNames...).Contains(rbName), c.rbNameToPods.Get(rbName).Contains("default/"+pod), "%s lists %s", rbName, pod)
	}
}

func TestReplacedPodGetsItsOwnBindings(t *testing.T) {
	for _, tt := range []struct {
		name        string
		replacement *corev1.Pod
		want        []string
	}{
		{"other labels", testPod("web", "B", "new"), []string{"all", "new"}},
		{"same labels", testPod("web", "B", "old"), []string{"all", "old"}},
		{"labels of no selective binding", testPod("web", "B", "none"), []string{"all"}},
	} {
		for event, deliver := range map[string]func(*RBCache, context.Context, runtime.Object){
			"added": (*RBCache).AddHandler,
			// A status update overwrites the pending ADDED in the same way.
			"modified": (*RBCache).ModifyHandler,
		} {
			t.Run(tt.name+" "+event, func(t *testing.T) {
				c := testCache()
				for _, rb := range []string{"old", "new"} {
					c.AddHandler(t.Context(), testBinding(rb, rb, rb))
				}
				c.AddHandler(t.Context(), testBinding("all", "all", ""))
				c.AddHandler(t.Context(), testPod("web", "A", "old"))
				c.AddHandler(t.Context(), testPod("other", "C", "old"))
				assertBindings(t, c, "web", "all", "old")

				deliver(c, t.Context(), tt.replacement)

				assertBindings(t, c, "web", tt.want...)
				assertBindings(t, c, "other", "all", "old")
			})
		}
	}
}

// The replaced pod can lose every binding. Its old rules must go as well.
func TestReplacedPodWithoutBindings(t *testing.T) {
	c := testCache()
	c.AddHandler(t.Context(), testBinding("old", "old", "old"))
	c.AddHandler(t.Context(), testPod("web", "A", "old"))
	assertBindings(t, c, "web", "old")

	c.AddHandler(t.Context(), testPod("web", "B", "new"))

	assertBindings(t, c, "web")
}

// A binding event lists pods from the API server, so it can meet the replacement
// before the replacement's own event leaves the queue.
func TestReplacedPodIsFirstSeenByABinding(t *testing.T) {
	c := testCache(testPod("web", "B", "new"))
	c.AddHandler(t.Context(), testBinding("old", "old", "old"))
	c.AddHandler(t.Context(), testBinding("all", "all", ""))
	c.DeleteHandler(t.Context(), testPod("web", "B", "new")) // forget what the listing found
	c.AddHandler(t.Context(), testPod("web", "A", "old"))
	assertBindings(t, c, "web", "all", "old")

	c.AddHandler(t.Context(), testBinding("new", "new", "new"))
	assertBindings(t, c, "web", "new")

	c.AddHandler(t.Context(), testPod("web", "B", "new"))
	assertBindings(t, c, "web", "all", "new")
}

// The replacement can be deleted while its ADDED still waits. The only event left is
// then a deletion with a UID that the cache has never seen.
func TestDeletionOfAnUnseenReplacement(t *testing.T) {
	c := testCache()
	c.AddHandler(t.Context(), testBinding("old", "old", "old"))
	c.AddHandler(t.Context(), testPod("web", "A", "old"))

	c.DeleteHandler(t.Context(), testPod("web", "B", "new"))

	assertBindings(t, c, "web")
	assert.False(t, c.allPods.Contains("default/web"))
}

func TestReplacedBindingLeavesExcludedPods(t *testing.T) {
	invalid := testBinding("rb", "2", "")
	invalid.Object["spec"].(map[string]any)["podSelector"] = map[string]any{
		"matchExpressions": []any{map[string]any{"key": "app", "operator": "invalid"}},
	}
	for _, tt := range []struct {
		name        string
		replacement *unstructured.Unstructured
		a, b        []string
		removed     []string // pods that are told they have no binding left
	}{
		{"other selector", testBinding("rb", "2", "b"), []string{"keep"}, []string{"rb"}, nil},
		{"wider selector", testBinding("rb", "2", ""), []string{"keep", "rb"}, []string{"rb"}, nil},
		{"same selector", testBinding("rb", "2", "a"), []string{"keep", "rb"}, []string{}, []string{}},
		{"selector of no pod", testBinding("rb", "2", "none"), []string{"keep"}, []string{}, []string{"a2"}},
		{"invalid selector", invalid, []string{"keep"}, []string{}, []string{"a2"}},
	} {
		for event, deliver := range map[string]func(*RBCache, context.Context, runtime.Object){
			"added":    (*RBCache).AddHandler,
			"modified": (*RBCache).ModifyHandler,
		} {
			t.Run(tt.name+" "+event, func(t *testing.T) {
				a1, a2, b := testPod("a1", "A1", "a"), testPod("a2", "A2", "a"), testPod("b", "B", "b")
				a1.Labels["keep"] = "yes"
				c := testCache(a1, a2, b)
				notify := make(chan rulebindingmanager.RuleBindingNotify, 100)
				keep := testBinding("keep", "keep", "")
				keep.Object["spec"].(map[string]any)["podSelector"] = map[string]any{"matchLabels": map[string]any{"keep": "yes"}}
				c.AddHandler(t.Context(), keep)
				c.AddHandler(t.Context(), testBinding("rb", "1", "a"))
				for _, pod := range []*corev1.Pod{a1, a2, b} {
					c.AddHandler(t.Context(), pod)
				}
				assertBindings(t, c, "a1", "keep", "rb")
				assertBindings(t, c, "a2", "rb")
				assertBindings(t, c, "b")
				c.AddNotifier(&notify)

				deliver(c, t.Context(), tt.replacement)

				assertBindings(t, c, "a1", tt.a...)
				// a2 differs from a1 only in the binding keep.
				want := []string{}
				for _, rb := range tt.a {
					if rb != "keep" {
						want = append(want, rb)
					}
				}
				assertBindings(t, c, "a2", want...)
				assertBindings(t, c, "b", tt.b...)
				if len(tt.removed) > 0 {
					select {
					case n := <-notify:
						assert.Equal(t, rulebindingmanager.Removed, n.Action)
						assert.Equal(t, tt.removed[0], n.Pod.Name)
					case <-time.After(5 * time.Second):
						t.Error("no notification for the pod that lost its last binding")
					}
				}
			})
		}
	}
}

func TestReplayedEventsKeepBindings(t *testing.T) {
	a, b := testPod("a", "A", "a"), testPod("b", "B", "b")
	rbA, rbAll := testBinding("a", "1", "a"), testBinding("all", "2", "")
	objects := []runtime.Object{a, b, rbA, rbAll}
	// Start from each order in which the two queues can deliver the first events.
	for name, first := range map[string][]runtime.Object{
		"bindings first": {rbA, rbAll, a, b},
		"pods first":     {a, b, rbA, rbAll},
		"interleaved":    {rbA, a, rbAll, b},
	} {
		t.Run(name, func(t *testing.T) {
			c := testCache(a, b)
			check := func() {
				t.Helper()
				assertBindings(t, c, "a", "a", "all")
				assertBindings(t, c, "b", "all")
			}
			for _, obj := range first {
				c.AddHandler(t.Context(), obj)
			}
			check()
			for range 3 {
				for _, obj := range objects {
					c.AddHandler(t.Context(), obj)
					check()
					c.ModifyHandler(t.Context(), obj)
					check()
				}
			}
			for range 2 {
				c.DeleteHandler(t.Context(), a)
				c.DeleteHandler(t.Context(), rbA)
				assertMemberships(t, c, "a")
				assertBindings(t, c, "b", "all")
			}
			c.AddHandler(t.Context(), rbA)
			c.AddHandler(t.Context(), a)
			check()
		})
	}
}

// A binding that arrives before the pod finds the pod by listing. The pod's own event
// must still check the other bindings.
func TestListedPodGetsAllBindings(t *testing.T) {
	c := testCache()
	c.AddHandler(t.Context(), testBinding("first", "1", "a"))
	pod := testPod("a", "A", "a")
	_, err := c.k8sClient.GetKubernetesClient().CoreV1().Pods("default").Create(t.Context(), pod, metav1.CreateOptions{})
	require.NoError(t, err)
	c.AddHandler(t.Context(), testBinding("second", "2", "a"))
	assertBindings(t, c, "a", "second")

	c.AddHandler(t.Context(), pod)

	assertBindings(t, c, "a", "first", "second")
}

// Events are evaluated while the cache replaces a pod. Run with -race.
func TestListRulesDuringReplacement(t *testing.T) {
	c := testCache()
	c.AddHandler(t.Context(), testBinding("all", "1", ""))
	// maps.SafeMap races with its own first Set, so the maps must not be empty.
	c.AddHandler(t.Context(), testPod("other", "C", "a"))
	done := make(chan struct{})
	var readers sync.WaitGroup
	for range 4 {
		readers.Go(func() {
			for {
				select {
				case <-done:
					return
				default:
					c.ListRulesForPod("default", "web")
				}
			}
		})
	}
	for range 2000 {
		c.AddHandler(t.Context(), testPod("web", "A", "a"))
		c.AddHandler(t.Context(), testPod("web", "B", "b"))
		c.DeleteHandler(t.Context(), testPod("web", "B", "b"))
	}
	close(done)
	readers.Wait()
}

// eventLog records what the queue delivers.
type eventLog struct {
	watcher.Adaptor
	mu     sync.Mutex
	events []string
}

func (l *eventLog) add(kind string, obj runtime.Object) {
	l.mu.Lock()
	defer l.mu.Unlock()
	meta := obj.(metav1.Object)
	l.events = append(l.events, kind+" "+meta.GetName()+" "+string(meta.GetUID()))
}
func (l *eventLog) AddHandler(ctx context.Context, obj runtime.Object) {
	l.Adaptor.AddHandler(ctx, obj)
	l.add("ADDED", obj)
}
func (l *eventLog) ModifyHandler(ctx context.Context, obj runtime.Object) {
	l.Adaptor.ModifyHandler(ctx, obj)
	l.add("MODIFIED", obj)
}
func (l *eventLog) DeleteHandler(ctx context.Context, obj runtime.Object) {
	l.Adaptor.DeleteHandler(ctx, obj)
	l.add("DELETED", obj)
}
func (l *eventLog) list() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string{}, l.events...)
}

// TestReplacementAcrossReconnect runs the real watch loop and queue: the watch ends
// right after a deletion, and the next watch starts with the replacement.
func TestReplacementAcrossReconnect(t *testing.T) {
	podGVR := schema.GroupVersionResource{Version: "v1", Resource: "pods"}
	for _, tt := range []struct {
		name     string
		resource schema.GroupVersionResource
		seed     []runtime.Object // handled before the watches start
		old, new runtime.Object
		before   map[string][]string
		after    map[string][]string
		events   []string
	}{
		{
			name:     "pod with other labels",
			resource: podGVR,
			seed:     []runtime.Object{testBinding("old", "1", "old"), testBinding("new", "2", "new")},
			old:      testPod("web", "A", "old"),
			new:      testPod("web", "B", "new"),
			before:   map[string][]string{"web": {"old"}},
			after:    map[string][]string{"web": {"new"}},
			events:   []string{"ADDED web A", "ADDED web B"},
		},
		{
			name:     "binding with another selector",
			resource: typesv1.RuleBindingAlertGvr,
			seed:     []runtime.Object{testPod("a", "A", "a"), testPod("b", "B", "b")},
			old:      testBinding("rb", "1", "a"),
			new:      testBinding("rb", "2", "b"),
			before:   map[string][]string{"a": {"rb"}, "b": {}},
			after:    map[string][]string{"a": {}, "b": {"rb"}},
			events:   []string{"ADDED rb 1", "ADDED rb 2"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			first, second := watch.NewFake(), watch.NewFake()
			next := make(chan watch.Interface, 2)
			next <- first
			next <- second
			reactor := func(action ktesting.Action) (bool, watch.Interface, error) {
				if action.GetResource() != tt.resource {
					return true, watch.NewFake(), nil
				}
				return true, <-next, nil
			}
			client := k8sfake.NewClientset(testPod("a", "A", "a"), testPod("b", "B", "b"), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default"}})
			client.PrependWatchReactor("*", reactor)
			dynamicClient := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
			dynamicClient.PrependWatchReactor("*", reactor)
			api := &k8sinterface.KubernetesApi{KubernetesClient: client, DynamicClient: dynamicClient}

			c := NewCacheMock("")
			c.k8sClient = api
			c.watchResources = resourcesToWatch("", false)
			for _, obj := range tt.seed {
				c.AddHandler(t.Context(), obj)
			}
			log := &eventLog{Adaptor: c}
			wh := dynamicwatcher.NewWatchHandler(api, nil, func(string) bool { return false })
			wh.AddAdaptor(log)
			wh.Start(t.Context())
			defer func() {
				wh.Stop(t.Context())
				second.Stop()
			}()

			delivered := func(n int) func() bool { return func() bool { return len(log.list()) >= n } }
			first.Add(tt.old)
			require.Eventually(t, delivered(1), 30*time.Second, 10*time.Millisecond)
			for pod, want := range tt.before {
				assertBindings(t, c, pod, want...)
			}

			first.Delete(tt.old)
			first.Stop()
			second.Add(tt.new) // blocks until the loop has reconnected
			require.Eventually(t, delivered(2), 30*time.Second, 10*time.Millisecond)

			require.Equal(t, tt.events, log.list(), "the queue must have dropped the deletion")
			for pod, want := range tt.after {
				assertBindings(t, c, pod, want...)
			}
		})
	}
}
