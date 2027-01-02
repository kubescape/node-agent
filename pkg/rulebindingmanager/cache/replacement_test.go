package cache

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strconv"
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
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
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

func withoutLabel(key string) map[string]any {
	return map[string]any{"matchExpressions": []any{map[string]any{"key": key, "operator": "DoesNotExist"}}}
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

	replacement := testPod("web", "B", "new")
	events := c.addPod(t.Context(), replacement)
	assertBindings(t, c, "web")
	require.Len(t, events, 1)
	assert.Equal(t, rulebindingmanager.Removed, events[0].Action)
	assert.Equal(t, *replacement, events[0].Pod)
	assert.Empty(t, c.addPod(t.Context(), replacement), "a replay must not remove the pod twice")
}

func TestRetryFailedNamespaceCheck(t *testing.T) {
	for _, replacement := range []bool{false, true} {
		t.Run(fmt.Sprintf("replacement=%t", replacement), func(t *testing.T) {
			c := testCache()
			c.AddHandler(t.Context(), testBinding("all", "1", ""))
			selected := testBinding("selected", "2", "")
			selected.Object["spec"].(map[string]any)["namespaceSelector"] = withoutLabel("excluded")
			c.AddHandler(t.Context(), selected)
			if replacement {
				c.AddHandler(t.Context(), testPod("web", "A", "app"))
				assertBindings(t, c, "web", "all", "selected")
			}

			api := c.k8sClient.GetKubernetesClient().(*k8sfake.Clientset)
			lists := 0
			api.PrependReactor("list", "namespaces", func(ktesting.Action) (bool, runtime.Object, error) {
				lists++
				if lists == 1 {
					return true, nil, k8serrors.NewServiceUnavailable("temporary failure")
				}
				return false, nil, nil
			})
			pod := testPod("web", "B", "app")
			c.AddHandler(t.Context(), pod)
			assertBindings(t, c, "web", "all")
			assert.False(t, c.allPods.Contains("default/web"))

			c.ModifyHandler(t.Context(), pod)
			assertBindings(t, c, "web", "all", "selected")
			assert.True(t, c.allPods.Contains("default/web"))
			c.ModifyHandler(t.Context(), pod)
			assert.Equal(t, 2, lists, "stop retrying after a successful check")
		})
	}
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
	assertBindings(t, c, "web", "new", "all")

	c.AddHandler(t.Context(), testPod("web", "B", "new"))
	assertBindings(t, c, "web", "all", "new")
}

// A pod can be replaced together with its namespace. The namespace selectors must then
// be checked again, even if the labels of the pod are the same.
func TestReplacedPodInReplacedNamespace(t *testing.T) {
	c := testCache()
	unlabeled := testBinding("unlabeled", "1", "")
	unlabeled.Object["spec"].(map[string]any)["namespaceSelector"] = withoutLabel("new")
	c.AddHandler(t.Context(), unlabeled)
	c.AddHandler(t.Context(), testPod("web", "A", "a"))
	assertBindings(t, c, "web", "unlabeled")

	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default", Labels: map[string]string{"new": "yes"}}}
	_, err := c.k8sClient.GetKubernetesClient().CoreV1().Namespaces().Update(t.Context(), ns, metav1.UpdateOptions{})
	require.NoError(t, err)
	c.AddHandler(t.Context(), testPod("web", "B", "a"))

	assertBindings(t, c, "web")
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

// A binding that arrives before the pod finds the pod by listing. The other bindings
// must be checked as well.
func TestListedPodGetsAllBindings(t *testing.T) {
	c := testCache()
	c.AddHandler(t.Context(), testBinding("first", "1", "a"))
	pod := testPod("a", "A", "a")
	setPod(t, c, pod)
	c.AddHandler(t.Context(), testBinding("second", "2", "a"))
	assertBindings(t, c, "a", "first", "second")

	c.AddHandler(t.Context(), pod)

	assertBindings(t, c, "a", "first", "second")
}

func podVersion(uid, app, version string) *corev1.Pod {
	pod := testPod("web", uid, app)
	pod.ResourceVersion = version
	return pod
}

// setPod changes what the API server returns for the pod, without any event.
func setPod(t *testing.T, c *RBCache, pod *corev1.Pod) {
	t.Helper()
	pods := c.k8sClient.GetKubernetesClient().CoreV1().Pods(pod.Namespace)
	if err := pods.Delete(t.Context(), pod.Name, metav1.DeleteOptions{}); !k8serrors.IsNotFound(err) {
		require.NoError(t, err)
	}
	_, err := pods.Create(t.Context(), pod, metav1.CreateOptions{})
	require.NoError(t, err)
}

// Pods and bindings have separate queues. A binding lists the current pods, so it can
// see a pod in a newer state than a pod event that is handled after it.
func TestPodEventOlderThanListing(t *testing.T) {
	red, blue := testBinding("red", "1", "red"), testBinding("blue", "2", "blue")
	for name, bindings := range map[string][]runtime.Object{
		"blue listed first": {blue, red},
		"blue listed last":  {red, blue},
		"blue listed twice": {blue, blue, red},
	} {
		t.Run(name, func(t *testing.T) {
			newest := podVersion("A", "blue", "10")
			c := testCache(newest)
			for _, rb := range bindings {
				c.AddHandler(t.Context(), rb)
			}
			assertBindings(t, c, "web", "blue")

			c.AddHandler(t.Context(), podVersion("A", "red", "9"))
			assertBindings(t, c, "web", "blue")

			for range 2 {
				c.ModifyHandler(t.Context(), newest)
				assertBindings(t, c, "web", "blue")
				c.AddHandler(t.Context(), newest)
				assertBindings(t, c, "web", "blue")
			}
		})
	}
}

// An event can also be older than the listing that found a replacement.
func TestReplacedPodEventOlderThanListing(t *testing.T) {
	c := testCache()
	c.AddHandler(t.Context(), testBinding("red", "1", "red"))
	c.AddHandler(t.Context(), testBinding("all", "2", ""))
	c.AddHandler(t.Context(), podVersion("A", "red", "8"))
	assertBindings(t, c, "web", "red", "all")

	setPod(t, c, podVersion("B", "blue", "11"))
	c.AddHandler(t.Context(), testBinding("blue", "3", "blue"))
	assertBindings(t, c, "web", "blue", "all")

	c.ModifyHandler(t.Context(), podVersion("A", "red", "9"))
	assertBindings(t, c, "web", "blue", "all")
	c.DeleteHandler(t.Context(), podVersion("A", "red", "10"))
	assertBindings(t, c, "web", "blue", "all")
	c.AddHandler(t.Context(), podVersion("B", "blue", "11"))
	assertBindings(t, c, "web", "blue", "all")

	c.DeleteHandler(t.Context(), podVersion("B", "blue", "12"))
	assertMemberships(t, c, "web")
	assert.False(t, c.allPods.Contains("default/web"))
}

// The listing shows that the pod has changed only by not returning it. The pod changes
// back before its next event, so the labels of that event are the recorded ones.
func TestPodMissingInListing(t *testing.T) {
	c := testCache()
	c.AddHandler(t.Context(), testBinding("all", "1", ""))
	c.AddHandler(t.Context(), podVersion("A", "red", "1"))
	setPod(t, c, podVersion("A", "blue", "2"))
	c.AddHandler(t.Context(), testBinding("red", "2", "red"))
	assertBindings(t, c, "web", "all")

	c.ModifyHandler(t.Context(), podVersion("A", "red", "3"))

	assertBindings(t, c, "web", "all", "red")
}

// The binding does not select the current state of the pod, so its listing says nothing
// about the pod, and an older event that matches still attaches the binding. The event
// of the current state corrects that, without any request to the API server.
func TestPodEventOlderThanListingWithoutPod(t *testing.T) {
	red, blue := testBinding("red", "1", "red"), testBinding("blue", "2", "blue")
	for name, known := range map[string]bool{"unknown pod": false, "known pod": true} {
		t.Run(name, func(t *testing.T) {
			c := testCache(podVersion("A", "blue", "2"))
			if known {
				c.AddHandler(t.Context(), podVersion("A", "red", "1"))
			}
			c.AddHandler(t.Context(), red)
			assertMemberships(t, c, "web")

			c.AddHandler(t.Context(), podVersion("A", "red", "1"))
			assertBindings(t, c, "web", "red")
			api := c.k8sClient.GetKubernetesClient().(*k8sfake.Clientset)
			api.ClearActions()
			c.ModifyHandler(t.Context(), podVersion("A", "blue", "2"))
			assertMemberships(t, c, "web")
			assert.Empty(t, api.Actions())

			c.AddHandler(t.Context(), blue)
			assertBindings(t, c, "web", "blue")
		})
	}
}

// Restoring etcd from a backup takes the versions back. A watch that starts again after
// it sends the restored pods with versions below the known ones, and nothing more until
// they change again.
func TestRestoredPodVersions(t *testing.T) {
	for name, tt := range map[string]struct {
		known    *corev1.Pod
		restored *corev1.Pod
		want     []string
	}{
		"pod without bindings": {podVersion("A", "none", "900"), podVersion("A", "red", "600"), []string{"red"}},
		"pod with a binding":   {podVersion("A", "blue", "900"), podVersion("A", "red", "600"), []string{"red"}},
		"replaced pod":         {podVersion("B", "blue", "900"), podVersion("A", "red", "600"), []string{"red"}},
		"no binding anymore":   {podVersion("A", "blue", "900"), podVersion("A", "none", "600"), nil},
	} {
		for _, listed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, listed after its event: %t", name, listed), func(t *testing.T) {
				c := testCache(tt.known)
				c.AddHandler(t.Context(), testBinding("red", "1", "red"))
				c.AddHandler(t.Context(), testBinding("blue", "2", "blue"))
				c.AddHandler(t.Context(), tt.known)
				if listed {
					c.AddHandler(t.Context(), testBinding("blue", "2", "blue"))
				}

				c.AddHandler(t.Context(), tt.restored)
				assertBindings(t, c, "web", tt.want...)

				c.DeleteHandler(t.Context(), podVersion(string(tt.restored.UID), "red", "601"))
				assertMemberships(t, c, "web")
				assert.False(t, c.podToState.Has("default/web"))
			})
		}
	}
}

func TestChangedPodLabels(t *testing.T) {
	c := testCache()
	notify := make(chan rulebindingmanager.RuleBindingNotify, 100)
	for _, rb := range []string{"red", "blue"} {
		c.AddHandler(t.Context(), testBinding(rb, rb, rb))
	}
	c.AddHandler(t.Context(), podVersion("A", "red", "1"))
	assertBindings(t, c, "web", "red")
	c.AddNotifier(&notify)
	next := func() rulebindingmanager.RuleBindingNotify {
		select {
		case n := <-notify:
			return n
		case <-time.After(5 * time.Second):
			t.Fatal("no notification")
			return rulebindingmanager.RuleBindingNotify{}
		}
	}

	c.ModifyHandler(t.Context(), podVersion("A", "blue", "2"))
	assertBindings(t, c, "web", "blue")
	assert.Equal(t, rulebindingmanager.Added, next().Action)

	c.ModifyHandler(t.Context(), podVersion("A", "none", "3"))
	assertBindings(t, c, "web")
	assert.Equal(t, rulebindingmanager.Removed, next().Action)

	c.ModifyHandler(t.Context(), podVersion("A", "red", "4"))
	assertBindings(t, c, "web", "red")
	assert.Equal(t, rulebindingmanager.Added, next().Action)
	assert.Empty(t, notify)
}

// Most pod events only change the status. They must not cause API requests.
func TestUnchangedLabelsNeedNoRequests(t *testing.T) {
	pod := podVersion("A", "red", "1")
	c := testCache(pod)
	other := testBinding("other", "1", "")
	other.Object["spec"].(map[string]any)["namespaceSelector"] = map[string]any{"matchLabels": map[string]any{"name": "other"}}
	red := testBinding("red", "2", "red")
	red.Object["spec"].(map[string]any)["namespaceSelector"] = withoutLabel("name")
	objects := []runtime.Object{other, red}
	for _, rb := range objects {
		c.AddHandler(t.Context(), rb)
	}
	c.AddHandler(t.Context(), pod)
	assertBindings(t, c, "web", "red")
	api := c.k8sClient.GetKubernetesClient().(*k8sfake.Clientset)
	api.ClearActions()

	for version := range 20 {
		c.ModifyHandler(t.Context(), podVersion("A", "red", strconv.Itoa(version+2)))
	}
	assert.Empty(t, api.Actions())

	// A replayed binding lists the namespaces and the pods of each selected one.
	setPod(t, c, podVersion("A", "red", "21"))
	api.ClearActions()
	for _, rb := range objects {
		c.AddHandler(t.Context(), rb)
	}
	c.AddHandler(t.Context(), podVersion("A", "red", "21"))
	assert.Len(t, api.Actions(), 3)
	assertBindings(t, c, "web", "red")

	// Other labels: only the binding that does not have the pod yet checks the namespace.
	api.ClearActions()
	changed := podVersion("A", "red", "22")
	changed.Labels["other"] = "label"
	c.ModifyHandler(t.Context(), changed)
	assert.Len(t, api.Actions(), 1)
	assertBindings(t, c, "web", "red")
}

// The handlers run in random orders that the two watches can produce: each pod event is
// delayed, only the last one per pod survives, and every binding lists the current pods.
// When all events are handled, the memberships must be those of the final objects.
func TestMembershipsConverge(t *testing.T) {
	colors := []string{"red", "blue", "none"}
	for seed := range uint64(300) {
		random := rand.New(rand.NewPCG(seed, 0))
		c := testCache()
		version := 0
		pods := map[string]*corev1.Pod{}
		pending := map[string][]watch.Event{} // the event in the handler and the queued one
		selectors := map[string]string{}
		deliver := func(name string) {
			event := pending[name][0]
			pending[name] = pending[name][1:]
			switch event.Type {
			case watch.Added:
				c.AddHandler(t.Context(), event.Object)
			case watch.Modified:
				c.ModifyHandler(t.Context(), event.Object)
			case watch.Deleted:
				c.DeleteHandler(t.Context(), event.Object)
			}
		}
		api := c.k8sClient.GetKubernetesClient().CoreV1().Pods("default")
		for range 40 {
			name := []string{"a", "b"}[random.IntN(2)]
			switch random.IntN(6) {
			case 0, 1, 2: // a pod is created, changed or deleted
				version++
				old, exists := pods[name]
				pod := testPod(name, strconv.Itoa(version), colors[random.IntN(3)])
				pod.ResourceVersion = strconv.Itoa(version)
				event := watch.Event{Type: watch.Added, Object: pod}
				var err error
				if !exists {
					_, err = api.Create(t.Context(), pod, metav1.CreateOptions{})
				} else if random.IntN(3) == 0 {
					pod.UID, pod.Labels = old.UID, old.Labels
					event.Type = watch.Deleted
					err = api.Delete(t.Context(), name, metav1.DeleteOptions{})
				} else {
					pod.UID = old.UID
					event.Type = watch.Modified
					_, err = api.Update(t.Context(), pod, metav1.UpdateOptions{})
				}
				require.NoError(t, err)
				pods[name] = pod
				if event.Type == watch.Deleted {
					delete(pods, name)
				}
				if len(pending[name]) == 2 {
					pending[name] = pending[name][:1]
				}
				pending[name] = append(pending[name], event)
			case 3: // a pod event is handled
				if len(pending[name]) > 0 {
					deliver(name)
				}
			default: // a binding is created, replaced or deleted
				rb := []string{"x", "y", "z"}[random.IntN(3)]
				app := append(colors, "")[random.IntN(4)]
				switch random.IntN(5) {
				case 0:
					c.DeleteHandler(t.Context(), testBinding(rb, "", app))
					delete(selectors, rb)
				case 1, 2:
					c.ModifyHandler(t.Context(), testBinding(rb, "", app))
					selectors[rb] = app
				default:
					c.AddHandler(t.Context(), testBinding(rb, "", app))
					selectors[rb] = app
				}
			}
		}
		for name := range pending {
			for len(pending[name]) > 0 {
				deliver(name)
			}
		}
		for _, name := range []string{"a", "b"} {
			want := []string{}
			for rb, app := range selectors {
				if pod, ok := pods[name]; ok && (app == "" || app == pod.Labels["app"]) {
					want = append(want, rb)
				}
			}
			assertMemberships(t, c, name, want...)
		}
		assert.Equal(t, len(pods), c.allPods.Cardinality())
		if t.Failed() {
			t.Fatalf("seed %d", seed)
		}
	}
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

func TestDetachLastKnownBindingDuringIncompleteCheck(t *testing.T) {
	c := testCache()
	known := testBinding("known", "1", "")
	unknown := testBinding("namespace", "2", "")
	unknown.Object["spec"].(map[string]any)["namespaceSelector"] = withoutLabel("excluded")
	c.AddHandler(t.Context(), known)
	c.AddHandler(t.Context(), unknown)
	c.AddHandler(t.Context(), testPod("web", "A", "app"))
	assertBindings(t, c, "web", "known", "namespace")

	api := c.k8sClient.GetKubernetesClient().(*k8sfake.Clientset)
	replacement := testPod("web", "B", "app")
	_, err := api.CoreV1().Pods("default").Create(t.Context(), replacement, metav1.CreateOptions{})
	require.NoError(t, err)
	lists := 0
	api.PrependReactor("list", "namespaces", func(ktesting.Action) (bool, runtime.Object, error) {
		lists++
		if lists == 1 {
			return true, nil, k8serrors.NewServiceUnavailable("temporary test error")
		}
		return true, &corev1.NamespaceList{}, nil
	})
	notifications := make(chan rulebindingmanager.RuleBindingNotify, 1)
	c.AddNotifier(&notifications)
	events := c.addPod(t.Context(), replacement)
	require.Len(t, events, 1)
	assert.Equal(t, rulebindingmanager.Added, events[0].Action, "the confirmed binding is still announced")
	assertBindings(t, c, "web", "known")

	assert.Empty(t, c.deleteRuleBinding(uniqueName(known)), "the remaining selector is still unknown")
	events = c.addPod(t.Context(), replacement)
	require.Len(t, events, 1)
	assert.Equal(t, rulebindingmanager.Removed, events[0].Action, "the completed retry is unbound")
	assert.Empty(t, c.addPod(t.Context(), replacement))
}

func TestQueuedRemovalDuringIncompleteEvaluation(t *testing.T) {
	for _, rebind := range []bool{false, true} {
		t.Run(fmt.Sprintf("rebind=%t", rebind), func(t *testing.T) {
			c := testCache()
			binding := testBinding("selected", "1", "app")
			binding.Object["spec"].(map[string]any)["namespaceSelector"] = withoutLabel("excluded")
			c.AddHandler(t.Context(), binding)
			c.AddHandler(t.Context(), testPod("web", "A", "app"))
			assertBindings(t, c, "web", "selected")

			events := make(chan rulebindingmanager.RuleBindingNotify, 1)
			c.AddNotifier(&events)
			c.ModifyHandler(t.Context(), testPod("web", "A", "other"))
			var removed rulebindingmanager.RuleBindingNotify
			select {
			case removed = <-events:
			case <-time.After(5 * time.Second):
				t.Fatal("missing queued removal")
			}
			require.Equal(t, rulebindingmanager.Removed, removed.Action)
			require.NotNil(t, removed.StillBound)

			// The next pod has the same name. Its first lookup fails before
			// the watcher processes the previous pod's queued removal.
			api := c.k8sClient.GetKubernetesClient().(*k8sfake.Clientset)
			first := true
			api.PrependReactor("list", "namespaces", func(ktesting.Action) (bool, runtime.Object, error) {
				if first {
					first = false
					return true, nil, k8serrors.NewServiceUnavailable("temporary failure")
				}
				return !rebind, &corev1.NamespaceList{}, nil
			})
			pod := testPod("web", "B", "app")
			c.AddHandler(t.Context(), pod)
			assert.True(t, removed.StillBound(), "defer removal until the new evaluation completes")
			retry := c.addPod(t.Context(), pod)
			require.Len(t, retry, 1)
			if rebind {
				assert.Equal(t, rulebindingmanager.Added, retry[0].Action)
			} else {
				assert.Equal(t, rulebindingmanager.Removed, retry[0].Action)
			}
			assert.Equal(t, rebind, removed.StillBound())
			assert.Empty(t, c.addPod(t.Context(), pod))
		})
	}
}

func TestDeleteHandlerNotifiesBoundPodRemoval(t *testing.T) {
	c := testCache()
	c.AddHandler(t.Context(), testBinding("selected", "1", "app"))

	boundPod := testPod("web", "A", "app")
	boundPod.ResourceVersion = "10"
	c.AddHandler(t.Context(), boundPod)
	assertBindings(t, c, "web", "selected")

	unboundPod := testPod("other", "U", "none")
	unboundPod.ResourceVersion = "11"
	c.AddHandler(t.Context(), unboundPod)
	assertBindings(t, c, "other")

	events := make(chan rulebindingmanager.RuleBindingNotify, 4)
	c.AddNotifier(&events)

	// Deleting an unbound pod must not emit a Removed notification.
	c.DeleteHandler(t.Context(), unboundPod)
	// Deleting a bound pod without pendingRemoval must emit Removed.
	c.DeleteHandler(t.Context(), boundPod)

	select {
	case n := <-events:
		assert.Equal(t, rulebindingmanager.Removed, n.Action)
		assert.Equal(t, "web", n.Pod.Name)
		require.NotNil(t, n.StillBound)
		assert.False(t, n.StillBound())
	case <-time.After(5 * time.Second):
		t.Fatal("missing Removed notification for deleted bound pod")
	}

	assertBindings(t, c, "web")
	assert.False(t, c.allPods.Contains("default/web"))

	// Re-deleting an already deleted pod must not emit another notification.
	c.DeleteHandler(t.Context(), boundPod)
	c.RefreshRuleBindingsRules()
	select {
	case n := <-events:
		assert.Empty(t, n.Pod.Name, "unexpected extra notification for already deleted pod")
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for refresh sentinel")
	}
}
