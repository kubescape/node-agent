package containerwatcher

import (
	"context"
	"testing"
	"time"

	mapset "github.com/deckarep/golang-set/v2"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/types"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/objectcache"
	"github.com/kubescape/node-agent/pkg/rulebindingmanager"
	rbcache "github.com/kubescape/node-agent/pkg/rulebindingmanager/cache"
	"github.com/kubescape/node-agent/pkg/rulemanager/rulecreator"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	k8stypes "k8s.io/apimachinery/pkg/types"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

func TestRuleBindingRetryKeepsContainerMonitored(t *testing.T) {
	t.Run("retry", func(t *testing.T) { testRuleBindingRetry(t, false, false, false) })
	t.Run("delete and recreate", func(t *testing.T) { testRuleBindingRetry(t, true, false, false) })
}

func TestQueuedRemovalAfterRebind(t *testing.T) {
	testRuleBindingRetry(t, false, true, false)
}

func TestRebindAfterLastRemovalCheck(t *testing.T) {
	testRuleBindingRetry(t, false, true, true)
}

func testRuleBindingRetry(t *testing.T, deleted, rebind, duringRemoval bool) {
	api := k8sfake.NewClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: "default", Labels: map[string]string{"team": "test"},
	}})
	failNext := false
	api.PrependReactor("list", "namespaces", func(ktesting.Action) (bool, runtime.Object, error) {
		if !failNext {
			return false, nil, nil
		}
		failNext = false
		return true, nil, k8serrors.NewServiceUnavailable("temporary test error")
	})
	cfg := config.Config{EnableRuntimeDetection: true}
	cache := rbcache.NewCache(cfg, &k8sinterface.KubernetesApi{KubernetesClient: api}, &rulecreator.RuleCreatorMock{})
	cw := ContainerWatcher{
		cfg: cfg, ruleManagedPods: mapset.NewSet[string](),
		containerCollection: &containercollection.ContainerCollection{},
		objectCache:         &objectcache.ObjectCacheMock{},
	}
	require.NoError(t, cw.containerCollection.Initialize(containercollection.WithPubSub(cw.containerCallback)))
	t.Cleanup(cw.containerCollection.Close)
	notifications := make(chan rulebindingmanager.RuleBindingNotify, 8)
	cache.AddNotifier(&notifications)

	// A refresh enqueues an empty notification after any accumulated pod events.
	// This lets the test consume earlier notifications without sleeps/polling.
	drain := func() (events []rulebindingmanager.RuleBindingNotify) {
		t.Helper()
		cache.RefreshRuleBindingsRules()
		timeout := time.NewTimer(5 * time.Second)
		defer timeout.Stop()
		for {
			select {
			case n := <-notifications:
				if n.Pod.Name == "" {
					return events
				}
				cw.addRunningContainers(&n)
				events = append(events, n)
			case <-timeout.C:
				t.Fatal("timed out waiting for notifications")
			}
		}
	}

	ruleBinding := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubescape.io/v1",
		"kind":       "RuntimeRuleAlertBinding",
		"metadata":   map[string]any{"name": "fixture"},
		"spec": map[string]any{
			"podSelector":       map[string]any{"matchLabels": map[string]any{"app": "fixture"}},
			"namespaceSelector": map[string]any{"matchLabels": map[string]any{"team": "test"}},
			"rules":             []any{map[string]any{"ruleID": "fixture"}},
		},
	}}
	cache.AddHandler(t.Context(), ruleBinding)
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: "default", Name: "web", UID: k8stypes.UID("old"), ResourceVersion: "1",
		Labels: map[string]string{"app": "fixture"},
	}}
	cache.AddHandler(t.Context(), pod)
	assert.Len(t, drain(), 1, "initial pod must establish a binding")

	replacement := pod.DeepCopy()
	replacement.UID = k8stypes.UID("new")
	replacement.ResourceVersion = "2"
	failNext = true
	cache.AddHandler(t.Context(), replacement)
	assert.Empty(t, drain(), "partial evaluation must not announce removal")
	assert.Empty(t, cache.ListRulesForPod("default", "web"), "the previous UID's rules must not be retained")

	isMonitoring := func() bool {
		return len(cw.containerCollection.GetContainersBySelector(&containercollection.ContainerSelector{})) == 1
	}
	c := &containercollection.Container{
		Runtime: containercollection.RuntimeMetadata{BasicRuntimeMetadata: types.BasicRuntimeMetadata{ContainerID: "current"}},
		K8s:     containercollection.K8sMetadata{BasicK8sMetadata: types.BasicK8sMetadata{Namespace: "default", PodName: "web"}},
	}
	cw.containerCollection.AddContainer(c)
	cw.unregisterContainer(c)
	t.Logf("after incomplete lookup and EOL: monitoring=%t", isMonitoring())
	assert.True(t, isMonitoring(), "the running container must survive EOL while binding status is unknown")

	cache.ModifyHandler(t.Context(), replacement)
	drain()
	assert.Len(t, cache.ListRulesForPod("default", "web"), 1, "retry restores the current UID's binding")
	assert.True(t, isMonitoring(), "successful retry must leave monitoring active")

	// Retry to an unbound result, including an intermediate unknown evaluation.
	unbound := replacement.DeepCopy()
	unbound.UID = k8stypes.UID("another")
	unbound.ResourceVersion = "3"
	failNext = true
	cache.AddHandler(t.Context(), unbound)
	assert.Empty(t, drain(), "the second partial evaluation must not announce removal")
	ns, err := api.CoreV1().Namespaces().Get(t.Context(), "default", metav1.GetOptions{})
	if !assert.NoError(t, err) {
		return
	}
	ns.Labels = map[string]string{"team": "other"}
	_, err = api.CoreV1().Namespaces().Update(t.Context(), ns, metav1.UpdateOptions{})
	if !assert.NoError(t, err) {
		return
	}
	if deleted {
		cache.DeleteHandler(t.Context(), unbound)
		unbound = unbound.DeepCopy()
		unbound.UID = "recreated"
		unbound.ResourceVersion = "4"
		cache.AddHandler(t.Context(), unbound)
	} else {
		cache.ModifyHandler(t.Context(), unbound)
	}
	if rebind {
		// Delay the rebind until the last pre-removal check has read false.
		var removed rulebindingmanager.RuleBindingNotify
		if duringRemoval {
			select {
			case removed = <-notifications:
				require.Equal(t, rulebindingmanager.Removed, removed.Action)
			case <-time.After(5 * time.Second):
				t.Fatal("missing removal notification")
			}
		}
		ns.Labels["team"] = "test"
		_, err = api.CoreV1().Namespaces().Update(t.Context(), ns, metav1.UpdateOptions{})
		require.NoError(t, err)
		unbound.ResourceVersion = "4"
		var events []rulebindingmanager.RuleBindingNotify
		if duringRemoval {
			check := removed.StillBound
			checks := 0
			removed.StillBound = func() bool {
				bound := check()
				checks++
				if checks == 2 {
					require.False(t, bound)
					cache.ModifyHandler(t.Context(), unbound)
					require.True(t, check(), "the rebind must commit before removal")
				}
				return bound
			}
			cw.addRunningContainers(&removed)
			require.Equal(t, 2, checks)
			events = append(events, removed)
		} else {
			cache.ModifyHandler(t.Context(), unbound)
		}
		events = append(events, drain()...)
		require.Len(t, events, 2)
		require.Equal(t, rulebindingmanager.Removed, events[0].Action)
		require.Equal(t, rulebindingmanager.Added, events[1].Action)
		require.Len(t, cache.ListRulesForPod("default", "web"), 1)
		require.Same(t, c, cw.containerCollection.GetContainer("current"), "a stale removal must not unregister a rebound container")

		// A later, current unbind still consumes the original EOL.
		unbound.Labels = nil
		unbound.ResourceVersion = "5"
		cache.ModifyHandler(t.Context(), unbound)
	}
	events := drain()
	t.Logf("after complete unbound evaluation: events=%d", len(events))
	if assert.Len(t, events, 1, "complete unbound evaluation must announce exactly one removal") {
		assert.Equal(t, rulebindingmanager.Removed, events[0].Action)
	}
	cache.ModifyHandler(t.Context(), unbound)
	assert.Empty(t, drain(), "replaying an unbound state must not announce removal again")
	assert.False(t, cw.ruleManagedPods.Contains("default/web"))
	assert.False(t, isMonitoring(), "one EOL must suffice after removal is confirmed")
	if !deleted && !rebind {
		// The cache can commit an Added for another pod before the watcher
		// receives it. EOL must consult that pod's binding, not the last event.
		ns.Labels = map[string]string{"team": "test"}
		_, err := api.CoreV1().Namespaces().Update(t.Context(), ns, metav1.UpdateOptions{})
		require.NoError(t, err)
		next := pod.DeepCopy()
		next.Name, next.UID = "other", "other"
		running := makeTestContainer("next", "default", "other", "app", 1)
		cw.containerCollection.AddContainer(running)
		cache.AddHandler(t.Context(), next)
		require.Len(t, cache.ListRulesForPod("default", "other"), 1)
		cw.unregisterContainer(running)
		require.Same(t, running, cw.containerCollection.GetContainer("next"), "EOL raced a queued Added")
		require.Len(t, drain(), 1)
	}
	if deleted {
		c.Runtime.ContainerID = "recreated"
		cw.containerCollection.AddContainer(c)
		cw.unregisterContainer(c)
		assert.False(t, isMonitoring(), "the same-name replacement has no rule binding")
	}
}

// The collection still returns the old instance during its removal callback.
// A late EOL must neither reinsert it nor act on a replacement with the same ID.
func TestDeferredEOLDuringRemoval(t *testing.T) {
	cw := ContainerWatcher{
		cfg:                     config.Config{EnableRuntimeDetection: true},
		ruleManagedPods:         mapset.NewSet("default/web"),
		ruleBindingsInitialized: true,
		containerCollection:     &containercollection.ContainerCollection{},
		objectCache:             &objectcache.ObjectCacheMock{},
	}
	old := makeTestContainer("running", "default", "web", "app", 1)
	removed, resume := make(chan struct{}), make(chan struct{})
	require.NoError(t, cw.containerCollection.Initialize(containercollection.WithPubSub(func(event containercollection.PubSubEvent) {
		cw.containerCallback(event)
		if event.Type == containercollection.EventTypeRemoveContainer && event.Container == old {
			close(removed)
			<-resume
		}
	})))
	t.Cleanup(cw.containerCollection.Close)
	cw.containerCollection.AddContainer(old)
	done := make(chan struct{})
	go func() {
		cw.containerCollection.RemoveContainer("running")
		close(done)
	}()
	<-removed
	assert.Same(t, old, cw.containerCollection.GetContainer("running"))
	cw.unregisterContainer(old)
	close(resume)
	<-done
	require.Empty(t, cw.deferredEOL)

	current := makeTestContainer("running", "default", "web", "app", 2)
	cw.containerCollection.AddContainer(current)
	cw.addRunningContainers(&rulebindingmanager.RuleBindingNotify{Action: rulebindingmanager.Removed, Pod: corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "web"}}})
	cw.unregisterContainer(old)
	require.Same(t, current, cw.containerCollection.GetContainer("running"))
}

func TestDeferredEOLRebindDuringDrain(t *testing.T) {
	cw := ContainerWatcher{
		cfg:                     config.Config{EnableRuntimeDetection: true},
		ruleManagedPods:         mapset.NewSet("default/web"),
		ruleBindingsInitialized: true,
		containerCollection:     &containercollection.ContainerCollection{},
		objectCache:             &objectcache.ObjectCacheMock{},
	}
	bound := false
	// The first removal commits a rebind before the watcher can consume
	// Added. The test is independent of the order of the two containers.
	require.NoError(t, cw.containerCollection.Initialize(containercollection.WithPubSub(func(event containercollection.PubSubEvent) {
		cw.containerCallback(event)
		if event.Type == containercollection.EventTypeRemoveContainer {
			bound = true
		}
	})))
	t.Cleanup(cw.containerCollection.Close)
	for _, id := range []string{"first", "second"} {
		c := makeTestContainer(id, "default", "web", id, 1)
		cw.containerCollection.AddContainer(c)
		cw.unregisterContainer(c)
	}
	require.Len(t, cw.deferredEOL["default/web"], 2)
	removed := rulebindingmanager.RuleBindingNotify{
		Action:     rulebindingmanager.Removed,
		Pod:        corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "web"}},
		StillBound: func() bool { return bound },
	}
	cw.addRunningContainers(&removed)
	require.Len(t, cw.containerCollection.GetContainersBySelector(&containercollection.ContainerSelector{}), 1)
	require.Len(t, cw.deferredEOL["default/web"], 1)
	cw.addRunningContainers(&rulebindingmanager.RuleBindingNotify{Action: rulebindingmanager.Added, Pod: removed.Pod})
	bound = false
	cw.addRunningContainers(&removed)
	require.Empty(t, cw.containerCollection.GetContainersBySelector(&containercollection.ContainerSelector{}))
	require.Empty(t, cw.deferredEOL)
}

func TestBoundPodDeletionReconcilesWatcherMembership(t *testing.T) {
	newHarness := func(t *testing.T) (*k8sfake.Clientset, *rbcache.RBCache, *ContainerWatcher, func() []rulebindingmanager.RuleBindingNotify, *bool) {
		t.Helper()
		api := k8sfake.NewClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
			Name: "default", Labels: map[string]string{"team": "test"},
		}})
		failNext := false
		api.PrependReactor("list", "namespaces", func(ktesting.Action) (bool, runtime.Object, error) {
			if !failNext {
				return false, nil, nil
			}
			failNext = false
			return true, nil, k8serrors.NewServiceUnavailable("temporary test error")
		})
		cfg := config.Config{EnableRuntimeDetection: true}
		cache := rbcache.NewCache(cfg, &k8sinterface.KubernetesApi{KubernetesClient: api}, &rulecreator.RuleCreatorMock{})
		cw := &ContainerWatcher{
			cfg:                 cfg,
			ruleManagedPods:     mapset.NewSet[string](),
			containerCollection: &containercollection.ContainerCollection{},
			objectCache:         &objectcache.ObjectCacheMock{},
		}
		require.NoError(t, cw.containerCollection.Initialize(containercollection.WithPubSub(cw.containerCallback)))
		t.Cleanup(cw.containerCollection.Close)

		notifications := make(chan rulebindingmanager.RuleBindingNotify, 16)
		cache.AddNotifier(&notifications)
		drain := func() (events []rulebindingmanager.RuleBindingNotify) {
			t.Helper()
			cache.RefreshRuleBindingsRules()
			timeout := time.NewTimer(5 * time.Second)
			defer timeout.Stop()
			for {
				select {
				case n := <-notifications:
					if n.Pod.Name == "" {
						return events
					}
					cw.addRunningContainers(&n)
					events = append(events, n)
				case <-timeout.C:
					t.Fatal("timed out waiting for notifications")
				}
			}
		}

		ruleBinding := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "kubescape.io/v1",
			"kind":       "RuntimeRuleAlertBinding",
			"metadata":   map[string]any{"name": "fixture"},
			"spec": map[string]any{
				"podSelector":       map[string]any{"matchLabels": map[string]any{"app": "fixture"}},
				"namespaceSelector": map[string]any{"matchLabels": map[string]any{"team": "test"}},
				"rules":             []any{map[string]any{"ruleID": "fixture"}},
			},
		}}
		cache.AddHandler(t.Context(), ruleBinding)
		return api, cache, cw, drain, &failNext
	}

	t.Run("unbound same-name successor unregisters on profiling EOL", func(t *testing.T) {
		_, cache, cw, drain, _ := newHarness(t)

		oldPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Namespace: "default", Name: "web", UID: k8stypes.UID("old"), ResourceVersion: "1",
			Labels: map[string]string{"app": "fixture"},
		}}
		cache.AddHandler(t.Context(), oldPod)
		require.Len(t, drain(), 1)
		require.True(t, cw.ruleManagedPods.Contains("default/web"))

		// Delete the bound pod without pendingRemoval.
		cache.DeleteHandler(t.Context(), oldPod)
		events := drain()
		require.Len(t, events, 1)
		require.Equal(t, rulebindingmanager.Removed, events[0].Action)
		assert.False(t, cw.ruleManagedPods.Contains("default/web"))

		// An unbound same-name replacement reaches profiling EOL and must be unregistered.
		successor := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Namespace: "default", Name: "web", UID: k8stypes.UID("new"), ResourceVersion: "2",
			Labels: map[string]string{"app": "other"},
		}}
		cache.AddHandler(t.Context(), successor)
		assert.Empty(t, drain())

		c := makeTestContainer("successor", "default", "web", "app", 1)
		cw.containerCollection.AddContainer(c)
		cw.unregisterContainer(c)
		assert.Nil(t, cw.containerCollection.GetContainer("successor"), "unbound successor must not inherit stale rule-managed mark")
	})

	t.Run("concurrent bound same-name replacement keeps monitoring", func(t *testing.T) {
		_, cache, cw, drain, _ := newHarness(t)

		oldPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Namespace: "default", Name: "web", UID: k8stypes.UID("old"), ResourceVersion: "1",
			Labels: map[string]string{"app": "fixture"},
		}}
		cache.AddHandler(t.Context(), oldPod)
		require.Len(t, drain(), 1)
		require.True(t, cw.ruleManagedPods.Contains("default/web"))

		// Delete old pod and immediately add a bound replacement before the watcher drains notifications.
		cache.DeleteHandler(t.Context(), oldPod)
		boundSuccessor := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Namespace: "default", Name: "web", UID: k8stypes.UID("new"), ResourceVersion: "2",
			Labels: map[string]string{"app": "fixture"},
		}}
		cache.AddHandler(t.Context(), boundSuccessor)

		c := makeTestContainer("bound-successor", "default", "web", "app", 1)
		cw.containerCollection.AddContainer(c)
		cw.unregisterContainer(c)
		drain()

		assert.True(t, cw.ruleManagedPods.Contains("default/web"))
		assert.Same(t, c, cw.containerCollection.GetContainer("bound-successor"), "stale Removed must not drop bound replacement")
	})

	t.Run("concurrent replacement with incomplete selector evaluation defers removal until retry", func(t *testing.T) {
		api, cache, cw, drain, failNext := newHarness(t)

		oldPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Namespace: "default", Name: "web", UID: k8stypes.UID("old"), ResourceVersion: "1",
			Labels: map[string]string{"app": "fixture"},
		}}
		cache.AddHandler(t.Context(), oldPod)
		require.Len(t, drain(), 1)

		// Delete old pod, then add replacement while namespace selector evaluation fails.
		cache.DeleteHandler(t.Context(), oldPod)
		*failNext = true
		successor := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Namespace: "default", Name: "web", UID: k8stypes.UID("new"), ResourceVersion: "2",
			Labels: map[string]string{"app": "fixture"},
		}}
		cache.AddHandler(t.Context(), successor)

		c := makeTestContainer("pending-successor", "default", "web", "app", 1)
		cw.containerCollection.AddContainer(c)
		cw.unregisterContainer(c)
		drain()

		// Removal must be deferred while selector evaluation is incomplete.
		assert.True(t, cw.ruleManagedPods.Contains("default/web"))
		assert.Same(t, c, cw.containerCollection.GetContainer("pending-successor"))

		// When namespace labels no longer match and retry completes, the watcher must clear membership and unregister.
		ns, err := api.CoreV1().Namespaces().Get(t.Context(), "default", metav1.GetOptions{})
		require.NoError(t, err)
		ns.Labels = map[string]string{"team": "other"}
		_, err = api.CoreV1().Namespaces().Update(t.Context(), ns, metav1.UpdateOptions{})
		require.NoError(t, err)

		successor.ResourceVersion = "3"
		cache.ModifyHandler(t.Context(), successor)
		events := drain()
		require.Len(t, events, 1)
		require.Equal(t, rulebindingmanager.Removed, events[0].Action)
		assert.False(t, cw.ruleManagedPods.Contains("default/web"))
		assert.Nil(t, cw.containerCollection.GetContainer("pending-successor"))
	})
}

// Hold the cache after the snapshot, before the watcher applies its removal.
func TestRepairRemovalWhileEvaluating(t *testing.T) {
	cw, _ := newRebindWatcher(t)
	cw.ruleManagedPods.Add("default/web")
	entered, release := make(chan struct{}), make(chan struct{})
	creator := &waitingRuleCreator{wait: func() { close(entered); <-release }}
	cache := rbcache.NewCache(cw.cfg, cw.k8sClient, creator)
	// Force a real repair by missing a refresh. The second subscriber
	// receives its refresh only after the first subscriber times out.
	slow := make(chan rulebindingmanager.RuleBindingNotify)
	fence := make(chan rulebindingmanager.RuleBindingNotify, 1)
	cache.AddNotifier(&slow)
	cache.AddNotifier(&fence)
	cache.RefreshRuleBindingsRules()
	receive(t, fence, "refresh timeout")
	var repair rulebindingmanager.RuleBindingNotify
	select {
	case repair = <-slow:
	case <-time.After(3 * time.Second):
		t.Fatal("missing repair")
	}
	require.NotNil(t, repair.Reconcile)
	snapshot, ok := repair.Reconcile(cw.ruleManagedPods.ToSlice())
	require.True(t, ok)
	require.Len(t, snapshot, 1)
	require.Equal(t, rulebindingmanager.Removed, snapshot[0].Action)
	repair.Reconcile = func([]string) ([]rulebindingmanager.RuleBindingNotify, bool) { return snapshot, true }
	binding := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubescape.io/v1", "kind": "RuntimeRuleAlertBinding",
		"metadata": map[string]any{"name": "fixture"},
		"spec":     map[string]any{"rules": []any{map[string]any{"ruleID": "fixture"}}},
	}}
	finished := make(chan struct{})
	go func() { defer close(finished); cache.AddHandler(t.Context(), binding) }()
	ctx, cancel := context.WithCancel(t.Context())
	cw.collectionCtx = ctx
	done := make(chan struct{})
	go func() { defer close(done); cw.startRunningContainers() }()
	defer func() {
		cancel()
		close(release)
		receive(t, finished, "evaluation")
		receive(t, done, "watcher")
	}()
	receive(t, entered, "evaluation")
	events := *cw.ruleBindingPodNotify
	select {
	case events <- repair:
	case <-time.After(time.Second):
		t.Fatal("watcher did not receive repair")
	}
	select {
	case events <- rulebindingmanager.RuleBindingNotify{Pod: corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "other", Name: "pod"}}}:
	case <-time.After(time.Second):
		t.Fatal("repair blocked the notification loop on cache evaluation")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("watcher cancellation blocked on cache evaluation")
	}
	require.True(t, cw.ruleManagedPods.Contains("default/web"))
	require.True(t, cw.ruleManagedPods.Contains("other/pod"))
}

func TestRepairRemovalFinalGuard(t *testing.T) {
	cw, pod := newRebindWatcher(t)
	const id = "default/web"
	cw.ruleManagedPods.Add(id)
	for _, name := range []string{"first", "second"} {
		c := makeTestContainer(name, "default", "web", name, 1)
		cw.containerCollection.AddContainer(c)
		cw.unregisterContainer(c)
	}
	require.Len(t, cw.deferredEOL[id], 2)
	event := rulebindingmanager.NewRuleBindingNotifierImpl(rulebindingmanager.Removed, pod)
	event.RemoveIfUnbound = func(string, func()) bool { t.Fatal("repair used blocking guard"); return false }
	busy, rebound := true, false
	event.TryRemoveIfUnbound = func(remove func()) (bool, bool) {
		if remove == nil {
			return true, true
		}
		if busy {
			return false, false
		}
		if rebound {
			return false, true
		}
		remove()
		return true, true
	}
	repair := rulebindingmanager.RuleBindingNotify{Reconcile: func(known []string) ([]rulebindingmanager.RuleBindingNotify, bool) {
		require.Contains(t, known, id)
		return []rulebindingmanager.RuleBindingNotify{event}, true
	}}
	require.False(t, cw.reconcileBindings(&repair, nil), "final guard contention must retry")
	require.Len(t, cw.deferredEOL[id], 2)
	busy, rebound = false, true
	require.True(t, cw.reconcileBindings(&repair, nil), "a committed rebind needs no retry")
	require.Len(t, cw.deferredEOL[id], 2)
	rebound = false
	require.True(t, cw.reconcileBindings(&repair, nil))
	require.False(t, cw.ruleManagedPods.Contains(id))
	require.Empty(t, cw.deferredEOL)
	require.Empty(t, cw.containerCollection.GetContainersBySelector(&containercollection.ContainerSelector{}))
}

func TestRepairRemovalAdmissionContention(t *testing.T) {
	cw, pod := newRebindWatcher(t)
	const id = "default/web"
	cw.ruleManagedPods.Add(id)
	c := makeTestContainer("current", "default", "web", "app", 1)
	cw.containerCollection.AddContainer(c)
	cw.unregisterContainer(c)

	event := rulebindingmanager.NewRuleBindingNotifierImpl(rulebindingmanager.Removed, pod)
	event.TryRemoveIfUnbound = func(remove func()) (bool, bool) {
		if remove != nil {
			remove()
		}
		return true, true
	}
	repair := rulebindingmanager.RuleBindingNotify{Reconcile: func(known []string) ([]rulebindingmanager.RuleBindingNotify, bool) {
		return []rulebindingmanager.RuleBindingNotify{event}, true
	}}

	// An ordinary removal can hold admissionMu while waiting on the cache.
	cw.admissionMu.Lock()
	done := make(chan bool, 1)
	go func() { done <- cw.reconcileBindings(&repair, nil) }()
	select {
	case ready := <-done:
		cw.admissionMu.Unlock()
		require.False(t, ready, "a busy admission lock must leave the repair pending")
	case <-time.After(time.Second):
		cw.admissionMu.Unlock()
		<-done
		t.Fatal("repair waited for the admission lock")
	}
	require.True(t, cw.ruleManagedPods.Contains(id))
	require.Contains(t, cw.deferredEOL[id], c)
	require.Same(t, c, cw.containerCollection.GetContainer("current"))

	require.True(t, cw.reconcileBindings(&repair, nil))
	require.False(t, cw.ruleManagedPods.Contains(id))
	require.Empty(t, cw.deferredEOL)
	require.Nil(t, cw.containerCollection.GetContainer("current"))
}
