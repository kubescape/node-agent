package containerwatcher

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mapset "github.com/deckarep/golang-set/v2"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/objectcache"
	"github.com/kubescape/node-agent/pkg/rulebindingmanager"
	rbcache "github.com/kubescape/node-agent/pkg/rulebindingmanager/cache"
	"github.com/kubescape/node-agent/pkg/rulemanager/rulecreator"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	k8stypes "k8s.io/apimachinery/pkg/types"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

// A blocked Kubernetes namespace list must not stop end-of-life processing
// for a pod that is still marked as rule-managed.
func TestMarkedEndOfLifeCompletesWhileNamespaceListIsBlocked(t *testing.T) {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: "default", Name: "web", UID: k8stypes.UID("web"), ResourceVersion: "1",
		Labels: map[string]string{"app": "fixture"},
	}}
	api := k8sfake.NewClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: "default", Labels: map[string]string{"team": "test"},
	}}, pod)

	var block atomic.Bool
	started := make(chan struct{})
	release := make(chan struct{})
	var startOnce sync.Once
	api.PrependReactor("list", "namespaces", func(ktesting.Action) (bool, runtime.Object, error) {
		if !block.Load() {
			return false, nil, nil
		}
		startOnce.Do(func() { close(started) })
		<-release
		return false, nil, nil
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
	drain := func() {
		cache.RefreshRuleBindingsRules()
		for {
			n := <-notifications
			if n.Pod.Name == "" {
				return
			}
			cw.addRunningContainers(&n)
		}
	}

	binding := func(name string) *unstructured.Unstructured {
		return &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "kubescape.io/v1",
			"kind":       "RuntimeRuleAlertBinding",
			"metadata":   map[string]any{"name": name},
			"spec": map[string]any{
				"podSelector":       map[string]any{"matchLabels": map[string]any{"app": "fixture"}},
				"namespaceSelector": map[string]any{"matchLabels": map[string]any{"team": "test"}},
				"rules":             []any{map[string]any{"ruleID": "fixture"}},
			},
		}}
	}
	cache.AddHandler(t.Context(), binding("fixture"))
	cache.AddHandler(t.Context(), pod)
	drain()
	require.True(t, cw.ruleManagedPods.Contains("default/web"))
	require.NotNil(t, cw.removeIfUnbound)

	c := makeTestContainer("web-container", "default", "web", "app", 1)
	cw.containerCollection.AddContainer(c)

	block.Store(true)
	listed := make(chan struct{})
	go func() {
		defer close(listed)
		cache.AddHandler(t.Context(), binding("other"))
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("namespace list did not start")
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		cw.unregisterContainer(c)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		close(release)
		<-listed
		<-done
		t.Fatal("end-of-life processing waited for a blocked Kubernetes list")
	}
	close(release)
	<-listed
}

// An end-of-life callback running while a same-name replacement pod's
// namespace list is blocked must not unregister the replacement before its
// evaluation commits.
func TestEndOfLifeDoesNotUnregisterMatchingReplacementWhileNamespaceListIsBlocked(t *testing.T) {
	predecessor := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: "default", Name: "web", UID: k8stypes.UID("web-1"), ResourceVersion: "1",
		Labels: map[string]string{"app": "fixture"},
	}}
	replacement := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: "default", Name: "web", UID: k8stypes.UID("web-2"), ResourceVersion: "2",
		Labels: map[string]string{"app": "fixture"},
	}}
	api := k8sfake.NewClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: "default", Labels: map[string]string{"team": "test"},
	}}, predecessor)

	var block atomic.Bool
	started := make(chan struct{})
	release := make(chan struct{})
	var startOnce sync.Once
	api.PrependReactor("list", "namespaces", func(ktesting.Action) (bool, runtime.Object, error) {
		if !block.Load() {
			return false, nil, nil
		}
		startOnce.Do(func() { close(started) })
		<-release
		return false, nil, nil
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
	drain := func() {
		cache.RefreshRuleBindingsRules()
		for {
			n := <-notifications
			if n.Pod.Name == "" {
				return
			}
			cw.addRunningContainers(&n)
		}
	}

	binding := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubescape.io/v1",
		"kind":       "RuntimeRuleAlertBinding",
		"metadata":   map[string]any{"name": "fixture"},
		"spec": map[string]any{
			"podSelector":       map[string]any{"matchLabels": map[string]any{"app": "fixture"}},
			"namespaceSelector": map[string]any{"matchLabels": map[string]any{"team": "test"}},
			"rules":             []any{map[string]any{"ruleID": "fixture"}},
		},
	}}
	cache.AddHandler(t.Context(), binding)
	cache.AddHandler(t.Context(), predecessor)
	drain()
	require.True(t, cw.ruleManagedPods.Contains("default/web"))

	c := makeTestContainer("web-replacement", "default", "web", "app", 1)
	cw.containerCollection.AddContainer(c)

	block.Store(true)
	replaced := make(chan struct{})
	go func() {
		defer close(replaced)
		cache.AddHandler(t.Context(), replacement)
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("namespace list did not start")
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		cw.unregisterContainer(c)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		close(release)
		<-replaced
		<-done
		t.Fatal("end-of-life processing waited for a blocked Kubernetes list")
	}

	require.NotNil(t, cw.containerCollection.GetContainer(c.Runtime.ContainerID),
		"replacement container must stay registered while its binding is being evaluated")
	require.True(t, cw.ruleManagedPods.Contains("default/web"),
		"replacement pod must stay rule-managed while its binding is being evaluated")

	close(release)
	<-replaced
	drain()

	require.NotNil(t, cw.containerCollection.GetContainer(c.Runtime.ContainerID),
		"replacement container must remain registered after matching evaluation commits")
	require.True(t, cw.ruleManagedPods.Contains("default/web"))
	require.NotEmpty(t, cache.ListRulesForPod("default", "web"))
}

// An end-of-life callback running while a rule binding modification is
// re-listing namespaces must not unregister a pod that remains bound.
func TestEndOfLifeDoesNotUnregisterBoundPodDuringRuleBindingModificationList(t *testing.T) {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: "default", Name: "web", UID: k8stypes.UID("web-1"), ResourceVersion: "1",
		Labels: map[string]string{"app": "fixture"},
	}}
	api := k8sfake.NewClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: "default", Labels: map[string]string{"team": "test"},
	}}, pod)

	var block atomic.Bool
	started := make(chan struct{})
	release := make(chan struct{})
	var startOnce sync.Once
	api.PrependReactor("list", "namespaces", func(ktesting.Action) (bool, runtime.Object, error) {
		if !block.Load() {
			return false, nil, nil
		}
		startOnce.Do(func() { close(started) })
		<-release
		return false, nil, nil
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
	drain := func() {
		cache.RefreshRuleBindingsRules()
		for {
			n := <-notifications
			if n.Pod.Name == "" {
				return
			}
			cw.addRunningContainers(&n)
		}
	}

	binding := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubescape.io/v1",
		"kind":       "RuntimeRuleAlertBinding",
		"metadata":   map[string]any{"name": "fixture"},
		"spec": map[string]any{
			"podSelector":       map[string]any{"matchLabels": map[string]any{"app": "fixture"}},
			"namespaceSelector": map[string]any{"matchLabels": map[string]any{"team": "test"}},
			"rules":             []any{map[string]any{"ruleID": "fixture"}},
		},
	}}
	cache.AddHandler(t.Context(), binding)
	cache.AddHandler(t.Context(), pod)
	drain()
	require.True(t, cw.ruleManagedPods.Contains("default/web"))

	c := makeTestContainer("web-container", "default", "web", "app", 1)
	cw.containerCollection.AddContainer(c)

	block.Store(true)
	modified := make(chan struct{})
	go func() {
		defer close(modified)
		cache.ModifyHandler(t.Context(), binding)
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("namespace list did not start")
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		cw.unregisterContainer(c)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		close(release)
		<-modified
		<-done
		t.Fatal("end-of-life processing waited for a blocked Kubernetes list")
	}

	require.NotNil(t, cw.containerCollection.GetContainer(c.Runtime.ContainerID),
		"bound container must stay registered while its rule binding is being modified")
	require.True(t, cw.ruleManagedPods.Contains("default/web"))

	close(release)
	<-modified
	drain()

	require.NotNil(t, cw.containerCollection.GetContainer(c.Runtime.ContainerID))
	require.True(t, cw.ruleManagedPods.Contains("default/web"))
}
