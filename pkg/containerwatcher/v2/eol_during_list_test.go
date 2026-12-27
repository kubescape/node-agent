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
