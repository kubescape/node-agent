package containerwatcher

import (
	"testing"

	"github.com/kubescape/k8s-interface/k8sinterface"
	rbcache "github.com/kubescape/node-agent/pkg/rulebindingmanager/cache"
	"github.com/kubescape/node-agent/pkg/rulemanager/rulecreator"

	mapset "github.com/deckarep/golang-set/v2"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/objectcache"
	"github.com/kubescape/node-agent/pkg/rulebindingmanager"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	k8stypes "k8s.io/apimachinery/pkg/types"
	k8sfake "k8s.io/client-go/kubernetes/fake"
)

// A bound pod is deleted and its Removed notification never reaches the watcher.
// An unbound pod with the same name then reaches profiling end-of-life.
func TestStaleRuleManagedMarkClearedWhenRemovalNotificationIsLost(t *testing.T) {
	api := k8sfake.NewClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: "default", Labels: map[string]string{"team": "test"},
	}})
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
	drain := func(deliver bool) {
		cache.RefreshRuleBindingsRules()
		for {
			n := <-notifications
			if n.Pod.Name == "" {
				return
			}
			if deliver {
				cw.addRunningContainers(&n)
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

	oldPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: "default", Name: "web", UID: k8stypes.UID("old"), ResourceVersion: "1",
		Labels: map[string]string{"app": "fixture"},
	}}
	cache.AddHandler(t.Context(), oldPod)
	drain(true)
	require.True(t, cw.ruleManagedPods.Contains("default/web"))

	// Delete the bound pod, but drop the Removed notification.
	cache.DeleteHandler(t.Context(), oldPod)
	drain(false)
	require.True(t, cw.ruleManagedPods.Contains("default/web"), "dropped notification leaves the stale mark")

	successor := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: "default", Name: "web", UID: k8stypes.UID("new"), ResourceVersion: "2",
		Labels: map[string]string{"app": "other"},
	}}
	cache.AddHandler(t.Context(), successor)
	drain(true)

	c := makeTestContainer("successor", "default", "web", "app", 1)
	cw.containerCollection.AddContainer(c)
	cw.unregisterContainer(c)
	assert.False(t, cw.ruleManagedPods.Contains("default/web"))
	assert.Nil(t, cw.containerCollection.GetContainer("successor"), "unbound successor must not stay monitored because of a lost removal")
}
