package containerwatcher

import (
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
	t.Run("retry", func(t *testing.T) { testRuleBindingRetry(t, false) })
	t.Run("delete and recreate", func(t *testing.T) { testRuleBindingRetry(t, true) })
}

func testRuleBindingRetry(t *testing.T, deleted bool) {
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
	events := drain()
	t.Logf("after complete unbound evaluation: events=%d", len(events))
	if assert.Len(t, events, 1, "complete unbound evaluation must announce exactly one removal") {
		assert.Equal(t, rulebindingmanager.Removed, events[0].Action)
	}
	cache.ModifyHandler(t.Context(), unbound)
	assert.Empty(t, drain(), "replaying an unbound state must not announce removal again")
	assert.False(t, cw.ruleManagedPods.Contains("default/web"))
	assert.False(t, isMonitoring(), "one EOL must suffice after removal is confirmed")
	if deleted {
		c.Runtime.ContainerID = "recreated"
		cw.containerCollection.AddContainer(c)
		cw.unregisterContainer(c)
		assert.False(t, isMonitoring(), "the same-name replacement has no rule binding")
	}
}
