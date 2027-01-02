package containerwatcher

import (
	"sync/atomic"
	"testing"
	"time"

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

// Profiling ends while the pod is still bound, then a delivered unbind runs
// before the end-of-life path records the container.
func TestDeliveredUnbindDuringMarkedEndOfLifeStillUnregisters(t *testing.T) {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: "default", Name: "web", UID: k8stypes.UID("web"), ResourceVersion: "1",
		Labels: map[string]string{"app": "fixture"},
	}}
	api := k8sfake.NewClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: "default", Labels: map[string]string{"team": "test"},
	}}, pod)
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

	cache.AddHandler(t.Context(), pod)
	drain()
	require.True(t, cw.ruleManagedPods.Contains("default/web"))
	require.NotNil(t, cw.removeIfUnbound)

	c := makeTestContainer("web-container", "default", "web", "app", 1)
	cw.containerCollection.AddContainer(c)

	original := cw.removeIfUnbound
	unbindDone := make(chan struct{})
	var guardCalled atomic.Bool
	cw.removeIfUnbound = func(podID string, remove func()) bool {
		guardCalled.Store(true)
		removed := original(podID, remove)
		if removed {
			return true
		}
		// The pod is still bound, so the guard declined. Delete the binding
		// and deliver the unbind before the end-of-life path continues.
		cache.DeleteHandler(t.Context(), ruleBinding)
		received := make(chan struct{})
		go func() {
			defer close(unbindDone)
			cache.RefreshRuleBindingsRules()
			signaled := false
			for {
				n := <-notifications
				if n.Pod.Name == "" {
					return
				}
				if !signaled {
					close(received)
					signaled = true
				}
				cw.addRunningContainers(&n)
			}
		}()
		select {
		case <-received:
		case <-time.After(2 * time.Second):
			t.Error("unbind notification was not received")
		}
		return false
	}

	cw.unregisterContainer(c)
	// On main the marked end-of-life path records the container while it
	// still holds bindingMu and does not call the cache guard. Deliver the
	// unbind after that path returns.
	if !guardCalled.Load() {
		cache.DeleteHandler(t.Context(), ruleBinding)
		go func() {
			defer close(unbindDone)
			drain()
		}()
	}
	select {
	case <-unbindDone:
	case <-time.After(5 * time.Second):
		t.Fatal("unbind did not finish")
	}
	assert.Nil(t, cw.containerCollection.GetContainer("web-container"), "container must be unregistered after the delivered unbind")
}
