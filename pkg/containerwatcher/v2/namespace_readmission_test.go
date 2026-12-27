package containerwatcher

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/rulebindingmanager"
	rbcache "github.com/kubescape/node-agent/pkg/rulebindingmanager/cache"
	"github.com/kubescape/node-agent/pkg/rulemanager/rulecreator"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// The filter file, the binding cache, the notification loop and the CRI
// discovery are real. Only the API server and the container runtime are fake.
func TestNamespaceReinclusionAfterProfiling(t *testing.T) {
	const excluded, included = `{"includeNamespaces":[],"excludeNamespaces":["default"]}`, `{"includeNamespaces":[],"excludeNamespaces":[]}`
	type fixture struct {
		*testing.T
		cw                      *ContainerWatcher
		bind, unbind            func()
		exclude, include        func()
		current                 func() *containercollection.Container
		requireGone, requireOut func(string)
	}
	setup := func(t *testing.T) fixture {
		cw, pod := newRebindWatcher(t)
		path := filepath.Join(t.TempDir(), "filter.json")
		require.NoError(t, os.WriteFile(path, []byte(included), 0600))
		cw.cfg = config.Config{EnableRuntimeDetection: true, NodeName: "node", NamespaceFilterFile: path}
		require.NoError(t, cw.cfg.InitializeNamespaceFilter())
		cw.callbacks = []containercollection.FuncNotify{cw.containerCallbackAsync}

		_, err := cw.k8sClient.GetKubernetesClient().CoreV1().Namespaces().Create(t.Context(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default"}}, metav1.CreateOptions{})
		require.NoError(t, err)
		notifications := make(chan rulebindingmanager.RuleBindingNotify, 8)
		cw.ruleBindingPodNotify = &notifications
		cache := rbcache.NewCache(cw.cfg, cw.k8sClient, &rulecreator.RuleCreatorMock{})
		cache.AddNotifier(&notifications)
		done := make(chan struct{})
		go func() { defer close(done); cw.startRunningContainers() }()
		cache.AddHandler(t.Context(), &pod)

		// The loop handles notifications in order: once it has handled this
		// one, every earlier binding change has taken full effect.
		settle := func() {
			t.Helper()
			fence := rulebindingmanager.NewRuleBindingNotifierImpl(rulebindingmanager.Added, corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "fence", Name: "fence"}})
			notifications <- fence
			require.Eventually(t, func() bool { return cw.ruleManagedPods.Contains("fence/fence") }, 5*time.Second, time.Millisecond)
			cw.ruleManagedPods.Remove("fence/fence")
		}
		binding := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "kubescape.io/v1", "kind": "RuntimeRuleAlertBinding",
			"metadata": map[string]any{"name": "fixture"},
			"spec":     map[string]any{"rules": []any{map[string]any{"ruleID": "fixture"}}},
		}}
		shared := cw.objectCache.K8sObjectCache()
		current := func() *containercollection.Container { return cw.containerCollection.GetContainer("current") }
		apply := func(filter string) {
			t.Helper()
			require.NoError(t, os.WriteFile(path, []byte(filter), 0600))
			previous := cw.cfg.NamespaceFilterSnapshot()
			changed, err := cw.cfg.ReloadNamespaceFilter()
			require.NoError(t, err)
			require.True(t, changed)
			cw.removeExcludedNamespaceContainers()
			require.NoError(t, cw.reconcileNamespaceFilter(t.Context(), previous, cw.runningContainersForNamespace))
		}
		f := fixture{T: t, cw: cw, current: current}
		f.bind = func() {
			t.Helper()
			cache.AddHandler(t.Context(), binding)
			require.Eventually(t, func() bool { return cw.ruleManagedPods.Contains("default/web") }, 5*time.Second, time.Millisecond)
			settle()
		}
		f.unbind = func() {
			t.Helper()
			cache.DeleteHandler(t.Context(), binding)
			require.Eventually(t, func() bool { return !cw.ruleManagedPods.Contains("default/web") }, 5*time.Second, time.Millisecond)
			settle()
		}
		f.exclude = func() {
			t.Helper()
			apply(excluded)
			require.Nil(t, current(), "exclusion must stop monitoring")
		}
		f.include = func() { t.Helper(); apply(included) }
		f.requireOut = func(message string) {
			t.Helper()
			// Not fatal: the later steps show what this state leads to.
			assert.Nil(t, current(), message)
		}
		f.requireGone = func(message string) {
			t.Helper()
			t.Logf("at the end: monitored=%t shared_data=%t", current() != nil, shared.GetSharedContainerData("current") != nil)
			require.Nil(t, current(), message)
			require.Eventually(t, func() bool { return shared.GetSharedContainerData("current") == nil }, 5*time.Second, time.Millisecond, message)
		}
		t.Cleanup(func() { close(notifications); <-done })

		cw.containerCollection.AddContainer(makeTestContainer("current", "default", "web", "app", 1))
		return f
	}
	restored := func(f fixture) *containercollection.Container {
		f.Helper()
		require.Eventually(f, func() bool {
			return f.current() != nil && f.cw.objectCache.K8sObjectCache().GetSharedContainerData("current") != nil
		}, 5*time.Second, time.Millisecond, "the bound container must be monitored")
		return f.current()
	}

	t.Run("finished_bound", func(t *testing.T) {
		f := setup(t)
		f.bind()
		f.cw.unregisterContainer(f.current())
		require.NotNil(t, f.current(), "a binding keeps a finished container")
		// The second round starts from a container that was itself restored.
		for range 2 {
			f.exclude()
			f.include()
			restored(f)
		}
		f.unbind()
		f.requireGone("one EOL must suffice across exclusion and unbinding")
	})
	t.Run("finished_then_bound_after_inclusion", func(t *testing.T) {
		f := setup(t)
		f.bind()
		f.unbind()
		f.cw.unregisterContainer(f.current())
		require.Nil(t, f.current())
		f.exclude()
		f.include()
		f.requireOut("re-inclusion must not restart a finished container that no rule needs")
		f.bind()
		restored(f)
		f.unbind()
		f.requireGone("unbinding must release the finished container")
	})
	t.Run("finished_then_bound_while_excluded", func(t *testing.T) {
		f := setup(t)
		f.bind()
		f.unbind()
		f.cw.unregisterContainer(f.current())
		require.Nil(t, f.current())
		f.exclude()
		f.bind()
		f.include()
		restored(f)
		f.unbind()
		f.requireGone("unbinding must release the finished container")
	})
	stillProfiling := func(f fixture) {
		f.Helper()
		f.exclude()
		f.include()
		c := restored(f)
		f.bind()
		f.unbind()
		f.Logf("after unbinding: monitored=%t", f.current() == c)
		require.Same(f, c, f.current(), "unbinding must not end active profiling")
		require.NotNil(f, f.cw.objectCache.K8sObjectCache().GetSharedContainerData("current"))
		f.cw.unregisterContainer(c)
		f.requireGone("its own EOL must end monitoring")
	}
	// The watcher acts on an EOL only once it has seen a binding, so both
	// cases start with one.
	t.Run("still_profiling_bound", func(t *testing.T) {
		f := setup(t)
		f.bind()
		stillProfiling(f)
	})
	t.Run("still_profiling_unbound", func(t *testing.T) {
		f := setup(t)
		f.bind()
		f.unbind()
		stillProfiling(f)
	})
}
