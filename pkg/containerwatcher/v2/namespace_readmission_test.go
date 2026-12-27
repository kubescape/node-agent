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
		startUnbind, endUnbind  func()
		exclude, include        func()
		bindUnnoticed           func()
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
		// Block the loop and fill its channel, so that the cache has to drop
		// the Added. The second listener sees the event after the drop.
		f.bindUnnoticed = func() {
			t.Helper()
			second := make(chan rulebindingmanager.RuleBindingNotify, 1)
			cache.AddNotifier(&second)
			filler := rulebindingmanager.NewRuleBindingNotifierImpl(rulebindingmanager.Added, corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "filler", Name: "filler"}})
			cw.bindingMu.Lock()
			notifications <- filler
			blocked := assert.Eventually(t, func() bool { return len(notifications) == 0 }, 5*time.Second, time.Millisecond)
			for blocked && len(notifications) < cap(notifications) {
				notifications <- filler
			}
			cache.AddHandler(t.Context(), binding)
			select {
			case <-second:
			case <-time.After(5 * time.Second):
				blocked = false
			}
			cw.bindingMu.Unlock()
			require.True(t, blocked, "the cache must have dropped the notification")
		}
		f.startUnbind = func() { cache.DeleteHandler(t.Context(), binding) }
		f.endUnbind = func() {
			t.Helper()
			require.Eventually(t, func() bool { return !cw.ruleManagedPods.Contains("default/web") }, 5*time.Second, time.Millisecond)
			settle()
		}
		f.unbind = func() { t.Helper(); f.startUnbind(); f.endUnbind() }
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
	t.Run("finished_then_binding_lost_after_inclusion", func(t *testing.T) {
		f := setup(t)
		f.bind()
		f.unbind()
		f.cw.unregisterContainer(f.current())
		other := makeTestContainer("other", "default", "other", "app", 2)
		f.cw.containerCollection.AddContainer(other)
		f.cw.unregisterContainer(other)
		f.exclude()
		f.include()
		f.requireOut("re-inclusion must not restart a finished container that no rule needs")
		f.bindUnnoticed()
		assert.Eventually(t, func() bool { return f.current() != nil }, 15*time.Second, 10*time.Millisecond)
		t.Logf("bound, notification dropped: monitored=%t", f.current() != nil)
		restored(f)
		require.False(t, f.cw.ruleManagedPods.Contains("default/other"), "no binding selects this pod")
		f.unbind()
		f.requireGone("unbinding must release the finished container")
	})
	// The exclusion can win against each of the callers of unregisterContainer.
	// These cases replay that order step by step.
	reincluded := func(f fixture) {
		f.Helper()
		f.include()
		f.requireOut("the end of profiling must survive the exclusion")
		f.bind()
		restored(f)
		f.unbind()
		f.requireGone("unbinding must release the finished container")
	}
	t.Run("excluded_before_eol_is_handled", func(t *testing.T) {
		f := setup(t)
		f.bind()
		f.unbind()
		c := f.current()
		f.exclude()
		f.cw.unregisterContainer(c)
		reincluded(f)
	})
	t.Run("excluded_while_restoring", func(t *testing.T) {
		f := setup(t)
		f.bind()
		f.unbind()
		f.cw.unregisterContainer(f.current())
		c := makeTestContainer("current", "default", "web", "app", 1)
		require.True(t, f.cw.admitRunningContainer(c), "the restored container had finished")
		f.exclude()
		f.cw.unregisterContainer(c)
		reincluded(f)
	})
	t.Run("excluded_while_unbinding", func(t *testing.T) {
		f := setup(t)
		f.bind()
		c := f.current()
		f.cw.unregisterContainer(c)
		deferred := func() int {
			f.cw.bindingMu.Lock()
			defer f.cw.bindingMu.Unlock()
			return len(f.cw.deferredEOL)
		}
		require.Equal(t, 1, deferred())
		// Holding admissionMu stops the unbind after it took the deferred EOL,
		// so the exclusion no longer finds one.
		f.cw.admissionMu.Lock()
		f.startUnbind()
		taken := assert.Eventually(t, func() bool { return deferred() == 0 }, 5*time.Second, time.Millisecond)
		f.cw.removeContainer(c)
		f.cw.admissionMu.Unlock()
		require.True(t, taken)
		f.endUnbind()
		f.exclude()
		reincluded(f)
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
