package containerwatcher

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/rulebindingmanager"
	rbcache "github.com/kubescape/node-agent/pkg/rulebindingmanager/cache"
	"github.com/kubescape/node-agent/pkg/rulemanager/rulecreator"
	rulemanagertypesv1 "github.com/kubescape/node-agent/pkg/rulemanager/types/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

type waitingRuleCreator struct {
	rulecreator.RuleCreatorMock
	wait func()
}

func (c *waitingRuleCreator) CreateRuleByID(id string) rulemanagertypesv1.Rule {
	if c.wait != nil {
		c.wait()
	}
	return c.RuleCreatorMock.CreateRuleByID(id)
}

// receive fails the test when nothing arrives, where a bare receive would hang.
func receive[T any](t testing.TB, from <-chan T, what string) {
	t.Helper()
	select {
	case <-from:
	case <-time.After(10 * time.Second):
		require.FailNow(t, "timed out waiting for "+what)
	}
}

// The filter file, the binding cache, the notification loop and the CRI
// discovery are real. Only the API server and the container runtime are fake.
func TestNamespaceReinclusionAfterProfiling(t *testing.T) {
	const excluded, included = `{"includeNamespaces":[],"excludeNamespaces":["default"]}`, `{"includeNamespaces":[],"excludeNamespaces":[]}`
	type fixture struct {
		*testing.T
		cw                      *ContainerWatcher
		bind, unbind            func()
		startBind               func()
		startUnbind, endUnbind  func()
		exclude, include        func()
		bindUnnoticed           func()
		bindUnknown             func()
		bindElsewhere           func(wait func())
		notify                  func(rulebindingmanager.RuleBindingNotify)
		startInclude            func() <-chan error
		settle                  func()
		current                 func() *containercollection.Container
		requireGone, requireOut func(string)
	}
	setup := func(t *testing.T) fixture {
		cw, pod := newRebindWatcher(t)
		ctx, stop := context.WithCancel(cw.ctx)
		cw.ctx = ctx
		path := filepath.Join(t.TempDir(), "filter.json")
		require.NoError(t, os.WriteFile(path, []byte(included), 0600))
		cw.cfg = config.Config{EnableRuntimeDetection: true, NodeName: "node", NamespaceFilterFile: path}
		require.NoError(t, cw.cfg.InitializeNamespaceFilter())
		cw.callbacks = []containercollection.FuncNotify{cw.containerCallbackAsync}

		_, err := cw.k8sClient.GetKubernetesClient().CoreV1().Namespaces().Create(t.Context(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default"}}, metav1.CreateOptions{})
		require.NoError(t, err)
		notifications := make(chan rulebindingmanager.RuleBindingNotify, 8)
		cw.ruleBindingPodNotify = &notifications
		creator := &waitingRuleCreator{}
		cache := rbcache.NewCache(cw.cfg, cw.k8sClient, creator)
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
		f := fixture{T: t, cw: cw, current: current, settle: settle}
		f.startBind = func() { cache.AddHandler(t.Context(), binding) }
		f.bind = func() {
			t.Helper()
			f.startBind()
			require.Eventually(t, func() bool { return cw.ruleManagedPods.Contains("default/web") }, 5*time.Second, time.Millisecond)
			settle()
		}
		// Block the loop and fill its channel, so that the cache has to drop
		// the Added. The second listener sees the event after the drop.
		f.bindUnnoticed = func() {
			t.Helper()
			second := make(chan rulebindingmanager.RuleBindingNotify, 1)
			cache.AddNotifier(&second)
			filler := rulebindingmanager.NewRuleBindingNotifierImpl(rulebindingmanager.Removed, corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "filler", Name: "filler"}})
			entered, release := make(chan struct{}), make(chan struct{})
			defer close(release)
			blocking := filler
			blocking.StillBound = func() bool { close(entered); <-release; return false }
			notifications <- blocking
			receive(t, entered, "the notification loop")
			for len(notifications) < cap(notifications) {
				notifications <- filler
			}
			cache.AddHandler(t.Context(), binding)
			receive(t, second, "the event of the binding")
		}
		// A binding whose namespace selector cannot be evaluated for this pod.
		f.bindUnknown = func() {
			t.Helper()
			lookups := 0
			cw.k8sClient.GetKubernetesClient().(*fake.Clientset).PrependReactor("list", "namespaces", func(ktesting.Action) (bool, runtime.Object, error) {
				lookups++
				return true, nil, apierrors.NewServiceUnavailable("temporary test error")
			})
			selective := binding.DeepCopy()
			require.NoError(t, unstructured.SetNestedStringMap(selective.Object, map[string]string{"team": "test"}, "spec", "namespaceSelector", "matchLabels"))
			cache.AddHandler(t.Context(), selective)
			changed := pod.DeepCopy()
			changed.ResourceVersion, changed.Labels = "2", map[string]string{"changed": "yes"}
			cache.ModifyHandler(t.Context(), changed)
			require.Equal(t, 2, lookups, "the binding and then the pod must have been evaluated")
		}
		// The cache keeps the old match until it has evaluated the update. The
		// fake API server cannot block here: it handles one request at a time.
		f.bindElsewhere = func(wait func()) {
			t.Helper()
			creator.wait = wait
			elsewhere := binding.DeepCopy()
			require.NoError(t, unstructured.SetNestedStringMap(elsewhere.Object, map[string]string{"team": "other"}, "spec", "namespaceSelector", "matchLabels"))
			cache.AddHandler(t.Context(), elsewhere)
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
		f.notify = func(n rulebindingmanager.RuleBindingNotify) { notifications <- n }
		// startInclude re-includes the namespace in the background, for a
		// step that has to wait while other work goes on.
		f.startInclude = func() <-chan error {
			t.Helper()
			require.NoError(t, os.WriteFile(path, []byte(included), 0600))
			result := make(chan error, 1)
			go func() {
				previous := cw.cfg.NamespaceFilterSnapshot()
				if _, err := cw.cfg.ReloadNamespaceFilter(); err != nil {
					result <- err
					return
				}
				cw.removeExcludedNamespaceContainers()
				result <- cw.reconcileNamespaceFilter(t.Context(), previous, cw.runningContainersForNamespace)
			}()
			return result
		}
		f.requireOut = func(message string) {
			t.Helper()
			// Not fatal: the later steps show what this state leads to.
			assert.Nil(t, current(), message)
		}
		f.requireGone = func(message string) {
			t.Helper()
			// A restore that the unbind overtook still has to clean up.
			gone := func() bool { return current() == nil && shared.GetSharedContainerData("current") == nil }
			clean := assert.Eventually(t, gone, 2*time.Second, time.Millisecond, message)
			t.Logf("at the end: monitored=%t shared_data=%t", current() != nil, shared.GetSharedContainerData("current") != nil)
			if !clean {
				t.FailNow()
			}
		}
		// The cache can still send, so the channel stays open.
		t.Cleanup(func() { stop(); <-done })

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
	repaired := func(f fixture) {
		f.Helper()
		assert.Eventually(f, func() bool { return f.current() != nil }, 15*time.Second, 10*time.Millisecond)
		f.Logf("bound, notification dropped: monitored=%t", f.current() != nil)
		restored(f)
	}
	remembered := func(f fixture, id string) bool {
		f.cw.admissionMu.Lock()
		defer f.cw.admissionMu.Unlock()
		return f.cw.removedAfterEOL.Contains(id)
	}
	// These cases wait for the interval at which the watcher asks the cache.
	t.Run("finished_then_binding_lost_after_inclusion", func(t *testing.T) {
		t.Parallel()
		f := setup(t)
		f.bind()
		f.unbind()
		f.cw.unregisterContainer(f.current())
		other := makeTestContainer("other", "default", "other", "app", 2)
		f.cw.containerCollection.AddContainer(other)
		f.cw.unregisterContainer(other)
		// These containers of the bound pod have exited. The runtime still
		// lists only the first.
		for i, id := range []string{"exited", "removed"} {
			gone := makeTestContainer(id, "default", "web", "init", uint64(3+i))
			f.cw.containerCollection.AddContainer(gone)
			f.cw.unregisterContainer(gone)
			require.True(t, remembered(f, id))
		}
		f.exclude()
		f.include()
		f.requireOut("re-inclusion must not restart a finished container that no rule needs")
		f.bindUnnoticed()
		repaired(f)
		require.False(t, f.cw.ruleManagedPods.Contains("default/other"), "no binding selects this pod")
		require.Eventually(t, func() bool { return !remembered(f, "exited") && !remembered(f, "removed") }, 5*time.Second, time.Millisecond, "a container that no longer runs must not be looked up for ever")
		require.True(t, remembered(f, "other"))
		f.unbind()
		f.requireGone("unbinding must release the finished container")
	})
	t.Run("finished_then_binding_lost_with_active_sibling", func(t *testing.T) {
		t.Parallel()
		f := setup(t)
		f.bind()
		f.unbind()
		f.cw.unregisterContainer(f.current())
		f.exclude()
		f.include()
		f.requireOut("re-inclusion must not restart a finished container that no rule needs")
		sibling := makeTestContainer("sibling", "default", "web", "sidecar", 2)
		f.cw.containerCollection.AddContainer(sibling)
		f.bindUnnoticed()
		// The cache refuses this removal, and the pod becomes rule-managed
		// without any Added.
		f.cw.unregisterContainer(sibling)
		require.True(t, f.cw.ruleManagedPods.Contains("default/web"))
		repaired(f)
		f.unbind()
		f.requireGone("unbinding must release the finished container")
		require.Nil(t, f.cw.containerCollection.GetContainer("sibling"))
	})
	t.Run("finished_then_binding_lost_and_sibling_lookup_fails", func(t *testing.T) {
		t.Parallel()
		f := setup(t)
		f.bind()
		f.unbind()
		f.cw.unregisterContainer(f.current())
		// The runtime cannot look up this container of the pod at first.
		pods := f.cw.k8sClient.GetKubernetesClient().CoreV1().Pods("default")
		pod, err := pods.Get(t.Context(), "web", metav1.GetOptions{})
		require.NoError(t, err)
		pod.Status.ContainerStatuses = append(pod.Status.ContainerStatuses, corev1.ContainerStatus{
			Name: "sidecar", ContainerID: "containerd://flaky", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
		})
		_, err = pods.Update(t.Context(), pod, metav1.UpdateOptions{})
		require.NoError(t, err)
		f.bindUnnoticed()
		repaired(f)
		sibling := func() bool { return f.cw.containerCollection.GetContainer("flaky") != nil }
		assert.Eventually(t, sibling, 8*time.Second, 10*time.Millisecond, "the retry must still know the pod")
		t.Logf("first lookup failed: sibling monitored=%t", sibling())
	})
	// The API server does not list the finished container, although it runs.
	for name, lag := range map[string]func(*corev1.Pod) error{
		"status_empty": func(pod *corev1.Pod) error { pod.Status.ContainerStatuses = nil; return nil },
		"status_waiting": func(pod *corev1.Pod) error {
			pod.Status.ContainerStatuses[0].State = corev1.ContainerState{}
			return nil
		},
		"pod_not_found": func(pod *corev1.Pod) error {
			return apierrors.NewNotFound(corev1.Resource("pods"), pod.Name)
		},
	} {
		t.Run("finished_then_binding_lost_with_"+name, func(t *testing.T) {
			t.Parallel()
			f := setup(t)
			f.bind()
			f.unbind()
			f.cw.unregisterContainer(f.current())
			client := f.cw.k8sClient.GetKubernetesClient().(*fake.Clientset)
			pod, err := client.CoreV1().Pods("default").Get(t.Context(), "web", metav1.GetOptions{})
			require.NoError(t, err)
			err = lag(pod)
			looked := make(chan struct{})
			lookups := 0
			client.PrependReactor("get", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
				if lookups++; lookups == 1 {
					close(looked)
					return true, pod, err
				}
				return false, nil, nil
			})
			f.bindUnnoticed()
			receive(t, looked, "the lookup of the pod")
			// From now on the API server lists the container.
			repaired(f)
			f.unbind()
			f.requireGone("unbinding must release the finished container")
		})
	}
	t.Run("finished_then_sibling_restored_with_status_lag", func(t *testing.T) {
		t.Parallel()
		f := setup(t)
		f.bind()
		f.unbind()
		f.cw.unregisterContainer(f.current())
		pods := f.cw.k8sClient.GetKubernetesClient().CoreV1().Pods("default")
		pod, err := pods.Get(t.Context(), "web", metav1.GetOptions{})
		require.NoError(t, err)
		complete := pod.DeepCopy()
		pod.Status.ContainerStatuses[0].Name, pod.Status.ContainerStatuses[0].ContainerID = "sidecar", "containerd://sibling"
		_, err = pods.Update(t.Context(), pod, metav1.UpdateOptions{})
		require.NoError(t, err)
		// This Added arrives and restores the sibling, by the uid of the pod.
		f.bind()
		require.Eventually(t, func() bool { return f.cw.containerCollection.GetContainer("sibling") != nil }, 5*time.Second, time.Millisecond)
		require.Nil(t, f.current(), "the API server does not list it yet")
		_, err = pods.Update(t.Context(), complete, metav1.UpdateOptions{})
		require.NoError(t, err)
		repaired(f)
		f.unbind()
		f.requireGone("unbinding must release the finished container")
	})
	t.Run("finished_then_binding_lost_and_pod_replaced", func(t *testing.T) {
		t.Parallel()
		f := setup(t)
		f.bind()
		f.unbind()
		f.cw.unregisterContainer(f.current())
		f.bindUnnoticed()
		// The cache has not seen this replacement yet.
		pods := f.cw.k8sClient.GetKubernetesClient().CoreV1().Pods("default")
		pod, err := pods.Get(t.Context(), "web", metav1.GetOptions{})
		require.NoError(t, err)
		pod.UID, pod.Status.ContainerStatuses[0].ContainerID = "successor", "containerd://successor"
		looked := make(chan struct{})
		once := sync.OnceFunc(func() { close(looked) })
		f.cw.k8sClient.GetKubernetesClient().(*fake.Clientset).PrependReactor("get", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			once()
			return false, nil, nil
		})
		_, err = pods.Update(t.Context(), pod, metav1.UpdateOptions{})
		require.NoError(t, err)
		receive(t, looked, "the lookup of the pod")
		assert.Never(t, func() bool { return f.cw.containerCollection.GetContainer("successor") != nil }, 100*time.Millisecond, time.Millisecond, "the binding of the old pod must not admit its successor")
		t.Logf("pod replaced: successor monitored=%t", f.cw.containerCollection.GetContainer("successor") != nil)
	})
	t.Run("finished_then_unbound_while_restoring", func(t *testing.T) {
		t.Parallel()
		f := setup(t)
		f.bind()
		f.unbind()
		f.cw.unregisterContainer(f.current())
		f.bindUnnoticed()
		release, evaluated := make(chan struct{}), make(chan struct{})
		resume := sync.OnceFunc(func() { close(release) })
		defer resume()
		go func() { defer close(evaluated); f.bindElsewhere(func() { <-release }) }()
		repaired(f)
		resume()
		receive(t, evaluated, "the cache")
		f.endUnbind()
		f.requireGone("the update of the binding must release the restored container")
	})
	t.Run("finished_then_binding_unknown", func(t *testing.T) {
		t.Parallel()
		f := setup(t)
		f.bind()
		f.unbind()
		f.cw.unregisterContainer(f.current())
		require.Nil(t, f.current())
		// The cache cannot tell whether this binding selects the pod.
		f.bindUnknown()
		assert.Never(t, func() bool { return f.current() != nil }, 6*time.Second, 10*time.Millisecond)
		t.Logf("binding unknown: monitored=%t", f.current() != nil)
	})
	t.Run("finished_while_cache_is_busy", func(t *testing.T) {
		t.Parallel()
		f := setup(t)
		f.bind()
		f.unbind()
		f.cw.unregisterContainer(f.current())
		release, evaluated := make(chan struct{}), make(chan struct{})
		resume := sync.OnceFunc(func() { close(release) })
		defer resume()
		looking := make(chan struct{})
		f.cw.k8sClient.GetKubernetesClient().(*fake.Clientset).PrependReactor("list", "namespaces", func(ktesting.Action) (bool, runtime.Object, error) {
			close(looking)
			<-release
			return true, nil, apierrors.NewServiceUnavailable("temporary test error")
		})
		go func() { defer close(evaluated); f.startBind() }()
		receive(t, looking, "the namespace lookup")
		// The interval passes while the cache waits for the API server.
		time.Sleep(6 * time.Second)
		handled := make(chan struct{})
		n := rulebindingmanager.NewRuleBindingNotifierImpl(rulebindingmanager.Removed, corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "filler", Name: "filler"}})
		n.StillBound = func() bool { close(handled); return false }
		*f.cw.ruleBindingPodNotify <- n
		free := assert.Eventually(t, func() bool { return isClosed(handled) }, 2*time.Second, time.Millisecond, "the notification loop must not wait for the cache")
		t.Logf("cache busy: notifications handled=%t", free)
		resume()
		receive(t, evaluated, "the cache")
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
	// The cache holds its mutex while it evaluates a binding, and that can
	// include a namespace LIST. A re-inclusion asks the cache whether a
	// finished container is still bound. The notification loop must keep
	// taking notifications for other pods meanwhile, or the cache starts to
	// drop them after its 100 ms timeout. The fake API server serializes
	// requests, so the rule creator holds the evaluation inside the same
	// critical section instead of a blocked LIST.
	t.Run("loop_responsive_while_reinclusion_waits_for_the_cache", func(t *testing.T) {
		f := setup(t)
		f.bind()
		f.unbind()
		f.cw.unregisterContainer(f.current())
		f.exclude()

		evaluating, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		releaseCache := func() { once.Do(func() { close(release) }) }
		defer releaseCache()
		var entered sync.Once
		go f.bindElsewhere(func() {
			entered.Do(func() { close(evaluating) })
			<-release
		})
		receive(t, evaluating, "the cache to evaluate the binding")

		asking := make(chan struct{})
		var asked sync.Once
		f.cw.bindingMu.Lock()
		guard := f.cw.removeIfUnbound
		f.cw.removeIfUnbound = func(id string, remove func()) bool {
			asked.Do(func() { close(asking) })
			return guard(id, remove)
		}
		f.cw.bindingMu.Unlock()
		included := f.startInclude()
		receive(t, asking, "the re-inclusion to ask the cache")

		// An Added for another pod on this node, with a container the
		// watcher does not monitor, then a fence behind it.
		other := corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "other", UID: "other"},
			Spec:       corev1.PodSpec{NodeName: "node"},
			Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{
				Name: "app", ContainerID: "containerd://other-run", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
			}}},
		}
		f.notify(rulebindingmanager.NewRuleBindingNotifierImpl(rulebindingmanager.Added, other))
		f.notify(rulebindingmanager.NewRuleBindingNotifierImpl(rulebindingmanager.Added, corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "fence", Name: "fence"}}))
		responsive := assert.Eventually(t, func() bool { return f.cw.ruleManagedPods.Contains("fence/fence") }, 2*time.Second, time.Millisecond,
			"the notification loop must not wait while the cache evaluates a binding")
		f.cw.ruleManagedPods.Remove("fence/fence")

		releaseCache()
		select {
		case err := <-included:
			require.NoError(t, err)
		case <-time.After(10 * time.Second):
			require.FailNow(t, "the re-inclusion did not finish")
		}
		require.True(t, responsive)
		f.requireOut("re-inclusion must not restart a finished container that no rule needs")
	})
	t.Run("unbound_after_the_cache_kept_it", func(t *testing.T) {
		f := setup(t)
		f.bind()
		// Model a missed Added without putting the subscriber into repair mode.
		// This test needs an ordinary unbind while unregisterContainer holds
		// admissionMu. A repair must keep membership until admission is free.
		f.cw.ruleManagedPods.Remove("default/web")
		f.cw.bindingMu.Lock()
		guard := f.cw.removeIfUnbound
		f.cw.removeIfUnbound = func(id string, remove func()) bool {
			removed := guard(id, remove)
			assert.False(t, removed, "the cache has a binding")
			// The pod becomes rule-managed and is unbound before the caller
			// can react to that answer.
			f.cw.ruleManagedPods.Add(id)
			f.startUnbind()
			assert.Eventually(t, func() bool { return !f.cw.ruleManagedPods.Contains(id) }, 5*time.Second, time.Millisecond)
			return removed
		}
		f.cw.bindingMu.Unlock()
		f.cw.unregisterContainer(f.current())
		f.settle()
		f.requireGone("the unbind must release the finished container")
	})
	t.Run("terminating_while_restoring", func(t *testing.T) {
		f := setup(t)
		f.bind()
		f.unbind()
		f.cw.unregisterContainer(f.current())
		f.cw.k8sClient.GetKubernetesClient().(*fake.Clientset).PrependReactor("get", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "web", UID: "pod", DeletionTimestamp: &metav1.Time{Time: time.Now()}},
				Spec:       corev1.PodSpec{NodeName: "node"},
				Status:     corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{Name: "app", ContainerID: "containerd://current", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}}},
			}, nil
		})
		f.cw.ruleManagedPods.Add("default/web")
		restoreNow(t, f.cw, boundPod{namespace: "default", name: "web"})
		require.Nil(t, f.current())
		t.Logf("not restored: end of profiling remembered=%t", remembered(f, "current"))
		require.True(t, remembered(f, "current"), "the container still runs")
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
