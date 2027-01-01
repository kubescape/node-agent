package cache

import (
	"context"
	stdmaps "maps"
	"sync"
	"sync/atomic"
	"time"

	mapset "github.com/deckarep/golang-set/v2"
	"github.com/goradd/maps"
	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/k8sclient"
	"github.com/kubescape/node-agent/pkg/rulebindingmanager"
	rbtypes "github.com/kubescape/node-agent/pkg/rulebindingmanager/types"
	typesv1 "github.com/kubescape/node-agent/pkg/rulebindingmanager/types/v1"
	"github.com/kubescape/node-agent/pkg/rulemanager/prefilter"
	"github.com/kubescape/node-agent/pkg/rulemanager/rulecreator"
	rulemanagertypesv1 "github.com/kubescape/node-agent/pkg/rulemanager/types/v1"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/kubescape/node-agent/pkg/watcher"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/resourceversion"
)

var _ rulebindingmanager.RuleBindingCache = (*RBCache)(nil)
var _ watcher.Adaptor = (*RBCache)(nil)

type pendingNotification struct {
	notifiers []*chan rulebindingmanager.RuleBindingNotify
	events    []rulebindingmanager.RuleBindingNotify
}

// podState is the newest state of a pod that the cache has seen, in an event or in the
// listing of a rule binding.
type podState struct {
	uid             types.UID
	resourceVersion string
	namespace       string
	labels          map[string]string
	eventPending    bool // only a listing has shown this state so far, its event is still to come
	incomplete      bool // at least one selector could not be evaluated
	pendingRemoval  bool // listeners last saw a binding, but the current empty result is incomplete
	evaluating      int  // in-flight binding evaluations that may release mutex for Kubernetes I/O
}

type RBCache struct {
	config         config.Config
	nodeName       string
	k8sClient      k8sclient.K8sClientInterface
	allPods        mapset.Set[string]                                    // pods whose recorded state was checked against all bindings (also pods without rules)
	podToRBNames   maps.SafeMap[string, mapset.Set[string]]              // podID -> []rule binding names
	podToState     maps.SafeMap[string, podState]                        // podID -> state that the memberships of the pod are derived from
	rbNameToRB     maps.SafeMap[string, typesv1.RuntimeAlertRuleBinding] // rule binding name -> rule binding
	rbNameToRules  maps.SafeMap[string, []rulemanagertypesv1.Rule]       // rule binding name -> []created rules
	rbNameToPods   maps.SafeMap[string, mapset.Set[string]]              // rule binding name -> podIDs
	ruleCreator    rulecreator.RuleCreator
	watchResources []watcher.WatchResource
	notifiers      []*chan rulebindingmanager.RuleBindingNotify
	mutex          sync.RWMutex
	// Serializes binding handlers. Unlike mutex, it may be held during
	// Kubernetes list and get calls, so mutex itself is released around them.
	handlerMu sync.Mutex
	// True while a binding handler holds mutex. Tests call internal
	// methods without that lock, so I/O must not unlock an unlocked mutex.
	stateHeld         atomic.Bool
	rulesForPod       *expirable.LRU[string, []rulemanagertypesv1.Rule]
	rulesGeneration   atomic.Uint64
	notificationQueue chan pendingNotification
	notificationLost  bool // protected by mutex
}

func NewCache(config config.Config, k8sClient k8sclient.K8sClientInterface, ruleCreator rulecreator.RuleCreator) *RBCache {
	c := &RBCache{
		config:            config,
		nodeName:          config.NodeName,
		k8sClient:         k8sClient,
		ruleCreator:       ruleCreator,
		allPods:           mapset.NewSet[string](),
		rbNameToRB:        maps.SafeMap[string, typesv1.RuntimeAlertRuleBinding]{},
		podToRBNames:      maps.SafeMap[string, mapset.Set[string]]{},
		rbNameToPods:      maps.SafeMap[string, mapset.Set[string]]{},
		watchResources:    resourcesToWatch(config.NodeName, config.IgnoreRuleBindings),
		rulesForPod:       expirable.NewLRU[string, []rulemanagertypesv1.Rule](1000, nil, 5*time.Second),
		notificationQueue: make(chan pendingNotification, 10000),
	}
	go c.processNotifications()
	return c
}

func (c *RBCache) prepareNotification(event rulebindingmanager.RuleBindingNotify) rulebindingmanager.RuleBindingNotify {
	// The watcher also needs this guard for an ordinary EOL
	// while another pod's Added is still in the queue.
	event.RemoveIfUnbound = c.removeIfUnbound
	// Not under c.mutex, which can be held during an API call.
	event.HasBinding = c.podToRBNames.Has
	if event.Action == rulebindingmanager.Removed {
		id := uniqueName(&event.Pod)
		event.StillBound = func() bool {
			c.mutex.Lock()
			defer c.mutex.Unlock()
			return c.retainPodLocked(id)
		}
	}
	return event
}

// Rebuild from committed state, including pod UIDs no longer in the
// watcher's finished-container history. Never wait for a selector LIST.
func (c *RBCache) reconcile(known []string) ([]rulebindingmanager.RuleBindingNotify, bool) {
	if !c.mutex.TryRLock() {
		return nil, false
	}
	// Copy only identity and immutable label references under the lock.
	// Build the larger notifications after releasing producers.
	ids := c.podToRBNames.Keys()
	states := make([]podState, len(ids))
	for i, id := range ids {
		states[i] = c.podToState.Get(id)
	}
	var removed []string
	for _, id := range known {
		if !c.podToRBNames.Has(id) {
			removed = append(removed, id)
		}
	}
	c.mutex.RUnlock()

	events := make([]rulebindingmanager.RuleBindingNotify, 0, len(ids)+len(removed))
	for i, id := range ids {
		ns, name := uniqueNameToName(id)
		pod := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: states[i].uid, Labels: stdmaps.Clone(states[i].labels)}}
		events = append(events, c.prepareNotification(rulebindingmanager.NewRuleBindingNotifierImpl(rulebindingmanager.Added, pod)))
	}
	for _, id := range removed {
		ns, name := uniqueNameToName(id)
		pod := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}}
		event := rulebindingmanager.NewRuleBindingNotifierImpl(rulebindingmanager.Removed, pod)
		event.HasBinding = c.podToRBNames.Has
		event.RemoveIfUnbound = c.removeIfUnbound
		event.TryRemoveIfUnbound = func(remove func()) (bool, bool) {
			if !c.mutex.TryLock() {
				return false, false
			}
			defer c.mutex.Unlock()
			return c.removeIfUnboundLocked(id, remove), true
		}
		events = append(events, event)
	}
	return events, true
}

func (c *RBCache) processNotifications() {
	// Keep only one retry per subscriber, even if it stops reading entirely.
	retry := make(map[*chan rulebindingmanager.RuleBindingNotify]uint64)
	var dequeued uint64
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var backlog int
	var affected []*chan rulebindingmanager.RuleBindingNotify
	for {
		var pn pendingNotification
		select {
		case <-ticker.C:
			// Deliver the repair after all batches queued before the loss. Otherwise
			// a stale Added could undo a recovered removal. Later writes don't
			// extend this barrier, even under sustained traffic.
			if affected == nil && c.mutex.TryLock() {
				if c.notificationLost {
					affected = c.notifiers
					backlog = len(c.notificationQueue)
					c.notificationLost = false
				}
				c.mutex.Unlock()
			}
			if backlog == 0 {
				for _, n := range affected {
					if _, pending := retry[n]; !pending {
						retry[n] = 0
					}
				}
				affected = nil
			}
			for n, after := range retry {
				if backlog > 0 || dequeued < after {
					continue
				}
				select {
				case *n <- c.prepareNotification(rulebindingmanager.RuleBindingNotify{Reconcile: c.reconcile}):
					delete(retry, n)
				default:
				}
			}
			continue
		case batch, ok := <-c.notificationQueue:
			if !ok {
				return
			}
			pn = batch
			dequeued++
			if backlog > 0 {
				backlog--
			}
		}
		for _, n := range pn.notifiers {
			// A pending snapshot covers all intervening commits. Don't spend
			// another timeout per event on an already stalled subscriber.
			if _, pending := retry[n]; pending {
				continue
			}
		events:
			for _, event := range pn.events {
				event = c.prepareNotification(event)
				select {
				case *n <- event:
				default:
					timer := time.NewTimer(100 * time.Millisecond)
					select {
					case *n <- event:
						timer.Stop()
					case <-timer.C:
						// Skip this subscriber's already queued events before
						// sending the snapshot. Later batches cannot delay it.
						retry[n] = dequeued + uint64(len(c.notificationQueue))
						logger.L().Error("RBCache - notifier is slow or blocked, dropping notification", helpers.Interface("event", event))
						break events
					}
				}
			}
		}
	}
}

func (c *RBCache) releaseStateForIO() bool {
	if !c.stateHeld.Load() {
		return false
	}
	c.stateHeld.Store(false)
	c.mutex.Unlock()
	return true
}

func (c *RBCache) reacquireStateAfterIO(released bool) {
	if !released {
		return
	}
	c.mutex.Lock()
	c.stateHeld.Store(true)
}

func (c *RBCache) removeIfUnbound(id string, remove func()) bool {
	c.mutex.Lock()
	c.stateHeld.Store(true)
	defer func() {
		c.stateHeld.Store(false)
		c.mutex.Unlock()
	}()
	return c.removeIfUnboundLocked(id, remove)
}

func (c *RBCache) removeIfUnboundLocked(id string, remove func()) bool {
	if c.retainPodLocked(id) {
		return false
	}
	if remove != nil {
		remove()
	}
	return true
}

// retainPodLocked is called under the same mutex as binding changes.
func (c *RBCache) retainPodLocked(id string) bool {
	if c.podToRBNames.Has(id) {
		return true
	}
	state := c.podToState.Get(id)
	if (state.incomplete || state.evaluating > 0) && !state.pendingRemoval {
		// A newer evaluation is in flight or incomplete after this removal
		// was queued. Keep the pod retained until evaluation commits; if it
		// stays unbound, the handler must notify the listener again.
		state.pendingRemoval = true
		c.podToState.Set(id, state)
	}
	return state.pendingRemoval
}

func (c *RBCache) beginPodEvaluation(podName string) {
	state, ok := c.podToState.Load(podName)
	if !ok {
		return
	}
	state.evaluating++
	c.podToState.Set(podName, state)
}

func (c *RBCache) endPodEvaluation(podName string) {
	state, ok := c.podToState.Load(podName)
	if !ok {
		return
	}
	if state.evaluating > 0 {
		state.evaluating--
	}
	c.podToState.Set(podName, state)
}

// ----------------- watcher.WatchResources methods -----------------

func (c *RBCache) WatchResources() []watcher.WatchResource {
	c.mutex.RLock()
	defer c.mutex.RUnlock()
	return c.watchResources
}

// ------------------ rulebindingmanager.RuleBindingCache methods -----------------------

func (c *RBCache) ListRulesForPod(namespace, name string) []rulemanagertypesv1.Rule {
	// A fill stores its result only if no invalidation happened while the
	// rules were being read, so it cannot restore rules from before a
	// deletion or replacement. Warm lookups do not take the lock.
	generation := c.rulesGeneration.Load()
	if c.config.IgnoreRuleBindings {
		podID := utils.CreateK8sPodID(namespace, name)
		rules, ok := c.rulesForPod.Get(podID)
		if ok {
			return rules
		}
		rules = c.getRules()
		// Binding handlers hold this lock across Kubernetes list calls.
		// Store the fill only when the lock is free, so a lookup does not
		// wait behind those requests. Skipping the store leaves the entry uncached.
		if c.mutex.TryLock() {
			if c.rulesGeneration.Load() == generation {
				c.rulesForPod.Add(podID, rules)
			}
			c.mutex.Unlock()
		}
		return rules
	}

	podID := utils.CreateK8sPodID(namespace, name)

	var rulesSlice []rulemanagertypesv1.Rule

	rulesSlice, ok := c.rulesForPod.Get(podID)
	if ok {
		return rulesSlice
	}

	rbNames, ok := c.podToRBNames.Load(podID)
	if !ok {
		return nil
	}

	//append rules for pod
	for _, i := range rbNames.ToSlice() {
		if rules, ok := c.rbNameToRules.Load(i); ok {
			rulesSlice = append(rulesSlice, rules...)
		}
	}

	// Invalidations bump the generation under the write lock, so checking
	// and storing under the same lock cannot interleave with one.
	// Binding handlers hold this lock across Kubernetes list calls.
	// Store the fill only when the lock is free, so a lookup does not
	// wait behind those requests. Skipping the store leaves the entry uncached.
	if c.mutex.TryLock() {
		if c.rulesGeneration.Load() == generation {
			c.rulesForPod.Add(podID, rulesSlice)
		}
		c.mutex.Unlock()
	}

	return rulesSlice
}

func (c *RBCache) AddNotifier(n *chan rulebindingmanager.RuleBindingNotify) {
	c.mutex.Lock()
	c.stateHeld.Store(true)
	defer func() {
		c.stateHeld.Store(false)
		c.mutex.Unlock()
	}()
	// HasBinding can be published by a refresh or repair before the first
	// binding. SafeMap.Load checks for nil before taking its read lock.
	// Allocate the backing map before exposing that callback.
	if len(c.notifiers) == 0 {
		c.podToRBNames.Copy(maps.StdMap[string, mapset.Set[string]]{})
	}
	c.notifiers = append(c.notifiers, n)
}

// ------------------ watcher.Watcher methods -----------------------

func (c *RBCache) AddHandler(ctx context.Context, obj runtime.Object) {
	c.handlerMu.Lock()
	defer c.handlerMu.Unlock()
	c.mutex.Lock()
	c.stateHeld.Store(true)
	defer func() {
		c.stateHeld.Store(false)
		c.mutex.Unlock()
	}()

	var rbs []rulebindingmanager.RuleBindingNotify

	if pod, ok := obj.(*corev1.Pod); ok {
		// When rule bindings are ignored, pod->binding bookkeeping is never read
		// (ListRulesForPod resolves rules directly from the rule creator), so skip it.
		if c.config.IgnoreRuleBindings {
			return
		}
		rbs = c.addPod(ctx, pod)
	} else if un, ok := obj.(*unstructured.Unstructured); ok {
		if un.GetKind() != "" && un.GetKind() != rbtypes.RuntimeRuleBindingAlertKind {
			return
		}
		ruleBinding, err := unstructuredToRuleBinding(un)
		if err != nil {
			logger.L().Warning("RBCache - failed to convert unstructured to rule binding", helpers.Error(err))
			return
		}
		rbs = c.addRuleBinding(ruleBinding)
	}

	c.enqueueLocked(rbs)
}

func (c *RBCache) ModifyHandler(ctx context.Context, obj runtime.Object) {
	c.handlerMu.Lock()
	defer c.handlerMu.Unlock()
	c.mutex.Lock()
	c.stateHeld.Store(true)
	defer func() {
		c.stateHeld.Store(false)
		c.mutex.Unlock()
	}()

	var rbs []rulebindingmanager.RuleBindingNotify

	if pod, ok := obj.(*corev1.Pod); ok {
		// When rule bindings are ignored, pod->binding bookkeeping is never read
		// (ListRulesForPod resolves rules directly from the rule creator), so skip it.
		if c.config.IgnoreRuleBindings {
			return
		}
		rbs = c.addPod(ctx, pod)
	} else if un, ok := obj.(*unstructured.Unstructured); ok {
		if un.GetKind() != "" && un.GetKind() != rbtypes.RuntimeRuleBindingAlertKind {
			return
		}
		ruleBinding, err := unstructuredToRuleBinding(un)
		if err != nil {
			logger.L().Warning("RBCache - failed to convert unstructured to rule binding", helpers.Error(err))
			return
		}
		rbs = c.modifiedRuleBinding(ruleBinding)
	}

	c.enqueueLocked(rbs)
}

func (c *RBCache) DeleteHandler(_ context.Context, obj runtime.Object) {
	c.handlerMu.Lock()
	defer c.handlerMu.Unlock()
	c.mutex.Lock()
	c.stateHeld.Store(true)
	defer func() {
		c.stateHeld.Store(false)
		c.mutex.Unlock()
	}()

	var rbs []rulebindingmanager.RuleBindingNotify

	if pod, ok := obj.(*corev1.Pod); ok {
		// When rule bindings are ignored, pod->binding bookkeeping is never populated, so skip it.
		if c.config.IgnoreRuleBindings {
			return
		}
		if !c.isOutdated(pod) {
			name := uniqueName(pod)
			if c.podToRBNames.Has(name) || c.podToState.Get(name).pendingRemoval {
				// There will be no later evaluation to notify the watcher.
				rbs = append(rbs, rulebindingmanager.NewRuleBindingNotifierImpl(rulebindingmanager.Removed, *pod))
			}
			c.deletePod(name)
		}
	} else if un, ok := obj.(*unstructured.Unstructured); ok {
		rbs = c.deleteRuleBinding(uniqueName(un))
	}

	c.enqueueLocked(rbs)
}

func (c *RBCache) RefreshRuleBindingsRules() {
	c.handlerMu.Lock()
	defer c.handlerMu.Unlock()
	c.mutex.Lock()
	c.stateHeld.Store(true)
	defer func() {
		c.stateHeld.Store(false)
		c.mutex.Unlock()
	}()

	// When rule bindings are ignored, ListRulesForPod resolves rules directly from
	// the rule creator (CreateAllRules), so there are no per-binding rules to rebuild.
	// We still notify downstream consumers so they react to the underlying rule change
	// (e.g. RuleManager recompiling the profile projection spec).
	if !c.config.IgnoreRuleBindings {
		for _, rbName := range c.rbNameToRB.Keys() {
			rb := c.rbNameToRB.Get(rbName)
			c.rbNameToRules.Set(rbName, c.createRules(rb.Spec.Rules))
		}
		// Drop cached per-pod rules built from the previous rule definitions,
		// and stop a fill that read them from storing them afterwards.
		c.rulesForPod.Purge()
		c.rulesGeneration.Add(1)
		logger.L().Info("RBCache - refreshed rule bindings rules", helpers.Int("ruleBindings", len(c.rbNameToRB.Keys())))
	}

	c.enqueueLocked([]rulebindingmanager.RuleBindingNotify{{}})
}

// enqueueLocked preserves commit order without waiting for the dispatcher.
func (c *RBCache) enqueueLocked(rbs []rulebindingmanager.RuleBindingNotify) {
	if len(c.notifiers) > 0 && len(rbs) > 0 {
		notifiers := make([]*chan rulebindingmanager.RuleBindingNotify, len(c.notifiers))
		copy(notifiers, c.notifiers)
		select {
		case c.notificationQueue <- pendingNotification{notifiers: notifiers, events: rbs}:
		default:
			c.notificationLost = true
			logger.L().Error("RBCache - notification queue full, dropping notifications", helpers.Int("size", len(c.notificationQueue)))
		}
	}
}

// ----------------- RuleBinding manager methods -----------------

// AddRuleBinding adds a rule binding to the cache
func (c *RBCache) addRuleBinding(ruleBinding *typesv1.RuntimeAlertRuleBinding) []rulebindingmanager.RuleBindingNotify {
	var rbs []rulebindingmanager.RuleBindingNotify
	rbName := uniqueName(ruleBinding)
	logger.L().Info("RBCache - ruleBinding added/modified", helpers.String("name", rbName))

	// convert selectors to string
	nsSelector, err := metav1.LabelSelectorAsSelector(&ruleBinding.Spec.NamespaceSelector)
	// check if the selectors are valid
	if err != nil {
		logger.L().Warning("RBCache - failed to parse ns selector", helpers.String("ruleBiding", rbName), helpers.Interface("NamespaceSelector", ruleBinding.Spec.NamespaceSelector), helpers.Error(err))
		return c.deleteRuleBinding(rbName) // selects no pod, so a replaced binding must go
	}
	podSelector, err := metav1.LabelSelectorAsSelector(&ruleBinding.Spec.PodSelector)
	// check if the selectors are valid
	if err != nil {
		logger.L().Warning("RBCache - failed to parse pod selector", helpers.String("ruleBiding", rbName), helpers.Interface("PodSelector", ruleBinding.Spec.PodSelector), helpers.Error(err))
		return c.deleteRuleBinding(rbName)
	}

	nsSelectorStr := nsSelector.String()
	podSelectorStr := podSelector.String()

	// add the rule binding to the cache
	c.rbNameToRB.Set(rbName, *ruleBinding)
	c.rbNameToPods.Set(rbName, mapset.NewSet[string]())
	c.rbNameToRules.Set(rbName, c.createRules(ruleBinding.Spec.Rules))

	var namespaces *corev1.NamespaceList
	// if ruleBinding.GetNamespace() == "" {
	released := c.releaseStateForIO()
	namespaces, err = c.k8sClient.GetKubernetesClient().CoreV1().Namespaces().List(context.Background(), metav1.ListOptions{LabelSelector: nsSelectorStr})
	c.reacquireStateAfterIO(released)
	if err != nil {
		logger.L().Warning("RBCache - failed to list namespaces", helpers.String("ruleBiding", rbName), helpers.String("nsSelector", nsSelectorStr), helpers.Error(err))
		return rbs
	}
	// } else {
	// 	namespaces = &corev1.NamespaceList{Items: []corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: ruleBinding.GetNamespace()}}}}
	// }

	// get related pods
	for _, ns := range namespaces.Items {
		lp := metav1.ListOptions{
			LabelSelector: podSelectorStr,
			FieldSelector: "spec.nodeName=" + c.nodeName,
		}
		released := c.releaseStateForIO()
		pods, err := c.k8sClient.GetKubernetesClient().CoreV1().Pods(ns.GetName()).List(context.Background(), lp)
		c.reacquireStateAfterIO(released)
		if err != nil {
			logger.L().Warning("RBCache - failed to list pods", helpers.String("ruleBiding", rbName), helpers.String("podSelector", podSelectorStr), helpers.Error(err))
			return rbs
		}

		for _, pod := range pods.Items {
			podName := uniqueName(&pod)
			c.recordPod(&pod, true) // a listing returns the current state, so it is never outdated
			if rbNames, ok := c.podToRBNames.Load(podName); !ok {
				c.podToRBNames.Set(podName, mapset.NewSet[string](rbName))
			} else {
				rbNames.Add(rbName)
			}

			c.rbNameToPods.Get(rbName).Add(podName)
			c.rulesForPod.Remove(podName)
			c.rulesGeneration.Add(1)
			if !c.allPods.Contains(podName) {
				rbs = append(rbs, c.evaluatePod(context.Background(), &pod)...)
			}

			if len(c.notifiers) == 0 {
				continue
			}
			n := rulebindingmanager.NewRuleBindingNotifierImpl(rulebindingmanager.Added, pod)
			rbs = append(rbs, n)

			logger.L().Debug("RBCache - ruleBinding attached to pod", helpers.String("ruleBinding", rbName), helpers.String("pod", podName))
		}
	}

	// A pod that its recorded labels select, but that was not listed, has changed since.
	// Its next event must be evaluated, even if the labels are the recorded ones again.
	for _, podName := range c.podToState.Keys() {
		state := c.podToState.Get(podName)
		if !c.rbNameToPods.Get(rbName).Contains(podName) && podSelector.Matches(labels.Set(state.labels)) && namespaceListHasName(namespaces, state.namespace) {
			c.allPods.Remove(podName)
		}
	}

	// The binding can replace one with the same name whose deletion the watch queue
	// has dropped. Pods that only the old selectors matched must not keep it.
	return append(rbs, c.detachRuleBinding(rbName, c.rbNameToPods.Get(rbName))...)
}

func (c *RBCache) deleteRuleBinding(uniqueName string) []rulebindingmanager.RuleBindingNotify {
	logger.L().Info("RBCache - ruleBinding deleted", helpers.String("name", uniqueName))

	// remove the rule binding from the pods
	rbs := c.detachRuleBinding(uniqueName, mapset.NewSet[string]())

	// remove the rule binding from the cache
	c.rbNameToRB.Delete(uniqueName)
	c.rbNameToRules.Delete(uniqueName)
	c.rbNameToPods.Delete(uniqueName)

	return rbs
}

// detachRuleBinding removes a rule binding from every pod that is not in keep.
func (c *RBCache) detachRuleBinding(rbName string, keep mapset.Set[string]) []rulebindingmanager.RuleBindingNotify {
	var rbs []rulebindingmanager.RuleBindingNotify

	for _, podName := range c.podToRBNames.Keys() {
		rbNames := c.podToRBNames.Get(podName)
		if !rbNames.Contains(rbName) || keep.Contains(podName) {
			continue
		}
		rbNames.Remove(rbName)
		c.rulesForPod.Remove(podName)
		c.rulesGeneration.Add(1)

		if rbNames.Cardinality() != 0 {
			// if this pod is still bound to other rule bindings, continue
			continue
		}
		c.podToRBNames.Delete(podName)
		if state, ok := c.podToState.Load(podName); ok {
			state.pendingRemoval = state.incomplete
			c.podToState.Set(podName, state)
			if state.incomplete {
				continue
			}
		}

		if len(c.notifiers) == 0 {
			continue
		}
		namespace, name := uniqueNameToName(podName)
		released := c.releaseStateForIO()
		n, err := RuleBindingNotifierImplWithK8s(c.k8sClient, rulebindingmanager.Removed, namespace, name)
		c.reacquireStateAfterIO(released)
		if err != nil {
			logger.L().Warning("RBCache - failed to create notifier", helpers.String("namespace", namespace), helpers.String("name", name), helpers.Error(err))
			continue
		}

		rbs = append(rbs, n)
	}

	return rbs
}

func (c *RBCache) modifiedRuleBinding(ruleBinding *typesv1.RuntimeAlertRuleBinding) []rulebindingmanager.RuleBindingNotify {
	rbName := uniqueName(ruleBinding)
	var transitioning []string
	if pods, ok := c.rbNameToPods.Load(rbName); ok {
		transitioning = pods.ToSlice()
		for _, podName := range transitioning {
			c.beginPodEvaluation(podName)
		}
	}
	rbsD := c.deleteRuleBinding(rbName)
	rbsA := c.addRuleBinding(ruleBinding)
	for _, podName := range transitioning {
		c.endPodEvaluation(podName)
		if state, ok := c.podToState.Load(podName); ok {
			if c.podToRBNames.Has(podName) {
				state.pendingRemoval = false
			} else {
				state.pendingRemoval = state.incomplete
			}
			c.podToState.Set(podName, state)
		}
	}

	return diff(rbsD, rbsA)
}

// ----------------- Pod manager methods -----------------

func (c *RBCache) addPod(ctx context.Context, pod *corev1.Pod) []rulebindingmanager.RuleBindingNotify {
	if c.isOutdated(pod) {
		return nil
	}
	// recordPod drops a replaced pod's memberships before evaluating its
	// successor. The container watcher tracks bindings by name across UIDs.
	podName := uniqueName(pod)
	wasBound := c.podToRBNames.Has(podName) || c.podToState.Get(podName).pendingRemoval
	c.recordPod(pod, false)

	if c.allPods.Contains(podName) && c.podToRBNames.Has(podName) {
		return nil
	}
	events := c.evaluatePod(ctx, pod)
	state := c.podToState.Get(podName)
	lostBindings := (wasBound || state.pendingRemoval) && !c.podToRBNames.Has(podName)
	// Keep the listener's last known membership while a selector is unresolved.
	// Never retain the old pod's rules, which belong to its previous UID.
	state.pendingRemoval = lostBindings && state.incomplete
	c.podToState.Set(podName, state)
	if lostBindings && !state.incomplete {
		events = append(events, rulebindingmanager.NewRuleBindingNotifierImpl(rulebindingmanager.Removed, *pod))
	}
	return events
}

// evaluatePod makes the memberships of a pod match its labels: it attaches the rule
// bindings that select the pod, and detaches the others.
func (c *RBCache) evaluatePod(ctx context.Context, pod *corev1.Pod) []rulebindingmanager.RuleBindingNotify {
	var rbs []rulebindingmanager.RuleBindingNotify
	var excluded []string
	var attach []string
	podName := uniqueName(pod)

	complete := true
	c.beginPodEvaluation(podName)
	defer c.endPodEvaluation(podName)

	// Decide namespace matches before changing memberships, and do not hold
	// mutex during the namespace list. End-of-life checks can then read a
	// stable binding state without waiting for that list.
	for _, rb := range c.rbNameToRB.Values() {
		// if rb.GetNamespace() != "" && rb.GetNamespace() != pod.GetNamespace() {
		// 	// rule binding is not in the same namespace as the pod
		// 	continue
		// }
		rbName := uniqueName(&rb)
		rbNames, ok := c.podToRBNames.Load(podName)
		attached := ok && rbNames.Contains(rbName)

		// check pod selectors
		podSelector, err := metav1.LabelSelectorAsSelector(&rb.Spec.PodSelector)
		if err != nil {
			complete = false
			logger.L().Warning("RBCache - failed to parse pod selector", helpers.String("ruleBiding", uniqueName(&rb)), helpers.Error(err))
			continue
		}
		if !podSelector.Matches(labels.Set(pod.GetLabels())) {
			// pod selectors doesnt match
			if attached {
				excluded = append(excluded, rbName)
			}
			continue
		}
		if attached {
			continue // only the labels can have changed, not the namespace
		}

		// check namespace selectors
		nsSelector, err := metav1.LabelSelectorAsSelector(&rb.Spec.NamespaceSelector)
		if err != nil {
			complete = false
			logger.L().Warning("RBCache - failed to parse ns selector", helpers.String("ruleBiding", uniqueName(&rb)), helpers.Error(err))
			continue
		}
		nsSelectorStr := nsSelector.String()
		if len(nsSelectorStr) != 0 {
			// get related namespaces
			released := c.releaseStateForIO()
			namespaces, err := c.k8sClient.GetKubernetesClient().CoreV1().Namespaces().List(ctx, metav1.ListOptions{LabelSelector: nsSelectorStr})
			c.reacquireStateAfterIO(released)
			if err != nil {
				complete = false
				logger.L().Warning("RBCache - failed to list namespaces", helpers.String("ruleBiding", uniqueName(&rb)), helpers.String("nsSelector", nsSelectorStr), helpers.Error(err))
				continue
			}
			if !namespaceListHasName(namespaces, pod.GetNamespace()) {
				// namespace selectors dont match
				continue
			}
		}

		attach = append(attach, rbName)
	}

	for _, rbName := range attach {
		// selectors match, add the rule binding to the pod
		if rbNames, ok := c.podToRBNames.Load(podName); !ok {
			c.podToRBNames.Set(podName, mapset.NewSet[string](rbName))
		} else {
			rbNames.Add(rbName)
		}

		if pods, ok := c.rbNameToPods.Load(rbName); !ok {
			c.rbNameToPods.Set(rbName, mapset.NewSet[string](podName))
		} else {
			pods.Add(podName)
		}
		logger.L().Debug("RBCache - adding pod to roleBinding", helpers.String("pod", podName), helpers.String("ruleBinding", rbName))

		n := rulebindingmanager.NewRuleBindingNotifierImpl(rulebindingmanager.Added, *pod)
		rbs = append(rbs, n)
	}

	for _, rbName := range excluded {
		rbNames := c.podToRBNames.Get(podName)
		rbNames.Remove(rbName)
		c.rbNameToPods.Get(rbName).Remove(podName)
		if rbNames.Cardinality() == 0 {
			c.podToRBNames.Delete(podName)
		}
	}

	// Even a partial evaluation can change the rules. Retry incomplete
	// checks on the next event, even if the pod's labels stay the same.
	c.rulesForPod.Remove(podName)
	c.rulesGeneration.Add(1)
	if state, ok := c.podToState.Load(podName); ok {
		state.incomplete = !complete
		c.podToState.Set(podName, state)
	}
	if complete {
		c.allPods.Add(podName)
	} else {
		c.allPods.Remove(podName)
	}
	return rbs
}

// isOutdated tells whether the cache has already seen a newer state under the name of
// this pod. Events wait in a queue, while a rule binding lists the current pods, so a
// listing can be newer than an event that is handled after it. The event of the newer
// state is still to come then.
//
// Only a listing can be ahead like that. The watch delivers the states of a pod in
// order, so an event after the event of the known state is current whatever its version
// is. Versions go back when etcd is restored from a backup, and a watch that starts
// again then sends the restored pods, which may have no other event for a long time.
//
// Versions of one resource type can be compared, also between a pod and the one that
// replaced it, and a deletion carries the version at which it happened. An event with a
// version that is not comparable counts as current: the last one per pod always is.
func (c *RBCache) isOutdated(pod *corev1.Pod) bool {
	known, ok := c.podToState.Load(uniqueName(pod))
	if !ok || !known.eventPending {
		return false
	}
	order, err := resourceversion.CompareResourceVersion(pod.GetResourceVersion(), known.resourceVersion)
	return err == nil && order < 0
}

// recordPod stores the state that the memberships of a pod must match from now on. The
// pod leaves allPods, and must be evaluated, if its labels differ from the recorded
// ones. The recorded state can also belong to a deleted pod with the same name, because
// the watch queue keeps only the last event per name. Its memberships are dropped.
func (c *RBCache) recordPod(pod *corev1.Pod, listed bool) {
	podName := uniqueName(pod)
	known, ok := c.podToState.Load(podName)
	if ok {
		if known.resourceVersion == pod.GetResourceVersion() {
			listed = listed && known.eventPending // the event may have been handled before
		}
		if known.uid != pod.GetUID() {
			c.deletePod(podName)
		} else if !stdmaps.Equal(known.labels, pod.GetLabels()) {
			c.allPods.Remove(podName)
		}
	}
	c.podToState.Set(podName, podState{
		uid:             pod.GetUID(),
		resourceVersion: pod.GetResourceVersion(),
		namespace:       pod.GetNamespace(),
		labels:          pod.GetLabels(),
		eventPending:    listed,
		incomplete:      known.incomplete && known.uid == pod.GetUID(),
		pendingRemoval:  known.pendingRemoval,
		evaluating:      known.evaluating,
	})
}

func (c *RBCache) deletePod(uniqueName string) {
	c.allPods.Remove(uniqueName)
	c.podToState.Delete(uniqueName)
	if c.rulesForPod != nil {
		c.rulesForPod.Remove(uniqueName)
	}

	// selectors match, add the rule binding to the pod
	if rbNames, ok := c.podToRBNames.Load(uniqueName); ok {
		rbNames.Each(func(name string) bool {
			if pods, ok := c.rbNameToPods.Load(name); ok {
				pods.Remove(uniqueName)
			}
			return false
		})
	}
	c.podToRBNames.Delete(uniqueName)
	// Bump after the memberships are gone, so a reader that saw the old
	// memberships also saw the old generation.
	c.rulesGeneration.Add(1)
}

func (c *RBCache) createRules(rulesForPod []typesv1.RuntimeAlertRuleBindingRule) []rulemanagertypesv1.Rule {
	var rules []rulemanagertypesv1.Rule
	// Get the rules that are bound to the container
	for _, ruleParams := range rulesForPod {
		rules = append(rules, c.createRule(&ruleParams)...)
	}
	return rules
}
func (c *RBCache) createRule(r *typesv1.RuntimeAlertRuleBindingRule) []rulemanagertypesv1.Rule {
	if r.RuleID != "" {
		rule := c.ruleCreator.CreateRuleByID(r.RuleID)
		rule.Prefilter = prefilter.ParseWithDefaults(rule.State, r.Parameters)
		return []rulemanagertypesv1.Rule{rule}
	}
	if r.RuleName != "" {
		rule := c.ruleCreator.CreateRuleByName(r.RuleName)
		rule.Prefilter = prefilter.ParseWithDefaults(rule.State, r.Parameters)
		return []rulemanagertypesv1.Rule{rule}
	}
	if len(r.RuleTags) > 0 {
		rules := c.ruleCreator.CreateRulesByTags(r.RuleTags)
		for i := range rules {
			rules[i].Prefilter = prefilter.ParseWithDefaults(rules[i].State, r.Parameters)
		}
		return rules
	}

	return []rulemanagertypesv1.Rule{}
}

// Expose the rule creator to be able to create rules from third party.
func (c *RBCache) GetRuleCreator() rulecreator.RuleCreator {
	c.mutex.RLock()
	defer c.mutex.RUnlock()
	return c.ruleCreator
}

func diff(a, b []rulebindingmanager.RuleBindingNotify) []rulebindingmanager.RuleBindingNotify {
	m := make(map[string]rulebindingmanager.RuleBindingNotify)
	diff := make([]rulebindingmanager.RuleBindingNotify, 0)

	for i := range a {
		m[uniqueName(&a[i].Pod)] = a[i]
	}

	for i := range b {
		n := uniqueName(&b[i].Pod)
		if _, found := m[n]; !found {
			diff = append(diff, b[i])
		} else {
			delete(m, n)
		}
	}

	for i := range m {
		diff = append(diff, m[i])
	}

	return diff
}

func (c *RBCache) getRules() []rulemanagertypesv1.Rule {
	return c.ruleCreator.CreateAllRules()
}
