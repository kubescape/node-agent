package cache

import (
	"context"
	"sync"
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
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
)

var _ rulebindingmanager.RuleBindingCache = (*RBCache)(nil)
var _ watcher.Adaptor = (*RBCache)(nil)

const (
	defaultK8sAPITimeout    = 10 * time.Second
	defaultReconcileDelay   = 2 * time.Second
	maxReconcileRetries     = 5
)

type pendingNotification struct {
	notifiers []*chan rulebindingmanager.RuleBindingNotify
	events    []rulebindingmanager.RuleBindingNotify
}

type pendingRemoval struct {
	namespace string
	name      string
}

type RBCache struct {
	config            config.Config
	nodeName          string
	k8sClient         k8sclient.K8sClientInterface
	allPods           mapset.Set[string]                                    // set of all pods (also pods without rules)
	podToRBNames      maps.SafeMap[string, mapset.Set[string]]              // podID -> []rule binding names
	rbNameToRB        maps.SafeMap[string, typesv1.RuntimeAlertRuleBinding] // rule binding name -> rule binding
	rbNameToRules     maps.SafeMap[string, []rulemanagertypesv1.Rule]       // rule binding name -> []created rules
	rbNameToPods      maps.SafeMap[string, mapset.Set[string]]              // rule binding name -> podIDs
	ruleCreator       rulecreator.RuleCreator
	watchResources    []watcher.WatchResource
	notifiers         []*chan rulebindingmanager.RuleBindingNotify
	mutex             sync.RWMutex
	rulesForPod       *expirable.LRU[string, []rulemanagertypesv1.Rule]
	notificationQueue chan pendingNotification
	apiTimeout        time.Duration
	reconcileDelay    time.Duration
	pendingRBs        map[string]struct{}
	pendingRemovals   map[string]pendingRemoval
	reconcileTimer    *time.Timer
	reconcileAttempts int
}

func (c *RBCache) effectiveAPITimeout() time.Duration {
	if c.apiTimeout > 0 {
		return c.apiTimeout
	}
	return defaultK8sAPITimeout
}

func (c *RBCache) effectiveReconcileDelay() time.Duration {
	if c.reconcileDelay > 0 {
		return c.reconcileDelay
	}
	return defaultReconcileDelay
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
		pendingRBs:        make(map[string]struct{}),
		pendingRemovals:   make(map[string]pendingRemoval),
	}
	go c.processNotifications()
	return c
}

func (c *RBCache) processNotifications() {
	for pn := range c.notificationQueue {
		for _, n := range pn.notifiers {
			for _, event := range pn.events {
				select {
				case *n <- event:
				default:
					timer := time.NewTimer(100 * time.Millisecond)
					select {
					case *n <- event:
						timer.Stop()
					case <-timer.C:
						logger.L().Error("RBCache - notifier is slow or blocked, dropping notification", helpers.Interface("event", event))
					}
				}
			}
		}
	}
}

// ----------------- watcher.WatchResources methods -----------------

func (c *RBCache) WatchResources() []watcher.WatchResource {
	c.mutex.RLock()
	defer c.mutex.RUnlock()
	return c.watchResources
}

// ------------------ rulebindingmanager.RuleBindingCache methods -----------------------

func (c *RBCache) ListRulesForPod(namespace, name string) []rulemanagertypesv1.Rule {
	if c.config.IgnoreRuleBindings {
		podID := utils.CreateK8sPodID(namespace, name)
		rules, ok := c.rulesForPod.Get(podID)
		if ok {
			return rules
		}
		rules = c.getRules()
		c.rulesForPod.Add(podID, rules)
		return rules
	}

	podID := utils.CreateK8sPodID(namespace, name)

	var rulesSlice []rulemanagertypesv1.Rule

	rulesSlice, ok := c.rulesForPod.Get(podID)
	if ok {
		return rulesSlice
	}

	if !c.podToRBNames.Has(podID) {
		return nil
	}

	//append rules for pod
	rbNames := c.podToRBNames.Get(podID)
	for _, i := range rbNames.ToSlice() {
		if rules, ok := c.rbNameToRules.Load(i); ok {
			rulesSlice = append(rulesSlice, rules...)
		}
	}

	c.rulesForPod.Add(podID, rulesSlice)

	return rulesSlice
}

func (c *RBCache) AddNotifier(n *chan rulebindingmanager.RuleBindingNotify) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.notifiers = append(c.notifiers, n)
}

// ------------------ watcher.Watcher methods -----------------------

func (c *RBCache) AddHandler(ctx context.Context, obj runtime.Object) {
	c.mutex.Lock()
	defer c.mutex.Unlock()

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
		rbs = c.addRuleBinding(ctx, ruleBinding)
	}

	if len(c.notifiers) > 0 && len(rbs) > 0 {
		c.enqueueNotificationsLocked(rbs)
	}
}

func (c *RBCache) enqueueNotificationsLocked(events []rulebindingmanager.RuleBindingNotify) {
	if len(c.notifiers) == 0 || len(events) == 0 {
		return
	}
	notifiers := make([]*chan rulebindingmanager.RuleBindingNotify, len(c.notifiers))
	copy(notifiers, c.notifiers)
	select {
	case c.notificationQueue <- pendingNotification{notifiers: notifiers, events: events}:
	default:
		logger.L().Error("RBCache - notification queue full, dropping notifications", helpers.Int("size", len(c.notificationQueue)))
	}
}

func (c *RBCache) ModifyHandler(ctx context.Context, obj runtime.Object) {
	c.mutex.Lock()
	defer c.mutex.Unlock()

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
		rbs = c.modifiedRuleBinding(ctx, ruleBinding)
	}

	if len(c.notifiers) > 0 && len(rbs) > 0 {
		c.enqueueNotificationsLocked(rbs)
	}
}

func (c *RBCache) DeleteHandler(ctx context.Context, obj runtime.Object) {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	var rbs []rulebindingmanager.RuleBindingNotify

	if pod, ok := obj.(*corev1.Pod); ok {
		// When rule bindings are ignored, pod->binding bookkeeping is never populated, so skip it.
		if c.config.IgnoreRuleBindings {
			return
		}
		c.deletePod(uniqueName(pod))
	} else if un, ok := obj.(*unstructured.Unstructured); ok {
		rbs = c.deleteRuleBinding(ctx, uniqueName(un))
	}

	if len(c.notifiers) > 0 && len(rbs) > 0 {
		c.enqueueNotificationsLocked(rbs)
	}
}

func (c *RBCache) RefreshRuleBindingsRules() {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	// When rule bindings are ignored, ListRulesForPod resolves rules directly from
	// the rule creator (CreateAllRules), so there are no per-binding rules to rebuild.
	// We still notify downstream consumers so they react to the underlying rule change
	// (e.g. RuleManager recompiling the profile projection spec).
	if !c.config.IgnoreRuleBindings {
		for _, rbName := range c.rbNameToRB.Keys() {
			rb := c.rbNameToRB.Get(rbName)
			c.rbNameToRules.Set(rbName, c.createRules(rb.Spec.Rules))
		}
		logger.L().Info("RBCache - refreshed rule bindings rules", helpers.Int("ruleBindings", len(c.rbNameToRB.Keys())))
	}

	if len(c.notifiers) > 0 {
		notifiers := make([]*chan rulebindingmanager.RuleBindingNotify, len(c.notifiers))
		copy(notifiers, c.notifiers)
		select {
		case c.notificationQueue <- pendingNotification{notifiers: notifiers, events: []rulebindingmanager.RuleBindingNotify{{}}}:
		default:
			logger.L().Error("RBCache - notification queue full, dropping refresh notification")
		}
	}
}

// ----------------- RuleBinding manager methods -----------------

// AddRuleBinding adds a rule binding to the cache
func (c *RBCache) addRuleBinding(ctx context.Context, ruleBinding *typesv1.RuntimeAlertRuleBinding) []rulebindingmanager.RuleBindingNotify {
	if ctx == nil {
		ctx = context.Background()
	}
	var rbs []rulebindingmanager.RuleBindingNotify
	rbName := uniqueName(ruleBinding)
	logger.L().Info("RBCache - ruleBinding added/modified", helpers.String("name", rbName))

	// convert selectors to string
	nsSelector, err := metav1.LabelSelectorAsSelector(&ruleBinding.Spec.NamespaceSelector)
	// check if the selectors are valid
	if err != nil {
		logger.L().Warning("RBCache - failed to parse ns selector", helpers.String("ruleBiding", rbName), helpers.Interface("NamespaceSelector", ruleBinding.Spec.NamespaceSelector), helpers.Error(err))
		return rbs
	}
	podSelector, err := metav1.LabelSelectorAsSelector(&ruleBinding.Spec.PodSelector)
	// check if the selectors are valid
	if err != nil {
		logger.L().Warning("RBCache - failed to parse pod selector", helpers.String("ruleBiding", rbName), helpers.Interface("PodSelector", ruleBinding.Spec.PodSelector), helpers.Error(err))
		return rbs
	}

	nsSelectorStr := nsSelector.String()
	podSelectorStr := podSelector.String()

	// add the rule binding to the cache
	c.rbNameToRB.Set(rbName, *ruleBinding)
	if !c.rbNameToPods.Has(rbName) {
		c.rbNameToPods.Set(rbName, mapset.NewSet[string]())
	}
	c.rbNameToRules.Set(rbName, c.createRules(ruleBinding.Spec.Rules))

	var namespaces *corev1.NamespaceList
	// if ruleBinding.GetNamespace() == "" {
	nsCtx, nsCancel := context.WithTimeout(ctx, c.effectiveAPITimeout())
	namespaces, err = c.k8sClient.GetKubernetesClient().CoreV1().Namespaces().List(nsCtx, metav1.ListOptions{LabelSelector: nsSelectorStr})
	nsCancel()
	if err != nil {
		logger.L().Warning("RBCache - failed to list namespaces", helpers.String("ruleBiding", rbName), helpers.String("nsSelector", nsSelectorStr), helpers.Error(err))
		if ctx.Err() == nil {
			c.markPendingRBLocked(rbName)
		}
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
		podsCtx, podsCancel := context.WithTimeout(ctx, c.effectiveAPITimeout())
		pods, err := c.k8sClient.GetKubernetesClient().CoreV1().Pods(ns.GetName()).List(podsCtx, lp)
		podsCancel()
		if err != nil {
			logger.L().Warning("RBCache - failed to list pods", helpers.String("ruleBiding", rbName), helpers.String("podSelector", podSelectorStr), helpers.Error(err))
			if ctx.Err() == nil {
				c.markPendingRBLocked(rbName)
			}
			return rbs
		}

		for _, pod := range pods.Items {
			podName := uniqueName(&pod)
			alreadyBound := c.rbNameToPods.Get(rbName).Contains(podName)
			if rbNames, ok := c.podToRBNames.Load(podName); !ok {
				c.podToRBNames.Set(podName, mapset.NewSet[string](rbName))
			} else {
				rbNames.Add(rbName)
			}

			c.rbNameToPods.Get(rbName).Add(podName)
			c.rulesForPod.Remove(podName)
			if c.pendingRemovals != nil {
				delete(c.pendingRemovals, podName)
			}

			if alreadyBound || len(c.notifiers) == 0 {
				continue
			}
			n := rulebindingmanager.NewRuleBindingNotifierImpl(rulebindingmanager.Added, pod)
			rbs = append(rbs, n)

			logger.L().Debug("RBCache - ruleBinding attached to pod", helpers.String("ruleBinding", rbName), helpers.String("pod", podName))
		}
	}
	if c.pendingRBs != nil {
		delete(c.pendingRBs, rbName)
	}
	return rbs
}
func (c *RBCache) deleteRuleBinding(ctx context.Context, uniqueName string) []rulebindingmanager.RuleBindingNotify {
	if ctx == nil {
		ctx = context.Background()
	}
	logger.L().Info("RBCache - ruleBinding deleted", helpers.String("name", uniqueName))
	if c.pendingRBs != nil {
		delete(c.pendingRBs, uniqueName)
	}
	var rbs []rulebindingmanager.RuleBindingNotify

	// remove the rule binding from the pods
	for _, podName := range c.podToRBNames.Keys() {
		c.podToRBNames.Get(podName).Remove(uniqueName)
		c.rulesForPod.Remove(podName)

		if c.podToRBNames.Get(podName).Cardinality() != 0 {
			// if this pod is still bound to other rule bindings, continue
			continue
		}
		c.podToRBNames.Delete(podName)

		if len(c.notifiers) == 0 {
			continue
		}
		namespace, name := uniqueNameToName(podName)
		getCtx, getCancel := context.WithTimeout(ctx, c.effectiveAPITimeout())
		n, err := rulebindingmanager.RuleBindingNotifierImplWithK8sContext(getCtx, c.k8sClient, rulebindingmanager.Removed, namespace, name)
		getCancel()
		if err != nil {
			logger.L().Warning("RBCache - failed to create notifier", helpers.String("namespace", namespace), helpers.String("name", name), helpers.Error(err))
			if ctx.Err() == nil && !apierrors.IsNotFound(err) {
				c.markPendingRemovalLocked(podName, namespace, name)
			}
			continue
		}
		if c.pendingRemovals != nil {
			delete(c.pendingRemovals, podName)
		}

		rbs = append(rbs, n)
	}

	// remove the rule binding from the cache
	c.rbNameToRB.Delete(uniqueName)
	c.rbNameToRules.Delete(uniqueName)
	c.rbNameToPods.Delete(uniqueName)

	return rbs
}

func (c *RBCache) markPendingRBLocked(rbName string) {
	if c.pendingRBs == nil {
		c.pendingRBs = make(map[string]struct{})
	}
	c.pendingRBs[rbName] = struct{}{}
	c.reconcileAttempts = 0
	c.scheduleReconcileLocked()
}

func (c *RBCache) markPendingRemovalLocked(podName, namespace, name string) {
	if c.pendingRemovals == nil {
		c.pendingRemovals = make(map[string]pendingRemoval)
	}
	c.pendingRemovals[podName] = pendingRemoval{namespace: namespace, name: name}
	c.reconcileAttempts = 0
	c.scheduleReconcileLocked()
}

func (c *RBCache) scheduleReconcileLocked() {
	if c.reconcileTimer != nil || (len(c.pendingRBs) == 0 && len(c.pendingRemovals) == 0) {
		return
	}
	c.reconcileTimer = time.AfterFunc(c.effectiveReconcileDelay(), c.reconcilePending)
}

func (c *RBCache) reconcilePending() {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.reconcileTimer = nil

	if len(c.pendingRBs) == 0 && len(c.pendingRemovals) == 0 {
		c.reconcileAttempts = 0
		return
	}

	rbNames := make([]string, 0, len(c.pendingRBs))
	for rbName := range c.pendingRBs {
		rbNames = append(rbNames, rbName)
	}
	for _, rbName := range rbNames {
		rb, ok := c.rbNameToRB.Load(rbName)
		if !ok {
			delete(c.pendingRBs, rbName)
			continue
		}
		added := c.addRuleBinding(context.Background(), &rb)
		c.enqueueNotificationsLocked(added)
	}

	removals := make(map[string]pendingRemoval, len(c.pendingRemovals))
	for podName, pr := range c.pendingRemovals {
		removals[podName] = pr
	}
	for podName, pr := range removals {
		if c.podToRBNames.Has(podName) || len(c.notifiers) == 0 {
			delete(c.pendingRemovals, podName)
			continue
		}
		getCtx, getCancel := context.WithTimeout(context.Background(), c.effectiveAPITimeout())
		n, err := rulebindingmanager.RuleBindingNotifierImplWithK8sContext(getCtx, c.k8sClient, rulebindingmanager.Removed, pr.namespace, pr.name)
		getCancel()
		if err != nil {
			if apierrors.IsNotFound(err) {
				delete(c.pendingRemovals, podName)
			}
			continue
		}
		delete(c.pendingRemovals, podName)
		c.enqueueNotificationsLocked([]rulebindingmanager.RuleBindingNotify{n})
	}

	if len(c.pendingRBs) == 0 && len(c.pendingRemovals) == 0 {
		c.reconcileAttempts = 0
		return
	}
	if c.reconcileAttempts < maxReconcileRetries {
		c.reconcileAttempts++
		c.scheduleReconcileLocked()
	}
}

func (c *RBCache) modifiedRuleBinding(ctx context.Context, ruleBinding *typesv1.RuntimeAlertRuleBinding) []rulebindingmanager.RuleBindingNotify {
	rbsD := c.deleteRuleBinding(ctx, uniqueName(ruleBinding))
	rbsA := c.addRuleBinding(ctx, ruleBinding)

	return diff(rbsD, rbsA)
}

// ----------------- Pod manager methods -----------------

func (c *RBCache) addPod(ctx context.Context, pod *corev1.Pod) []rulebindingmanager.RuleBindingNotify {
	var rbs []rulebindingmanager.RuleBindingNotify
	podName := uniqueName(pod)

	// add the pods to list of all pods only after the pod is processed
	defer c.allPods.Add(podName)

	// if pod is already in the cache, ignore
	if c.podToRBNames.Has(podName) {
		return rbs
	}

	for _, rb := range c.rbNameToRB.Values() {
		// if rb.GetNamespace() != "" && rb.GetNamespace() != pod.GetNamespace() {
		// 	// rule binding is not in the same namespace as the pod
		// 	continue
		// }
		rbName := uniqueName(&rb)

		// check pod selectors
		podSelector, err := metav1.LabelSelectorAsSelector(&rb.Spec.PodSelector)
		if err != nil {
			logger.L().Warning("RBCache - failed to parse pod selector", helpers.String("ruleBiding", uniqueName(&rb)), helpers.Error(err))
			continue
		}
		if !podSelector.Matches(labels.Set(pod.GetLabels())) {
			// pod selectors doesnt match
			continue
		}

		// check namespace selectors
		nsSelector, err := metav1.LabelSelectorAsSelector(&rb.Spec.NamespaceSelector)
		if err != nil {
			logger.L().Warning("RBCache - failed to parse ns selector", helpers.String("ruleBiding", uniqueName(&rb)), helpers.Error(err))
			continue
		}
		nsSelectorStr := nsSelector.String()
		if len(nsSelectorStr) != 0 {
			// get related namespaces
			namespaces, err := c.k8sClient.GetKubernetesClient().CoreV1().Namespaces().List(ctx, metav1.ListOptions{LabelSelector: nsSelectorStr})
			if err != nil {
				logger.L().Warning("RBCache - failed to list namespaces", helpers.String("ruleBiding", uniqueName(&rb)), helpers.String("nsSelector", nsSelectorStr), helpers.Error(err))
				continue
			}
			if !namespaceListHasName(namespaces, pod.GetNamespace()) {
				// namespace selectors dont match
				continue
			}
		}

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
	return rbs
}

func (c *RBCache) deletePod(uniqueName string) {
	c.allPods.Remove(uniqueName)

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
