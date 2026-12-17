package rulemanager

import (
	"context"
	"crypto/md5"
	"fmt"
	maps0 "maps"
	"strconv"
	"sync"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	mapset "github.com/deckarep/golang-set/v2"
	"github.com/goradd/maps"
	"github.com/hashicorp/golang-lru/v2/expirable"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/contextdetection"
	"github.com/kubescape/node-agent/pkg/contextdetection/detectors"
	"github.com/kubescape/node-agent/pkg/dnsmanager"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/exporters"
	"github.com/kubescape/node-agent/pkg/k8sclient"
	"github.com/kubescape/node-agent/pkg/metricsmanager"
	"github.com/kubescape/node-agent/pkg/objectcache"
	"github.com/kubescape/node-agent/pkg/objectcache/containerprofilecache"
	"github.com/kubescape/node-agent/pkg/otelsetup"
	"github.com/kubescape/node-agent/pkg/processtree"
	bindingcache "github.com/kubescape/node-agent/pkg/rulebindingmanager"
	"github.com/kubescape/node-agent/pkg/rulemanager/cel"
	"github.com/kubescape/node-agent/pkg/rulemanager/prefilter"
	"github.com/kubescape/node-agent/pkg/rulemanager/profilehelper"
	"github.com/kubescape/node-agent/pkg/rulemanager/ruleadapters"
	"github.com/kubescape/node-agent/pkg/rulemanager/rulecooldown"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"
	typesv1 "github.com/kubescape/node-agent/pkg/rulemanager/types/v1"
	"github.com/kubescape/node-agent/pkg/utils"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	corev1 "k8s.io/api/core/v1"
)

type RuleManager struct {
	cfg                   config.Config
	ruleBindingCache      bindingcache.RuleBindingCache
	trackedContainers     mapset.Set[string]                  // key is k8sContainerID
	trackedContainerDone  maps.SafeMap[string, chan struct{}] // key is k8sContainerID; closed when that specific registration is removed
	standaloneRuntimeKeys maps.SafeMap[string, string]        // preserves registration identity across later metadata enrichment
	k8sClient             k8sclient.K8sClientInterface
	ctx                   context.Context
	objectCache           objectcache.ObjectCache
	exporter              exporters.Exporter
	metrics               metricsmanager.MetricsManager
	// podToWorkload binds a pod to its top-level workload. Key is
	// namespace/podName. See podWorkloadBinding.
	podToWorkload        maps.SafeMap[string, *podWorkloadBinding]
	containerIdToShimPid maps.SafeMap[string, uint32]
	containerIdToPid     maps.SafeMap[string, uint32]
	enricher             types.Enricher
	processManager       processtree.ProcessTreeManager
	celEvaluator         cel.RuleEvaluator
	detections           *detectionDispatch
	ruleCooldown         *rulecooldown.RuleCooldown
	adapterFactory       *ruleadapters.EventRuleAdapterFactory
	ruleFailureCreator   ruleadapters.RuleFailureCreatorInterface
	rulePolicyValidator  *RulePolicyValidator
	mntnsRegistry        contextdetection.Registry
	detectorManager      *detectors.DetectorManager
	alertLogDedup        *expirable.LRU[string, struct{}]
	alertLogDedupMu      sync.Mutex
}

var _ RuleManagerClient = (*RuleManager)(nil)

func CreateRuleManager(
	ctx context.Context,
	cfg config.Config,
	k8sClient k8sclient.K8sClientInterface,
	ruleBindingCache bindingcache.RuleBindingCache,
	objectCache objectcache.ObjectCache,
	exporter exporters.Exporter,
	metrics metricsmanager.MetricsManager,
	processManager processtree.ProcessTreeManager,
	dnsManager dnsmanager.DNSResolver,
	enricher types.Enricher,
	ruleCooldown *rulecooldown.RuleCooldown,
	adapterFactory *ruleadapters.EventRuleAdapterFactory,
	celEvaluator cel.RuleEvaluator,
	mntnsRegistry contextdetection.Registry,
	agentVersion string,
) (*RuleManager, error) {
	rulePolicyValidator := NewRulePolicyValidator(objectCache)
	detectorManager := detectors.NewDetectorManager(mntnsRegistry)

	r := &RuleManager{
		cfg:                 cfg,
		ctx:                 ctx,
		k8sClient:           k8sClient,
		trackedContainers:   mapset.NewSet[string](),
		ruleBindingCache:    ruleBindingCache,
		objectCache:         objectCache,
		exporter:            exporter,
		metrics:             metrics,
		adapterFactory:      adapterFactory,
		enricher:            enricher,
		processManager:      processManager,
		ruleCooldown:        ruleCooldown,
		celEvaluator:        celEvaluator,
		rulePolicyValidator: rulePolicyValidator,
		mntnsRegistry:       mntnsRegistry,
		detectorManager:     detectorManager,
		alertLogDedup:       expirable.NewLRU[string, struct{}](1000, nil, 60*time.Second),
	}

	// SafeMap.Load checks for nil before locking. Initialize its backing
	// store before event workers can race the first workload registration.
	r.podToWorkload.Copy(maps.StdMap[string, *podWorkloadBinding]{})
	r.ruleFailureCreator = ruleadapters.NewRuleFailureCreator(enricher, dnsManager, adapterFactory, armotypes.AlertSourcePlatformK8sAgent, agentVersion, &r.containerIdToPid)

	if cfg.DetectionWindows.Enabled {
		dispatch, err := newDetectionDispatch(cfg.DetectionWindows, celEvaluator)
		if err != nil {
			return nil, fmt.Errorf("initialize detection windows: %w", err)
		}
		r.detections = dispatch
		ruleBindingCache.GetRuleCreator().SetDetectionCompiler(dispatch.compile)
		if len(dispatch.active.Load().rules) != 0 {
			// Bindings created before the manager lack generation stamps.
			ruleBindingCache.RefreshRuleBindingsRules()
		}
		go dispatch.run(ctx, cfg.DetectionWindows.SweepInterval, metrics)
	}

	// Compile the initial projection spec and start a goroutine that
	// recompiles whenever rule bindings change.
	r.recompileProjectionSpec()
	specNotify := make(chan bindingcache.RuleBindingNotify, 10)
	ruleBindingCache.AddNotifier(&specNotify)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-specNotify:
				// Drain any additional pending notifications so a burst of
				// rule-binding updates triggers only one recompile rather than
				// one per message (which would also risk filling the channel
				// and blocking AddHandler / RefreshRules callers).
				for len(specNotify) > 0 {
					<-specNotify
				}
				r.recompileProjectionSpec()
			}
		}
	}()

	return r, nil
}

// recompileProjectionSpec compiles a RuleProjectionSpec from all currently
// loaded rules and installs it on the ContainerProfileCache. Also runs
// soft-launch validation: rules with profileDependency>0 but no
// profileDataRequired emit an ERROR log (not rejected in default soft mode).
func (rm *RuleManager) recompileProjectionSpec() {
	rules := rm.ruleBindingCache.GetRuleCreator().CreateAllRules()

	// Soft-launch validation: rules with profileDependency>0 but no
	// profileDataRequired will receive an empty projection. Emit a DEBUG log
	// per rule and increment the metric; reject (filter out) only in strict mode.
	// A WARNING is emitted after the loop if no rule declares profileDataRequired,
	// which likely means the deployed CRD is outdated.
	filtered := rules[:0]
	var missingIDs []string
	for _, r := range rules {
		if r.ProfileDependency > 0 && r.ProfileDataRequired == nil {
			logger.L().Debug("rule has profileDependency but no profileDataRequired — projection will be empty for this rule",
				helpers.String("ruleID", r.ID),
				helpers.Int("profileDependency", int(r.ProfileDependency)))
			rm.metrics.IncMissingProfileDataRequired(r.ID)
			missingIDs = append(missingIDs, r.ID)
			if rm.cfg.ProfileProjection.StrictValidation {
				continue
			}
		}
		filtered = append(filtered, r)
	}
	if len(missingIDs) > 0 && len(missingIDs) == len(rules) {
		logger.L().Warning("no rule declares profileDataRequired — the deployed rules CRD may be outdated",
			helpers.Int("affectedRules", len(missingIDs)))
	}
	rules = filtered

	// Count rules with no profileDataRequired (pure event-shape rules).
	var undeclaredCount float64
	var undeclaredIDs []string
	for _, r := range rules {
		if r.ProfileDataRequired == nil {
			undeclaredCount++
			undeclaredIDs = append(undeclaredIDs, r.ID)
		}
	}
	rm.metrics.SetProjectionUndeclaredRules(undeclaredCount)

	spec := containerprofilecache.CompileSpec(rules)

	if rm.cfg.ProfileProjection.DetailedMetricsEnabled {
		rm.metrics.IncProjectionSpecCompile()
		rm.metrics.SetProjectionUndeclaredRulesDetail(undeclaredIDs)
		type namedField struct {
			name  string
			field *objectcache.FieldSpec
		}
		fields := []namedField{
			{"opens", &spec.Opens},
			{"execs", &spec.Execs},
			{"capabilities", &spec.Capabilities},
			{"syscalls", &spec.Syscalls},
			{"endpoints", &spec.Endpoints},
			{"egressDomains", &spec.EgressDomains},
			{"egressAddresses", &spec.EgressAddresses},
			{"ingressDomains", &spec.IngressDomains},
			{"ingressAddresses", &spec.IngressAddresses},
		}
		for _, nf := range fields {
			rm.metrics.SetProjectionSpecPatterns(nf.name, "prefix", float64(len(nf.field.Prefixes)))
			rm.metrics.SetProjectionSpecPatterns(nf.name, "suffix", float64(len(nf.field.Suffixes)))
			rm.metrics.SetProjectionSpecPatterns(nf.name, "exact", float64(len(nf.field.Exact)))
			rm.metrics.SetProjectionSpecPatterns(nf.name, "contains", float64(len(nf.field.Contains)))
			rm.metrics.SetProjectionSpecAllField(nf.name, nf.field.All)
		}
	}

	rm.objectCache.ContainerProfileCache().SetProjectionSpec(spec)
}

func (rm *RuleManager) startRuleManager(container *containercollection.Container, k8sContainerID string, done <-chan struct{}) {
	if utils.IsHostContainer(container) || !utils.HasKubernetesPodIdentity(container) {
		logger.L().Debug("RuleManager - skipping Pod data wait for non-Kubernetes container",
			helpers.String("container ID", container.Runtime.ContainerID))
		// Keep host and standalone monitoring without inventing a Pod binding.
		if err := rm.monitorContainer(container, k8sContainerID, done); err != nil {
			logger.L().Debug("RuleManager - stop monitor on non-Kubernetes container",
				helpers.String("reason", err.Error()),
				helpers.String("container ID", container.Runtime.ContainerID),
				helpers.String("k8s container id", k8sContainerID))
		}
		return
	}

	// Stop waiting once the container is removed (done is closed), like the
	// SbomManager and MalwareManager waits: a short-lived container can be gone
	// before its shared data lands, and then there is nothing left to monitor.
	ctx, cancel := context.WithCancel(rm.ctx)
	defer cancel()
	go func() {
		select {
		case <-done:
			cancel()
		case <-ctx.Done():
		}
	}()
	sharedData, err := rm.waitForSharedContainerData(ctx, container.Runtime.ContainerID)
	if err != nil {
		if ctx.Err() != nil {
			logger.L().Debug("RuleManager - container removed before its shared data arrived",
				helpers.String("container ID", container.Runtime.ContainerID))
			return
		}
		logger.L().Error("RuleManager - failed to get shared container data", helpers.Error(err))
		return
	}

	podID := utils.CreateK8sPodID(container.K8s.Namespace, container.K8s.PodName)
	if rm.detections != nil {
		rm.detections.register(container.Runtime.ContainerID, sharedData.PodUID, done)
	}
	if !rm.bindPodWorkload(podID, sharedData) {
		logger.L().Debug("RuleManager - failed to get workload identifier", helpers.String("k8s workload", container.K8s.PodName))
	}

	if err := rm.monitorContainer(container, k8sContainerID, done); err != nil {
		logger.L().Debug("RuleManager - stop monitor on container", helpers.String("reason", err.Error()),
			helpers.String("container ID", container.Runtime.ContainerID),
			helpers.String("k8s container id", k8sContainerID))
	}
}

// podWorkloadBinding is the top-level workload of a pod: its identity and its
// labels, taken together from the shared data of one of the pod's containers.
//
// A binding is immutable and is published with one map write. An event loads it
// once, so the alert of that event gets the identity and the labels of the same
// binding, also when the pod is unbound while the event is evaluated.
type podWorkloadBinding struct {
	wlid string
	// workloadLabels is nil when the pod is its own workload. Otherwise it is
	// non-nil, also when the workload has no labels.
	workloadLabels map[string]string
}

// bindPodWorkload binds a pod to its workload. The first container of a pod
// binds it, and later containers leave the binding as it is. It returns false
// when the shared data has no workload identity.
func (rm *RuleManager) bindPodWorkload(podID string, sharedData *objectcache.WatchedContainerData) bool {
	if rm.podToWorkload.Has(podID) {
		return true
	}
	if sharedData.Wlid == "" {
		return false
	}
	rm.podToWorkload.Set(podID, &podWorkloadBinding{
		wlid:           sharedData.Wlid,
		workloadLabels: maps0.Clone(sharedData.WorkloadLabels),
	})
	return true
}

// unbindPodWorkload forgets the workload of a pod.
func (rm *RuleManager) unbindPodWorkload(podID string) {
	rm.podToWorkload.Delete(podID)
}

// setWorkloadLabels puts the labels of the pod's top-level workload on an alert.
// It leaves the field nil when the pod is its own workload. An owner with no
// labels gives an empty map, which is sent as {}.
func setWorkloadLabels(ruleFailure types.RuleFailure, binding *podWorkloadBinding) {
	if binding == nil || binding.workloadLabels == nil {
		return
	}
	details := ruleFailure.GetRuntimeAlertK8sDetails()
	details.WorkloadLabels = maps0.Clone(binding.workloadLabels)
	ruleFailure.SetRuntimeAlertK8sDetails(details)
}

func (rm *RuleManager) ReportEnrichedEvent(enrichedEvent *events.EnrichedEvent) {
	var index *detectionIndex
	if rm.detections != nil {
		index = rm.detections.active.Load()
	}
	if enrichedEvent.Duplicate && (index == nil || len(index.events) == 0 || !index.events[enrichedEvent.Event.GetEventType()]) {
		return
	}
	rm.enrichEventWithContext(enrichedEvent)

	var profileExists bool
	var details string
	// binding is loaded once per event. Nil outside Kubernetes.
	var binding *podWorkloadBinding
	namespace := enrichedEvent.Event.GetNamespace()
	pod := enrichedEvent.Event.GetPod()

	// Determine workload ID based on the context type
	isK8sContext := enrichedEvent.SourceContext == nil || enrichedEvent.SourceContext.Context() == contextdetection.Kubernetes

	if isK8sContext {
		if pod == "" || namespace == "" {
			return
		}
		podId := utils.CreateK8sPodID(namespace, pod)
		var ok bool
		binding, ok = rm.podToWorkload.Load(podId)
		if !ok {
			return
		}
		details = binding.wlid
	} else {
		// Host or Standalone context: use SourceContext.WorkloadID()
		if enrichedEvent.SourceContext == nil {
			return
		}
		details = enrichedEvent.SourceContext.WorkloadID()
		if details == "" {
			return
		}
	}

	// Retrieve rules based on context: K8s uses pod-based bindings
	var rules []typesv1.Rule
	if enrichedEvent.SourceContext == nil || enrichedEvent.SourceContext.Context() == contextdetection.Kubernetes {
		rules = rm.ruleBindingCache.ListRulesForPod(namespace, pod)
	} else {
		rules = rm.ruleBindingCache.GetRuleCreator().CreateRulesForContext(enrichedEvent.SourceContext.Context())
	}

	if len(rules) == 0 {
		if !enrichedEvent.Duplicate {
			rm.metrics.ReportAlertSuppressed("", "no_rules_for_pod")
		}
		return
	}

	// Rule expressions are selected by the rule event type, which differs from
	// the tracer event type only for forwarded DNS queries ("dnsQuery").
	eventType := utils.RuleEventType(enrichedEvent.Event)

	if enrichedEvent.Duplicate {
		if !index.interested(rules, eventType) {
			return
		}
	} else if !isSupportedEventType(rules, eventType) {
		return
	}

	_, apChecksum, err := profilehelper.GetProjectedContainerProfile(rm.objectCache, enrichedEvent.ContainerID)
	profileExists = err == nil

	// Early exit if monitoring is disabled for this context - skip rule evaluation
	if !rm.isMonitoringEnabledForContext(enrichedEvent.SourceContext) {
		return
	}

	var eventFields prefilter.EventFields
	var evalContext map[string]any
	observations := detectionEvent{observed: make(map[*compiledDetection]bool)}

	for i := range rules {
		// Avoid copying every ordinary rule on high-volume repeats.
		if !rules[i].Enabled || (enrichedEvent.Duplicate && len(rules[i].Detections) == 0) {
			continue
		}
		rule := rules[i]
		var entry *compiledDetection
		if len(rule.Detections) != 0 {
			if index == nil {
				continue
			}
			entry = index.rules[rule.ID]
			if entry == nil || entry.generation != rule.DetectionGeneration || observations.observed[entry] || !entry.matches(eventType, enrichedEvent.Duplicate) {
				continue
			}
		}

		if !RuleAppliesToContext(&rule, enrichedEvent.SourceContext) {
			continue
		}
		if !profileExists && rule.ProfileDependency == armotypes.Required {
			rm.metrics.ReportAlertSuppressed(rule.ID, "profile_incomplete")
			continue
		}

		var ruleExpressions []typesv1.RuleExpression
		if entry == nil {
			ruleExpressions = rm.getRuleExpressions(rule, eventType)
			if len(ruleExpressions) == 0 {
				continue
			}
		}

		// Pre-filter: skip CEL evaluation if parsed parameters exclude this event.
		if rule.Prefilter != nil {
			if !eventFields.Extracted {
				eventFields = extractEventFields(enrichedEvent.Event)
			}
			if rule.Prefilter.ShouldSkip(&eventFields) {
				rm.metrics.ReportRulePrefiltered(rule.ID)
				continue
			}
		}

		if rule.SupportPolicy && rm.validateRulePolicy(rule, enrichedEvent.Event, enrichedEvent.ContainerID) {
			rm.metrics.ReportAlertSuppressed(rule.ID, "policy")
			continue
		}

		var snapshot cel.DetectionSnapshot
		if entry != nil {
			var evaluate bool
			snapshot, evaluate = rm.detections.observe(&observations, entry, enrichedEvent)
			if !evaluate {
				continue
			}
		} else if evalContext == nil {
			evalContext = rm.celEvaluator.CreateEvalContext(enrichedEvent)
		}

		var alert cel.DetectionAlert
		var shouldAlert bool
		startTime := time.Now()
		if entry != nil {
			alert, shouldAlert, err = snapshot.Evaluate()
		} else {
			shouldAlert, err = rm.celEvaluator.EvaluateRuleWithContext(evalContext, eventType, ruleExpressions)
		}
		evaluationTime := time.Since(startTime)
		// Slow-path tracing: only emit a span when evaluation exceeded the threshold.
		// This protects the hot path from unconditional tracing overhead on millions of events/sec.
		// errCtx tracks the spanned context (when a rule.evaluate span fires) so the
		// failure log below inherits its trace_id/span_id — otherwise falls back to rm.ctx.
		errCtx := rm.ctx
		if evaluationTime >= otelsetup.SlowEvalThreshold() {
			evalCtx, span := otelsetup.Tracer().Start(rm.ctx, "rule.evaluate",
				trace.WithAttributes(
					attribute.String("rule.id", rule.ID),
					attribute.String("event.type", string(eventType)),
					attribute.String("container.id", enrichedEvent.ContainerID),
					attribute.Float64("eval.duration_ms", float64(evaluationTime.Milliseconds())),
					attribute.Bool("alert_fired", shouldAlert),
				))
			if err != nil {
				span.SetStatus(codes.Error, err.Error())
			}
			rm.metrics.ReportRuleEvaluationTime(evalCtx, rule.ID, eventType, evaluationTime)
			span.End()
			errCtx = evalCtx
		} else {
			rm.metrics.ReportRuleEvaluationTime(rm.ctx, rule.ID, eventType, evaluationTime)
		}

		if err != nil {
			logger.L().Ctx(errCtx).Error("RuleManager.ReportEnrichedEvent - failed to evaluate rule", helpers.Error(err), helpers.String("rule", rule.ID), helpers.String("eventType", string(eventType)))
			rm.metrics.ReportAlertSuppressed(rule.ID, "eval_error")
			continue
		}

		if shouldAlert {
			state := rule.State
			if eventType == utils.HTTPEventType { // TODO: Manage state evaluation in a better way (this is abuse of the state map, we need a better way to pass payloads from rules.)
				state = rm.evaluateHTTPPayloadState(rule.State, enrichedEvent)
			}
			rm.metrics.ReportRuleAlert(rule.ID)
			var message, uniqueID string
			if entry != nil {
				message, uniqueID = alert.Message, hashStringToMD5(alert.UniqueID)
			} else {
				message, uniqueID, err = rm.getUniqueIdAndMessage(enrichedEvent, rule)
				if err != nil {
					logger.L().Error("RuleManager - failed to get unique ID and message", helpers.Error(err))
					continue
				}
			}

			if shouldCooldown, _ := rm.ruleCooldown.ShouldCooldown(uniqueID, enrichedEvent.ContainerID, rule.ID); shouldCooldown {
				rm.metrics.ReportAlertSuppressed(rule.ID, "cooldown")
				continue
			}

			// Emit OTEL log after cooldown so suppressed alerts are not recorded.
			// Dedup key includes eventType to avoid collapsing distinct alert types.
			dedupKey := rule.ID + "|" + enrichedEvent.ContainerID + "|" + string(eventType)
			rm.alertLogDedupMu.Lock()
			alreadySeen := rm.alertLogDedup.Contains(dedupKey)
			if !alreadySeen {
				rm.alertLogDedup.Add(dedupKey, struct{}{})
			}
			rm.alertLogDedupMu.Unlock()
			if !alreadySeen {
				var image, containerName string
				if enrichable, ok := enrichedEvent.Event.(utils.EnrichEvent); ok {
					image = enrichable.GetContainerImage()
					containerName = enrichable.GetContainer()
				}
				alertCtx, alertSpan := otelsetup.Tracer().Start(rm.ctx, "rule.alert",
					trace.WithAttributes(
						attribute.String("rule.id", rule.ID),
						attribute.String("rule.name", rule.Name),
						attribute.String("k8s.namespace.name", namespace),
						attribute.String("k8s.pod.name", pod),
						attribute.String("container.id", enrichedEvent.ContainerID),
						attribute.String("event.type", string(eventType)),
					))
				otelsetup.EmitAlertLogRecord(alertCtx, otelsetup.AlertLogAttrs{
					RuleID:        rule.ID,
					AlertType:     rule.Name,
					ContainerID:   enrichedEvent.ContainerID,
					ContainerName: containerName,
					Namespace:     namespace,
					PodName:       pod,
					Image:         image,
					EventType:     string(eventType),
				})
				alertSpan.End()
			}

			ruleFailure := rm.ruleFailureCreator.CreateRuleFailure(rule, enrichedEvent, rm.objectCache, message, uniqueID, apChecksum, state)
			if ruleFailure == nil {
				logger.L().Error("RuleManager - failed to create rule failure", helpers.String("rule", rule.Name),
					helpers.String("message", message),
					helpers.String("uniqueID", uniqueID),
					helpers.String("enrichedEvent.EventType", string(eventType)),
				)
				continue
			}

			ruleFailure.SetWorkloadDetails(details)
			setWorkloadLabels(ruleFailure, binding)
			rm.exporter.SendRuleAlert(ruleFailure)
		}
		rm.metrics.ReportRuleProcessed(rule.ID)
	}
}

func (rm *RuleManager) enrichEventWithContext(enrichedEvent *events.EnrichedEvent) {
	// Extract mount namespace ID from the event
	mntnsID := uint64(0)
	if enrichEvent, ok := enrichedEvent.Event.(utils.EnrichEvent); ok {
		mntnsID = enrichEvent.GetMountNsID()
	}
	enrichedEvent.MountNamespaceID = mntnsID

	if mntnsID == 0 {
		return
	}
	if contextInfo, found := rm.mntnsRegistry.Lookup(mntnsID); found {
		enrichedEvent.SourceContext = contextInfo
		if logger.L().GetLevel() == helpers.DebugLevel.String() {
			logger.L().Debug("RuleManager - enriched event with context",
				helpers.String("mntns", strconv.FormatUint(mntnsID, 10)),
				helpers.String("context", string(contextInfo.Context())))
		}
	}
}

func (rm *RuleManager) isMonitoringEnabledForContext(sourceContext contextdetection.ContextInfo) bool {
	if sourceContext == nil {
		// No context information, default to Kubernetes (backward compatible)
		return true
	}

	contextType := sourceContext.Context()
	switch contextType {
	case contextdetection.Host, contextdetection.CI:
		// A CI runner is a host: the host switch turns its rules on or off.
		return rm.cfg.HostMonitoringEnabled
	case contextdetection.Standalone:
		return rm.cfg.StandaloneMonitoringEnabled
	case contextdetection.Kubernetes:
		// Kubernetes monitoring is always enabled (backward compatible)
		return true
	default:
		return true
	}
}

func (rm *RuleManager) HasApplicableRuleBindings(namespace, name string) bool {
	return len(rm.ruleBindingCache.ListRulesForPod(namespace, name)) > 0
}

func (rm *RuleManager) HasFinalApplicationProfile(pod *corev1.Pod) bool {
	for _, c := range utils.GetContainerStatuses(pod.Status) {
		state := rm.objectCache.ContainerProfileCache().GetContainerProfileState(utils.TrimRuntimePrefix(c.ContainerID))
		if state != nil && state.Error == nil {
			return state.Status == helpersv1.Completed && state.Completion == helpersv1.Full
		}
	}
	return false
}

func (rm *RuleManager) IsContainerMonitored(k8sContainerID string) bool {
	return rm.trackedContainers.Contains(k8sContainerID)
}

func (rm *RuleManager) IsPodMonitored(namespace, pod string) bool {
	return rm.podToWorkload.Has(utils.CreateK8sPodID(namespace, pod))
}

func (rm *RuleManager) EvaluatePolicyRulesForEvent(eventType utils.EventType, event utils.K8sEvent) []string {
	results := []string{}

	creator := rm.ruleBindingCache.GetRuleCreator()
	rules := creator.CreateRulePolicyRulesByEventType(eventType)

	enrichedEvent := &events.EnrichedEvent{Event: event}
	var evalContext map[string]any

	for _, rule := range rules {
		// The separate policy pass has no observation or event snapshot.
		if !rule.SupportPolicy || len(rule.Detections) != 0 {
			continue
		}

		ruleExpressions := rm.getRuleExpressions(rule, eventType)
		if len(ruleExpressions) == 0 {
			continue
		}

		if evalContext == nil {
			evalContext = rm.celEvaluator.CreateEvalContext(enrichedEvent)
		}

		startTime := time.Now()
		shouldAlert, err := rm.celEvaluator.EvaluateRuleWithContext(evalContext, eventType, ruleExpressions)
		evaluationTime := time.Since(startTime)
		rm.metrics.ReportRuleEvaluationTime(rm.ctx, rule.ID, eventType, evaluationTime)

		if err != nil {
			logger.L().Ctx(rm.ctx).Error("RuleManager.EvaluatePolicyRulesForEvent - failed to evaluate rule", helpers.Error(err), helpers.String("rule", rule.ID), helpers.String("eventType", string(eventType)))
			continue
		}

		if shouldAlert {
			results = append(results, rule.ID)
		}
	}

	return results
}

func (rm *RuleManager) validateRulePolicy(rule typesv1.Rule, event utils.K8sEvent, containerID string) bool {
	cp, _, err := profilehelper.GetProjectedContainerProfile(rm.objectCache, containerID)
	if err != nil {
		return false
	}

	allowed, err := rm.rulePolicyValidator.Validate(rule.ID, event.(utils.EnrichEvent).GetComm(), cp)
	if err != nil {
		logger.L().Error("RuleManager - failed to validate rule policy", helpers.Error(err))
		return false
	}

	return allowed
}

func (rm *RuleManager) getRuleExpressions(rule typesv1.Rule, eventType utils.EventType) []typesv1.RuleExpression {
	var ruleExpressions []typesv1.RuleExpression
	for _, expression := range rule.Expressions.RuleExpression {
		if string(expression.EventType) == string(eventType) {
			ruleExpressions = append(ruleExpressions, expression)
		}
	}
	return ruleExpressions
}

func (rm *RuleManager) getUniqueIdAndMessage(enrichedEvent *events.EnrichedEvent, rule typesv1.Rule) (string, string, error) {
	message, err := rm.celEvaluator.EvaluateExpression(enrichedEvent, rule.Expressions.Message)
	if err != nil {
		logger.L().Ctx(rm.ctx).Error("RuleManager - failed to evaluate message", helpers.Error(err))
	}
	uniqueID, err := rm.celEvaluator.EvaluateExpression(enrichedEvent, rule.Expressions.UniqueID)
	if err != nil {
		logger.L().Ctx(rm.ctx).Error("RuleManager - failed to evaluate unique ID", helpers.Error(err))
	}

	uniqueID = hashStringToMD5(uniqueID)

	return message, uniqueID, err
}

func isSupportedEventType(rules []typesv1.Rule, eventType utils.EventType) bool {
	for _, rule := range rules {
		for _, expression := range rule.Expressions.RuleExpression {
			if string(expression.EventType) == string(eventType) {
				return true
			}
		}
	}
	return false
}

func hashStringToMD5(str string) string {
	hash := md5.Sum([]byte(str))
	hashString := fmt.Sprintf("%x", hash)
	return hashString
}

func (rm *RuleManager) evaluateHTTPPayloadState(state map[string]any, enrichedEvent *events.EnrichedEvent) map[string]any {
	payloadExpression, ok := state["payload"].(string)
	if !ok || payloadExpression == "" {
		return state
	}

	payloadValue, err := rm.celEvaluator.EvaluateExpression(enrichedEvent, payloadExpression)
	if err != nil {
		logger.L().Error("RuleManager - failed to evaluate http payload expression", helpers.Error(err))
		return state
	}

	stateCopy := cloneState(state)
	stateCopy["payload"] = payloadValue

	return stateCopy
}

// extractEventFields extracts pre-filterable fields from an event.
// Called lazily on first rule with a prefilter — the returned value type is
// reused across all remaining rules.
func extractEventFields(event utils.K8sEvent) prefilter.EventFields {
	f := prefilter.EventFields{Extracted: true}

	switch event.GetEventType() {
	case utils.OpenEventType:
		if e, ok := event.(utils.OpenEvent); ok {
			f.Path = e.GetPath()
		}
	case utils.ExecveEventType:
		if e, ok := event.(utils.ExecEvent); ok {
			f.Path = e.GetExePath()
			f.ParentExePath = e.GetParentExePath()
			f.Comm = e.GetComm()
			f.Pcomm = e.GetPcomm()
		}
	case utils.HTTPEventType:
		if e, ok := event.(utils.HttpEvent); ok {
			f.SetDirection(string(e.GetDirection()))
			f.DstPort = e.GetDstPort()
			if req := e.GetRequest(); req != nil {
				f.SetMethod(req.Method)
			}
		}
	case utils.NetworkEventType:
		if e, ok := event.(utils.NetworkEvent); ok {
			f.DstPort = e.GetDstPort()
			f.PortEligible = true
		}
	case utils.SSHEventType:
		if e, ok := event.(utils.SshEvent); ok {
			f.DstPort = e.GetDstPort()
			f.PortEligible = true
		}
	}

	return f
}

func cloneState(state map[string]any) map[string]any {
	if state == nil {
		return map[string]any{}
	}

	stateCopy := make(map[string]any, len(state))
	maps0.Copy(stateCopy, state)

	return stateCopy
}
