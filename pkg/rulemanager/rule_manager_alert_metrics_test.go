package rulemanager

import (
	"context"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/contextdetection"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/metricsmanager"
	"github.com/kubescape/node-agent/pkg/objectcache"
	"github.com/kubescape/node-agent/pkg/rulemanager/rulecooldown"
	typesv1 "github.com/kubescape/node-agent/pkg/rulemanager/types/v1"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type alertMetricCall struct {
	ruleID string
	reason string
	labels metricsmanager.AlertLabels
}

type recordingAlertMetrics struct {
	metricsmanager.MetricsMock
	alerts     []alertMetricCall
	suppressed []alertMetricCall
}

func (m *recordingAlertMetrics) ReportRuleAlert(ruleID string, labels metricsmanager.AlertLabels) {
	m.alerts = append(m.alerts, alertMetricCall{ruleID: ruleID, labels: labels})
}

func (m *recordingAlertMetrics) ReportAlertSuppressed(ruleID, reason string, labels metricsmanager.AlertLabels) {
	m.suppressed = append(m.suppressed, alertMetricCall{ruleID: ruleID, reason: reason, labels: labels})
}

type ecsContainerEvent struct {
	utils.StructEvent
	ecsContainer string
}

func (e *ecsContainerEvent) GetEcsContainerName() string { return e.ecsContainer }

func TestReportEnrichedEventForwardsAlertLabels(t *testing.T) {
	newRM := func(rules []typesv1.Rule, cooldownCfg rulecooldown.RuleCooldownConfig, metrics metricsmanager.MetricsManager) *RuleManager {
		rm := &RuleManager{
			ctx:                context.Background(),
			cfg:                config.Config{HostMonitoringEnabled: true, StandaloneMonitoringEnabled: true},
			ruleBindingCache:   &profileGateBindings{rules: rules},
			objectCache:        &stateObjectCacheFake{cpc: &profileGateCache{profile: &objectcache.ProjectedContainerProfile{}}},
			celEvaluator:       &profileGateEvaluator{},
			exporter:           &profileGateExporter{},
			metrics:            metrics,
			ruleCooldown:       rulecooldown.NewRuleCooldown(cooldownCfg),
			alertLogDedup:      expirable.NewLRU[string, struct{}](4, nil, 0),
			ruleFailureCreator: profileGateFailureCreator{},
		}
		rm.podToWorkload.Set("prod/web-0", &podWorkloadBinding{wlid: "workload"})
		return rm
	}

	execRule := typesv1.Rule{
		ID:                "R1001",
		Name:              "TestRule",
		Enabled:           true,
		ProfileDependency: armotypes.Optional,
		Tags:              []string{"context:host", "context:container", "context:ecs"},
		Expressions: typesv1.RuleExpressions{
			RuleExpression: []typesv1.RuleExpression{{EventType: utils.ExecveEventType, Expression: "true"}},
		},
	}

	t.Run("kubernetes alert and cooldown suppression include namespace and container", func(t *testing.T) {
		metrics := &recordingAlertMetrics{}
		rm := newRM([]typesv1.Rule{execRule}, rulecooldown.RuleCooldownConfig{
			CooldownDuration:   time.Minute,
			CooldownAfterCount: 1,
			OnProfileFailure:   true,
			MaxSize:            16,
		}, metrics)

		ev := &events.EnrichedEvent{
			ContainerID:   "cid-1",
			SourceContext: profileGateContext(contextdetection.Kubernetes),
			Event: &utils.StructEvent{
				EventType: utils.ExecveEventType,
				Namespace: "prod",
				Pod:       "web-0",
				Container: "api",
			},
		}

		rm.ReportEnrichedEvent(ev)
		rm.ReportEnrichedEvent(ev)

		wantLabels := metricsmanager.AlertLabels{Namespace: "prod", Container: "api"}
		require.Len(t, metrics.alerts, 2)
		assert.Equal(t, alertMetricCall{ruleID: "R1001", labels: wantLabels}, metrics.alerts[0])
		require.Equal(t, []alertMetricCall{{ruleID: "R1001", reason: "cooldown", labels: wantLabels}}, metrics.suppressed)
	})

	t.Run("profile incomplete suppression includes namespace and container", func(t *testing.T) {
		metrics := &recordingAlertMetrics{}
		reqRule := execRule
		reqRule.ProfileDependency = armotypes.Required
		rm := newRM([]typesv1.Rule{reqRule}, rulecooldown.RuleCooldownConfig{Disabled: true, MaxSize: 16}, metrics)
		rm.objectCache = &stateObjectCacheFake{cpc: &profileGateCache{profile: nil}}

		rm.ReportEnrichedEvent(&events.EnrichedEvent{
			ContainerID:   "cid-missing",
			SourceContext: profileGateContext(contextdetection.Kubernetes),
			Event: &utils.StructEvent{
				EventType: utils.ExecveEventType,
				Namespace: "prod",
				Pod:       "web-0",
				Container: "api",
			},
		})

		require.Empty(t, metrics.alerts)
		require.Equal(t, []alertMetricCall{{
			ruleID: "R1001",
			reason: "profile_incomplete",
			labels: metricsmanager.AlertLabels{Namespace: "prod", Container: "api"},
		}}, metrics.suppressed)
	})

	t.Run("no rules suppression carries namespace and container", func(t *testing.T) {
		metrics := &recordingAlertMetrics{}
		rm := newRM(nil, rulecooldown.RuleCooldownConfig{Disabled: true, MaxSize: 16}, metrics)

		rm.ReportEnrichedEvent(&events.EnrichedEvent{
			ContainerID:   "cid-2",
			SourceContext: profileGateContext(contextdetection.Kubernetes),
			Event: &utils.StructEvent{
				EventType: utils.ExecveEventType,
				Namespace: "prod",
				Pod:       "web-0",
				Container: "worker",
			},
		})

		require.Equal(t, []alertMetricCall{{
			ruleID: "",
			reason: "no_rules_for_pod",
			labels: metricsmanager.AlertLabels{Namespace: "prod", Container: "worker"},
		}}, metrics.suppressed)
	})

	t.Run("host context emits empty namespace and container", func(t *testing.T) {
		metrics := &recordingAlertMetrics{}
		rm := newRM([]typesv1.Rule{execRule}, rulecooldown.RuleCooldownConfig{Disabled: true, MaxSize: 16}, metrics)

		rm.ReportEnrichedEvent(&events.EnrichedEvent{
			ContainerID:   "host",
			SourceContext: profileGateContext(contextdetection.Host),
			Event:         &utils.StructEvent{EventType: utils.ExecveEventType},
		})

		require.Equal(t, []alertMetricCall{{
			ruleID: "R1001",
			labels: metricsmanager.AlertLabels{},
		}}, metrics.alerts)
	})

	t.Run("ecs fallback uses GetEcsContainerName when Container is empty", func(t *testing.T) {
		metrics := &recordingAlertMetrics{}
		rm := newRM([]typesv1.Rule{execRule}, rulecooldown.RuleCooldownConfig{Disabled: true, MaxSize: 16}, metrics)

		rm.ReportEnrichedEvent(&events.EnrichedEvent{
			ContainerID:   "ecs-cid",
			SourceContext: profileGateContext(contextdetection.ECS),
			Event: &ecsContainerEvent{
				StructEvent:  utils.StructEvent{EventType: utils.ExecveEventType},
				ecsContainer: "ecs-worker",
			},
		})

		require.Equal(t, []alertMetricCall{{
			ruleID: "R1001",
			labels: metricsmanager.AlertLabels{Namespace: "", Container: "ecs-worker"},
		}}, metrics.alerts)
	})
}
