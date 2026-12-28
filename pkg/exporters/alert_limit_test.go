package exporters

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	mmtypes "github.com/kubescape/node-agent/pkg/malwaremanager/v1/types"
	"github.com/kubescape/node-agent/pkg/metricsmanager"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The alert limit used to stop limiting after its first drop: the notified flag
// cleared the condition, so the exporter dropped one alert per minute and sent
// every later one. This pins the fixed behaviour — once the limit is spent, every
// further alert in the window is dropped, and the notice is decided once.
func TestAlertLimitKeepsLimitingAfterTheFirstDrop(t *testing.T) {
	e := &HTTPExporter{
		config:       HTTPExporterConfig{MaxAlertsPerMinute: 1},
		alertMetrics: &alertMetrics{},
	}

	admitted, notify := e.admitAlert()
	assert.True(t, admitted, "the first alert is inside the limit")
	assert.False(t, notify)

	admitted, notify = e.admitAlert()
	assert.False(t, admitted, "the second alert is past the limit")
	assert.True(t, notify, "and it triggers the one notice")

	for i := range 5 {
		admitted, notify = e.admitAlert()
		assert.False(t, admitted, "alert %d must stay dropped inside the window", i+3)
		assert.False(t, notify, "the notice is sent once per window")
	}
}

// A new window admits alerts again.
func TestAlertLimitResetsWithTheWindow(t *testing.T) {
	e := &HTTPExporter{
		config:       HTTPExporterConfig{MaxAlertsPerMinute: 1},
		alertMetrics: &alertMetrics{},
	}

	_, _ = e.admitAlert()
	admitted, _ := e.admitAlert()
	assert.False(t, admitted)

	e.alertMetrics.Lock()
	e.alertMetrics.startTime = time.Now().Add(-2 * time.Minute)
	e.alertMetrics.Unlock()

	admitted, _ = e.admitAlert()
	assert.True(t, admitted, "a new window must admit alerts again")
}

// A limit of zero or less means no limit. The constructor replaces a zero with a
// default, so this guards the hand-built case only.
func TestAlertLimitZeroMeansNoLimit(t *testing.T) {
	e := &HTTPExporter{
		config:       HTTPExporterConfig{MaxAlertsPerMinute: 0},
		alertMetrics: &alertMetrics{},
	}
	for i := range 10 {
		admitted, notify := e.admitAlert()
		assert.True(t, admitted, "alert %d must be admitted when there is no limit", i)
		assert.False(t, notify)
	}
}

// The decision is taken under one mutex, so concurrent senders must never admit
// more than the limit inside a window. Run with -race.
func TestAlertLimitUnderConcurrentSenders(t *testing.T) {
	const limit = 50
	e := &HTTPExporter{
		config:       HTTPExporterConfig{MaxAlertsPerMinute: limit},
		alertMetrics: &alertMetrics{},
	}

	var admitted, notified atomic.Int64
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			for range 20 {
				ok, notify := e.admitAlert()
				if ok {
					admitted.Add(1)
				}
				if notify {
					notified.Add(1)
				}
			}
		})
	}
	wg.Wait()

	assert.Equal(t, int64(limit), admitted.Load(), "exactly the limit must be admitted")
	assert.Equal(t, int64(1), notified.Load(), "the notice must be decided once")
}

type recordingRateLimitMetrics struct {
	metricsmanager.MetricsMock
	suppressed []struct {
		ruleID, reason string
		labels         metricsmanager.AlertLabels
	}
}

func (m *recordingRateLimitMetrics) ReportAlertSuppressed(ruleID, reason string, labels metricsmanager.AlertLabels) {
	m.suppressed = append(m.suppressed, struct {
		ruleID, reason string
		labels         metricsmanager.AlertLabels
	}{ruleID: ruleID, reason: reason, labels: labels})
}

type ecsRateLimitEvent struct {
	utils.StructEvent
	ecsContainer string
}

func (e *ecsRateLimitEvent) GetEcsContainerName() string { return e.ecsContainer }

func TestRateLimitForwardsAlertMetricLabels(t *testing.T) {
	rec := &recordingRateLimitMetrics{}
	e, err := NewHTTPExporter(HTTPExporterConfig{
		URL:                "http://127.0.0.1:1",
		MaxAlertsPerMinute: 1,
	}, "", "", nil, "", armotypes.AlertSourcePlatformK8sAgent, rec)
	require.NoError(t, err)

	// Exhaust the window and mark the rate-limit alert as already sent so
	// subsequent Send* calls report metrics without attempting an HTTP send.
	e.alertMetrics.Lock()
	e.alertMetrics.count = 1
	e.alertMetrics.startTime = time.Now()
	e.alertMetrics.isNotified = true
	e.alertMetrics.Unlock()

	e.SendRuleAlert(&types.GenericRuleFailure{
		RuleID: "R1001",
		RuntimeAlertK8sDetails: armotypes.RuntimeAlertK8sDetails{
			PodNamespace:  "payments",
			ContainerName: "checkout",
		},
	})
	e.SendRuleAlert(&types.GenericRuleFailure{
		RuleID:       "R1002",
		TriggerEvent: &ecsRateLimitEvent{ecsContainer: "ecs-rule-worker"},
	})
	e.SendMalwareAlert(&mmtypes.GenericMalwareResult{
		RuntimeAlertK8sDetails: armotypes.RuntimeAlertK8sDetails{
			Namespace:     "security",
			ContainerName: "scanner",
		},
	})
	e.SendMalwareAlert(&mmtypes.GenericMalwareResult{
		TriggerEvent: &ecsRateLimitEvent{ecsContainer: "ecs-malware-worker"},
	})

	require.Len(t, rec.suppressed, 4)
	assert.Equal(t, "R1001", rec.suppressed[0].ruleID)
	assert.Equal(t, "rate_limit", rec.suppressed[0].reason)
	assert.Equal(t, metricsmanager.AlertLabels{Namespace: "payments", Container: "checkout"}, rec.suppressed[0].labels)

	assert.Equal(t, "R1002", rec.suppressed[1].ruleID)
	assert.Equal(t, "rate_limit", rec.suppressed[1].reason)
	assert.Equal(t, metricsmanager.AlertLabels{Container: "ecs-rule-worker"}, rec.suppressed[1].labels)

	assert.Equal(t, malwareRuleID, rec.suppressed[2].ruleID)
	assert.Equal(t, "rate_limit", rec.suppressed[2].reason)
	assert.Equal(t, metricsmanager.AlertLabels{Namespace: "security", Container: "scanner"}, rec.suppressed[2].labels)

	assert.Equal(t, malwareRuleID, rec.suppressed[3].ruleID)
	assert.Equal(t, "rate_limit", rec.suppressed[3].reason)
	assert.Equal(t, metricsmanager.AlertLabels{Container: "ecs-malware-worker"}, rec.suppressed[3].labels)
}
