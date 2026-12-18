package exporters

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/kubescape/node-agent/pkg/hostfimsensor"
	"github.com/kubescape/node-agent/pkg/malwaremanager"
	"github.com/kubescape/node-agent/pkg/metricsmanager"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"
	"go.opentelemetry.io/otel"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"

	"github.com/armosec/armoapi-go/armotypes"
)

const (
	defaultTimeout         = 5 * time.Second
	defaultMaxAlertsPerMin = 100
	defaultMethod          = "POST"
	alertsEndpoint         = "/v1/runtimealerts"
	malwareRuleID          = "R3000"
	apiVersion             = "kubescape.io/v1"
	runtimeAlertsKind      = "RuntimeAlerts"
)

type AlertType string

const (
	AlertTypeLimitReached AlertType = "AlertLimitReached"
)

type HTTPKeyValues struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type HTTPExporterConfig struct {
	URL         string          `json:"url"`
	Path        *string         `json:"path,omitempty"`
	QueryParams []HTTPKeyValues `json:"queryParams,omitempty"`
	Headers     []HTTPKeyValues `json:"headers"`
	// TokenFile is a projected service-account token. When set, it is sent as a
	// bearer token to the exporter URL host on every synchronizer-bound post:
	// runtime alerts, node profiles and network streams.
	TokenFile          string `json:"tokenFile"`
	TimeoutSeconds     int    `json:"timeoutSeconds"`
	Method             string `json:"method"`
	MaxAlertsPerMinute int    `json:"maxAlertsPerMinute"`
	// Alert bulking configuration
	EnableAlertBulking bool `json:"enableAlertBulking"`
	BulkMaxAlerts      int  `json:"bulkMaxAlerts"`
	BulkTimeoutSeconds int  `json:"bulkTimeoutSeconds"`
	// Send queue configuration
	BulkSendQueueSize    int `json:"bulkSendQueueSize"`    // Default: 1000
	BulkMaxRetries       int `json:"bulkMaxRetries"`       // Default: 3
	BulkRetryBaseDelayMs int `json:"bulkRetryBaseDelayMs"` // Default: 1000ms
	BulkRetryMaxDelayMs  int `json:"bulkRetryMaxDelayMs"`  // Default: 30000ms
}

type HTTPExporter struct {
	config              HTTPExporterConfig
	host                string
	nodeName            string
	clusterName         string
	clusterUID          string
	httpClient          *http.Client
	alertMetrics        *alertMetrics
	cloudMetadata       *armotypes.CloudMetadata
	bulkManager         *AlertBulkManager
	alertSourcePlatform armotypes.AlertSourcePlatform
	metrics             metricsmanager.MetricsManager
	deliveryMetrics     *deliveryMetrics
	ruleRetries         *ruleAlertRetryQueue
}

type alertMetrics struct {
	sync.Mutex
	count      int
	startTime  time.Time
	isNotified bool
}

type HTTPAlertsList struct {
	Kind       string             `json:"kind"`
	APIVersion string             `json:"apiVersion"`
	Metadata   armotypes.Metadata `json:"metadata"`
	Spec       HTTPAlertsListSpec `json:"spec"`
}

type HTTPAlertsListSpec struct {
	Alerts        []armotypes.RuntimeAlert `json:"alerts"`
	ProcessTree   armotypes.ProcessTree    `json:"processTree"`
	CloudMetadata armotypes.CloudMetadata  `json:"cloudMetadata"`
}

// NewHTTPExporter creates a new HTTPExporter instance
func NewHTTPExporter(config HTTPExporterConfig, clusterName, nodeName string, cloudMetadata *armotypes.CloudMetadata, clusterUID string, alertSourcePlatform armotypes.AlertSourcePlatform, metricsOpt ...metricsmanager.MetricsManager) (*HTTPExporter, error) {
	if err := config.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	var metrics metricsmanager.MetricsManager = metricsmanager.NewMetricsNoop()
	if len(metricsOpt) > 0 && metricsOpt[0] != nil {
		metrics = metricsOpt[0]
	}

	httpClient, err := NewHTTPClient(&config, defaultTimeout)
	if err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	exporter := &HTTPExporter{
		config:              config,
		nodeName:            nodeName,
		clusterName:         clusterName,
		clusterUID:          clusterUID,
		httpClient:          httpClient,
		alertMetrics:        &alertMetrics{},
		cloudMetadata:       cloudMetadata,
		alertSourcePlatform: alertSourcePlatform,
		metrics:             metrics,
		deliveryMetrics:     newDeliveryMetrics(otel.GetMeterProvider().Meter("node-agent")),
	}

	// Initialize bulk manager if bulking is enabled
	if config.EnableAlertBulking {
		bulkManager := NewAlertBulkManager(
			config.BulkMaxAlerts,
			config.BulkTimeoutSeconds,
			config.BulkSendQueueSize,
			config.BulkMaxRetries,
			config.BulkRetryBaseDelayMs,
			config.BulkRetryMaxDelayMs,
			exporter.sendBulkWrapper,
		)
		bulkManager.deliveryMetrics = exporter.deliveryMetrics
		bulkManager.Start()
		exporter.bulkManager = bulkManager
		logger.L().Info("HTTPExporter - alert bulking enabled",
			helpers.Int("maxAlerts", config.BulkMaxAlerts),
			helpers.Int("timeoutSeconds", config.BulkTimeoutSeconds),
			helpers.Int("queueSize", config.BulkSendQueueSize),
			helpers.Int("maxRetries", config.BulkMaxRetries))
	}

	if !config.EnableAlertBulking {
		exporter.ruleRetries = newRuleAlertRetryQueue(exporter)
	}
	return exporter, nil
}

func (config *HTTPExporterConfig) Validate() error {
	if config.URL == "" {
		return fmt.Errorf("URL is required")
	}

	if config.Method == "" {
		config.Method = defaultMethod
	} else if config.Method != "POST" && config.Method != "PUT" {
		return fmt.Errorf("method must be POST or PUT")
	}

	if config.TimeoutSeconds == 0 {
		config.TimeoutSeconds = int(defaultTimeout.Seconds())
	}

	if config.MaxAlertsPerMinute == 0 {
		config.MaxAlertsPerMinute = defaultMaxAlertsPerMin
	}

	if config.Headers == nil {
		config.Headers = []HTTPKeyValues{}
	}

	if config.QueryParams == nil {
		config.QueryParams = []HTTPKeyValues{}
	}

	return nil
}

// SendRuleAlert implements the Exporter interface
func (e *HTTPExporter) SendRuleAlert(failedRule types.RuleFailure) {
	e.deliveryMetrics.recordReceived(alertKindRule, 1)

	// Check if alert limit is reached first
	if admitted, notify := e.admitAlert(); !admitted {
		e.metrics.ReportAlertSuppressed(failedRule.GetRuleId(), "rate_limit")
		if notify {
			ctx, cancel := context.WithTimeout(context.Background(), time.Duration(e.config.TimeoutSeconds)*time.Second)
			defer cancel()
			if err := e.sendAlertLimitReached(ctx); err != nil {
				logger.L().Warning("HTTPExporter.SendRuleAlert - failed to send alert limit", helpers.Error(err))
			}
		}
		return
	}
	e.deliveryMetrics.recordAdmitted(alertKindRule, 1)

	// If bulking is enabled, add to bulk manager
	if e.bulkManager != nil {
		alert := e.createRuleAlert(failedRule)
		e.bulkManager.AddAlert(alert, failedRule.GetRuntimeProcessDetails(), failedRule.GetCloudServices())
		return
	}

	// Send once immediately; retain explicit transient rejections for retry.
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(e.config.TimeoutSeconds)*time.Second)
	defer cancel()

	body, err := e.marshalAlertPayload([]armotypes.RuntimeAlert{e.createRuleAlert(failedRule)}, failedRule.GetRuntimeProcessDetails(), failedRule.GetCloudServices())
	if err != nil {
		e.deliveryMetrics.recordDiscardedKind(alertKindRule, 1, "marshal_failed")
	} else {
		counts := map[string]int{alertKindRule: 1}
		if e.ruleRetries != nil {
			err = e.ruleRetries.sendWithCounts(ctx, body, counts)
		} else {
			err = e.sendHTTPBodyWithCounts(ctx, body, counts)
			if err != nil {
				e.deliveryMetrics.recordDiscardedKind(alertKindRule, 1, "direct_send_failed")
			}
		}
	}

	if err != nil {
		logger.L().Ctx(ctx).Warning("HTTPExporter.SendRuleAlert - failed to send rule alert", helpers.Error(err))
	}
}

// SendMalwareAlert implements the Exporter interface
func (e *HTTPExporter) SendMalwareAlert(malwareResult malwaremanager.MalwareResult) {
	e.deliveryMetrics.recordReceived(alertKindMalware, 1)

	// Check if alert limit is reached first
	if admitted, notify := e.admitAlert(); !admitted {
		e.metrics.ReportAlertSuppressed(malwareRuleID, "rate_limit")
		if notify {
			ctx, cancel := context.WithTimeout(context.Background(), time.Duration(e.config.TimeoutSeconds)*time.Second)
			defer cancel()
			if err := e.sendAlertLimitReached(ctx); err != nil {
				logger.L().Warning("HTTPExporter.SendMalwareAlert - failed to send alert limit", helpers.Error(err))
			}
		}
		return
	}
	e.deliveryMetrics.recordAdmitted(alertKindMalware, 1)

	// If bulking is enabled, add to bulk manager
	if e.bulkManager != nil {
		alert := e.createMalwareAlert(malwareResult)
		e.bulkManager.AddAlert(alert, malwareResult.GetRuntimeProcessDetails(), nil)
		return
	}

	// Otherwise, send immediately (legacy behavior)
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(e.config.TimeoutSeconds)*time.Second)
	defer cancel()

	if err := e.sendMalwareAlertWithContext(ctx, malwareResult); err != nil {
		e.deliveryMetrics.recordDiscardedKind(alertKindMalware, 1, "direct_send_failed")
		logger.L().Warning("HTTPExporter.SendRuleAlert - failed to send malware alert", helpers.Error(err))
	}
}

// SendFimAlerts implements the Exporter interface
func (e *HTTPExporter) SendFimAlerts(fimEvents []hostfimsensor.FimEvent) {
	if len(fimEvents) > 0 {
		e.deliveryMetrics.recordReceived(alertKindFim, len(fimEvents))
		e.deliveryMetrics.recordAdmitted(alertKindFim, len(fimEvents))
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(e.config.TimeoutSeconds)*time.Second)
	defer cancel()

	if err := e.sendFimAlertsWithContext(ctx, fimEvents); err != nil {
		e.deliveryMetrics.recordDiscardedKind(alertKindFim, len(fimEvents), "direct_send_failed")
		logger.L().Ctx(ctx).Warning("HTTPExporter.SendFimAlerts - failed to send FIM alerts", helpers.Error(err))
	}
}

func (e *HTTPExporter) sendMalwareAlertWithContext(ctx context.Context, result malwaremanager.MalwareResult) error {
	alert := e.createMalwareAlert(result)
	return e.sendAlertWithCounts(ctx, alert, result.GetRuntimeProcessDetails(), nil, map[string]int{alertKindMalware: 1})
}

func (e *HTTPExporter) sendFimAlertsWithContext(ctx context.Context, fimEvents []hostfimsensor.FimEvent) error {
	payload := e.createFimAlertPayload(fimEvents)
	var counts map[string]int
	if len(fimEvents) > 0 {
		counts = map[string]int{alertKindFim: len(fimEvents)}
	}
	return e.sendHTTPRequestWithCounts(ctx, payload, counts)
}

type FimEvent struct {
	EventType hostfimsensor.FimEventType `json:"eventType"`
	Path      string                     `json:"path"`
	FileHash  string                     `json:"fileHash"`
	Timestamp time.Time                  `json:"timestamp"`
	Uid       uint32                     `json:"uid"`
	Gid       uint32                     `json:"gid"`
	Mode      uint32                     `json:"mode"`

	// Enhanced fields for richer event context
	FileSize    int64     `json:"fileSize"`
	FileInode   uint64    `json:"fileInode"`
	FileDevice  uint64    `json:"fileDevice"`
	FileMtime   time.Time `json:"fileMtime"`
	FileCtime   time.Time `json:"fileCtime"`
	ProcessPid  uint32    `json:"processPid"`
	ProcessName string    `json:"processName"`
	ProcessArgs []string  `json:"processArgs"`
	HostName    string    `json:"hostName"`
	AgentId     string    `json:"agentId"`
}

type FimEventReport struct {
	Events      []FimEvent `json:"events"`
	Host        string     `json:"host"`
	NodeName    string     `json:"nodeName"`
	ClusterName string     `json:"clusterName"`
	ReportedBy  string     `json:"reportedBy"`
	Timestamp   time.Time  `json:"timestamp"`
}

func (e *HTTPExporter) createFimAlertPayload(fimEvents []hostfimsensor.FimEvent) FimEventReport {
	report := FimEventReport{
		Events:      make([]FimEvent, 0, len(fimEvents)),
		Host:        e.host,
		NodeName:    e.nodeName,
		ClusterName: e.clusterName,
		ReportedBy:  "kubescape-node-agent",
		Timestamp:   time.Now(),
	}
	for _, event := range fimEvents {
		report.Events = append(report.Events, FimEvent{
			EventType:   event.GetEventType(),
			Path:        event.GetPath(),
			FileHash:    event.GetFileHash(),
			Timestamp:   event.GetTimestamp(),
			Uid:         event.GetUid(),
			Gid:         event.GetGid(),
			Mode:        event.GetMode(),
			FileSize:    event.GetFileSize(),
			FileInode:   event.GetFileInode(),
			FileDevice:  event.GetFileDevice(),
			FileMtime:   event.GetFileMtime(),
			FileCtime:   event.GetFileCtime(),
			ProcessPid:  event.GetProcessPid(),
			ProcessName: event.GetProcessName(),
			ProcessArgs: event.GetProcessArgs(),
			HostName:    event.GetHostName(),
			AgentId:     event.GetAgentId(),
		})
	}

	return report
}

func (e *HTTPExporter) createRuleAlert(failedRule types.RuleFailure) armotypes.RuntimeAlert {
	k8sDetails := failedRule.GetRuntimeAlertK8sDetails()
	k8sDetails.NodeName = e.nodeName
	k8sDetails.ClusterName = e.clusterName
	k8sDetails.ClusterUID = e.clusterUID

	httpDetails := failedRule.GetHttpRuleAlert()
	httpDetails.SourcePodInfo.ClusterName = e.clusterName
	httpDetails.SourcePodInfo.ClusterUID = e.clusterUID

	return armotypes.RuntimeAlert{
		Message:                failedRule.GetRuleAlert().RuleDescription,
		HostName:               e.host,
		AlertType:              failedRule.GetAlertType(),
		AlertSourcePlatform:    e.alertSourcePlatform,
		BaseRuntimeAlert:       failedRule.GetBaseRuntimeAlert(),
		RuntimeAlertK8sDetails: k8sDetails,
		RuleAlert:              failedRule.GetRuleAlert(),
		RuleID:                 failedRule.GetRuleId(),
		IsTriggerAlert:         failedRule.GetIsTriggerAlert(),
		HttpRuleAlert:          httpDetails,
		CI:                     failedRule.GetCI(),
	}
}

func (e *HTTPExporter) createMalwareAlert(result malwaremanager.MalwareResult) armotypes.RuntimeAlert {
	k8sDetails := result.GetRuntimeAlertK8sDetails()
	k8sDetails.NodeName = e.nodeName
	k8sDetails.ClusterName = e.clusterName
	k8sDetails.ClusterUID = e.clusterUID

	return armotypes.RuntimeAlert{
		Message:                fmt.Sprintf("Malware detected: %s", result.GetBasicRuntimeAlert().AlertName),
		HostName:               e.host,
		AlertType:              armotypes.AlertTypeMalware,
		AlertSourcePlatform:    e.alertSourcePlatform,
		BaseRuntimeAlert:       result.GetBasicRuntimeAlert(),
		RuntimeAlertK8sDetails: k8sDetails,
		MalwareAlert:           result.GetMalwareRuntimeAlert(),
		RuleID:                 malwareRuleID,
	}
}

func (e *HTTPExporter) sendAlert(ctx context.Context, alert armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string) error {
	return e.sendAlertWithCounts(ctx, alert, processTree, cloudServices, nil)
}

func (e *HTTPExporter) sendAlertWithCounts(ctx context.Context, alert armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string, kindCounts map[string]int) error {
	body, err := e.marshalAlertPayload([]armotypes.RuntimeAlert{alert}, processTree, cloudServices)
	if err != nil {
		return err
	}
	return e.sendHTTPBodyWithCounts(ctx, body, kindCounts)
}

func marshalHTTPPayload(payload any) ([]byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal payload: %w", err)
	}
	return body, nil
}

func (e *HTTPExporter) marshalAlertPayload(alerts []armotypes.RuntimeAlert, tree armotypes.ProcessTree, services []string) ([]byte, error) {
	return marshalHTTPPayload(e.createAlertPayload(alerts, tree, services))
}

func (e *HTTPExporter) createAlertPayload(alertList []armotypes.RuntimeAlert, processTree armotypes.ProcessTree, cloudServices []string) HTTPAlertsList {
	cloudMetadata := e.getCloudMetadata(cloudServices)

	var name string
	var namespace string
	if len(alertList) > 0 {
		name = alertList[0].PodName
		namespace = alertList[0].PodNamespace
	}
	return HTTPAlertsList{
		Kind:       runtimeAlertsKind,
		APIVersion: apiVersion,
		Metadata: armotypes.Metadata{
			Name:      name,
			Namespace: namespace,
		},
		Spec: HTTPAlertsListSpec{
			Alerts:        alertList,
			ProcessTree:   processTree,
			CloudMetadata: cloudMetadata,
		},
	}
}

func (e *HTTPExporter) getCloudMetadata(cloudServices []string) armotypes.CloudMetadata {
	if e.cloudMetadata == nil {
		return armotypes.CloudMetadata{}
	}

	metadata := *e.cloudMetadata
	metadata.Services = cloudServices
	return metadata
}

func (e *HTTPExporter) sendHTTPRequest(ctx context.Context, payload any) error {
	return e.sendHTTPRequestWithCounts(ctx, payload, nil)
}

func (e *HTTPExporter) sendHTTPRequestWithCounts(ctx context.Context, payload any, kindCounts map[string]int) error {
	body, err := marshalHTTPPayload(payload)
	if err != nil {
		return err
	}

	return e.sendHTTPBodyWithCounts(ctx, body, kindCounts)
}

func (e *HTTPExporter) sendHTTPBody(ctx context.Context, body []byte) error {
	return e.sendHTTPBodyWithCounts(ctx, body, nil)
}

func (e *HTTPExporter) sendHTTPBodyWithCounts(ctx context.Context, body []byte, kindCounts map[string]int) error {
	started := time.Now()
	var url string
	if e.config.Path != nil {
		url = fmt.Sprintf("%s%s", e.config.URL, *e.config.Path)
	} else {
		url = e.config.URL + alertsEndpoint
	}

	if len(e.config.QueryParams) > 0 {
		var queryParamList []string
		for _, queryParam := range e.config.QueryParams {
			if queryParam.Value == "<env>" {
				envKey := strings.ReplaceAll(strings.ToUpper(queryParam.Key), "-", "_")
				queryParam.Value = os.Getenv(envKey)
				if queryParam.Value == "" {
					logger.L().Warning("HTTPExporter.sendHTTPRequest - query param value is empty", helpers.String("key", queryParam.Key))
					continue
				}
			}
			queryParamList = append(queryParamList, fmt.Sprintf("%s=%s", queryParam.Key, queryParam.Value))
		}
		url = fmt.Sprintf("%s?%s", url, strings.Join(queryParamList, "&"))
	}

	req, err := http.NewRequestWithContext(ctx,
		e.config.Method,
		url,
		bytes.NewReader(body))
	if err != nil {
		e.deliveryMetrics.recordHTTP(ctx, kindCounts, "request_build_error", 0, time.Since(started))
		return fmt.Errorf("failed to create request: %w", err)
	}

	for _, header := range e.config.Headers {
		if header.Value == "<env>" {
			envKey := strings.ReplaceAll(strings.ToUpper(header.Key), "-", "_")
			header.Value = os.Getenv(envKey)
			if header.Value == "" {
				logger.L().Warning("HTTPExporter.sendHTTPRequest - header value is empty", helpers.String("key", header.Key))
				continue
			}
		}
		req.Header.Set(header.Key, header.Value)
	}

	resp, err := e.httpClient.Do(req)
	if err != nil {
		e.deliveryMetrics.recordHTTP(ctx, kindCounts, "transport_error", 0, time.Since(started))
		return fmt.Errorf("failed to send request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)); err != nil {
			logger.L().Debug("HTTPExporter - failed to drain rejection body", helpers.Error(err))
		}
		e.deliveryMetrics.recordHTTP(ctx, kindCounts, "http_error", resp.StatusCode, time.Since(started))
		return &httpRejection{status: resp.StatusCode, retryAfter: resp.Header.Get("Retry-After")}
	}

	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		logger.L().Debug("HTTPExporter.sendHTTPRequest - failed to drain response body", helpers.Error(err))
	}

	e.deliveryMetrics.recordHTTP(ctx, kindCounts, "accepted", resp.StatusCode, time.Since(started))
	return nil
}

// admitAlert applies the per-minute alert limit to one send.
//
// It returns admitted=false for every send past the limit inside the current
// minute, and notify=true only for the first one.
//
// The previous version returned a single value that combined both decisions,
// which made it stop limiting after the first drop: the notified flag cleared the
// condition, so the limiter dropped one alert per minute and let every later one
// through. A limit of zero or less means no limit; the constructor already
// replaces a zero with a default, so this only guards a hand-built exporter.
func (e *HTTPExporter) admitAlert() (admitted bool, notify bool) {
	e.alertMetrics.Lock()
	defer e.alertMetrics.Unlock()

	if e.config.MaxAlertsPerMinute <= 0 {
		return true, false
	}

	if e.alertMetrics.startTime.IsZero() || time.Since(e.alertMetrics.startTime) > time.Minute {
		e.resetAlertMetrics()
	}

	e.alertMetrics.count++
	if e.alertMetrics.count <= e.config.MaxAlertsPerMinute {
		return true, false
	}

	if !e.alertMetrics.isNotified {
		e.alertMetrics.isNotified = true
		return false, true
	}
	return false, false
}

func (e *HTTPExporter) resetAlertMetrics() {
	e.alertMetrics.startTime = time.Now()
	e.alertMetrics.count = 0
	e.alertMetrics.isNotified = false
}

// sendAlertLimitReached sends the one "limit reached" notice per window. The
// notified flag is set by admitAlert, which is where that decision is made.
func (e *HTTPExporter) sendAlertLimitReached(ctx context.Context) error {
	alert := armotypes.RuntimeAlert{
		Message:             "Alert limit reached",
		HostName:            e.host,
		AlertType:           armotypes.AlertTypeRule,
		AlertSourcePlatform: e.alertSourcePlatform,
		AlertName:           string(AlertTypeLimitReached),
		// Severity:       ruleengine.RulePrioritySystemIssue,
		FixSuggestions: "Check logs for more information",
		NodeName:       e.nodeName,
		ClusterName:    e.clusterName,
	}

	e.alertMetrics.Lock()
	alerts, since := e.alertMetrics.count, e.alertMetrics.startTime
	e.alertMetrics.Unlock()

	logger.L().Ctx(ctx).Warning("Alert limit reached",
		helpers.Int("alerts", alerts),
		helpers.String("since", since.Format(time.RFC3339)))

	body, err := e.marshalAlertPayload([]armotypes.RuntimeAlert{alert}, armotypes.ProcessTree{}, nil)
	if err != nil {
		return err
	}
	if e.ruleRetries != nil {
		return e.ruleRetries.send(ctx, body)
	}
	return e.sendHTTPBody(ctx, body)
}

// Close cancels pending rule retries and stops the bulk manager, flushing its bulks.
func (e *HTTPExporter) Close() error {
	if e.ruleRetries != nil {
		e.ruleRetries.close()
	}
	if e.bulkManager != nil {
		e.bulkManager.Stop()
	}
	return nil
}

// FlushContainerAlerts flushes alerts for a specific container immediately
// This should be called when a container stops
func (e *HTTPExporter) FlushContainerAlerts(containerID string) {
	if e.bulkManager != nil {
		e.bulkManager.FlushContainer(containerID)
	}
}
