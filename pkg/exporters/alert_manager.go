package exporters

// here we will have the functionality to export the alerts to the alert manager
// Path: pkg/exporters/alert_manager.go

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/cenkalti/backoff/v5"
	httptransport "github.com/go-openapi/runtime/client"
	"github.com/go-openapi/strfmt"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/hostfimsensor"
	"github.com/kubescape/node-agent/pkg/malwaremanager"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/prometheus/alertmanager/api/v2/client"
	"github.com/prometheus/alertmanager/api/v2/client/alert"
	"github.com/prometheus/alertmanager/api/v2/models"
)

// TODO: Add missing fields.

type AlertManagerExporter struct {
	Host     string
	NodeName string
	client   *client.AlertmanagerAPI
}

func InitAlertManagerExporter(alertManagerURL string) *AlertManagerExporter {
	// Create a new alertManager client
	cfg, err := alertManagerTransportConfig(alertManagerURL)
	if err != nil {
		logger.L().Error("InitAlertManagerExporter - alertmanager exporter disabled", helpers.Error(err))
		return nil
	}
	// Leave 3xx responses to the generated client, which only accepts 200.
	// Following a redirect can turn an alert POST into a GET or forward its body.
	transport := httptransport.NewWithClient(cfg.Host, cfg.BasePath, cfg.Schemes, &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	})
	amClient := client.New(transport, nil)
	hostName, err := os.Hostname()
	if err != nil {
		panic(fmt.Sprintf("failed to get hostname: %v", err))
	}

	return &AlertManagerExporter{
		client:   amClient,
		Host:     hostName,
		NodeName: os.Getenv("NODE_NAME"),
	}
}

// alertManagerTransportConfig accepts "host:port" and "http(s)://host:port[/prefix]".
// The client takes the host, the path and the scheme separately.
func alertManagerTransportConfig(alertManagerURL string) (*client.TransportConfig, error) {
	if !strings.Contains(alertManagerURL, "://") {
		if strings.HasPrefix(alertManagerURL, "[") {
			// The IPv6 zone of a host:port is raw, "[fe80::1%eth0]:9093" or "[fe80::1%25]:9093".
			// A URL must escape its percent sign.
			alertManagerURL = strings.Replace(alertManagerURL, "%", "%25", 1)
		}
		alertManagerURL = "http://" + alertManagerURL
	}
	u, err := url.Parse(alertManagerURL)
	if err != nil {
		// The parse error repeats the value, which can hold a password.
		return nil, errors.New("alertmanager URL must be host:port or http(s)://host:port[/prefix]")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("alertmanager URL scheme must be http or https, got %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, errors.New("alertmanager URL must contain a host")
	}
	if u.User != nil {
		// The client would drop it, so every request would arrive without credentials.
		return nil, errors.New("alertmanager URL must not contain a user or a password")
	}
	if strings.ContainsAny(u.Path, "%?#") || strings.Contains(strings.ToLower(u.EscapedPath()), "%2f") {
		// The client parses the decoded path a second time, so requests would fail or go to another path.
		return nil, errors.New("alertmanager URL path must not contain an encoded %, ?, # or /")
	}
	return client.DefaultTransportConfig().
		WithHost(u.Host).
		WithBasePath(path.Join("/", u.Path, client.DefaultBasePath)).
		WithSchemes([]string{u.Scheme}), nil
}

func (ame *AlertManagerExporter) SendRuleAlert(failedRule types.RuleFailure) {
	profileMetadata := failedRule.GetBaseRuntimeAlert().ProfileMetadata
	failOnProfile := false
	completedStatus := ""
	if profileMetadata != nil {
		failOnProfile = profileMetadata.FailOnProfile
		completedStatus = profileMetadata.Status
	}

	trace, err := traceToString(failedRule.GetBaseRuntimeAlert().Trace)
	if err != nil {
		logger.L().Debug("AlertManagerExporter.SendRuleAlert - converting trace to string", helpers.Error(err), helpers.Interface("trace", failedRule.GetBaseRuntimeAlert().Trace))
		trace = ""
	}

	var processTree armotypes.Process
	operation := func() (*armotypes.Process, error) {
		processTree = failedRule.GetRuntimeProcessDetails().ProcessTree
		process := utils.GetProcessFromProcessTree(&processTree, failedRule.GetBaseRuntimeAlert().InfectedPID)
		if process == nil {
			return nil, errors.New("not found")
		}
		return process, nil
	}
	process, err := backoff.Retry(context.TODO(), operation, backoff.WithBackOff(backoff.NewExponentialBackOff()), backoff.WithMaxElapsedTime(30*time.Second))
	if err != nil {
		logger.L().Warning("AlertManagerExporter.SendRuleAlert - failed to get process from process tree", helpers.String("trace", trace), helpers.Int("pid", int(failedRule.GetBaseRuntimeAlert().InfectedPID)))
		return
	}
	var uid, gid uint32
	if process.Uid != nil {
		uid = *process.Uid
	}
	if process.Gid != nil {
		gid = *process.Gid
	}
	query := url.Values{}
	query.Set("AlertMessage", failedRule.GetRuleAlert().RuleDescription)
	query.Set("AlertRuleName", failedRule.GetBaseRuntimeAlert().AlertName)
	query.Set("AlertRuleID", failedRule.GetRuleId())
	query.Set("AlertFix", failedRule.GetBaseRuntimeAlert().FixSuggestions)
	query.Set("AlertNamespace", failedRule.GetRuntimeAlertK8sDetails().Namespace)
	query.Set("AlertPod", failedRule.GetRuntimeAlertK8sDetails().PodName)
	query.Set("AlertContainer", failedRule.GetRuntimeAlertK8sDetails().ContainerName)
	query.Set("AlertProcess", fmt.Sprintf("%s (%d)", process.Comm, process.PID))
	sourceUrl := "https://armosec.github.io/kubecop/alertviewer/?" + query.Encode()
	summary := fmt.Sprintf("Rule '%s' in '%s' namespace '%s' failed", failedRule.GetBaseRuntimeAlert().AlertName, failedRule.GetRuntimeAlertK8sDetails().PodName, failedRule.GetRuntimeAlertK8sDetails().Namespace)
	myAlert := models.PostableAlert{
		StartsAt: strfmt.DateTime(time.Now()),
		EndsAt:   strfmt.DateTime(time.Now().Add(time.Hour)),
		Annotations: map[string]string{
			"title":       summary,
			"summary":     summary,
			"message":     failedRule.GetRuleAlert().RuleDescription,
			"description": failedRule.GetRuleAlert().RuleDescription,
			"fix":         failedRule.GetBaseRuntimeAlert().FixSuggestions,
		},
		GeneratorURL: strfmt.URI(sourceUrl),
		Labels: map[string]string{
			"alertname":         "KubescapeRuleViolated",
			"rule_name":         failedRule.GetBaseRuntimeAlert().AlertName,
			"rule_id":           failedRule.GetRuleId(),
			"container_id":      failedRule.GetRuntimeAlertK8sDetails().ContainerID,
			"container_name":    failedRule.GetRuntimeAlertK8sDetails().ContainerName,
			"namespace":         failedRule.GetRuntimeAlertK8sDetails().Namespace,
			"pod_name":          failedRule.GetRuntimeAlertK8sDetails().PodName,
			"pod_uid":           failedRule.GetRuntimeAlertK8sDetails().PodUID,
			"workload_uid":      failedRule.GetRuntimeAlertK8sDetails().WorkloadUID,
			"host":              ame.Host,
			"node_name":         ame.NodeName,
			"severity":          strconv.Itoa(failedRule.GetBaseRuntimeAlert().Severity),
			"pid":               fmt.Sprintf("%d", process.PID),
			"ppid":              fmt.Sprintf("%d", process.PPID),
			"pcomm":             process.Pcomm,
			"comm":              process.Comm,
			"uid":               strconv.FormatUint(uint64(uid), 10),
			"gid":               strconv.FormatUint(uint64(gid), 10),
			"trace":             trace,
			"fail_on_profile":   fmt.Sprintf("%t", failOnProfile),
			"profile_status":    completedStatus,
			"processtree_depth": fmt.Sprintf("%d", utils.CalculateProcessTreeDepth(&processTree)),
		},
	}

	// Send the alert
	params := alert.NewPostAlertsParams().WithContext(context.Background()).WithAlerts(models.PostableAlerts{&myAlert})
	isOK, err := ame.client.Alert.PostAlerts(params)
	if err != nil {
		logger.L().Ctx(context.Background()).Warning("AlertManagerExporter.SendRuleAlert - error sending alert", helpers.Error(err))
		return
	}
	if isOK == nil {
		logger.L().Ctx(context.Background()).Warning("AlertManagerExporter.SendRuleAlert - alert was not sent successfully")
		return
	}
}

func (ame *AlertManagerExporter) SendMalwareAlert(malwareResult malwaremanager.MalwareResult) {
	summary := fmt.Sprintf("Malware '%s' detected in namespace '%s' pod '%s' description '%s'", malwareResult.GetBasicRuntimeAlert().AlertName, malwareResult.GetTriggerEvent().GetNamespace(), malwareResult.GetTriggerEvent().GetPod(), malwareResult.GetMalwareRuntimeAlert().MalwareDescription)
	myAlert := models.PostableAlert{
		StartsAt: strfmt.DateTime(time.Now()),
		EndsAt:   strfmt.DateTime(time.Now().Add(time.Hour)),
		Annotations: map[string]string{
			"title":       malwareResult.GetBasicRuntimeAlert().AlertName,
			"summary":     summary,
			"message":     summary,
			"description": malwareResult.GetMalwareRuntimeAlert().MalwareDescription,
			"fix":         "Remove the malware from the container",
		},
		GeneratorURL: strfmt.URI("https://armosec.github.io/kubecop/alertviewer/"),
		Labels: map[string]string{
			"alertname":              "KubescapeMalwareDetected",
			"malware_name":           malwareResult.GetBasicRuntimeAlert().AlertName,
			"container_id":           malwareResult.GetTriggerEvent().GetContainerID(),
			"container_name":         malwareResult.GetTriggerEvent().GetContainer(),
			"namespace":              malwareResult.GetTriggerEvent().GetNamespace(),
			"pod_name":               malwareResult.GetTriggerEvent().GetPod(),
			"pod_uid":                malwareResult.GetRuntimeAlertK8sDetails().PodUID,
			"workload_uid":           malwareResult.GetRuntimeAlertK8sDetails().WorkloadUID,
			"size":                   malwareResult.GetBasicRuntimeAlert().Size,
			"md5hash":                malwareResult.GetBasicRuntimeAlert().MD5Hash,
			"sha256hash":             malwareResult.GetBasicRuntimeAlert().SHA256Hash,
			"sha1hash":               malwareResult.GetBasicRuntimeAlert().SHA1Hash,
			"container_image":        malwareResult.GetTriggerEvent().GetContainerImage(),
			"container_image_digest": malwareResult.GetTriggerEvent().GetContainerImageDigest(),
			"severity":               "critical",
			"host":                   ame.Host,
			"node_name":              ame.NodeName,
		},
	}

	// Send the alert
	params := alert.NewPostAlertsParams().WithContext(context.Background()).WithAlerts(models.PostableAlerts{&myAlert})
	isOK, err := ame.client.Alert.PostAlerts(params)
	if err != nil {
		logger.L().Ctx(context.Background()).Warning("AlertManagerExporter.SendMalwareAlert - error sending alert", helpers.Error(err))
		return
	}
	if isOK == nil {
		logger.L().Ctx(context.Background()).Warning("AlertManagerExporter.SendMalwareAlert - alert was not sent successfully")
		return
	}
}

func (ame *AlertManagerExporter) SendFimAlerts(fimEvents []hostfimsensor.FimEvent) {
	if len(fimEvents) == 0 {
		return
	}

	alerts := make(models.PostableAlerts, 0, len(fimEvents))
	for _, event := range fimEvents {
		if event == nil {
			continue
		}

		hostName := event.GetHostName()
		if hostName == "" {
			hostName = ame.Host
		}

		ts := event.GetTimestamp()
		if ts.IsZero() {
			ts = time.Now()
		}

		summary := fmt.Sprintf("FIM '%s' event detected on path '%s' on host '%s'", event.GetEventType(), event.GetPath(), hostName)
		description := fmt.Sprintf("File integrity monitoring detected %s event on path %s on host %s", event.GetEventType(), event.GetPath(), hostName)

		myAlert := models.PostableAlert{
			StartsAt: strfmt.DateTime(ts),
			EndsAt:   strfmt.DateTime(ts.Add(time.Hour)),
			Annotations: map[string]string{
				"title":       summary,
				"summary":     summary,
				"message":     description,
				"description": description,
			},
			GeneratorURL: strfmt.URI("https://armosec.github.io/kubecop/alertviewer/"),
			Labels: map[string]string{
				"alertname":       "KubescapeFimEventDetected",
				"event_type":      string(event.GetEventType()),
				"event_timestamp": ts.UTC().Format(time.RFC3339Nano),
				"path":            event.GetPath(),
				"file_hash":       event.GetFileHash(),
				"file_size":       strconv.FormatInt(event.GetFileSize(), 10),
				"file_inode":      strconv.FormatUint(event.GetFileInode(), 10),
				"file_device":     strconv.FormatUint(event.GetFileDevice(), 10),
				"uid":             strconv.FormatUint(uint64(event.GetUid()), 10),
				"gid":             strconv.FormatUint(uint64(event.GetGid()), 10),
				"mode":            strconv.FormatUint(uint64(event.GetMode()), 10),
				"host":            hostName,
				"node_name":       ame.NodeName,
				"agent_id":        event.GetAgentId(),
				"severity":        "warning",
			},
		}
		alerts = append(alerts, &myAlert)
	}

	if len(alerts) == 0 {
		return
	}

	params := alert.NewPostAlertsParams().WithContext(context.Background()).WithAlerts(alerts)
	isOK, err := ame.client.Alert.PostAlerts(params)
	if err != nil {
		logger.L().Ctx(context.Background()).Warning("AlertManagerExporter.SendFimAlerts - error sending alert", helpers.Error(err))
		return
	}
	if isOK == nil {
		logger.L().Ctx(context.Background()).Warning("AlertManagerExporter.SendFimAlerts - alert was not sent successfully")
		return
	}
}

func traceToString(t armotypes.Trace) (string, error) {
	bytes, err := json.Marshal(t)
	if err != nil {
		return "", fmt.Errorf("error marshaling trace: %v", err)
	}
	return string(bytes), nil
}
