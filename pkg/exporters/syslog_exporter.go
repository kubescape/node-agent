package exporters

import (
	"fmt"
	"log/syslog"
	"net"
	"os"
	"strings"
	"time"

	"github.com/kubescape/node-agent/pkg/hostfimsensor"
	"github.com/kubescape/node-agent/pkg/malwaremanager"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"

	"github.com/crewjam/rfc5424"
)

// SyslogExporter is an exporter that sends alerts to syslog
type SyslogExporter struct {
	writer   *syslog.Writer
	conn     net.Conn
	protocol string
}

// InitSyslogExporter initializes a new SyslogExporter
func InitSyslogExporter(syslogHost string) *SyslogExporter {
	if syslogHost == "" {
		syslogHost = os.Getenv("SYSLOG_HOST")
		if syslogHost == "" {
			return nil
		}
	}

	// Set default protocol to UDP
	protocol := os.Getenv("SYSLOG_PROTOCOL")
	if protocol == "" {
		protocol = "udp"
		os.Setenv("SYSLOG_PROTOCOL", protocol)
	}

	writer, err := syslog.Dial(protocol, syslogHost, syslog.LOG_ERR, "kubecop")
	if err != nil {
		logger.L().Fatal("InitSyslogExporter - failed to initialize syslog exporter", helpers.Error(err))
		return nil
	}

	conn, err := net.Dial(protocol, syslogHost)
	if err != nil {
		logger.L().Warning("InitSyslogExporter - failed to initialize raw syslog connection", helpers.Error(err))
	}

	return &SyslogExporter{
		writer:   writer,
		conn:     conn,
		protocol: protocol,
	}
}

// SendRuleAlert sends an alert to syslog (RFC 5424) - https://tools.ietf.org/html/rfc5424
func (se *SyslogExporter) SendRuleAlert(failedRule types.RuleFailure) {
	message := rfc5424.Message{
		Priority:  rfc5424.Error,
		Timestamp: failedRule.GetBaseRuntimeAlert().Timestamp,
		Hostname:  failedRule.GetRuntimeAlertK8sDetails().PodName,
		AppName:   failedRule.GetRuntimeAlertK8sDetails().ContainerName,
		ProcessID: fmt.Sprintf("%d", failedRule.GetRuntimeProcessDetails().ProcessTree.PID),
		StructuredData: []rfc5424.StructuredData{
			{
				ID: fmt.Sprintf("kubecop@%d", failedRule.GetRuntimeProcessDetails().ProcessTree.PID),
				Parameters: []rfc5424.SDParam{
					{
						Name:  "rule",
						Value: failedRule.GetBaseRuntimeAlert().AlertName,
					},
					{
						Name:  "priority",
						Value: fmt.Sprintf("%d", failedRule.GetBaseRuntimeAlert().Severity),
					},
					{
						Name:  "error",
						Value: failedRule.GetRuleAlert().RuleDescription,
					},
					{
						Name:  "fix_suggestion",
						Value: failedRule.GetBaseRuntimeAlert().FixSuggestions,
					},
					{
						Name:  "comm",
						Value: failedRule.GetRuntimeProcessDetails().ProcessTree.Comm,
					},
					{
						Name:  "uid",
						Value: fmt.Sprintf("%d", failedRule.GetRuntimeProcessDetails().ProcessTree.Uid),
					},
					{
						Name:  "gid",
						Value: fmt.Sprintf("%d", failedRule.GetRuntimeProcessDetails().ProcessTree.Gid),
					},
					{
						Name:  "namespace",
						Value: failedRule.GetRuntimeAlertK8sDetails().Namespace,
					},
					{
						Name:  "pod_name",
						Value: failedRule.GetRuntimeAlertK8sDetails().PodName,
					},
					{
						Name:  "container_name",
						Value: failedRule.GetRuntimeAlertK8sDetails().ContainerName,
					},
					{
						Name:  "container_id",
						Value: failedRule.GetRuntimeAlertK8sDetails().ContainerID,
					},
				},
			},
		},
		Message: []byte(failedRule.GetRuleAlert().RuleDescription),
	}

	_, err := message.WriteTo(se.writer)
	if err != nil {
		logger.L().Warning("SyslogExporter - failed to send alert to syslog", helpers.Error(err))
	}
}

// SendMalwareAlert sends an alert to syslog (RFC 5424) - https://tools.ietf.org/html/rfc5424
func (se *SyslogExporter) SendMalwareAlert(malwareResult malwaremanager.MalwareResult) {
	message := rfc5424.Message{
		Priority:  rfc5424.Error,
		Timestamp: time.Now(),
		Hostname:  malwareResult.GetTriggerEvent().GetPod(),
		AppName:   malwareResult.GetTriggerEvent().GetContainer(),
		ProcessID: fmt.Sprintf("%d", os.Getpid()), // TODO: is this correct?
		StructuredData: []rfc5424.StructuredData{
			{
				ID: fmt.Sprintf("kubecop@%d", os.Getpid()),
				Parameters: []rfc5424.SDParam{
					{
						Name:  "malware_name",
						Value: malwareResult.GetBasicRuntimeAlert().AlertName,
					},
					{
						Name:  "description",
						Value: malwareResult.GetMalwareRuntimeAlert().MalwareDescription,
					},
					{
						Name:  "md5hash",
						Value: malwareResult.GetBasicRuntimeAlert().MD5Hash,
					},
					{
						Name:  "sha1hash",
						Value: malwareResult.GetBasicRuntimeAlert().SHA1Hash,
					},
					{
						Name:  "sha256hash",
						Value: malwareResult.GetBasicRuntimeAlert().SHA256Hash,
					},
					{
						Name:  "size",
						Value: malwareResult.GetBasicRuntimeAlert().Size,
					},
					{
						Name:  "namespace",
						Value: malwareResult.GetTriggerEvent().GetNamespace(),
					},
					{
						Name:  "pod_name",
						Value: malwareResult.GetTriggerEvent().GetPod(),
					},
					{
						Name:  "container_name",
						Value: malwareResult.GetTriggerEvent().GetContainer(),
					},
					{
						Name:  "container_id",
						Value: malwareResult.GetTriggerEvent().GetContainerID(),
					},
					{
						Name:  "container_image",
						Value: malwareResult.GetTriggerEvent().GetContainerImage(),
					},
					{
						Name:  "container_image_digest",
						Value: malwareResult.GetTriggerEvent().GetContainerImageDigest(),
					},
				},
			},
		},
		Message: []byte(fmt.Sprintf("Malware '%s' detected in namespace '%s' pod '%s' description '%s'", malwareResult.GetBasicRuntimeAlert().AlertName, malwareResult.GetTriggerEvent().GetNamespace(), malwareResult.GetTriggerEvent().GetPod(), malwareResult.GetMalwareRuntimeAlert().MalwareDescription)),
	}

	_, err := message.WriteTo(se.writer)
	if err != nil {
		logger.L().Warning("SyslogExporter - failed to send alert to syslog", helpers.Error(err))
	}
}

// SendFimAlerts sends FIM alerts to syslog (RFC 5424) - https://tools.ietf.org/html/rfc5424
func (se *SyslogExporter) SendFimAlerts(fimEvents []hostfimsensor.FimEvent) {
	if (se.conn == nil && se.writer == nil) || len(fimEvents) == 0 {
		return
	}

	for _, event := range fimEvents {
		if event == nil {
			continue
		}

		ts := event.GetTimestamp()
		if ts.IsZero() {
			ts = time.Now()
		}

		hostName := event.GetHostName()
		if hostName == "" {
			hostName = "-"
		}

		appName := event.GetProcessName()
		if appName == "" {
			appName = "kubecop"
		}

		message := rfc5424.Message{
			Priority:  rfc5424.Warning,
			Timestamp: ts,
			Hostname:  hostName,
			AppName:   appName,
			ProcessID: fmt.Sprintf("%d", event.GetProcessPid()),
			StructuredData: []rfc5424.StructuredData{
				{
					ID: fmt.Sprintf("kubecop@%d", event.GetProcessPid()),
					Parameters: []rfc5424.SDParam{
						{
							Name:  "event_type",
							Value: string(event.GetEventType()),
						},
						{
							Name:  "path",
							Value: event.GetPath(),
						},
						{
							Name:  "file_hash",
							Value: event.GetFileHash(),
						},
						{
							Name:  "file_size",
							Value: fmt.Sprintf("%d", event.GetFileSize()),
						},
						{
							Name:  "file_inode",
							Value: fmt.Sprintf("%d", event.GetFileInode()),
						},
						{
							Name:  "file_device",
							Value: fmt.Sprintf("%d", event.GetFileDevice()),
						},
						{
							Name:  "uid",
							Value: fmt.Sprintf("%d", event.GetUid()),
						},
						{
							Name:  "gid",
							Value: fmt.Sprintf("%d", event.GetGid()),
						},
						{
							Name:  "mode",
							Value: fmt.Sprintf("%d", event.GetMode()),
						},
						{
							Name:  "process_pid",
							Value: fmt.Sprintf("%d", event.GetProcessPid()),
						},
						{
							Name:  "process_name",
							Value: event.GetProcessName(),
						},
						{
							Name:  "process_args",
							Value: strings.Join(event.GetProcessArgs(), " "),
						},
						{
							Name:  "host_name",
							Value: event.GetHostName(),
						},
						{
							Name:  "agent_id",
							Value: event.GetAgentId(),
						},
					},
				},
			},
			Message: []byte(fmt.Sprintf("FIM '%s' event detected on path '%s'", event.GetEventType(), event.GetPath())),
		}

		var err error
		if se.conn != nil {
			if strings.HasPrefix(se.protocol, "tcp") {
				_, err = message.WriteTo(se.conn)
			} else {
				var payload []byte
				payload, err = message.MarshalBinary()
				if err == nil {
					_, err = se.conn.Write(payload)
				}
			}
		} else {
			_, err = message.WriteTo(se.writer)
		}
		if err != nil {
			logger.L().Warning("SyslogExporter - failed to send FIM alert to syslog", helpers.Error(err))
		}
	}
}
