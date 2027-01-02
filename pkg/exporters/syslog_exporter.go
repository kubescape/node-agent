//go:build !windows

package exporters

import (
	"encoding/base64"
	"errors"
	"fmt"
	"log/syslog"
	"net"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/kubescape/node-agent/pkg/hostfimsensor"
	"github.com/kubescape/node-agent/pkg/malwaremanager"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"

	"github.com/crewjam/rfc5424"
	"k8s.io/utils/ptr"
)

const (
	defaultSyslogWriteTimeout      = 5 * time.Second
	defaultSyslogReconnectCooldown = 5 * time.Second
)

// SyslogExporter is an exporter that sends alerts to syslog.
//
// All alerts of one SyslogExporter are written on one connection, under
// connMu, which a send holds for its whole write, including a reconnect and
// retry after a failed write. While a FIM batch is stalled on a slow receiver
// or waiting for a dial, a rule or malware alert sent through the same
// instance waits until that FIM write, or its recovery, finishes and releases
// the lock. Do not share an instance between runtime alerts and FIM:
// node-agent builds a separate ExporterBus, and with it a separate
// SyslogExporter, for each of them (see InitExporters).
type SyslogExporter struct {
	writer            *syslog.Writer
	connMu            sync.Mutex
	conn              net.Conn
	host              string
	protocol          string
	writeTimeout      time.Duration
	reconnectCooldown time.Duration
	lastDialFailure   time.Time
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

	protocol, syslogHost, err := parseSyslogAddress(syslogHost, protocol)
	if err != nil {
		logger.L().Fatal("InitSyslogExporter - invalid syslog address", helpers.Error(err))
		return nil
	}

	writer, err := syslog.Dial(protocol, syslogHost, syslog.LOG_ERR, "kubecop")
	if err != nil {
		logger.L().Fatal("InitSyslogExporter - failed to initialize syslog exporter", helpers.Error(err))
		return nil
	}

	// The writer only checks that the receiver can be reached. Alerts use conn, and an
	// idle second connection can block a receiver that serves a limited number.
	_ = writer.Close()

	conn, err := net.DialTimeout(protocol, syslogHost, defaultSyslogWriteTimeout)
	if err != nil {
		logger.L().Warning("InitSyslogExporter - failed to initialize raw syslog connection", helpers.Error(err))
	}

	return &SyslogExporter{
		writer:            writer,
		conn:              conn,
		host:              syslogHost,
		protocol:          protocol,
		writeTimeout:      defaultSyslogWriteTimeout,
		reconnectCooldown: defaultSyslogReconnectCooldown,
	}
}

// parseSyslogAddress splits an address into protocol and host. A tcp:// or
// udp:// scheme wins over defaultProtocol.
func parseSyslogAddress(address, defaultProtocol string) (string, string, error) {
	scheme, host, found := strings.Cut(address, "://")
	if !found {
		return defaultProtocol, address, nil
	}
	protocol := strings.ToLower(scheme)
	if protocol != "tcp" && protocol != "udp" {
		return "", "", fmt.Errorf("unsupported scheme %q, want tcp or udp", scheme)
	}
	return protocol, strings.TrimSuffix(host, "/"), nil
}

// SendRuleAlert sends an alert to syslog (RFC 5424) - https://tools.ietf.org/html/rfc5424
func (se *SyslogExporter) SendRuleAlert(failedRule types.RuleFailure) {
	message := rfc5424.Message{
		Priority:  rfc5424.Error,
		Timestamp: failedRule.GetBaseRuntimeAlert().Timestamp,
		Hostname:  failedRule.GetRuntimeAlertK8sDetails().PodName,
		AppName:   syslogAppName(failedRule.GetRuntimeAlertK8sDetails().ContainerName),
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
						Value: fmt.Sprintf("%d", ptr.Deref(failedRule.GetRuntimeProcessDetails().ProcessTree.Uid, 0)),
					},
					{
						Name:  "gid",
						Value: fmt.Sprintf("%d", ptr.Deref(failedRule.GetRuntimeProcessDetails().ProcessTree.Gid, 0)),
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

	if err := se.sendMessage(&message); err != nil {
		logger.L().Warning("SyslogExporter - failed to send alert to syslog", helpers.Error(err))
	}
}

// SendMalwareAlert sends an alert to syslog (RFC 5424) - https://tools.ietf.org/html/rfc5424
func (se *SyslogExporter) SendMalwareAlert(malwareResult malwaremanager.MalwareResult) {
	message := rfc5424.Message{
		Priority:  rfc5424.Error,
		Timestamp: time.Now(),
		Hostname:  malwareResult.GetTriggerEvent().GetPod(),
		AppName:   syslogAppName(malwareResult.GetTriggerEvent().GetContainer()),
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

	if err := se.sendMessage(&message); err != nil {
		logger.L().Warning("SyslogExporter - failed to send alert to syslog", helpers.Error(err))
	}
}

// SendFimAlerts sends FIM alerts to syslog (RFC 5424) - https://tools.ietf.org/html/rfc5424
func (se *SyslogExporter) SendFimAlerts(fimEvents []hostfimsensor.FimEvent) {
	if len(fimEvents) == 0 || (se.host == "" && se.writer == nil && !se.hasRawConn()) {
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

		hostName, _ := encodeSyslogValue(event.GetHostName())
		if hostName == "" {
			hostName = "-"
		}

		appName, _ := encodeSyslogValue(event.GetProcessName())
		if appName == "" {
			appName = "kubecop"
		}

		safePath, pathEncoding := encodeSyslogValue(event.GetPath())
		safeHash, _ := encodeSyslogValue(event.GetFileHash())
		safeProcessName, _ := encodeSyslogValue(event.GetProcessName())
		safeProcessArgs, _ := encodeSyslogValue(strings.Join(event.GetProcessArgs(), " "))
		safeAgentID, _ := encodeSyslogValue(event.GetAgentId())

		msgText := fmt.Sprintf("FIM '%s' event detected on path '%s'", event.GetEventType(), safePath)
		if pathEncoding != "utf-8" {
			msgText = fmt.Sprintf("FIM '%s' event detected on path '%s' (%s)", event.GetEventType(), safePath, pathEncoding)
		}

		message := rfc5424.Message{
			Priority:  rfc5424.Warning,
			Timestamp: ts,
			Hostname:  hostName,
			AppName:   syslogAppName(appName),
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
							Value: safePath,
						},
						{
							Name:  "path_encoding",
							Value: pathEncoding,
						},
						{
							Name:  "file_hash",
							Value: safeHash,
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
							Value: safeProcessName,
						},
						{
							Name:  "process_args",
							Value: safeProcessArgs,
						},
						{
							Name:  "host_name",
							Value: hostName,
						},
						{
							Name:  "agent_id",
							Value: safeAgentID,
						},
					},
				},
			},
			Message: []byte(msgText),
		}

		if status := hostfimsensor.FileMetadataStatusOf(event); status != "" {
			safeStatus, _ := encodeSyslogValue(status)
			message.StructuredData[0].Parameters = append(message.StructuredData[0].Parameters, rfc5424.SDParam{
				Name: "file_metadata_status", Value: safeStatus,
			})
		}

		var err error
		if se.host != "" || se.hasRawConn() {
			var payload []byte
			payload, err = se.marshalRFC5424(&message)
			if err != nil {
				logger.L().Warning("SyslogExporter - failed to serialize FIM alert", helpers.Error(err))
				continue
			}
			err = se.writeRawBytes(payload, se.effectiveReconnectCooldown())
			if err != nil {
				logger.L().Warning("SyslogExporter - failed to send FIM alert to syslog", helpers.Error(err))
				// Avoid repeating dial/write timeouts for every remaining event in an outage batch.
				return
			}
		} else {
			_, err = message.WriteTo(se.writer)
			if err != nil {
				logger.L().Warning("SyslogExporter - failed to send FIM alert to syslog", helpers.Error(err))
			}
		}
	}
}

// encodeSyslogValue returns s unchanged with "utf-8" when valid UTF-8, or its
// lossless base64 representation with "base64" when s contains invalid UTF-8 bytes.
func encodeSyslogValue(s string) (string, string) {
	if utf8.ValidString(s) {
		return s, "utf-8"
	}
	return base64.StdEncoding.EncodeToString([]byte(s)), "base64"
}

// syslogAppName makes s valid as an RFC 5424 APP-NAME: at most 48 printable ASCII
// characters without spaces. The full name is in the structured data.
func syslogAppName(s string) string {
	s = syslogPrintable(s)
	return s[:min(len(s), 48)]
}

// syslogPrintable replaces the characters that RFC 5424 does not allow in a header field.
func syslogPrintable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < '!' || r > '~' {
			return '_'
		}
		return r
	}, s)
}

func (se *SyslogExporter) hasRawConn() bool {
	se.connMu.Lock()
	defer se.connMu.Unlock()
	return se.conn != nil
}

func (se *SyslogExporter) effectiveWriteTimeout() time.Duration {
	if se.writeTimeout > 0 {
		return se.writeTimeout
	}
	return defaultSyslogWriteTimeout
}

func (se *SyslogExporter) effectiveReconnectCooldown() time.Duration {
	if se.reconnectCooldown > 0 {
		return se.reconnectCooldown
	}
	return defaultSyslogReconnectCooldown
}

// sendMessage sends message as one RFC 5424 record. It does not use se.writer,
// which would put its own legacy syslog header in front of the record. Each alert
// may reconnect: a cooldown would drop alerts after the receiver is back.
func (se *SyslogExporter) sendMessage(message *rfc5424.Message) error {
	if message.Hostname == "" {
		// An alert about the host has no pod. Name the sender, as log/syslog did.
		message.Hostname, _ = os.Hostname()
	}
	message.Hostname = syslogPrintable(message.Hostname)
	encodeInvalidParams(message)
	payload, err := se.marshalRFC5424(message)
	if err != nil {
		return err
	}
	return se.writeRawBytes(payload, 0)
}

// encodeInvalidParams sends parameter values that are not valid UTF-8 as base64, and
// marks each with a "<name>_encoding" parameter. RFC 5424 does not allow the raw bytes.
func encodeInvalidParams(message *rfc5424.Message) {
	for i := range message.StructuredData {
		data := &message.StructuredData[i]
		var markers []rfc5424.SDParam
		for j := range data.Parameters {
			param := &data.Parameters[j]
			value, encoding := encodeSyslogValue(param.Value)
			if encoding == "utf-8" {
				continue
			}
			param.Value = value
			markers = append(markers, rfc5424.SDParam{Name: param.Name + "_encoding", Value: encoding})
		}
		data.Parameters = append(data.Parameters, markers...)
	}
}

// marshalRFC5424 frames message for the transport: a UDP datagram holds just the
// record, a TCP stream needs the record's length in front (RFC 6587 octet counting).
// A unix stream keeps the line break that log/syslog ended each message with.
func (se *SyslogExporter) marshalRFC5424(message *rfc5424.Message) ([]byte, error) {
	payload, err := message.MarshalBinary()
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(se.protocol, "tcp") {
		return []byte(fmt.Sprintf("%d %s", len(payload), payload)), nil
	}
	if se.protocol == "unix" {
		return append(payload, '\n'), nil
	}
	return payload, nil
}

// writeRawBytes sends payload and reconnects if needed, but not within cooldown
// after a failed dial. File alerts come in batches and use it to avoid a dial timeout each.
func (se *SyslogExporter) writeRawBytes(payload []byte, cooldown time.Duration) error {
	se.connMu.Lock()
	defer se.connMu.Unlock()

	if se.conn == nil {
		if err := se.reconnectLocked(cooldown); err != nil {
			return err
		}
	}

	if err := se.writeBytesToConnLocked(payload); err == nil {
		return nil
	}

	// Close failed connection and retry once on a fresh connection, matching log/syslog.Writer recovery.
	_ = se.conn.Close()
	se.conn = nil
	if se.host == "" {
		return errors.New("syslog host is empty, cannot reconnect")
	}
	if err := se.reconnectLocked(cooldown); err != nil {
		return err
	}
	if err := se.writeBytesToConnLocked(payload); err != nil {
		_ = se.conn.Close()
		se.conn = nil
		return err
	}
	return nil
}

func (se *SyslogExporter) reconnectLocked(cooldown time.Duration) error {
	if !se.lastDialFailure.IsZero() && time.Since(se.lastDialFailure) < cooldown {
		return errors.New("syslog reconnect cooldown active")
	}
	protocol := se.protocol
	if protocol == "" {
		protocol = "udp"
	}
	conn, err := net.DialTimeout(protocol, se.host, se.effectiveWriteTimeout())
	if err != nil {
		// Without a cooldown of its own, an alert must not start one for file alerts.
		if cooldown > 0 {
			se.lastDialFailure = time.Now()
		}
		return err
	}
	se.lastDialFailure = time.Time{}
	se.conn = conn
	return nil
}

func (se *SyslogExporter) writeBytesToConnLocked(payload []byte) error {
	if err := se.conn.SetWriteDeadline(time.Now().Add(se.effectiveWriteTimeout())); err != nil {
		return err
	}
	_, err := se.conn.Write(payload)
	return err
}
