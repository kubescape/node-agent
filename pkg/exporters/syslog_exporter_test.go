package exporters

import (
	"log"
	"os"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/node-agent/pkg/hostfimsensor"
	mmtypes "github.com/kubescape/node-agent/pkg/malwaremanager/v1/types"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/mcuadros/go-syslog.v2"
)

func setupServer() *syslog.Server {
	channel := make(syslog.LogPartsChannel, 100)
	handler := syslog.NewChannelHandler(channel)

	server := syslog.NewServer()
	server.SetFormat(syslog.Automatic)
	server.SetHandler(handler)
	if err := server.ListenUDP("0.0.0.0:40000"); err != nil { // Due to permission issues, we can't listen on port 514 on the CI.
		log.Fatalf("failed to listen on UDP: %v", err)
	}

	if err := server.Boot(); err != nil {
		log.Fatalf("failed to boot the server: %v", err)
	}

	go func(channel syslog.LogPartsChannel) {
		for logParts := range channel {
			if assert.NotNil(nil, logParts) {
				if assert.NotNil(nil, logParts["content"]) {
					assert.NotEmpty(nil, logParts["content"].(string))
				}
			} else {
				os.Exit(1)
			}
		}
	}(channel)

	go server.Wait()

	return server
}

func TestSyslogExporter(t *testing.T) {
	// Set up a mock syslog server
	server := setupServer()
	defer server.Kill()

	// Set up environment variables for the exporter
	syslogHost := "127.0.0.1:40000"
	os.Setenv("SYSLOG_HOST", syslogHost)
	os.Setenv("SYSLOG_PROTOCOL", "udp")

	// Initialize the syslog exporter
	syslogExp := InitSyslogExporter("")
	if syslogExp == nil {
		t.Errorf("Expected syslogExp to not be nil")
	}

	// Send an alert
	syslogExp.SendRuleAlert(&types.GenericRuleFailure{
		BaseRuntimeAlert: armotypes.BaseRuntimeAlert{
			AlertName: "testrule",
		},
		RuntimeAlertK8sDetails: armotypes.RuntimeAlertK8sDetails{
			ContainerID:   "testcontainerid",
			ContainerName: "testcontainer",
			Namespace:     "testnamespace",
			PodName:       "testpodname",
		},
		RuleAlert: armotypes.RuleAlert{
			RuleDescription: "Application profile is missing",
		},
	})

	syslogExp.SendRuleAlert(&types.GenericRuleFailure{
		BaseRuntimeAlert: armotypes.BaseRuntimeAlert{
			AlertName: "testrule",
		},
		RuntimeAlertK8sDetails: armotypes.RuntimeAlertK8sDetails{
			ContainerID:   "testcontainerid",
			ContainerName: "testcontainer",
			Namespace:     "testnamespace",
			PodName:       "testpodname",
		},
		RuleAlert: armotypes.RuleAlert{
			RuleDescription: "Application profile is missing",
		},
	})

	syslogExp.SendMalwareAlert(&mmtypes.GenericMalwareResult{
		BasicRuntimeAlert: armotypes.BaseRuntimeAlert{
			AlertName:  "testmalware",
			Size:       "2MiB",
			MD5Hash:    "testmalwarehash",
			SHA1Hash:   "testmalwarehash",
			SHA256Hash: "testmalwarehash",
		},
		TriggerEvent: &utils.StructEvent{},
		MalwareRuntimeAlert: armotypes.MalwareAlert{
			MalwareDescription: "testmalwaredescription",
		},
	})

	// Allow some time for the message to reach the mock syslog server
	time.Sleep(200 * time.Millisecond)
}

func TestSyslogExporter_SendFimAlerts(t *testing.T) {
	channel := make(syslog.LogPartsChannel, 10)
	handler := syslog.NewChannelHandler(channel)

	server := syslog.NewServer()
	server.SetFormat(syslog.Automatic)
	server.SetHandler(handler)
	require.NoError(t, server.ListenUDP("127.0.0.1:40001"))
	require.NoError(t, server.Boot())
	defer server.Kill()
	go server.Wait()

	t.Setenv("SYSLOG_HOST", "127.0.0.1:40001")
	t.Setenv("SYSLOG_PROTOCOL", "udp")

	syslogExp := InitSyslogExporter("")
	require.NotNil(t, syslogExp)

	// Nil writer or empty events should be safe no-ops.
	(&SyslogExporter{}).SendFimAlerts([]hostfimsensor.FimEvent{&hostfimsensor.FimEventImpl{Path: "/etc/passwd"}})
	syslogExp.SendFimAlerts(nil)

	syslogExp.SendFimAlerts([]hostfimsensor.FimEvent{
		nil,
		&hostfimsensor.FimEventImpl{
			Path:        "/etc/passwd",
			EventType:   hostfimsensor.FimEventTypeChange,
			FileHash:    "abc123",
			Timestamp:   time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
			Uid:         0,
			Gid:         0,
			Mode:        0644,
			FileSize:    2048,
			FileInode:   12345,
			FileDevice:  678,
			ProcessPid:  42,
			ProcessName: "vi",
			ProcessArgs: []string{"vi", "/etc/passwd"},
			HostName:    "worker-1",
			AgentId:     "agent-1",
		},
	})

	select {
	case logParts := <-channel:
		require.NotNil(t, logParts)
		content, ok := logParts["content"].(string)
		require.True(t, ok, "expected string content in syslog logParts")
		assert.Contains(t, content, "worker-1")
		assert.Contains(t, content, "vi")
		assert.Contains(t, content, "42")
		assert.Contains(t, content, `event_type="change"`)
		assert.Contains(t, content, `path="/etc/passwd"`)
		assert.Contains(t, content, "FIM 'change' event on path '/etc/passwd' by process 'vi' (pid 42)")
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for FIM syslog message")
	}
}
