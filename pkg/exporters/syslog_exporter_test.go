package exporters

import (
	"bufio"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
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
	server.SetFormat(syslog.RFC5424)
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
		assert.Equal(t, "worker-1", logParts["hostname"])
		assert.Equal(t, "vi", logParts["app_name"])
		assert.Equal(t, "42", logParts["proc_id"])
		assert.Equal(t, "FIM 'change' event detected on path '/etc/passwd'", logParts["message"])
		assert.Contains(t, logParts["structured_data"], `event_type="change"`)
		assert.Contains(t, logParts["structured_data"], `path="/etc/passwd"`)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for FIM syslog message")
	}
}

func TestSyslogExporter_ReconnectsTCP(t *testing.T) {
	serveFrames := func(ln net.Listener, out chan<- string) func() {
		var mu sync.Mutex
		var conns []net.Conn
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				mu.Lock()
				conns = append(conns, conn)
				mu.Unlock()
				go func(c net.Conn) {
					defer c.Close()
					r := bufio.NewReader(c)
					for {
						lenPrefix, err := r.ReadString(' ')
						if err != nil {
							return
						}
						n, err := strconv.Atoi(strings.TrimSpace(lenPrefix))
						if err != nil {
							return
						}
						buf := make([]byte, n)
						if _, err := io.ReadFull(r, buf); err != nil {
							return
						}
						out <- string(buf)
					}
				}(conn)
			}
		}()
		return func() {
			_ = ln.Close()
			mu.Lock()
			for _, c := range conns {
				_ = c.Close()
			}
			mu.Unlock()
		}
	}

	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln1.Addr().String()

	frames1 := make(chan string, 4)
	stop1 := serveFrames(ln1, frames1)

	t.Setenv("SYSLOG_HOST", addr)
	t.Setenv("SYSLOG_PROTOCOL", "tcp")

	syslogExp := InitSyslogExporter("")
	require.NotNil(t, syslogExp)

	ev := &hostfimsensor.FimEventImpl{
		Path:      "/etc/hosts",
		EventType: hostfimsensor.FimEventTypeChange,
		Timestamp: time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
		HostName:  "worker-1",
	}

	syslogExp.SendFimAlerts([]hostfimsensor.FimEvent{ev})
	select {
	case frame := <-frames1:
		assert.Contains(t, frame, "FIM 'change' event detected on path '/etc/hosts'")
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial TCP FIM syslog frame")
	}

	// Simulate receiver restart on the same address (closes listener and active connections).
	stop1()
	ln2, err := net.Listen("tcp", addr)
	require.NoError(t, err)

	frames2 := make(chan string, 4)
	stop2 := serveFrames(ln2, frames2)
	defer stop2()

	require.Eventually(t, func() bool {
		syslogExp.SendFimAlerts([]hostfimsensor.FimEvent{ev})
		select {
		case frame := <-frames2:
			return strings.Contains(frame, "FIM 'change' event detected on path '/etc/hosts'")
		case <-time.After(100 * time.Millisecond):
			return false
		}
	}, 3*time.Second, 50*time.Millisecond)
}
