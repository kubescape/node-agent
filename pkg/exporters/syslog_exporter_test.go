//go:build !windows

package exporters

import (
	"bufio"
	"encoding/base64"
	"fmt"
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
	"k8s.io/utils/ptr"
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

func TestInitSyslogExporter_Address(t *testing.T) {
	tcpListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer tcpListener.Close()
	udpListener, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer udpListener.Close()
	tcpAddr := tcpListener.Addr().String()
	udpAddr := udpListener.LocalAddr().String()

	tests := []struct {
		name         string
		address      string
		envProtocol  string
		wantProtocol string
		wantHost     string
	}{
		{name: "tcp URL", address: "tcp://" + tcpAddr, wantProtocol: "tcp", wantHost: tcpAddr},
		{name: "udp URL", address: "udp://" + udpAddr, wantProtocol: "udp", wantHost: udpAddr},
		{name: "scheme wins over SYSLOG_PROTOCOL", address: "tcp://" + tcpAddr, envProtocol: "udp", wantProtocol: "tcp", wantHost: tcpAddr},
		{name: "scheme case and trailing slash", address: "TCP://" + tcpAddr + "/", wantProtocol: "tcp", wantHost: tcpAddr},
		{name: "host and port", address: udpAddr, wantProtocol: "udp", wantHost: udpAddr},
		{name: "host and port with SYSLOG_PROTOCOL", address: tcpAddr, envProtocol: "tcp", wantProtocol: "tcp", wantHost: tcpAddr},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("SYSLOG_PROTOCOL", tt.envProtocol)

			exporter := InitSyslogExporter(tt.address)
			require.NotNil(t, exporter)
			defer exporter.writer.Close()
			require.NotNil(t, exporter.conn)
			defer exporter.conn.Close()

			assert.Equal(t, tt.wantProtocol, exporter.protocol)
			assert.Equal(t, tt.wantHost, exporter.host)
		})
	}
}

func TestParseSyslogAddress_UnsupportedScheme(t *testing.T) {
	for _, address := range []string{"unix:///dev/log", "unixgram:///dev/log", "://127.0.0.1:514", "http://127.0.0.1:514", "https://user:s3cret@127.0.0.1:514"} {
		_, _, err := parseSyslogAddress(address, "udp")
		require.Error(t, err, address)
		assert.NotContains(t, err.Error(), "s3cret")
	}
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

// serveSyslogFrames owns the listener and every accepted connection. A nil out
// simulates a receiver that accepts connections without reading from them.
func serveSyslogFrames(t *testing.T, ln net.Listener, out chan<- string) func() {
	t.Helper()
	var conns []net.Conn
	var readers sync.WaitGroup
	acceptDone := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conns = append(conns, conn)
			if out == nil {
				continue
			}
			readers.Add(1)
			go func(c net.Conn) {
				defer readers.Done()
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
					select {
					case out <- string(buf):
					case <-done:
						return
					}
				}
			}(conn)
		}
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			close(done)
			_ = ln.Close()
			// Accept may have returned just before Close. Join registration before
			// reading conns or waiting for the reader goroutines.
			<-acceptDone
			for _, c := range conns {
				_ = c.Close()
			}
			readers.Wait()
		})
	}
	t.Cleanup(stop)
	return stop
}

func TestSyslogExporter_NamesThatAreNoValidAppName(t *testing.T) {
	receiver, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer receiver.Close()
	t.Setenv("SYSLOG_PROTOCOL", "udp")
	exporter := InitSyslogExporter(receiver.LocalAddr().String())
	require.NotNil(t, exporter)

	// Kubernetes allows 63 characters in a container name, APP-NAME only 48.
	longName := strings.Repeat("a", 63)
	for _, tc := range []struct {
		name string
		send func()
		want []string
	}{
		{
			name: "rule alert, long container name",
			send: func() {
				exporter.SendRuleAlert(&types.GenericRuleFailure{
					RuntimeAlertK8sDetails: armotypes.RuntimeAlertK8sDetails{ContainerName: longName},
				})
			},
			want: []string{" " + longName[:48] + " ", `container_name="` + longName + `"`},
		},
		{
			name: "malware alert, long container name",
			send: func() {
				exporter.SendMalwareAlert(&mmtypes.GenericMalwareResult{TriggerEvent: &utils.StructEvent{Container: longName}})
			},
			want: []string{" " + longName[:48] + " ", `container_name="` + longName + `"`},
		},
		{
			name: "file alert, space in the process name",
			send: func() {
				exporter.SendFimAlerts([]hostfimsensor.FimEvent{&hostfimsensor.FimEventImpl{Path: "/etc/passwd", ProcessName: "tmux: server"}})
			},
			want: []string{" tmux:_server ", `process_name="tmux: server"`},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.send()

			require.NoError(t, receiver.SetReadDeadline(time.Now().Add(2*time.Second)))
			buf := make([]byte, 64*1024)
			n, _, err := receiver.ReadFrom(buf)
			require.NoError(t, err, "alert was not sent")
			for _, want := range tc.want {
				assert.Contains(t, string(buf[:n]), want)
			}
		})
	}
}

func TestSyslogExporter_ReconnectsTCP(t *testing.T) {
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln1.Addr().String()

	frames1 := make(chan string, 4)
	stop1 := serveSyslogFrames(t, ln1, frames1)

	t.Setenv("SYSLOG_HOST", addr)
	t.Setenv("SYSLOG_PROTOCOL", "tcp")

	syslogExp := InitSyslogExporter("")
	require.NotNil(t, syslogExp)
	syslogExp.reconnectCooldown = 10 * time.Millisecond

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
	serveSyslogFrames(t, ln2, frames2)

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

func TestSyslogExporter_StalledTCPReceiver(t *testing.T) {
	// 1. An unread pipe verifies SetWriteDeadline bounds a stalled write.
	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	pipeExp := &SyslogExporter{
		conn:         clientConn,
		protocol:     "tcp",
		writeTimeout: 40 * time.Millisecond,
	}
	ev := &hostfimsensor.FimEventImpl{
		Path:      "/etc/passwd",
		EventType: hostfimsensor.FimEventTypeChange,
		Timestamp: time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
		HostName:  "worker-1",
	}

	sendDone := make(chan struct{})
	go func() {
		defer close(sendDone)
		pipeExp.SendFimAlerts([]hostfimsensor.FimEvent{ev})
	}()
	select {
	case <-sendDone:
	case <-time.After(500 * time.Millisecond):
		// Release and join the sender even if the exporter loses its deadline.
		_ = serverConn.Close()
		select {
		case <-sendDone:
		case <-time.After(time.Second):
			t.Fatal("stalled sender did not exit after closing the pipe peer")
		}
		t.Fatal("stalled write did not abort within 500ms")
	}
	assert.False(t, pipeExp.hasRawConn(), "failed connection should be closed and cleared")

	// 2. Real TCP listener that stops reading: bounded write + recovery once receiver returns.
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln1.Addr().String()

	stopStalled := serveSyslogFrames(t, ln1, nil)

	t.Setenv("SYSLOG_HOST", addr)
	t.Setenv("SYSLOG_PROTOCOL", "tcp")
	syslogExp := InitSyslogExporter("")
	require.NotNil(t, syslogExp)
	syslogExp.writeTimeout = 40 * time.Millisecond
	syslogExp.reconnectCooldown = 10 * time.Millisecond

	largeEv := &hostfimsensor.FimEventImpl{
		Path:      "/" + strings.Repeat("a", 512*1024),
		EventType: hostfimsensor.FimEventTypeChange,
		Timestamp: time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
		HostName:  "worker-1",
	}
	for i := 0; i < 16; i++ {
		callStart := time.Now()
		syslogExp.SendFimAlerts([]hostfimsensor.FimEvent{largeEv})
		assert.Less(t, time.Since(callStart), 500*time.Millisecond, "TCP write + retry must be bounded by writeTimeout")
	}

	stopStalled()

	ln2, err := net.Listen("tcp", addr)
	require.NoError(t, err)
	frames := make(chan string, 4)
	serveSyslogFrames(t, ln2, frames)

	require.Eventually(t, func() bool {
		syslogExp.SendFimAlerts([]hostfimsensor.FimEvent{ev})
		select {
		case frame := <-frames:
			return strings.Contains(frame, "FIM 'change' event detected on path '/etc/passwd'")
		case <-time.After(100 * time.Millisecond):
			return false
		}
	}, 3*time.Second, 50*time.Millisecond)
}

func TestSyslogExporter_ConcurrentReconnectsTCP(t *testing.T) {
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln1.Addr().String()

	frames1 := make(chan string, 64)
	stop1 := serveSyslogFrames(t, ln1, frames1)

	t.Setenv("SYSLOG_HOST", addr)
	t.Setenv("SYSLOG_PROTOCOL", "tcp")
	syslogExp := InitSyslogExporter("")
	require.NotNil(t, syslogExp)
	syslogExp.writeTimeout = 100 * time.Millisecond
	syslogExp.reconnectCooldown = 10 * time.Millisecond

	ev := &hostfimsensor.FimEventImpl{
		Path:      "/etc/shadow",
		EventType: hostfimsensor.FimEventTypeChange,
		Timestamp: time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
		HostName:  "worker-1",
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				syslogExp.SendFimAlerts([]hostfimsensor.FimEvent{ev})
				time.Sleep(5 * time.Millisecond)
			}
		}()
	}

	time.Sleep(20 * time.Millisecond)
	stop1()
	ln2, err := net.Listen("tcp", addr)
	require.NoError(t, err)
	frames2 := make(chan string, 64)
	serveSyslogFrames(t, ln2, frames2)

	wg.Wait()

	// Only a fresh probe can prove delivery after all concurrent workers finish.
	probe := *ev
	probe.Path = "/tmp/fim-reconnect-probe"
	require.Eventually(t, func() bool {
		syslogExp.SendFimAlerts([]hostfimsensor.FimEvent{&probe})
		timer := time.NewTimer(100 * time.Millisecond)
		defer timer.Stop()
		for {
			select {
			case frame := <-frames2:
				if strings.Contains(frame, "FIM 'change' event detected on path '/tmp/fim-reconnect-probe'") {
					return true
				}
			case <-timer.C:
				return false
			}
		}
	}, 3*time.Second, 50*time.Millisecond)
}

func TestSyslogExporter_UnreachableTCPBatchDoesNotBlock(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()

	t.Setenv("SYSLOG_HOST", addr)
	t.Setenv("SYSLOG_PROTOCOL", "tcp")
	syslogExp := InitSyslogExporter("")
	require.NotNil(t, syslogExp)

	// Accept and immediately close to ensure the port becomes unreachable once ln closes.
	if c, acceptErr := ln.Accept(); acceptErr == nil {
		_ = c.Close()
	}
	_ = ln.Close()

	batch := make([]hostfimsensor.FimEvent, 1000)
	for i := range batch {
		batch[i] = &hostfimsensor.FimEventImpl{
			Path:      "/etc/passwd",
			EventType: hostfimsensor.FimEventTypeChange,
			Timestamp: time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
			HostName:  "worker-1",
		}
	}

	start := time.Now()
	syslogExp.SendFimAlerts(batch)
	assert.Less(t, time.Since(start), 500*time.Millisecond, "1000-event batch during outage must bail out after first failure")
}

func TestSyslogExporter_NonUTF8Path(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()

	frames := make(chan string, 4)
	serveSyslogFrames(t, ln, frames)

	t.Setenv("SYSLOG_HOST", addr)
	t.Setenv("SYSLOG_PROTOCOL", "tcp")
	syslogExp := InitSyslogExporter("")
	require.NotNil(t, syslogExp)

	rawInvalidPath := "/tmp/bad-\xff\xfe-path"
	literalEscapedPath := `/tmp/bad-\xff\xfe-path`

	syslogExp.SendFimAlerts([]hostfimsensor.FimEvent{
		&hostfimsensor.FimEventImpl{
			Path:      rawInvalidPath,
			EventType: hostfimsensor.FimEventTypeCreate,
			Timestamp: time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
			HostName:  "worker-1",
		},
		&hostfimsensor.FimEventImpl{
			Path:      literalEscapedPath,
			EventType: hostfimsensor.FimEventTypeCreate,
			Timestamp: time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
			HostName:  "worker-1",
		},
		&hostfimsensor.FimEventImpl{
			Path:      "/etc/passwd",
			EventType: hostfimsensor.FimEventTypeChange,
			Timestamp: time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
			HostName:  "worker-1",
		},
	})

	var received []string
	for i := 0; i < 3; i++ {
		select {
		case frame := <-frames:
			received = append(received, frame)
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for frame %d", i+1)
		}
	}

	encodedRaw := base64.StdEncoding.EncodeToString([]byte(rawInvalidPath))
	assert.Contains(t, received[0], fmt.Sprintf(`path="%s"`, encodedRaw))
	assert.Contains(t, received[0], `path_encoding="base64"`)
	assert.Contains(t, received[0], "(base64)")

	decoded, err := base64.StdEncoding.DecodeString(encodedRaw)
	require.NoError(t, err)
	assert.Equal(t, []byte(rawInvalidPath), decoded)

	assert.Contains(t, received[1], fmt.Sprintf("FIM 'create' event detected on path '%s'", literalEscapedPath))
	assert.Contains(t, received[1], `path_encoding="utf-8"`)
	assert.NotEqual(t, received[0], received[1])

	assert.Contains(t, received[2], `path="/etc/passwd"`)
	assert.Contains(t, received[2], `path_encoding="utf-8"`)
}

func TestSyslogExporter_RuleAlertIdentity(t *testing.T) {
	for _, tc := range []struct {
		name             string
		uid, gid         *uint32
		wantUID, wantGID string
	}{
		{name: "values", uid: ptr.To(uint32(1000)), gid: ptr.To(uint32(3000)), wantUID: `uid="1000"`, wantGID: `gid="3000"`},
		{name: "missing", wantUID: `uid="0"`, wantGID: `gid="0"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			receiver, err := net.ListenPacket("udp", "127.0.0.1:0")
			require.NoError(t, err)
			defer receiver.Close()
			t.Setenv("SYSLOG_PROTOCOL", "udp")
			exporter := InitSyslogExporter(receiver.LocalAddr().String())
			require.NotNil(t, exporter)

			exporter.SendRuleAlert(&types.GenericRuleFailure{
				RuntimeProcessDetails: armotypes.ProcessTree{ProcessTree: armotypes.Process{Uid: tc.uid, Gid: tc.gid}},
			})

			require.NoError(t, receiver.SetReadDeadline(time.Now().Add(2*time.Second)))
			buf := make([]byte, 64*1024)
			n, _, err := receiver.ReadFrom(buf)
			require.NoError(t, err)
			assert.Contains(t, string(buf[:n]), " "+tc.wantUID)
			assert.Contains(t, string(buf[:n]), " "+tc.wantGID)
		})
	}
}
