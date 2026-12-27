//go:build !windows

package exporters

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/node-agent/pkg/hostfimsensor"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// gatedConn is a net.Conn whose Write reports that it was entered and then
// blocks until the test releases it, like a receiver that stops reading. At
// cleanup every blocked Write is cancelled, so a failed test leaves no
// goroutine behind.
type gatedConn struct {
	net.Conn
	entered    chan struct{}
	release    chan struct{}
	cancelled  chan struct{}
	cancelOnce sync.Once
}

func newGatedConn(t *testing.T) *gatedConn {
	t.Helper()
	client, server := net.Pipe()
	c := &gatedConn{
		Conn:      client,
		entered:   make(chan struct{}, 8),
		release:   make(chan struct{}, 8),
		cancelled: make(chan struct{}),
	}
	t.Cleanup(func() {
		c.cancel()
		_ = client.Close()
		_ = server.Close()
	})
	return c
}

func (c *gatedConn) cancel() { c.cancelOnce.Do(func() { close(c.cancelled) }) }

func (c *gatedConn) Write(b []byte) (int, error) {
	c.entered <- struct{}{}
	select {
	case <-c.release:
		return len(b), nil
	case <-c.cancelled:
		return 0, errors.New("gated write cancelled")
	}
}

func (*gatedConn) SetWriteDeadline(time.Time) error { return nil }

// waitEntered fails unless a Write is entered within a second.
func (c *gatedConn) waitEntered(t *testing.T, what string) {
	t.Helper()
	select {
	case <-c.entered:
	case <-time.After(time.Second):
		t.Fatalf("%s did not reach the connection", what)
	}
}

// assertNotEntered fails if a Write is entered within d.
func (c *gatedConn) assertNotEntered(t *testing.T, d time.Duration, what string) {
	t.Helper()
	select {
	case <-c.entered:
		t.Fatalf("%s reached the connection", what)
	case <-time.After(d):
	}
}

func exporterOn(conn net.Conn) *SyslogExporter {
	return &SyslogExporter{conn: conn, protocol: "tcp", writeTimeout: time.Minute}
}

// startFimSend sends a FIM alert on exp, whose connection is conn, in the
// background. The returned channel is closed when the send returns. Cleanup
// cancels conn and waits for the send, so it never outlives the test.
func startFimSend(t *testing.T, exp *SyslogExporter, conn *gatedConn) <-chan struct{} {
	return startSend(t, conn, func() {
		exp.SendFimAlerts([]hostfimsensor.FimEvent{&hostfimsensor.FimEventImpl{Path: "/etc/passwd"}})
	})
}

func startRuleSend(t *testing.T, exp *SyslogExporter, conn *gatedConn) <-chan struct{} {
	return startSend(t, conn, func() { exp.SendRuleAlert(&types.GenericRuleFailure{}) })
}

func startSend(t *testing.T, conn *gatedConn, send func()) <-chan struct{} {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		send()
	}()
	t.Cleanup(func() {
		conn.cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("a send did not return after its connection was cancelled")
		}
	})
	return done
}

func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatalf("%s did not return", what)
	}
}

// TestSyslogExporter_StalledFimAndRuntimeAlerts pins down how a stalled FIM
// write affects a runtime alert sent at the same time.
func TestSyslogExporter_StalledFimAndRuntimeAlerts(t *testing.T) {
	t.Run("separate instances: the runtime alert is not delayed", func(t *testing.T) {
		fimConn, runtimeConn := newGatedConn(t), newGatedConn(t)
		fimDone := startFimSend(t, exporterOn(fimConn), fimConn)
		fimConn.waitEntered(t, "the FIM alert")

		runtimeDone := startRuleSend(t, exporterOn(runtimeConn), runtimeConn)
		runtimeConn.waitEntered(t, "the runtime alert")
		runtimeConn.release <- struct{}{}
		waitClosed(t, runtimeDone, "the runtime send")

		select {
		case <-fimDone:
			t.Fatal("the FIM write was expected to still be stalled")
		default:
		}
		fimConn.release <- struct{}{}
		waitClosed(t, fimDone, "the FIM send")
	})

	t.Run("shared instance: the runtime alert waits for the FIM write", func(t *testing.T) {
		conn := newGatedConn(t)
		shared := exporterOn(conn)
		fimDone := startFimSend(t, shared, conn)
		conn.waitEntered(t, "the FIM alert")

		runtimeDone := startRuleSend(t, shared, conn)
		// The FIM write holds connMu, so the runtime alert cannot reach the
		// connection until that write returns.
		conn.assertNotEntered(t, 200*time.Millisecond, "the runtime alert, while the FIM write was stalled,")

		conn.release <- struct{}{}
		waitClosed(t, fimDone, "the FIM send")
		conn.waitEntered(t, "the runtime alert")
		conn.release <- struct{}{}
		waitClosed(t, runtimeDone, "the runtime send")
	})
}

// TestInitExportersCreatesSeparateSyslogExporters checks what the runtime and
// FIM buses rely on: two InitExporters calls with the same syslog
// configuration do not share a SyslogExporter.
func TestInitExportersCreatesSeparateSyslogExporters(t *testing.T) {
	t.Setenv("STDOUT_ENABLED", "false")
	for _, name := range []string{"SYSLOG_HOST", "HTTP_ENDPOINT_URL", "EXPORTER_CSV_RULE_PATH", "EXPORTER_CSV_MALWARE_PATH", "EXPORTER_CSV_FIM_PATH"} {
		t.Setenv(name, "")
	}
	receiver, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = receiver.Close() }()
	t.Setenv("SYSLOG_PROTOCOL", "udp")
	cfg := ExportersConfig{SyslogExporter: receiver.LocalAddr().String()}

	syslogOf := func(bus *ExporterBus) *SyslogExporter {
		for _, exp := range bus.exporters {
			if se, ok := exp.(*SyslogExporter); ok {
				return se
			}
		}
		t.Fatal("bus has no syslog exporter")
		return nil
	}
	runtimeBus := InitExporters(cfg, "cluster", "node", nil, "", armotypes.AlertSourcePlatformK8sAgent, nil)
	fimBus := InitExporters(cfg, "cluster", "node", nil, "", armotypes.AlertSourcePlatformK8sAgent, nil)
	assert.NotSame(t, syslogOf(runtimeBus), syslogOf(fimBus))
}
