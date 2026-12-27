//go:build !windows

package exporters

import (
	"net"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/node-agent/pkg/hostfimsensor"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stalledFimExporter returns an exporter whose connection is never read, so a
// FIM write blocks until writeTimeout, and starts a FIM send on it. The
// returned channel is closed when that send returns.
func stalledFimExporter(t *testing.T, writeTimeout time.Duration) (*SyslogExporter, <-chan struct{}) {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() {
		_ = serverConn.Close()
		_ = clientConn.Close()
	})
	exp := &SyslogExporter{conn: clientConn, protocol: "tcp", writeTimeout: writeTimeout}

	fimDone := make(chan struct{})
	go func() {
		defer close(fimDone)
		exp.SendFimAlerts([]hostfimsensor.FimEvent{&hostfimsensor.FimEventImpl{Path: "/etc/passwd"}})
	}()
	// Wait until the FIM send holds the connection lock.
	require.Eventually(t, func() bool {
		if exp.connMu.TryLock() {
			exp.connMu.Unlock()
			return false
		}
		return true
	}, time.Second, time.Millisecond)
	return exp, fimDone
}

// TestSyslogExporter_StalledFimAndRuntimeAlerts pins down how a stalled FIM
// write affects a runtime alert sent at the same time.
func TestSyslogExporter_StalledFimAndRuntimeAlerts(t *testing.T) {
	ruleAlert := &types.GenericRuleFailure{}

	t.Run("separate instances: the runtime alert is not delayed", func(t *testing.T) {
		const fimStall = 2 * time.Second
		_, fimDone := stalledFimExporter(t, fimStall)

		receiver, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		defer func() { _ = receiver.Close() }()
		t.Setenv("SYSLOG_PROTOCOL", "udp")
		runtimeExp := InitSyslogExporter(receiver.LocalAddr().String())
		require.NotNil(t, runtimeExp)

		start := time.Now()
		runtimeExp.SendRuleAlert(ruleAlert)
		require.NoError(t, receiver.SetReadDeadline(time.Now().Add(time.Second)))
		buf := make([]byte, 64*1024)
		_, _, err = receiver.ReadFrom(buf)
		require.NoError(t, err, "the runtime alert was not delivered")
		assert.Less(t, time.Since(start), fimStall/2, "the runtime alert waited for the FIM write")

		select {
		case <-fimDone:
			t.Fatal("the FIM write was expected to still be stalled")
		default:
		}
	})

	t.Run("shared instance: the runtime alert waits for the FIM write", func(t *testing.T) {
		const fimStall = 300 * time.Millisecond
		shared, fimDone := stalledFimExporter(t, fimStall)

		start := time.Now()
		shared.SendRuleAlert(ruleAlert)
		assert.GreaterOrEqual(t, time.Since(start), fimStall/2, "the runtime alert did not wait for the connection lock")
		<-fimDone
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
