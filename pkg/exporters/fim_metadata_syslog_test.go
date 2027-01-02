//go:build !windows

package exporters

import (
	"net"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/hostfimsensor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFimSyslogMarksUnverifiedMetadata(t *testing.T) {
	event := fimWithMetadataStatus{
		FimEventImpl: &hostfimsensor.FimEventImpl{Path: "/file", EventType: hostfimsensor.FimEventTypeChange},
		status:       "unverified",
	}
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer conn.Close()
	t.Setenv("SYSLOG_PROTOCOL", "udp")
	exporter := InitSyslogExporter(conn.LocalAddr().String())
	require.NotNil(t, exporter)
	t.Cleanup(func() {
		if exporter.writer != nil {
			_ = exporter.writer.Close()
		}
	})
	exporter.SendFimAlerts([]hostfimsensor.FimEvent{event})
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(time.Second)))
	buf := make([]byte, 8192)
	n, _, err := conn.ReadFrom(buf)
	require.NoError(t, err)
	assert.Contains(t, string(buf[:n]), `file_metadata_status="unverified"`)
}
