package exporters

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/node-agent/pkg/hostfimsensor"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fimWithMetadataStatus struct {
	*hostfimsensor.FimEventImpl
	status string
}

func (f fimWithMetadataStatus) GetFileMetadataStatus() string { return f.status }

func TestFimExportersMarkUnverifiedMetadata(t *testing.T) {
	event := fimWithMetadataStatus{
		FimEventImpl: &hostfimsensor.FimEventImpl{Path: "/file", EventType: hostfimsensor.FimEventTypeChange, FileInode: 42, FileDevice: 7, Uid: 10, Gid: 11, Mode: 0600, FileSize: 12, FileHash: "abc"},
		status:       "unverified",
	}

	t.Run("http", func(t *testing.T) {
		received := make(chan map[string]any, 1)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			if json.NewDecoder(r.Body).Decode(&body) == nil {
				received <- body
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()
		exporter, err := NewHTTPExporter(HTTPExporterConfig{URL: server.URL}, "", "", nil, "", armotypes.AlertSourcePlatformK8sAgent)
		require.NoError(t, err)
		t.Cleanup(func() { _ = exporter.Close() })
		exporter.SendFimAlerts([]hostfimsensor.FimEvent{event, event.FimEventImpl})
		select {
		case body := <-received:
			items, ok := body["events"].([]any)
			require.True(t, ok)
			require.Len(t, items, 2)
			first := items[0].(map[string]any)
			second := items[1].(map[string]any)
			assert.Equal(t, "unverified", first["fileMetadataStatus"])
			assert.NotContains(t, second, "fileMetadataStatus")
		case <-time.After(time.Second):
			t.Fatal("no FIM report received")
		}
	})

	t.Run("csv", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "events.csv")
		exporter := InitCsvExporter("", "", path)
		require.NotNil(t, exporter)
		unavailable := fimWithMetadataStatus{FimEventImpl: event.FimEventImpl, status: "unavailable"}
		exporter.SendFimAlerts([]hostfimsensor.FimEvent{event, unavailable, event.FimEventImpl})
		file, err := os.Open(path)
		require.NoError(t, err)
		defer file.Close()
		records, err := csv.NewReader(file).ReadAll()
		require.NoError(t, err)
		require.Len(t, records, 4)
		for _, record := range records[1:3] {
			require.Len(t, record, len(records[0]))
			for _, i := range []int{2, 3, 4, 5, 6, 7, 8} {
				assert.Empty(t, record[i], "column %d must not present uncertain metadata", i)
			}
		}
		assert.Equal(t, []string{"abc", "12", "42", "7", "10", "11", "384"}, records[3][2:9])
	})

	t.Run("alertmanager", func(t *testing.T) {
		type alertResult struct {
			status string
			err    error
		}
		received := make(chan alertResult, 1)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var alerts []struct {
				Labels map[string]string `json:"labels"`
			}
			err := json.NewDecoder(r.Body).Decode(&alerts)
			var status string
			if len(alerts) != 0 {
				status = alerts[0].Labels["file_metadata_status"]
			}
			received <- alertResult{status: status, err: err}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()
		exporter := InitAlertManagerExporter(server.URL)
		require.NotNil(t, exporter)
		exporter.SendFimAlerts([]hostfimsensor.FimEvent{event})
		select {
		case result := <-received:
			require.NoError(t, result.err)
			assert.Equal(t, "unverified", result.status)
		case <-time.After(time.Second):
			t.Fatal("no alert received")
		}
	})

	t.Run("stdout", func(t *testing.T) {
		var output bytes.Buffer
		logger := log.New()
		logger.SetFormatter(&log.JSONFormatter{})
		logger.SetOutput(&output)
		(&StdoutExporter{logger: logger}).SendFimAlerts([]hostfimsensor.FimEvent{event})
		var got map[string]any
		require.NoError(t, json.Unmarshal(output.Bytes(), &got))
		assert.Equal(t, "unverified", got["fileMetadataStatus"])
	})

	t.Run("syslog", func(t *testing.T) {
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
		assert.True(t, strings.Contains(string(buf[:n]), `file_metadata_status="unverified"`))
	})
}
