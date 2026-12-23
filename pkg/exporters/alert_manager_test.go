package exporters

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/node-agent/pkg/hostfimsensor"
	mmtypes "github.com/kubescape/node-agent/pkg/malwaremanager/v1/types"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSendRuleAlertIdentityLabels(t *testing.T) {
	uid, gid := uint32(1000), uint32(4294967295)
	zero := uint32(0)
	for _, tc := range []struct {
		name     string
		uid, gid *uint32
		wantUID  string
		wantGID  string
	}{
		{name: "values", uid: &uid, gid: &gid, wantUID: "1000", wantGID: "4294967295"},
		{name: "root", uid: &zero, gid: &zero, wantUID: "0", wantGID: "0"},
		{name: "missing", wantUID: "0", wantGID: "0"},
		{name: "missing uid", gid: &gid, wantUID: "0", wantGID: "4294967295"},
		{name: "missing gid", uid: &uid, wantUID: "1000", wantGID: "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			received := make(chan []byte, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				received <- body
				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()
			exporter := InitAlertManagerExporter(strings.TrimPrefix(server.URL, "http://"))
			require.NotNil(t, exporter)
			exporter.SendRuleAlert(&types.GenericRuleFailure{
				RuntimeProcessDetails: armotypes.ProcessTree{
					ProcessTree: armotypes.Process{Uid: tc.uid, Gid: tc.gid},
				},
			})
			var body []byte
			select {
			case body = <-received:
			default:
				t.Fatal("alert was not sent")
			}
			var alerts []struct {
				Labels map[string]string `json:"labels"`
			}
			require.NoError(t, json.Unmarshal(body, &alerts))
			require.Len(t, alerts, 1)
			assert.Equal(t, tc.wantUID, alerts[0].Labels["uid"])
			assert.Equal(t, tc.wantGID, alerts[0].Labels["gid"])
		})
	}
}

func TestAlertManagerExporterURL(t *testing.T) {
	for _, tc := range []struct {
		name     string
		tls      bool
		url      func(address string) string
		wantPath string
	}{
		{name: "host and port", url: func(a string) string { return a }, wantPath: "/api/v2/alerts"},
		{name: "http", url: func(a string) string { return "http://" + a }, wantPath: "/api/v2/alerts"},
		{name: "trailing slash", url: func(a string) string { return "http://" + a + "/" }, wantPath: "/api/v2/alerts"},
		{name: "route prefix", url: func(a string) string { return "http://" + a + "/alertmanager" }, wantPath: "/alertmanager/api/v2/alerts"},
		{name: "https", tls: true, url: func(a string) string { return "https://" + a }, wantPath: "/api/v2/alerts"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			paths := make(chan string, 1)
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				paths <- r.URL.Path
				w.WriteHeader(http.StatusOK)
			})
			server := httptest.NewUnstartedServer(handler)
			if tc.tls {
				server.StartTLS()
				// The client copies the default transport, so this makes it trust the test certificate.
				original := http.DefaultTransport
				http.DefaultTransport = server.Client().Transport
				t.Cleanup(func() { http.DefaultTransport = original })
			} else {
				server.Start()
			}
			defer server.Close()

			exporter := InitAlertManagerExporter(tc.url(server.Listener.Addr().String()))
			require.NotNil(t, exporter)
			exporter.SendFimAlerts([]hostfimsensor.FimEvent{&hostfimsensor.FimEventImpl{Path: "/etc/passwd"}})

			select {
			case got := <-paths:
				assert.Equal(t, tc.wantPath, got)
			default:
				t.Fatal("alert was not sent")
			}
		})
	}
}

func TestAlertManagerExporterInvalidURL(t *testing.T) {
	for _, url := range []string{"", "http://", "tcp://alertmanager:9093", "http://alertmanager:port", "http://alertmanager:9093/team%25ops",
		"http://alertmanager:9093/team%3Fops", "http://alertmanager:9093/team%23ops", "http://alertmanager:9093/team%2fops", "http://user:s3cret@alertmanager:9093"} {
		assert.Nil(t, InitAlertManagerExporter(url), "url %q", url)
	}
}

func TestAlertManagerTransportConfigErrorHidesPassword(t *testing.T) {
	for _, url := range []string{"http://user:s3cret@alertmanager:port", "http://user:s3cret/x@alertmanager:9093", "http://user:s3cret@alertmanager:9093"} {
		_, err := alertManagerTransportConfig(url)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "s3cret")
	}
}

func TestAlertManagerTransportConfigIPv6Zone(t *testing.T) {
	for address, host := range map[string]string{
		"[fe80::1%eth0]:9093":          "[fe80::1%eth0]:9093",
		"[fe80::1%25]:9093":            "[fe80::1%25]:9093", // the zone is interface index 25
		"[fe80::1%251]:9093":           "[fe80::1%251]:9093",
		"http://[fe80::1%25eth0]:9093": "[fe80::1%eth0]:9093",
		"http://[fe80::1%2525]:9093":   "[fe80::1%25]:9093",
	} {
		cfg, err := alertManagerTransportConfig(address)
		if assert.NoError(t, err, address) {
			assert.Equal(t, host, cfg.Host, address)
		}
	}
}

func TestSendAlert(t *testing.T) {
	// Set up a mock Alertmanager server
	receivedData := make(chan []byte, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		bodyData, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("Failed to read request body: %v", err)
		}
		receivedData <- bodyData
	}))
	defer server.Close()

	// Create a new Alertmanager exporter
	exporter := InitAlertManagerExporter(strings.Replace(server.URL, "http://", "", 1))
	if exporter == nil {
		t.Fatalf("Failed to create new Alertmanager exporter")
	}
	// Call SendAlert

	exporter.SendRuleAlert(&types.GenericRuleFailure{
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
	bytesData := <-receivedData

	// Assert the request body is correct
	var alerts []map[string]any
	if err := json.Unmarshal(bytesData, &alerts); err != nil {
		t.Fatalf("Failed to unmarshal request body: %v", err)
	}
	assert.Equal(t, 1, len(alerts))
	alert := alerts[0]
	alertLabels := alert["labels"].(map[string]any)
	assert.Equal(t, "KubescapeRuleViolated", alertLabels["alertname"])
	assert.Equal(t, "testrule", alertLabels["rule_name"])
	assert.Equal(t, "testcontainerid", alertLabels["container_id"])
	assert.Equal(t, "testcontainer", alertLabels["container_name"])
	assert.Equal(t, "testnamespace", alertLabels["namespace"])
	assert.Equal(t, "testpodname", alertLabels["pod_name"])
	assert.Equal(t, "", alertLabels["node_name"])
	assert.Equal(t, "0", alertLabels["severity"])
	assert.Equal(t, "Rule 'testrule' in 'testpodname' namespace 'testnamespace' failed", alert["annotations"].(map[string]any)["summary"])
	assert.Equal(t, "Application profile is missing", alert["annotations"].(map[string]any)["message"])
	assert.Equal(t, strings.HasPrefix(fmt.Sprint(alert["generatorURL"]), "https://armosec.github.io/kubecop/alertviewer/"), true)
}

func TestSendMalwareAlert(t *testing.T) {
	// Set up a mock Alertmanager server
	receivedData := make(chan []byte, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		bodyData, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("Failed to read request body: %v", err)
		}
		receivedData <- bodyData
	}))
	defer server.Close()
	// os.Setenv("ALERTMANAGER_URL", "localhost:9093")

	// Create a new Alertmanager exporter
	exporter := InitAlertManagerExporter(strings.Replace(server.URL, "http://", "", 1))
	if exporter == nil {
		t.Fatalf("Failed to create new Alertmanager exporter")
	}
	// Call SendAlert
	exporter.SendMalwareAlert(&mmtypes.GenericMalwareResult{
		BasicRuntimeAlert: armotypes.BaseRuntimeAlert{
			AlertName:  "testmalware",
			Size:       "2MiB",
			MD5Hash:    "testmalwarehash",
			SHA1Hash:   "testmalwarehash",
			SHA256Hash: "testmalwarehash",
		},
		TriggerEvent: &utils.StructEvent{
			ContainerID: "testmalwarecontainerid",
			Container:   "testmalwarecontainername",
			Namespace:   "testmalwarenamespace",
			Pod:         "testmalwarepodname",
		},
		MalwareRuntimeAlert: armotypes.MalwareAlert{
			MalwareDescription: "testmalwaredescription",
		},
	})
	bytesData := <-receivedData

	// Assert the request body is correct
	var alerts []map[string]any
	if err := json.Unmarshal(bytesData, &alerts); err != nil {
		t.Fatalf("Failed to unmarshal request body: %v", err)
	}
	assert.Equal(t, 1, len(alerts))
	alert := alerts[0]
	alertLabels := alert["labels"].(map[string]any)
	assert.Equal(t, "KubescapeMalwareDetected", alertLabels["alertname"])
	assert.Equal(t, "testmalwarecontainerid", alertLabels["container_id"])
	assert.Equal(t, "testmalwarecontainername", alertLabels["container_name"])
	assert.Equal(t, "testmalwarenamespace", alertLabels["namespace"])
	assert.Equal(t, "testmalwarepodname", alertLabels["pod_name"])
	assert.Equal(t, "", alertLabels["node_name"])
	assert.Equal(t, "critical", alertLabels["severity"])
	assert.Equal(t, strings.HasPrefix(fmt.Sprint(alert["generatorURL"]), "https://armosec.github.io/kubecop/alertviewer/"), true)
}

func TestSendFimAlerts(t *testing.T) {
	receivedData := make(chan []byte, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyData, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		receivedData <- bodyData
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	exporter := InitAlertManagerExporter(strings.TrimPrefix(server.URL, "http://"))
	require.NotNil(t, exporter)

	// Empty or nil-only slices should not send a request.
	exporter.SendFimAlerts(nil)
	exporter.SendFimAlerts([]hostfimsensor.FimEvent{nil})
	select {
	case <-receivedData:
		t.Fatal("unexpected request for empty FIM events")
	default:
	}

	exporter.SendFimAlerts([]hostfimsensor.FimEvent{
		nil,
		&hostfimsensor.FimEventImpl{
			Path:        "/etc/shadow",
			EventType:   hostfimsensor.FimEventTypeChange,
			FileHash:    "deadbeef",
			Timestamp:   time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
			Uid:         0,
			Gid:         42,
			Mode:        0640,
			FileSize:    1024,
			FileInode:   999,
			FileDevice:  11,
			ProcessPid:  321,
			ProcessName: "passwd",
			ProcessArgs: []string{"passwd", "root"},
			HostName:    "node-1",
			AgentId:     "agent-1",
		},
	})

	var bytesData []byte
	select {
	case bytesData = <-receivedData:
	default:
		t.Fatal("FIM alert was not sent")
	}

	var alerts []map[string]any
	require.NoError(t, json.Unmarshal(bytesData, &alerts))
	require.Len(t, alerts, 1)

	labels := alerts[0]["labels"].(map[string]any)
	assert.Equal(t, "KubescapeFimEventDetected", labels["alertname"])
	assert.Equal(t, "change", labels["event_type"])
	assert.Equal(t, "2026-01-02T03:04:05Z", labels["event_timestamp"])
	assert.Equal(t, "/etc/shadow", labels["path"])
	assert.Equal(t, "deadbeef", labels["file_hash"])
	assert.Equal(t, "1024", labels["file_size"])
	assert.Equal(t, "999", labels["file_inode"])
	assert.Equal(t, "11", labels["file_device"])
	assert.Equal(t, "0", labels["uid"])
	assert.Equal(t, "42", labels["gid"])
	assert.Equal(t, "416", labels["mode"])
	assert.NotContains(t, labels, "process_pid")
	assert.NotContains(t, labels, "process_name")
	assert.NotContains(t, labels, "process_args")
	assert.Equal(t, "node-1", labels["host"])
	assert.Equal(t, "agent-1", labels["agent_id"])
	assert.Equal(t, "warning", labels["severity"])

	annotations := alerts[0]["annotations"].(map[string]any)
	assert.Equal(t, "FIM 'change' event detected on path '/etc/shadow' on host 'node-1'", annotations["summary"])
	assert.Equal(t, "File integrity monitoring detected change event on path /etc/shadow on host node-1", annotations["description"])
}
