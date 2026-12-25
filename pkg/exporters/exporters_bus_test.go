package exporters

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/node-agent/pkg/hostfimsensor"
	"github.com/stretchr/testify/assert"
)

// Runtime detection and FIM call InitExporters once each. A refused Alertmanager
// address in the FIM configuration must not end the process.
func TestInitExportersRefusedFIMAddressKeepsTheRuntimeBus(t *testing.T) {
	t.Setenv("STDOUT_ENABLED", "false")
	for _, name := range []string{"SYSLOG_HOST", "HTTP_ENDPOINT_URL", "EXPORTER_CSV_RULE_PATH", "EXPORTER_CSV_MALWARE_PATH", "EXPORTER_CSV_FIM_PATH"} {
		t.Setenv(name, "")
	}
	alerts := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { alerts <- struct{}{} }))
	defer server.Close()
	initExporters := func(address string) *ExporterBus {
		return InitExporters(ExportersConfig{AlertManagerExporterUrls: []string{address}}, "cluster", "node", nil, "", armotypes.AlertSourcePlatformK8sAgent, nil)
	}
	events := []hostfimsensor.FimEvent{&hostfimsensor.FimEventImpl{Path: "/etc/passwd"}}

	runtimeBus := initExporters(server.Listener.Addr().String())
	fimBus := initExporters("tcp://alertmanager:9093")

	fimBus.SendFimAlerts(events)
	assert.Empty(t, alerts)
	runtimeBus.SendFimAlerts(events)
	assert.Len(t, alerts, 1, "the runtime bus still sends alerts")
}
