package exporters

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/kubescape/node-agent/pkg/hostfimsensor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
		{name: "repeated slashes", url: func(a string) string { return "http://" + a + "/team//alerts" }, wantPath: "/team/alerts/api/v2/alerts"},
		{name: "dot segments", url: func(a string) string { return "http://" + a + "/team/./old/../alerts" }, wantPath: "/team/alerts/api/v2/alerts"},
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
