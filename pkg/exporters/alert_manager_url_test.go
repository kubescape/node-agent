package exporters

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/kubescape/node-agent/pkg/hostfimsensor"
	"github.com/prometheus/alertmanager/api/v2/client/alert"
	"github.com/prometheus/alertmanager/api/v2/models"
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

func TestAlertManagerRejectsRedirects(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var forwarded atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				forwarded.Add(1)
			}))
			defer target.Close()

			var posts atomic.Int32
			receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/redirected" {
					forwarded.Add(1)
					return
				}
				if r.Method == http.MethodPost && r.URL.Path == "/api/v2/alerts" {
					posts.Add(1)
				}
				location := target.URL
				if status == http.StatusFound {
					location = "/redirected"
				}
				http.Redirect(w, r, location, status)
			}))
			defer receiver.Close()

			exporter := InitAlertManagerExporter(receiver.URL)
			require.NotNil(t, exporter)
			response, err := exporter.client.Alert.PostAlerts(alert.NewPostAlertsParams().WithAlerts(models.PostableAlerts{&models.PostableAlert{}}))
			assert.Error(t, err)
			assert.Nil(t, response)
			assert.EqualValues(t, 1, posts.Load())
			assert.Zero(t, forwarded.Load())
		})
	}
}
