package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/kubescape/backend/pkg/servicediscovery/schema"
	servicediscoveryv3 "github.com/kubescape/backend/pkg/servicediscovery/v3"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/stretchr/testify/assert"
)

func TestResolveSbomFailureReportReceiverURL(t *testing.T) {
	tests := []struct {
		name          string
		cfg           config.Config
		apiURL        string
		services      schema.IBackendServices
		loadErr       error
		wantURL       string
		wantAPIURL    string
		wantLoadCalls int
	}{
		{
			name:          "disabled by default",
			cfg:           config.Config{},
			apiURL:        "configured.example.com",
			wantLoadCalls: 0,
		},
		{
			name: "failure reporting disabled",
			cfg: config.Config{
				EnableSbomGeneration: true,
			},
			apiURL:        "configured.example.com",
			wantLoadCalls: 0,
		},
		{
			name: "SBOM generation disabled",
			cfg: config.Config{
				EnableSbomFailureReporting: true,
			},
			apiURL:        "configured.example.com",
			wantLoadCalls: 0,
		},
		{
			name: "enabled with configured API URL",
			cfg: config.Config{
				EnableSbomGeneration:       true,
				EnableSbomFailureReporting: true,
			},
			apiURL:        "configured.example.com",
			services:      servicesWithReportReceiverURL("https://receiver.example.com"),
			wantURL:       "https://receiver.example.com",
			wantAPIURL:    "configured.example.com",
			wantLoadCalls: 1,
		},
		{
			name: "enabled with default API URL",
			cfg: config.Config{
				EnableSbomGeneration:       true,
				EnableSbomFailureReporting: true,
			},
			services:      servicesWithReportReceiverURL("https://receiver.example.com"),
			wantURL:       "https://receiver.example.com",
			wantAPIURL:    defaultAPIURL,
			wantLoadCalls: 1,
		},
		{
			name: "service discovery failure",
			cfg: config.Config{
				EnableSbomGeneration:       true,
				EnableSbomFailureReporting: true,
			},
			loadErr:       errors.New("service discovery failed"),
			wantAPIURL:    defaultAPIURL,
			wantLoadCalls: 1,
		},
		{
			name: "nil services",
			cfg: config.Config{
				EnableSbomGeneration:       true,
				EnableSbomFailureReporting: true,
			},
			wantAPIURL:    defaultAPIURL,
			wantLoadCalls: 1,
		},
		{
			name: "empty report receiver URL",
			cfg: config.Config{
				EnableSbomGeneration:       true,
				EnableSbomFailureReporting: true,
			},
			services:      servicesWithReportReceiverURL(""),
			wantAPIURL:    defaultAPIURL,
			wantLoadCalls: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			loadCalls := 0
			var gotAPIURL string
			loader := func(apiURL string) (schema.IBackendServices, error) {
				loadCalls++
				gotAPIURL = apiURL
				return tt.services, tt.loadErr
			}

			gotURL := resolveSbomFailureReportReceiverURL(tt.cfg, tt.apiURL, loader)

			assert.Equal(t, tt.wantURL, gotURL)
			assert.Equal(t, tt.wantLoadCalls, loadCalls)
			assert.Equal(t, tt.wantAPIURL, gotAPIURL)
		})
	}
}

// The signal path cancels health without waiting for active HTTP requests to
// drain; the deferred finish waits for the server to stop. A held connection
// makes that channel stay open, so finish must block until it is released.
func TestStartHealthShutdownStopsWithoutWaitingForDrain(t *testing.T) {
	started := make(chan context.Context, 1)
	release := make(chan struct{})
	stopped := make(chan struct{})
	start := func(ctx context.Context) <-chan struct{} {
		started <- ctx
		go func() {
			<-ctx.Done()
			<-release
			close(stopped)
		}()
		return stopped
	}
	stopHealth, finishHealth := startHealthShutdown(context.Background(), start, func() {})
	healthCtx := <-started

	stopReturned := make(chan struct{})
	go func() {
		stopHealth()
		close(stopReturned)
	}()
	select {
	case <-stopReturned:
	case <-time.After(3 * time.Second):
		t.Fatal("stopHealth waited for the health server to drain")
	}
	select {
	case <-healthCtx.Done():
	default:
		t.Fatal("stopHealth did not cancel the health server context")
	}

	joined := make(chan struct{})
	go func() {
		finishHealth()
		close(joined)
	}()
	select {
	case <-joined:
		t.Fatal("finishHealth returned before the health server stopped")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	select {
	case <-joined:
	case <-time.After(3 * time.Second):
		t.Fatal("finishHealth did not return after the health server stopped")
	}
}

func TestTelemetryFlushDuringHealthDrain(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(entered)
		<-release
	}))
	defer server.Close()
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	requestDone := make(chan error, 1)
	go func() {
		resp, err := server.Client().Get(server.URL)
		if err == nil {
			resp.Body.Close()
		}
		requestDone <- err
	}()
	select {
	case <-entered:
	case err := <-requestDone:
		t.Fatalf("health request ended before reaching handler: %v", err)
	case <-ctx.Done():
		t.Fatal("health request did not reach handler")
	}

	stopped := make(chan struct{})
	var drainErr error
	start := func(healthCtx context.Context) <-chan struct{} {
		go func() {
			<-healthCtx.Done()
			drainErr = server.Config.Shutdown(ctx)
			close(stopped)
		}()
		return stopped
	}
	flushed := make(chan struct{})
	stop, finish := startHealthShutdown(ctx, start, func() { close(flushed) })
	stop()
	joined := make(chan struct{})
	go func() {
		finish()
		close(joined)
	}()
	select {
	case <-flushed:
	case <-ctx.Done():
		t.Fatal("telemetry flush waited for the held health request")
	}
	select {
	case <-joined:
		t.Fatal("shutdown returned with a health request in flight")
	default:
	}
	unblock()
	select {
	case <-joined:
	case <-ctx.Done():
		t.Fatal("shutdown did not finish after releasing the request")
	}
	if drainErr != nil {
		t.Fatal(drainErr)
	}
	if err := <-requestDone; err != nil {
		t.Fatal(err)
	}
}

func servicesWithReportReceiverURL(reportReceiverURL string) schema.IBackendServices {
	services := &servicediscoveryv3.ServicesV3{}
	services.SetReportReceiverHttpUrl(reportReceiverURL)
	return services
}
