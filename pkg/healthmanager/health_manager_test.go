package healthmanager

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	_ "net/http/pprof"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/containerwatcher"
	"github.com/stretchr/testify/assert"
)

type mockUnreadyWatcher struct {
	containerwatcher.ContainerWatcherMock
}

func (m *mockUnreadyWatcher) Ready() bool {
	return false
}

func TestNewHealthManager(t *testing.T) {
	hm := NewHealthManager()
	assert.NotNil(t, hm)
	assert.Equal(t, 7888, hm.port)
	assert.Nil(t, hm.containerWatcher)
}

func TestLivenessProbe_AlwaysReturnsOK(t *testing.T) {
	hm := NewHealthManager()

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/livez", nil)
	w := httptest.NewRecorder()

	hm.livenessProbe(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
}

func TestReadinessProbe(t *testing.T) {
	tests := []struct {
		name           string
		setWatcher     bool
		isReady        bool
		expectedStatus int
	}{
		{
			name:           "nil container watcher returns 500",
			setWatcher:     false,
			expectedStatus: http.StatusInternalServerError,
		},
		{
			name:           "unready container watcher returns 500",
			setWatcher:     true,
			isReady:        false,
			expectedStatus: http.StatusInternalServerError,
		},
		{
			name:           "container watcher ready returns 200",
			setWatcher:     true,
			isReady:        true,
			expectedStatus: http.StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hm := NewHealthManager()

			if tt.setWatcher {
				if tt.isReady {
					hm.SetContainerWatcher(&containerwatcher.ContainerWatcherMock{})
				} else {
					hm.SetContainerWatcher(&mockUnreadyWatcher{})
				}
			}

			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/readyz", nil)
			w := httptest.NewRecorder()

			hm.readinessProbe(w, req)

			assert.Equal(t, tt.expectedStatus, w.Code)
		})
	}
}

func TestSetContainerWatcher(t *testing.T) {
	hm := NewHealthManager()
	assert.Nil(t, hm.containerWatcher)

	mock := &containerwatcher.ContainerWatcherMock{}
	hm.SetContainerWatcher(mock)

	assert.NotNil(t, hm.containerWatcher)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/readyz", nil)
	w := httptest.NewRecorder()
	hm.readinessProbe(w, req)
	assert.Equal(t, http.StatusOK, w.Code)
}

func TestNewServer_ServesOnlyProbes(t *testing.T) {
	hm := NewHealthManager()
	hm.SetContainerWatcher(&containerwatcher.ContainerWatcherMock{})
	srv := hm.newServer()

	assert.NotNil(t, srv.Handler)
	assert.NotSame(t, http.DefaultServeMux, srv.Handler, "handler must not be http.DefaultServeMux")

	for path, want := range map[string]int{
		"/livez":               http.StatusOK,
		"/readyz":              http.StatusOK,
		"/debug/pprof/":        http.StatusNotFound,
		"/debug/pprof/profile": http.StatusNotFound,
	} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		srv.Handler.ServeHTTP(w, req)
		assert.Equal(t, want, w.Code, path)
	}
}

func TestStartStopsServerWhenContextIsCanceled(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}

	hm := NewHealthManager()
	hm.port = port
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := hm.Start(ctx)
	client := &http.Client{Timeout: time.Second}
	url := fmt.Sprintf("http://127.0.0.1:%d/livez", port)
	assert.Eventually(t, func() bool {
		resp, err := client.Get(url)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, 3*time.Second, 10*time.Millisecond, "health server did not start")

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("health server did not stop after its context was canceled")
	}

	resp, err := client.Get(url)
	if resp != nil {
		resp.Body.Close()
	}
	assert.Error(t, err, "health server still accepts requests after shutdown")
}

func TestLivenessProbe_Checks(t *testing.T) {
	hm := NewHealthManager()
	var failing error
	hm.AddLivenessCheck("ok", func() error { return nil })
	hm.AddLivenessCheck("container-hook", func() error { return failing })

	probe := func() *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/livez", nil)
		w := httptest.NewRecorder()
		hm.livenessProbe(w, req)
		return w
	}

	assert.Equal(t, http.StatusOK, probe().Code)

	failing = errors.New("gatekeeper lost")
	w := probe()
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.Contains(t, w.Body.String(), "container-hook: gatekeeper lost")

	failing = nil
	assert.Equal(t, http.StatusOK, probe().Code)
}
