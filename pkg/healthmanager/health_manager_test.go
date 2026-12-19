package healthmanager

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	_ "net/http/pprof"
	"sync"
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

	hm := NewHealthManager()
	hm.listener = listener // keep the selected port reserved through Serve startup
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := hm.Start(ctx)
	client := &http.Client{Timeout: time.Second}
	url := fmt.Sprintf("http://%s/livez", listener.Addr().String())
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

// probeListener signals when the server accepts/reads the held connection and
// when shutdown closes the listener, so the test can synchronize without
// sleeps.
type probeListener struct {
	net.Listener
	read      chan struct{}
	closed    chan struct{}
	readOnce  sync.Once
	closeOnce sync.Once
}

func (l *probeListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &readSignalConn{Conn: conn, listener: l}, nil
}

func (l *probeListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return l.Listener.Close()
}

type readSignalConn struct {
	net.Conn
	listener *probeListener
}

func (c *readSignalConn) Read(p []byte) (int, error) {
	c.listener.readOnce.Do(func() { close(c.listener.read) })
	return c.Conn.Read(p)
}

func TestShutdownOrderWithHeldConnection(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pl := &probeListener{
		Listener: listener,
		read:     make(chan struct{}),
		closed:   make(chan struct{}),
	}
	hm := NewHealthManager()
	hm.listener = pl
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := hm.Start(ctx)

	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Send headers without the terminating blank line: the server starts
	// reading but keeps the connection active until shutdown drains it.
	if _, err := conn.Write([]byte("GET /livez HTTP/1.1\r\nHost: health\r\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-pl.read:
	case <-time.After(3 * time.Second):
		t.Fatal("health server did not start reading the held connection")
	}

	// Agent shutdown order: cancel health, run prioritized cleanup without
	// waiting for the server, and join the server before exit.
	cleanupDone := make(chan struct{})
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		defer func() { <-done }()
		cancel()
		close(cleanupDone)
	}()
	select {
	case <-cleanupDone:
	case <-time.After(3 * time.Second):
		t.Fatal("sandbox cleanup blocked behind health server shutdown")
	}
	select {
	case <-pl.closed:
	case <-time.After(3 * time.Second):
		t.Fatal("health server did not close its listener")
	}

	// The active connection holds Shutdown open, so the join must wait for
	// the connection to drain before the server stops.
	select {
	case <-shutdownDone:
		t.Fatal("shutdown join returned while the held connection was open")
	case <-time.After(200 * time.Millisecond):
	}

	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-shutdownDone:
	case <-time.After(3 * time.Second):
		t.Fatal("health server did not stop after the held connection closed")
	}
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
