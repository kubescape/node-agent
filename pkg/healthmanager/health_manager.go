package healthmanager

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/kubescape/node-agent/pkg/containerwatcher"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
)

type HealthManager struct {
	containerWatcher containerwatcher.ContainerWatcher
	port             int
	listener         net.Listener

	checksMu       sync.RWMutex
	livenessChecks []livenessCheck
}

type livenessCheck struct {
	name  string
	check func() error
}

func NewHealthManager() *HealthManager {
	return &HealthManager{
		port: 7888,
	}
}

func (h *HealthManager) SetContainerWatcher(containerWatcher containerwatcher.ContainerWatcher) {
	h.containerWatcher = containerWatcher
}

// Start serves health probes until ctx is canceled and returns a channel that
// closes after the HTTP server has stopped.
func (h *HealthManager) Start(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv := h.newServer()
		logger.L().Info("starting health manager", helpers.Int("port", h.port))
		listener := h.listener
		if listener == nil {
			var err error
			listener, err = net.Listen("tcp", srv.Addr)
			if err != nil {
				logger.L().Ctx(ctx).Fatal("HealthManager - failed to start", helpers.Error(err), helpers.Int("port", h.port))
				return
			}
		}
		serveErr := make(chan error, 1)
		go func() { serveErr <- srv.Serve(listener) }()
		select {
		case err := <-serveErr:
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.L().Ctx(ctx).Fatal("HealthManager - failed to start", helpers.Error(err), helpers.Int("port", h.port))
			}
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := srv.Shutdown(shutdownCtx); err != nil {
				logger.L().Ctx(ctx).Error("HealthManager - graceful shutdown failed", helpers.Error(err), helpers.Int("port", h.port))
				if closeErr := srv.Close(); closeErr != nil {
					logger.L().Ctx(ctx).Error("HealthManager - forced shutdown failed", helpers.Error(closeErr), helpers.Int("port", h.port))
				}
			}
			if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.L().Ctx(ctx).Fatal("HealthManager - failed to stop", helpers.Error(err), helpers.Int("port", h.port))
			}
		}
	}()
	return done
}

// newServer builds the health server on its own mux, not DefaultServeMux, so
// it serves only the probe endpoints and not handlers other packages register
// globally (such as net/http/pprof).
func (h *HealthManager) newServer() *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/livez", h.livenessProbe)
	mux.HandleFunc("/readyz", h.readinessProbe)
	return &http.Server{
		Addr:         fmt.Sprintf(":%d", h.port),
		Handler:      mux,
		WriteTimeout: 15 * time.Second,
		ReadTimeout:  15 * time.Second,
	}
}

// AddLivenessCheck makes /livez fail while check returns an error. Register
// only conditions a restart fixes: a failing liveness probe restarts the
// container. check must be fast and must not block.
func (h *HealthManager) AddLivenessCheck(name string, check func() error) {
	h.checksMu.Lock()
	defer h.checksMu.Unlock()
	h.livenessChecks = append(h.livenessChecks, livenessCheck{name: name, check: check})
}

func (h *HealthManager) livenessProbe(w http.ResponseWriter, _ *http.Request) {
	h.checksMu.RLock()
	checks := h.livenessChecks
	h.checksMu.RUnlock()
	var errs []error
	for _, c := range checks {
		if err := c.check(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", c.name, err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		logger.L().Warning("HealthManager - liveness check failed", helpers.Error(err))
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (h *HealthManager) readinessProbe(w http.ResponseWriter, _ *http.Request) {
	if h.containerWatcher != nil && h.containerWatcher.Ready() {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusInternalServerError)
}
