package healthmanager

import (
	"context"
	"errors"
	"fmt"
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

func (h *HealthManager) Start(ctx context.Context) {
	go func() {
		srv := h.newServer()
		logger.L().Info("starting health manager", helpers.Int("port", h.port))
		if err := srv.ListenAndServe(); err != nil {
			logger.L().Ctx(ctx).Fatal("HealthManager - failed to start", helpers.Error(err), helpers.Int("port", h.port))
		}
	}()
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
