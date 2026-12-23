package fimmanager

import (
	"context"
	"fmt"
	"os"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/exporters"
	"github.com/kubescape/node-agent/pkg/hostfimsensor/v1"
)

// FIMManager manages the File Integrity Monitoring functionality
type FIMManager struct {
	cfg           config.Config
	sensor        hostfimsensor.HostFimSensor
	newFallback   func() (hostfimsensor.HostFimSensor, error) // nil without a fallback
	exporter      exporters.Exporter
	clusterName   string
	nodeName      string
	cloudMetadata *armotypes.CloudMetadata
	running       bool
}

// NewFIMManager creates a new FIM manager
func NewFIMManager(cfg config.Config, clusterName string, exporter exporters.Exporter, cloudMetadata *armotypes.CloudMetadata) (*FIMManager, error) {
	if !cfg.EnableFIM {
		logger.L().Info("FIM is disabled in configuration")
		return &FIMManager{
			cfg:         cfg,
			clusterName: clusterName,
			nodeName:    cfg.NodeName,
			exporter:    exporter,
			running:     false,
		}, nil
	}

	// Get path configurations
	pathConfigs := cfg.FIM.GetFIMPathConfigs()
	if len(pathConfigs) == 0 {
		return nil, fmt.Errorf("no directories configured for FIM monitoring")
	}

	// Get host root path from environment variable
	hostRoot, exists := os.LookupEnv("HOST_ROOT")
	if !exists {
		hostRoot = "/host"
	}

	// Create FIM sensor with backend selection based on configuration
	hostFimConfig := hostfimsensor.HostFimConfig{
		BackendConfig:  cfg.FIM.BackendConfig,
		PathConfigs:    pathConfigs,
		BatchConfig:    cfg.FIM.BatchConfig,
		DedupConfig:    cfg.FIM.DedupConfig,
		PeriodicConfig: cfg.FIM.PeriodicConfig,
	}

	newSensor := func(backend hostfimsensor.FimBackendType) (hostfimsensor.HostFimSensor, error) {
		sensorConfig := hostFimConfig
		sensorConfig.BackendConfig.BackendType = backend
		return hostfimsensor.NewHostFimSensorWithBackend(
			hostRoot, // host root path mount
			sensorConfig,
			exporter,
		)
	}

	// The periodic scanner stands in for fanotify where fanotify cannot be used.
	var newFallback func() (hostfimsensor.HostFimSensor, error)
	if hostFimConfig.BackendConfig.BackendType == hostfimsensor.FimBackendFanotify && hostFimConfig.PeriodicConfig != nil {
		newFallback = func() (hostfimsensor.HostFimSensor, error) {
			return newSensor(hostfimsensor.FimBackendPeriodic)
		}
	}

	sensor, err := newSensor(hostFimConfig.BackendConfig.BackendType)
	if err != nil && newFallback != nil {
		logger.L().Warning("FIM backend is not available, using the periodic backend", helpers.Error(err))
		sensor, err = newFallback()
		newFallback = nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to create FIM sensor: %w", err)
	}

	return &FIMManager{
		cfg:           cfg,
		sensor:        sensor,
		newFallback:   newFallback,
		exporter:      exporter,
		clusterName:   clusterName,
		nodeName:      cfg.NodeName,
		cloudMetadata: cloudMetadata,
		running:       false,
	}, nil
}

// Start starts the FIM monitoring
func (fm *FIMManager) Start(ctx context.Context) error {
	if !fm.cfg.EnableFIM {
		logger.L().Info("FIM is disabled, skipping start")
		return nil
	}

	if fm.running {
		return fmt.Errorf("FIM manager is already running")
	}

	logger.L().Info("Starting FIM monitoring",
		helpers.String("clusterName", fm.clusterName),
		helpers.String("nodeName", fm.nodeName),
		helpers.Int("directories", len(fm.cfg.FIM.Directories)))

	// Start the FIM sensor
	err := fm.sensor.Start()
	if err != nil && fm.newFallback != nil {
		logger.L().Warning("FIM backend failed to start, using the periodic backend", helpers.Error(err))
		if fm.sensor, err = fm.newFallback(); err == nil {
			err = fm.sensor.Start()
		}
	}
	if err != nil {
		return fmt.Errorf("failed to start FIM sensor: %w", err)
	}

	fm.running = true
	logger.L().Info("FIM monitoring started successfully")
	return nil
}

// Stop stops the FIM monitoring
func (fm *FIMManager) Stop() {
	if !fm.running {
		return
	}

	logger.L().Info("Stopping FIM monitoring")
	fm.sensor.Stop()
	fm.running = false
	logger.L().Info("FIM monitoring stopped")
}

// IsRunning returns whether the FIM manager is running
func (fm *FIMManager) IsRunning() bool {
	return fm.running
}

// GetStatus returns the current status of the FIM manager
func (fm *FIMManager) GetStatus() map[string]any {
	status := map[string]any{
		"enabled":     fm.cfg.EnableFIM,
		"running":     fm.running,
		"directories": len(fm.cfg.FIM.Directories),
	}

	if fm.cfg.EnableFIM {
		status["backendConfig"] = fm.cfg.FIM.BackendConfig
		status["batchConfig"] = fm.cfg.FIM.BatchConfig
		status["dedupConfig"] = fm.cfg.FIM.DedupConfig
		if fm.cfg.FIM.PeriodicConfig != nil {
			status["periodicConfig"] = fm.cfg.FIM.PeriodicConfig
		}
	}

	return status
}
