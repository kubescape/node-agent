//go:build linux

package hostfimsensor

import (
	"fmt"

	"github.com/kubescape/node-agent/pkg/exporters"
	"github.com/opcoder0/fanotify"
)

// NewHostFimSensorWithBackend creates a FIM sensor with explicit backend selection
func NewHostFimSensorWithBackend(
	hostPath string,
	config HostFimConfig,
	exporter exporters.Exporter,
) (HostFimSensor, error) {
	switch config.BackendConfig.BackendType {
	case FimBackendFanotify:
		if !canUseFanotify() {
			return nil, fmt.Errorf("fanotify backend requested but not available")
		}
		return NewHostFimSensorFanotifyWithConfig(hostPath, config.PathConfigs, exporter, config.BatchConfig, config.DedupConfig), nil

	case FimBackendPeriodic:
		if config.PeriodicConfig == nil {
			return nil, fmt.Errorf("periodic backend requires PeriodicConfig")
		}
		return NewHostFimSensorPeriodic(hostPath, config, exporter), nil

	default:
		return nil, fmt.Errorf("unknown backend type: %s", config.BackendConfig.BackendType)
	}
}

// canUseFanotify checks if fanotify is available without actually starting a sensor
func canUseFanotify() bool {
	// Try to create a temporary fanotify listener to test capability
	// Use a temporary directory that we know exists
	tempDir := "/tmp"

	// Try to create a fanotify listener
	listener, err := fanotify.NewListener(tempDir, true, fanotify.PermissionNone)
	if err != nil {
		return false
	}

	// If we can create it, we can use fanotify
	listener.Stop()
	return true
}
