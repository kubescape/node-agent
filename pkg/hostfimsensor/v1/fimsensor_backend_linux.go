//go:build linux

package hostfimsensor

import (
	"fmt"

	"github.com/kubescape/node-agent/pkg/exporters"
	"golang.org/x/sys/unix"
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
			return nil, fmt.Errorf("fanotify backend requested but not available (it needs CAP_SYS_ADMIN and Linux 5.9)")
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
	// Without CAP_SYS_ADMIN the kernel can still create a listener, but it hides the process
	// that caused an event. It refuses the unlimited queue, which is requested only here.
	fd, err := unix.FanotifyInit(fanotifyInitFlags|unix.FAN_UNLIMITED_QUEUE, unix.O_RDONLY)
	if err != nil {
		return false
	}
	_ = unix.Close(fd)
	return true
}
