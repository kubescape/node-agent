package hostfimsensor

import (
	"fmt"
	"time"

	"github.com/kubescape/node-agent/pkg/exporters"
	fimtypes "github.com/kubescape/node-agent/pkg/hostfimsensor"
	"github.com/opcoder0/fanotify"
)

// FimBackendType is fimtypes.FimBackendType.
type FimBackendType = fimtypes.FimBackendType

// The FIM backends, as fimtypes declares them.
const (
	FimBackendFanotify = fimtypes.FimBackendFanotify
	FimBackendPeriodic = fimtypes.FimBackendPeriodic
)

// HostFimBackendConfig is fimtypes.HostFimBackendConfig.
type HostFimBackendConfig = fimtypes.HostFimBackendConfig

// HostFimPeriodicConfig is fimtypes.HostFimPeriodicConfig.
type HostFimPeriodicConfig = fimtypes.HostFimPeriodicConfig

// HostFimPathConfig is fimtypes.HostFimPathConfig.
type HostFimPathConfig = fimtypes.HostFimPathConfig

// HostFimBatchConfig is fimtypes.HostFimBatchConfig.
type HostFimBatchConfig = fimtypes.HostFimBatchConfig

// HostFimDedupConfig is fimtypes.HostFimDedupConfig.
type HostFimDedupConfig = fimtypes.HostFimDedupConfig

// HostFimConfig holds the complete FIM configuration
type HostFimConfig struct {
	BackendConfig  HostFimBackendConfig
	PathConfigs    []HostFimPathConfig
	BatchConfig    HostFimBatchConfig
	DedupConfig    HostFimDedupConfig
	PeriodicConfig *HostFimPeriodicConfig // Only used for periodic backend
}

// DefaultHostFimConfig returns a default configuration
func DefaultHostFimConfig() HostFimConfig {
	return HostFimConfig{
		BackendConfig: HostFimBackendConfig{
			BackendType: FimBackendFanotify, // Default to fanotify
		},
		PathConfigs: []HostFimPathConfig{
			{
				Path:     "/etc",
				OnCreate: true,
				OnChange: true,
				OnRemove: true,
				OnRename: true,
				OnChmod:  true,
				OnMove:   true,
			},
		},
		BatchConfig: HostFimBatchConfig{
			MaxBatchSize: 1000,
			BatchTimeout: time.Minute,
		},
		DedupConfig: HostFimDedupConfig{
			DedupEnabled:    true,
			DedupTimeWindow: 5 * time.Minute,
			MaxCacheSize:    1000,
		},
		PeriodicConfig: nil, // Not set by default
	}
}

// DefaultPeriodicConfig returns default periodic scanning configuration
func DefaultPeriodicConfig() HostFimPeriodicConfig {
	return HostFimPeriodicConfig{
		ScanInterval:     5 * time.Minute,
		MaxScanDepth:     10,
		MaxSnapshotNodes: 100000, // 100K file limit
		IncludeHidden:    false,
		ExcludePatterns:  []string{"*.tmp", "*.log.*", "*.swp", "*.bak"},
		MaxFileSize:      100 * 1024 * 1024, // 100MB
		FollowSymlinks:   false,
	}
}

// Validate validates the configuration
func (c *HostFimConfig) Validate() error {
	// Validate backend type
	switch c.BackendConfig.BackendType {
	case FimBackendFanotify, FimBackendPeriodic:
		// Valid backend types
	default:
		return fmt.Errorf("invalid backend type: %s", c.BackendConfig.BackendType)
	}

	// Validate periodic config if using periodic backend
	if c.BackendConfig.BackendType == FimBackendPeriodic {
		if c.PeriodicConfig == nil {
			return fmt.Errorf("periodic backend requires PeriodicConfig")
		}
		if err := c.PeriodicConfig.Validate(); err != nil {
			return fmt.Errorf("invalid periodic config: %w", err)
		}
	}

	// Validate path configs
	if len(c.PathConfigs) == 0 {
		return fmt.Errorf("at least one path configuration is required")
	}

	// Validate batch config
	if c.BatchConfig.MaxBatchSize <= 0 {
		return fmt.Errorf("MaxBatchSize must be positive")
	}
	if c.BatchConfig.BatchTimeout <= 0 {
		return fmt.Errorf("BatchTimeout must be positive")
	}

	// Validate dedup config
	if c.DedupConfig.DedupEnabled {
		if c.DedupConfig.DedupTimeWindow <= 0 {
			return fmt.Errorf("DedupTimeWindow must be positive when deduplication is enabled")
		}
		if c.DedupConfig.MaxCacheSize <= 0 {
			return fmt.Errorf("MaxCacheSize must be positive when deduplication is enabled")
		}
	}

	return nil
}

type HostFimSensor interface {
	Start() error
	Stop()
}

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
