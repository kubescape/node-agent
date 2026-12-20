// Package hostfimsensor holds the FIM event types and the FIM configuration
// types. The sensors are in package hostfimsensor/v1.
package hostfimsensor

import (
	"fmt"
	"time"
)

// The FIM configuration types live here, in the light interface package, so
// pkg/config can hold them without importing the FIM sensor (and the
// exporters it uses). Package hostfimsensor/v1 re-exports each name.

// FimBackendType represents the type of FIM backend to use
type FimBackendType string

// The FIM backends.
const (
	FimBackendFanotify FimBackendType = "fanotify"
	FimBackendPeriodic FimBackendType = "periodic"
)

// HostFimBackendConfig holds backend selection configuration
type HostFimBackendConfig struct {
	BackendType FimBackendType // Explicit backend selection
}

// HostFimPeriodicConfig holds configuration for periodic scanning
type HostFimPeriodicConfig struct {
	ScanInterval     time.Duration // How often to scan (e.g., 5 minutes)
	MaxScanDepth     int           // Maximum directory depth to scan
	MaxSnapshotNodes int           // Maximum number of nodes in snapshot
	IncludeHidden    bool          // Whether to include hidden files
	ExcludePatterns  []string      // Glob patterns to exclude
	MaxFileSize      int64         // Maximum file size to track
	FollowSymlinks   bool          // Whether to follow symbolic links
}

// Validate validates the periodic configuration
func (c *HostFimPeriodicConfig) Validate() error {
	if c.ScanInterval <= 0 {
		return fmt.Errorf("ScanInterval must be positive")
	}
	if c.MaxScanDepth < 0 {
		return fmt.Errorf("MaxScanDepth must be non-negative")
	}
	if c.MaxSnapshotNodes <= 0 {
		return fmt.Errorf("MaxSnapshotNodes must be positive")
	}
	if c.MaxFileSize < 0 {
		return fmt.Errorf("MaxFileSize must be non-negative")
	}
	return nil
}

// HostFimPathConfig is one watched path and the operations reported for it.
type HostFimPathConfig struct {
	Path     string
	OnCreate bool
	OnChange bool
	OnRemove bool
	OnRename bool
	OnChmod  bool
	OnMove   bool
}

// HostFimBatchConfig bounds how FIM events are batched before export.
type HostFimBatchConfig struct {
	MaxBatchSize int           // Maximum number of events in a batch
	BatchTimeout time.Duration // Maximum time to wait before sending a batch
}

// HostFimDedupConfig configures the de-duplication of FIM events.
type HostFimDedupConfig struct {
	DedupEnabled    bool          // Whether de-duplication is enabled
	DedupTimeWindow time.Duration // Time window for de-duplication (default: 1 minute)
	MaxCacheSize    int           // Maximum number of events to cache (default: 1000)
}
