// Package exporterconfig holds the HTTP exporter configuration and its
// defaults, without the exporters. Code that only reads or validates the
// configuration (pkg/config, an agent that builds its own exporter) imports
// this package instead of pkg/exporters. Package exporters re-exports each
// name.
package exporterconfig

import (
	"fmt"
	"time"
)

const (
	// DefaultTimeout is the request timeout Validate sets when TimeoutSeconds is 0.
	DefaultTimeout = 5 * time.Second
	// DefaultMaxAlertsPerMinute is the alert rate Validate sets when MaxAlertsPerMinute is 0.
	DefaultMaxAlertsPerMinute = 100
	// DefaultMethod is the HTTP method Validate sets when Method is empty.
	DefaultMethod = "POST"
)

// ExportersConfig selects and configures the alert exporters.
type ExportersConfig struct {
	StdoutExporter           *bool               `mapstructure:"stdoutExporter"`
	HTTPExporterConfig       *HTTPExporterConfig `mapstructure:"httpExporterConfig"`
	SyslogExporter           string              `mapstructure:"syslogExporterURL"`
	CsvRuleExporterPath      string              `mapstructure:"CsvRuleExporterPath"`
	CsvMalwareExporterPath   string              `mapstructure:"CsvMalwareExporterPath"`
	CsvFimExporterPath       string              `mapstructure:"CsvFimExporterPath"`
	AlertManagerExporterUrls []string            `mapstructure:"alertManagerExporterUrls"`
}

// HTTPKeyValues is one header or query parameter the HTTP exporter sends.
type HTTPKeyValues struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// HTTPExporterConfig configures the HTTP alert exporter.
type HTTPExporterConfig struct {
	URL         string          `json:"url"`
	Path        *string         `json:"path,omitempty"`
	QueryParams []HTTPKeyValues `json:"queryParams,omitempty"`
	Headers     []HTTPKeyValues `json:"headers"`
	// TokenFile is a projected service-account token. When set, it is sent as a
	// bearer token to the exporter URL host on every synchronizer-bound post:
	// runtime alerts, node profiles and network streams.
	TokenFile          string `json:"tokenFile"`
	TimeoutSeconds     int    `json:"timeoutSeconds"`
	Method             string `json:"method"`
	MaxAlertsPerMinute int    `json:"maxAlertsPerMinute"`
	// Alert bulking configuration
	EnableAlertBulking bool `json:"enableAlertBulking"`
	BulkMaxAlerts      int  `json:"bulkMaxAlerts"`
	BulkTimeoutSeconds int  `json:"bulkTimeoutSeconds"`
	// Send queue configuration
	BulkSendQueueSize    int `json:"bulkSendQueueSize"`    // Default: 1000
	BulkMaxRetries       int `json:"bulkMaxRetries"`       // Default: 3
	BulkRetryBaseDelayMs int `json:"bulkRetryBaseDelayMs"` // Default: 1000ms
	BulkRetryMaxDelayMs  int `json:"bulkRetryMaxDelayMs"`  // Default: 30000ms
}

// Validate checks the URL and method and fills the defaults for the method,
// the timeout, the alert rate, the headers and the query parameters.
func (config *HTTPExporterConfig) Validate() error {
	if config.URL == "" {
		return fmt.Errorf("URL is required")
	}

	if config.Method == "" {
		config.Method = DefaultMethod
	} else if config.Method != "POST" && config.Method != "PUT" {
		return fmt.Errorf("method must be POST or PUT")
	}

	if config.TimeoutSeconds == 0 {
		config.TimeoutSeconds = int(DefaultTimeout.Seconds())
	}

	if config.MaxAlertsPerMinute == 0 {
		config.MaxAlertsPerMinute = DefaultMaxAlertsPerMinute
	}

	if config.Headers == nil {
		config.Headers = []HTTPKeyValues{}
	}

	if config.QueryParams == nil {
		config.QueryParams = []HTTPKeyValues{}
	}

	return nil
}
