package exporters

import (
	"os"

	"github.com/kubescape/node-agent/pkg/exporters/exporterconfig"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/node-agent/pkg/hostfimsensor"
	"github.com/kubescape/node-agent/pkg/malwaremanager"
	"github.com/kubescape/node-agent/pkg/metricsmanager"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
)

// ExportersConfig is exporterconfig.ExportersConfig.
type ExportersConfig = exporterconfig.ExportersConfig

// This file will contain the single point of contact for all exporters,
// it will be used by the engine to send alerts to all exporters.
type ExporterBus struct {
	// Exporters is a list of all exporters.
	exporters []Exporter
}

// InitExporters initializes all exporters. Every call creates new exporter
// instances, so runtime alerts and FIM, which each get their own bus, never
// share a connection or its lock; see SyslogExporter.
func InitExporters(exportersConfig ExportersConfig, clusterName string, nodeName string, cloudMetadata *armotypes.CloudMetadata, clusterUID string, alertSourcePlatform armotypes.AlertSourcePlatform, metrics metricsmanager.MetricsManager) *ExporterBus {
	var exporters []Exporter
	exporterRefused := false
	for _, url := range exportersConfig.AlertManagerExporterUrls {
		alertMan := InitAlertManagerExporter(url)
		if alertMan != nil {
			exporters = append(exporters, alertMan)
		} else {
			exporterRefused = true
		}
	}
	stdoutExp := InitStdoutExporter(exportersConfig.StdoutExporter, cloudMetadata)
	if stdoutExp != nil {
		exporters = append(exporters, stdoutExp)
	}
	syslogExp := InitSyslogExporter(exportersConfig.SyslogExporter)
	if syslogExp != nil {
		exporters = append(exporters, syslogExp)
	}
	csvExp := InitCsvExporter(exportersConfig.CsvRuleExporterPath, exportersConfig.CsvMalwareExporterPath, exportersConfig.CsvFimExporterPath)
	if csvExp != nil {
		exporters = append(exporters, csvExp)
	}
	// LoadConfig always sets HTTPExporterConfig, because it has default bulk
	// values, so an empty URL also means that no endpoint is configured.
	if exportersConfig.HTTPExporterConfig == nil || exportersConfig.HTTPExporterConfig.URL == "" {
		if httpURL := os.Getenv("HTTP_ENDPOINT_URL"); httpURL != "" {
			// Copy it: the caller's configuration is shared with other senders.
			httpConfig := HTTPExporterConfig{}
			if exportersConfig.HTTPExporterConfig != nil {
				httpConfig = *exportersConfig.HTTPExporterConfig
			}
			// Arbitrary headers and query parameters can carry credentials too.
			// Require their destination to be configured alongside them.
			if httpConfig.TokenFile != "" || len(httpConfig.Headers) > 0 || len(httpConfig.QueryParams) > 0 {
				logger.L().Error("InitExporters - HTTP exporter disabled: set httpExporterConfig.url explicitly when using tokenFile, headers or queryParams with HTTP_ENDPOINT_URL")
				exporterRefused = true
				exportersConfig.HTTPExporterConfig = nil
			} else {
				httpConfig.URL = httpURL
				exportersConfig.HTTPExporterConfig = &httpConfig
			}
		}
	}
	if exportersConfig.HTTPExporterConfig != nil {
		httpExporter, err := NewHTTPExporter(*exportersConfig.HTTPExporterConfig, clusterName, nodeName, cloudMetadata, clusterUID, alertSourcePlatform, metrics)
		if err == nil {
			exporters = append(exporters, httpExporter)
		} else {
			logger.L().Warning("InitExporters - failed to initialize http exporter", helpers.Error(err))
		}
	}

	switch {
	case len(exporters) > 0:
		logger.L().Info("exporters initialized")
	case exporterRefused:
		// Runtime detection and FIM have a bus each. A wrong address in one of them
		// must not end the process, and with it the monitoring of the other.
		logger.L().Error("InitExporters - no usable exporter, the alerts of this configuration are not sent")
	default:
		logger.L().Fatal("InitExporters - no exporters were initialized")
	}

	return &ExporterBus{exporters: exporters}
}

func (e *ExporterBus) SendRuleAlert(failedRule types.RuleFailure) {
	for _, exporter := range e.exporters {
		exporter.SendRuleAlert(failedRule)
	}
}

func (e *ExporterBus) SendMalwareAlert(malwareResult malwaremanager.MalwareResult) {
	for _, exporter := range e.exporters {
		exporter.SendMalwareAlert(malwareResult)
	}
}

func (e *ExporterBus) SendFimAlerts(fimEvents []hostfimsensor.FimEvent) {
	for _, exporter := range e.exporters {
		exporter.SendFimAlerts(fimEvents)
	}
}

// FlushContainerAlerts flushes all pending alerts for a specific container
// This should be called when a container is terminating
func (e *ExporterBus) FlushContainerAlerts(containerID string) {
	for _, exporter := range e.exporters {
		// Only HTTPExporter supports bulking, so we need type assertion
		if httpExporter, ok := exporter.(*HTTPExporter); ok {
			httpExporter.FlushContainerAlerts(containerID)
		}
	}
}
