package exporters

import (
	"errors"
	"os"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/hostfimsensor"
	"github.com/kubescape/node-agent/pkg/malwaremanager"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"
)

// ErrNotSupported is the reason the syslog exporter is off on Windows
// (log/syslog does not build there).
var ErrNotSupported = errors.New("syslog exporter: not supported on windows")

// SyslogExporter has no implementation on Windows; InitSyslogExporter never returns one.
type SyslogExporter struct{}

// InitSyslogExporter returns nil on Windows, so no syslog exporter is added.
// It logs ErrNotSupported when a syslog host is configured.
func InitSyslogExporter(syslogHost string) *SyslogExporter {
	if syslogHost == "" {
		syslogHost = os.Getenv("SYSLOG_HOST")
	}
	if syslogHost != "" {
		logger.L().Warning("InitSyslogExporter - syslog exporter disabled", helpers.Error(ErrNotSupported))
	}
	return nil
}

func (se *SyslogExporter) SendRuleAlert(types.RuleFailure) {}

func (se *SyslogExporter) SendMalwareAlert(malwaremanager.MalwareResult) {}

func (se *SyslogExporter) SendFimAlerts([]hostfimsensor.FimEvent) {}
