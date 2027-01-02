package exporters

import (
	"fmt"
	"os"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/node-agent/pkg/hostfimsensor"
	"github.com/kubescape/node-agent/pkg/malwaremanager"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"
	"github.com/kubescape/node-agent/pkg/utils"

	log "github.com/sirupsen/logrus"
)

type StdoutExporter struct {
	logger        *log.Logger
	cloudmetadata *armotypes.CloudMetadata
}

func InitStdoutExporter(useStdout *bool, cloudmetadata *armotypes.CloudMetadata) *StdoutExporter {
	if useStdout == nil {
		useStdout = new(bool)
		*useStdout = os.Getenv("STDOUT_ENABLED") != "false"
	}
	if !*useStdout {
		return nil
	}

	logger := log.New()
	logger.SetFormatter(&log.JSONFormatter{})
	logger.SetOutput(os.Stderr)

	return &StdoutExporter{
		logger:        logger,
		cloudmetadata: cloudmetadata,
	}
}

func (exporter *StdoutExporter) SendRuleAlert(failedRule types.RuleFailure) {
	processTree := failedRule.GetRuntimeProcessDetails().ProcessTree
	exporter.logger.WithFields(log.Fields{
		"message":               failedRule.GetRuleAlert().RuleDescription,
		"BaseRuntimeMetadata":   failedRule.GetBaseRuntimeAlert(),
		"RuntimeProcessDetails": failedRule.GetRuntimeProcessDetails(),
		"RuntimeK8sDetails":     failedRule.GetRuntimeAlertK8sDetails(),
		"RuleID":                failedRule.GetRuleId(),
		"CloudMetadata":         exporter.cloudmetadata,
		"processtree_depth":     fmt.Sprintf("%d", utils.CalculateProcessTreeDepth(&processTree)),
	}).Error(failedRule.GetBaseRuntimeAlert().AlertName)
}

func (exporter *StdoutExporter) SendMalwareAlert(malwareResult malwaremanager.MalwareResult) {
	processTree := malwareResult.GetRuntimeProcessDetails().ProcessTree

	exporter.logger.WithFields(log.Fields{
		"message":               malwareResult.GetMalwareRuntimeAlert().MalwareDescription,
		"BaseRuntimeMetadata":   malwareResult.GetBasicRuntimeAlert(),
		"RuntimeProcessDetails": malwareResult.GetRuntimeProcessDetails(),
		"RuntimeK8sDetails":     malwareResult.GetRuntimeAlertK8sDetails(),
		"RuleID":                "R3000",
		"CloudMetadata":         exporter.cloudmetadata,
		"processtree_depth":     fmt.Sprintf("%d", utils.CalculateProcessTreeDepth(&processTree)),
	}).Error(malwareResult.GetBasicRuntimeAlert().AlertName)
}

func (exporter *StdoutExporter) SendFimAlerts(fimEvents []hostfimsensor.FimEvent) {
	for _, event := range fimEvents {
		fields := log.Fields{
			"event":       event.GetEventType(),
			"path":        event.GetPath(),
			"fileSize":    event.GetFileSize(),
			"fileInode":   event.GetFileInode(),
			"fileDevice":  event.GetFileDevice(),
			"fileMtime":   event.GetFileMtime(),
			"fileCtime":   event.GetFileCtime(),
			"uid":         event.GetUid(),
			"gid":         event.GetGid(),
			"mode":        event.GetMode(),
			"processPid":  event.GetProcessPid(),
			"processName": event.GetProcessName(),
			"processArgs": event.GetProcessArgs(),
			"hostName":    event.GetHostName(),
			"agentId":     event.GetAgentId(),
		}
		if status := hostfimsensor.FileMetadataStatusOf(event); status != "" {
			fields["fileMetadataStatus"] = status
		}
		exporter.logger.WithFields(fields).Info("FIM event")
	}
}
