package exporters

import (
	"encoding/csv"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/kubescape/node-agent/pkg/hostfimsensor"
	"github.com/kubescape/node-agent/pkg/malwaremanager"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"

	"github.com/sirupsen/logrus"
	"k8s.io/utils/ptr"
)

// TODO: Add missing fields.

// CsvExporter is an exporter that sends alerts to csv
type CsvExporter struct {
	CsvRulePath    string
	CsvMalwarePath string
	CsvFimPath     string
	fimMu          sync.Mutex
}

// InitCsvExporter initializes a new CsvExporter
func InitCsvExporter(csvRulePath, csvMalwarePath, csvFimPath string) *CsvExporter {
	if csvRulePath == "" {
		csvRulePath = os.Getenv("EXPORTER_CSV_RULE_PATH")
		if csvRulePath == "" {
			logrus.Debugf("csv rule path not provided, rule alerts will not be exported to csv")
		}
	}
	if csvMalwarePath == "" {
		csvMalwarePath = os.Getenv("EXPORTER_CSV_MALWARE_PATH")
	}
	if csvFimPath == "" {
		csvFimPath = os.Getenv("EXPORTER_CSV_FIM_PATH")
	}
	if csvRulePath == "" && csvMalwarePath == "" && csvFimPath == "" {
		return nil
	}
	if csvMalwarePath == "" {
		logrus.Debugf("csv malware path not provided, malware alerts will not be exported to csv")
	}
	if csvFimPath == "" {
		logrus.Debugf("csv fim path not provided, fim alerts will not be exported to csv")
	}

	if csvRulePath != "" {
		if _, err := os.Stat(csvRulePath); os.IsNotExist(err) {
			writeRuleHeaders(csvRulePath)
		}
	}
	if csvMalwarePath != "" {
		if _, err := os.Stat(csvMalwarePath); os.IsNotExist(err) {
			writeMalwareHeaders(csvMalwarePath)
		}
	}
	if csvFimPath != "" {
		if _, err := os.Stat(csvFimPath); os.IsNotExist(err) {
			writeFimHeaders(csvFimPath)
		}
	}

	return &CsvExporter{
		CsvRulePath:    csvRulePath,
		CsvMalwarePath: csvMalwarePath,
		CsvFimPath:     csvFimPath,
	}
}

// SendRuleAlert sends an alert to csv
func (ce *CsvExporter) SendRuleAlert(failedRule types.RuleFailure) {
	if ce.CsvRulePath == "" {
		return
	}

	csvFile, err := os.OpenFile(ce.CsvRulePath, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		logrus.Errorf("failed to initialize csv exporter: %v", err)
		return
	}
	defer csvFile.Close()

	csvWriter := csv.NewWriter(csvFile)
	defer func() {
		csvWriter.Flush()
		if err := csvWriter.Error(); err != nil {
			logrus.Errorf("failed to write rule alert to csv: %v", err)
		}
	}()

	if err := csvWriter.Write([]string{
		failedRule.GetBaseRuntimeAlert().AlertName,
		failedRule.GetRuleAlert().RuleDescription,
		failedRule.GetBaseRuntimeAlert().FixSuggestions,
		failedRule.GetRuntimeAlertK8sDetails().PodName,
		failedRule.GetRuntimeAlertK8sDetails().ContainerName,
		failedRule.GetRuntimeAlertK8sDetails().Namespace,
		failedRule.GetRuntimeAlertK8sDetails().ContainerID,
		fmt.Sprintf("%d", failedRule.GetRuntimeProcessDetails().ProcessTree.PID),
		failedRule.GetRuntimeProcessDetails().ProcessTree.Comm,
		fmt.Sprintf("%d", ptr.Deref(failedRule.GetRuntimeProcessDetails().ProcessTree.Uid, 0)),
		fmt.Sprintf("%d", ptr.Deref(failedRule.GetRuntimeProcessDetails().ProcessTree.Gid, 0)),
		fmt.Sprintf("%d", failedRule.GetRuntimeProcessDetails().ProcessTree.PPID),
		failedRule.GetBaseRuntimeAlert().Timestamp.String(),
	}); err != nil {
		logrus.Errorf("failed to write rule alert to csv: %v", err)
	}
}

func writeRuleHeaders(csvPath string) {
	csvFile, err := os.OpenFile(csvPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		logrus.Errorf("failed to initialize csv exporter: %v", err)
		return
	}
	defer csvFile.Close()

	csvWriter := csv.NewWriter(csvFile)
	defer csvWriter.Flush()
	csvWriter.Write([]string{
		"Rule Name",
		"Alert Message",
		"Fix Suggestion",
		"Pod Name",
		"Container Name",
		"Namespace",
		"Container ID",
		"PID",
		"Comm",
		"UID",
		"GID",
		"PPID",
		"Timestamp",
	})
}

func (ce *CsvExporter) SendMalwareAlert(malwareResult malwaremanager.MalwareResult) {
	if ce.CsvMalwarePath == "" {
		return
	}

	csvFile, err := os.OpenFile(ce.CsvMalwarePath, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		logrus.Errorf("failed to initialize csv exporter: %v", err)
		return
	}
	defer csvFile.Close()

	csvWriter := csv.NewWriter(csvFile)
	defer func() {
		csvWriter.Flush()
		if err := csvWriter.Error(); err != nil {
			logrus.Errorf("failed to write malware alert to csv: %v", err)
		}
	}()
	if err := csvWriter.Write([]string{
		malwareResult.GetBasicRuntimeAlert().AlertName,
		malwareResult.GetMalwareRuntimeAlert().MalwareDescription,
		malwareResult.GetRuntimeProcessDetails().ProcessTree.Cmdline,
		malwareResult.GetBasicRuntimeAlert().MD5Hash,
		malwareResult.GetBasicRuntimeAlert().SHA256Hash,
		malwareResult.GetBasicRuntimeAlert().SHA1Hash,
		malwareResult.GetBasicRuntimeAlert().Size,
		malwareResult.GetTriggerEvent().GetNamespace(),
		malwareResult.GetTriggerEvent().GetPod(),
		malwareResult.GetTriggerEvent().GetContainer(),
		malwareResult.GetTriggerEvent().GetContainerID(),
		malwareResult.GetTriggerEvent().GetContainerImage(),
		malwareResult.GetTriggerEvent().GetContainerImageDigest(),
	}); err != nil {
		logrus.Errorf("failed to write malware alert to csv: %v", err)
	}
}

// Write Malware Headers
func writeMalwareHeaders(csvPath string) {
	csvFile, err := os.OpenFile(csvPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		logrus.Errorf("failed to initialize csv exporter: %v", err)
		return
	}
	defer csvFile.Close()

	csvWriter := csv.NewWriter(csvFile)
	defer csvWriter.Flush()
	csvWriter.Write([]string{
		"Malware Name",
		"Description",
		"Cmdline",
		"MD5 Hash",
		"SHA256 Hash",
		"SHA1 Hash",
		"Size",
		"Namespace",
		"Pod Name",
		"Container Name",
		"Container ID",
		"Container Image",
		"Container Image Digest",
	})
}

// SendFimAlerts sends FIM alerts to csv
func (ce *CsvExporter) SendFimAlerts(fimEvents []hostfimsensor.FimEvent) {
	if ce.CsvFimPath == "" {
		return
	}

	ce.fimMu.Lock()
	defer ce.fimMu.Unlock()

	csvFile, err := os.OpenFile(ce.CsvFimPath, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		logrus.Errorf("failed to initialize csv exporter: %v", err)
		return
	}
	defer csvFile.Close()

	csvWriter := csv.NewWriter(csvFile)

	for _, event := range fimEvents {
		if event == nil {
			continue
		}
		if err := csvWriter.Write([]string{
			string(event.GetEventType()),
			event.GetPath(),
			event.GetFileHash(),
			fmt.Sprintf("%d", event.GetFileSize()),
			fmt.Sprintf("%d", event.GetFileInode()),
			fmt.Sprintf("%d", event.GetFileDevice()),
			fmt.Sprintf("%d", event.GetUid()),
			fmt.Sprintf("%d", event.GetGid()),
			fmt.Sprintf("%d", event.GetMode()),
			fmt.Sprintf("%d", event.GetProcessPid()),
			event.GetProcessName(),
			strings.Join(event.GetProcessArgs(), " "),
			event.GetHostName(),
			event.GetAgentId(),
			event.GetTimestamp().String(),
		}); err != nil {
			logrus.Errorf("failed to write FIM event to csv: %v", err)
			return
		}
	}

	csvWriter.Flush()
	if err := csvWriter.Error(); err != nil {
		logrus.Errorf("failed to flush FIM events to csv: %v", err)
	}
}

func writeFimHeaders(csvPath string) {
	csvFile, err := os.OpenFile(csvPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		logrus.Errorf("failed to initialize csv exporter: %v", err)
		return
	}
	defer csvFile.Close()

	csvWriter := csv.NewWriter(csvFile)
	defer csvWriter.Flush()
	csvWriter.Write([]string{
		"Event Type",
		"Path",
		"File Hash",
		"File Size",
		"File Inode",
		"File Device",
		"UID",
		"GID",
		"Mode",
		"Process PID",
		"Process Name",
		"Process Args",
		"Host Name",
		"Agent ID",
		"Timestamp",
	})
}
