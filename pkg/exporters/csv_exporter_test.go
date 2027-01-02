package exporters

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/node-agent/pkg/hostfimsensor"
	mmtypes "github.com/kubescape/node-agent/pkg/malwaremanager/v1/types"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"
)

func TestCsvExporter(t *testing.T) {
	ruleAlert := &types.GenericRuleFailure{
		BaseRuntimeAlert: armotypes.BaseRuntimeAlert{
			AlertName:      "testrule",
			FixSuggestions: "Check the profile",
			Timestamp:      time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
		},
		RuntimeProcessDetails: armotypes.ProcessTree{ProcessTree: armotypes.Process{PID: 10, PPID: 3, Comm: "test-process", Uid: ptr.To(uint32(1000)), Gid: ptr.To(uint32(3000))}},
		RuntimeAlertK8sDetails: armotypes.RuntimeAlertK8sDetails{
			ContainerID:   "testcontainerid",
			ContainerName: "testcontainer",
			Namespace:     "testnamespace",
			PodName:       "testpodname",
		},
		RuleAlert: armotypes.RuleAlert{
			RuleDescription: "Application profile is missing, check the pod",
		},
	}
	malwareAlert := &mmtypes.GenericMalwareResult{
		BasicRuntimeAlert: armotypes.BaseRuntimeAlert{
			AlertName:  "testmalware",
			Size:       "2MiB",
			MD5Hash:    "testmd5",
			SHA1Hash:   "testsha1",
			SHA256Hash: "testsha256",
		},
		RuntimeProcessDetails: armotypes.ProcessTree{ProcessTree: armotypes.Process{Cmdline: "test --malware"}},
		TriggerEvent: &utils.StructEvent{
			ContainerID:          "testmalwarecontainerid",
			Container:            "testmalwarecontainername",
			ContainerImage:       "testmalwarecontainerimage",
			ContainerImageDigest: "testmalwarecontainerimagedigest",
			Namespace:            "testmalwarenamespace",
			Pod:                  "testmalwarepodname",
		},
		MalwareRuntimeAlert: armotypes.MalwareAlert{
			MalwareDescription: "testmalwaredescription",
		},
	}

	fimEvent := &hostfimsensor.FimEventImpl{
		Path:        "/etc/passwd",
		EventType:   hostfimsensor.FimEventTypeChange,
		FileHash:    "abc123",
		Timestamp:   time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
		Uid:         0,
		Gid:         0,
		Mode:        0644,
		FileSize:    2048,
		FileInode:   12345,
		FileDevice:  678,
		ProcessPid:  42,
		ProcessName: "vi",
		ProcessArgs: []string{"vi", "/etc/passwd"},
		HostName:    "worker-1",
		AgentId:     "agent-1",
	}

	ruleRecords := [][]string{
		{"Rule Name", "Alert Message", "Fix Suggestion", "Pod Name", "Container Name", "Namespace", "Container ID", "PID", "Comm", "UID", "GID", "PPID", "Timestamp"},
		{"testrule", "Application profile is missing, check the pod", "Check the profile", "testpodname", "testcontainer", "testnamespace", "testcontainerid", "10", "test-process", "1000", "3000", "3", "2026-01-02 03:04:05 +0000 UTC"},
	}
	malwareRecords := [][]string{
		{"Malware Name", "Description", "Cmdline", "MD5 Hash", "SHA256 Hash", "SHA1 Hash", "Size", "Namespace", "Pod Name", "Container Name", "Container ID", "Container Image", "Container Image Digest"},
		{"testmalware", "testmalwaredescription", "test --malware", "testmd5", "testsha256", "testsha1", "2MiB", "testmalwarenamespace", "testmalwarepodname", "testmalwarecontainername", "testmalwarecontainerid", "testmalwarecontainerimage", "testmalwarecontainerimagedigest"},
	}
	fimRecords := [][]string{
		{"Event Type", "Path", "File Hash", "File Size", "File Inode", "File Device", "UID", "GID", "Mode", "Process PID", "Process Name", "Process Args", "Host Name", "Agent ID", "Timestamp"},
		{"change", "/etc/passwd", "abc123", "2048", "12345", "678", "0", "0", "420", "42", "vi", "vi /etc/passwd", "worker-1", "agent-1", "2026-01-02 03:04:05 +0000 UTC"},
	}

	for _, tt := range []struct {
		name                             string
		rule, malware, fim               string
		envRule, envMalware, envFim      string
		wantRule, wantMalware, wantFim   string
	}{
		{name: "rule_explicit", rule: "rule.csv", wantRule: "rule.csv"},
		{name: "malware_explicit", malware: "malware.csv", wantMalware: "malware.csv"},
		{name: "fim_explicit", fim: "fim.csv", wantFim: "fim.csv"},
		{name: "rule_environment", envRule: "rule-env.csv", wantRule: "rule-env.csv"},
		{name: "malware_environment", envMalware: "malware-env.csv", wantMalware: "malware-env.csv"},
		{name: "fim_environment", envFim: "fim-env.csv", wantFim: "fim-env.csv"},
		{name: "all", rule: "rule.csv", malware: "malware.csv", fim: "fim.csv", wantRule: "rule.csv", wantMalware: "malware.csv", wantFim: "fim.csv"},
		{name: "neither"},
		{
			name: "explicit_overrides_environment",
			rule: "rule.csv", malware: "malware.csv", fim: "fim.csv",
			envRule: "rule-env.csv", envMalware: "malware-env.csv", envFim: "fim-env.csv",
			wantRule: "rule.csv", wantMalware: "malware.csv", wantFim: "fim.csv",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := func(name string) string {
				if name == "" {
					return ""
				}
				return filepath.Join(dir, name)
			}
			t.Setenv("EXPORTER_CSV_RULE_PATH", path(tt.envRule))
			t.Setenv("EXPORTER_CSV_MALWARE_PATH", path(tt.envMalware))
			t.Setenv("EXPORTER_CSV_FIM_PATH", path(tt.envFim))
			exporter := InitCsvExporter(path(tt.rule), path(tt.malware), path(tt.fim))
			if tt.wantRule == "" && tt.wantMalware == "" && tt.wantFim == "" {
				require.Nil(t, exporter)
				files, err := os.ReadDir(dir)
				require.NoError(t, err)
				require.Empty(t, files)
				return
			}
			require.NotNil(t, exporter)
			require.Equal(t, path(tt.wantRule), exporter.CsvRulePath)
			require.Equal(t, path(tt.wantMalware), exporter.CsvMalwarePath)
			require.Equal(t, path(tt.wantFim), exporter.CsvFimPath)
			require.NotNil(t, InitCsvExporter(path(tt.rule), path(tt.malware), path(tt.fim)))

			logs := captureCsvExporterLogs(t)
			exporter.SendRuleAlert(ruleAlert)
			exporter.SendMalwareAlert(malwareAlert)
			exporter.SendFimAlerts([]hostfimsensor.FimEvent{nil, fimEvent})
			require.Empty(t, logs.AllEntries(), "CSV sends should be silent")

			var wantFiles []string
			for _, destination := range []struct {
				name    string
				records [][]string
			}{
				{tt.wantRule, ruleRecords},
				{tt.wantMalware, malwareRecords},
				{tt.wantFim, fimRecords},
			} {
				if destination.name == "" {
					continue
				}
				assertCsvRecords(t, path(destination.name), destination.records)
				wantFiles = append(wantFiles, destination.name)
			}
			files, err := os.ReadDir(dir)
			require.NoError(t, err)
			var names []string
			for _, file := range files {
				names = append(names, file.Name())
			}
			require.ElementsMatch(t, wantFiles, names)
		})
	}
}

func TestCsvExporterRuleIdentity(t *testing.T) {
	zero := ptr.To(uint32(0))
	for _, tc := range []struct {
		name, optIn      string
		uid, gid         *uint32
		wantUID, wantGID string
	}{
		{"legacy", "", nil, nil, "0", "0"},
		{"disabled", "false", nil, zero, "0", "0"},
		{"missing", "true", nil, nil, "", ""},
		{"root", "true", zero, zero, "0", "0"},
		{"missing uid", "true", nil, ptr.To(uint32(3000)), "", "3000"},
		{"missing gid", "true", ptr.To(uint32(1000)), nil, "1000", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("EXPORTER_CSV_RULE_EMPTY_MISSING_IDS", tc.optIn)
			t.Setenv("EXPORTER_CSV_MALWARE_PATH", "")
			t.Setenv("EXPORTER_CSV_FIM_PATH", "")
			path := filepath.Join(t.TempDir(), "rule.csv")
			exporter := InitCsvExporter(path, "", "")
			exporter.SendRuleAlert(&types.GenericRuleFailure{
				RuntimeProcessDetails: armotypes.ProcessTree{ProcessTree: armotypes.Process{Uid: tc.uid, Gid: tc.gid}},
			})
			file, err := os.Open(path)
			require.NoError(t, err)
			defer file.Close()
			records, err := csv.NewReader(file).ReadAll()
			require.NoError(t, err)
			require.Len(t, records, 2)
			require.Len(t, records[0], 13)
			require.Equal(t, []string{"UID", "GID"}, records[0][9:11])
			require.Equal(t, []string{tc.wantUID, tc.wantGID}, records[1][9:11])
		})
	}
}

func TestCsvExporterSkipsUnsetDestinations(t *testing.T) {
	logs := captureCsvExporterLogs(t)
	exporter := &CsvExporter{}
	exporter.SendRuleAlert(nil)
	exporter.SendMalwareAlert(nil)
	exporter.SendFimAlerts(nil)
	require.Empty(t, logs.AllEntries(), "CSV sends with no destination should be silent")
}

func TestCsvExporterLogsConfiguredPathErrors(t *testing.T) {
	dir := t.TempDir()
	// The missing parent makes both header creation and append fail.
	rulePath := filepath.Join(dir, "missing", "rule.csv")
	malwarePath := filepath.Join(dir, "missing", "malware.csv")
	fimPath := filepath.Join(dir, "missing", "fim.csv")

	logs := captureCsvExporterLogs(t)
	exporter := InitCsvExporter(rulePath, malwarePath, fimPath)
	require.NotNil(t, exporter)
	assertPathErrors := func() {
		t.Helper()
		entries := logs.AllEntries()
		require.Len(t, entries, 3)
		for i, path := range []string{rulePath, malwarePath, fimPath} {
			require.Equal(t, logrus.ErrorLevel, entries[i].Level)
			require.Contains(t, entries[i].Message, path)
		}
	}
	assertPathErrors()

	logs.Reset()
	exporter.SendRuleAlert(nil)
	exporter.SendMalwareAlert(nil)
	exporter.SendFimAlerts(nil)
	assertPathErrors()
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, files)
}

func TestCsvExporterConcurrentFimWrites(t *testing.T) {
	fimPath := filepath.Join(t.TempDir(), "fim.csv")
	exporter := InitCsvExporter("", "", fimPath)
	require.NotNil(t, exporter)

	const workers = 12
	const eventsPerWorker = 10
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			var batch []hostfimsensor.FimEvent
			for j := 0; j < eventsPerWorker; j++ {
				batch = append(batch, &hostfimsensor.FimEventImpl{
					Path:        "/etc/passwd",
					EventType:   hostfimsensor.FimEventTypeChange,
					FileHash:    "abc123",
					Timestamp:   time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
					ProcessPid:  uint32(workerID*100 + j),
					ProcessName: "vi",
					HostName:    "worker-1",
					AgentId:     "agent-1",
				})
			}
			exporter.SendFimAlerts(batch)
		}(i)
	}
	wg.Wait()

	file, err := os.Open(fimPath)
	require.NoError(t, err)
	defer file.Close()

	records, err := csv.NewReader(file).ReadAll()
	require.NoError(t, err)
	require.Len(t, records, 1+workers*eventsPerWorker)
}

func assertCsvRecords(t *testing.T, path string, want [][]string) {
	t.Helper()
	file, err := os.Open(path)
	require.NoError(t, err)
	defer file.Close()

	records, err := csv.NewReader(file).ReadAll()
	require.NoError(t, err)
	require.Equal(t, want, records)
}

// This capture uses the global logger, so its callers must run serially.
func captureCsvExporterLogs(t *testing.T) *logrustest.Hook {
	t.Helper()
	logger := logrus.StandardLogger()
	hook := &logrustest.Hook{}
	hooks := make(logrus.LevelHooks)
	hooks.Add(hook)
	previous := logger.ReplaceHooks(hooks)
	t.Cleanup(func() { logger.ReplaceHooks(previous) })
	return hook
}
