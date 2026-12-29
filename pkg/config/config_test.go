package config

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/armosec/utils-k8s-go/armometadata"
	"github.com/kubescape/node-agent/pkg/exporters"
	hostfimsensor "github.com/kubescape/node-agent/pkg/hostfimsensor/v1"
	processtreecreator "github.com/kubescape/node-agent/pkg/processtree/config"
	"github.com/kubescape/node-agent/pkg/rulemanager/cel/libraries/cache"
	"github.com/kubescape/node-agent/pkg/rulemanager/rulecooldown"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadConfig(t *testing.T) {
	b := false
	fimStdout := true
	tests := []struct {
		name    string
		path    string
		want    Config
		wantErr bool
	}{
		{
			name: "TestLoadConfig",
			path: "../../configuration",
			want: Config{
				EnableFullPathTracing:      false,
				EnableApplicationProfile:   true,
				EnableMalwareDetection:     false,
				EnableNetworkTracing:       false,
				EnableNodeProfile:          false,
				EnableHttpDetection:        false,
				EnableFIM:                  true,
				EnableNetworkStreaming:     false,
				EnableEmbeddedSboms:        false,
				EnableHostSensor:           true,
				HostSensorInterval:         1 * time.Minute,
				HostSensorExcludedSensors:  []string{},
				KubernetesMode:             true,
				NetworkStreamingInterval:   2 * time.Minute,
				InitialDelay:               2 * time.Minute,
				SandboxPolicyMaxOwners:     SandboxPolicyMaxOwnersDefault,
				SandboxPolicyExecHoldGrace: 5 * time.Minute,
				SandboxPolicyEngine:        SandboxPolicyEngineConfig{ExecBindingSlots: SandboxPolicyExecBindingSlotsMax},
				SandboxPolicyGateway: SandboxPolicyGatewayConfig{
					ListenPort: 18443, HealthPort: 18444, LookupSocket: "/run/kubescape-sandbox/lookup.sock", ActivePortFile: "/run/kubescape-sandbox-handoff/active-port",
					ProxyDeniedCIDRs: []string{}, ExemptCIDRs: []string{},
					ProbeInterval: 500 * time.Millisecond, ProbeTimeout: 400 * time.Millisecond, HealthyFor: 10 * time.Second, CertificateMargin: 5 * time.Minute,
					ProxyPodSelector: "app.kubernetes.io/component=sandbox-gateway", ProxyAllowedDestinations: []string{}, NetnsLinkDir: "/run/kubescape-sandbox/netns", NetnsConnectorContainer: "netns-connector",
				},
				SandboxPolicyFileWriteActivity: SandboxPolicyFileWriteActivityConfig{
					MaxPathsPerContainerHour: 200, MaxFilesPerDirectory: 20, MaxContainersPerHour: 250,
				},
				HostSBOMRescanInterval:         24 * time.Hour,
				HostSbomOffloadEnabled:         true,
				NestedContainersEnabled:        true,
				MaxSniffingTime:                24 * time.Hour,
				UpdateDataPeriod:               10 * time.Minute,
				NodeProfileInterval:            1 * time.Minute,
				MaxDelaySeconds:                30,
				MaxJitterPercentage:            5,
				MaxImageSize:                   5368709120,
				MaxSBOMSize:                    20971520,
				MaxTsProfileSize:               2 * 1024 * 1024,
				ProfilesCacheRefreshRate:       1 * time.Minute,
				ProcfsPidScanInterval:          5 * time.Second,
				EnableMetricsExporter:          false,
				AlertMetricLabels:              []string{},
				EnableRuntimeDetection:         false,
				EnableSeccomp:                  false,
				SeccompProfileBackend:          "storage",
				EnablePartialProfileGeneration: true,
				Exporters: exporters.ExportersConfig{
					SyslogExporter: "http://syslog.kubescape.svc.cluster.local:514",
					StdoutExporter: &b,
					AlertManagerExporterUrls: []string{
						"http://alertmanager.kubescape.svc.cluster.local:9093",
						"http://alertmanager.kubescape.svc.cluster.local:9095",
					},
					CsvRuleExporterPath:    "/rules",
					CsvMalwareExporterPath: "/malware",
					HTTPExporterConfig: &exporters.HTTPExporterConfig{
						URL:                  "http://synchronizer.kubescape.svc.cluster.local:8089/apis/v1/kubescape.io",
						Method:               "POST",
						BulkMaxAlerts:        50,
						BulkTimeoutSeconds:   10,
						BulkSendQueueSize:    1000,
						BulkMaxRetries:       3,
						BulkRetryBaseDelayMs: 1000,
						BulkRetryMaxDelayMs:  30000,
					},
				},
				WorkerPoolSize:      3000,
				EventBatchSize:      15000,
				EventDedup:          EventDedupConfig{Enabled: true, SlotsExponent: 18},
				WorkerChannelSize:   750000,
				BlockEvents:         false,
				ProcfsScanInterval:  30 * time.Second,
				SyscallPollInterval: 5 * time.Second,
				RuleCoolDown: rulecooldown.RuleCooldownConfig{
					CooldownDuration:   1 * time.Hour,
					CooldownAfterCount: 1,
					OnProfileFailure:   true,
					MaxSize:            10000,
				},
				OrderedEventQueue: OrderedEventQueueConfig{
					Size:            100000,
					CollectionDelay: 50 * time.Millisecond,
				},
				ExitCleanup: processtreecreator.ExitCleanupConfig{
					MaxPendingExits: 1000,
					CleanupInterval: 30 * time.Second,
					CleanupDelay:    5 * time.Minute,
				},
				CelConfigCache: cache.FunctionCacheConfig{
					MaxSize: 100000,
					TTL:     1 * time.Minute,
				},
				DNSCacheSize:                   50000,
				ContainerEolNotificationBuffer: 100,
				FIM: FIMConfig{
					Directories: []FIMDirectoryConfig{
						{
							Path:     "/etc",
							OnCreate: true,
							OnChange: true,
							OnRemove: true,
							OnRename: true,
							OnChmod:  true,
							OnMove:   true,
						},
						{
							Path:     "/usr/bin",
							OnCreate: true,
							OnChange: true,
							OnRemove: true,
							OnRename: true,
							OnChmod:  true,
							OnMove:   true,
						},
						{
							Path:     "/usr/sbin",
							OnCreate: true,
							OnChange: true,
							OnRemove: true,
							OnRename: true,
							OnChmod:  true,
							OnMove:   true,
						},
						{
							Path:     "/boot",
							OnCreate: true,
							OnChange: true,
							OnRemove: true,
							OnRename: true,
							OnChmod:  true,
							OnMove:   true,
						},
					},
					BackendConfig: hostfimsensor.HostFimBackendConfig{
						BackendType: hostfimsensor.FimBackendPeriodic,
					},
					BatchConfig: hostfimsensor.HostFimBatchConfig{
						MaxBatchSize: 1000,
						BatchTimeout: time.Minute,
					},
					DedupConfig: hostfimsensor.HostFimDedupConfig{
						DedupEnabled:    true,
						DedupTimeWindow: 5 * time.Minute,
						MaxCacheSize:    10000,
					},
					PeriodicConfig: &hostfimsensor.HostFimPeriodicConfig{
						ScanInterval:     30 * time.Second,
						MaxScanDepth:     10,
						MaxSnapshotNodes: 100000,
						IncludeHidden:    false,
						ExcludePatterns:  []string{"*.tmp", "*.log", "*.cache", "/proc/*", "/sys/*", "/dev/*", "/run/*"},
						MaxFileSize:      100 * 1024 * 1024,
						FollowSymlinks:   false,
					},
					Exporters: FIMExportersConfig{
						StdoutExporter: &fimStdout,
					},
				},
			},
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := LoadConfig(tt.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("LoadConfig() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestIgnoreContainer tests the IgnoreContainer method of the Config struct.
func TestIgnoreContainer(t *testing.T) {
	config := Config{
		NamespaceName: "test-namespace",
		PodName:       "node-agent-abc12",
		ExcludeLabels: map[string][]string{
			"app.kubernetes.io/name": {"test-app"},
		},
		ExcludeNamespaces: []string{"excluded-namespace"},
	}

	tests := []struct {
		name     string
		ns       string
		podName  string
		labels   map[string]string
		envVar   string
		envValue string
		want     bool
	}{
		{
			// The hard-exclude is narrowed to node-agent pods only,
			// so a non-agent pod in the agent namespace is now TRACED.
			name:    "Trace a non-agent pod in the agent namespace",
			ns:      "test-namespace",
			podName: "some-pod",
			labels:  map[string]string{},
			want:    false,
		},
		{
			name:     "Ignore node-agent pod when MULTIPLY is true",
			ns:       "other-namespace",
			podName:  "node-agent-pod",
			labels:   map[string]string{},
			envVar:   "MULTIPLY",
			envValue: "true",
			want:     true,
		},
		{
			name:    "Ignore pod in excluded namespace",
			ns:      "excluded-namespace",
			podName: "some-pod",
			labels:  map[string]string{},
			want:    true,
		},
		{
			name:    "Ignore pod with excluded label",
			ns:      "other-namespace",
			podName: "some-pod",
			labels:  map[string]string{"app.kubernetes.io/name": "test-app"},
			want:    true,
		},
		{
			name:    "Do not ignore pod with no matching conditions",
			ns:      "other-namespace",
			podName: "some-pod",
			labels:  map[string]string{"app": "other-app"},
			want:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.envVar != "" {
				err := os.Setenv(tt.envVar, tt.envValue)
				require.NoError(t, err)
			}

			got := config.IgnoreContainer(tt.ns, tt.podName, tt.labels)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestSkipNamespace(t *testing.T) {
	tests := []struct {
		name         string
		config       Config
		namespace    string
		expectedSkip bool
	}{
		{
			name: "Namespace in IncludeNamespaces",
			config: Config{
				IncludeNamespaces: []string{"allowed-namespace"},
			},
			namespace:    "allowed-namespace",
			expectedSkip: false,
		},
		{
			name: "Namespace not in IncludeNamespaces",
			config: Config{
				IncludeNamespaces: []string{"allowed-namespace"},
			},
			namespace:    "other-namespace",
			expectedSkip: true,
		},
		{
			name: "Namespace in ExcludeNamespaces",
			config: Config{
				ExcludeNamespaces: []string{"excluded-namespace"},
			},
			namespace:    "excluded-namespace",
			expectedSkip: true,
		},
		{
			name: "Namespace not in ExcludeNamespaces",
			config: Config{
				ExcludeNamespaces: []string{"excluded-namespace"},
			},
			namespace:    "other-namespace",
			expectedSkip: false,
		},
		{
			name:         "No IncludeNamespaces or ExcludeNamespaces",
			config:       Config{},
			namespace:    "any-namespace",
			expectedSkip: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			skip := tt.config.SkipNamespace(tt.namespace)
			assert.Equal(t, tt.expectedSkip, skip)
		})
	}
}

func TestFIMConfig(t *testing.T) {
	// Create a temporary config file
	tempDir := t.TempDir()
	configPath := tempDir + "/config.json"

	configContent := `{
		"fimEnabled": true,
		"fim": {
			"directories": [
				{
					"path": "/etc",
					"onCreate": true,
					"onChange": true,
					"onRemove": true,
					"onRename": false,
					"onChmod": true,
					"onMove": false
				},
				{
					"path": "/var/log",
					"onCreate": true,
					"onChange": true,
					"onRemove": true,
					"onRename": false,
					"onChmod": false,
					"onMove": false
				}
			],
			"batchConfig": {
				"maxBatchSize": 500,
				"batchTimeout": "30s"
			},
			"dedupConfig": {
				"dedupEnabled": true,
				"dedupTimeWindow": "2m",
				"maxCacheSize": 2000
			},
			"exporters": {
				"stdoutExporter": true,
				"alertManagerExporterUrls": ["http://alertmanager:9093"]
			}
		}
	}`

	err := os.WriteFile(configPath, []byte(configContent), 0644)
	require.NoError(t, err)

	// Load the config using viper directly to avoid loading the default config
	viper.Reset()
	viper.AddConfigPath(tempDir)
	viper.SetConfigName("config")
	viper.SetConfigType("json")
	viper.SetOptions(viper.KeyDelimiter("::"))

	// Set FIM defaults
	viper.SetDefault("fim::enabled", false)
	viper.SetDefault("fim::batchConfig::maxBatchSize", 1000)
	viper.SetDefault("fim::batchConfig::batchTimeout", "1m")
	viper.SetDefault("fim::dedupConfig::dedupEnabled", true)
	viper.SetDefault("fim::dedupConfig::dedupTimeWindow", "5m")
	viper.SetDefault("fim::dedupConfig::maxCacheSize", 1000)
	viper.SetDefault("fim::exporters::stdoutExporter", false)

	err = viper.ReadInConfig()
	require.NoError(t, err)

	var cfg Config
	err = viper.Unmarshal(&cfg)
	require.NoError(t, err)

	// Test FIM configuration
	assert.True(t, cfg.EnableFIM)
	assert.Len(t, cfg.FIM.Directories, 2)

	// Test first directory
	dir1 := cfg.FIM.Directories[0]
	assert.Equal(t, "/etc", dir1.Path)
	assert.True(t, dir1.OnCreate)
	assert.True(t, dir1.OnChange)
	assert.True(t, dir1.OnRemove)
	assert.False(t, dir1.OnRename)
	assert.True(t, dir1.OnChmod)
	assert.False(t, dir1.OnMove)

	// Test second directory
	dir2 := cfg.FIM.Directories[1]
	assert.Equal(t, "/var/log", dir2.Path)
	assert.True(t, dir2.OnCreate)
	assert.True(t, dir2.OnChange)
	assert.True(t, dir2.OnRemove)
	assert.False(t, dir2.OnRename)
	assert.False(t, dir2.OnChmod)
	assert.False(t, dir2.OnMove)

	// Test batch configuration
	assert.Equal(t, 500, cfg.FIM.BatchConfig.MaxBatchSize)
	assert.Equal(t, 30*time.Second, cfg.FIM.BatchConfig.BatchTimeout)

	// Test dedup configuration
	assert.True(t, cfg.FIM.DedupConfig.DedupEnabled)
	assert.Equal(t, 2*time.Minute, cfg.FIM.DedupConfig.DedupTimeWindow)
	assert.Equal(t, 2000, cfg.FIM.DedupConfig.MaxCacheSize)

	// Test exporters configuration
	assert.True(t, *cfg.FIM.Exporters.StdoutExporter)
	assert.Len(t, cfg.FIM.Exporters.AlertManagerExporterUrls, 1)
	assert.Equal(t, "http://alertmanager:9093", cfg.FIM.Exporters.AlertManagerExporterUrls[0])
}

func TestFIMConfigDefaults(t *testing.T) {
	// Create a temporary config file with minimal FIM config
	tempDir := t.TempDir()
	configPath := tempDir + "/config.json"

	configContent := `{
		"fimEnabled": true,
		"fim": {
			"directories": [
				{
					"path": "/etc",
					"onCreate": true,
					"onChange": true,
					"onRemove": true
				}
			]
		}
	}`

	err := os.WriteFile(configPath, []byte(configContent), 0644)
	require.NoError(t, err)

	// Load the config using viper directly
	viper.Reset()
	viper.AddConfigPath(tempDir)
	viper.SetConfigName("config")
	viper.SetConfigType("json")
	viper.SetOptions(viper.KeyDelimiter("::"))

	// Set FIM defaults
	viper.SetDefault("fim::enabled", false)
	viper.SetDefault("fim::batchConfig::maxBatchSize", 1000)
	viper.SetDefault("fim::batchConfig::batchTimeout", "1m")
	viper.SetDefault("fim::dedupConfig::dedupEnabled", true)
	viper.SetDefault("fim::dedupConfig::dedupTimeWindow", "5m")
	viper.SetDefault("fim::dedupConfig::maxCacheSize", 1000)
	viper.SetDefault("fim::exporters::stdoutExporter", false)

	err = viper.ReadInConfig()
	require.NoError(t, err)

	var cfg Config
	err = viper.Unmarshal(&cfg)
	require.NoError(t, err)

	// Test default values
	assert.True(t, cfg.EnableFIM)
	assert.Len(t, cfg.FIM.Directories, 1)

	// Test default batch configuration
	assert.Equal(t, 1000, cfg.FIM.BatchConfig.MaxBatchSize)
	assert.Equal(t, time.Minute, cfg.FIM.BatchConfig.BatchTimeout)

	// Test default dedup configuration
	assert.True(t, cfg.FIM.DedupConfig.DedupEnabled)
	assert.Equal(t, 5*time.Minute, cfg.FIM.DedupConfig.DedupTimeWindow)
	assert.Equal(t, 1000, cfg.FIM.DedupConfig.MaxCacheSize)

	// Test default exporters configuration
	assert.False(t, *cfg.FIM.Exporters.StdoutExporter)
}

func TestFIMConfigDisabled(t *testing.T) {
	// Create a temporary config file with FIM disabled
	tempDir := t.TempDir()
	configPath := tempDir + "/config.json"

	configContent := `{
		"fim": {
			"enabled": false
		}
	}`

	err := os.WriteFile(configPath, []byte(configContent), 0644)
	require.NoError(t, err)

	// Load the config using viper directly
	viper.Reset()
	viper.AddConfigPath(tempDir)
	viper.SetConfigName("config")
	viper.SetConfigType("json")
	viper.SetOptions(viper.KeyDelimiter("::"))

	// Set FIM defaults
	viper.SetDefault("fim::enabled", false)
	viper.SetDefault("fim::batchConfig::maxBatchSize", 1000)
	viper.SetDefault("fim::batchConfig::batchTimeout", "1m")
	viper.SetDefault("fim::dedupConfig::dedupEnabled", true)
	viper.SetDefault("fim::dedupConfig::dedupTimeWindow", "5m")
	viper.SetDefault("fim::dedupConfig::maxCacheSize", 1000)
	viper.SetDefault("fim::exporters::stdoutExporter", false)

	err = viper.ReadInConfig()
	require.NoError(t, err)

	var cfg Config
	err = viper.Unmarshal(&cfg)
	require.NoError(t, err)

	// Test that FIM is disabled
	assert.False(t, cfg.EnableFIM)
}

func TestGetFIMPathConfigs(t *testing.T) {
	// Create a temporary config file
	tempDir := t.TempDir()
	configPath := tempDir + "/config.json"

	configContent := `{
		"fim": {
			"enabled": true,
			"directories": [
				{
					"path": "/etc",
					"onCreate": true,
					"onChange": true,
					"onRemove": true,
					"onRename": false,
					"onChmod": true,
					"onMove": false
				}
			]
		}
	}`

	err := os.WriteFile(configPath, []byte(configContent), 0644)
	require.NoError(t, err)

	// Load the config using viper directly
	viper.Reset()
	viper.AddConfigPath(tempDir)
	viper.SetConfigName("config")
	viper.SetConfigType("json")
	viper.SetOptions(viper.KeyDelimiter("::"))

	// Set FIM defaults
	viper.SetDefault("fim::enabled", false)
	viper.SetDefault("fim::batchConfig::maxBatchSize", 1000)
	viper.SetDefault("fim::batchConfig::batchTimeout", "1m")
	viper.SetDefault("fim::dedupConfig::dedupEnabled", true)
	viper.SetDefault("fim::dedupConfig::dedupTimeWindow", "5m")
	viper.SetDefault("fim::dedupConfig::maxCacheSize", 1000)
	viper.SetDefault("fim::exporters::stdoutExporter", false)

	err = viper.ReadInConfig()
	require.NoError(t, err)

	var cfg Config
	err = viper.Unmarshal(&cfg)
	require.NoError(t, err)

	// Test GetFIMPathConfigs
	pathConfigs := cfg.FIM.GetFIMPathConfigs()
	assert.Len(t, pathConfigs, 1)

	pathConfig := pathConfigs[0]
	assert.Equal(t, "/etc", pathConfig.Path)
	assert.True(t, pathConfig.OnCreate)
	assert.True(t, pathConfig.OnChange)
	assert.True(t, pathConfig.OnRemove)
	assert.False(t, pathConfig.OnRename)
	assert.True(t, pathConfig.OnChmod)
	assert.False(t, pathConfig.OnMove)
}

func TestLoadConfig_AlertDeduplicationBypass(t *testing.T) {
	viper.Reset()
	dir := t.TempDir()
	cfg := `{"alertDeduplication": {"bypass": true}, "eventDedup": {"enabled": true, "slotsExponent": 18}, "ruleCooldown": {"ruleCooldownOnProfileFailure": true}, "fim": {"dedupConfig": {"dedupEnabled": true}}}`
	require.NoError(t, os.WriteFile(dir+"/config.json", []byte(cfg), 0644))

	config, err := LoadConfigOptional(dir, false)
	require.NoError(t, err)

	assert.True(t, config.AlertDeduplication.Bypass)
	assert.False(t, config.EventDedup.Enabled, "bypass must disable event dedup")
	assert.True(t, config.RuleCoolDown.Disabled, "bypass must disable rule cooldown")
	assert.False(t, config.FIM.DedupConfig.DedupEnabled, "bypass must disable host-FIM event dedup")
}

func TestLoadConfig_NoBypassByDefault(t *testing.T) {
	viper.Reset()
	dir := t.TempDir()
	cfg := `{"eventDedup": {"enabled": true, "slotsExponent": 18}, "ruleCooldown": {"ruleCooldownOnProfileFailure": true}, "fim": {"dedupConfig": {"dedupEnabled": true}}}`
	require.NoError(t, os.WriteFile(dir+"/config.json", []byte(cfg), 0644))

	config, err := LoadConfigOptional(dir, false)
	require.NoError(t, err)

	assert.False(t, config.AlertDeduplication.Bypass)
	assert.True(t, config.EventDedup.Enabled)
	assert.False(t, config.RuleCoolDown.Disabled)
	assert.True(t, config.RuleCoolDown.OnProfileFailure) //nolint:staticcheck // SA1019: intentionally asserting deprecated field is preserved for backward compatibility
	assert.True(t, config.FIM.DedupConfig.DedupEnabled, "without bypass, configured suppression is preserved")
}

func TestLoadConfig_SbomFailureReporting(t *testing.T) {
	t.Cleanup(viper.Reset)

	tests := []struct {
		name    string
		content string
		want    bool
	}{
		{
			name:    "disabled by default",
			content: `{}`,
			want:    false,
		},
		{
			name:    "explicitly enabled",
			content: `{"sbomFailureReportingEnabled": true}`,
			want:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			viper.Reset()
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(dir+"/config.json", []byte(tt.content), 0644))

			config, err := LoadConfigOptional(dir, false)
			require.NoError(t, err)
			assert.Equal(t, tt.want, config.EnableSbomFailureReporting)
		})
	}
}

func TestGetFIMExportersConfig(t *testing.T) {
	// Create a temporary config file
	tempDir := t.TempDir()
	configPath := tempDir + "/config.json"

	configContent := `{
		"fim": {
			"enabled": true,
			"directories": [
				{
					"path": "/etc",
					"onCreate": true,
					"onChange": true,
					"onRemove": true
				}
			],
			"exporters": {
				"stdoutExporter": true,
				"syslogExporterURL": "udp://syslog:514",
				"CsvFimExporterPath": "/fim.csv",
				"alertManagerExporterUrls": ["http://alertmanager:9093"]
			}
		}
	}`

	err := os.WriteFile(configPath, []byte(configContent), 0644)
	require.NoError(t, err)

	// Load the config using viper directly
	viper.Reset()
	viper.AddConfigPath(tempDir)
	viper.SetConfigName("config")
	viper.SetConfigType("json")
	viper.SetOptions(viper.KeyDelimiter("::"))

	// Set FIM defaults
	viper.SetDefault("fim::enabled", false)
	viper.SetDefault("fim::batchConfig::maxBatchSize", 1000)
	viper.SetDefault("fim::batchConfig::batchTimeout", "1m")
	viper.SetDefault("fim::dedupConfig::dedupEnabled", true)
	viper.SetDefault("fim::dedupConfig::dedupTimeWindow", "5m")
	viper.SetDefault("fim::dedupConfig::maxCacheSize", 1000)
	viper.SetDefault("fim::exporters::stdoutExporter", false)

	err = viper.ReadInConfig()
	require.NoError(t, err)

	var cfg Config
	err = viper.Unmarshal(&cfg)
	require.NoError(t, err)

	// Test GetFIMExportersConfig
	exportersConfig := cfg.FIM.GetFIMExportersConfig()
	assert.True(t, *exportersConfig.StdoutExporter)
	assert.Equal(t, "udp://syslog:514", exportersConfig.SyslogExporter)
	assert.Equal(t, "/fim.csv", exportersConfig.CsvFimExporterPath)
	assert.Len(t, exportersConfig.AlertManagerExporterUrls, 1)
	assert.Equal(t, "http://alertmanager:9093", exportersConfig.AlertManagerExporterUrls[0])
}

func TestLoadConfig_BypassSkipsSlotsExponentValidation(t *testing.T) {
	viper.Reset()
	dir := t.TempDir()
	// slotsExponent 5 is out of range, but bypass disables eventDedup, so load must succeed.
	cfg := `{"alertDeduplication": {"bypass": true}, "eventDedup": {"enabled": true, "slotsExponent": 5}}`
	require.NoError(t, os.WriteFile(dir+"/config.json", []byte(cfg), 0644))

	config, err := LoadConfigOptional(dir, false)
	require.NoError(t, err, "bypass must skip slotsExponent validation")
	assert.False(t, config.EventDedup.Enabled)
}

func TestConfig_IsMetricsEnabled(t *testing.T) {
	tests := []struct {
		name                    string
		enableMetricsExporter   bool
		otelMetricsExporter     string
		otelOtlpEndpoint        string
		otelOtlpMetricsEndpoint string
		want                    bool
	}{
		{
			name:                  "default disabled",
			enableMetricsExporter: false,
			want:                  false,
		},
		{
			name:                  "enabled via config",
			enableMetricsExporter: true,
			want:                  true,
		},
		{
			name:                "enabled via OTEL_METRICS_EXPORTER",
			otelMetricsExporter: "prometheus",
			want:                true,
		},
		{
			name:             "enabled via OTEL_EXPORTER_OTLP_ENDPOINT",
			otelOtlpEndpoint: "http://collector:4317",
			want:             true,
		},
		{
			name:                    "enabled via OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
			otelOtlpMetricsEndpoint: "http://collector:4317/v1/metrics",
			want:                    true,
		},
		{
			name:             "endpoint configured enables metrics regardless of exporter string",
			otelOtlpEndpoint: "http://collector:4317",
			want:             true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("OTEL_METRICS_EXPORTER", tt.otelMetricsExporter)
			t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", tt.otelOtlpEndpoint)
			t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", tt.otelOtlpMetricsEndpoint)

			cfg := Config{
				EnableMetricsExporter: tt.enableMetricsExporter,
			}
			assert.Equal(t, tt.want, cfg.IsMetricsEnabled())
		})
	}
}

func TestLoadConfig_HostSBOMRescanInterval(t *testing.T) {
	t.Cleanup(viper.Reset)

	tests := []struct {
		name    string
		content string
		want    time.Duration
	}{
		{
			name:    "defaults to 24h",
			content: `{}`,
			want:    24 * time.Hour,
		},
		{
			name:    "overridable",
			content: `{"hostSBOMRescanInterval": "6h"}`,
			want:    6 * time.Hour,
		},
		{
			name:    "zero disables rescanning",
			content: `{"hostSBOMRescanInterval": "0s"}`,
			want:    0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			viper.Reset()
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(dir+"/config.json", []byte(tt.content), 0644))

			config, err := LoadConfigOptional(dir, false)
			require.NoError(t, err)
			assert.Equal(t, tt.want, config.HostSBOMRescanInterval)
		})
	}
}

func TestLoadConfig_HostSbomScanParallelism(t *testing.T) {
	t.Cleanup(viper.Reset)

	tests := []struct {
		name    string
		content string
		want    int
	}{
		{
			// 0 is the sentinel for "derive it from the container's own CPU
			// limit", not for "unbounded" -- see host_sbom.go.
			name:    "defaults to 0 (computed)",
			content: `{}`,
			want:    0,
		},
		{
			name:    "overridable",
			content: `{"hostSbomScanParallelism": 3}`,
			want:    3,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			viper.Reset()
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(dir+"/config.json", []byte(tt.content), 0644))

			config, err := LoadConfigOptional(dir, false)
			require.NoError(t, err)
			assert.Equal(t, tt.want, config.HostSbomScanParallelism)
		})
	}
}

func TestLoadConfig_HostSbomOffloadEnabled(t *testing.T) {
	t.Cleanup(viper.Reset)

	tests := []struct {
		name    string
		content string
		want    bool
	}{
		{
			// On by default: routing the host scan to the dedicated sidecar is
			// the intended behaviour whenever one is configured and ready.
			name:    "defaults to true",
			content: `{}`,
			want:    true,
		},
		{
			// Disabling this leaves the host on its in-process path WITHOUT
			// taking the container path's sidecar offload down with it, which
			// is why it is a separate switch from SBOM_SCANNER_SOCKET.
			name:    "disablable",
			content: `{"hostSbomOffloadEnabled": false}`,
			want:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			viper.Reset()
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(dir+"/config.json", []byte(tt.content), 0644))

			config, err := LoadConfigOptional(dir, false)
			require.NoError(t, err)
			assert.Equal(t, tt.want, config.HostSbomOffloadEnabled)
		})
	}
}

// TestIgnoreContainer_SelfSBOB_TruthTable is the E-series exclusion truth table
// for the narrowed hard-exclude. The agent's own DaemonSet pods are
// still skipped (a tracer processing its own syscalls is a feedback loop, and
// the cluster-wide untraced sweep would otherwise have each agent classify
// OTHER nodes' node-agent pods), but the exclusion is narrowed from
// namespace-wide to node-agent-DS-pods-only — so stack peers (storage,
// operator) and honey workloads co-located in the agent namespace are TRACED
// (the stack is governed by its self-SBOB; honey learns + is detected).
//
// Precedence (first match wins):
//
//	E1a  podName == PodName (exact self, any ns)            -> IGNORE
//	E1b  ns == NamespaceName AND node-agent DS-prefix match -> IGNORE (siblings via cluster sweep)
//	E2   MULTIPLY AND podName has "node-agent" prefix       -> IGNORE (multi-tenant test mode)
//	E3   SkipNamespace(ns)                                  -> IGNORE (config ns rules)
//	E4   pod carries an excluded label                      -> IGNORE
//	E5   else                                               -> TRACE
func TestIgnoreContainer_SelfSBOB_TruthTable(t *testing.T) {
	base := Config{
		NamespaceName: "kubescape",
		PodName:       "node-agent-x7k2p", // this agent's own DaemonSet pod
		ExcludeLabels: map[string][]string{"kubescape.io/ignore": {"true"}},
	}
	tests := []struct {
		id, name string
		cfg      Config
		ns       string
		podName  string
		labels   map[string]string
		multiply bool
		want     bool
	}{
		// ── the fix: honey / stack workloads in the agent namespace are TRACED ──
		{"E5-honey", "honey workload in kubescape ns is traced", base, "kubescape", "redis-honey-6f5b54dd58-abcde", nil, false, false},
		{"E5-storage", "storage in kubescape ns is traced (self-SBOB governs it)", base, "kubescape", "storage-844bd4847b-mk8s8", nil, false, false},
		{"E5-operator", "operator in kubescape ns is traced", base, "kubescape", "operator-77c7-xyz12", nil, false, false},

		// ── E1a/E1b: the node-agent's own pods are still skipped ──
		{"E1a-self", "the agent's own pod is ignored (exact self)", base, "kubescape", "node-agent-x7k2p", nil, false, true},
		{"E1b-sibling", "a sibling node-agent DS pod (seen via cluster sweep) is ignored", base, "kubescape", "node-agent-a9m3q", nil, false, true},
		{"E1a-self-otherns", "exact self match ignores even if ns is mis-set", base, "", "node-agent-x7k2p", nil, false, true},

		// ── edge: honey pod NAMED like the agent DS in the agent ns (spoof residual) ──
		{"E1b-spoof", "a pod sharing the node-agent DS prefix in the agent ns is ignored (documented spoof residual)", base, "kubescape", "node-agent-decoy", nil, false, true},
		{"E5-nearspoof", "a node-agentish name that is NOT the DS prefix is traced", base, "kubescape", "node-agentless-app-1", nil, false, false},

		// ── node-agent pods in OTHER namespaces ──
		{"E5-na-otherns", "a node-agent pod in another ns is traced when MULTIPLY off", base, "team-a", "node-agent-zzzzz", nil, false, false},
		{"E2-multiply", "MULTIPLY ignores node-agent pods in any ns", base, "team-a", "node-agent-zzzzz", nil, true, true},

		// ── E3: config namespace rules still dominate ──
		{"E3-exclude", "an excludeNamespaces entry still skips (chart must DROP kubescape here)",
			Config{NamespaceName: "kubescape", PodName: "node-agent-x7k2p", ExcludeNamespaces: []string{"kube-system"}}, "kube-system", "coredns-1", nil, false, true},
		{"E3-include-allowlist", "allowlist mode skips a ns not on the list",
			Config{NamespaceName: "kubescape", PodName: "node-agent-x7k2p", IncludeNamespaces: []string{"honey"}}, "kubescape", "redis-honey-1", nil, false, true},
		{"E3-include-honey", "allowlist mode traces a ns ON the list",
			Config{NamespaceName: "kubescape", PodName: "node-agent-x7k2p", IncludeNamespaces: []string{"honey"}}, "honey", "redis-honey-1", nil, false, false},

		// ── E4: label exclusion still applies to any pod ──
		{"E4-label", "an excluded label skips a honey pod", base, "kubescape", "redis-honey-1", map[string]string{"kubescape.io/ignore": "true"}, false, true},

		// ── empty PodName fallback to the literal DS name ──
		{"E1b-fallback", "with PodName unset, the literal node-agent prefix guards self",
			Config{NamespaceName: "kubescape"}, "kubescape", "node-agent-q5ltv", nil, false, true},
		{"E5-fallback-honey", "with PodName unset, a honey pod in the agent ns is still traced",
			Config{NamespaceName: "kubescape"}, "kubescape", "redis-honey-1", nil, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.id+"_"+tt.name, func(t *testing.T) {
			if tt.multiply {
				t.Setenv("MULTIPLY", "true")
			} else {
				t.Setenv("MULTIPLY", "")
			}
			got := tt.cfg.IgnoreContainer(tt.ns, tt.podName, tt.labels)
			assert.Equalf(t, tt.want, got, "%s: IgnoreContainer(%q,%q)", tt.id, tt.ns, tt.podName)
		})
	}
}

func TestLoadConfig_DNSRuleForwardingDefaultsOff(t *testing.T) {
	viper.Reset()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(dir+"/config.json", []byte(`{}`), 0644))

	config, err := LoadConfigOptional(dir, false)
	require.NoError(t, err)

	assert.False(t, config.DNSRuleForwarding.Enabled)
	assert.Empty(t, config.DNSRuleForwarding.ExcludedSuffixes)
}

func TestLoadConfig_DNSRuleForwardingNormalizesSuffixes(t *testing.T) {
	viper.Reset()
	dir := t.TempDir()
	cfg := `{"dnsRuleForwarding": {"enabled": true, "excludedSuffixes": ["EC2.internal", ".corp.example.com.", "", "...", "ec2.internal."]}}`
	require.NoError(t, os.WriteFile(dir+"/config.json", []byte(cfg), 0644))

	config, err := LoadConfigOptional(dir, false)
	require.NoError(t, err)

	assert.True(t, config.DNSRuleForwarding.Enabled)
	assert.Equal(t, []string{".ec2.internal.", ".corp.example.com."}, config.DNSRuleForwarding.ExcludedSuffixes,
		"suffixes are lowercased, dot-wrapped, deduplicated, and empty entries dropped")
}

func TestNormalizeDNSSuffix(t *testing.T) {
	for in, want := range map[string]string{
		"ec2.internal":      ".ec2.internal.",
		".EC2.Internal.":    ".ec2.internal.",
		"  cluster.local  ": ".cluster.local.",
		"":                  "",
		".":                 "",
		"...":               "",
	} {
		assert.Equal(t, want, NormalizeDNSSuffix(in), "input %q", in)
	}
}

func TestSandboxPolicyOptIn(t *testing.T) {
	cases := []struct {
		name, json           string
		wantEnabled, wantErr bool
	}{
		{"default", `{}`, false, false},
		{"explicit", `{"sandboxPolicyEnabled":true,"sandboxPolicyImage":"enforce_exec:test","sandboxPolicyContainerdSocket":"/run/containerd/containerd.sock","sandboxPolicyControlRoot":"/sys/fs/cgroup","runtimeDetectionEnabled":false,"applicationProfileServiceEnabled":false}`, true, false},
		{"missing-runtime", `{"sandboxPolicyEnabled":true,"sandboxPolicyImage":"enforce_exec:test"}`, false, true},
		// sandboxPolicyImage, sandboxPolicyControlRoot and
		// sandboxPolicyMaxOwners are legacy keys: none is required or bounded.
		{"no-image", `{"sandboxPolicyEnabled":true,"sandboxPolicyContainerdSocket":"/run/containerd/containerd.sock"}`, true, false},
		{"whitespace-image", `{"sandboxPolicyEnabled":true,"sandboxPolicyImage":" ","sandboxPolicyContainerdSocket":"/run/containerd/containerd.sock"}`, true, false},
		{"non-canonical-control-root", `{"sandboxPolicyEnabled":true,"sandboxPolicyContainerdSocket":"/run/containerd/containerd.sock","sandboxPolicyControlRoot":"relative/"}`, true, false},
		{"relative-socket", `{"sandboxPolicyEnabled":true,"sandboxPolicyContainerdSocket":"run/containerd.sock"}`, false, true},
		{"zero-owners", `{"sandboxPolicyEnabled":true,"sandboxPolicyContainerdSocket":"/run/containerd/containerd.sock","sandboxPolicyMaxOwners":0}`, true, false},
		{"owners-above-old-cap", `{"sandboxPolicyEnabled":true,"sandboxPolicyImage":"enforce_exec:test","sandboxPolicyContainerdSocket":"/run/containerd/containerd.sock","sandboxPolicyControlRoot":"/sys/fs/cgroup","sandboxPolicyMaxOwners":3}`, true, false},
		{"missing-runtime-no-image", `{"sandboxPolicyEnabled":true}`, false, true},
		{"host-mode", `{"sandboxPolicyEnabled":true,"sandboxPolicyImage":"enforce_exec:test","kubernetesMode":false}`, false, true},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			viper.Reset()
			t.Cleanup(viper.Reset)
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(dir+"/config.json", []byte(tt.json), 0600))
			cfg, err := LoadConfigOptional(dir, false)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantEnabled, cfg.EnableSandboxPolicy)
			if tt.wantEnabled {
				assert.False(t, cfg.EnableRuntimeDetection)
				assert.False(t, cfg.EnableApplicationProfile)
			}
		})
	}
}

func TestSandboxPolicyEnvironmentOnlyConfig(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	for name, value := range map[string]string{
		"SANDBOXPOLICYENABLED":           "true",
		"SANDBOXPOLICYIMAGE":             "enforce_exec:test",
		"SANDBOXPOLICYCONTAINERDSOCKET":  "/run/containerd/containerd.sock",
		"SANDBOXPOLICYCONTROLROOT":       "/sys/fs/cgroup",
		"SANDBOXPOLICYMAXOWNERS":         "1",
		"SANDBOXPOLICYENGINE":            "shared",
		"SANDBOXPOLICYSHAREDPROFILEFILE": "/etc/config/sandbox-shared-profile.json",
	} {
		t.Setenv(name, value)
	}
	cfg, err := LoadConfigOptional(t.TempDir(), false)
	require.NoError(t, err)
	assert.Equal(t, SandboxPolicyEngineConfig{Engine: "shared", SharedProfileFile: "/etc/config/sandbox-shared-profile.json", ExecBindingSlots: SandboxPolicyExecBindingSlotsMax}, cfg.SandboxPolicyEngine)
	assert.True(t, cfg.EnableSandboxPolicy)
	assert.Equal(t, "enforce_exec:test", cfg.SandboxPolicyImage)
	assert.Equal(t, "/run/containerd/containerd.sock", cfg.SandboxPolicyContainerdSocket)
	assert.Equal(t, "/sys/fs/cgroup", cfg.SandboxPolicyControlRoot)
	assert.Equal(t, uint64(1), cfg.SandboxPolicyMaxOwners)
}

// TestSandboxPolicyLegacyOwnerKey: sandboxPolicyMaxOwners still loads for old
// configurations (default SandboxPolicyMaxOwnersDefault) and is never
// bounded: it is ignored (the agent warns at start on a non-default value).
func TestSandboxPolicyLegacyOwnerKey(t *testing.T) {
	load := func(owners string) (Config, error) {
		viper.Reset()
		t.Cleanup(viper.Reset)
		for name, value := range map[string]string{
			"SANDBOXPOLICYENABLED":          "true",
			"SANDBOXPOLICYCONTAINERDSOCKET": "/run/containerd/containerd.sock",
		} {
			t.Setenv(name, value)
		}
		if owners != "" {
			t.Setenv("SANDBOXPOLICYMAXOWNERS", owners)
		}
		return LoadConfigOptional(t.TempDir(), false)
	}
	cfg, err := load("")
	require.NoError(t, err)
	assert.Equal(t, uint64(SandboxPolicyMaxOwnersDefault), cfg.SandboxPolicyMaxOwners)
	for _, owners := range []uint64{0, 1, 3, 1 << 20} {
		cfg, err = load(fmt.Sprint(owners))
		require.NoError(t, err)
		assert.Equal(t, owners, cfg.SandboxPolicyMaxOwners)
	}
}

// EKS run 14: main loads clusterData.json through the same global viper after
// LoadConfig, replacing config.json. Engine selection must come from the
// decoded Config, which survives that replacement.
func TestSandboxPolicyEngineSurvivesClusterDataLoad(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(dir+"/config.json", []byte(`{"sandboxPolicyEngine":"shared","sandboxPolicySharedProfileFile":"/etc/config/sandbox-shared-profile.json","sandboxPolicySharedImageProcRoot":"/host/proc","sandboxPolicySharedImageHostRoot":"/host"}`), 0o600))
	require.NoError(t, os.WriteFile(dir+"/clusterData.json", []byte(`{"clusterName":"c"}`), 0o600))
	cfg, err := LoadConfigOptional(dir, false)
	require.NoError(t, err)
	_, err = armometadata.LoadConfig(dir + "/clusterData.json")
	require.NoError(t, err)
	assert.Empty(t, viper.GetString("sandboxPolicyEngine"), "global viper now holds clusterData.json")
	assert.Equal(t, SandboxPolicyEngineConfig{Engine: "shared", SharedProfileFile: "/etc/config/sandbox-shared-profile.json", SharedImageProcRoot: "/host/proc", SharedImageHostRoot: "/host", ExecBindingSlots: SandboxPolicyExecBindingSlotsMax}, cfg.SandboxPolicyEngine)
}

// The NRI start gate's exemption key (exk review LOW-4): the key name and
// its empty default (no pod exempt).
func TestSandboxPolicyStartGateExemptionAnnotation(t *testing.T) {
	for _, tt := range []struct{ name, json, want string }{
		{"default", `{}`, ""},
		{"set", `{"sandboxPolicyStartGateExemptionAnnotation":"tolerate-missing-plugins.example.com"}`, "tolerate-missing-plugins.example.com"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			viper.Reset()
			t.Cleanup(viper.Reset)
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(dir+"/config.json", []byte(tt.json), 0600))
			cfg, err := LoadConfigOptional(dir, false)
			require.NoError(t, err)
			assert.Equal(t, tt.want, cfg.SandboxPolicyGateExemptionKey)
		})
	}
}

func TestLoadConfig_NestedContainersEnabled(t *testing.T) {
	for _, tc := range []struct {
		name string
		json string
		want bool
	}{
		{"on by default", `{}`, true},
		{"turned off", `{"nestedContainersEnabled":false}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			viper.Reset()
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(dir+"/config.json", []byte(tc.json), 0o600))
			cfg, err := LoadConfigOptional(dir, false)
			require.NoError(t, err)
			assert.Equal(t, tc.want, cfg.NestedContainersEnabled)
		})
	}
}

// sandboxPolicyExecBindingSlots defaults to the maximum (32) and accepts 1 to
// 32; any other value fails the configuration load, never clamped.
func TestSandboxPolicyExecBindingSlots(t *testing.T) {
	load := func(slots string) (Config, error) {
		viper.Reset()
		t.Cleanup(viper.Reset)
		if slots != "" {
			t.Setenv("SANDBOXPOLICYEXECBINDINGSLOTS", slots)
		}
		return LoadConfigOptional(t.TempDir(), false)
	}
	cfg, err := load("")
	require.NoError(t, err)
	assert.Equal(t, SandboxPolicyExecBindingSlotsMax, cfg.SandboxPolicyEngine.ExecBindingSlots)
	assert.Equal(t, 32, SandboxPolicyExecBindingSlotsMax)
	for _, n := range []int{1, 8, 32} {
		cfg, err = load(fmt.Sprint(n))
		require.NoError(t, err)
		assert.Equal(t, n, cfg.SandboxPolicyEngine.ExecBindingSlots)
		product, err := SandboxSharedProductFrom(cfg.SandboxPolicyEngine)
		require.NoError(t, err)
		assert.Equal(t, n, product.ExecBindingSlots)
	}
	for _, n := range []string{"0", "33", "-1"} {
		_, err = load(n)
		require.ErrorContains(t, err, "sandboxPolicyExecBindingSlots "+n+" must be between 1 and 32")
	}
	// A string the decoder would read in another base, or that is not an
	// integer, is refused instead of loading a different count.
	for _, raw := range []string{"010", "040", "08", "0x10", "4.5", "4junk", " 8"} {
		_, err = load(raw)
		require.ErrorContains(t, err, "sandboxPolicyExecBindingSlots must be a decimal integer", raw)
	}
	// From the config file: a fractional or boolean value is refused, never
	// decoded to an integer; an integer passes.
	file := func(raw string) (Config, error) {
		viper.Reset()
		t.Cleanup(viper.Reset)
		require.NoError(t, os.Unsetenv("SANDBOXPOLICYEXECBINDINGSLOTS")) // set by the cases above; t.Setenv restores it
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(dir+"/config.json", []byte(`{"sandboxPolicyExecBindingSlots":`+raw+`}`), 0644))
		return LoadConfigOptional(dir, false)
	}
	_, err = file(`"010"`)
	require.ErrorContains(t, err, "must be a decimal integer")
	for _, raw := range []string{"32.9", "true", "false"} {
		_, err = file(raw)
		require.ErrorContains(t, err, "sandboxPolicyExecBindingSlots must be an integer", raw)
	}
	cfg, err = file("8")
	require.NoError(t, err)
	assert.Equal(t, 8, cfg.SandboxPolicyEngine.ExecBindingSlots)
	_, err = file("33")
	require.ErrorContains(t, err, "must be between 1 and 32")
	_, err = SandboxSharedProductFrom(SandboxPolicyEngineConfig{ExecBindingSlots: 40})
	require.ErrorContains(t, err, "must be between 1 and 32")
	product, err := SandboxSharedProductFrom(SandboxPolicyEngineConfig{})
	require.NoError(t, err)
	assert.Equal(t, 32, product.ExecBindingSlots, "unset (not from LoadConfig) is the default")
}
