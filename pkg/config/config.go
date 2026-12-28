package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/kubescape/backend/pkg/servicediscovery"
	"github.com/kubescape/backend/pkg/servicediscovery/schema"
	servicediscoveryv3 "github.com/kubescape/backend/pkg/servicediscovery/v3"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/exporters/exporterconfig"
	"github.com/kubescape/node-agent/pkg/gvisor"
	"github.com/kubescape/node-agent/pkg/hostfimsensor"
	processtreecreator "github.com/kubescape/node-agent/pkg/processtree/config"
	"github.com/kubescape/node-agent/pkg/rulemanager/cel/libraries/cache"
	"github.com/kubescape/node-agent/pkg/rulemanager/rulecooldown"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/httpgateway/proxyallow"
	"github.com/spf13/viper"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/selection"
	"k8s.io/apimachinery/pkg/util/validation"
)

// Valid values for SeccompProfileBackend configuration
const (
	SeccompBackendStorage = "storage"
	SeccompBackendCRD     = "crd"
)

const NodeNameEnvVar = "NODE_NAME"
const PodNameEnvVar = "POD_NAME"
const NamespaceEnvVar = "NAMESPACE_NAME"

// DefaultSyscallPollInterval is SyscallPollInterval's default, matching the pre-PR-#591
// RuleManager alerting cadence (see pkg/containerwatcher/v2/tracers/syscall.go). Exported so
// SyscallTracer's own fallback (used when constructed with a zero-value config.Config, e.g. in
// tests) can reference the same value instead of duplicating the literal.
const DefaultSyscallPollInterval = 5 * time.Second

// EventDedupConfig controls eBPF event deduplication before CEL rule evaluation.
// ProfileProjectionConfig controls rule-aware profile projection behaviour.
type ProfileProjectionConfig struct {
	// DetailedMetricsEnabled enables per-rule stale-entry and literal-miss counters.
	DetailedMetricsEnabled bool `mapstructure:"detailedMetricsEnabled"`
	// StrictValidation rejects rules with profileDependency>0 but no profileDataRequired.
	// Defaults to false (soft mode: log + metric only).
	StrictValidation bool `mapstructure:"strictValidation"`
}

type EventDedupConfig struct {
	Enabled       bool  `mapstructure:"enabled"`
	SlotsExponent uint8 `mapstructure:"slotsExponent"`
}

// AlertDeduplicationConfig is a master switch that bypasses all sensor-side alert
// deduplication and cooldown. Off by default; intended for high-volume
// security-testing (DAST) use cases.
type AlertDeduplicationConfig struct {
	Bypass bool `mapstructure:"bypass"`
}

// DNSRuleForwardingConfig controls whether DNS queries and error responses
// (NXDOMAIN, SERVFAIL, REFUSED), which the DNS tracer otherwise drops, are
// forwarded to rule evaluation. Forwarded events reach the rule manager only
// and match rule expressions written for eventType "dnsQuery"; existing "dns"
// expressions keep seeing answered responses only. Off by default.
// See docs/features/dns-query-rule-forwarding.md.
type DNSRuleForwardingConfig struct {
	Enabled bool `mapstructure:"enabled"`
	// ExcludedSuffixes lists name suffixes that are never forwarded, in
	// addition to the built-in cluster-local and reverse-lookup zones. Each
	// entry is normalized to lowercase with a leading and trailing dot.
	ExcludedSuffixes []string `mapstructure:"excludedSuffixes"`
}

// NormalizeDNSSuffix lowercases s and ensures it carries a leading and a
// trailing dot, so ".Example.COM" and "example.com." both become ".example.com.".
// An empty or dots-only string returns "".
func NormalizeDNSSuffix(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.Trim(s, ".")
	if s == "" {
		return ""
	}
	return "." + s + "."
}

type Config struct {
	GVisorStart                    gvisor.IntegrationConfig             `mapstructure:"gVisorStart"`
	BlockEvents                    bool                                 `mapstructure:"blockEvents"`
	CelConfigCache                 cache.FunctionCacheConfig            `mapstructure:"celConfigCache"`
	ContainerEolNotificationBuffer int                                  `mapstructure:"containerEolNotificationBuffer"`
	DBpf                           bool                                 `mapstructure:"dBpf"`
	DCapSys                        bool                                 `mapstructure:"dCapSys"`
	DDns                           bool                                 `mapstructure:"dDns"`
	DExec                          bool                                 `mapstructure:"dExec"`
	DExit                          bool                                 `mapstructure:"dExit"`
	DFork                          bool                                 `mapstructure:"dFork"`
	DHardlink                      bool                                 `mapstructure:"dHardlink"`
	DHttp                          bool                                 `mapstructure:"dHttp"`
	DIouring                       bool                                 `mapstructure:"dIouring"`
	DKmod                          bool                                 `mapstructure:"dKmod"`
	DNSCacheSize                   int                                  `mapstructure:"dnsCacheSize"`
	DNetwork                       bool                                 `mapstructure:"dNetwork"`
	DOpen                          bool                                 `mapstructure:"dOpen"`
	DPtrace                        bool                                 `mapstructure:"dPtrace"`
	DRandomx                       bool                                 `mapstructure:"dRandomx"`
	DSeccomp                       bool                                 `mapstructure:"dSeccomp"`
	DSsh                           bool                                 `mapstructure:"dSsh"`
	DSymlink                       bool                                 `mapstructure:"dSymlink"`
	DTop                           bool                                 `mapstructure:"dTop"`
	DUnshare                       bool                                 `mapstructure:"dUnshare"`
	EnableApplicationProfile       bool                                 `mapstructure:"applicationProfileServiceEnabled"`
	EnableEmbeddedSboms            bool                                 `mapstructure:"enableEmbeddedSBOMs"`
	EnableFIM                      bool                                 `mapstructure:"fimEnabled"`
	EnableFullPathTracing          bool                                 `mapstructure:"fullPathTracingEnabled"`
	EnableHttpDetection            bool                                 `mapstructure:"httpDetectionEnabled"`
	EnableMalwareDetection         bool                                 `mapstructure:"malwareDetectionEnabled"`
	EnableNetworkStreaming         bool                                 `mapstructure:"networkStreamingEnabled"`
	EnableNetworkTracing           bool                                 `mapstructure:"networkServiceEnabled"`
	EnableNodeProfile              bool                                 `mapstructure:"nodeProfileServiceEnabled"`
	EnablePartialProfileGeneration bool                                 `mapstructure:"partialProfileGenerationEnabled"`
	EnableMetricsExporter          bool                                 `mapstructure:"prometheusExporterEnabled"`
	EnableSandboxPolicy            bool                                 `mapstructure:"sandboxPolicyEnabled"`
	SandboxPolicyStartGateEnabled  bool                                 `mapstructure:"sandboxPolicyStartGateEnabled"`
	SandboxPolicyDebugExport       bool                                 `mapstructure:"sandboxPolicyDebugExport"`
	SandboxPolicyImage             string                               `mapstructure:"sandboxPolicyImage"`
	SandboxPolicyPrivilegeImage    string                               `mapstructure:"sandboxPolicyPrivilegeImage"`
	SandboxPolicyNetworkImage      string                               `mapstructure:"sandboxPolicyNetworkImage"`
	SandboxPolicyFileImage         string                               `mapstructure:"sandboxPolicyFileImage"`
	SandboxPolicyHelperExemption   bool                                 `mapstructure:"sandboxPolicyRuntimeHelperExemption"`
	SandboxPolicyGateExemptionKey  string                               `mapstructure:"sandboxPolicyStartGateExemptionAnnotation"`
	SandboxPolicyStartupTaint      string                               `mapstructure:"sandboxPolicyStartGateStartupTaint"`
	SandboxPolicyContainerdSocket  string                               `mapstructure:"sandboxPolicyContainerdSocket"`
	SandboxPolicyControlRoot       string                               `mapstructure:"sandboxPolicyControlRoot"`
	SandboxPolicyMaxOwners         uint64                               `mapstructure:"sandboxPolicyMaxOwners"`
	SandboxPolicyExecHoldGrace     time.Duration                        `mapstructure:"sandboxPolicyExecHoldGrace"`
	EnableRuntimeDetection         bool                                 `mapstructure:"runtimeDetectionEnabled"`
	EnableSbomFailureReporting     bool                                 `mapstructure:"sbomFailureReportingEnabled"`
	EnableSbomGeneration           bool                                 `mapstructure:"sbomGenerationEnabled"`
	EnableSeccomp                  bool                                 `mapstructure:"seccompServiceEnabled"`
	HostMonitoringEnabled          bool                                 `mapstructure:"hostMonitoringEnabled"`
	NestedContainersEnabled        bool                                 `mapstructure:"nestedContainersEnabled"`
	HostSBOMRescanInterval         time.Duration                        `mapstructure:"hostSBOMRescanInterval"`
	HostSbomScanParallelism        int                                  `mapstructure:"hostSbomScanParallelism"`
	HostSbomOffloadEnabled         bool                                 `mapstructure:"hostSbomOffloadEnabled"`
	StandaloneMonitoringEnabled    bool                                 `mapstructure:"standaloneMonitoringEnabled"`
	SeccompProfileBackend          string                               `mapstructure:"seccompProfileBackend"`
	EventBatchSize                 int                                  `mapstructure:"eventBatchSize"`
	AlertDeduplication             AlertDeduplicationConfig             `mapstructure:"alertDeduplication"`
	DNSRuleForwarding              DNSRuleForwardingConfig              `mapstructure:"dnsRuleForwarding"`
	EventDedup                     EventDedupConfig                     `mapstructure:"eventDedup"`
	ExcludeJsonPaths               []string                             `mapstructure:"excludeJsonPaths"`
	ExcludeLabels                  map[string][]string                  `mapstructure:"excludeLabels"`
	ExcludeNamespaces              []string                             `mapstructure:"excludeNamespaces"`
	ExitCleanup                    processtreecreator.ExitCleanupConfig `mapstructure:"exitCleanup"`
	Exporters                      exporterconfig.ExportersConfig       `mapstructure:"exporters"`
	FIM                            FIMConfig                            `mapstructure:"fim"`
	IgnoreRuleBindings             bool                                 `mapstructure:"ignoreRuleBindings"`
	IncludeNamespaces              []string                             `mapstructure:"includeNamespaces"`
	InitialDelay                   time.Duration                        `mapstructure:"initialDelay"`
	KubernetesMode                 bool                                 `mapstructure:"kubernetesMode"`
	MaxDelaySeconds                int                                  `mapstructure:"maxDelaySeconds"`
	MaxImageSize                   int64                                `mapstructure:"maxImageSize"`
	MaxJitterPercentage            int                                  `mapstructure:"maxJitterPercentage"`
	MaxSBOMSize                    int                                  `mapstructure:"maxSBOMSize"`
	MaxSniffingTime                time.Duration                        `mapstructure:"maxSniffingTimePerContainer"`
	MaxTsProfileSize               int64                                `mapstructure:"maxTsProfileSize"`
	NamespaceFilterFile            string                               `mapstructure:"namespaceFilterFile"`
	NamespaceName                  string                               `mapstructure:"namespaceName"`
	NetworkStreamingInterval       time.Duration                        `mapstructure:"networkStreamingInterval"`
	NodeName                       string                               `mapstructure:"nodeName"`
	NodeProfileInterval            time.Duration                        `mapstructure:"nodeProfileInterval"`
	OpenEventsBufferBytes          int64                                `mapstructure:"openEventsBufferBytes"`
	OrderedEventQueue              OrderedEventQueueConfig              `mapstructure:"orderedEventQueue"`
	PodName                        string                               `mapstructure:"podName"`
	ProcfsPidScanInterval          time.Duration                        `mapstructure:"procfsPidScanInterval"`
	ProcfsScanInterval             time.Duration                        `mapstructure:"procfsScanInterval"`
	ProfileProjection              ProfileProjectionConfig              `mapstructure:"profileProjection"`
	ProfilesCacheRefreshRate       time.Duration                        `mapstructure:"profilesCacheRefreshRate"`
	StorageRPCBudget               time.Duration                        `mapstructure:"storageRPCBudget"`
	SyscallPollInterval            time.Duration                        `mapstructure:"syscallPollInterval"`
	RuleCoolDown                   rulecooldown.RuleCooldownConfig      `mapstructure:"ruleCooldown"`
	UpdateDataPeriod               time.Duration                        `mapstructure:"updateDataPeriod"`
	WorkerChannelSize              int                                  `mapstructure:"workerChannelSize"`
	WorkerPoolSize                 int                                  `mapstructure:"workerPoolSize"`
	// Host sensor configuration
	EnableHostSensor          bool          `mapstructure:"hostSensorEnabled"`
	HostSensorInterval        time.Duration `mapstructure:"hostSensorInterval"`
	HostSensorExcludedSensors []string      `mapstructure:"hostSensorExcludedSensors"`
	// Sandbox policy engine selection, decoded here with the rest of
	// config.json: later global-viper loads (clusterData) replace it.
	SandboxPolicyEngine SandboxPolicyEngineConfig `mapstructure:",squash"`
	// SandboxPolicyGateway holds the keys of the gateway redirect for the
	// http section of sandbox policies.
	SandboxPolicyGateway SandboxPolicyGatewayConfig `mapstructure:",squash"`
	// SandboxPolicyFileWriteActivity bounds the file-write activity counts of
	// workloads whose policy has the kubescape.io/file-write-activity
	// annotation.
	SandboxPolicyFileWriteActivity SandboxPolicyFileWriteActivityConfig `mapstructure:"sandboxPolicyFileWriteActivity"`

	// namespaceFilter is shared by Config copies; published snapshots are immutable.
	namespaceFilter *atomic.Pointer[NamespaceFilter]
}

// FIMConfig defines the configuration for File Integrity Monitoring
type FIMConfig struct {
	Directories    []FIMDirectoryConfig                 `mapstructure:"directories"`
	BackendConfig  hostfimsensor.HostFimBackendConfig   `mapstructure:"backendConfig"`
	BatchConfig    hostfimsensor.HostFimBatchConfig     `mapstructure:"batchConfig"`
	DedupConfig    hostfimsensor.HostFimDedupConfig     `mapstructure:"dedupConfig"`
	PeriodicConfig *hostfimsensor.HostFimPeriodicConfig `mapstructure:"periodicConfig"`
	Exporters      FIMExportersConfig                   `mapstructure:"exporters"`
}

// FIMDirectoryConfig defines configuration for a directory to monitor
type FIMDirectoryConfig struct {
	Path     string `mapstructure:"path"`
	OnCreate bool   `mapstructure:"onCreate"`
	OnChange bool   `mapstructure:"onChange"`
	OnRemove bool   `mapstructure:"onRemove"`
	OnRename bool   `mapstructure:"onRename"`
	OnChmod  bool   `mapstructure:"onChmod"`
	OnMove   bool   `mapstructure:"onMove"`
}

// FIMExportersConfig defines which exporters to use for FIM events
type FIMExportersConfig struct {
	StdoutExporter           *bool                              `mapstructure:"stdoutExporter"`
	HTTPExporterConfig       *exporterconfig.HTTPExporterConfig `mapstructure:"httpExporterConfig"`
	SyslogExporter           string                             `mapstructure:"syslogExporterURL"`
	CsvFimExporterPath       string                             `mapstructure:"CsvFimExporterPath"`
	AlertManagerExporterUrls []string                           `mapstructure:"alertManagerExporterUrls"`
}

// SandboxPolicyEngineConfig holds the sandbox policy engine keys. The agent
// selects its engine from the running kernel and only reads the image roots
// (SandboxSharedProductFrom; Engine and SharedImages are deprecated and
// ignored, a set SharedProfileFile is refused).
type SandboxPolicyEngineConfig struct {
	Engine              string `mapstructure:"sandboxPolicyEngine"`
	SharedProfileFile   string `mapstructure:"sandboxPolicySharedProfileFile"`
	SharedImageProcRoot string `mapstructure:"sandboxPolicySharedImageProcRoot"`
	SharedImageHostRoot string `mapstructure:"sandboxPolicySharedImageHostRoot"`
	// SharedImages is deprecated: it was a kernel BTF sha256 to product image
	// map. It is still decoded for older configurations, but the default
	// build ignores it (the product image is compiled in) and reports it.
	SharedImages map[string]SandboxSharedImage `mapstructure:"sandboxPolicySharedImages"`
}

// SandboxPolicyFileWriteActivityConfig holds the caps of the hourly
// file-write activity counts (see sandboxpolicy.FileWriteActivityLimits).
type SandboxPolicyFileWriteActivityConfig struct {
	MaxPathsPerContainerHour int `mapstructure:"maxPathsPerContainerHour"`
	MaxFilesPerDirectory     int `mapstructure:"maxFilesPerDirectory"`
	MaxContainersPerHour     int `mapstructure:"maxContainersPerHour"`
}

// SandboxPolicyGatewayConfig holds the keys of the gateway redirect: the
// node-agent half of the http section of sandbox policies. It needs
// sandboxPolicyEnabled. Off by default.
type SandboxPolicyGatewayConfig struct {
	Enabled bool `mapstructure:"sandboxPolicyGatewayEnabled"`
	// ListenPort and HealthPort are the gateway's redirect listener and its
	// health listener on the node address.
	ListenPort int `mapstructure:"sandboxPolicyGatewayListenPort"`
	HealthPort int `mapstructure:"sandboxPolicyGatewayHealthPort"`
	// HandoffPort and HandoffHealthPort are the second pair of the blue/green gateway upgrade (both 0: off).
	HandoffPort       int `mapstructure:"sandboxPolicyGatewayHandoffPort"`
	HandoffHealthPort int `mapstructure:"sandboxPolicyGatewayHandoffHealthPort"`
	// LookupSocket is the unix socket node-agent serves workload lookups on.
	LookupSocket string `mapstructure:"sandboxPolicyGatewayLookupSocket"`
	// ActivePortFile is where the blue/green handoff publishes the listener port in use, for the gateway pods'
	// readiness; its directory holds no gateway socket, so node-agent alone writes there.
	ActivePortFile string `mapstructure:"sandboxPolicyGatewayActivePortFile"`
	// ProcessorGID is the gateway processor's group: it may read the conns and bindings pins and use the lookup socket (0: root only).
	ProcessorGID int `mapstructure:"sandboxPolicyGatewayProcessorGID"`
	// TrustNamespace is the namespace of the sandbox-gateway-trust ConfigMap
	// (empty: node-agent's own namespace).
	TrustNamespace string `mapstructure:"sandboxPolicyGatewayTrustNamespace"`
	// ProxyDeniedCIDRs are added to the ranges the gateway's own pods may not reach.
	ProxyDeniedCIDRs []string `mapstructure:"sandboxPolicyGatewayProxyDeniedCIDRs"`
	// ExemptCIDRs is the deprecated name of ProxyDeniedCIDRs (see Normalize).
	ExemptCIDRs []string `mapstructure:"sandboxPolicyGatewayExemptCIDRs"`
	// IPv6 redirects real IPv6 to the gateway's listener on the node's IPv6
	// address; off, real IPv6 is refused so clients fall back to IPv4.
	IPv6 bool `mapstructure:"sandboxPolicyGatewayIPv6"`
	// The health gate's timers.
	ProbeInterval     time.Duration `mapstructure:"sandboxPolicyGatewayProbeInterval"`
	ProbeTimeout      time.Duration `mapstructure:"sandboxPolicyGatewayProbeTimeout"`
	HealthyFor        time.Duration `mapstructure:"sandboxPolicyGatewayHealthyFor"`
	CertificateMargin time.Duration `mapstructure:"sandboxPolicyGatewayCertificateMargin"`
	// ProxyNamespace ("": node-agent's) and ProxyPodSelector find the gateway's own pods.
	ProxyNamespace   string `mapstructure:"sandboxPolicyGatewayProxyNamespace"`
	ProxyPodSelector string `mapstructure:"sandboxPolicyGatewayProxyPodSelector"`
	// ProxyAllowedDestinations: "ip:port", a CIDR or an IP the gateway pods may reach past their limit.
	ProxyAllowedDestinations []string `mapstructure:"sandboxPolicyGatewayProxyAllowedDestinations"`
	// NetnsUpstream keeps a link per bound pod IP in NetnsLinkDir naming the pod's network namespace, for the gateway's upstream connections.
	NetnsUpstream bool   `mapstructure:"sandboxPolicyGatewayNetnsUpstream"`
	NetnsLinkDir  string `mapstructure:"sandboxPolicyGatewayNetnsLinkDir"`
	// NetnsConnectorContainer is the container of node-agent's own pod that runs the netns connector.
	NetnsConnectorContainer string `mapstructure:"sandboxPolicyGatewayNetnsConnectorContainer"`
	// deniedKey is the key ProxyDeniedCIDRs was read from ("": its own).
	deniedKey string
}

// Normalize reads the deprecated sandboxPolicyGatewayExemptCIDRs as
// sandboxPolicyGatewayProxyDeniedCIDRs, its original meaning, when the new key
// is not configured (deniedSet false; an empty list configured counts as set).
// It returns a deprecation note ("" when the old key is unset).
func (g *SandboxPolicyGatewayConfig) Normalize(deniedSet bool) string {
	if len(g.ExemptCIDRs) == 0 {
		return ""
	}
	old := g.ExemptCIDRs
	g.ExemptCIDRs = nil
	if deniedSet {
		return "sandboxPolicyGatewayExemptCIDRs is deprecated and ignored because sandboxPolicyGatewayProxyDeniedCIDRs is set"
	}
	g.ProxyDeniedCIDRs, g.deniedKey = old, "sandboxPolicyGatewayExemptCIDRs"
	return "sandboxPolicyGatewayExemptCIDRs is deprecated; read as sandboxPolicyGatewayProxyDeniedCIDRs (the gateway pods' deny list). It no longer exempts destinations from the redirect: every destination but loopback and link-local is redirected, and the bypass annotation is the only per-pod exception"
}

// Validate checks the gateway keys of an enabled gateway redirect.
func (g SandboxPolicyGatewayConfig) Validate() error {
	if !g.Enabled {
		return nil
	}
	for name, port := range map[string]int{"sandboxPolicyGatewayListenPort": g.ListenPort, "sandboxPolicyGatewayHealthPort": g.HealthPort} {
		if port < 1 || port > 65535 {
			return fmt.Errorf("%s must be a port number, got %d", name, port)
		}
	}
	if g.HandoffPort != 0 || g.HandoffHealthPort != 0 {
		ports := map[int]string{}
		for _, p := range []struct {
			name string
			port int
		}{{"sandboxPolicyGatewayListenPort", g.ListenPort}, {"sandboxPolicyGatewayHealthPort", g.HealthPort}, {"sandboxPolicyGatewayHandoffPort", g.HandoffPort}, {"sandboxPolicyGatewayHandoffHealthPort", g.HandoffHealthPort}} {
			if p.port < 1 || p.port > 65535 {
				return fmt.Errorf("%s must be a port number when the handoff is on, got %d", p.name, p.port)
			}
			if other, dup := ports[p.port]; dup {
				return fmt.Errorf("%s and %s are both %d", other, p.name, p.port)
			}
			ports[p.port] = p.name
		}
	}
	if g.ActivePortFile != "" && (!filepath.IsAbs(g.ActivePortFile) || filepath.Clean(g.ActivePortFile) != g.ActivePortFile ||
		filepath.Dir(g.ActivePortFile) == "/" || g.ActivePortFile == g.LookupSocket ||
		(g.LookupSocket != "" && filepath.Dir(g.ActivePortFile) == filepath.Dir(g.LookupSocket))) {
		return fmt.Errorf("sandboxPolicyGatewayActivePortFile must be a clean absolute path in a directory of its own (not the lookup socket's, which gateway pods share), got %q", g.ActivePortFile)
	}
	if (g.HandoffPort != 0 || g.HandoffHealthPort != 0) && g.ActivePortFile == "" {
		return fmt.Errorf("the gateway handoff needs sandboxPolicyGatewayActivePortFile")
	}
	if g.NetnsUpstream && (!filepath.IsAbs(g.NetnsLinkDir) || filepath.Clean(g.NetnsLinkDir) != g.NetnsLinkDir || g.NetnsLinkDir == "/") {
		return fmt.Errorf("sandboxPolicyGatewayNetnsLinkDir must be a clean absolute path other than /, got %q", g.NetnsLinkDir)
	}
	if g.NetnsUpstream && g.NetnsConnectorContainer == "" {
		return errors.New("sandboxPolicyGatewayNetnsConnectorContainer must name the netns connector's container")
	}
	if g.ProcessorGID < 0 || g.ProcessorGID > math.MaxInt32 {
		return fmt.Errorf("sandboxPolicyGatewayProcessorGID must be a group id from 0 to %d, got %d", math.MaxInt32, g.ProcessorGID)
	}
	if g.LookupSocket != "" && (!filepath.IsAbs(g.LookupSocket) || filepath.Clean(g.LookupSocket) != g.LookupSocket) {
		return fmt.Errorf("sandboxPolicyGatewayLookupSocket must be a clean absolute path, got %q", g.LookupSocket)
	}
	for name, d := range map[string]time.Duration{"sandboxPolicyGatewayProbeInterval": g.ProbeInterval, "sandboxPolicyGatewayProbeTimeout": g.ProbeTimeout, "sandboxPolicyGatewayHealthyFor": g.HealthyFor, "sandboxPolicyGatewayCertificateMargin": g.CertificateMargin} {
		if d <= 0 {
			return fmt.Errorf("%s must be positive, got %s", name, d)
		}
	}
	deniedKey := g.deniedKey
	if deniedKey == "" {
		deniedKey = "sandboxPolicyGatewayProxyDeniedCIDRs"
	}
	for _, l := range []struct {
		key  string
		list []string
	}{{deniedKey, g.ProxyDeniedCIDRs}, {"sandboxPolicyGatewayExemptCIDRs", g.ExemptCIDRs}} {
		for _, c := range l.list {
			if err := checkCIDROrIP(c); err != nil {
				return fmt.Errorf("%s: %w", l.key, err)
			}
		}
	}
	// An empty or negation-only selector could match node-agent itself.
	if !positiveSelector(g.ProxyPodSelector) {
		return fmt.Errorf("sandboxPolicyGatewayProxyPodSelector must be a label selector with a key=value or key in (...) term, got %q", g.ProxyPodSelector)
	}
	for _, d := range g.ProxyAllowedDestinations {
		if _, err := proxyallow.ParseProxyAllow(d); err != nil {
			return fmt.Errorf("sandboxPolicyGatewayProxyAllowedDestinations: %w", err)
		}
	}
	return nil
}

// checkCIDROrIP accepts a CIDR or an IP address without a zone: the gateway
// limit matches addresses, not interfaces.
func checkCIDROrIP(s string) error {
	if _, err := netip.ParsePrefix(s); err == nil {
		return nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return fmt.Errorf("%q is not a CIDR or an IP address", s)
	}
	if a.Zone() != "" {
		return fmt.Errorf("%q: a zoned address is not supported", s)
	}
	return nil
}

// positiveSelector reports whether s parses and has at least one equality or set-membership term.
func positiveSelector(s string) bool {
	sel, err := labels.Parse(s)
	if err != nil {
		return false
	}
	reqs, _ := sel.Requirements()
	for _, r := range reqs {
		switch r.Operator() {
		case selection.Equals, selection.DoubleEquals, selection.In:
			return true
		}
	}
	return false
}

// envOnlyKeys are the options without a default. viper does not know them when the
// file omits them, and Unmarshal then skips their environment variable.
var envOnlyKeys = []string{
	"applicationProfileServiceEnabled",
	"dBpf",
	"dCapSys",
	"dDns",
	"dExec",
	"dExit",
	"dFork",
	"dHardlink",
	"dHttp",
	"dIouring",
	"dKmod",
	"dNetwork",
	"dOpen",
	"dPtrace",
	"dRandomx",
	"dSeccomp",
	"dSsh",
	"dSymlink",
	"dTop",
	"dUnshare",
	"excludeJsonPaths",
	"excludeNamespaces",
	"httpDetectionEnabled",
	"includeNamespaces",
	"malwareDetectionEnabled",
	"networkServiceEnabled",
	"nodeProfileServiceEnabled",
	"prometheusExporterEnabled",
	"runtimeDetectionEnabled",
	"sbomGenerationEnabled",
	"seccompServiceEnabled",
	"storageRPCBudget",
}

// LoadConfig reads configuration from file or environment variables.
func LoadConfig(path string) (Config, error) {
	return LoadConfigOptional(path, true)
}

// LoadConfigOptional reads configuration from path, applying defaults for
// every unset field. When errNotFound is false, a missing config file is
// tolerated and defaults are used instead of returning an error.
func LoadConfigOptional(path string, errNotFound bool) (Config, error) {
	viper.AddConfigPath(path)
	viper.SetConfigName("config")
	viper.SetConfigType("json")
	viper.SetOptions(viper.KeyDelimiter("::"))

	viper.SetDefault("sandboxPolicyEnabled", false)
	viper.SetDefault("sandboxPolicyStartGateEnabled", false)
	// How long a running container's exec binding is held allow-all after
	// its exec section or policy is removed (0: withdrawn at once). See
	// docs/features/sandbox-policy.md, "Exec binding hold".
	viper.SetDefault("sandboxPolicyExecHoldGrace", 5*time.Minute)
	viper.SetDefault("sandboxPolicyGatewayEnabled", false)
	viper.SetDefault("sandboxPolicyGatewayListenPort", 18443)
	viper.SetDefault("sandboxPolicyGatewayHealthPort", 18444)
	viper.SetDefault("sandboxPolicyGatewayHandoffPort", 0)
	viper.SetDefault("sandboxPolicyGatewayHandoffHealthPort", 0)
	viper.SetDefault("sandboxPolicyGatewayLookupSocket", "/run/kubescape-sandbox/lookup.sock")
	viper.SetDefault("sandboxPolicyGatewayActivePortFile", "/run/kubescape-sandbox-handoff/active-port")
	viper.SetDefault("sandboxPolicyGatewayProcessorGID", 0)
	viper.SetDefault("sandboxPolicyGatewayTrustNamespace", "")
	// Registered so that AutomaticEnv reads them when the file omits them.
	viper.SetDefault("sandboxPolicyGatewayProxyDeniedCIDRs", []string{})
	viper.SetDefault("sandboxPolicyGatewayExemptCIDRs", []string{})
	viper.SetDefault("sandboxPolicyGatewayIPv6", false)
	viper.SetDefault("sandboxPolicyGatewayProbeInterval", 500*time.Millisecond)
	viper.SetDefault("sandboxPolicyGatewayProbeTimeout", 400*time.Millisecond)
	viper.SetDefault("sandboxPolicyGatewayHealthyFor", 10*time.Second)
	viper.SetDefault("sandboxPolicyGatewayCertificateMargin", 5*time.Minute)
	viper.SetDefault("sandboxPolicyGatewayProxyNamespace", "")
	viper.SetDefault("sandboxPolicyGatewayProxyPodSelector", "app.kubernetes.io/component=sandbox-gateway")
	viper.SetDefault("sandboxPolicyGatewayProxyAllowedDestinations", []string{})
	viper.SetDefault("sandboxPolicyGatewayNetnsUpstream", false)
	viper.SetDefault("sandboxPolicyGatewayNetnsLinkDir", "/run/kubescape-sandbox/netns")
	viper.SetDefault("sandboxPolicyGatewayNetnsConnectorContainer", "netns-connector")
	viper.SetDefault("sandboxPolicyDebugExport", false)
	viper.SetDefault("sandboxPolicyImage", "")
	viper.SetDefault("sandboxPolicyPrivilegeImage", "")
	viper.SetDefault("sandboxPolicyNetworkImage", "")
	viper.SetDefault("sandboxPolicyFileImage", "")
	// The host operator's consent to the runtime helper exemption (OCI hooks
	// in a pod cgroup binding are not judged). Off by default.
	viper.SetDefault("sandboxPolicyRuntimeHelperExemption", false)
	// The NRI start gate's exemption key: the runtime's NRI default validator
	// tolerate_missing_plugins_annotation. Empty: no pod is exempt.
	viper.SetDefault("sandboxPolicyStartGateExemptionAnnotation", "")
	viper.SetDefault("sandboxPolicyStartGateStartupTaint", "")
	viper.SetDefault("sandboxPolicyContainerdSocket", "")
	viper.SetDefault("sandboxPolicyEngine", "")
	viper.SetDefault("sandboxPolicySharedProfileFile", "")
	viper.SetDefault("sandboxPolicySharedImageProcRoot", "")
	viper.SetDefault("sandboxPolicySharedImageHostRoot", "")
	// Ignored legacy keys, still parsed so older configurations load.
	viper.SetDefault("sandboxPolicyControlRoot", "")
	viper.SetDefault("sandboxPolicyMaxOwners", SandboxPolicyMaxOwnersDefault)
	viper.SetDefault("sandboxPolicyFileWriteActivity::maxPathsPerContainerHour", 200)
	viper.SetDefault("sandboxPolicyFileWriteActivity::maxFilesPerDirectory", 20)
	viper.SetDefault("sandboxPolicyFileWriteActivity::maxContainersPerHour", 250)
	viper.SetDefault("fullPathTracingEnabled", true)
	// 0 keeps the trace_open gadget default. A registered key also lets the
	// OPENEVENTSBUFFERBYTES environment variable set it without a config.json entry.
	viper.SetDefault("openEventsBufferBytes", 0)
	viper.SetDefault("initialDelay", 2*time.Minute)
	viper.SetDefault("nodeProfileInterval", 10*time.Minute)
	viper.SetDefault("maxDelaySeconds", 30)
	viper.SetDefault("maxJitterPercentage", 5)
	viper.SetDefault("maxImageSize", 5*1024*1024*1024)
	viper.SetDefault("maxSBOMSize", 20*1024*1024)
	viper.SetDefault("maxTsProfileSize", 2*1024*1024)
	viper.SetDefault("maxSniffingTimePerContainer", 24*time.Hour)
	viper.SetDefault("namespaceName", os.Getenv(NamespaceEnvVar))
	viper.SetDefault("nodeName", os.Getenv(NodeNameEnvVar))
	viper.SetDefault("podName", os.Getenv(PodNameEnvVar))
	viper.SetDefault("fimEnabled", false)
	viper.SetDefault("networkStreamingEnabled", false)
	viper.SetDefault("kubernetesMode", true)
	viper.SetDefault("networkStreamingInterval", 2*time.Minute)
	viper.SetDefault("workerPoolSize", 3000)
	viper.SetDefault("eventBatchSize", 15000)
	viper.SetDefault("enableEmbeddedSBOMs", false)
	viper.SetDefault("sbomFailureReportingEnabled", false)
	viper.SetDefault("profilesCacheRefreshRate", 1*time.Minute)
	viper.SetDefault("ruleCooldown::ruleCooldownDisabled", false)
	viper.SetDefault("ruleCooldown::ruleCooldownDuration", 1*time.Hour)
	viper.SetDefault("ruleCooldown::ruleCooldownAfterCount", 1)
	viper.SetDefault("ruleCooldown::ruleCooldownOnProfileFailure", true) // NOTE: this is deprecated.
	viper.SetDefault("ruleCooldown::ruleCooldownMaxSize", 10000)
	viper.SetDefault("partialProfileGenerationEnabled", true)
	viper.SetDefault("procfsScanInterval", 30*time.Second)
	viper.SetDefault("procfsPidScanInterval", 5*time.Second)
	viper.SetDefault("orderedEventQueue::size", 100000)
	viper.SetDefault("orderedEventQueue::collectionDelay", 50*time.Millisecond)
	viper.SetDefault("exitCleanup::maxPendingExits", 1000)
	viper.SetDefault("exitCleanup::cleanupInterval", 30*time.Second)
	viper.SetDefault("exitCleanup::cleanupDelay", 5*time.Minute)
	viper.SetDefault("updateDataPeriod", 10*time.Minute)
	viper.SetDefault("syscallPollInterval", DefaultSyscallPollInterval)
	viper.SetDefault("workerChannelSize", 750000)
	viper.SetDefault("blockEvents", false)
	viper.SetDefault("celConfigCache::maxSize", 100000)
	viper.SetDefault("celConfigCache::ttl", 1*time.Minute)
	viper.SetDefault("ignoreRuleBindings", false)
	viper.SetDefault("namespaceFilterFile", "")

	viper.SetDefault("eventDedup::enabled", true)
	viper.SetDefault("eventDedup::slotsExponent", 18)
	viper.SetDefault("alertDeduplication::bypass", false)
	viper.SetDefault("dnsRuleForwarding::enabled", false)
	viper.SetDefault("dnsCacheSize", 50000)
	viper.SetDefault("seccompProfileBackend", "storage") // "storage" or "crd"
	viper.SetDefault("containerEolNotificationBuffer", 100)
	viper.SetDefault("hostMonitoringEnabled", false)
	viper.SetDefault("nestedContainersEnabled", true)
	// HostSBOMRescanInterval is how often the host's root-filesystem SBOM is
	// regenerated. It is scoped exclusively to the host SBOM lifecycle (see
	// pkg/sbommanager/v1/host_sbom.go): the container SBOM path stays one-shot
	// plus tool-version-bump reprocessing and is never driven by this interval.
	// A value <= 0 leaves the host SBOM one-shot too. 24h matches the cadence at
	// which a node's installed packages realistically change (patching windows),
	// while keeping a full root-filesystem walk off the node's hot path.
	viper.SetDefault("hostSBOMRescanInterval", 24*time.Hour)
	// HostSbomScanParallelism overrides the Syft cataloger parallelism used by
	// host root-filesystem scans inside node-agent only; the sidecar uses its
	// own CPU limit and does not receive this override. The
	// default, 0, means "compute it from the container's own CPU limit"
	// (CPU_LIMIT_MILLIS, supplied by the chart via the Kubernetes downward
	// API), falling back to serial scanning when that is unavailable. A
	// positive value forces that parallelism instead, so a computed value that
	// proves wrong in the field can be corrected without a new image build.
	viper.SetDefault("hostSbomScanParallelism", 0)
	// HostSbomOffloadEnabled routes the host root-filesystem scan through the
	// sbom-scanner sidecar when one is configured and ready, falling back to
	// the in-process scan otherwise. It is a kill switch separate from
	// SBOM_SCANNER_SOCKET deliberately: that socket also gates the container
	// image path, so disabling it to isolate a host-scan problem would take
	// container SBOM offload down with it. Setting this false leaves the host
	// on the in-process path (which carries its own parallelism cap) while
	// container scans keep using the sidecar.
	viper.SetDefault("hostSbomOffloadEnabled", true)
	viper.SetDefault("standaloneMonitoringEnabled", false)
	// Node profiles and network streams read the method from here, not from
	// the copy that the HTTP exporter validates.
	viper.SetDefault("exporters::httpExporterConfig::method", exporterconfig.DefaultMethod)
	// HTTP Exporter Alert Bulking defaults
	viper.SetDefault("exporters::httpExporterConfig::bulkMaxAlerts", 50)
	viper.SetDefault("exporters::httpExporterConfig::bulkTimeoutSeconds", 10)
	viper.SetDefault("exporters::httpExporterConfig::bulkSendQueueSize", 1000)
	viper.SetDefault("exporters::httpExporterConfig::bulkMaxRetries", 3)
	viper.SetDefault("exporters::httpExporterConfig::bulkRetryBaseDelayMs", 1000)
	viper.SetDefault("exporters::httpExporterConfig::bulkRetryMaxDelayMs", 30000)
	// FIM defaults
	viper.SetDefault("fim::backendConfig::backendType", "fanotify") // This will be parsed as a string and converted to FimBackendType
	viper.SetDefault("fim::batchConfig::maxBatchSize", 1000)
	viper.SetDefault("fim::batchConfig::batchTimeout", "1m")
	viper.SetDefault("fim::dedupConfig::dedupEnabled", true)
	viper.SetDefault("fim::dedupConfig::dedupTimeWindow", "5m")
	viper.SetDefault("fim::dedupConfig::maxCacheSize", 1000)
	viper.SetDefault("fim::periodicConfig::scanInterval", 5*time.Minute)
	viper.SetDefault("fim::periodicConfig::maxScanDepth", 10)
	viper.SetDefault("fim::periodicConfig::maxSnapshotNodes", 100000)
	viper.SetDefault("fim::periodicConfig::includeHidden", false)
	viper.SetDefault("fim::periodicConfig::maxFileSize", int64(100*1024*1024))
	viper.SetDefault("fim::periodicConfig::followSymlinks", false)
	viper.SetDefault("fim::exporters::stdoutExporter", false)
	// Host sensor defaults
	viper.SetDefault("hostSensorEnabled", false)
	viper.SetDefault("hostSensorInterval", 5*time.Minute)
	viper.SetDefault("hostSensorExcludedSensors", []string{})

	viper.AutomaticEnv()
	for _, key := range envOnlyKeys {
		if err := viper.BindEnv(key); err != nil {
			return Config{}, fmt.Errorf("binding %s to the environment: %w", key, err)
		}
	}

	// Capture the bytes before Viper lowercases map keys. Reopening the file
	// here could mix revisions if a ConfigMap changed during startup.
	var raw configJSON
	viper.SetOptions(viper.WithDecoderRegistry(&raw))
	err := viper.ReadInConfig()
	viper.SetOptions(viper.WithDecoderRegistry(viper.NewCodecRegistry()))
	if err != nil {
		var notFound viper.ConfigFileNotFoundError
		if !errors.As(err, &notFound) || errNotFound {
			return Config{}, err
		}
	}

	if err := checkOpenEventsBufferBytesInteger(viper.Get("openEventsBufferBytes")); err != nil {
		return Config{}, err
	}

	var config Config
	if err := viper.Unmarshal(&config); err != nil {
		return Config{}, err
	}
	config.normalizeLists()
	if err := config.restoreExcludeLabelKeys(raw); err != nil {
		return Config{}, fmt.Errorf("decoding excludeLabels: %w", err)
	}

	// The default above only applies when the key is absent, not when it is set to "".
	if httpExporter := config.Exporters.HTTPExporterConfig; httpExporter != nil && httpExporter.Method == "" {
		httpExporter.Method = exporterconfig.DefaultMethod
	}

	if config.SandboxPolicyGateway.Enabled && !config.EnableSandboxPolicy {
		return Config{}, fmt.Errorf("sandboxPolicyGatewayEnabled requires sandboxPolicyEnabled")
	}
	if config.SandboxPolicyStartGateEnabled && !config.EnableSandboxPolicy {
		return Config{}, fmt.Errorf("sandboxPolicyStartGateEnabled requires sandboxPolicyEnabled")
	}
	if key := config.SandboxPolicyStartupTaint; key != "" {
		if !config.EnableSandboxPolicy {
			return Config{}, fmt.Errorf("sandboxPolicyStartGateStartupTaint requires sandboxPolicyEnabled")
		}
		if errs := validation.IsQualifiedName(key); len(errs) != 0 {
			return Config{}, fmt.Errorf("sandboxPolicyStartGateStartupTaint %q is not a valid taint key: %s", key, strings.Join(errs, "; "))
		}
	}
	// The deprecated deny key is resolved first, so a list that is ignored is not validated.
	deniedSet := viper.InConfig("sandboxPolicyGatewayProxyDeniedCIDRs")
	if _, ok := os.LookupEnv("SANDBOXPOLICYGATEWAYPROXYDENIEDCIDRS"); ok {
		deniedSet = true
	}
	if note := config.SandboxPolicyGateway.Normalize(deniedSet); note != "" {
		logger.L().Warning(note)
	}
	if err := config.SandboxPolicyGateway.Validate(); err != nil {
		return Config{}, err
	}
	if config.EnableSandboxPolicy {
		if !config.KubernetesMode {
			return Config{}, fmt.Errorf("sandboxPolicyEnabled requires kubernetesMode")
		}
		if value := config.SandboxPolicyContainerdSocket; !filepath.IsAbs(value) || filepath.Clean(value) != value || value == "/" {
			return Config{}, fmt.Errorf("sandboxPolicyEnabled requires an explicit canonical non-root sandboxPolicyContainerdSocket")
		}
	}

	// Validate seccompProfileBackend value
	if config.SeccompProfileBackend != "" &&
		config.SeccompProfileBackend != SeccompBackendStorage &&
		config.SeccompProfileBackend != SeccompBackendCRD {
		return Config{}, fmt.Errorf("invalid seccompProfileBackend value: %q (must be %q or %q)",
			config.SeccompProfileBackend, SeccompBackendStorage, SeccompBackendCRD)
	}

	// High-volume security testing (DAST): a single master switch that bypasses ALL sensor-side suppression.
	// It forces every suppression switch off — eBPF event dedup, rule cooldown, and
	// host-FIM event dedup — so the downstream code paths (container watcher, rule
	// manager, FIM sensor) need no changes.
	if config.AlertDeduplication.Bypass {
		config.EventDedup.Enabled = false
		config.RuleCoolDown.Disabled = true
		config.FIM.DedupConfig.DedupEnabled = false
	}

	// Normalize user-supplied DNS suffix exclusions once, so the tracer can do
	// plain suffix comparisons. Empty entries are dropped.
	if len(config.DNSRuleForwarding.ExcludedSuffixes) > 0 {
		normalized := make([]string, 0, len(config.DNSRuleForwarding.ExcludedSuffixes))
		for _, s := range config.DNSRuleForwarding.ExcludedSuffixes {
			if n := NormalizeDNSSuffix(s); n != "" && !slices.Contains(normalized, n) {
				normalized = append(normalized, n)
			}
		}
		config.DNSRuleForwarding.ExcludedSuffixes = normalized
	}

	if err := validateOpenEventsBufferBytes(config.OpenEventsBufferBytes); err != nil {
		return Config{}, err
	}

	// Validate eventDedup slotsExponent range
	if config.EventDedup.Enabled && (config.EventDedup.SlotsExponent < 10 || config.EventDedup.SlotsExponent > 30) {
		return Config{}, fmt.Errorf("invalid eventDedup.slotsExponent value: %d (must be between 10 and 30)",
			config.EventDedup.SlotsExponent)
	}

	if err := config.InitializeNamespaceFilter(); err != nil {
		return Config{}, err
	}
	return config, nil
}

// normalizeLists removes the spaces that stay around the entries of a comma-separated list.
// The entries are compared exactly, so " monitoring" would match no namespace.
func (c *Config) normalizeLists() {
	blank := func(name string) bool { return strings.TrimSpace(name) == "" }
	for _, list := range [][]string{c.ExcludeJsonPaths, c.ExcludeNamespaces, c.IncludeNamespaces} {
		for i := range list {
			// a blank entry stays as it is: "" would match the objects that have no namespace
			if !blank(list[i]) {
				list[i] = strings.TrimSpace(list[i])
			}
		}
	}
	// An include list without any name still includes no namespace. Without the list, all would be monitored.
	if len(c.IncludeNamespaces) > 0 && !slices.ContainsFunc(c.IncludeNamespaces, func(name string) bool { return !blank(name) }) {
		logger.L().Warning("includeNamespaces has only blank entries, so it matches no named namespace")
	}
	for _, name := range slices.Concat(c.ExcludeNamespaces, c.IncludeNamespaces) {
		if errs := validation.IsDNS1123Label(name); !blank(name) && len(errs) != 0 {
			logger.L().Warning("not a valid namespace name, it matches nothing", helpers.String("namespace", name))
		}
	}
}

// configJSON keeps the original JSON from Viper's file search and filesystem.
type configJSON []byte

func (raw *configJSON) Decoder(format string) (viper.Decoder, error) {
	if format != "json" {
		return viper.NewCodecRegistry().Decoder(format)
	}
	return raw, nil
}

func (raw *configJSON) Decode(data []byte, dst map[string]any) error {
	*raw = data
	return json.Unmarshal(data, &dst)
}

// restoreExcludeLabelKeys preserves the label keys written in the file while
// using Viper's effective values and environment precedence.
func (c *Config) restoreExcludeLabelKeys(data []byte) error {
	if c.ExcludeLabels == nil || len(data) == 0 {
		return nil
	}
	// A replacement list supplies both keys and values. If the effective
	// setting stays a list even with an object in the file, the original
	// unmarshal already decoded the entire override. Never rename its keys.
	if _, object := viper.Get("excludeLabels").(map[string]any); !object {
		v, err := excludeLabelConfig(map[string]any{})
		if err != nil {
			return err
		}
		if _, object := v.Get("excludeLabels").(map[string]any); !object {
			return nil
		}
	}
	var file map[string]any
	if err := json.Unmarshal(data, &file); err != nil {
		return err
	}
	type entry struct {
		value    any
		fromList bool
	}
	type flatEntry struct {
		spelling string
		value    any
	}
	written := map[string]entry{}
	flat := map[string]flatEntry{}
	baseFound := false
	var list []any
	for setting, value := range file {
		prefix, suffix, hasSuffix := strings.Cut(setting, "::")
		if !strings.EqualFold(prefix, "excludeLabels") {
			continue
		}
		if hasSuffix {
			if suffix == "" || strings.Contains(suffix, "::") {
				return nil
			}
			key := strings.ToLower(suffix)
			if _, duplicate := flat[key]; duplicate {
				// Viper has already folded these conflicting settings.
				return nil
			}
			flat[key] = flatEntry{spelling: suffix, value: value}
			continue
		}
		if baseFound {
			return nil
		}
		baseFound = true
		switch values := value.(type) {
		case map[string]any:
			for key, value := range values {
				written[key] = entry{value: value}
			}
		case []any:
			list = values
			for i, element := range values {
				object, ok := element.(map[string]any)
				if !ok {
					return fmt.Errorf("list element %d must be an object", i)
				}
				for key, value := range object {
					written[key] = entry{value: value, fromList: true}
				}
			}
		default:
			return nil
		}
	}
	// A flattened setting shadows the same folded object key. In a list,
	// Kubernetes keys that differ only in case are separate exclusions.
	if list == nil {
		for key := range written {
			if _, shadowed := flat[strings.ToLower(key)]; shadowed {
				delete(written, key)
			}
		}
	}
	for _, item := range flat {
		written[item.spelling] = entry{value: item.value}
	}

	mixed := list != nil && len(flat) > 0
	spellings := map[string]int{}
	labels := maps.Clone(c.ExcludeLabels)
	for key := range written {
		folded := strings.ToLower(key)
		spellings[folded]++
		delete(labels, folded)
	}
	// Viper may decode either the list or the flattened keys last. For a
	// list entry with an unsupported environment override, use the folded
	// result of decoding the list alone, independent of that order.
	var foldedList map[string][]string
	for key, e := range written {
		folded := strings.ToLower(key)
		if e.fromList && hasExcludeLabelEnv(key) {
			if foldedList == nil {
				v, err := excludeLabelConfig(list)
				if err != nil {
					return err
				}
				if err := v.UnmarshalKey("excludeLabels", &foldedList); err != nil {
					return err
				}
			}
			// A flattened setting with that exact lowercase spelling wins.
			if values, ok := foldedList[folded]; ok && flat[folded].spelling != folded {
				labels[folded] = values
			}
			continue
		}

		values, ok := c.ExcludeLabels[folded]
		if !ok && !mixed {
			continue
		}
		if mixed || spellings[folded] > 1 {
			v, err := excludeLabelConfig(map[string]any{key: e.value})
			if err != nil {
				return err
			}
			values = nil
			if err := v.UnmarshalKey("excludeLabels::"+key, &values); err != nil {
				return fmt.Errorf("label %q: %w", key, err)
			}
		}
		labels[key] = values
	}
	c.ExcludeLabels = labels
	return nil
}

func hasExcludeLabelEnv(key string) bool {
	path := "excludeLabels::" + key
	value, present := os.LookupEnv(strings.ToUpper(path))
	// Only treat an empty value as an override when Viper accepts it.
	return present && (value != "" || viper.Get(path) == "")
}

// ReadConfig replaces the receiver's file map. Use a local copy so the
// original parsed settings stay intact for subsequent presence checks while
// keeping Viper's flags, environment, overrides and defaults.
func excludeLabelConfig(value any) (*viper.Viper, error) {
	data, err := json.Marshal(map[string]any{"excludeLabels": value})
	if err != nil {
		return nil, err
	}
	v := *viper.GetViper()
	if err := v.ReadConfig(bytes.NewReader(data)); err != nil {
		return nil, err
	}
	return &v, nil
}

func (c *Config) IgnoreContainer(ns, podName string, labels map[string]string) bool {
	// E1: never trace the node-agent's OWN DaemonSet pods — a tracer processing
	// its own syscalls is a feedback loop. Narrowed from "the whole agent
	// namespace" to node-agent pods only, so stack peers (storage, operator)
	// and honey workloads co-located in the agent namespace ARE traced: the
	// stack is governed by its self-SBOB, and honey must learn + be detected.
	// Matches the local pod (exact PodName) and — for the cluster-wide
	// untraced sweep, which sees every node's node-agent pod — siblings
	// sharing this agent's DaemonSet name prefix.
	if c.IsOwnAgentPod(ns, podName) {
		return true
	}
	// E2: MULTIPLY test mode ignores node-agent pods in ANY namespace.
	if m := os.Getenv("MULTIPLY"); m == "true" {
		if strings.HasPrefix(podName, "node-agent") {
			return true
		}
	}
	// check if config excludes the namespace
	if c.SkipNamespace(ns) {
		return true
	}
	// check if config excludes the pod labels
	for k, values := range c.ExcludeLabels {
		if labelValue, ok := labels[k]; ok {
			for _, v := range values {
				if strings.EqualFold(labelValue, v) {
					return true
				}
			}
		}
	}
	return false
}

// IsOwnAgentPod reports whether podName is one of the node-agent DaemonSet's
// own pods, which must never be traced (E1). It matches the local agent exactly
// by PodName (any namespace, so a mis-set namespace cannot expose the agent to
// self-tracing) and, within the agent namespace, any pod sharing the
// DaemonSet's name prefix (the sibling node-agent pods the cluster-wide untraced
// sweep surfaces). A pod deliberately named with the node-agent prefix inside
// the agent namespace is a documented spoof residual — evading it requires
// pod-create rights in the agent namespace, which is already privileged.
func (c *Config) IsOwnAgentPod(ns, podName string) bool {
	if podName == "" {
		return false
	}
	if c.PodName != "" && podName == c.PodName {
		return true
	}
	return ns == c.NamespaceName && workloadNamePrefix(podName) == c.agentWorkloadPrefix()
}

// agentWorkloadPrefix is the node-agent DaemonSet name derived from this pod's
// own name; when PodName is unset it falls back to the conventional
// "node-agent" so the self-guard still holds.
func (c *Config) agentWorkloadPrefix() string {
	if c.PodName == "" {
		return "node-agent"
	}
	return workloadNamePrefix(c.PodName)
}

// workloadNamePrefix strips the trailing "-<hash>" instance suffix a controller
// appends to a pod name (DaemonSet: one segment), yielding the workload name.
func workloadNamePrefix(podName string) string {
	if i := strings.LastIndex(podName, "-"); i > 0 {
		return podName[:i]
	}
	return podName
}

func (c *Config) SkipNamespace(ns string) bool {
	if c.namespaceFilter != nil {
		return c.namespaceFilter.Load().SkipNamespace(ns)
	}
	if includeNamespaces := c.IncludeNamespaces; len(includeNamespaces) > 0 {
		if !slices.Contains(includeNamespaces, ns) {
			// skip ns not in IncludeNamespaces
			return true
		}
	} else if excludeNamespaces := c.ExcludeNamespaces; len(excludeNamespaces) > 0 {
		if slices.Contains(excludeNamespaces, ns) {
			// skip ns in ExcludeNamespaces
			return true
		}
	}
	return false
}

const serviceDiscoveryTimeout = 10 * time.Second

func LoadServiceURLs(apiURL string) (schema.IBackendServices, error) {
	// Preserve backward compatibility with sidecar/file-based deployments.
	// SERVICES env var or the default mount path takes priority over API discovery.
	filePath := "/etc/config/services.json"
	if pathFromEnv, present := os.LookupEnv("SERVICES"); present {
		filePath = pathFromEnv
	}
	if _, statErr := os.Stat(filePath); statErr == nil {
		return servicediscovery.GetServices(servicediscoveryv3.NewServiceDiscoveryFileV3(filePath))
	}

	client, err := servicediscoveryv3.NewServiceDiscoveryClientV3(apiURL)
	if err != nil {
		return nil, err
	}

	type result struct {
		svc schema.IBackendServices
		err error
	}
	ch := make(chan result, 1)
	go func() {
		svc, svcErr := servicediscovery.GetServices(client)
		ch <- result{svc, svcErr}
	}()
	select {
	case r := <-ch:
		return r.svc, r.err
	case <-time.After(serviceDiscoveryTimeout):
		return nil, fmt.Errorf("service discovery timed out after %s", serviceDiscoveryTimeout)
	}
}

type OrderedEventQueueConfig struct {
	Size            int           `mapstructure:"size"`
	CollectionDelay time.Duration `mapstructure:"collectionDelay"`
}

// GetFIMPathConfigs converts FIMDirectoryConfig to HostFimPathConfig
func (c *FIMConfig) GetFIMPathConfigs() []hostfimsensor.HostFimPathConfig {
	var pathConfigs []hostfimsensor.HostFimPathConfig

	for _, dirConfig := range c.Directories {
		pathConfig := hostfimsensor.HostFimPathConfig{
			Path:     dirConfig.Path,
			OnCreate: dirConfig.OnCreate,
			OnChange: dirConfig.OnChange,
			OnRemove: dirConfig.OnRemove,
			OnRename: dirConfig.OnRename,
			OnChmod:  dirConfig.OnChmod,
			OnMove:   dirConfig.OnMove,
		}
		pathConfigs = append(pathConfigs, pathConfig)
	}

	return pathConfigs
}

// GetFIMExportersConfig returns the exporters configuration for FIM
func (c *FIMConfig) GetFIMExportersConfig() exporterconfig.ExportersConfig {
	return exporterconfig.ExportersConfig{
		StdoutExporter:           c.Exporters.StdoutExporter,
		HTTPExporterConfig:       c.Exporters.HTTPExporterConfig,
		SyslogExporter:           c.Exporters.SyslogExporter,
		CsvFimExporterPath:       c.Exporters.CsvFimExporterPath,
		AlertManagerExporterUrls: c.Exporters.AlertManagerExporterUrls,
	}
}

// IsMetricsEnabled returns true if metrics export is enabled via config or OTEL env vars.
func (c *Config) IsMetricsEnabled() bool {
	return c.EnableMetricsExporter ||
		os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") != "" ||
		os.Getenv("OTEL_METRICS_EXPORTER") != "" ||
		os.Getenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT") != ""
}

// checkOpenEventsBufferBytesInteger refuses a number with a fraction for
// openEventsBufferBytes. The decoder truncates it to an integer without an
// error (-0.5 becomes 0, the gadget default), so it is checked on the raw
// value, before decoding. A string from the environment that is not an
// integer already fails in the decoder.
func checkOpenEventsBufferBytesInteger(raw any) error {
	var f float64
	switch v := raw.(type) {
	case float64:
		f = v
	case float32:
		f = float64(v)
	default:
		return nil
	}
	if f != math.Trunc(f) {
		return fmt.Errorf("openEventsBufferBytes must be an integer, got %v", raw)
	}
	return nil
}

// validateOpenEventsBufferBytes accepts 0 (the gadget default) or a BPF ring
// buffer size: a power of two of at least one page. The kernel rejects other
// sizes when the open gadget loads, which would stop open events.
func validateOpenEventsBufferBytes(n int64) error {
	if n == 0 {
		return nil
	}
	// The gadget parameter is a __u32, so a bigger value must fail here
	// instead of wrapping around.
	if n < int64(os.Getpagesize()) || n > math.MaxUint32 || n&(n-1) != 0 {
		return fmt.Errorf("openEventsBufferBytes must be 0 or a power of two from %d to 2147483648 bytes, got %d", os.Getpagesize(), n)
	}
	return nil
}
