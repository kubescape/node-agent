package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/pprof"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	utilsmetadata "github.com/armosec/utils-k8s-go/armometadata"
	"github.com/cilium/ebpf/rlimit"
	mapset "github.com/deckarep/golang-set/v2"
	"github.com/goradd/maps"
	"github.com/grafana/pyroscope-go"

	igconfig "github.com/inspektor-gadget/inspektor-gadget/pkg/config"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	containerhook "github.com/inspektor-gadget/inspektor-gadget/pkg/container-hook"
	"github.com/kubescape/backend/pkg/servicediscovery/schema"
	beUtils "github.com/kubescape/backend/pkg/utils"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/node-agent/pkg/cloudmetadata"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/containerprofilemanager"
	"github.com/kubescape/node-agent/pkg/containerprofilemanager/iginventory"
	containerprofilemanagerv1 "github.com/kubescape/node-agent/pkg/containerprofilemanager/v1"
	"github.com/kubescape/node-agent/pkg/containerwatcher"
	containerwatcherv2 "github.com/kubescape/node-agent/pkg/containerwatcher/v2"
	"github.com/kubescape/node-agent/pkg/contextdetection"
	"github.com/kubescape/node-agent/pkg/dnsmanager"
	"github.com/kubescape/node-agent/pkg/exporters"
	"github.com/kubescape/node-agent/pkg/fimmanager"
	"github.com/kubescape/node-agent/pkg/healthmanager"
	"github.com/kubescape/node-agent/pkg/hostsensormanager"
	"github.com/kubescape/node-agent/pkg/iglogbridge"
	"github.com/kubescape/node-agent/pkg/igmetricsbridge"
	"github.com/kubescape/node-agent/pkg/k8sclient"
	"github.com/kubescape/node-agent/pkg/malwaremanager"
	malwaremanagerv1 "github.com/kubescape/node-agent/pkg/malwaremanager/v1"
	"github.com/kubescape/node-agent/pkg/metricsmanager"
	otelmetrics "github.com/kubescape/node-agent/pkg/metricsmanager/otel"
	"github.com/kubescape/node-agent/pkg/networkstream"
	networkstreamv1 "github.com/kubescape/node-agent/pkg/networkstream/v1"
	"github.com/kubescape/node-agent/pkg/nodeprofilemanager"
	nodeprofilemanagerv1 "github.com/kubescape/node-agent/pkg/nodeprofilemanager/v1"
	"github.com/kubescape/node-agent/pkg/objectcache"
	"github.com/kubescape/node-agent/pkg/objectcache/containerprofilecache"
	"github.com/kubescape/node-agent/pkg/objectcache/dnscache"
	"github.com/kubescape/node-agent/pkg/objectcache/k8scache"
	objectcachev1 "github.com/kubescape/node-agent/pkg/objectcache/v1"
	"github.com/kubescape/node-agent/pkg/otelsetup"
	"github.com/kubescape/node-agent/pkg/processtree"
	containerprocesstree "github.com/kubescape/node-agent/pkg/processtree/container"
	processtreecreator "github.com/kubescape/node-agent/pkg/processtree/creator"
	rulebinding "github.com/kubescape/node-agent/pkg/rulebindingmanager"
	rulebindingcachev1 "github.com/kubescape/node-agent/pkg/rulebindingmanager/cache"
	"github.com/kubescape/node-agent/pkg/rulemanager"
	"github.com/kubescape/node-agent/pkg/rulemanager/cel"
	"github.com/kubescape/node-agent/pkg/rulemanager/ruleadapters"
	"github.com/kubescape/node-agent/pkg/rulemanager/rulecooldown"
	"github.com/kubescape/node-agent/pkg/rulemanager/rulecreator"
	"github.com/kubescape/node-agent/pkg/rulemanager/ruleswatcher"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	sandboxdns "github.com/kubescape/node-agent/pkg/sandboxpolicy/dnscache"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
	sandboxintegration "github.com/kubescape/node-agent/pkg/sandboxpolicy/integration"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/retirement"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	"github.com/kubescape/node-agent/pkg/sbommanager"
	sbommanagerv1 "github.com/kubescape/node-agent/pkg/sbommanager/v1"
	sbomscanner "github.com/kubescape/node-agent/pkg/sbomscanner/v1"
	"github.com/kubescape/node-agent/pkg/seccompmanager"
	seccompmanagerv1 "github.com/kubescape/node-agent/pkg/seccompmanager/v1"
	"github.com/kubescape/node-agent/pkg/storage/v1"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/kubescape/node-agent/pkg/validator"
	"github.com/kubescape/node-agent/pkg/watcher/dynamicwatcher"
	"github.com/kubescape/node-agent/pkg/watcher/seccompprofilewatcher"
	goruntime "go.opentelemetry.io/contrib/instrumentation/runtime"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
)

const defaultAPIURL = "api.armosec.io"

func resolveSbomFailureReportReceiverURL(
	cfg config.Config,
	apiURL string,
	loadServices func(string) (schema.IBackendServices, error),
) string {
	if !cfg.EnableSbomGeneration || !cfg.EnableSbomFailureReporting {
		return ""
	}
	if apiURL == "" {
		apiURL = defaultAPIURL
	}
	services, err := loadServices(apiURL)
	if err != nil || services == nil {
		return ""
	}
	return services.GetReportReceiverHttpUrl()
}

func main() {
	ctx := context.Background()

	// The FenceRetirement pre-delete hook runs from the same binary and
	// image: it needs no node-agent configuration.
	if len(os.Args) == 2 && os.Args[1] == retirement.HookSubcommand {
		os.Exit(retirement.HookMain(ctx, os.Getenv, os.Stdout, rest.InClusterConfig))
	}

	configDir := "/etc/config"
	if envPath := os.Getenv("CONFIG_DIR"); envPath != "" {
		configDir = envPath
	}

	cfg, err := config.LoadConfig(configDir)
	if err != nil {
		logger.L().Ctx(ctx).Fatal("load config error", helpers.Error(err))
	}

	if cfg.EnableHostSensor {
		if err := hostsensormanager.ValidateExcludedSensors(cfg.HostSensorExcludedSensors); err != nil {
			logger.L().Ctx(ctx).Fatal("invalid host sensor configuration", helpers.Error(err))
		}
	}

	clusterData, err := utilsmetadata.LoadConfig("/etc/config/clusterData.json")
	if err != nil {
		logger.L().Ctx(ctx).Fatal("load clusterData error", helpers.Error(err))
	}

	var accessKey string
	if credentials, err := beUtils.LoadCredentialsFromFile("/etc/credentials"); err != nil {
		logger.L().Warning("failed to load credentials", helpers.Error(err))
	} else {
		clusterData.AccountID = credentials.Account
		accessKey = credentials.AccessKey
		logger.L().Info("credentials loaded", helpers.Int("accountLength", len(credentials.Account)))
	}

	otelShutdown, err := otelsetup.InitProviders(ctx, otelsetup.ProviderConfig{
		ServiceName:    "node-agent",
		ServiceVersion: os.Getenv("RELEASE"),
		NodeName:       cfg.NodeName,
		PodName:        cfg.PodName,
		Namespace:      cfg.NamespaceName,
		ClusterName:    clusterData.ClusterName,
		AccountID:      clusterData.AccountID,
		AccessKey:      accessKey,
	})
	if err != nil {
		logger.L().Warning("OTEL init failed, running without telemetry", helpers.Error(err))
	} else if berr := igmetricsbridge.Install(); berr != nil {
		logger.L().Warning("igmetricsbridge: failed to register OTEL meter provider", helpers.Error(berr))
	}
	iglogbridge.Install(logger.L())
	otelLogsReady := err == nil && (os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") != "" || os.Getenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT") != "")
	flushOTEL := func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if otelShutdown != nil {
			_ = otelShutdown(shutdownCtx)
		}
	}
	// Resolve the callback at exit. A panic before health startup still
	// flushes telemetry. Once health starts, the callback also joins it.
	finishShutdown := flushOTEL
	defer func() { finishShutdown() }()

	var fimManager *fimmanager.FIMManager
	var fimStopOnce sync.Once
	var fimStopDone chan struct{}
	stopFIM := func() {
		if fimManager == nil {
			return
		}
		fimStopOnce.Do(func() {
			fimStopDone = make(chan struct{})
			go func() {
				defer close(fimStopDone)
				fimManager.Stop()
			}()
		})
	}
	// Drain FIM before the final telemetry flush so exporter diagnostics are
	// included. The drain starts at the shutdown signal and overlaps cleanup.
	defer func() {
		stopFIM()
		if fimStopDone != nil {
			<-fimStopDone
		}
	}()

	// Emit Go runtime metrics only when metrics collection is configured;
	// avoids ~2–3 KB/hr of metric volume for deployments without telemetry.
	if cfg.IsMetricsEnabled() {
		if err := goruntime.Start(goruntime.WithMinimumReadMemStatsInterval(30 * time.Second)); err != nil {
			logger.L().Warning("node-agent: Go runtime metrics unavailable", helpers.Error(err))
		}
	}

	// Check if we need to validate the kernel version.
	if os.Getenv("SKIP_KERNEL_VERSION_CHECK") == "" {
		err = validator.CheckPrerequisites(cfg)
		if err != nil {
			logger.L().Ctx(ctx).Error("error during kernel validation", helpers.Error(err))

			if strings.Contains(err.Error(), utils.ErrKernelVersion) {
				os.Exit(utils.ExitCodeIncompatibleKernel)
			} else {
				os.Exit(utils.ExitCodeError)
			}
		}
	} else {
		if err := rlimit.RemoveMemlock(); err != nil {
			logger.L().Ctx(ctx).Error("error removing memlock limit", helpers.Error(err))
			os.Exit(utils.ExitCodeError)
		}
	}

	if _, present := os.LookupEnv("ENABLE_PROFILER"); present {
		logger.L().Info("starting profiler on port 6060")
		go func() {
			_ = newPprofServer("localhost:6060").ListenAndServe()
		}()
	}

	if pyroscopeServerSvc, present := os.LookupEnv("PYROSCOPE_SERVER_SVC"); present {
		logger.L().Info("starting pyroscope profiler")

		if os.Getenv("APPLICATION_NAME") == "" {
			os.Setenv("APPLICATION_NAME", "node-agent")
		}

		_, err := pyroscope.Start(pyroscope.Config{
			ApplicationName: os.Getenv("APPLICATION_NAME"),
			ServerAddress:   pyroscopeServerSvc,
			Logger:          pyroscope.StandardLogger,
			Tags:            map[string]string{"node": cfg.NodeName, "app": "node-agent", "pod": os.Getenv("POD_NAME")},
		})

		if err != nil {
			logger.L().Ctx(ctx).Error("error starting pyroscope", helpers.Error(err))
		}
	}

	if m := os.Getenv("MULTIPLY"); m == "true" {
		logger.L().Info("MULTIPLY environment variable is true. Multiplying feature enabled - this is a feature for testing purposes only")
	}

	// Start the health manager
	healthManager := healthmanager.NewHealthManager()
	// Restart when the container hook's fanotify gatekeeper was lost or a
	// watcher is stuck: the node keeps working, but containers are no longer
	// detected until node-agent restarts.
	healthManager.AddLivenessCheck("container-hook", containerhook.Health)
	stopHealth, finishShutdown := startHealthShutdown(ctx, healthManager.Start, flushOTEL)

	// Create clients
	logger.L().Info("Kubernetes mode is true")
	k8sClient := k8sinterface.NewKubernetesApi()
	rulemanager.InitServicePeerLabelResolver(k8sClient)

	// Fetch cluster UID from kube-system namespace
	clusterUID := k8sclient.GetClusterUID(k8sClient.GetKubernetesClient())

	storageClient, err := storage.NewStorage(clusterData.Namespace)
	if err != nil {
		logger.L().Ctx(ctx).Fatal("error creating the storage client", helpers.Error(err))
	}
	// With sandbox policy on, the start gate and the startup taint removal
	// must not wait for storage: storage may itself wait on them (Pending on
	// the startup taint, or refused by a runtime that requires the gate).
	// Their decisions read no storage (a ContainerProfile source resolves at
	// the container's binding, which fails while storage is unavailable).
	// The wait then runs alongside, and main waits for it before the dynamic
	// watcher starts. Otherwise storage is ready before anything starts.
	// Until storage is first ready (storageClient.Ready), the sandbox policy
	// service's ContainerProfile resolver refuses with ErrSourcesNotReady and
	// the container profile queue holds its items.
	var storageReady <-chan error
	if cfg.EnableSandboxPolicy {
		storageReady = waitInBackground(storageClient.WaitReady)
	} else if err := storageClient.WaitReady(); err != nil {
		logger.L().Ctx(ctx).Fatal("error creating the storage client", helpers.Error(err))
	}

	// Create metrics provider (OTEL SDK; Prometheus scrape endpoint started by otelsetup
	// when OTEL_METRICS_EXPORTER=prometheus; OTLP push when OTEL_EXPORTER_OTLP_ENDPOINT set).
	// MUST be constructed after otelsetup.InitProviders() so the global MeterProvider is set.
	var metricsProvider metricsmanager.MetricsManager = metricsmanager.NewMetricsNoop()
	if cfg.IsMetricsEnabled() {
		ownContainerID, ownPodUID := resolveOwnContainerID(ctx, k8sClient)
		// true: this entrypoint (the Kubernetes DaemonSet) bind-mounts the HOST's
		// /sys/fs/cgroup over its own — see NewOTELMetricsManager's doc comment.
		metricsProvider = otelmetrics.NewOTELMetricsManager(
			ownContainerID,
			ownPodUID,
			true,
			otelmetrics.WithAlertMetricLabels(cfg.AlertMetricLabels),
		)
	} else {
		logger.L().Info("metrics disabled (prometheusExporterEnabled=false and no OTEL endpoint), using no-op metrics")
	}

	// Create watchers
	dWatcher := dynamicwatcher.NewWatchHandler(k8sClient, storageClient.GetStorageClient(), cfg.SkipNamespace)
	if cfg.NamespaceFilterFile != "" {
		dWatcher.EnableDynamicNamespaceFiltering()
	}
	k8sObjectCache, err := k8scache.NewK8sObjectCache(cfg.NodeName, k8sClient)
	if err != nil {
		logger.L().Ctx(ctx).Fatal("error creating K8sObjectCache", helpers.Error(err))
	}
	dWatcher.AddAdaptor(k8sObjectCache)

	// Create the host sensor manager
	var hostSensorManager hostsensormanager.HostSensorManager
	if cfg.EnableHostSensor {
		hostSensorConfig := hostsensormanager.Config{
			Namespace:       cfg.NamespaceName,
			Enabled:         cfg.EnableHostSensor,
			Interval:        cfg.HostSensorInterval,
			ExcludedSensors: cfg.HostSensorExcludedSensors,
			NodeName:        cfg.NodeName,
		}
		hostSensorManager, err = hostsensormanager.NewHostSensorManager(hostSensorConfig)
		if err != nil {
			logger.L().Ctx(ctx).Fatal("error creating HostSensorManager", helpers.Error(err))
		}
	} else {
		hostSensorManager = hostsensormanager.NewNoopHostSensorManager()
	}

	// Create the seccomp manager
	var seccompManager seccompmanager.SeccompManagerClient
	var seccompWatcher seccompprofilewatcher.SeccompProfileWatcher
	if cfg.EnableSeccomp {
		seccompManager, err = seccompmanagerv1.NewSeccompManager()
		if err != nil {
			logger.L().Ctx(ctx).Fatal("error creating SeccompManager", helpers.Error(err))
		}
		// Create SeccompProfile client based on configured backend
		seccompClient := storage.CreateSeccompProfileClient(cfg.SeccompProfileBackend, storageClient.GetStorageClient(), k8sClient.GetDynamicClient())
		seccompWatcher = seccompprofilewatcher.NewSeccompProfileWatcher(seccompClient, seccompManager)
		// Its first list of the existing profiles is not retried: with the
		// storage wait in the background it starts once storage is ready.
		if storageReady == nil {
			seccompWatcher.Start(ctx)
		}
	} else {
		seccompManager = seccompmanager.NewSeccompManagerMock()
	}

	var ruleBindingCache *rulebindingcachev1.RBCache
	if cfg.EnableRuntimeDetection {
		ruleCreator := rulecreator.NewRuleCreator()
		ruleBindingCache = rulebindingcachev1.NewCache(cfg, k8sClient, ruleCreator)
		rulesWatcher := ruleswatcher.NewRulesWatcher(k8sClient, ruleCreator, func() {
			ruleBindingCache.RefreshRuleBindingsRules()
		})
		dWatcher.AddAdaptor(rulesWatcher)
	}

	// Create and DNS managers
	var dnsManagerClient dnsmanager.DNSManagerClient
	var dnsResolver dnsmanager.DNSResolver
	if cfg.EnableNetworkTracing || cfg.EnableRuntimeDetection {
		dnsManager := dnsmanager.CreateDNSManager(cfg.DNSCacheSize)
		dnsManagerClient = dnsManager
		// NOTE: dnsResolver is set for threat detection.
		dnsResolver = dnsManager
	} else {
		if cfg.EnableRuntimeDetection {
			logger.L().Ctx(ctx).Fatal("Network tracing is disabled, but runtime detection is enabled. Network tracing is required for runtime detection.")
		}
		dnsManagerClient = dnsmanager.CreateDNSManagerMock()
		dnsResolver = dnsmanager.CreateDNSManagerMock()
	}

	var containerProfileManager containerprofilemanager.ContainerProfileManagerClient
	var cloudMetadata *armotypes.CloudMetadata

	if cfg.EnableApplicationProfile || cfg.EnableRuntimeDetection || cfg.EnableMalwareDetection {
		cloudMetadata, err = cloudmetadata.GetCloudMetadata(ctx, k8sClient, cfg.NodeName)
		if err != nil {
			logger.L().Ctx(ctx).Error("error getting cloud metadata", helpers.Error(err))
		}
	}

	if cfg.EnableApplicationProfile {
		var k8sInventory containerprofilemanager.K8sInventory
		if cfg.KubernetesMode {
			k8sInventory = iginventory.Default()
		}
		containerProfileManager, err = containerprofilemanagerv1.NewContainerProfileManager(ctx, cfg, k8sClient, k8sclient.NewEndpointSliceLister(k8sClient), k8sInventory, k8sObjectCache, storageClient, dnsResolver, seccompManager, nil, ruleBindingCache, cloudMetadata)
		if err != nil {
			logger.L().Ctx(ctx).Fatal("error creating the container profile manager", helpers.Error(err))
		}
	} else {
		containerProfileManager = containerprofilemanager.CreateContainerProfileManagerMock()
	}

	var ruleManager rulemanager.RuleManagerClient
	var processTreeManager processtree.ProcessTreeManager
	var objCache objectcache.ObjectCache
	var ruleBindingNotify chan rulebinding.RuleBindingNotify

	// Create the container process tree
	containerProcessTree := containerprocesstree.NewContainerProcessTree()

	// Create the process tree creator
	processTreeCreator := processtreecreator.NewProcessTreeCreator(containerProcessTree, cfg)

	// Create the process tree manager
	processTreeManager = processtree.NewProcessTreeManager(
		processTreeCreator,
		containerProcessTree,
		cfg,
	)

	// Start the process tree manager to activate the exit cleanup manager
	processTreeManager.Start()

	if cfg.EnableRuntimeDetection {
		// create exporter
		exporter := exporters.InitExporters(cfg.Exporters, clusterData.ClusterName, cfg.NodeName, cloudMetadata, clusterUID, armotypes.AlertSourcePlatformK8sAgent, metricsProvider)
		dWatcher.AddAdaptor(ruleBindingCache)

		ruleBindingNotify = make(chan rulebinding.RuleBindingNotify, 100)
		ruleBindingCache.AddNotifier(&ruleBindingNotify)

		cpc := containerprofilecache.NewContainerProfileCache(cfg, storageClient, k8sObjectCache, metricsProvider)
		if cfg.HostMonitoringEnabled {
			cpc.SetHostLabelSource(func(ctx context.Context) (map[string]string, error) {
				node, err := k8sClient.GetKubernetesClient().CoreV1().Nodes().Get(ctx, cfg.NodeName, metav1.GetOptions{})
				if err != nil {
					return nil, err
				}
				return node.Labels, nil
			})
		}
		cpc.Start(ctx)
		if cpm, ok := containerProfileManager.(*containerprofilemanagerv1.ContainerProfileManager); ok {
			cpm.SetCompletionNotifier(cpc)
		}
		logger.L().Info("ContainerProfileCache active; legacy AP/NN caches removed")

		dc := dnscache.NewDnsCache(dnsResolver)

		// create object cache
		objCache = objectcachev1.NewObjectCache(k8sObjectCache, cpc, dc)

		ruleCooldown := rulecooldown.NewRuleCooldown(cfg.RuleCoolDown)

		adapterFactory := ruleadapters.NewEventRuleAdapterFactory()

		celEvaluator, err := cel.NewCEL(objCache, cfg, metricsProvider)
		if err != nil {
			logger.L().Ctx(ctx).Fatal("error creating CEL evaluator", helpers.Error(err))
		}

		mntnsRegistry := contextdetection.NewMntnsRegistry()

		// create runtimeDetection managers
		agentVersion := os.Getenv("AGENT_VERSION")
		ruleManager, err = rulemanager.CreateRuleManager(ctx, cfg, k8sClient, ruleBindingCache, objCache, exporter, metricsProvider, processTreeManager, dnsResolver, nil, ruleCooldown, adapterFactory, celEvaluator, mntnsRegistry, agentVersion)
		if err != nil {
			logger.L().Ctx(ctx).Fatal("error creating RuleManager", helpers.Error(err))
		}

	} else {
		ruleManager = rulemanager.CreateRuleManagerMock()
		cpc := &objectcache.ContainerProfileCacheMock{}
		dc := &objectcache.DnsCacheMock{}
		objCache = objectcachev1.NewObjectCache(k8sObjectCache, cpc, dc)
		ruleBindingNotify = make(chan rulebinding.RuleBindingNotify, 1)
	}

	// Create the node profile manager
	var profileManager nodeprofilemanager.NodeProfileManagerClient
	if cfg.EnableNodeProfile && cfg.Exporters.HTTPExporterConfig != nil {
		profileManager = nodeprofilemanagerv1.NewNodeProfileManager(cfg, *clusterData, cfg.NodeName, k8sObjectCache, ruleManager, cloudMetadata)
	} else {
		profileManager = nodeprofilemanager.NewNodeProfileManagerMock()
	}

	// Create the network streaming manager
	var networkStreamClient networkstream.NetworkStreamClient
	if cfg.EnableNetworkStreaming {
		networkStreamClient, err = networkstreamv1.NewNetworkStream(ctx, cfg, k8sObjectCache, dnsResolver, cfg.NodeName, nil, false, processTreeManager)
		if err != nil {
			logger.L().Ctx(ctx).Fatal("error creating NetworkManager", helpers.Error(err))
		}
	} else {
		networkStreamClient = networkstream.CreateNetworkStreamMock()
	}

	// Create the malware manager
	var malwareManager malwaremanager.MalwareManagerClient
	if cfg.EnableMalwareDetection && malwaremanagerv1.HasScanners() {
		// create exporter
		exporter := exporters.InitExporters(cfg.Exporters, clusterData.ClusterName, cfg.NodeName, cloudMetadata, clusterUID, armotypes.AlertSourcePlatformK8sAgent, metricsProvider)
		malwareManager, err = malwaremanagerv1.CreateMalwareManager(cfg, k8sClient, cfg.NodeName, clusterData.ClusterName, exporter, metricsProvider, k8sObjectCache)
		if err != nil {
			logger.L().Ctx(ctx).Fatal("error creating MalwareManager", helpers.Error(err))
		}
	} else {
		if _, present := os.LookupEnv("CLAMAV_SOCKET"); present {
			logger.L().Warning("CLAMAV_SOCKET is set but the ClamAV scanner was removed from this agent. " +
				"The sidecar is still running and consuming node resources; update the chart to stop deploying it.")
		}
		if cfg.EnableMalwareDetection {
			// The capability is on but no scanner is compiled in, so the manager could
			// only do bookkeeping on every exec and every open event and never alert.
			// Use the mock and say why, rather than pay that cost in silence.
			logger.L().Warning("malware detection is enabled but no malware scanner is registered, so no malware alert can be produced")
		}
		malwareManager = malwaremanager.CreateMalwareManagerMock()
	}

	// Create the IG k8sClient
	if err := igconfig.Config.ReadInConfig(); err != nil {
		logger.L().Warning("reading IG config", helpers.Error(err))
	}
	igK8sClient, err := containercollection.NewK8sClient(cfg.NodeName, "", "")
	if err != nil {
		logger.L().Fatal("error creating IG Kubernetes client", helpers.Error(err))
	}
	defer igK8sClient.Close()
	logger.L().Info("IG Kubernetes client created", helpers.Interface("client", igK8sClient))
	logger.L().Info("detected container runtime", helpers.String("containerRuntime", igK8sClient.RuntimeConfig.Name.String()))

	// Create the SBOM scanner sidecar client (if configured)
	var scannerClient sbomscanner.SBOMScannerClient
	if socket, ok := os.LookupEnv("SBOM_SCANNER_SOCKET"); ok {
		scannerClient, err = sbomscanner.NewSBOMScannerClient(ctx, socket, sbomscanner.DefaultReadinessTimeout)
		if err != nil {
			logger.L().Ctx(ctx).Warning("SBOM scanner sidecar not available, falling back to in-process scanning", helpers.Error(err))
		}
	}

	// Create scan failure reporter (sends SBOM failures to careportreceiver for user notifications)
	var failureReporter sbommanager.SbomFailureReporter
	if eventReceiverURL := resolveSbomFailureReportReceiverURL(cfg, os.Getenv("API_URL"), config.LoadServiceURLs); eventReceiverURL != "" {
		failureReporter = sbommanagerv1.NewHTTPSbomFailureReporter(eventReceiverURL, accessKey, clusterData.AccountID, clusterData.ClusterName)
		logger.L().Info("scan failure reporting enabled", helpers.String("eventReceiverURL", eventReceiverURL))
	}

	// Create the SBOM manager
	var sbomManager sbommanager.SbomManagerClient
	if cfg.EnableSbomGeneration {
		sbomManager, err = sbommanagerv1.CreateSbomManager(ctx, cfg, igK8sClient.RuntimeConfig.SocketPath, storageClient, k8sObjectCache, scannerClient, failureReporter, metricsProvider)
		if err != nil {
			logger.L().Ctx(ctx).Fatal("error creating SbomManager", helpers.Error(err))
		}
	} else {
		sbomManager = sbommanager.CreateSbomManagerMock()
	}

	// Create the FIM manager
	if cfg.EnableFIM {
		// Initialize FIM-specific exporters
		fimExportersConfig := cfg.FIM.GetFIMExportersConfig()
		fimExporter := exporters.InitExporters(fimExportersConfig, clusterData.ClusterName, cfg.NodeName, cloudMetadata, clusterUID, armotypes.AlertSourcePlatformK8sAgent, metricsProvider)

		fimManager, err = fimmanager.NewFIMManager(cfg, clusterData.ClusterName, fimExporter, cloudMetadata)
		if err != nil {
			logger.L().Ctx(ctx).Fatal("error creating FIMManager", helpers.Error(err))
		}
	}

	// The gateway's DNS tracer hands answers to the bypass name feed through this hook, once the feed starts.
	dnsAnswers := &sandboxdns.Hook{}
	thirdPartyTracers := containerwatcher.ThirdPartyTracers{
		ThirdPartyTracersInitializers: mapset.NewSet[containerwatcher.CustomTracerInitializer](),
		ThirdPartyEventReceivers:      maps.NewSafeMap[utils.EventType, mapset.Set[containerwatcher.GenericEventReceiver]](),
		DNSAnswers:                    dnsAnswers,
	}

	// Create the container handler
	mainHandler, err := containerwatcherv2.CreateIGContainerWatcher(cfg, containerProfileManager, k8sClient,
		igK8sClient, dnsManagerClient, metricsProvider, ruleManager,
		malwareManager, sbomManager, &ruleBindingNotify, igK8sClient.RuntimeConfig, nil,
		processTreeManager, clusterData.ClusterName, objCache, networkStreamClient, containerProcessTree, thirdPartyTracers)
	if err != nil {
		logger.L().Ctx(ctx).Fatal("error creating the container watcher", helpers.Error(err))
	}
	healthManager.SetContainerWatcher(mainHandler)

	// Start the profileManager
	profileManager.Start(ctx)

	// Start the networkStream
	networkStreamClient.Start()

	// Start the metrics provider
	metricsProvider.Start()

	// Start the host sensor manager
	if err = hostSensorManager.Start(ctx); err != nil {
		logger.L().Ctx(ctx).Fatal("error starting host sensor manager", helpers.Error(err))
	}
	defer hostSensorManager.Stop()

	// Start the FIM manager
	if fimManager != nil {
		err = fimManager.Start(ctx)
		if err != nil {
			logger.L().Ctx(ctx).Fatal("error starting FIM manager", helpers.Error(err))
		}
	}

	// The sandbox policy service starts as soon as the container collection
	// holds the running containers, ahead of the observability tracers: its
	// inputs are the collections, the clients and the receivers, never a
	// running tracer. No eBPF tracer starts before this hook returned (no
	// concurrent BPF loads) unless it runs past sandboxTracerDelayBound; past
	// that bound mainHandler.Start returns while the hook keeps running, so
	// main reads sandboxService only after sandboxStarted is closed.
	var sandboxStarted <-chan struct{}
	var sandboxService *sandboxintegration.Service
	closeService := func(service *sandboxintegration.Service) {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := service.Close(cleanupCtx); err != nil {
			logger.L().Error("sandbox policy cleanup incomplete", helpers.Error(err))
		}
	}
	if cfg.EnableSandboxPolicy {
		if gc, err := sandboxpolicy.NewNodeStatusGC(k8sClient.K8SConfig, cfg.NamespaceName, cfg.NodeName); err != nil {
			logger.L().Ctx(ctx).Warning("sandbox node status cleanup disabled", helpers.Error(err))
		} else {
			go gc.Run(ctx)
		}
		sandboxStarted = mainHandler.OnCollectionReady(func() {
			var service *sandboxintegration.Service
			defer func() {
				// A panic here crashes the agent: withdraw what the service
				// installed (and report AgentStopping) before it does.
				if r := recover(); r != nil {
					logger.L().Error("sandbox policy service start panicked", helpers.Interface("panic", r))
					if service != nil {
						closeService(service)
					}
					panic(r)
				}
			}()
			if cfg.SandboxPolicyDebugExport {
				sandboxpolicy.RegisterDebugReceiver(thirdPartyTracers.ThirdPartyEventReceivers)
			}
			// Enforcement is independent of observer/runtime-detection switches. The
			// service rejects unavailable predicates/bindings rather than weakening them.
			var sandboxErr error
			service, sandboxErr = sandboxintegration.NewService(ctx, sandboxintegration.ServiceOptions{
				Kubernetes: k8sClient.GetKubernetesClient(), Dynamic: k8sClient.GetDynamicClient(),
				Containers: mainHandler.GetContainerCollection(), Tracers: mainHandler.GetTracerCollection(),
				NodeName: cfg.NodeName, AgentNamespace: cfg.NamespaceName, ImageName: cfg.SandboxPolicyImage, ImageArchive: "tracers.tar",
				PrivilegeImageName:     cfg.SandboxPolicyPrivilegeImage,
				NetworkImageName:       cfg.SandboxPolicyNetworkImage,
				FileImageName:          cfg.SandboxPolicyFileImage,
				RuntimeHelperExemption: cfg.SandboxPolicyHelperExemption, PodName: cfg.PodName,
				StartGateExemptionAnnotation: cfg.SandboxPolicyGateExemptionKey,
				ContainerdSocket:             cfg.SandboxPolicyContainerdSocket, ControlRoot: cfg.SandboxPolicyControlRoot, MaxOwners: cfg.SandboxPolicyMaxOwners,
				Engine:        cfg.SandboxPolicyEngine,
				ExecHoldGrace: cfg.SandboxPolicyExecHoldGrace,
				Gateway:       sandboxintegration.GatewayOptionsFromConfig(cfg.SandboxPolicyGateway, dnsAnswers),
				FileWriteActivity: sandboxpolicy.FileWriteActivityLimits{
					MaxPathsPerContainer: cfg.SandboxPolicyFileWriteActivity.MaxPathsPerContainerHour,
					MaxFilesPerDirectory: cfg.SandboxPolicyFileWriteActivity.MaxFilesPerDirectory,
					MaxContainers:        cfg.SandboxPolicyFileWriteActivity.MaxContainersPerHour,
				},
				Sources:      sandboxintegration.NewProfileResolver(storageClient.GetStorageClient()).AwaitingStorage(storageClient.Ready()),
				Receivers:    thirdPartyTracers.ThirdPartyEventReceivers,
				OnError:      func(err error) { logger.L().Ctx(ctx).Error("sandbox policy service diagnostic", helpers.Error(err)) },
				OnWarning:    func(err error) { logger.L().Ctx(ctx).Warning("sandbox policy configuration", helpers.Error(err)) },
				Metrics:      metricsProvider,
				StartGate:    cfg.SandboxPolicyStartGateEnabled,
				StartupTaint: cfg.SandboxPolicyStartupTaint,
			})
			if sandboxErr != nil {
				logger.L().Ctx(ctx).Fatal("creating sandbox policy service", helpers.Error(sandboxErr))
			}
			dWatcher.AddAdaptor(service)
			// The NRI start gate: opt-in (sandboxPolicyStartGateEnabled,
			// default false). Enabled once, before Start. On a failure
			// node-agent runs without it and never registers (a runtime
			// that requires the plugin refuses creates); the service
			// reports the gate Unavailable with the error, and claims no
			// start-gate protection.
			if startgate.Buildable() && cfg.SandboxPolicyStartGateEnabled {
				if err := service.EnableNRIStartGate(ctx); err != nil {
					logger.L().Ctx(ctx).Error("enabling the sandbox start gate", helpers.Error(err))
				}
			}
			if sandboxErr = service.Start(ctx); sandboxErr != nil {
				logger.L().Ctx(ctx).Fatal("starting sandbox policy service", helpers.Error(sandboxErr))
			}
			sandboxService = service
		}, sandboxTracerDelayBound)
	} else if err := sandboxintegration.RemoveRestartPinsFeatureOff(); errors.Is(err, sandboxintegration.ErrRestartPinsKept) {
		// The start gate ran on this node since boot (its record on the
		// bpffs): only an authorized fence retirement lifts a previous
		// run's pinned sets.
		logger.L().Ctx(ctx).Warning("sandbox policy off: restart pins kept", helpers.Error(err))
	} else if err != nil {
		// A previous run with the feature on may have left enforcement pinned.
		logger.L().Ctx(ctx).Error("removing sandbox restart pins", helpers.Error(err))
	}
	var closeSandboxOnce sync.Once
	closeSandbox := func() {
		closeSandboxOnce.Do(func() {
			if sandboxService != nil {
				closeService(sandboxService)
			}
		})
	}

	// Catch shutdown signals before the (possibly long) start: a signal
	// received during it is held in the buffered channel and handled below,
	// after setup, through the normal deferred shutdown (sandbox Close and
	// AgentStopping included) instead of the default immediate exit.
	shutdown := make(chan os.Signal, 1)
	signal.Notify(shutdown, os.Interrupt, syscall.SIGTERM)

	// Start the container handler
	sandboxDeadline := time.Now().Add(sandboxTracerDelayBound)
	err = mainHandler.Start(ctx)
	// The hook's results (sandboxService) are read only after it returned:
	// every path below (normal, watcher error, FIM-only) and shutdown use them.
	// Waiting here also keeps the service's Start ahead of dWatcher.Start.
	if sandboxStarted != nil && !awaitClosed(sandboxStarted, sandboxDeadline) {
		logger.L().Ctx(ctx).Error("sandbox policy service start still running past its bound; waiting for it",
			helpers.String("bound", sandboxTracerDelayBound.String()))
		<-sandboxStarted
	}
	if err != nil {
		logger.L().Ctx(ctx).Error("error starting the container watcher", helpers.Error(err))

		// With sandbox policy enabled, a container collection failure leaves no
		// enforcement possible (the hook never ran), and running on in FIM-only
		// mode would leave the previous agent's last report standing.
		sandboxUnavailable := cfg.EnableSandboxPolicy && errors.Is(err, containerwatcher.ErrContainerCollection)

		// Container watcher can fail only when FIM mode is enabled
		// FIM (File Integrity Manager) can run standalone without container monitoring
		if cfg.EnableFIM && !sandboxUnavailable {
			logger.L().Ctx(ctx).Warning("container watcher failed but continuing in FIM-only mode", helpers.Error(err))
			logger.L().Ctx(ctx).Warning("running in FIM-only mode - container monitoring is disabled")
		} else {
			// Container watcher is critical - fail startup. A sandbox service
			// started before the failure withdraws its enforcement first.
			if sandboxUnavailable {
				logger.L().Ctx(ctx).Error("sandbox policy is enabled but the container collection failed; not continuing in FIM-only mode")
			}
			closeSandbox()
			switch {
			case strings.Contains(err.Error(), utils.ErrKernelVersion):
				os.Exit(utils.ExitCodeIncompatibleKernel)
			case strings.Contains(err.Error(), utils.ErrMacOS):
				os.Exit(utils.ExitCodeMacOS)
			default:
				os.Exit(utils.ExitCodeError)
			}
		}
	}

	// Only defer Stop() if Start succeeded or we're in FIM-only mode
	if err == nil || cfg.EnableFIM {
		defer mainHandler.Stop()
	}

	defer closeSandbox()

	// start watching
	stopGVisor, gvisorErr := startGVisorCollection(ctx, cfg, igK8sClient.RuntimeConfig.SocketPath, k8sClient.GetKubernetesClient().CoreV1(), otelLogsReady)
	if gvisorErr != nil {
		logger.L().Warning("gVisor start source unavailable; runtime visibility is degraded", helpers.Error(gvisorErr))
	} else {
		defer stopGVisor()
	}

	// The storage wait started before the sandbox policy service (with the
	// feature on). A failure withdraws the sandbox service before exiting, as
	// a container watcher failure does; a shutdown signal while waiting goes
	// straight to the shutdown below.
	sig, storageErr := awaitStorage(storageReady, shutdown)
	if storageErr != nil {
		logger.L().Ctx(ctx).Error("storage was not ready in time", helpers.Error(storageErr))
		closeSandbox()
		// os.Exit skips the deferred OTEL shutdown: flush the error first.
		flushOTEL()
		os.Exit(utils.ExitCodeError)
	}
	if sig == nil {
		if seccompWatcher != nil && storageReady != nil {
			seccompWatcher.Start(ctx)
		}
		dWatcher.Start(ctx)
		defer dWatcher.Stop(ctx)

		// Wait for shutdown signal
		sig = <-shutdown
	}

	switch sig {
	case os.Interrupt:
		logger.L().Info("Received interrupt signal")
	case syscall.SIGTERM:
		logger.L().Info("Received SIGTERM signal")
	default:
		logger.L().Info("Received unknown signal")
	}
	stopHealth()
	stopFIM()
	// The sandbox first: on an uninstall it removes its pinned sets, which
	// must not wait behind the health server's drain (the grace period ends
	// in a SIGKILL). The server is asked to stop above and joined after cleanup.
	closeSandbox()
	// Return normally so deferred OTEL shutdown flushes traces/metrics/logs.
}

// sandboxTracerDelayBound bounds how long the eBPF tracers and the container
// watcher's Start wait for the sandbox policy service's start: its node start
// (FullStartupTimeout) plus a margin.
const sandboxTracerDelayBound = igbackend.FullStartupTimeout + 30*time.Second

// startHealthShutdown starts the health server on a cancelable child context.
// stopHealth cancels it without waiting for in-flight HTTP requests to drain,
// so sandbox cleanup can start immediately. After other cleanup, flush
// telemetry while the server drains, then join the server before exit.
func startHealthShutdown(ctx context.Context, start func(context.Context) <-chan struct{}, flush func()) (stopHealth, finish func()) {
	healthCtx, cancel := context.WithCancel(ctx)
	stopped := start(healthCtx)
	return cancel, func() {
		cancel()
		flush()
		<-stopped
	}
}

// waitInBackground runs wait in a goroutine and delivers its result.
func waitInBackground(wait func() error) <-chan error {
	done := make(chan error, 1)
	go func() { done <- wait() }()
	return done
}

// awaitStorage waits for the storage wait's result, or for a shutdown signal
// that comes first. A nil ready (storage was ready before anything started)
// returns at once.
func awaitStorage(ready <-chan error, shutdown <-chan os.Signal) (os.Signal, error) {
	if ready == nil {
		return nil, nil
	}
	select {
	case err := <-ready:
		return nil, err
	case sig := <-shutdown:
		logger.L().Warning("shutdown requested before storage was ready")
		return sig, nil
	}
}

// awaitClosed waits until done is closed or deadline passes, and reports
// whether done was closed.
func awaitClosed(done <-chan struct{}, deadline time.Time) bool {
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

// resolveOwnContainerID returns node-agent's own container ID and pod UID via
// the k8s API (using the Downward-API POD_NAME / NAMESPACE_NAME env), or "", ""
// if they cannot be determined. The cgroup memory gauges use the container ID
// to locate the correct container scope in the host-mounted cgroup tree ("" makes
// them fall back to /proc-based resolution) and the pod UID to verify the parent
// pod slice the pod-level gauges read from. Best-effort: a failure here only
// degrades those gauges.
func resolveOwnContainerID(ctx context.Context, k8sClient *k8sinterface.KubernetesApi) (containerID, podUID string) {
	const containerName = "node-agent"
	podName, namespace := os.Getenv("POD_NAME"), os.Getenv("NAMESPACE_NAME")
	if podName == "" || namespace == "" {
		logger.L().Warning("resolveOwnContainerID - POD_NAME or NAMESPACE_NAME unset, cgroup memory gauges will report 0",
			helpers.String("pod", podName), helpers.String("namespace", namespace))
		return "", ""
	}
	pod, err := k8sClient.GetKubernetesClient().CoreV1().Pods(namespace).Get(ctx, podName, metav1.GetOptions{})
	if err != nil {
		logger.L().Warning("resolveOwnContainerID - failed to get own pod, cgroup memory gauges will report 0",
			helpers.Error(err), helpers.String("pod", podName), helpers.String("namespace", namespace))
		return "", ""
	}
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.Name == containerName {
			// ContainerID is "<runtime>://<id>", e.g. "containerd://9103ee5f..."
			if i := strings.LastIndex(cs.ContainerID, "/"); i >= 0 {
				return cs.ContainerID[i+1:], string(pod.UID)
			}
			return cs.ContainerID, string(pod.UID)
		}
	}
	// No ContainerStatuses entry named "node-agent" yet — most likely a
	// startup race (this pod's own status hasn't propagated yet). This result
	// is cached for the process lifetime by the caller, so it's worth logging:
	// otherwise it's silently indistinguishable from a genuine misconfiguration.
	logger.L().Warning("resolveOwnContainerID - no ContainerStatuses entry named \"node-agent\" yet, cgroup memory gauges will report 0",
		helpers.String("pod", podName), helpers.String("namespace", namespace))
	return "", ""
}

// newPprofServer builds the profiler's debug server on its own mux, not the
// nil/DefaultServeMux that net/http/pprof populates on import, so it exposes
// only the pprof endpoints. ReadHeaderTimeout keeps a stalled client from
// holding a connection open indefinitely.
func newPprofServer(addr string) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)

	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
}
