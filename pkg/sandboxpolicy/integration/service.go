package integration

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	stdmaps "maps"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mapset "github.com/deckarep/golang-set/v2"
	"github.com/goradd/maps"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/kubemanager"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime/local"
	tracercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/tracer-collection"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/utils/host"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/containerwatcher"
	"github.com/kubescape/node-agent/pkg/metricsmanager"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/httpgateway"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/kubescape/node-agent/pkg/watcher"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
	orasoci "oras.land/oras-go/v2/content/oci"
)

// ServiceOptions deliberately has no inferred host/runtime-helper exemptions.
// Callers must explicitly enable this service. ImageName is a legacy input:
// the agent runs the compiled-in product image and only reports a set
// ImageName as ignored (OnWarning). ControlRoot and
// MaxOwners are legacy inputs that nothing reads (a set ControlRoot or a
// non-default MaxOwners is reported once on OnWarning).
type ServiceOptions struct {
	Kubernetes                                        kubernetes.Interface
	Dynamic                                           dynamic.Interface
	Containers                                        *containercollection.ContainerCollection
	Tracers                                           *tracercollection.TracerCollection
	NodeName, AgentNamespace, ImageName, ImageArchive string
	ContainerdSocket, ControlRoot                     string
	MaxOwners                                         uint64
	Engine                                            config.SandboxPolicyEngineConfig
	Sources                                           sandboxpolicy.SourceResolver
	Receivers                                         *maps.SafeMap[utils.EventType, mapset.Set[containerwatcher.GenericEventReceiver]]
	Enricher                                          containerwatcher.TaskBasedEnricher
	OnError                                           func(error)
	// PrivilegeImageName enables the privilege section. Empty rejects it.
	PrivilegeImageName string
	// NetworkImageName enables the network section. Empty rejects it.
	NetworkImageName string
	// FileImageName enables the file section. Empty rejects it.
	FileImageName string
	// PodName is node-agent's own pod: at shutdown, its DaemonSet tells an
	// uninstall (remove the pinned sets) from a restart (keep them).
	PodName string
	// RuntimeHelperExemption is the host operator's consent to the runtime
	// helper exemption on pod cgroup bindings (default off). See
	// igbackend.PrivilegeBackend.SetRuntimeHelperExemption.
	RuntimeHelperExemption bool
	// StartGateExemptionAnnotation is the NRI start gate's exemption key
	// (sandboxpolicy.PodSource.ExemptionKey): the runtime's NRI default
	// validator tolerate_missing_plugins_annotation, so that the gate exempts
	// exactly the pods the runtime lets run without the plugin. Empty: no
	// pod is exempt. A key that is not a Kubernetes qualified name refuses
	// the gate (EnableNRIStartGate).
	StartGateExemptionAnnotation string
	// OnWarning receives start-time configuration notices that change no
	// enforcement (deprecated or ignored keys); nil drops them.
	OnWarning func(error)
	// Metrics receives the verdict telemetry counters (nil: not exported).
	Metrics metricsmanager.MetricsManager
	// Gateway configures the gateway redirect of the http section (off by
	// default).
	Gateway GatewayOptions
	// FileWriteActivity bounds the file-write activity counts (zero: the
	// defaults). A policy annotation switches counting on per workload.
	FileWriteActivity sandboxpolicy.FileWriteActivityLimits
	// StartGate is sandboxPolicyStartGateEnabled (default off): the NRI
	// start gate may be enabled (EnableNRIStartGate), and its lift rules
	// apply to the sections' pinned sets (sectionLiftGated).
	StartGate bool
	// StartupTaint is sandboxPolicyStartGateStartupTaint: the key of the
	// NoSchedule taint removed from this node on the gate's first
	// Connected, or at start with the gate off ("": none).
	StartupTaint string
	// ExecHoldGrace is sandboxPolicyExecHoldGrace
	// (sandboxpolicy.Options.ExecHoldGrace; 0: no hold).
	ExecHoldGrace time.Duration
}

// nodeInformers builds the pod and namespace informers for the slot
// sections, or else (an exec-only node) the node's pod informer that
// podPresent alone reads.
func (s *Service) nodeInformers() {
	switch {
	case s.options.slotSections():
		s.pods = nodePodInformers(s.options.Kubernetes, s.options.NodeName)
		s.namespaces = informers.NewSharedInformerFactory(s.options.Kubernetes, 0)
		s.watchPods()
	case s.options.Kubernetes != nil:
		s.presence = nodePodInformers(s.options.Kubernetes, s.options.NodeName)
	}
}

// nodePodInformers is an informer factory of the pods scheduled to nodeName.
func nodePodInformers(client kubernetes.Interface, nodeName string) informers.SharedInformerFactory {
	return informers.NewSharedInformerFactoryWithOptions(client, 0, informers.WithTweakListOptions(func(o *metav1.ListOptions) {
		o.FieldSelector = fields.OneTermEqualSelector("spec.nodeName", nodeName).String()
	}))
}

// slotSections reports whether a section with node-wide slots is enabled.
func (o ServiceOptions) slotSections() bool {
	return o.PrivilegeImageName != "" || o.NetworkImageName != "" || o.FileImageName != ""
}

type serviceBackend interface {
	sandboxpolicy.Backend
	Close(context.Context) error
}

type Service struct {
	Controller   *sandboxpolicy.Controller
	backend      serviceBackend
	exporter     *sandboxpolicy.VerdictExporter
	closeRuntime func() error
	options      ServiceOptions
	// gatewayPins replaces the redirect's pin root and removal (tests); nil: the host's.
	gatewayPins   *gatewayPins
	mu            sync.RWMutex
	bindings      map[string]sandboxpolicy.Binding
	snapshot      func(context.Context) ([]sandboxpolicy.Binding, error)
	cancel        context.CancelFunc
	retireDone    chan struct{} // closed when the fence retirement consumer has returned
	done          chan struct{}
	stopExporter  context.CancelFunc // exporter's own ctx; Close ends it after withdrawal and drain
	closeMu       sync.Mutex
	backendClosed bool
	exporterDone  bool
	runtimeClosed bool
	stopReported  bool
	subscribed    bool
	// serviceStart is when Start ran, as time since boot (bootClock; 0:
	// not started or unreadable), and atStart the container IDs in the
	// collection when it subscribed (sandboxpolicy.Binding.PreExisting).
	// Written once in Start, before any refresh.
	serviceStart time.Duration
	atStart      map[string]bool
	// processStart reads when a host process started, as time since boot
	// (nil: hostProcessStart; tests inject it).
	processStart  func(pid uint32) (time.Duration, error)
	closed        bool
	wake          chan struct{}
	inputEpoch    atomic.Uint64
	snapshotEpoch atomic.Uint64
	// podsScheduled is set by a Pending-pod event, policyChanged by a policy
	// event; lastPrepare bounds how often slot preparation lists the node's
	// pods.
	podsScheduled atomic.Bool
	policyChanged atomic.Bool
	lastPrepare   time.Time
	// hadSlotPolicies: the last refresh saw a privilege, network or file policy.
	hadSlotPolicies bool
	// lastClusterCIDRs bounds how often the clusterInternal class is read;
	// clusterCIDRs keeps the last good value of each part.
	lastClusterCIDRs time.Time
	clusterCIDRs     ClusterCIDRReader
	// The fields below are used only by the refresh loop.
	// scheduled and qos are the containers and QoS classes of the node's pods
	// from the last slot preparation, used when there are no informers.
	scheduled []sandboxpolicy.Binding
	qos       map[types.UID]corev1.PodQOSClass
	started   map[types.UID]bool
	// podFirstSeen is when a pod with a pod plan was first seen. podPolling is
	// set while such a pod has no pod cgroup yet, for up to prepareInterval.
	podFirstSeen map[types.UID]time.Time
	podPolling   bool
	// podPods, podQoS and podPlans are the inputs of the last bindPods,
	// reused by the poll. podPollErr is the last error the poll reported.
	podPods    []sandboxpolicy.Binding
	podQoS     map[types.UID]corev1.PodQOSClass
	podStarted map[types.UID]bool
	podPlans   map[types.UID]sandboxpolicy.Plan
	podPollErr string
	// gate is the start gate's pod gate (nil: off, main's behaviour; see
	// enableStartGate). podSeq is the sequence of the last bindPods with the
	// gate on, reused by the poll (nil with the gate off).
	gate   atomic.Pointer[podGate]
	podSeq *sandboxpolicy.Seq
	// mirrorCache holds the node's mirror pods read at an input epoch
	// (mirrorPods; refresh goroutine only).
	mirrorCache struct {
		epoch uint64
		pods  []*corev1.Pod
		ok    bool
		at    time.Time
	}
	// gateEnabling: enableStartGate ran (or runs) and did not fail.
	gateEnabling atomic.Bool
	// nriPlugin and nriGate are the NRI start gate (EnableNRIStartGate; nil
	// with the gate off: the build constant false, or
	// sandboxPolicyStartGateEnabled unset). Start runs the plugin.
	nriPlugin atomic.Pointer[startgate.Plugin]
	nriGate   *nriGate
	// podCgroupID returns the cgroup ID of a pod cgroup path (replaced in tests).
	podCgroupID func(string) (uint64, error)
	// podCgroupTasks returns, by cgroup, the PIDs in a pod cgroup (path,
	// still of that cgroup ID) and every cgroup below it (cgroupTasks;
	// replaced in tests).
	podCgroupTasks func(path string, id uint64) ([]cgroupProcs, error)
	// podCgroupCensus is podCgroupTasks for a pod cgroup that may be gone
	// (nil: gone; still cgroup ID id when id is not 0) (podCgroupCensus;
	// replaced in tests).
	podCgroupCensus func(path string, id uint64) ([]cgroupProcs, error)
	// pods and namespaces are the informers of the node's pods and of all
	// namespaces (nil without a privilege or network image).
	pods, namespaces informers.SharedInformerFactory
	// presence is the informer of the node's pods for podPresent alone when
	// pods is nil (an exec-only node): it adds no event handler, so the
	// refresh and the prepare paths keep their exec-only behaviour.
	presence informers.SharedInformerFactory
	// sectionExporter queues the privilege, network and file verdicts apart
	// from exec's, so section denies never fill exec's queue.
	sectionExporter *sandboxpolicy.SectionExporter
	// mappingExporter queues the executable-mapping verdicts apart from the
	// other exec verdicts, so a mapping burst never fills exec's queue.
	mappingExporter *sandboxpolicy.VerdictExporter
	// fileWrites counts the write opens of containers selected by a policy
	// with the file-write activity annotation.
	fileWrites *sandboxpolicy.FileWriteActivity
	// summaryErrors: the last verdict summary drain error of each section
	// (logged once while it repeats).
	summaryErrors sync.Map
	// cgroups and podCgroups index the container and pod bindings by
	// cgroup ID, for the section verdicts (they carry only the cgroup).
	cgroups    map[uint64]sandboxpolicy.Binding
	podCgroups map[uint64]sandboxpolicy.Binding
	// sectionOwners are the node-wide section backends, by section name.
	sectionOwners map[string]sectionOwner
	// hintMu serializes watch delivery with the configuration-list and refresh
	// boundaries. No API or backend calls run under it.
	hintMu        sync.Mutex
	listingHints  map[policyRevision]struct{} // non-nil until all lists finish
	matchedHint   bool                        // a replay may need to wake a retry if this pass fails
	refreshFailed bool
	// health is the shared engine's node health (nil for other engines).
	health    sharedHealth
	execFence *ExecFenceManager
	// prestart holds the exec bindings the start gate made before their
	// task started (S8a); execStart binds them (nil unless the start gate
	// is enabled). fullSource is the exec lease source (its prestart
	// predicate is set with the start gate), nodeStarter the shared engine
	// the gate starts eagerly (nil for other engines).
	prestart    prestartRegistry
	execStart   *execStarter
	fullSource  *igbackend.ContainerdFullSource
	nodeStarter interface{ StartNode(context.Context) error }
	// nodeUID is this node's UID (fence retirement entries).
	nodeUID     types.UID
	fenceClosed bool
	// nodeRuntime is the Node's status.nodeInfo.containerRuntimeVersion at
	// NewService (the runtime the start gate names while not connected).
	nodeRuntime string
	// nodeStartGateLabel is the Node's StartGateNodeLabel value at
	// NewService ("" if absent): a gate-off run removes a stale one.
	nodeStartGateLabel string
	// startGateEnableErr is why EnableNRIStartGate failed in a build where
	// the gate exists (nil: not attempted, or enabled). The gate was meant
	// to be on, so it is reported Unavailable with this error.
	startGateEnableErr atomic.Pointer[string]
	// decodeErrors counts verdict events dropped by igbackend.ErrVerdictDecode.
	decodeErrors atomic.Uint64
	telemetry    verdictTelemetry // service loop goroutine only
	// dsWatch follows node-agent's own DaemonSet (nil: not started);
	// uninstall is the shutdown decision (decideUninstall); pinsRemoved:
	// removePinsOnUninstall ran.
	dsWatch                                  *daemonSetWatch
	uninstallDecided, uninstall, pinsRemoved bool
	// sectionsLifted: an authorized fence retirement lifted the sections'
	// pinned sets (liftSections verified none is left). Sticky. With the
	// start gate enabled, only it lets an uninstall remove pinned sets, and
	// Registration refuses once it is set.
	sectionsLifted atomic.Bool
	// agentLock is the node-agent lifetime lock (L2, agentlock_linux.go).
	agentLock agentLock
	// adoptedWithoutPolicy is the last reported count of adopted bindings
	// whose policy is gone, by section (service loop goroutine only).
	adoptedWithoutPolicy map[string]int
	// gateway is the gateway redirect (nil: off, or it did not start yet).
	gateway atomic.Pointer[httpgateway.Manager]
	// gatewayMeshPods is the watch of the node's pods, for the mesh marks (nil: not started).
	gatewayMeshPods atomic.Pointer[meshPods]
	// gatewayWG tracks the gateway startup retries.
	gatewayWG sync.WaitGroup
	// reportWG tracks the start gate's reporting goroutines
	// (startStartGateReporting): they end with the run context, a label
	// patch or taint removal in flight within its 10 s bound. Close joins
	// them.
	reportWG sync.WaitGroup
	// gatewayInputsVal reads the nameservers and the API server's addresses for bypass entries.
	gatewayInputsOnce sync.Once
	gatewayInputsVal  *gatewayInputs
	// settleHeld is the last logged hold of restart survival by the
	// containers of a partial snapshot (service loop goroutine only).
	settleHeld settleHold
}

// settleHold counts the containers of a partial binding snapshot that hold
// restart survival back: live, selected and not yet correlated (pending), live
// and claimed by no pod (unclaimed), and Running in the API but missing from
// runtime discovery (missing).
type settleHold struct{ pending, unclaimed, missing int }

// logSettleHold logs that restart survival is held back: as a warning, or
// else as information (replaced in tests).
var logSettleHold = func(warning bool, message string, details ...helpers.IDetails) {
	if warning {
		logger.L().Warning(message, details...)
		return
	}
	logger.L().Info(message, details...)
}

// prepareInterval is the longest time between two slot preparations.
const prepareInterval = 30 * time.Second

// clusterCIDRsInterval is the time between two reads of the cluster CIDRs.
const clusterCIDRsInterval = time.Minute

// podPollInterval is how often a scheduled pod is checked for its pod cgroup,
// for up to prepareInterval after it is scheduled. The kubelet creates the pod
// cgroup before the pod sandbox, so the pod cgroup is bound before the first
// container starts.
const podPollInterval = 50 * time.Millisecond

// NewService prepares the public watcher/exporter/native runtime bridge. It does
// not authorize any cgroup or start enforcement until Start is called.
func NewService(ctx context.Context, options ServiceOptions) (*Service, error) {
	if options.Kubernetes == nil || options.Dynamic == nil || options.Containers == nil || options.Tracers == nil || options.NodeName == "" || options.AgentNamespace == "" || options.ImageArchive == "" || options.ContainerdSocket == "" {
		return nil, fmt.Errorf("sandbox service requires clients, discovery, node identity and explicit archive")
	}
	if options.OnWarning != nil && options.MaxOwners != 0 && options.MaxOwners != config.SandboxPolicyMaxOwnersDefault {
		options.OnWarning(fmt.Errorf("sandboxPolicyMaxOwners %d is ignored: nothing reads it", options.MaxOwners))
	}
	if options.OnWarning != nil && options.ControlRoot != "" {
		options.OnWarning(fmt.Errorf("sandboxPolicyControlRoot %q is ignored: nothing reads it", options.ControlRoot))
	}
	// Before enableRestartSurvival: the key decides the lift rules even when
	// the gate then fails to start (a previous run's marks stay).
	startGateConfigured.Store(options.StartGate)
	node, err := options.Kubernetes.CoreV1().Nodes().Get(ctx, options.NodeName, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("sandbox node identity: %w", err)
	}
	store, err := orasoci.NewFromTar(ctx, options.ImageArchive)
	if err != nil {
		return nil, fmt.Errorf("sandbox image archive: %w", err)
	}
	r := local.New()
	if err = r.Init(nil); err != nil {
		return nil, fmt.Errorf("sandbox native runtime: %w", err)
	}
	s := &Service{options: options, bindings: map[string]sandboxpolicy.Binding{}, closeRuntime: r.Close, done: make(chan struct{}), wake: make(chan struct{}, 1), nodeUID: node.UID, nodeRuntime: node.Status.NodeInfo.ContainerRuntimeVersion, nodeStartGateLabel: node.Labels[StartGateNodeLabel]}
	cgroupRoot := filepath.Join(host.HostRoot, "sys/fs/cgroup")
	s.podCgroupID = func(path string) (uint64, error) { return cgroupID(cgroupRoot, path) }
	s.podCgroupTasks = func(path string, id uint64) ([]cgroupProcs, error) { return cgroupTasks(cgroupRoot, path, id) }
	s.podCgroupCensus = func(path string, id uint64) ([]cgroupProcs, error) { return podCgroupCensus(cgroupRoot, path, id) }
	s.nodeInformers()
	s.exporter, err = sandboxpolicy.NewVerdictExporter(sandboxpolicy.ExporterOptions{Capacity: 1024, Receivers: options.Receivers, Enricher: options.Enricher, ResolveBinding: s.resolveBinding})
	if err != nil {
		_ = r.Close()
		return nil, err
	}
	s.sectionExporter, err = sandboxpolicy.NewSectionExporter(sandboxpolicy.SectionExporterOptions{Capacity: 1024, Receivers: options.Receivers, ResolveCgroup: s.resolveCgroup, SlotPolicies: s.slotPolicies})
	if err != nil {
		_ = r.Close()
		return nil, err
	}
	s.mappingExporter, err = sandboxpolicy.NewVerdictExporter(sandboxpolicy.ExporterOptions{Capacity: 1024, Receivers: options.Receivers, Enricher: options.Enricher, ResolveBinding: s.resolveBinding})
	if err != nil {
		_ = r.Close()
		return nil, err
	}
	source, err := igbackend.NewContainerdFullSource(options.ContainerdSocket, host.HostRoot, host.HostProcFs, filepath.Join(host.HostRoot, "sys/fs/cgroup"), igbackend.ImageIndexLimits{})
	if err != nil {
		_ = r.Close()
		return nil, err
	}
	// Source refuses Close while any acquired lease remains. It is released only
	// after backend cleanup confirms native links and borrowed map FDs are gone.
	s.closeRuntime = func() error {
		if err := source.Close(); err != nil {
			return err
		}
		return r.Close()
	}
	// Attach and register the fence before even constructing a product
	// engine. A refusal retains existing pins (the handle is closed without
	// Arm) and is classified once: with no graph to adopt, on an unsupported
	// node or on a retired graph the product engine runs without the fence
	// (Degraded ExecFenceUnavailable); on a graph that exists but cannot be
	// adopted it runs too, but exec policies stay NotReady
	// (ExecFenceOrphaned); a live other incarnation that outlasts the retry
	// fails NewService so that kubelet restarts the agent.
	// A dormant fence (the runtime gate off, ExecRestartFence) attaches
	// nothing: no native change guard and no controller coordination; its
	// product engine is built as without a fence. It only reads the host
	// bpffs for a leftover graph (dormantExecFence). So is an active fence's
	// product engine built when the fence was not adopted.
	var statusWriter sandboxpolicy.StatusWriter
	var controllerFence sandboxpolicy.ExecFence
	s.execFence, statusWriter, controllerFence, err = serviceExecFence(ctx, host.HostRoot, execFenceParent, host.HostProcFs, &sandboxpolicy.DynamicStatusWriter{Client: options.Dynamic}, func(ctx context.Context) *execFenceProvision {
		return provisionExecFence(ctx, options, execFenceReclaimGate{options: options, getenv: fenceRetirementGetenv, consumer: ownerRetire != nil})
	})
	if err != nil {
		return nil, errors.Join(err, s.cleanupAfterProduct(ctx))
	}
	engine, err := productEngine(s.execFence, s.report, func() (igbackend.FullEngine, error) {
		return newFullEngine(ctx, r, kubemanager.NewKubeManager(options.Containers, options.Tracers), store, options, s.report)
	})
	if err != nil {
		return nil, errors.Join(err, s.cleanupAfterProduct(ctx))
	}
	s.health, _ = engine.(sharedHealth)
	s.nodeStarter, _ = engine.(interface{ StartNode(context.Context) error })
	s.fullSource = source
	full, err := igbackend.NewFull(engine, source, sandboxpolicy.MappingVerdictSplit{Exec: s.exporter, Mapping: s.mappingExporter}, s.report)
	if err != nil {
		return nil, errors.Join(err, s.cleanupAfterProduct(ctx))
	}
	if err := guardNativeChanges(s.execFence, full); err != nil {
		return nil, errors.Join(err, s.cleanupAfterProduct(ctx))
	}
	var privilege sandboxpolicy.Backend
	var privilegeUnavailable error
	var refusal *sandboxpolicy.EnforcementUnavailableError
	// canaries: each loaded section's engine, for its hook canary (status).
	canaries := map[string]igbackend.CanaryReporter{}
	lsmUnavailable := igbackend.CheckNodeBPFLSM(host.HostRoot)
	if options.PrivilegeImageName != "" {
		// IG's kernel admission (fullruntime.AdmitKernel): on a kernel it
		// refuses the section is not loaded.
		privilegeUnavailable = igbackend.VerifySectionKernel(sandboxpolicy.SectionPrivilege)
		if privilegeUnavailable == nil {
			privilegeUnavailable = igbackend.CheckBPFLSM(host.HostRoot)
		}
	}
	if options.PrivilegeImageName != "" && privilegeUnavailable == nil {
		privilegeEngine, err := igbackend.NewNativePrivilegeEngine(r, kubemanager.NewKubeManager(options.Containers, options.Tracers), store, options.PrivilegeImageName, s.reportSection)
		if err == nil {
			canaries[sandboxpolicy.SectionPrivilege] = igbackend.EngineCanary(sandboxpolicy.SectionPrivilege, privilegeEngine)
			var p *igbackend.PrivilegeBackend
			p, err = igbackend.NewPrivilege(privilegeEngine, igbackend.LinuxValidator{ProcRoot: host.HostProcFs, CgroupRoot: filepath.Join(host.HostRoot, "sys/fs/cgroup")}, options.NodeName)
			if err == nil {
				p.SetRuntimeHelperExemption(options.RuntimeHelperExemption)
				privilege = p
			}
		}
		if errors.As(err, &refusal) {
			privilegeUnavailable = refusal
		} else if err != nil {
			return nil, errors.Join(err, s.cleanupAfterProduct(ctx, full))
		}
	}
	var network sandboxpolicy.Backend
	var networkUnavailable error
	if options.NetworkImageName != "" {
		// IG's kernel admission, then BPF LSM: on a failure the section is
		// not loaded (reported unavailable).
		networkUnavailable = igbackend.VerifySectionKernel(sandboxpolicy.SectionNetwork)
		if networkUnavailable == nil {
			networkUnavailable = igbackend.CheckNetworkBPFLSM(host.HostRoot)
		}
		if networkUnavailable == nil {
			networkEngine, err := igbackend.NewNativeNetworkEngine(r, kubemanager.NewKubeManager(options.Containers, options.Tracers), store, options.NetworkImageName, s.reportSection)
			if err == nil {
				canaries[sandboxpolicy.SectionNetwork] = igbackend.EngineCanary(sandboxpolicy.SectionNetwork, networkEngine)
				network, err = igbackend.NewNetwork(networkEngine, igbackend.LinuxValidator{ProcRoot: host.HostProcFs, CgroupRoot: filepath.Join(host.HostRoot, "sys/fs/cgroup")}, options.NodeName)
			}
			if errors.As(err, &refusal) {
				networkUnavailable = refusal
			} else if err != nil {
				open := []serviceBackend{full}
				if privilege != nil {
					open = append(open, privilege.(serviceBackend))
				}
				return nil, errors.Join(err, s.cleanupAfterProduct(ctx, open...))
			}
		}
	}
	var file sandboxpolicy.Backend
	var fileUnavailable error
	var fileNode sandboxpolicy.FileNode
	if options.FileImageName != "" {
		// IG's kernel admission, then the file host checks: on a failure
		// the section (and the root barrier it loads) is not loaded.
		fileUnavailable = igbackend.VerifySectionKernel(sandboxpolicy.SectionFile)
		if fileUnavailable == nil {
			fileUnavailable = igbackend.CheckFile(host.HostRoot)
		}
		fileNode = igbackend.FileNode()
	}
	if options.FileImageName != "" && fileUnavailable == nil {
		fileEngine, err := igbackend.NewNativeFileEngine(r, kubemanager.NewKubeManager(options.Containers, options.Tracers), store, options.FileImageName, s.reportSection)
		if err == nil {
			canaries[sandboxpolicy.SectionFile] = igbackend.EngineCanary(sandboxpolicy.SectionFile, fileEngine)
			file, err = igbackend.NewFile(fileEngine, igbackend.LinuxValidator{ProcRoot: host.HostProcFs, CgroupRoot: filepath.Join(host.HostRoot, "sys/fs/cgroup")}, options.NodeName)
		}
		if errors.As(err, &refusal) {
			fileUnavailable = refusal
		} else if err != nil {
			open := []serviceBackend{full}
			for _, b := range []sandboxpolicy.Backend{privilege, network} {
				if b != nil {
					open = append(open, b.(serviceBackend))
				}
			}
			return nil, errors.Join(err, s.cleanupAfterProduct(ctx, open...))
		}
	}
	owners := map[string]sectionOwner{}
	for name, b := range map[string]sandboxpolicy.Backend{sandboxpolicy.SectionPrivilege: privilege, sandboxpolicy.SectionNetwork: network, sandboxpolicy.SectionFile: file} {
		if o, ok := b.(sectionOwner); ok {
			owners[name] = o
		}
	}
	s.mu.Lock()
	s.sectionOwners = owners
	s.mu.Unlock()
	kept := enableRestartSurvival(map[string]restartSection{
		sandboxpolicy.SectionPrivilege: {privilege, options.PrivilegeImageName != ""},
		sandboxpolicy.SectionNetwork:   {network, options.NetworkImageName != ""},
		sandboxpolicy.SectionFile:      {file, options.FileImageName != ""},
	}, s.report)
	privilegeUnavailable = keptPins(sandboxpolicy.SectionPrivilege, privilegeUnavailable, kept[sandboxpolicy.SectionPrivilege])
	networkUnavailable = keptPins(sandboxpolicy.SectionNetwork, networkUnavailable, kept[sandboxpolicy.SectionNetwork])
	fileUnavailable = keptPins(sandboxpolicy.SectionFile, fileUnavailable, kept[sandboxpolicy.SectionFile])
	sections, err := sandboxpolicy.NewSectionBackend(full, privilege, privilegeUnavailable)
	if err != nil {
		return nil, errors.Join(err, s.cleanupAfterProduct(ctx, full))
	}
	// A pending exec cleanup of an exited container is dropped, also with
	// the start gate off (SetCgroupGone needs it).
	sections.SetExecCleanupGone(execCleanupGone(filepath.Join(host.HostRoot, "sys/fs/cgroup"), fdStat, walkCgroupIDs))
	s.backend = sections.WithNetwork(network, networkUnavailable).WithFile(file, fileUnavailable)
	s.Controller, err = sandboxpolicy.NewController(options.Dynamic, s.backend, options.Sources, readinessWriter{inner: s.startGateWriter(engineStatusWriter(engine, statusWriter)), observed: &s.inputEpoch, snapshot: &s.snapshotEpoch}, sandboxpolicy.Options{Node: api.NodeReference{Name: node.Name, UID: node.UID}, AgentNamespace: options.AgentNamespace, File: fileNode, EnforcementUnavailable: lsmUnavailable, KernelRuntime: igbackend.SectionKernelRuntime(canaries), HooksUnproven: igbackend.SectionHooksUnproven(canaries), HTTPStatus: s.httpStatus, PodPresent: s.podPresent(), ExecFence: controllerFence, ExecRestartFence: execFenceGate().Active, ExecHoldGrace: options.ExecHoldGrace, ExecModeSwitchMetrics: switchMetrics(options.Metrics)})
	if err != nil {
		return nil, errors.Join(err, s.cleanupAfterProduct(ctx, s.backend))
	}
	s.Controller.SetClusterCIDRsReader(s.readClusterCIDRs)
	s.fileWrites, err = newServiceFileWrites(options, s.Controller.FileWriteActivityBinding)
	if err != nil {
		return nil, errors.Join(err, s.cleanupAfterProduct(ctx, s.backend))
	}
	return s, nil
}

// execFenceRunView is the container's /run, where IG's provisioner and
// the fence open keep the per-boot record (fixed in IG).
const execFenceRunView = "/run"

// newServiceFileWrites builds the file-write activity counter and registers
// it for open events. It counts only containers that selected returns (a
// policy with the annotation selects them). A bad cap never stops
// enforcement: it is reported on OnWarning, and the defaults are used.
func newServiceFileWrites(options ServiceOptions, selected func(string) (sandboxpolicy.Binding, bool)) (*sandboxpolicy.FileWriteActivity, error) {
	limits := options.FileWriteActivity
	if limits == (sandboxpolicy.FileWriteActivityLimits{}) {
		limits = sandboxpolicy.DefaultFileWriteActivityLimits()
	}
	if err := limits.Validate(); err != nil {
		if options.OnWarning != nil {
			options.OnWarning(fmt.Errorf("%w; using the defaults", err))
		}
		limits = sandboxpolicy.DefaultFileWriteActivityLimits()
	}
	fileWrites, err := sandboxpolicy.NewFileWriteActivity(limits, selected, options.Receivers)
	if err != nil {
		return nil, err
	}
	fileWrites.Register()
	return fileWrites, nil
}

// FileWriteActivityStats are the totals of the file-write activity counter.
func (s *Service) FileWriteActivityStats() sandboxpolicy.FileWriteActivityStats {
	if s.fileWrites == nil {
		return sandboxpolicy.FileWriteActivityStats{}
	}
	return s.fileWrites.Stats()
}

// serviceExecFence is NewService's exec fence wiring, selected by the
// runtime gate (execFenceGate). The active fence attaches (under hostRoot)
// and wraps the status writer inner with the fence's status. Only an adopted
// fence coordinates the controller; an unadopted one leaves no controller
// ExecFence, so routes publish as with a dormant fence (never "exec held on
// every pod"). A live other incarnation past the bounded retry is an error.
// A dormant fence is dormantExecFence. A refusal is classified from the host
// bpffs under hostRoot and from fenceParent, the fence-* directory the open
// uses (execFenceParent); see nodeExecFenceProbes. provision (nil: none)
// runs the node-local provisioner first, with the active fence only; its
// outcome never blocks the open and only adds to the classification's cause.
//
// Both the provisioner and the open use the bpffs at fenceParent's parent
// (the container's /sys/fs/bpf) and the per-boot record under the
// container's /run (execFenceRunView). Unless those are the host bpffs and
// the host /run (execFenceHostView), neither runs: the refusal is classified
// orphaned (fail closed), so a graph in a private bpffs, which dies with the
// container, or a record that dies with it, is never created, adopted or
// reported as restart protection.
func serviceExecFence(ctx context.Context, hostRoot, fenceParent, procRoot string, inner sandboxpolicy.StatusWriter, provision func(context.Context) *execFenceProvision) (*ExecFenceManager, sandboxpolicy.StatusWriter, sandboxpolicy.ExecFence, error) {
	gate := execFenceGate()
	if !gate.Active {
		fence, writer := dormantExecFence(ctx, hostRoot, fenceParent, gate.Problem, inner)
		return fence, writer, nil, nil
	}
	logger.L().Info("exec restart fence active (" + sandboxpolicy.ExecRestartFenceEnv + ")")
	probes := nodeExecFenceProbes(hostRoot, fenceParent)
	open := openExecFence
	if viewErr := execFenceHostView(hostRoot, filepath.Dir(fenceParent), execFenceRunView); viewErr != nil {
		why := execFenceNotOpenedCause + viewErr.Error()
		logger.L().Warning("exec fence not provisioned or opened: the agent does not see the host bpffs and /run", helpers.Error(viewErr))
		probes.graphAbsent = func() (bool, string) { return false, why }
		open = func(context.Context, string) (execFenceStartup, error) { return nil, viewErr }
	} else if provision != nil {
		probes.provision = provision(ctx)
	}
	fence := newExecFenceManagerProbed(ctx, filepath.Join(hostRoot, "sys/fs/bpf/kubescape/fence-v2"), procRoot, filepath.Join(hostRoot, "sys/fs/cgroup"), open, probes)
	fence.objectMismatch = execFenceObjectArchCheck(fenceRetirementGetenv, goruntime.GOARCH, execFenceObjectDigest, probes.provision)
	return wireExecFence(fence, inner)
}

// execFenceGate is the process's runtime gate (replaced in tests).
var execFenceGate = sandboxpolicy.ExecRestartFence

// errExecFenceDormant is a dormant fence's refusal: the runtime gate is off.
var errExecFenceDormant = errors.New("exec restart fence not enabled for this node-agent (" + sandboxpolicy.ExecRestartFenceEnv + ")")

// dormantExecFence is the wiring with the runtime gate off. It never runs
// the provisioner and never opens, adopts, arms or registers a fence. It
// only reads (stat, statfs, readdir; it creates nothing) the fence parent in
// the host bpffs and in the container's view (dormantFenceSetsAbsent: the
// active fence's presence probe, except that a view with no bpffs mounted
// proves absence). With a fence-* entry it then asks IG, read-only, whether
// the graph is retired (dormantRetiredFenceGraph): only when the container's
// view is the host bpffs (execFenceHostBPF) and IG proves the only fence-*
// entry is this object's enrolled graph, retired, is it a tombstone that
// denies nothing. That is what the documented way off leaves (uninstall with
// the fence active, then the fence turned off) until a reboot: exec policies
// report ExecFenceRetired and ExecFenceUnavailable (Degraded) and Ready
// stands, as with an active fence. Any other entry, an absence that cannot be
// proven (a stat, statfs or read error), or a graph not proven retired is a
// graph no agent owns that may deny exec in Strict pods, so exec policies
// report ExecFenceOrphaned (Ready False). problem, a gate configuration
// error, is reported too (with no leftover: Degraded ExecFenceUnavailable).
// With neither, the fence leaves no trace: no manager and inner unchanged.
func dormantExecFence(ctx context.Context, hostRoot, fenceParent, problem string, inner sandboxpolicy.StatusWriter) (*ExecFenceManager, sandboxpolicy.StatusWriter) {
	if problem != "" {
		logger.L().Warning("exec restart fence gate misconfigured; the fence stays off", helpers.String("problem", problem))
	}
	absent, why := dormantFenceSetsAbsent(hostRoot, fenceParent)
	if absent && problem == "" {
		return nil, inner
	}
	m := &ExecFenceManager{refusal: errExecFenceDormant, dormant: true, fallback: execFenceUnavailable, fallbackCause: problem}
	if !absent {
		var retired bool
		var notRetired string
		if why == "" {
			retired, notRetired = dormantGraphRetired(ctx, hostRoot, fenceParent)
		}
		if retired {
			cause := "a retired exec restart fence graph, which denies nothing, stays pinned until the node reboots, and the exec restart fence is not enabled for this node-agent"
			if problem != "" {
				cause += "; " + problem
			}
			m.retired = true
			m.fallback, m.fallbackCause = execFenceRetiredFallback, cause
			logger.L().Info("exec restart fence dormant over a retired fence graph; exec policies report "+ExecFenceRetiredReason, helpers.String("cause", cause))
			return m, execFenceStatusWriter{inner: inner, fence: m}
		}
		pinned := "a fence graph is pinned on this node"
		if why != "" {
			pinned = "a fence graph may be pinned on this node (its absence cannot be proven: " + why + ")"
		} else if notRetired != "" {
			pinned = "a fence graph is pinned on this node (not proven retired: " + notRetired + ")"
		}
		cause := pinned + " but the exec restart fence is not enabled for this node-agent, so it may deny exec in Strict pods; re-enable nodeAgent.sandboxPolicy.fenceRetirement, or reboot or break-glass the node"
		if problem != "" {
			cause += "; " + problem
		}
		m.fallback, m.fallbackCause = execFenceOrphaned, cause
		logger.L().Warning("exec restart fence dormant with a leftover fence graph; exec policies report "+ExecFenceOrphanedReason, helpers.String("cause", cause))
	}
	return m, execFenceStatusWriter{inner: inner, fence: m}
}

// dormantGraphRetired reports whether the leftover graph is proven retired:
// the container's /sys/fs/bpf must be the host bpffs, its fence parent (where
// IG looks) must be the very directory the host probe read (same device and
// inode: a parent bind-mounted from elsewhere on the same bpffs is not), and
// IG's read-only inspection must prove it. notRetired says why not, "" for
// a graph IG found armed.
func dormantGraphRetired(ctx context.Context, hostRoot, fenceParent string) (retired bool, notRetired string) {
	if err := execFenceHostBPF(hostRoot, filepath.Dir(fenceParent)); err != nil {
		return false, err.Error()
	}
	hostParent := filepath.Join(hostRoot, execFenceParent)
	if hostParent != fenceParent {
		host, err := fenceStatID(hostParent)
		if err != nil {
			return false, fmt.Sprintf("cannot stat the host fence parent %s: %v", hostParent, err)
		}
		view, err := fenceStatID(fenceParent)
		if err != nil {
			return false, fmt.Sprintf("cannot stat the container fence parent %s: %v", fenceParent, err)
		}
		if host != view {
			return false, fmt.Sprintf("container %s is not the host fence parent %s", fenceParent, hostParent)
		}
	}
	return dormantRetiredFenceGraph(ctx)
}

// wireExecFence errors on a live other incarnation past the bounded retry,
// and on a context that ended during it (that refusal has no fallback
// class).
func wireExecFence(fence *ExecFenceManager, inner sandboxpolicy.StatusWriter) (*ExecFenceManager, sandboxpolicy.StatusWriter, sandboxpolicy.ExecFence, error) {
	writer := execFenceStatusWriter{inner: inner, fence: fence}
	if fence.Adopted() {
		return fence, writer, fence, nil
	}
	switch fallback, cause := fence.Fallback(); fallback {
	case execFenceLiveIncarnation:
		return fence, writer, nil, fmt.Errorf("exec restart fence adoption: %s (restart to retry): %w", cause, fence.Refusal())
	case execFenceNoFallback:
		return fence, writer, nil, fence.Refusal()
	}
	return fence, writer, nil, nil
}

// nativeFenceGuarded is the product backend's side of the fence handoff.
type nativeFenceGuarded interface {
	FenceGenerationAttester
	SetNativeChangeGuard(igbackend.NativeChangeGuard) error
}

// guardNativeChanges hands an adopted fence the backend's generation
// attester and makes it the backend's native change guard. Without an
// adopted fence (dormant, or a fallback) neither is set: a guard on an
// unadopted manager would refuse every native change.
func guardNativeChanges(fence *ExecFenceManager, full nativeFenceGuarded) error {
	if !execFenceGate().Active || fence == nil || !fence.Adopted() {
		return nil
	}
	fence.SetAttester(full)
	return full.SetNativeChangeGuard(fence)
}

// The refresh's binding snapshots (replaced in tests). The fence census one
// is used only with an adopted fence; otherwise bindings are snapshotted as
// with a dormant fence.
var (
	snapshotSelectedFenceBindings = snapshotSelectedFenceBindingsPrestart
	snapshotSelectedBindings      = snapshotSelectedBindingsPrestart
)

// productEngine builds the product engine when the fence attached or when
// its refusal falls back to running without it (execFenceFallback). Any
// other refusal selects an engine that cannot publish any native route, and
// build is never called. A dormant fence always builds.
func productEngine(fence *ExecFenceManager, report func(error), build func() (igbackend.FullEngine, error)) (igbackend.FullEngine, error) {
	if !execFenceGate().Active {
		return build()
	}
	if refusal := fence.Refusal(); refusal != nil {
		if fallback, _ := fence.Fallback(); !fallback.runsEngine() {
			return igbackend.NewUnavailableSharedEngine(refusal, report), nil
		}
	}
	return build()
}

// cleanupAfterProduct releases a NewService that failed once the fence was
// opened. As in Close, the fence is armed before any of backends is closed,
// and a fence that was not armed retains them (their links stay until the
// process exits). A refused fence has nothing to arm. A dormant fence has
// nothing to arm either: like before the fence, it closes the backends and
// the runtime and discards their errors (NewService returns its own).
func (s *Service) cleanupAfterProduct(ctx context.Context, backends ...serviceBackend) error {
	if !execFenceGate().Active {
		for _, b := range backends {
			_ = b.Close(ctx)
		}
		_ = s.closeRuntime()
		return nil
	}
	var armErr error
	if s.execFence.Refusal() == nil {
		_, armErr = s.execFence.ArmAndVerify()
	}
	if armErr == nil {
		for _, b := range backends {
			_ = b.Close(ctx)
		}
	}
	return errors.Join(armErr, s.execFence.Close(), s.closeRuntime())
}

// Watch events are hints only. Generic watcher queues may deliver old updates
// after a relist/deletion; applying their payload could resurrect removed policy.
// Refresh always reads authoritative configuration and cannot revive queued UIDs.
func (s *Service) WatchResources() []watcher.WatchResource          { return s.Controller.WatchResources() }
func (s *Service) AddHandler(_ context.Context, obj runtime.Object) { s.configurationHint(obj, false) }
func (s *Service) ModifyHandler(_ context.Context, obj runtime.Object) {
	s.configurationHint(obj, false)
}
func (s *Service) DeleteHandler(_ context.Context, obj runtime.Object) {
	s.configurationHint(obj, true)
}

type policyRevision struct {
	uid     types.UID
	version string
}

func (s *Service) configurationHint(obj runtime.Object, deleted bool) {
	if obj == nil {
		return
	}
	switch obj.GetObjectKind().GroupVersionKind().Kind {
	case "SandboxPolicy", "ClusterSandboxPolicy", "SandboxPolicyClasses":
		if !deleted {
			object, err := meta.Accessor(obj)
			if err == nil && object.GetUID() != "" && object.GetResourceVersion() != "" {
				s.revisionHint(policyRevision{object.GetUID(), object.GetResourceVersion()})
				return
			}
		}
		s.onPolicyChange()
	}
}

func (s *Service) revisionHint(revision policyRevision) {
	s.hintMu.Lock()
	defer s.hintMu.Unlock()
	if s.listingHints != nil {
		s.listingHints[revision] = struct{}{}
		return
	}
	if !s.Controller.HasConfigurationVersion(revision.uid, revision.version) {
		s.onPolicyChange()
		return
	}
	s.matchedHint = true
	if s.refreshFailed {
		s.queueRefresh()
	}
}

// watchPods wakes the refresh loop on changes of the node's pods. A Pending pod
// also asks for a slot preparation. A label or ephemeral container change can
// change the pod plan, so the pod bindings are computed again. It is a
// dedicated informer: the generic watcher delivers an event only after the
// object has had no update for 5 s, which is later than the start of the
// pod's containers.
func (s *Service) watchPods() {
	hint := func(old, obj any) {
		pod, ok := obj.(*corev1.Pod)
		if !ok {
			s.ContainerCallback(containercollection.PubSubEvent{}) // deleted
			return
		}
		if pod.Status.Phase == corev1.PodPending {
			s.podsScheduled.Store(true)
			s.ContainerCallback(containercollection.PubSubEvent{})
			return
		}
		if before, ok := old.(*corev1.Pod); !ok || !stdmaps.Equal(before.Labels, pod.Labels) || len(before.Spec.EphemeralContainers) != len(pod.Spec.EphemeralContainers) {
			s.ContainerCallback(containercollection.PubSubEvent{})
		}
	}
	_, _ = s.namespaces.Core().V1().Namespaces().Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		// A pod can arrive before its new namespace: it was dropped, so
		// prepare again.
		AddFunc: func(any) {
			s.podsScheduled.Store(true)
			s.ContainerCallback(containercollection.PubSubEvent{})
		},
		UpdateFunc: func(old, obj any) {
			before, ok1 := old.(*corev1.Namespace)
			after, ok2 := obj.(*corev1.Namespace)
			if !ok1 || !ok2 || !stdmaps.Equal(before.Labels, after.Labels) {
				s.ContainerCallback(containercollection.PubSubEvent{})
			}
		},
	})
	_, _ = s.pods.Core().V1().Pods().Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj any) { hint(nil, obj) },
		UpdateFunc: hint,
		DeleteFunc: func(any) { hint(nil, nil) },
	})
}

// Start is called after container discovery is running and before the generic
// dynamic watcher starts. Relisting repairs watch disconnections and re-resolves
// source profiles/selector labels. Failed snapshots never become an empty list.
func (s *Service) Start(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Close waits on s.done once s.cancel is set. If Start unwinds (a panic,
	// also in Subscribe below) after setting it but before the loop that
	// closes it is launched, close it here so Close still reports
	// AgentStopping and withdraws instead of timing out. The lock is released
	// by a defer for the same reason: a panic leaves s.mu free.
	cancelSet, loopStarted := false, false
	defer func() {
		if cancelSet && !loopStarted {
			close(s.done)
		}
	}()
	runCtx, exporterCtx, err := func() (context.Context, context.Context, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.cancel != nil || s.closed {
			return nil, nil, fmt.Errorf("sandbox service already started")
		}
		runCtx, cancel := context.WithCancel(ctx)
		s.cancel, cancelSet = cancel, true
		if now, err := bootClock(); err == nil {
			s.serviceStart = now
		} else {
			// Every container added later then keeps its pins.
			logger.L().Warning("sandbox policy: cannot read the boot clock; containers added later are treated as pre-existing", helpers.Error(err))
		}
		// The exporter outlives runCtx: verdicts reported while Close
		// withdraws enforcement must still reach the receivers.
		exporterCtx, stopExporter := context.WithCancel(context.WithoutCancel(ctx))
		s.stopExporter = stopExporter
		if s.options.Containers != nil {
			existing := s.options.Containers.Subscribe(s, containercollection.ContainerSelector{}, s.ContainerCallback)
			s.subscribed = true
			s.atStart = make(map[string]bool, len(existing))
			for _, c := range existing {
				if c != nil {
					s.atStart[c.Runtime.ContainerID] = true
				}
			}
		}
		return runCtx, exporterCtx, nil
	}()
	if err != nil {
		return err
	}
	go func() {
		if err := s.exporter.Run(exporterCtx); err != nil && !errors.Is(err, context.Canceled) {
			s.report(fmt.Errorf("sandbox verdict exporter: %w", err))
		}
	}()
	// The fence retirement consumer runs only with the active fence and
	// only when the chart names the request; it starts whether or not fence
	// adoption succeeded. Close joins it after cancelling runCtx. A dormant
	// fence starts none (Close then has nothing to join).
	if execFenceGate().Active {
		retireDone := make(chan struct{})
		s.mu.Lock()
		s.retireDone = retireDone
		s.mu.Unlock()
		go func() {
			defer close(retireDone)
			runFenceRetirement(runCtx, s)
		}()
	}
	// Like the exec exporter, it outlives runCtx: section verdicts reported
	// while Close withdraws enforcement must still reach the receivers.
	go func() {
		if err := s.sectionExporter.Run(exporterCtx); err != nil && !errors.Is(err, context.Canceled) {
			s.report(fmt.Errorf("sandbox section verdict exporter: %w", err))
		}
	}()
	go func() {
		if err := s.mappingExporter.Run(exporterCtx); err != nil && !errors.Is(err, context.Canceled) {
			s.report(fmt.Errorf("sandbox mapping verdict exporter: %w", err))
		}
	}()
	// It delivers each closed hour, and the open hours when the exporters stop.
	if s.fileWrites != nil {
		go s.fileWrites.Run(exporterCtx)
	}
	// Close's Stop must find the exporters started, or they drop their
	// queues instead of draining them.
	for _, started := range []<-chan struct{}{s.exporter.Started(), s.mappingExporter.Started(), s.sectionExporter.Started()} {
		select {
		case <-started:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if s.presence != nil {
		// Not waited for: podPresent reports unknown until it synced.
		s.presence.Start(runCtx.Done())
	}
	if s.pods != nil {
		s.pods.Start(runCtx.Done())
		s.namespaces.Start(runCtx.Done())
		// Bounded: the caches only add hints, refresh works without them.
		syncCtx, cancelSync := context.WithTimeout(runCtx, 10*time.Second)
		s.pods.WaitForCacheSync(syncCtx.Done())
		s.namespaces.WaitForCacheSync(syncCtx.Done())
		cancelSync()
	}
	// The NRI start gate registers once its preconditions hold (informers
	// synced among them). Nil unless EnableNRIStartGate ran. The shared
	// exec node starts first (S8a): a bind at StartContainer must not pay
	// its BPF load inside the runtime's NRI request timeout. A failed start
	// is reported; the binds then fail (Strict refused, Audit reported).
	if plugin := s.nriPlugin.Load(); plugin != nil {
		go func() {
			if s.nodeStarter != nil {
				if err := s.nodeStarter.StartNode(runCtx); err != nil {
					s.report(fmt.Errorf("start gate: the shared exec node did not start eagerly: %w", err))
				}
			}
			if err := plugin.Run(runCtx); err != nil {
				s.report(err)
			}
		}()
	}
	// The gate's connection reporting (label, metrics), or the removal of a
	// stale label with the gate off.
	s.startStartGateReporting(runCtx)
	// Restart survival: follow the own DaemonSet, so shutdown can tell an
	// uninstall from a restart without a read that an uninstall's removed
	// RBAC would refuse.
	if RestartPinRoot() != "" && s.options.Kubernetes != nil {
		watch, err := watchOwnDaemonSet(runCtx, s.options.Kubernetes, s.options.AgentNamespace, s.options.PodName)
		if err != nil {
			logger.L().Warning("sandbox restart survival: cannot follow the node-agent DaemonSet; shutdown reads it once", helpers.Error(err))
		}
		s.mu.Lock()
		s.dsWatch = watch
		s.mu.Unlock()
	}
	// Drain observed startup churn into the readiness barrier before handing
	// work to the background loop. Persistent churn stays explicitly NotReady.
drain:
	for attempt := 0; attempt < 4; attempt++ {
		s.refresh(runCtx)
		select {
		case <-s.wake:
			if attempt == 3 {
				select {
				case s.wake <- struct{}{}:
				default:
				}
			}
			continue
		default:
			break drain
		}
	}
	// After the first refresh, so the policies are listed. The redirect of an
	// earlier run kept running from its pins meanwhile.
	s.startGateway(runCtx)
	loopStarted = true
	go func() {
		defer close(s.done)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		telemetry := time.NewTicker(telemetryInterval)
		defer telemetry.Stop()
		for {
			var poll <-chan time.Time
			if s.podPolling {
				poll = time.After(podPollInterval)
			}
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				s.refresh(runCtx)
			case <-s.wake:
				s.refresh(runCtx)
			case <-poll:
				s.pollPods(runCtx)
			case now := <-telemetry.C:
				s.exportTelemetry(runCtx, now)
			}
		}
	}()
	return nil
}

// markPreExisting sets PreExisting on the bindings of the containers that
// may hold a previous run's pins. The signal is the collection snapshot at
// Start (atStart): a container in it is pre-existing. A container added
// later is new, unless its process started before the service did (a
// namespace filter re-admitting a running container): both are compared as
// time since boot (/proc/<pid>/stat starttime against CLOCK_BOOTTIME at
// Start), so a wall-clock step does not matter. A failed read, a container
// not found in the collection, or no service start time (before Start, or
// the boot clock unreadable) counts as pre-existing (keeps the pins).
func (s *Service) markPreExisting(bindings []sandboxpolicy.Binding) {
	if len(bindings) == 0 {
		return
	}
	started := s.processStart
	if started == nil {
		started = hostProcessStart
	}
	fresh := map[string]bool{}
	// Without a service start time nothing is known to be newer.
	if s.options.Containers != nil && s.serviceStart > 0 {
		s.options.Containers.ContainerRange(func(c *containercollection.Container) {
			if c == nil || s.atStart[c.Runtime.ContainerID] {
				return
			}
			at, err := started(c.Runtime.ContainerPID)
			if err != nil || at < s.serviceStart {
				return
			}
			fresh[c.Runtime.ContainerID] = true
		})
	}
	for i := range bindings {
		bindings[i].PreExisting = !fresh[bindings[i].ContainerID]
	}
}

func (s *Service) refresh(ctx context.Context) {
	s.hintMu.Lock()
	s.listingHints = make(map[policyRevision]struct{})
	s.matchedHint = false
	s.refreshFailed = false
	s.snapshotEpoch.Store(s.inputEpoch.Load())
	s.hintMu.Unlock()
	// Every refresh (about every 5 s): the fail-rate windows need a recent
	// sample, else the status is unknown.
	if r, ok := s.backend.(sandboxpolicy.RateReporter); ok {
		r.SampleRates(time.Now())
	}
	s.drainVerdictSummaries()
	// Prepare after a Pending-pod event, else at most every prepareInterval;
	// after a policy event, prepare once Refresh has loaded the policies.
	hasSlotPolicies := s.Controller.HasSlotPolicies()
	preparing := s.options.slotSections() && s.options.Kubernetes != nil
	if preparing && !hasSlotPolicies && s.hadSlotPolicies {
		// The last slot policy is gone: one preparation with no active
		// section clears the prepared sets (it never starts a gadget).
		if err := s.Controller.PrepareScheduled(ctx, nil); err != nil {
			s.report(fmt.Errorf("slot preparation: %w", err))
		}
	}
	s.hadSlotPolicies = hasSlotPolicies
	policyChanged := s.policyChanged.Swap(false)
	if preparing && hasSlotPolicies && (s.podsScheduled.Swap(false) || time.Since(s.lastPrepare) >= prepareInterval) {
		s.prepare(ctx)
	}
	// Every refresh, so a policy change also reaches the pod bindings: before
	// the container bindings change, and after, when they created a slot.
	s.bindPods(ctx)
	// Configuration and selected-runtime discovery share one commit barrier. A
	// candidate cannot report Ready between its relist and a failed binding list.
	// snapshot is the binding snapshot of this refresh, when it was complete.
	var snapshot []sandboxpolicy.Binding
	snapshotComplete := false
	// held counts the pending, unclaimed and missing containers of a partial
	// snapshot; it is known only when the snapshot was read (snapshotRead).
	held, snapshotRead := settleHold{}, false
	err := s.Controller.Refresh(ctx, func(ctx context.Context, selected func(sandboxpolicy.Binding) bool) ([]sandboxpolicy.Binding, error) {
		s.hintMu.Lock()
		for revision := range s.listingHints {
			if s.Controller.HasConfigurationVersion(revision.uid, revision.version) {
				s.matchedHint = true
			} else {
				s.onPolicyChange()
			}
		}
		s.listingHints = nil
		s.hintMu.Unlock()
		var bindings []sandboxpolicy.Binding
		var err error
		var view *prestartView
		if s.snapshot != nil {
			bindings, err = s.snapshot(ctx)
		} else {
			// The start gate's bindings made before start (S8a) are
			// correlated as Running ones; those the API now reports
			// Running or exited leave the registry, after the index below
			// holds them (resolveBinding reads the registry, then the index
			// again: one of them always has the binding).
			view = s.prestart.view(cgroupGoneFor(s.podCgroupID))
			if s.execFence != nil && s.execFence.Adopted() {
				census, censusErr := snapshotSelectedFenceBindings(ctx, s.options.Kubernetes, s.options.Containers, s.options.NodeName, selected, view)
				bindings, err = census.Members, censusErr
			} else {
				bindings, err = snapshotSelectedBindings(ctx, s.options.Kubernetes, s.options.Containers, s.options.NodeName, selected, view)
			}
		}
		s.markPreExisting(bindings)
		var pending *sandboxpolicy.BindingPendingError
		if errors.As(err, &pending) && bindings != nil {
			err = fmt.Errorf("sandbox binding snapshot partial: %w", err)
			held = settleHold{pending: pending.Containers, unclaimed: len(pending.Unclaimed), missing: len(pending.Missing)}
		} else if err != nil {
			return nil, fmt.Errorf("sandbox binding snapshot retained: %w", err)
		}
		snapshotRead = true
		// Publish exact correlation before native startup can emit its first verdict.
		// This cache is metadata, not an enforcement readiness or commit declaration.
		s.mu.Lock()
		next := make(map[string]sandboxpolicy.Binding, len(bindings))
		for _, b := range bindings {
			b.PodLabels = copyLabels(b.PodLabels)
			b.NamespaceLabels = copyLabels(b.NamespaceLabels)
			next[b.ContainerID] = b
		}
		if pending != nil {
			// The controller keeps the binding of a pending, unclaimed or
			// missing container: keep correlating its verdicts too.
			for id, b := range s.bindings {
				if _, ok := next[id]; ok {
					continue
				}
				if b, keep := pending.Keep(b); keep {
					next[id] = b
				}
			}
		}
		s.bindings = next
		s.cgroups = make(map[uint64]sandboxpolicy.Binding, len(next))
		for _, b := range next {
			s.cgroups[b.CgroupID] = b
		}
		s.mu.Unlock()
		if view != nil {
			s.prestart.remove(view.settled...)
		}
		snapshot, snapshotComplete = bindings, err == nil
		return bindings, err
	})
	s.hintMu.Lock()
	s.refreshFailed = err != nil
	// If listing failed, the binding callback never classified its hints.
	if len(s.listingHints) > 0 {
		s.onPolicyChange()
	} else if s.refreshFailed && s.matchedHint {
		s.queueRefresh()
	}
	s.listingHints = nil
	s.hintMu.Unlock()
	if err != nil {
		s.report(err)
	}
	// The policies were just loaded (the first ones, as at start) or changed:
	// prepare with them now, so each active policy has its slot before a pod
	// matches it, and the first instance start already has these slots.
	if preparing && (policyChanged || !hasSlotPolicies) && s.Controller.HasSlotPolicies() {
		s.prepare(ctx)
	}
	podsBound := s.bindPods(ctx)
	// Restart survival (see igbackend). It needs a complete binding snapshot
	// and every pod binding in place. Each section then settles on its own
	// when its bindings committed (SectionBackend.Settle): a failing binding
	// of another section or a failed status write does not hold it back.
	// The controller must also have accepted the snapshot and built every
	// binding's full plan (no policy error, no retiring binding): only then
	// does "no plan" mean "no policy".
	// The policy listing alone tells a gone policy: report it also on a
	// node that does not converge.
	s.reportAdoptedWithoutPolicy()
	// Past the settle deadline, a binding whose policies are all gone from
	// a complete listing is dropped without waiting for convergence.
	s.listPolicies()
	// While any container is pending, unclaimed or missing the snapshot is not
	// complete: restart survival is held back node-wide, even with every
	// policy Ready. The hold is logged when it starts or a count changes: a
	// warning when an unclaimed container holds it, else information (a
	// pending container is usual on every container start). A refresh that
	// did not read the snapshot (an error) changes nothing: the log is not
	// repeated when such an error flaps. It says adopted kernel bindings are
	// kept only while a section has some not yet settled.
	if snapshotRead {
		if held != s.settleHeld && held != (settleHold{}) {
			details := []helpers.IDetails{helpers.Int("pendingContainers", held.pending), helpers.Int("unclaimedContainers", held.unclaimed), helpers.Int("missingContainers", held.missing)}
			adopted := 0
			if reporter, ok := s.backend.(sandboxpolicy.AdoptionReporter); ok {
				adopted = len(reporter.Adopted())
			}
			if adopted > 0 {
				logSettleHold(held.unclaimed > 0, "sandbox restart survival: not settling while the binding snapshot is incomplete (containers not yet bound, claimed by no pod or missing from runtime discovery); adopted kernel bindings of sections not yet settled are kept",
					append(details, helpers.Int("adoptedSlots", adopted))...)
			} else {
				logSettleHold(held.unclaimed > 0, "sandbox binding snapshot incomplete (containers not yet bound, claimed by no pod or missing from runtime discovery); no adopted kernel binding waits for restart survival to settle",
					details...)
			}
		}
		s.settleHeld = held
	}
	if !snapshotComplete || !s.Controller.PlansComplete() || !podsBound {
		return
	}
	sections, isSections := s.backend.(*sandboxpolicy.SectionBackend)
	if isSections {
		sections.SnapshotComplete(snapshot)
	} else if err != nil {
		return // a single backend: only a converged refresh settles it
	}
	if settler, ok := s.backend.(sandboxpolicy.Settler); ok {
		if err := settler.Settle(ctx); err != nil {
			s.report(fmt.Errorf("sandbox restart survival: %w", err))
		}
	}
}

// prepare passes the containers of the node's scheduled pods to the slot
// preparation (Controller.PrepareScheduled).
func (s *Service) prepare(ctx context.Context) {
	s.lastPrepare = time.Now()
	scheduled, qos, started, err := s.scheduledPods(ctx)
	if err == nil {
		s.scheduled, s.qos, s.started = scheduled, qos, started
		err = s.Controller.PrepareScheduled(ctx, scheduled)
	}
	if err != nil {
		s.report(fmt.Errorf("slot preparation: %w", err))
	}
}

// readClusterCIDRs reads the clusterInternal sources at most every
// clusterCIDRsInterval. Refresh calls it only while an active policy names the
// class, after it loads the configuration and before it compiles, so the
// first compile of a new policy already has the class.
func (s *Service) readClusterCIDRs(ctx context.Context) (sandboxpolicy.ClusterCIDRs, bool) {
	if s.options.NetworkImageName == "" || s.options.Kubernetes == nil || time.Since(s.lastClusterCIDRs) < clusterCIDRsInterval {
		return sandboxpolicy.ClusterCIDRs{}, false
	}
	s.lastClusterCIDRs = time.Now()
	cidrs, err := s.clusterCIDRs.Read(ctx, s.options.Kubernetes)
	if err != nil {
		logger.L().Warning("sandbox clusterInternal class: read failed", helpers.Error(err))
	}
	return cidrs, true
}

// bindPods binds the pod cgroup of every scheduled pod that has a pod plan
// (see Controller.PodPlans) and unbinds the others. It reads the node's pods
// from the informer cache and makes no API call. A pod whose cgroup does not
// exist yet sets podPolling, so it is checked again soon, for up to
// prepareInterval after it was first seen.
// It reports whether every pod binding is in place (true with no pod work).
func (s *Service) bindPods(ctx context.Context) bool {
	if _, ok := s.backend.(sandboxpolicy.PodBinder); !ok || s.Controller == nil {
		return true
	}
	// No available section binds pod cgroups: no pod work.
	if sections, isSections := s.backend.(*sandboxpolicy.SectionBackend); isSections && !sections.BindsPods() {
		return true
	}
	s.podPolling = false // set again below when a pod cgroup is missing
	if gate := s.gate.Load(); gate != nil {
		return s.bindGatePods(ctx, gate)
	}
	scheduled, qos, started := s.scheduled, s.qos, s.started
	if s.pods != nil {
		var err error
		if scheduled, qos, started, err = s.scheduledPods(ctx); err != nil {
			s.report(fmt.Errorf("pod binding: %w", err))
			return false
		}
	}
	plans, ok := s.Controller.PodPlans(scheduled)
	if !ok {
		s.podPlans = nil
		return false // the policies are not known: keep the pod bindings
	}
	s.podPods, s.podQoS, s.podStarted, s.podPlans = scheduled, qos, started, plans
	s.podPollErr = ""
	return s.bindPodPlans(ctx, scheduled, qos, started, plans, false)
}

// pollPods checks again for the pod cgroups that were missing. It reuses the
// pods and plans of the last bindPods, so the 50 ms poll does not list pods
// and compile policies.
func (s *Service) pollPods(ctx context.Context) {
	s.podPolling = false
	if s.podPlans == nil {
		return
	}
	s.bindPodPlans(ctx, s.podPods, s.podQoS, s.podStarted, s.podPlans, true)
}

// bindPodPlans reports whether every pod binding is in place: no error and
// no pod cgroup still awaited.
func (s *Service) bindPodPlans(ctx context.Context, scheduled []sandboxpolicy.Binding, qos map[types.UID]corev1.PodQOSClass, apiStarted map[types.UID]bool, known map[types.UID]sandboxpolicy.Plan, poll bool) bool {
	gate := s.gate.Load()
	unlock := func() {}
	if gate != nil {
		// From the pod cgroup lookup to afterBind, no pod gate worker writes
		// (podGate.writeMu): a release or a new sandbox's mark decided
		// meanwhile is written after this snapshot, never under it.
		gate.lockRefresh()
		unlock = sync.OnceFunc(gate.unlockRefresh)
		defer unlock()
	}
	binder := s.backend.(sandboxpolicy.PodBinder)
	plans := make(map[types.UID]sandboxpolicy.Plan, len(known))
	for k, v := range known {
		plans[k] = v
	}
	var pods []sandboxpolicy.PodBinding
	now := time.Now()
	firstSeen := map[types.UID]time.Time{}
	// unresolved: a pod with a plan whose cgroup was not found; its pod
	// binding is not in place, so restart survival does not settle.
	polling, unresolved := false, false
	if len(plans) > 0 {
		layout, known, containerCgroups, started, containerPaths := s.podCgroupLayout()
		for _, c := range scheduled {
			plan, ok := plans[c.PodUID]
			if !ok {
				continue
			}
			delete(plans, c.PodUID)
			seen, ok := s.podFirstSeen[c.PodUID]
			if !ok {
				seen = now
			}
			firstSeen[c.PodUID] = seen
			path := layout.path(c.PodUID, qos[c.PodUID])
			if !known || path == "" || s.podCgroupID == nil {
				unresolved = true
				continue
			}
			id, err := s.podCgroupID(path)
			if err != nil || id == 0 {
				polling = polling || now.Sub(seen) < prepareInterval
				// A cgroup that does not exist holds no binding; a
				// failed lookup of one that may exist is unresolved.
				unresolved = unresolved || (err != nil && !errors.Is(err, fs.ErrNotExist))
				continue
			}
			// A runtime that runs the container in the pod cgroup itself:
			// the container binding owns it.
			if containerCgroups[id] {
				continue
			}
			pods = append(pods, sandboxpolicy.PodBinding{PodUID: c.PodUID, Namespace: c.Namespace, PodName: c.PodName, CgroupID: id, CgroupPath: path, Plan: plan,
				ContainersStarted: started[c.PodUID] || apiStarted[c.PodUID] || underPod(containerPaths, path)})
		}
	}
	s.podFirstSeen, s.podPolling = firstSeen, polling
	if gate != nil {
		// The gate writes the index (bindGatePodPlans): it keeps the
		// bindings this batch leaves out but the backend still holds.
		bound := s.bindGatePodPlans(ctx, gate, pods, apiStarted, poll)
		// The reclassification awaits pod gate workers, which write under
		// writeMu shared: it runs after the exclusive section (Copilot #1176
		// 4792357705, review b M3).
		unlock()
		s.reclassifyNRIPods(ctx, pods, poll)
		return bound && !polling && !unresolved
	}
	podCgroups := make(map[uint64]sandboxpolicy.Binding, len(pods))
	for _, p := range pods {
		podCgroups[p.CgroupID] = sandboxpolicy.Binding{CgroupID: p.CgroupID, CgroupPath: p.CgroupPath, PodUID: p.PodUID, Namespace: p.Namespace, PodName: p.PodName}
	}
	s.mu.Lock()
	s.podCgroups = podCgroups
	s.mu.Unlock()
	if err := binder.BindPods(ctx, pods); err != nil {
		// The poll runs every 50 ms: report a repeated error once.
		if !poll || err.Error() != s.podPollErr {
			s.report(fmt.Errorf("pod binding: %w", err))
		}
		if poll {
			s.podPollErr = err.Error()
		}
		// A section backend tracks the failure per section (a failed
		// section does not settle); other backends do not.
		if _, tracked := s.backend.(*sandboxpolicy.SectionBackend); !tracked {
			return false
		}
	}
	return !polling && !unresolved
}

// enableStartGate turns the start gate on (default off: main's behaviour).
// It wires the backend's start gate rules, the cgroup-gone proof by cgroup
// ID (open_by_handle_at on the host's cgroup v2 root, through sys), and the
// pod gate that the refresh merges and that the NRI handlers (S5) call.
// The proof must pass its self-test first (CAP_DAC_READ_SEARCH, and a live
// cgroup's handle opens); on any failure nothing changes and the gate stays
// off (S2 review v1 #8, S3 review v1 #3). It runs once: a second call is an
// error. S5 must call it before Start launches the refresh loop, so no
// refresh runs between the backend's rules and the pod gate. ctx bounds the
// pod gate's workers; Close stops them. Nothing calls it before S5, and S5
// only behind the build constant (design §9) and, since S9, the
// sandboxPolicyStartGateEnabled key (EnableNRIStartGate).
func (s *Service) enableStartGate(ctx context.Context, sys handleSyscalls) error {
	if !s.gateEnabling.CompareAndSwap(false, true) {
		return fmt.Errorf("start gate: already enabled")
	}
	s.mu.Lock()
	started := s.cancel != nil || s.closed
	s.mu.Unlock()
	if started {
		// A refresh already running would bind with main's unsequenced
		// BindPods while the backend's start gate rules are on (S3 review
		// v2 N6).
		s.gateEnabling.Store(false)
		return fmt.Errorf("start gate: the refresh loop has started; enable the gate before Start")
	}
	backend, ok := s.backend.(gateBackend)
	if !ok {
		s.gateEnabling.Store(false)
		return fmt.Errorf("start gate: the backend has no pod gate")
	}
	checker, err := newCgroupGoneChecker(filepath.Join(host.HostRoot, "sys/fs/cgroup"), sys)
	if err == nil {
		if err = checker.selfTest(); err != nil {
			_ = sys.close(checker.rootFD)
		}
	}
	if err != nil {
		s.gateEnabling.Store(false)
		return fmt.Errorf("start gate: %w", err)
	}
	backend.SetCgroupGone(checker.gone)
	backend.SetStartGate(true)
	gate := newPodGate(ctx, backend, checker.gone)
	gate.notePath = checker.notePath
	s.gate.Store(gate)
	return nil
}

// bindGatePods is bindPods with the start gate on. The pod list is read
// seqlock-style (CaptureInputs) and the plans come with their snapshot's
// configSeq (PodPlansAt): together the sequence of this classification
// (design §3). The poll reuses it, older by then: a same-plan bind is
// sequence-neutral, any other write it carries is refused.
func (s *Service) bindGatePods(ctx context.Context, gate *podGate) bool {
	type podList struct {
		scheduled []sandboxpolicy.Binding
		qos       map[types.UID]corev1.PodQOSClass
		started   map[types.UID]bool
		err       error
	}
	got, epoch := sandboxpolicy.CaptureInputs(s.inputEpoch.Load, func() podList {
		scheduled, qos, started, err := s.scheduledPods(ctx)
		return podList{scheduled, qos, started, err}
	})
	if got.err != nil {
		s.report(fmt.Errorf("pod binding: %w", got.err))
		return false
	}
	// The cgroup-gone proof is I/O: before the plans, outside every lock.
	gate.prune()
	plans, configSeq, ok := s.Controller.PodPlansAt(got.scheduled)
	if !ok {
		s.podPlans, s.podSeq = nil, nil
		return false // the policies are not known: keep the pod bindings
	}
	seq := sandboxpolicy.Seq{Config: configSeq, Input: epoch}
	s.podPods, s.podQoS, s.podStarted, s.podPlans, s.podSeq = got.scheduled, got.qos, got.started, plans, &seq
	s.podPollErr = ""
	bound := s.bindPodPlans(ctx, got.scheduled, got.qos, got.started, plans, false)
	s.unmarkDeselected(ctx, gate, got.scheduled, plans, epoch)
	return bound
}

// unmarkDeselected unmarks the pods a refresh bound before that are still
// scheduled and now authoritatively Unselected: their last policy was
// deleted, disabled, or no longer selects them (owner batch 8, Copilot
// #1165 4790513686; supersedes design §5's keep-until-gone for this case).
// Each such pod is classified (ClassifyPod) from this refresh's own pod list
// at its input epoch, so the unmark carries the sequence of the data that
// decided it. Only PodUnselected, or PodSelected with no pod-bindable
// section (exec or http policies only) and no unexpressible shape, unmarks:
// a pod with a plan (or an empty one: incomplete input) is not looked at,
// Unknown keeps the binding, and a pod missing from the pod list (an
// informer miss) is never classified. The
// unmarks are queued on the pods' workers (podGate.unmarkDeselected) and
// not awaited.
func (s *Service) unmarkDeselected(ctx context.Context, gate *podGate, scheduled []sandboxpolicy.Binding, plans map[types.UID]sandboxpolicy.Plan, epoch uint64) {
	candidates := gate.deselectCandidates()
	if len(candidates) == 0 {
		return
	}
	type pod struct {
		ref   sandboxpolicy.NRIPod
		facts sandboxpolicy.PodFacts
		// mirror is the API UID the facts came from (the mirror pod's for
		// a static pod).
		mirror types.UID
	}
	// A static pod joined under its NRI (kubelet) UID is listed as its
	// mirror pod, under the API UID (Copilot #1165 4797461161). Only a
	// mirror pod with the static pod's own namespace and name (from the NRI
	// payload), the only one on this node to name its kubelet UID, stands
	// for it: any API pod can carry the mirror annotation (rev-b review of
	// round 6, HIGH).
	listed := map[types.UID]bool{}
	for _, b := range scheduled {
		listed[b.PodUID] = true
	}
	var static map[types.UID]types.UID // API UID -> kubelet UID
	for uid, id := range candidates {
		if !listed[uid] && id.Name != "" && id.Static {
			static = s.staticPodMirrors(ctx, candidates, epoch, false)
			break
		}
	}
	pods := map[types.UID]*pod{}
	var order []types.UID
	for _, b := range scheduled {
		if _, planned := plans[b.PodUID]; planned {
			continue
		}
		uid := b.PodUID
		if _, candidate := candidates[uid]; !candidate {
			if uid = static[b.PodUID]; uid == "" {
				continue
			}
		}
		p := pods[uid]
		if p == nil {
			p = &pod{ref: sandboxpolicy.NRIPod{UID: uid, Namespace: b.Namespace, Name: b.PodName},
				facts: sandboxpolicy.PodFacts{UID: b.PodUID, Labels: b.PodLabels, NamespaceLabels: b.NamespaceLabels}, mirror: b.PodUID}
			if uid != b.PodUID {
				// Classified as ClassifyPod classifies a static pod: from
				// its mirror pod, which names the kubelet UID.
				p.ref.Annotations = map[string]string{sandboxpolicy.ConfigSourceAnnotation: "file"}
				p.facts.Annotations = map[string]string{corev1.MirrorPodAnnotationKey: string(uid)}
			}
			pods[uid] = p
			order = append(order, uid)
		}
		p.facts.Containers = append(p.facts.Containers, sandboxpolicy.PodContainer{Name: b.ContainerName, Kind: b.Kind})
	}
	// recheck: the static pods to unmark through a mirror claim, by kubelet
	// UID, with their mirror pod and sequence.
	type recheck struct {
		mirror types.UID
		seq    sandboxpolicy.Seq
	}
	rechecks := map[types.UID]recheck{}
	for _, uid := range order {
		p := pods[uid]
		c := s.Controller.ClassifyPod(ctx, sandboxpolicy.ClassifyRequest{Pod: p.ref}, sandboxpolicy.PodSource{
			// The data is this refresh's capture, read at epoch.
			InputEpoch: func() uint64 { return epoch },
			Lookup: func(namespace, name string) (sandboxpolicy.PodFacts, bool) {
				return p.facts, namespace == p.ref.Namespace && name == p.ref.Name
			},
		})
		// Selected and wanting no pod mark (noPodSections: no pod-bindable
		// section, and not Strict or with no shape; Copilot #1165
		// 4796605589; owner batch 18, rev-b HIGH-1): no pod binding is
		// wanted any more. The reclassification uses the same rule.
		if (c.Class == sandboxpolicy.PodUnselected && !c.Exempt) || noPodSections(c) {
			// An NRI-marked pod whose unmark keeps failing, for this
			// outcome, waits for the reclassification's backoff on this
			// path too (Copilot #1178 4792364036), across unchanged
			// refreshes (CodeRabbit #1178 4811231571). An Unselected
			// outcome's key is unselectedKey.
			if n := s.nriGate; n != nil && n.backingOff(uid, outcomeKey(c)) {
				continue
			}
			if p.mirror != uid {
				rechecks[uid] = recheck{mirror: p.mirror, seq: c.Seq}
				continue
			}
			gate.unmarkDeselected(uid, c.Seq)
		}
	}
	if len(rechecks) == 0 {
		return
	}
	// A static pod's mirror claim may be up to mirrorCacheTTL old: before
	// its unmark it is read again, uncached, and must still be the only
	// claim (CodeRabbit #1165 4806793402). One uncached read serves every
	// static pod of this refresh.
	ids := make(map[types.UID]nriIdentity, len(rechecks))
	for uid := range rechecks {
		ids[uid] = candidates[uid]
	}
	fresh := s.staticPodMirrors(ctx, ids, epoch, true)
	for uid, r := range rechecks {
		if fresh[r.mirror] == uid {
			gate.unmarkDeselected(uid, r.seq)
		}
	}
}

// staticPodMirrors maps the mirror pod (API UID) of each NRI candidate that
// the NRI payload marks static (gateSandbox.Static) to the candidate's
// kubelet UID. A mirror pod counts only
// when its kubernetes.io/config.mirror names the candidate, it is on this
// node, its namespace and name are the candidate's NRI ones, and no other
// API pod names that kubelet UID: a claim by any other pod, or more than one
// claim, maps nothing (no unmark: fail-closed). The mirror annotations are
// read at most once per input epoch and mirrorCacheTTL (mirrorCache):
// without the informer that is an
// API List. A failed read maps nothing.
// fresh bypasses the cache (an unmark's final check).
func (s *Service) staticPodMirrors(ctx context.Context, candidates map[types.UID]nriIdentity, epoch uint64, fresh bool) map[types.UID]types.UID {
	// As the NRI path: the pod is looked up by the runtime's own namespace
	// and name, and only then is its annotation checked.
	byName := map[nriIdentity]*corev1.Pod{} // by namespace and name (Static unset)
	claims := map[types.UID]int{}
	for _, pod := range s.mirrorPods(ctx, epoch, fresh) {
		byName[nriIdentity{Namespace: pod.Namespace, Name: pod.Name}] = pod
		claims[types.UID(pod.Annotations[corev1.MirrorPodAnnotationKey])]++
	}
	out := map[types.UID]types.UID{}
	for uid, id := range candidates {
		// Only a pod the NRI payload says is static has a mirror pod.
		if id.Name == "" || !id.Static {
			continue
		}
		pod := byName[nriIdentity{Namespace: id.Namespace, Name: id.Name}]
		if pod == nil || types.UID(pod.Annotations[corev1.MirrorPodAnnotationKey]) != uid || claims[uid] != 1 {
			continue
		}
		out[pod.UID] = uid
	}
	return out
}

// mirrorCacheTTL bounds how long mirrorPods reuses a read at one input
// epoch: an update that only adds or removes a mirror annotation does not
// bump the epoch (Copilot #1165 4797976726), so a stale duplicate claim
// would otherwise block a deselection until an unrelated bump.
const mirrorCacheTTL = time.Minute

// mirrorNow is mirrorPods' clock (replaced in tests).
var mirrorNow = time.Now

// mirrorPods are the pods of this node that carry a mirror annotation, read
// at most once per input epoch and mirrorCacheTTL.
func (s *Service) mirrorPods(ctx context.Context, epoch uint64, fresh bool) []*corev1.Pod {
	now := mirrorNow()
	if !fresh && s.mirrorCache.ok && s.mirrorCache.epoch == epoch && now.Sub(s.mirrorCache.at) < mirrorCacheTTL {
		return s.mirrorCache.pods
	}
	var pods []*corev1.Pod
	switch {
	case s.pods != nil:
		listed, err := s.pods.Core().V1().Pods().Lister().List(labels.Everything())
		if err != nil {
			return nil
		}
		pods = listed
	case s.options.Kubernetes != nil && s.options.NodeName != "":
		list, err := s.options.Kubernetes.CoreV1().Pods("").List(ctx, metav1.ListOptions{FieldSelector: fields.OneTermEqualSelector("spec.nodeName", s.options.NodeName).String()})
		if err != nil {
			return nil
		}
		for i := range list.Items {
			pods = append(pods, &list.Items[i])
		}
	default:
		return nil
	}
	var out []*corev1.Pod
	for _, pod := range pods {
		if pod.Spec.NodeName == s.options.NodeName && pod.Annotations[corev1.MirrorPodAnnotationKey] != "" {
			out = append(out, pod)
		}
	}
	s.mirrorCache.epoch, s.mirrorCache.pods, s.mirrorCache.ok, s.mirrorCache.at = epoch, out, true, now
	return out
}

// bindGatePodPlans is the start gate's end of bindPodPlans: it merges the
// NRI-joined pods into pods (podGate.merge) and calls BindPodsAt with the
// sequence of the last bindPods. It reports whether the call succeeded.
func (s *Service) bindGatePodPlans(ctx context.Context, gate *podGate, pods []sandboxpolicy.PodBinding, apiStarted map[types.UID]bool, poll bool) bool {
	if s.podSeq == nil {
		return false // the gate was turned on after the last bindPods
	}
	seq := *s.podSeq
	_, _, _, started, containerPaths := s.podCgroupLayout()
	pods, releases := gate.merge(pods, seq, func(uid types.UID, path string) bool {
		return started[uid] || apiStarted[uid] || underPod(containerPaths, path)
	})
	podCgroups := make(map[uint64]sandboxpolicy.Binding, len(pods))
	for _, p := range pods {
		podCgroups[p.CgroupID] = sandboxpolicy.Binding{CgroupID: p.CgroupID, CgroupPath: p.CgroupPath, PodUID: p.PodUID, Namespace: p.Namespace, PodName: p.PodName}
		// Every record S2 holds was written with one of these paths, or
		// a join's: the gone proof's live veto (S3 review v2 N2).
		if gate.notePath != nil && p.CgroupID != 0 && p.CgroupPath != "" {
			gate.notePath(p.CgroupID, p.CgroupPath)
		}
	}
	// A binding this batch leaves out (a pod the refresh misses, an older
	// NRI mark) stays in the backend until an accepted unmark, a release or
	// the gone proof: its verdicts keep their pod (Copilot #1165
	// 4796305772).
	retained := gate.retainedBindings()
	s.mu.Lock()
	for id, r := range retained {
		if _, ok := podCgroups[id]; ok {
			continue
		}
		if b, ok := s.podCgroups[id]; ok && b.PodUID == r.PodUID {
			podCgroups[id] = b
		} else if r.Namespace != "" {
			podCgroups[id] = r
		}
	}
	s.podCgroups = podCgroups
	s.mu.Unlock()
	if n := s.nriGate; n != nil {
		// Before the write: the held answer counts a Strict plan from
		// the moment it may be in force (Copilot #1176 4799235745).
		n.noteRefreshStrict(pods, seq)
	}
	// A hold refuses its last read-back while this write runs: it may
	// replace a pod's mark and then block on another (PR #1231 Copilot
	// 4811942032).
	err := func() error {
		gate.beginWrites(pods)
		// Deferred, so they run on a panic too, last in first out:
		// afterBind counts the commit before endWrites ends the write, so
		// a hold never sees neither. Whatever err says: an
		// ErrStaleSequence never means nothing changed.
		defer gate.endWrites(pods)
		defer gate.afterBind(pods, releases)
		return gate.backend.BindPodsAt(ctx, pods, seq)
	}()
	if err == nil {
		return true
	}
	if !poll || err.Error() != s.podPollErr {
		s.report(fmt.Errorf("pod binding: %w", err))
	}
	if poll {
		s.podPollErr = err.Error()
	}
	// The section backend tracks the failure per section (a stale write
	// alone does not hold its Settle back).
	return true
}

// reclassifyNRIPods reclassifies the NRI-marked pods that a refresh's
// bindPodPlans did not send with a plan (pods, before the merge): one the
// API never lists (S3 review v1 LOW 7), and one it lists with no plan, such
// as a pod its policy no longer selects, which only reclassification
// unmarks (S5 review v2 N1). The poll never reclassifies.
//
// It runs after the bind, outside writeMu (Copilot #1176 4792357705): its
// marks and unmarks are pod gate jobs, which take writeMu shared, and it
// awaits them. The bind does not need it first: merge leaves out an NRI
// entry whose plan is older than the refresh's sequence (missing never
// removes a start gate record), and every write the reclassification makes
// is at its own classification's sequence, read after the refresh's, so
// never older than the bind's.
func (s *Service) reclassifyNRIPods(ctx context.Context, pods []sandboxpolicy.PodBinding, poll bool) {
	n := s.nriGate
	if n == nil || poll || s.podSeq == nil {
		return
	}
	// Only a pod listed with a plan is bound (true). A keep entry (Plan{},
	// no policy) is held (false): it is still reclassified, which may raise
	// its mark to Strict, never unmark or lower it (rev-b MEDIUM-3: during a
	// binding error the listing's inputs can lag a new Strict policy).
	bound := make(map[types.UID]bool, len(pods))
	for _, p := range pods {
		bound[p.PodUID] = bound[p.PodUID] || len(p.Plan.Policies) > 0
	}
	n.reclassifyUnbound(ctx, bound, *s.podSeq)
}

// reportAdoptedWithoutPolicy reports the kernel bindings of the previous
// node-agent run whose policy is gone (restart survival). No policy status
// carries them, so the node reports them: a metric per section, and a warning
// when the count changes. At the settle deadline the section drops them.
func (s *Service) reportAdoptedWithoutPolicy() {
	counts, ok := s.Controller.AdoptedWithoutPolicy()
	if !ok {
		return
	}
	for section := range s.adoptedWithoutPolicy {
		if _, still := counts[section]; !still {
			counts[section] = 0
		}
	}
	for section, n := range counts {
		if s.adoptedWithoutPolicy[section] == n {
			continue
		}
		if n > 0 {
			logger.L().Warning("sandbox restart survival: adopted kernel bindings enforce a policy that no longer exists; they keep enforcing until the section settles",
				helpers.String("section", section), helpers.Int("bindings", n))
		}
		if s.options.Metrics != nil {
			s.options.Metrics.SetSandboxPolicyAdoptedWithoutPolicy(section, n)
		}
	}
	s.adoptedWithoutPolicy = counts
}

// policyLister is a section owner that drops, past the settle deadline,
// the adopted bindings whose policies left the listing (igbackend).
type policyLister interface {
	PoliciesListed(uids, names map[string]bool) error
}

// listPolicies gives each section owner the last complete policy listing.
// A failed listing gives nothing: no policy is read as gone.
func (s *Service) listPolicies() {
	uids, names, ok := s.Controller.ListedPolicies()
	if !ok {
		return
	}
	s.mu.RLock()
	owners := make(map[string]sectionOwner, len(s.sectionOwners))
	for name, o := range s.sectionOwners {
		owners[name] = o
	}
	s.mu.RUnlock()
	for name, o := range owners {
		if l, ok := o.(policyLister); ok {
			if err := l.PoliciesListed(uids, names); err != nil {
				s.report(fmt.Errorf("sandbox %s restart settle: %w", name, err))
			}
		}
	}
}

// scheduledPods returns the containers and QoS classes of the node's pods (see
// ScheduledContainers), from the informer caches when there are informers.
func (s *Service) scheduledPods(ctx context.Context) ([]sandboxpolicy.Binding, map[types.UID]corev1.PodQOSClass, map[types.UID]bool, error) {
	if s.pods == nil {
		return ScheduledContainers(ctx, s.options.Kubernetes, s.options.NodeName)
	}
	pods, err := s.pods.Core().V1().Pods().Lister().List(labels.Everything())
	if err != nil {
		return nil, nil, nil, err
	}
	namespaces, err := s.namespaces.Core().V1().Namespaces().Lister().List(labels.Everything())
	if err != nil {
		return nil, nil, nil, err
	}
	namespaceLabels := make(map[string]map[string]string, len(namespaces))
	for _, ns := range namespaces {
		namespaceLabels[ns.Name] = ns.Labels
	}
	scheduled, qos, started := scheduledContainers(pods, namespaceLabels, s.options.NodeName)
	return scheduled, qos, started, nil
}

// podCgroupLayout reads the pod cgroup layout from a running pod container,
// and returns the cgroup IDs of the running containers.
func (s *Service) podCgroupLayout() (podCgroupLayout, bool, map[uint64]bool, map[types.UID]bool, []string) {
	var layout podCgroupLayout
	found := false
	cgroups := map[uint64]bool{}
	// The pods with a container that exists, by pod UID and by cgroup path
	// (a container whose pod UID is not enriched yet). The collection drops
	// pause containers. Together with the pod's API status this is a
	// snapshot: a container created after it is not seen until the next
	// call (see sandboxpolicy.PodBinding).
	started := map[types.UID]bool{}
	var paths []string
	if s.options.Containers == nil {
		return layout, false, cgroups, started, paths
	}
	s.options.Containers.ContainerRange(func(c *containercollection.Container) {
		if c == nil {
			return
		}
		cgroups[c.CgroupID] = true
		if c.K8s.PodUID != "" {
			started[types.UID(c.K8s.PodUID)] = true
		}
		if c.CgroupV2 != "" {
			paths = append(paths, c.CgroupV2)
		}
		if !found {
			layout, found = learnPodCgroupLayout(c.CgroupV2, types.UID(c.K8s.PodUID))
		}
	})
	return layout, found, cgroups, started, paths
}

// underPod reports whether a container cgroup path lies under the pod cgroup
// path. Both come from the same host view; the container path may carry a
// longer prefix, so the pod path is matched as a path segment sequence.
func underPod(containerPaths []string, podPath string) bool {
	pod := "/" + strings.Trim(podPath, "/") + "/"
	if pod == "//" {
		return false
	}
	for _, p := range containerPaths {
		if strings.Contains(p+"/", pod) && !strings.HasSuffix(strings.TrimRight(p, "/")+"/", pod) {
			return true
		}
	}
	return false
}

// ContainerCallback is deliberately nonblocking: event delivery must never hold
// discovery locks while a gadget is loading or Kubernetes is unavailable.
func (s *Service) ContainerCallback(ev containercollection.PubSubEvent) {
	// An execve inside a container (the host included) changes no input,
	// and busy nodes publish one every few hundred milliseconds.
	if ev.Type == containercollection.EventTypeExecContainer {
		return
	}
	s.skipMeshProxy(ev)
	s.invalidateInputs()
}

// onPolicyChange invalidates the inputs after a policy change. A policy change
// can need new slots: the next refresh prepares after it loads the new policies.
func (s *Service) onPolicyChange() {
	s.policyChanged.Store(true)
	s.invalidateInputs()
}

func (s *Service) invalidateInputs() {
	s.inputEpoch.Add(1)
	s.queueRefresh()
	if manager := s.gateway.Load(); manager != nil {
		manager.Kick()
	}
}

func (s *Service) queueRefresh() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Service) resolveBinding(v sandboxpolicy.Verdict) (sandboxpolicy.Binding, bool) {
	matches := func(b sandboxpolicy.Binding) bool {
		return b.CgroupID == v.CgroupID && b.PodUID == v.PodUID && b.PID == v.BindingPID && b.MountNamespace == v.MountNamespace
	}
	s.mu.RLock()
	b, ok := s.bindings[v.ContainerID]
	s.mu.RUnlock()
	if ok && matches(b) {
		return b, true
	}
	// A container bound at StartContainer (S8a) runs, and its exec verdicts
	// arrive, before a refresh indexes it: the start gate's registry
	// resolves it, with the same identity check. s.mu is released first.
	if p, found := s.prestart.lookup(prestartKey(sandboxpolicy.Binding{Runtime: execStartRuntime, ContainerID: v.ContainerID})); found && matches(p) {
		return p, true
	}
	// A refresh may have indexed it and left the registry between the two
	// reads (it indexes first, then removes): read the index again.
	s.mu.RLock()
	b, ok = s.bindings[v.ContainerID]
	s.mu.RUnlock()
	return b, ok && matches(b)
}

// resolveCgroup finds the container or pod binding of a section verdict.
func (s *Service) resolveCgroup(id uint64) (sandboxpolicy.Binding, bool) {
	s.mu.RLock()
	b, ok := s.cgroups[id]
	if !ok {
		b, ok = s.podCgroups[id]
	}
	s.mu.RUnlock()
	if ok {
		return b, true
	}
	// A container bound at StartContainer (S8a), before a refresh indexes it;
	// then the index again (a refresh indexes before it removes it).
	if p, found := s.prestart.byCgroup(id); found {
		return p, true
	}
	s.mu.RLock()
	b, ok = s.cgroups[id]
	if !ok {
		b, ok = s.podCgroups[id]
	}
	s.mu.RUnlock()
	if ok {
		return b, true
	}
	// A gate worker may bind a joined pod before a refresh indexes it
	// (Copilot #1165 4799124622): the gate's own identities resolve it.
	// s.mu is released first: the gate's lock is never taken under it.
	if gate := s.gate.Load(); gate != nil {
		return gate.bindingFor(id)
	}
	return sandboxpolicy.Binding{}, false
}

// sectionOwner is a node-wide section backend (igbackend's node owner).
type sectionOwner interface {
	SlotPolicies(generation uint64, slot uint32) ([]sandboxpolicy.CompiledPolicy, bool)
	VerdictStats() igbackend.VerdictStats
}

func (s *Service) slotPolicies(section string, generation uint64, slot uint32) ([]sandboxpolicy.CompiledPolicy, bool) {
	s.mu.RLock()
	owner := s.sectionOwners[section]
	s.mu.RUnlock()
	if owner == nil {
		return nil, false
	}
	return owner.SlotPolicies(generation, slot)
}

// reportSection is the gadgets' SectionReporter. A full queue is counted in
// SectionExporterStats.Dropped.
func (s *Service) reportSection(event sandboxpolicy.SectionEvent) {
	_ = s.sectionExporter.ReportSection(context.Background(), event)
}

// summaryDrainer is a section owner that drains its lost-verdict summaries.
type summaryDrainer interface {
	DrainVerdictSummaries() ([]sandboxpolicy.VerdictSummary, error)
}

// drainVerdictSummaries logs one record per summary of denies the kernel
// could not report, and gives it to the receivers that take summaries
// (synchronously: a receiver must not block). Best effort: a drain error (an
// instance without the map, or stopping) is logged once while it repeats;
// the rate_limited and dropped counters keep the number.
func (s *Service) drainVerdictSummaries() {
	s.mu.RLock()
	owners := s.sectionOwners
	s.mu.RUnlock()
	for section, owner := range owners {
		d, ok := owner.(summaryDrainer)
		if !ok {
			continue
		}
		summaries, err := d.DrainVerdictSummaries()
		// One warning per section while the same error repeats; a drain
		// that succeeds again resets it.
		if err == nil {
			s.summaryErrors.Delete(section)
		} else if last, _ := s.summaryErrors.Swap(section, err.Error()); last != err.Error() {
			logger.L().Warning("sandbox "+section+" verdict summaries: drain failed", helpers.Error(err))
		}
		for _, sum := range summaries {
			delivered := 0
			if s.sectionExporter != nil {
				sum, delivered = s.sectionExporter.ReportVerdictSummary(sum)
			}
			logger.L().Info("sandbox "+sum.Section+" verdict summary", helpers.String("rule", sum.Rule), helpers.String("mode", string(sum.Mode)),
				helpers.String("hook", sum.Hook), helpers.String("detail", sum.Detail), helpers.String("firstComm", sum.FirstComm), helpers.Int("firstPid", int(sum.FirstPID)),
				helpers.String("lastComm", sum.LastComm), helpers.Int("lastPid", int(sum.LastPID)), helpers.String("cgroup", strconv.FormatUint(sum.CgroupID, 10)),
				helpers.String("count", strconv.FormatUint(sum.Count, 10)), helpers.String("reason", sum.Reason),
				helpers.String("first", sum.First.UTC().Format(time.RFC3339Nano)), helpers.String("last", sum.Last.UTC().Format(time.RFC3339Nano)),
				helpers.Int("slot", int(sum.Slot)), helpers.String("generation", strconv.FormatUint(sum.Generation, 10)),
				helpers.String("container", sum.Binding.ContainerID), helpers.Int("receivers", delivered))
		}
	}
}

// SectionExporterStats is the telemetry loss of the section verdict queue.
func (s *Service) SectionExporterStats() sandboxpolicy.ExporterStats {
	return s.sectionExporter.Stats()
}

// ExporterStats exposes telemetry loss separately from enforcement readiness.
func (s *Service) ExporterStats() sandboxpolicy.ExporterStats { return s.exporter.Stats() }

// SectionVerdictStats exposes the kernel verdict counters of each running
// section gadget: denies the kernel could not report (ring buffer full or
// rate limited) are counted there, not lost silently.
func (s *Service) SectionVerdictStats() map[string]igbackend.VerdictStats {
	s.mu.RLock()
	owners := s.sectionOwners
	s.mu.RUnlock()
	stats := make(map[string]igbackend.VerdictStats, len(owners))
	for name, o := range owners {
		stats[name] = o.VerdictStats()
	}
	return stats
}

func (s *Service) report(err error) {
	if errors.Is(err, igbackend.ErrVerdictDecode) {
		s.decodeErrors.Add(1)
	}
	if err != nil && s.options.OnError != nil {
		s.options.OnError(err)
	}
}

// AgentStoppingTimeout bounds how long Close waits for its best-effort
// AgentStopping status writes.
const AgentStoppingTimeout = sandboxpolicy.AgentStoppingTimeout

// retireJoinTimeout bounds Close's wait for the fence retirement consumer.
var retireJoinTimeout = 5 * time.Second

func (s *Service) joinFenceRetirement(ctx context.Context, done chan struct{}) {
	if done == nil {
		return
	}
	t := time.NewTimer(retireJoinTimeout)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
		s.report(fmt.Errorf("fence retirement consumer did not stop within %s (continuing shutdown; it ends with the process)", retireJoinTimeout))
	case <-ctx.Done():
		s.report(fmt.Errorf("fence retirement consumer still running when Close's context ended (continuing shutdown)"))
	}
}

// Close withdraws exact owned bindings before releasing their runtime. It waits
// for the reconciliation loop before cleanup so no concurrent pass can reinstall.
// With an exec restart fence it first arms the fence; if arming fails it
// returns and retains every backend (their links stay until the process
// exits), after removing the pinned sets on an uninstall and reporting
// AgentStoppingUnconfirmed. Before withdrawing,
// it reports Ready False for every exec policy, best-effort within
// AgentStoppingTimeout: AgentStopping only when the fence was armed and
// verified, else AgentStoppingUnconfirmed (also when there is no fence
// manager with the fence active). A dormant fence, and an active one running
// without an adopted fence, write AgentStopping with the withdrawn message. No status is written after.
// Only after withdrawal does it stop the exec, mapping and section verdict
// exporters, which deliver the verdicts still queued (including those
// reported during withdrawal) for at most VerdictDrainTimeout within ctx, all
// three at once; what is still queued then is counted as dropped. If Close
// returns early (ctx ends while waiting for the loop, or backend.Close
// fails), the exporters keep delivering until a later Close.
// A failed backend.Close also keeps the runtime and the exec fence's
// descriptors open on purpose: the backend may still hold links, so the
// fence maps stay held by this process until a later Close or its exit
// (Close never removes the fence's pins or lifts its marks).
// The fence retirement consumer is joined after arming, pin removal and the
// AgentStopping report and before the backend closes, for at most
// retireJoinTimeout or until ctx ends; on timeout the leak is reported and
// shutdown continues (the consumer ends with the process).
func (s *Service) Close(ctx context.Context) error {
	s.closeMu.Lock()
	defer s.closeMu.Unlock()
	s.mu.Lock()
	s.closed = true
	cancel, retireDone := s.cancel, s.retireDone
	if s.subscribed {
		s.options.Containers.Unsubscribe(s)
		s.subscribed = false
	}
	s.mu.Unlock()
	// First, while node-agent's RBAC still exists: an uninstall removes it.
	s.decideUninstall(ctx)
	if gate := s.gate.Load(); gate != nil {
		// Before the loop is joined: a gate worker waiting on its context
		// holds writeMu shared, and a refresh of the loop may wait for
		// writeMu (Copilot #1165 4792385009). The workers are joined below,
		// before the backend closes.
		gate.stop()
	}
	if cancel != nil {
		cancel()
		select {
		case <-s.done:
		case <-ctx.Done():
			// The loop did not stop in time. After an uninstall the pins go
			// anyway: no next node-agent takes them over (a set the loop
			// still pins after this stays until the node reboots).
			s.removePinsOnUninstall()
			return ctx.Err()
		}
		if s.pods != nil {
			s.pods.Shutdown()
			s.namespaces.Shutdown()
		}
	}
	// The redirect keeps running from its pins, with the bindings and gate
	// values as they are; an uninstall removes the pins just below. The
	// startup retries end with the run context, cancelled above.
	s.gatewayWG.Wait()
	// The gate's reporting ends with the run context too; a label patch or
	// taint removal in flight ends within its 10 s bound. Joined so none
	// outlives Close, but only until ctx ends: it is reporting only.
	reported := make(chan struct{})
	go func() {
		s.reportWG.Wait()
		close(reported)
	}()
	select {
	case <-reported:
	case <-ctx.Done():
		s.report(fmt.Errorf("sandbox start gate reporting still running at the shutdown deadline (continuing shutdown): %w", ctx.Err()))
	}
	if manager := s.gateway.Swap(nil); manager != nil {
		manager.Close()
	}
	reportStop := func(fenced bool) {
		if s.stopReported || s.Controller == nil {
			return
		}
		// The loop has joined: no reconciliation writes concurrently, and
		// StopReporting ends every later write.
		stopCtx, cancelStop := context.WithTimeout(ctx, AgentStoppingTimeout)
		var err error
		switch {
		case s.execFence == nil:
			err = s.Controller.StopReporting(stopCtx)
		case !s.execFence.Adopted():
			// The product engine ran without the fence (dormant, or not
			// adopted): its enforcement is withdrawn. An orphaned graph (not
			// retired by this agent) keeps denying.
			note := ""
			if fallback, _ := s.execFence.Fallback(); fallback == execFenceOrphaned && !s.execFence.Retired() {
				note = execFenceOrphanedStopNote
			}
			err = s.Controller.StopReportingWithdrawn(stopCtx, note)
		default:
			err = s.Controller.StopReportingFenced(stopCtx, fenced)
		}
		if err != nil {
			s.report(fmt.Errorf("sandbox agent stopping status (continuing shutdown): %w", err))
		}
		cancelStop()
		s.stopReported = true
	}
	var fenced bool
	if !s.backendClosed && s.execFence != nil && s.execFence.Refusal() == nil {
		var err error
		fenced, err = s.execFence.ArmAndVerify()
		if err != nil {
			// The backends stay, so their links keep enforcing until the
			// process exits; the pinned sets still go after an uninstall.
			// Nothing attests protection now: replace the last Ready status.
			s.removePinsOnUninstall()
			reportStop(false)
			return fmt.Errorf("retain backend: exec restart fence was not armed: %w", err)
		}
	}
	// After an uninstall no node-agent takes the pinned sets over: remove
	// them now, once the refresh loop can no longer pin a new set, and before
	// the slower steps below (a SIGKILL at the end of the grace period would
	// leave them). The running links stay held by this process until it
	// exits, so enforcement goes on until then.
	s.removePinsOnUninstall()
	reportStop(fenced)
	if gate := s.gate.Load(); gate != nil && !s.backendClosed {
		// The pod gate's workers write to the backend: stop them first.
		// When they do not stop within ctx, Close returns without closing
		// the backend (S3 review v2 N5); a later Close retries both, and
		// gate.close is idempotent. Before the fence join, which may spend
		// ctx (re-merge review v1 F3): the workers were canceled above and
		// use nothing the fence retirement consumer holds.
		if err := gate.close(ctx); err != nil {
			return err
		}
	}
	// Only now, after the fence is armed, the pins are handled and
	// AgentStopping is written, join the fence retirement consumer (its ctx
	// was cancelled above). It never blocks shutdown: a consumer stuck in an
	// IG call is logged and left to the process exit.
	s.joinFenceRetirement(ctx, retireDone)
	if !s.backendClosed {
		if err := s.backend.Close(ctx); err != nil {
			return err
		}
		s.backendClosed = true
		// The sections drained their instances before stopping them: log
		// those last summaries (the exporter still runs).
		s.drainVerdictSummaries()
	}
	if !s.exporterDone {
		// Bounded separately so a stuck receiver cannot spend Close's whole
		// budget before the runtime is released.
		// The exec, mapping and section exporters drain at the same time,
		// within one budget.
		drainCtx, cancelDrain := context.WithTimeout(ctx, sandboxpolicy.VerdictDrainTimeout)
		drains := []struct {
			name string
			stop func(context.Context) error
			err  error
		}{
			{name: "sandbox verdict exporter", stop: s.exporter.Stop},
			{name: "sandbox mapping verdict exporter", stop: s.mappingExporter.Stop},
			{name: "sandbox section verdict exporter", stop: s.sectionExporter.Stop},
		}
		var wg sync.WaitGroup
		for i := range drains {
			wg.Add(1)
			go func() {
				defer wg.Done()
				drains[i].err = drains[i].stop(drainCtx)
			}()
		}
		wg.Wait()
		cancelDrain()
		for _, d := range drains {
			if d.err != nil {
				s.report(fmt.Errorf("%s drain (continuing shutdown): %w", d.name, d.err))
			}
		}
		s.mu.Lock()
		stopExporter := s.stopExporter
		s.mu.Unlock()
		if stopExporter != nil {
			stopExporter()
		}
		// The counter delivers its open hours when the exporters stop. It
		// runs only after Start; without Start there is nothing to wait for.
		if s.fileWrites != nil && stopExporter != nil {
			wait := time.NewTimer(5 * time.Second)
			select {
			case <-s.fileWrites.Done():
			case <-ctx.Done():
			case <-wait.C:
			}
			wait.Stop()
		}
		s.exporterDone = true
	}
	if !s.runtimeClosed {
		if err := s.closeRuntime(); err != nil {
			return err
		}
		s.runtimeClosed = true
	}
	if s.execFence != nil && !s.fenceClosed {
		if err := s.execFence.Close(); err != nil {
			return err
		}
		s.fenceClosed = true
	}
	return nil
}

// KernelEventStats exposes lifetime kernel verdict-ring statistics separately
// from ExporterStats. Unavailable counts/errors mean totals are incomplete;
// these evaluator counters do not cover early native-owner exec refusals.
func (s *Service) KernelEventStats(ctx context.Context) (igbackend.KernelEventStats, error) {
	var backend any = s.backend
	if sections, isSections := s.backend.(*sandboxpolicy.SectionBackend); isSections {
		backend = sections.Exec()
	}
	source, ok := backend.(interface {
		KernelEventStats(context.Context) (igbackend.KernelEventStats, error)
	})
	if !ok {
		return igbackend.KernelEventStats{}, fmt.Errorf("kernel event statistics unavailable")
	}
	return source.KernelEventStats(ctx)
}

// podPresent is sandboxpolicy.Options.PodPresent: the node's pod informer
// (pods, or presence on an exec-only node) answers a pod it holds with the
// same UID; anything else (not synced, not listed, another UID) is proven
// against the API, which the binding snapshot also lists from, so a cache
// that lags never drops a refusal (#1456 review). fromAPI skips the cache
// (its labels can be older than the API's) and reads the namespace's labels
// too, within the same timeout. Nil only without a
// Kubernetes client: no refusal is kept past its container.
func (s *Service) podPresent() func(context.Context, string, string, types.UID, bool) (map[string]string, map[string]string, bool, error) {
	factory := s.pods
	if factory == nil {
		factory = s.presence
	}
	if factory == nil {
		return nil
	}
	// Informer before the factory's Start, which starts only those asked for.
	informer := factory.Core().V1().Pods().Informer()
	lister := factory.Core().V1().Pods().Lister()
	client := s.options.Kubernetes
	return func(ctx context.Context, namespace, name string, uid types.UID, fromAPI bool) (map[string]string, map[string]string, bool, error) {
		if !fromAPI && informer.HasSynced() {
			if p, err := lister.Pods(namespace).Get(name); err == nil && p.UID == uid {
				return p.Labels, nil, true, nil
			}
		}
		// Bounded: it runs under the controller's lock, and only for a
		// record the cache cannot confirm (a pod gone once, or lag).
		ctx, cancel := context.WithTimeout(ctx, podPresentTimeout)
		defer cancel()
		p, err := client.CoreV1().Pods(namespace).Get(ctx, name, metav1.GetOptions{})
		switch {
		case apierrors.IsNotFound(err):
			return nil, nil, false, nil
		case err != nil:
			return nil, nil, false, err
		case p.UID != uid:
			return nil, nil, false, nil
		case !fromAPI:
			return p.Labels, nil, true, nil
		}
		ns, err := client.CoreV1().Namespaces().Get(ctx, namespace, metav1.GetOptions{})
		if err != nil {
			return nil, nil, false, fmt.Errorf("namespace %s: %w", namespace, err)
		}
		return p.Labels, ns.Labels, true, nil
	}
}

// podPresentTimeout bounds podPresent's API read.
const podPresentTimeout = 2 * time.Second
