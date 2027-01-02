package igbackend

// G020 shared node engine. One node-wide IG shared collection serves every
// binding: Start binds a cgroup to a route slot, Activate/UpdatePlan compile
// the binding's single policy through IG and publish it into that slot, Stop
// removes the binding and Close stops the node.
//
// The node starts through the product start (sharedengine_start_product.go):
// fullruntime.WithSharedNodeHost, only on a kernel IG's admission accepts,
// with the one compiled-in product image. A binding is protected only when
// the node is Ready and IG reports the binding protected at the committed
// route generation (sharedInstance.Check).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-context"
	gadgetapi "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	apihelpers "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api-helpers"
	instancemanager "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/instance-manager"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	ocihandler "github.com/inspektor-gadget/inspektor-gadget/pkg/operators/oci-handler"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/simple"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"oras.land/oras-go/v2"
)

// SharedEngineAPIVersion is the IG shared-node API version this engine is
// written against; the engine constructors refuse any other.
const SharedEngineAPIVersion = 1

// SharedPublishAttempts bounds Compile/PublishCompiled retries when a
// compilation goes stale (fullruntime.ErrSharedCompiledStale).
const SharedPublishAttempts = 3

// Defaults: the host procfs and root as mounted into the node-agent pod
// (hostPID is required for the host PID namespace).
const (
	SharedDefaultImageProcRoot = "/host/proc"
	SharedDefaultImageHostRoot = "/host"
)

const sharedGadgetID = "sandbox-shared-node"

// Retried node starts after a failure wait sharedStartBackoffMin, doubling
// up to sharedStartBackoffMax, so a failing product start is not rerun on
// every reconcile.
const (
	sharedStartBackoffMin = time.Second
	sharedStartBackoffMax = time.Minute
)

// Within one start, a kernel witness refusal of the attach race
// (fullruntime.ErrSharedKernelWitnessRetryable: an exec or fork straddled
// the attach) is retried at once with a fresh load, up to
// sharedWitnessStartAttempts loads, waiting sharedWitnessRetryBackoff,
// doubling up to sharedWitnessRetryBackoffMax. Every other refusal (and
// the last retryable one) fails the start, which ensureNode then retries
// after sharedStartBackoffMin.
const (
	sharedWitnessStartAttempts   = 4
	sharedWitnessRetryBackoff    = 20 * time.Millisecond
	sharedWitnessRetryBackoffMax = 100 * time.Millisecond
)

// startSharedNode is fullruntime.StartNode (a variable only so tests can
// observe the witness retry; production never replaces it).
var startSharedNode = fullruntime.StartNode

// startSharedNodeRetrying starts the node, retrying only the kernel
// witness attach race (see sharedWitnessStartAttempts); ctx ends the waits.
func startSharedNodeRetrying(ctx context.Context, config fullruntime.SharedNodeConfig) (*fullruntime.NodeEnforcer, error) {
	return fullruntime.StartNodeRetrying(ctx, sharedWitnessStartAttempts, sharedWitnessRetryBackoff, sharedWitnessRetryBackoffMax, func(ctx context.Context) (*fullruntime.NodeEnforcer, error) {
		return startSharedNode(ctx, config)
	})
}

// sharedRetiredScopes bounds the tombstones of retired (cgroup, scope)
// pairs; sharedUnboundReportInterval rate-limits unbound-cgroup reports.
// sharedAttachReportInterval rate-limits reports of a node start's
// repeated native attach refusals.
const (
	sharedRetiredScopes         = 4096
	sharedUnboundReportInterval = 10 * time.Second
	sharedAttachReportInterval  = 10 * time.Second
)

// SharedEngineConfig is administrator configuration, never policy input.
type SharedEngineConfig struct {
	Profile fullruntime.SharedProfile
	// classChange: the image advertises the live class change (read at
	// selection, sharedImageClassChange).
	classChange bool
	// argv: the image advertises argv facts (fullruntime.SharedArgvAnnotation,
	// read at selection).
	argv bool
	// Image names the trusted shared image in Store (an explicit OCI target
	// is pretrusted by IG, not signature-verified here; the product start
	// also binds its manifest digest).
	Image string
	Store oras.ReadOnlyTarget
	// ProductObjectSHA256 is the hex sha256 of the product eBPF object: the
	// program layer of the manifest the product start verified
	// (sharedProductObject). IG admits only that object; empty refuses.
	ProductObjectSHA256 string
	// ContainerdAddress is the containerd socket as seen by the agent (empty:
	// no image index, FromImage policies are refused by IG). ImageProcRoot and
	// ImageHostRoot default to SharedDefaultImageProcRoot/HostRoot.
	ContainerdAddress            string
	ImageProcRoot, ImageHostRoot string
	FailClosedPollInterval       time.Duration
	RevisionDrainTimeout         time.Duration
}

// SharedRevisionDrainTimeout is IG's revision drain bound (SharedNodeConfig
// RevisionDrainTimeout) when SharedEngineConfig leaves it 0. It stays below
// FullOperationTimeout, which bounds a live route's Replace: with IG's
// default (10 s) the context ended the drain wait first, so a busy Strict to
// Audit switch failed with the context error and a publication pending
// finalization instead of ErrSharedRevisionDraining
// (ExecModeSwitchDraining). It also bounds how long one draining binding
// holds the controller's lock per refresh.
const SharedRevisionDrainTimeout = 3 * time.Second

func (c SharedEngineConfig) nodeConfig() fullruntime.SharedNodeConfig {
	n := fullruntime.SharedNodeConfig{Profile: c.Profile, ABI3Development: true, Image: c.Image, ProductObjectSHA256: c.ProductObjectSHA256, FailClosedPollInterval: c.FailClosedPollInterval, RevisionDrainTimeout: c.RevisionDrainTimeout, ContainerdAddress: c.ContainerdAddress, ImageProcRoot: c.ImageProcRoot, ImageHostRoot: c.ImageHostRoot}
	if n.RevisionDrainTimeout == 0 {
		n.RevisionDrainTimeout = SharedRevisionDrainTimeout
	}
	if n.ImageProcRoot == "" {
		n.ImageProcRoot = SharedDefaultImageProcRoot
	}
	if n.ImageHostRoot == "" {
		n.ImageHostRoot = SharedDefaultImageHostRoot
	}
	n.RecoveryDevelopment = strings.HasSuffix(c.Image, ":abi3-recovery-development")
	return n
}

// LoadSharedProfile reads the exact geometry the shared image was built with
// (a JSON fullruntime.SharedProfile; unknown fields are refused).
func LoadSharedProfile(path string) (fullruntime.SharedProfile, error) {
	var profile fullruntime.SharedProfile
	data, err := os.ReadFile(path)
	if err != nil {
		return profile, fmt.Errorf("shared profile: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&profile); err != nil {
		return profile, fmt.Errorf("shared profile %s: %w", path, err)
	}
	if _, err := profile.Validate(); err != nil {
		return profile, fmt.Errorf("shared profile %s: %w", path, err)
	}
	return profile, nil
}

// sharedNode and sharedSession are the IG surface this engine uses; unit
// tests replace them with fakes.
type sharedNode interface {
	Bind(context.Context, fullruntime.SharedBindingConfig) (sharedSession, error)
	StopNode(context.Context) error
	Ready() error
	// Degraded joins the node's Degraded conditions (D2: never NotReady).
	Degraded() error
	KernelEventCounters() (fullruntime.KernelEventCounters, error)
	FailClosedHealth() (fullruntime.SharedFailClosedHealth, error)
	FactHealth() (fullruntime.SharedFactHealth, error)
	// ArgvHealth is the argv witness (IG SUB-10871); ErrSharedNativeUnavailable
	// on an object without argv facts.
	ArgvHealth() (fullruntime.SharedArgvHealth, error)
	// HeldLeaks lists the exec accounts with a suspected leak or unreaped
	// processes, those of gone containers included.
	HeldLeaks() ([]fullruntime.SharedHeldLeak, error)
	// AdoptionReport lists the slots with a refused root-task adoption, those
	// of gone containers included (named in a capacity refusal).
	AdoptionReport() ([]fullruntime.SharedAdoptionStatus, map[string]uint64, error)
	// BindingSlots is the binding count the node loaded
	// (sandboxPolicyExecBindingSlots); 0 when unknown.
	BindingSlots() uint64
}

type sharedSession interface {
	Compile(fullruntime.SharedBindingPolicy) (fullruntime.SharedCompiled, error)
	PublishCompiled(context.Context, fullruntime.SharedCompiled) (fullruntime.SharedRouteState, error)
	Inspect() fullruntime.SharedBindingStatus
	Remove(context.Context, uint64) error
}

// SharedEngine implements FullEngine and FullEngineCloser over one lazily
// started node. Events demultiplex by the bound cgroup and must carry the
// binding's route scope once it is known.
type SharedEngine struct {
	startMu sync.Mutex // serializes lazy StartNode and Close; held across a start
	closed  bool       // under startMu
	start   func(context.Context) (sharedNode, error)
	onError func(error)
	profile *fullruntime.SharedProfile // selected image geometry, nil for an unavailable engine

	// nodeMu guards the started node and the start-failure record; it is
	// never held across a start, so health never waits on one.
	nodeMu sync.Mutex
	node   sharedNode
	// startErr is the last failed start (nil after a successful one);
	// retryAt is when the next start may run, startBackoff the current wait.
	startErr     error
	retryAt      time.Time
	startBackoff time.Duration
	// starting is set while ensureNode runs a start. attachErr is the
	// native attach refusal IG reported during it
	// (fullruntime.SharedNodeConfig.AttachState), nil once cleared or once
	// the start ended. attachRefusing (a refusal not yet cleared),
	// attachReported and attachSuppressed rate-limit the reports.
	starting         bool
	attachErr        error
	attachRefusing   bool
	attachReported   time.Time
	attachSuppressed uint64

	// stallMu guards the node's stall attribution memory (Health). The node
	// QUOTA count and the binding counts are read in different polls, so a
	// stalled refusal can be in the node window while no live binding flags
	// it (StalledActive is set from a report cached apart from the counts).
	// stallPrev holds the binding instances (ScopeCookie, one per container
	// lifetime) reported stalled at the last Health, stallSeen the stalled
	// count (StalledTask+StalledWork) of each live instance with readable
	// counts at the last Health, rebuilt at each one, so a gone instance is
	// dropped. stallMark is the last Health that found a stalled instance
	// gone, unreadable or clear, or a stalled count risen (or nonzero on an
	// instance not seen readable before), or the last unregister of any
	// binding (its final counts are unknown): a refusal not attributed can
	// be in the node QUOTA window until it starts after stallMark, so until
	// then the count is never called the containers' own limit.
	stallMu   sync.Mutex
	stallPrev map[uint64]struct{}
	stallSeen map[uint64]uint64
	stallMark time.Time

	// classChange is IG's live class-change surface (sharedClassChange);
	// set at construction.
	classChange sharedClassChange
	// imageClassChange: the product image advertises the class change
	// (read at agent start); nodeClassChange answers with it until the
	// node starts.
	imageClassChange bool
	// imageArgv: the product image advertises argv facts (read at agent
	// start from the digest-pinned image); without it an argv plan is
	// refused before Bind.
	imageArgv bool

	// unavailable is the product start's refusal at agent start (kernel or
	// image selection, manifest binding, profile): nothing ever starts, and
	// health reports it. Set only by refuse, in NewSharedProductEngine and
	// NewUnavailableSharedEngine, before the engine is returned, and never
	// changed after that. So it is read without a lock (ensureNode, Health).
	unavailable error

	mu sync.Mutex // instances, cgroups and closing; never held across IG calls
	// closing is set by Close once it found no binding: no cgroup is
	// reserved after it, so no Bind races the node teardown.
	closing   bool
	instances map[*sharedInstance]struct{}
	// cgroups demultiplexes node-wide events by the trusted binding cgroup
	// (the legacy cgroup field of every event), known from Bind on.
	cgroups map[uint64]*sharedInstance
	// retired tombstones the (cgroup, scope) pairs of stopped bindings, so
	// a retired binding's in-flight events are dropped rather than
	// attributed to a later binding of a reused cgroup ID. Bounded FIFO.
	retired      map[retiredScope]struct{}
	retiredOrder []retiredScope
	// leakMu guards leakNames: the pod/container name of each scope the node's
	// held account leaks name. It lets a gone container's withdrawn-route leak
	// still be named after its binding is removed. Bounded by the held scopes
	// (a name is dropped as soon as its scope is no longer held).
	leakMu    sync.Mutex
	leakNames map[uint64]string
	// Unbound-cgroup reports: at most one per sharedUnboundReportInterval,
	// carrying the count suppressed since the last one.
	now               func() time.Time
	unboundReported   time.Time
	unboundSuppressed uint64
	// capacityReported: the last capacity refusal log line (reportCapacity),
	// under mu.
	capacityReported time.Time
	// collecting: a capacity refusal's holder reads are still running
	// (collectHolders); collections counts the collections started.
	collecting  atomic.Bool
	collections atomic.Uint64
}

type retiredScope struct{ cgroup, scope uint64 }

var _ FullEngine = (*SharedEngine)(nil)
var _ FullEngineCloser = (*SharedEngine)(nil)
var _ sharedAuditFaultEngine = (*SharedEngine)(nil)

// decodesSharedAuditFaults opts this engine's decoders into the G020 D1
// Audit fault (deny 1, mode 1, error 1: a would-deny operational error).
func (e *SharedEngine) decodesSharedAuditFaults() bool { return true }

func newSharedEngine(start func(context.Context) (sharedNode, error), onError func(error)) *SharedEngine {
	e := &SharedEngine{start: start, onError: onError, instances: map[*sharedInstance]struct{}{}, cgroups: map[uint64]*sharedInstance{}, retired: map[retiredScope]struct{}{}, now: time.Now}
	e.classChange = nodeClassChange{engine: e}
	return e
}

func (e *SharedEngine) report(err error) {
	if e.onError != nil {
		e.onError(err)
	}
}

// startNode runs the shared image once through manager, with the verdict
// datasource subscribed by this engine's router. host returns ctx carrying
// the product host (WithSharedNodeHost) for run.
func (e *SharedEngine) startNode(ctx context.Context, manager *instancemanager.Manager, config SharedEngineConfig, host func(context.Context, func(context.Context, gadgetcontext.Option) (func(context.Context) error, <-chan error, error)) context.Context) (sharedNode, error) {
	handler := ocihandler.New()
	params := apihelpers.ToParamDescs(handler.GlobalParams()).ToParams()
	if err := params.Set("allow-enforcement", "true"); err != nil {
		return nil, err
	}
	if err := handler.Init(params); err != nil {
		return nil, err
	}
	real := &realSharedNode{}
	events := simple.New("sandbox-exec-shared-verdict", simple.WithPriority(100), simple.OnInit(func(gc operators.GadgetContext) error {
		real.setContext(gc)
		if err := subscribeFullVerdicts(gc.GetDataSources()[fullruntime.SharedVerdictDataSource], e.route, e.onError); err != nil {
			return err
		}
		return subscribeExecMapVerdicts(gc.GetDataSources()[fullruntime.SharedExecMapDataSource], e.route, e.onError)
	}))
	run := func(ctx context.Context, opt gadgetcontext.Option) (func(context.Context) error, <-chan error, error) {
		desired := &gadgetapi.GadgetInstance{Id: sharedGadgetID, GadgetConfig: &gadgetapi.GadgetRunRequest{Version: gadgetapi.VersionGadgetRunProtocol, ImageName: config.Image}}
		err := manager.StartGadget(ctx, desired, gadgetcontext.WithOrasReadonlyTarget(config.Store), gadgetcontext.WithAdditionalDataOperators(handler, fullruntime.New(), events), opt)
		done := make(chan error, 1)
		if gi := manager.LookupInstance(sharedGadgetID); gi != nil {
			go func() { done <- gi.WaitStopped(context.Background()) }()
		}
		stop := func(ctx context.Context) error {
			err := manager.StopGadget(ctx, sharedGadgetID)
			if errors.Is(err, instancemanager.ErrNotFound) {
				return nil
			}
			if err != nil && manager.LookupInstance(sharedGadgetID) == nil {
				// Joined and removed: teardown happened; the run's terminal
				// error is telemetry, not a retained gadget.
				e.report(fmt.Errorf("shared node gadget ended: %w", err))
				return nil
			}
			return err
		}
		return stop, done, err
	}
	n, err := startSharedNodeRetrying(host(ctx, run), e.sharedNodeConfig(config))
	if err != nil {
		return nil, err
	}
	real.node = n
	return real, nil
}

// sharedNodeConfig is config's node configuration with this engine's
// attach state callback.
func (e *SharedEngine) sharedNodeConfig(config SharedEngineConfig) fullruntime.SharedNodeConfig {
	n := config.nodeConfig()
	n.AttachState = e.attachState
	return n
}

// attachState is the node's fullruntime.SharedNodeConfig.AttachState: IG
// calls it, from inside StartNode, with each native attach capacity refusal
// of its bounded retry, then with nil once the refusal no longer applies.
// A refusal is stored for Health only while a start runs. The first refusal
// after a clear is reported at once; repeats at most once per
// sharedAttachReportInterval, with the count suppressed since. nil clears,
// with one last report if refusals were suppressed. It never blocks: nodeMu
// is never held across a start.
func (e *SharedEngine) attachState(err error) {
	e.nodeMu.Lock()
	if err == nil {
		suppressed := e.attachSuppressed
		e.attachErr, e.attachRefusing, e.attachSuppressed = nil, false, 0
		e.nodeMu.Unlock()
		if suppressed != 0 {
			e.report(fmt.Errorf("shared node native attach refusal cleared after %d more refusals", suppressed))
		}
		return
	}
	now := e.now()
	first := !e.attachRefusing
	e.attachRefusing = true
	if e.starting {
		e.attachErr = err
	}
	if !first && now.Sub(e.attachReported) < sharedAttachReportInterval {
		e.attachSuppressed++
		e.nodeMu.Unlock()
		return
	}
	suppressed := e.attachSuppressed
	e.attachReported, e.attachSuppressed = now, 0
	e.nodeMu.Unlock()
	if suppressed != 0 {
		err = fmt.Errorf("%w (%d more refusals since the last report)", err, suppressed)
	}
	e.report(fmt.Errorf("shared node native attach refused, retrying: %w", err))
}

func (e *SharedEngine) ensureNode(ctx context.Context) (sharedNode, error) {
	e.startMu.Lock()
	defer e.startMu.Unlock()
	if e.closed {
		return nil, fmt.Errorf("shared engine closed")
	}
	// Refused at agent start: never started, so no backoff and no retry.
	if e.unavailable != nil {
		return nil, fmt.Errorf("start shared node: %w", e.unavailable)
	}
	e.nodeMu.Lock()
	node, startErr, retryAt := e.node, e.startErr, e.retryAt
	e.nodeMu.Unlock()
	if node != nil {
		return node, nil
	}
	if e.start == nil {
		return nil, fmt.Errorf("shared engine has no node starter")
	}
	if now := e.now(); startErr != nil && now.Before(retryAt) {
		return nil, fmt.Errorf("start shared node: retry in %s: %w", retryAt.Sub(now).Round(time.Millisecond), startErr)
	}
	e.nodeMu.Lock()
	e.starting = true
	e.nodeMu.Unlock()
	node, err := e.start(ctx)
	if err == nil && node == nil {
		err = fmt.Errorf("no node")
	}
	e.nodeMu.Lock()
	defer e.nodeMu.Unlock()
	// The start is over: a stored attach refusal is no longer the live
	// state (a failed start carries it in startErr).
	e.starting, e.attachErr, e.attachRefusing, e.attachSuppressed = false, nil, false, 0
	if err != nil {
		// StartNode joins its own teardown on failure; nothing is retained.
		e.startBackoff = min(max(2*e.startBackoff, sharedStartBackoffMin), sharedStartBackoffMax)
		e.startErr, e.retryAt = err, e.now().Add(e.startBackoff)
		return nil, fmt.Errorf("start shared node: %w", err)
	}
	e.node, e.startErr, e.startBackoff = node, nil, 0
	return node, nil
}

// StartNode starts the shared node now unless it runs (ensureNode, with its
// retry backoff). The NRI start gate calls it once at service start (S8a),
// so the first bind at StartContainer does not pay the node's BPF load
// (seconds), which would overrun the runtime's NRI request timeout.
func (e *SharedEngine) StartNode(ctx context.Context) error {
	_, err := e.ensureNode(ctx)
	return err
}

// startedNode is the started node (nil before a successful start).
func (e *SharedEngine) startedNode() sharedNode {
	e.nodeMu.Lock()
	defer e.nodeMu.Unlock()
	return e.node
}

// ExecPolicyTooLarge is the Ready reason of an exec-only policy whose compiled
// exec policy needs more cells than the largest shared policy object of this
// image holds. The exec policy is not installed (a previous revision, if any,
// stays enforced); the error names the required and available cells. The
// refresh retries it, but it cannot bind until the policy changes.
const ExecPolicyTooLarge = "ExecPolicyTooLarge"

// checkPolicySize compares the compiled policy (one, or the merge of a
// binding's exec policies) with the largest object in this image. IG builds the shared object from the same entries, clearing
// the observation cell in place. The generated loader rule is already encoded.
func (e *SharedEngine) checkPolicySize(plan sandboxpolicy.Plan, program *fullpolicy.KernelProgram) error {
	if e.profile == nil || len(plan.Policies) == 0 {
		return nil
	}
	for class := len(e.profile.PolicySlots) - 1; class >= 0; class-- {
		if e.profile.PolicySlots[class] == 0 {
			continue
		}
		_, capacity, err := e.profile.ObjectRange(uint32(class), 0)
		if err != nil {
			return err
		}
		if cells := len(program.Entries); uint64(cells) > capacity {
			policy := plan.Policies[0]
			name := "exec policy " + string(policy.Identity.UID)
			if len(plan.Policies) > 1 {
				var uids []string
				for _, p := range plan.Policies {
					uids = append(uids, string(p.Identity.UID))
				}
				name = "merged exec policy of " + strings.Join(uids, ", ")
			}
			detail := ""
			if slices.ContainsFunc(plan.Policies, func(p sandboxpolicy.CompiledPolicy) bool { return sandboxpolicy.NeedsLoaderDeny(p.Exec) }) {
				detail = " including the generated loader deny"
			}
			return &sandboxpolicy.BindingRefusedError{Section: "exec", Reason: ExecPolicyTooLarge,
				Detail: fmt.Sprintf("%s needs %d cells%s; largest shared policy object holds %d; "+
					"the previous exec revision of this container, if any, stays enforced; it cannot bind until the policy is reduced", name, cells, detail, capacity)}
		}
		return nil
	}
	return fmt.Errorf("shared profile has no policy objects")
}

// Start binds the trusted binding to a route slot; Activate publishes.
func (e *SharedEngine) Start(ctx context.Context, id string, config FullStartConfig, emit func(RawFullVerdict)) (FullInstance, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if id == "" || config.Program == nil || config.Acquire == nil || config.Binding.CgroupID == 0 || config.Binding.PID == 0 || config.Binding.ContainerName == "" {
		return nil, fmt.Errorf("shared binding requires an instance ID, program, lease, cgroup, init PID and container name")
	}
	if _, _, err := sharedPublishInput(config.Binding, config.Plan, config.Program, e.imageArgv); err != nil {
		return nil, err // refused before Bind: no route slot is reserved; the caller still owns its lease
	}
	node, err := e.ensureNode(ctx)
	if err != nil {
		return nil, err // Acquire never ran: the caller still owns its lease.
	}
	cgroup := config.Binding.CgroupID
	i := &sharedInstance{engine: e, binding: config.Binding, plan: config.Plan, program: config.Program, emit: emit, generations: map[uint64]uint64{}}
	// Reserve the cgroup before Bind: events demultiplex by it from the
	// kernel commit on, before any route scope is known.
	e.mu.Lock()
	if e.closing {
		e.mu.Unlock()
		return nil, fmt.Errorf("shared engine closed")
	}
	if e.cgroups[cgroup] != nil {
		e.mu.Unlock()
		return nil, fmt.Errorf("cgroup %d is already bound by the shared engine", cgroup)
	}
	e.cgroups[cgroup] = i
	e.mu.Unlock()
	session, err := node.Bind(ctx, fullruntime.SharedBindingConfig{CgroupID: cgroup, InitHostPID: config.Binding.PID, ContainerID: config.Binding.ContainerID, Acquire: config.Acquire})
	if session == nil {
		e.mu.Lock()
		delete(e.cgroups, cgroup)
		e.mu.Unlock()
		// Only a refusal without a session: a retained session with an
		// error is a cleanup fault and keeps its own reason (CleanupPending).
		if errors.Is(err, fullruntime.ErrSharedBindingCapacity) {
			detail := e.capacityHolders(ctx, node, config.Binding.Namespace)
			err = errors.Join(err, &sandboxpolicy.BindingRefusedError{Section: "exec", Reason: sandboxpolicy.ExecBindingCapacityExhausted, Detail: detail + "; " + execCapacityDetail})
		}
		return nil, errors.Join(err, errNilSession(err))
	}
	i.session = session
	e.mu.Lock()
	e.instances[i] = struct{}{}
	e.mu.Unlock()
	// A session returned with an error failed its cleanup: the caller must
	// retain this instance and retry Stop.
	return i, err
}

// execCapacityDetail ends the message of ExecBindingCapacityExhausted, after
// the slot holders (capacityHolders).
const execCapacityDetail = "the container runs without exec enforcement; each refresh retries the binding, which binds once a slot is recycled; " +
	"a refused adoption frees its slot once its route is released (under Strict, once its container's cgroup is empty)"

// sharedCapacityNames caps the holders named in a capacity refusal;
// sharedCapacityReportInterval rate-limits its full log line.
const (
	sharedCapacityNames          = 8
	sharedCapacityReportInterval = time.Minute
)

// slotHolders counts the holders of the node's exec binding slots at a
// capacity refusal (SUB-10935). Only certain holders shrink the IG-only
// remainder: a bound session (live, or removed with cleanup pending) and a
// refused adoption IG reports with no live binding. A binding still being
// bound may or may not hold a slot yet, so with any the remainder is a lower
// bound. limit is the node's loaded BindingSlots; 0: unknown, and so is the
// remainder.
type slotHolders struct {
	here, other, removing, pending, adoptions int
	unknown                                   int // sessions whose slot was not read: node not live, or Inspect busy
	adoptionsKnown                            bool
	limit                                     uint64
	names                                     []string // this namespace's holders, at most sharedCapacityNames
	more                                      int      // this namespace's holders not named
}

// counts is the first part of the refusal message: it fits the status
// condition bound (api.MaxStatusDiagnosticLength) whatever the counts.
func (h slotHolders) counts() string {
	var b strings.Builder
	fmt.Fprintf(&b, "exec slots at the refusal: %d bound in this namespace, %d bound in other namespaces", h.here, h.other)
	if h.removing > 0 {
		fmt.Fprintf(&b, ", %d removed with cleanup pending", h.removing)
	}
	if h.pending > 0 {
		fmt.Fprintf(&b, ", %d being bound (may hold a slot)", h.pending)
	}
	if h.unknown > 0 {
		fmt.Fprintf(&b, ", %d bound with slot unknown (may hold a slot)", h.unknown)
	}
	if !h.adoptionsKnown {
		b.WriteString(", refused adoptions unknown (IG adoption report not read)")
	} else if h.adoptions > 0 {
		fmt.Fprintf(&b, ", %d refused adoption(s) with no live binding", h.adoptions)
	}
	if h.limit == 0 {
		b.WriteString(", the rest unknown (binding limit unknown)")
		return b.String()
	}
	// pending entries are subtracted too: the remainder is then a lower bound.
	accounted := uint64(h.here + h.other + h.removing + h.adoptions + h.pending + h.unknown)
	rest, bound := uint64(0), ""
	if accounted < h.limit {
		rest = h.limit - accounted
	}
	if h.pending > 0 || h.unknown > 0 {
		bound = "at least "
	}
	fmt.Fprintf(&b, ", %s%d of %d held by IG with no live node-agent binding (removed route retained or recycling", bound, rest, h.limit)
	if !h.adoptionsKnown {
		b.WriteString(", or refused adoption")
	}
	b.WriteString(")")
	return b.String()
}

func (h slotHolders) String() string {
	s := h.counts()
	if len(h.names) > 0 {
		s += "; held in this namespace: " + strings.Join(h.names, ", ")
		if h.more > 0 {
			s += fmt.Sprintf(" (+%d more)", h.more)
		}
	}
	return s
}

// capacityHolders names who holds the node's exec binding slots when IG
// refused a binding of a container in namespace at its capacity. The status
// lives in the policy's namespace, so only holders of that namespace are
// named; the others are counted. The full list (namespace/pod/container and
// state only) goes to a log line, once per sharedCapacityReportInterval. A
// snapshot taken just after the refusal: a slot freed and taken in between
// moves between counts, but no holder is invented. It never waits on another
// session past ctx or sharedCapacityInspectBound (collectHolders): a session
// not inspected in time may hold a slot.
func (e *SharedEngine) capacityHolders(ctx context.Context, node sharedNode, namespace string) string {
	e.mu.Lock()
	held := make([]*sharedInstance, 0, len(e.instances))
	for i := range e.instances {
		held = append(held, i)
	}
	pending := map[uint64]sandboxpolicy.Binding{}
	for cgroup, i := range e.cgroups {
		if _, ok := e.instances[i]; !ok {
			pending[cgroup] = i.binding // reserved or in Bind: no session yet
		}
	}
	e.mu.Unlock()
	h := slotHolders{adoptionsKnown: true, limit: node.BindingSlots()} // the loaded count, not the object's maximum
	sort.Slice(held, func(a, b int) bool { return bindingDisplayName(held[a].binding) < bindingDisplayName(held[b].binding) })
	statuses, adoption, busy := e.collectHolders(ctx, node, held)
	sort.Slice(held, func(a, b int) bool { return bindingDisplayName(held[a].binding) < bindingDisplayName(held[b].binding) })
	var all []string
	heldCgroups := make(map[uint64]bool, len(held))
	heldSlots := make(map[uint32]bool, len(held))
	for k, i := range held {
		heldCgroups[i.binding.CgroupID] = true
		if statuses[k] == nil {
			h.unknown++
			all = append(all, bindingDisplayName(i.binding)+" slot unknown (inspection busy, may hold a slot)")
			continue
		}
		// A session holds a slot only while IG reports its route slot
		// reserved: IG reserves it while it prepares the binding, and frees it
		// when it releases a refused adoption or removes the binding. A node
		// that is not live reports no slot (ErrSharedNativeUnavailable), so
		// the session may hold one.
		status := *statuses[k]
		switch {
		case !status.RouteReserved && errors.Is(status.Fault, fullruntime.ErrSharedNativeUnavailable):
			h.unknown++
			all = append(all, bindingDisplayName(i.binding)+" slot unknown (node not live, may hold a slot)")
			continue
		case !status.RouteReserved:
			all = append(all, bindingDisplayName(i.binding)+" released, holds no route slot")
			continue
		}
		heldSlots[status.RouteSlot] = true
		state := "bound"
		if status.Removed {
			state = "removed, cleanup pending"
		}
		all = append(all, bindingDisplayName(i.binding)+" "+state)
		switch {
		case state != "bound":
			h.removing++
		case i.binding.Namespace == namespace:
			h.here++
		default:
			h.other++
		}
		if i.binding.Namespace != namespace {
			continue
		}
		if len(h.names) == sharedCapacityNames {
			h.more++
			continue
		}
		name := i.binding.PodName + "/" + i.binding.ContainerName
		if state != "bound" {
			name += " (" + state + ")"
		}
		h.names = append(h.names, name)
	}
	var adoptions []fullruntime.SharedAdoptionStatus
	err := errCapacityInspectBusy
	if adoption != nil {
		adoptions, err = adoption.slots, adoption.err
	}
	if busy {
		all = append(all, "another holder collection is still running")
	}
	if err != nil {
		h.adoptionsKnown = false
		all = append(all, "refused adoptions unknown: "+err.Error())
	}
	for _, a := range adoptions {
		// A MigratedAfterRelease report is history: IG keeps it until node
		// teardown, but its slot is recycled and may be reused. A report on a
		// slot a live binding holds now (reused after the release, before IG
		// cleared the report) or already counted is that slot's once.
		if err != nil || heldCgroups[a.Cgroup] || a.Reason == fullruntime.MigratedAfterRelease || heldSlots[a.Slot] {
			continue
		}
		heldSlots[a.Slot] = true
		delete(pending, a.Cgroup) // IG holds its scope: certain
		h.adoptions++
		all = append(all, fmt.Sprintf("slot %d refused adoption, no live binding", a.Slot))
	}
	h.pending += len(pending)
	for _, b := range pending {
		all = append(all, bindingDisplayName(b)+" being bound (may hold a slot)")
	}
	e.reportCapacity(h.counts() + "; holders: " + strings.Join(all, "; "))
	return h.String()
}

// sharedCapacityInspectBound bounds the wait of a capacity refusal on the
// holder reads; sharedCapacityInspectMargin is kept of the caller's deadline.
const (
	sharedCapacityInspectBound  = 200 * time.Millisecond
	sharedCapacityInspectMargin = 50 * time.Millisecond
)

// errCapacityInspectBusy: the adoption report was not read in time.
var errCapacityInspectBusy = errors.New("inspection busy")

type capacityAdoptions struct {
	slots []fullruntime.SharedAdoptionStatus
	err   error
}

// collectHolders reads each held session's Inspect and the node's adoption
// report, each in its own goroutine, and waits at most
// sharedCapacityInspectBound (less near ctx's deadline): Inspect takes the
// session lock that a publish holds under another caller's context. A read
// not done in time is nil (unknown). At most one collection runs per engine
// (e.collecting): while one is still blocked, busy is true and nothing is
// read. The goroutines end when their IG call returns; the last one clears
// e.collecting.
func (e *SharedEngine) collectHolders(ctx context.Context, node sharedNode, held []*sharedInstance) (statuses []*fullruntime.SharedBindingStatus, adoption *capacityAdoptions, busy bool) {
	statuses = make([]*fullruntime.SharedBindingStatus, len(held))
	if !e.collecting.CompareAndSwap(false, true) {
		return statuses, nil, true
	}
	e.collections.Add(1)
	results := make([]atomic.Pointer[fullruntime.SharedBindingStatus], len(held))
	var adopted atomic.Pointer[capacityAdoptions]
	var wg sync.WaitGroup
	wg.Add(len(held) + 1)
	for k, i := range held {
		go func() {
			defer wg.Done()
			status := i.session.Inspect()
			results[k].Store(&status)
		}()
	}
	go func() {
		defer wg.Done()
		slots, _, err := node.AdoptionReport()
		adopted.Store(&capacityAdoptions{slots: slots, err: err})
	}()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		e.collecting.Store(false)
		close(done)
	}()
	bound := sharedCapacityInspectBound
	if deadline, ok := ctx.Deadline(); ok {
		bound = min(bound, max(0, time.Until(deadline)-sharedCapacityInspectMargin))
	}
	timer := time.NewTimer(bound)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	case <-ctx.Done():
	}
	for k := range results {
		statuses[k] = results[k].Load()
	}
	return statuses, adopted.Load(), false
}

// reportCapacity logs a capacity refusal's full holder list, at most once
// per sharedCapacityReportInterval.
func (e *SharedEngine) reportCapacity(line string) {
	now := e.now()
	e.mu.Lock()
	if !e.capacityReported.IsZero() && now.Sub(e.capacityReported) < sharedCapacityReportInterval {
		e.mu.Unlock()
		return
	}
	e.capacityReported = now
	e.mu.Unlock()
	e.report(fmt.Errorf("exec binding refused at the node's binding limit: %s", line))
}

// sharedPublishInput runs the publication checks that need no binding
// session: a valid kernel program, and a plan the shared engine can bind
// (its exec policies merge into one, fullPolicies, and argv predicates only
// on an image that advertises them). Start runs them before
// Bind, so a plan that would be refused at Activate never reserves one of the
// node's route slots: IG keeps a removed, never-published binding's slot
// until node teardown.
func sharedPublishInput(binding sandboxpolicy.Binding, plan sandboxpolicy.Plan, program *fullpolicy.KernelProgram, argv bool) (fullruntime.SharedBindingPolicy, fullpolicy.KernelHeader, error) {
	if err := fullpolicy.ValidateKernelProgram(program); err != nil {
		return fullruntime.SharedBindingPolicy{}, fullpolicy.KernelHeader{}, err
	}
	header, err := fullpolicy.Decode[fullpolicy.KernelHeader](program.Entries[0])
	if err != nil {
		return fullruntime.SharedBindingPolicy{}, fullpolicy.KernelHeader{}, err
	}
	policies, err := fullPolicies(binding, plan)
	if err != nil {
		return fullruntime.SharedBindingPolicy{}, fullpolicy.KernelHeader{}, err
	}
	source, err := fullruntime.SharedSinglePolicy(policies) // one policy: fullPolicies merged several
	if err != nil {
		return fullruntime.SharedBindingPolicy{}, fullpolicy.KernelHeader{}, err
	}
	if err := sharedAdmitArgv(source, argv); err != nil {
		return fullruntime.SharedBindingPolicy{}, fullpolicy.KernelHeader{}, err
	}
	return fullruntime.SharedBindingPolicy{Source: source, Container: binding.ContainerName}, header, nil
}

// imageOnlyExec reports whether an exec section asks for image provenance:
// its default is deny and every allow rule's target has fromImage: true.
// A deny-all section (no allow rule) counts too. Only such a section gets the
// executable-mapping gate; every other one is published without it.
func imageOnlyExec(p *fullpolicy.Policy) bool {
	if p == nil || p.Default != fullpolicy.Deny {
		return false
	}
	for _, r := range p.Rules {
		if r.Action == fullpolicy.Allow && (r.Target.FromImage == nil || !*r.Target.FromImage) {
			return false
		}
	}
	return true
}

// sharedAdmitArgv refuses an argv predicate (Target.Argv Contains or Prefix)
// in any rule or exception unless the shared product evaluator produces the
// argv fact and the product image advertises it (image, the
// enforce-exec-shared-argv annotation of the digest-pinned image). It
// returns IG's own error type, so the Ready reason is the same as IG's
// admission at Publish; it only moves the refusal before Bind. StdinIsPipe
// alone is the stdin fact, not argv.
func sharedAdmitArgv(p *fullpolicy.Policy, image bool) error {
	support := fullruntime.SharedProductFactSupport()[fullruntime.SharedPredicateTargetArgv]
	if support == fullruntime.SharedFactSupported && image {
		return nil
	}
	if support == fullruntime.SharedFactSupported {
		// The evaluator has the fact but this image does not carry it.
		support = fullruntime.SharedFactNotYet
	}
	usesArgv := func(t fullpolicy.Target) bool {
		return t.Argv != nil && (len(t.Argv.Contains) != 0 || len(t.Argv.Prefix) != 0)
	}
	refuse := func(rule, exception int) error {
		return &fullruntime.SharedPredicateUnsupportedError{Policy: p.ID, Rule: rule, Exception: exception, Kind: fullruntime.SharedPredicateTargetArgv, Support: support}
	}
	for i, r := range p.Rules {
		if usesArgv(r.Target) {
			return refuse(i, -1)
		}
		for j, ex := range r.Except {
			if usesArgv(ex.Target) {
				return refuse(i, j)
			}
		}
	}
	return nil
}

func errNilSession(err error) error {
	if err != nil {
		return nil
	}
	return fmt.Errorf("shared node returned no binding session")
}

// route delivers one node-wide verdict event to the binding owning its
// cgroup; once the binding's route scope is known the event must carry it.
func (e *SharedEngine) route(raw RawFullVerdict) {
	if !raw.Shared {
		e.report(fmt.Errorf("shared verdict without scope (generation %d, cgroup %d)", raw.Generation, raw.Cgroup))
		return
	}
	e.mu.Lock()
	if _, retired := e.retired[retiredScope{raw.Cgroup, raw.Scope}]; retired {
		// In flight from a stopped binding: never another binding's.
		e.mu.Unlock()
		return
	}
	i := e.cgroups[raw.Cgroup]
	var unbound error
	if i == nil {
		if now := e.now(); e.unboundReported.IsZero() || now.Sub(e.unboundReported) >= sharedUnboundReportInterval {
			unbound = fmt.Errorf("shared verdict for unbound cgroup %d (scope %d; %d earlier unbound verdicts suppressed)", raw.Cgroup, raw.Scope, e.unboundSuppressed)
			e.unboundReported, e.unboundSuppressed = now, 0
		} else {
			e.unboundSuppressed++
		}
	}
	e.mu.Unlock()
	if i == nil {
		if unbound != nil {
			e.report(unbound)
		}
		return
	}
	i.deliver(raw)
}

// unregister forgets i and tombstones its (cgroup, scope) pairs (zero
// scopes skipped).
func (e *SharedEngine) unregister(i *sharedInstance, scopes ...uint64) {
	// A departing binding's last counts cannot be read: once its route is
	// removed they are unknown, and a read before the removal can miss a
	// refusal made after it. Its refusals may be in the node QUOTA window,
	// so the stall hold starts at every departure.
	e.markStall(e.now())
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.instances, i)
	if e.cgroups[i.binding.CgroupID] == i {
		delete(e.cgroups, i.binding.CgroupID)
	}
	for _, scope := range scopes {
		if scope == 0 {
			continue
		}
		key := retiredScope{i.binding.CgroupID, scope}
		if _, ok := e.retired[key]; ok {
			continue
		}
		if len(e.retiredOrder) >= sharedRetiredScopes {
			delete(e.retired, e.retiredOrder[0])
			e.retiredOrder = e.retiredOrder[1:]
		}
		e.retired[key] = struct{}{}
		e.retiredOrder = append(e.retiredOrder, key)
	}
}

// Close stops the node after every instance was stopped. An error retains
// the node for a retried Close; no binding is admitted after Close found
// none (a Start that reserved its cgroup first makes Close refuse). A node
// start in progress is waited for only until ctx ends.
func (e *SharedEngine) Close(ctx context.Context) error {
	if err := lockFullMutex(ctx, &e.startMu); err != nil {
		return err
	}
	defer e.startMu.Unlock()
	e.mu.Lock()
	live := max(len(e.instances), len(e.cgroups))
	if live == 0 {
		e.closing = true
	}
	e.mu.Unlock()
	if live != 0 {
		return fmt.Errorf("shared engine still owns %d bindings", live)
	}
	if node := e.startedNode(); node != nil {
		if err := node.StopNode(ctx); err != nil {
			return err
		}
		e.nodeMu.Lock()
		e.node = nil
		e.nodeMu.Unlock()
	}
	e.closed = true
	return nil
}

type sharedInstance struct {
	engine  *SharedEngine
	session sharedSession
	binding sandboxpolicy.Binding
	emit    func(RawFullVerdict)
	// mappingsNotEnforceable: the committed publication has no
	// executable-mapping gate (no image index). Under genMu.
	mappingsNotEnforceable bool

	mu sync.Mutex // lifecycle (also serialized by the backend)
	// plan/program are the first activation's inputs (FullStartConfig).
	plan       sandboxpolicy.Plan
	program    *fullpolicy.KernelProgram
	generation uint64 // backend generation of the committed publication
	// epochs are the committed root epochs in backend generations (what
	// CompileFull needs); routeEpochs are IG's, in route generations.
	epochs, routeEpochs map[string]uint64
	removed             bool
	// pending is the backend generation of a publication whose outcome is
	// unknown (PublishCompiled failed other than stale): its route staging
	// pendingRoute is kept, so events the kernel may already produce still
	// decode, until Resume republishes it or AbortPending discards it.
	pending        uint64
	pendingRoute   uint64
	pendingPlan    sandboxpolicy.Plan
	pendingProgram *fullpolicy.KernelProgram

	genMu sync.Mutex
	// generations maps a staged or committed route generation (what the
	// kernel reports) to the backend generation whose provenance decodes it.
	generations map[uint64]uint64
	committed   uint64 // route generation of the committed publication
	scope       uint64 // route scope, known before the first staging (0 before)
	// unconfirmedScope is the scope of a publication whose outcome is
	// unknown (fullruntime.ErrSharedPublishUnknown). A first publication's
	// was minted by IG and is never registered, so deliver never attributes
	// an event by it; a revision's is the live route's registered scope.
	// The latched route, if committed, carries it. Stop tombstones it. One field
	// suffices: IG makes the session terminal after an unknown outcome, so
	// no second minted scope is possible.
	unconfirmedScope uint64
	// latchedRoute and latchedGeneration: the route generation, and the
	// backend generation that decodes it, of a revision whose outcome IG
	// could not decide (fullruntime.ErrSharedPublishUnknown). IG then
	// latches the session, so the route may run that revision for the
	// binding's life: its staging is never unstaged or aborted, so its
	// verdicts are still attributed. Bounded: one per binding (IG publishes
	// nothing after it), dropped with the instance.
	latchedRoute, latchedGeneration uint64
	// fault latches a commit-time protocol fault (a receipt at another
	// generation than compiled, a zero or mismatched receipt scope). Check
	// fails while it is set; only a later clean commit (the compiled
	// generation, the registered nonzero scope) clears it.
	fault error
	// terminal latches IG's refusal of a binding it will never publish
	// again (a refused root-task adoption, a withdrawn route; see
	// sharedTerminal): every later publication is refused without calling
	// IG. terminalAudit: the latched route can only audit (the first
	// published plan, whose class IG froze for the route, and the refused
	// plan were Audit-only, and IG did not report a Strict adoption); the
	// backend also requires its current plan to be Audit-only.
	terminal      error
	terminalAudit bool
	// Verdicts before the scope is known (the live commit-to-receipt window):
	// at most one report per sharedUnboundReportInterval, the rest counted.
	unknownReported   time.Time
	unknownSuppressed uint64
}

var _ FullInstance = (*sharedInstance)(nil)
var _ FullPlanUpdater = (*sharedInstance)(nil)
var _ FullPendingAborter = (*sharedInstance)(nil)
var _ FullTerminalReporter = (*sharedInstance)(nil)

func (i *sharedInstance) deliver(raw RawFullVerdict) {
	i.genMu.Lock()
	generation, scope := i.generations[raw.Generation], i.scope
	var unknown error
	if scope == 0 {
		if now := i.engine.now(); i.unknownReported.IsZero() || now.Sub(i.unknownReported) >= sharedUnboundReportInterval {
			unknown = fmt.Errorf("shared verdict scope %d does not match cgroup %d's route scope 0 (not yet known; %d earlier verdicts suppressed)", raw.Scope, raw.Cgroup, i.unknownSuppressed)
			i.unknownReported, i.unknownSuppressed = now, 0
		} else {
			i.unknownSuppressed++
		}
	}
	i.genMu.Unlock()
	if scope == 0 {
		// Never attributed without a known scope; reports are rate-limited.
		if unknown != nil {
			i.engine.report(unknown)
		}
		return
	}
	if raw.Scope != scope {
		// The scope is registered before anything is staged: an event
		// without a known, matching scope is never attributed.
		i.engine.report(fmt.Errorf("shared verdict scope %d does not match cgroup %d's route scope %d", raw.Scope, raw.Cgroup, scope))
		return
	}
	if generation == 0 {
		i.engine.report(fmt.Errorf("shared verdict for unknown route generation %d (scope %d)", raw.Generation, raw.Scope))
		return
	}
	raw.Generation = generation
	if i.emit != nil {
		i.emit(raw)
	}
}

// ExecMappingsNotEnforceable reports that the committed publication runs
// without the executable-mapping gate (the binding has no image index).
func (i *sharedInstance) ExecMappingsNotEnforceable() bool {
	i.genMu.Lock()
	defer i.genMu.Unlock()
	return i.mappingsNotEnforceable
}

// stage installs route->backend generation provenance before the kernel
// commit can produce events for it, evicting the oldest uncommitted entry.
func (i *sharedInstance) stage(route, generation uint64) {
	i.genMu.Lock()
	defer i.genMu.Unlock()
	if len(i.generations) >= FullVerdictCatalogCapacity {
		var oldest uint64
		for g := range i.generations {
			if g != i.committed && g != i.latchedRoute && (oldest == 0 || g < oldest) {
				oldest = g
			}
		}
		delete(i.generations, oldest)
	}
	i.generations[route] = generation
}

func (i *sharedInstance) unstage(route uint64) {
	i.genMu.Lock()
	defer i.genMu.Unlock()
	if route != i.committed && route != i.latchedRoute {
		delete(i.generations, route)
	}
}

// registerScope records the binding's route scope before anything is staged
// when IG already knows it (a protocol registration's scope cookie), so
// events are checked against it from the kernel commit on. The live product
// publisher instead mints the route scope inside the first publication
// (shared_product_commander.go: a random scope per adopted slot) and
// ScopeCookie stays 0: commit then learns it from the receipt. Until then no
// event is attributed (deliver requires a known, matching scope), so verdicts
// raced between the kernel commit and the receipt are reported, never
// misattributed.
func (i *sharedInstance) registerScope() error {
	i.genMu.Lock()
	known := i.scope
	i.genMu.Unlock()
	if known != 0 {
		return nil
	}
	cookie := i.session.Inspect().ScopeCookie
	if cookie == 0 {
		return nil // learned from the first commit's receipt
	}
	i.genMu.Lock()
	defer i.genMu.Unlock()
	if i.scope == 0 {
		i.scope = cookie
	}
	return nil
}

func (i *sharedInstance) routeScope() uint64 {
	i.genMu.Lock()
	defer i.genMu.Unlock()
	return i.scope
}

// commit records the committed route generation and checks the receipt's
// scope against the registered one, which never changes (IG refuses a
// publication that changes it). Without a pre-registered scope the first
// nonzero receipt scope becomes the registered one. A mismatching or zero
// receipt scope is a fault; events stay checked against the registered scope
// (none while it is unknown).
func (i *sharedInstance) commit(route, scope uint64) error {
	i.genMu.Lock()
	defer i.genMu.Unlock()
	i.committed = route
	if scope == 0 {
		return fmt.Errorf("shared route %d committed without a scope", route)
	}
	if i.scope == 0 {
		i.scope = scope
		return nil
	}
	if i.scope != scope {
		return fmt.Errorf("shared route scope %d does not match the registered scope %d", scope, i.scope)
	}
	return nil
}

func (i *sharedInstance) Activate(ctx context.Context) (fullruntime.PublicationResult, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.generation != 0 {
		return fullruntime.PublicationResult{}, fmt.Errorf("shared binding already activated")
	}
	return i.publishLocked(ctx, i.plan, i.program)
}

// terminalBindingError is an IG refusal after which the binding never
// publishes again (sharedTerminal). Every adoption refusal is terminal; a
// root contract refusal also carries its exec reason (adoptionRefusalReason)
// on the first refusal and on every later one. The policy's Ready reason is
// that reason only under an Audit-only plan: a Strict binding stays
// ProtectionUnconfirmed (the controller's unconfirmed latch wins; the reason
// is in status.error), and after an agent restart the rebind IG refuses
// (ErrSharedBindingWithdrawn) is ProtectionUnconfirmed in either mode.
//
// A refusal of IG's first adoption pass (AdoptionRefusedIdentity: tasks
// besides the init's, as when the workload forked before node-agent bound
// it after start) is marked ForkedBeforeBind: a restart repeats it, so the
// policy reports ExecForkedBeforeBind, not ExecBindingTerminal.
func terminalBindingError(err error) error {
	var refused *fullruntime.ErrSharedAdoptionRefused
	forked := errors.As(err, &refused) && refused.Reason == fullruntime.AdoptionRefusedIdentity
	return adoptionRefusalReason(&sandboxpolicy.ExecBindingTerminalError{Err: err, ForkedBeforeBind: forked})
}

// adoptionRefusalReason adds the exec reason of IG's root contract adoption
// refusals (the kernel's own root and user namespace checks at the adoption
// finish, after node-agent's last lease Check): the same reasons as
// node-agent's own refusals of these conditions.
func adoptionRefusalReason(err error) error {
	var refused *fullruntime.ErrSharedAdoptionRefused
	if !errors.As(err, &refused) {
		return err
	}
	switch refused.Reason {
	case fullruntime.AdoptionRootRefused:
		return errors.Join(err, &sandboxpolicy.BindingRefusedError{Section: "exec", Reason: ExecContainerRootMoved,
			Detail: "IG refused the adoption: the container init's root is not its mount namespace root (chroot or pivot_root); exec protection requires the runtime's container root; the binding is not published again until the container restarts"})
	case fullruntime.AdoptionUserNamespaceNotHost:
		return errors.Join(err, &sandboxpolicy.BindingRefusedError{Section: "exec", Reason: ExecUserNamespaceNotHost,
			Detail: "IG refused the adoption: the container init is not in the host's user namespace (hostUsers: false, or one the workload created); exec protection requires the host user namespace; the binding is not published again until the container restarts"})
	}
	return err
}

// Update cannot publish without the plan; the backend uses UpdatePlan.
func (i *sharedInstance) Update(context.Context, *fullpolicy.KernelProgram) (fullruntime.PublicationResult, error) {
	return fullruntime.PublicationResult{}, fmt.Errorf("shared engine publishes resolved plans only (UpdatePlan)")
}

func (i *sharedInstance) UpdatePlan(ctx context.Context, plan sandboxpolicy.Plan, program *fullpolicy.KernelProgram) (fullruntime.PublicationResult, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.publishLocked(ctx, plan, program)
}

// publishLocked compiles plan's single policy through IG at the route's next
// generation, checks that its matched-rule mapping equals the backend's
// provenance for program, stages route->backend generation and publishes.
// A stale compilation is dropped and recompiled (bounded).
//
// Every cell keeps the live switch invariants R1 to R7
// (docs/features/sandbox-policy.md, "Live switch invariants"), checked by
// TestPublicationInvariants here and TestInvariants in the controller.
//
// Publication table. One attempt's outcome:
//   - committed: PublishCompiled succeeded.
//   - definite: refused before any commit (a stale compilation, any
//     ErrSharedRetryableRefusal, a drain included, a revision IG proved not
//     committed (ErrSharedRevisionNotCommitted: the route read back as the
//     previous one, or a command that never ran), the mapping
//     gate's image-index refusal, a compile or admission error). IG
//     discarded the staged object.
//   - unknown: any other error (ErrSharedPublishUnknown: IG's read-back
//     could not decide, and a revision's session is then terminal; or an
//     error IG does not classify). A reply the program returned stands
//     even after the context ended, so it is not unknown.
//   - terminal: sharedTerminal; endLocked ends the binding.
//
// Context: first (no live route, i.generation 0, nothing pending), update
// (live route, nothing pending), resume (i.pending set on entry: Resume of
// an unknown outcome, the same plan and program), abort (FullBackend drops
// a superseded pending publication before publishing another plan).
//
//	outcome    context     pending / staging                   catalog  custody (fence)        status
//	committed  any         cleared; route committed            Commit   class of the plan,     per commit; VerifyAndMove
//	                                                                     maybeAudit cleared     hands back or weakens. Ready
//	                                                                                            requires a successful
//	                                                                                            attestation of the committed
//	                                                                                            route: a switch whose route
//	                                                                                            fails it keeps the handover
//	                                                                                            (no refence) and is
//	                                                                                            ProtectionUnconfirmed; only a
//	                                                                                            weaken that fails after it is
//	                                                                                            a pending weaken (Ready)
//	definite   update      cleared; attempt unstaged           Abort    unchanged              switch: ExecModeSwitching or
//	                                                                                            Draining (handover kept, last-
//	                                                                                            good Strict true); otherwise
//	                                                                                            ProtectionUnconfirmed (refenced)
//	definite   update      as above                            Abort    unchanged (maybeAudit  the switch's unknown status
//	 after abort of an                                                  stays)                 (no Strict claim): only a
//	 unknown switch                                                                            commit resolves it
//	definite   first,      this attempt (kept so the binding   pending  unchanged              pending (ErrPublicationPending),
//	 retryable (drain      is not stopped: IG refuses a                                        ProtectionUnconfirmed (no route
//	 included), or stale   rebind); each refresh resumes it                                    commits yet: Check fails), with
//	 after SharedPublish-  (SharedPublishAttempts attempts)                                    the cause
//	 Attempts
//	definite   first,      nothing pending: FullBackend stops  -        unchanged              the error; IG latches the
//	 other (compile,       the binding (IG withdraws the                                       withdrawn cgroup, so the next
//	 admission,            cgroup)                                                             bind is ExecBindingTerminalError
//	 provenance,                                                                               for the container's life (no
//	 registerScope)                                                                            switch: nothing live to switch)
//	definite   resume      the earlier unknown stays, its      pending  unchanged (maybeAudit  as unknown: this refusal does
//	                       staging kept; attempt unstaged               stays)                 not resolve the earlier outcome
//	unknown    any         this attempt; earlier staging kept  pending  Audit plan: maybeAudit switch: unknown, no Strict
//	                       (bounded by stage's eviction)                (NativeOutcomeUnknown) claim; otherwise
//	                                                                                            ProtectionUnconfirmed (refenced,
//	                                                                                            or first: nothing committed)
//	-          abort       dropped (AbortPending)              Abort    maybeAudit stays: the  guard of the new plan (a switch
//	                                                                     outcome stays unknown  keeps the handover)
//
// Check rows (FullBackend's deferred Check after the attempt; controller):
//
//	outcome                    controller                          fence
//	committed, Check failed    ProtectionUnconfirmed; the fence    the controller's refence is
//	(lost reply, protocol      step did not run, so a switch keeps refused while the route may be
//	fault)                     its intent (FencePending) and       Audit over a Strict child (R1)
//	                           retries the weaken
//	committed in IG, protocol  not Committed, ProtectionUnconfirmed  told before the fault return
//	fault in node-agent        (protocolFault latches for the     (FullBackend.publication):
//	(publication's generation  record's life); nothing stays      NativeCommitted, or for a
//	or catalog check)          pending for a Resume                generation mismatch
//	                                                               NativeOutcomeUnknown (Audit
//	                                                               plan); the refence is refused
//	unknown switch, then an    the fence refuses the Strict plan  maybeAudit stays; the pending
//	edit back to Strict        (keeps-Audit, disowned): the       publication is not finalized:
//	                           unknown status (no Audit and no    an edit back to Audit resumes
//	                           Strict claim)                      it, a restart ends it (only an
//	                                                              error IG does not classify; after
//	                                                              ErrSharedPublishUnknown, latched:
//	                                                              RestartRequired, restart only)
//	terminal (update or        the binding ends; a switch whose   no weaken: the fence step
//	resume), after a committed weaken was pending reports the end  attests the live route first,
//	switch, weaken pending     (execSwitchEndedMessage, not Ready  which IG withdrew; the child
//	                           or "enforced"); its state stays    stays Strict until the
//	                           until the binding goes             container restarts
//	terminal (update or        the binding ends; the switch state  the latched route may run the
//	resume), after an unknown  stays (ended, mayBeAudit) and is    undecided revision for the
//	switch                     ExecModeSwitchRestartRequired: the  binding's life: its staging and
//	                           route may be Audit, protection      provenance stay (latchedRoute,
//	                           unconfirmed until a restart         FullVerdictCatalog.Retain)
//	terminal, otherwise        the switch state ends, no reason   unchanged
//	                           or metric
//	unknown, unconfirmed       the unknown status (no Strict       as above
//	                           claim), intent kept
//
// Any known commit without the intent clears the switch state (R5), and a
// switch refusal over a binding left unconfirmed by an earlier refresh
// claims no Strict route (R4).
//
// Guard rows (FullBackend, before any attempt; R1, R2):
//
//	guard                       context        publication                         fence
//	kept the handover           update/resume  with the intent (AllowClassChange)  handover kept
//	dropped it (refenced)       update         without the intent: IG refuses the  refenced: ProtectionUnconfirmed
//	                                           class change, the route stays
//	dropped it (refenced)       resume         refused, not resumed (the pending   refenced: ProtectionUnconfirmed
//	                                           publication carries the intent)
//	refused (no prepared        any            none (ProtectionUnconfirmed)        no refence
//	classification; the route
//	may be Audit, R1)
//
// The fence column is FullBackend's: a guard that refenced the child for an
// attempt that does not commit reports the binding unconfirmed. maybeAudit
// (the route may run Audit) is cleared only by a commit, the one event that
// tells the route's class: after an abort IG cannot tell node-agent whether
// the dropped publication committed. A Strict plan meanwhile is refused like
// over an Audit route (ExecModeSwitchRestartRequired), never refenced: the
// same outcome as had the switch committed. The controller keeps the same
// fact (execSwitch.mayBeAudit): it keeps the switch intent whatever the
// selection says, and every non-commit status of that binding is the
// unknown one, never a last-good Strict claim.
func (i *sharedInstance) publishLocked(ctx context.Context, plan sandboxpolicy.Plan, program *fullpolicy.KernelProgram) (fullruntime.PublicationResult, error) {
	if i.removed {
		return fullruntime.PublicationResult{}, fmt.Errorf("shared binding removed")
	}
	if i.terminal != nil {
		return fullruntime.PublicationResult{}, terminalBindingError(i.terminal)
	}
	input, header, err := sharedPublishInput(i.binding, plan, program, i.engine.imageArgv)
	if err != nil {
		return fullruntime.PublicationResult{}, err
	}
	// The executable-mapping gate is on only for an image-only exec section
	// (imageOnlyExec), in the same publish as the policy. Without an image
	// index IG refuses it before any command runs: the policy is published
	// again without the gate, and the status says the mappings are not
	// enforceable.
	wantGate := imageOnlyExec(input.Source)
	input.ExecMap = fullruntime.SharedExecMap{Judge: wantGate}
	// A switch of the live route's class (the controller's intent, a
	// capable product object, and a plan of the other class than the one
	// IG froze): IG is asked to accept the class change. Without the
	// intent or the capability IG refuses it as before
	// (ErrSharedClassChange). Toward Strict (SUB-10616) IG runs its census
	// inside the publish and may refuse with ErrSharedClassChangeTainted.
	classChange := i.engine.classChange
	switching := plan.ExecClassChange && classChange != nil && classChange.Supported() &&
		sandboxpolicy.ExecPlanAuditOnly(plan) != sandboxpolicy.ExecPlanAuditOnly(i.plan)
	if switching {
		classChange.Allow(&input)
	}
	// A resume republishes an unknown outcome: an attempt refused before its
	// commit does not resolve that outcome (the earlier publication may have
	// committed), so the earlier pending publication and its staging stay.
	resuming := i.pending != 0
	priorPending, priorRoute, priorPlan, priorProgram := i.pending, i.pendingRoute, i.pendingPlan, i.pendingProgram
	notCommitted := func(route uint64) {
		if !resuming || route != priorRoute {
			i.unstage(route)
		}
		i.pending, i.pendingRoute, i.pendingPlan, i.pendingProgram = 0, 0, sandboxpolicy.Plan{}, nil
		if resuming {
			i.pending, i.pendingRoute, i.pendingPlan, i.pendingProgram = priorPending, priorRoute, priorPlan, priorProgram
		}
	}
	retriedGate := false
	for attempt := 0; attempt < SharedPublishAttempts; attempt++ {
		compiled, err := i.session.Compile(input)
		if err != nil {
			if sharedTerminal(err) {
				i.endLocked(0, err, plan)
				return fullruntime.PublicationResult{}, terminalBindingError(err)
			}
			if switching && classChange.Draining(err) {
				return fullruntime.PublicationResult{}, &sandboxpolicy.ExecModeSwitchDrainingError{Err: err}
			}
			if errors.Is(err, fullruntime.ErrSharedClassChange) && sandboxpolicy.ExecPlanAuditOnly(i.plan) && !sandboxpolicy.ExecPlanAuditOnly(plan) {
				// Audit to Strict on the live route (its class is frozen
				// at the first publication, i.plan): refused before any
				// command, the last-good Audit route stays. Named like
				// the fence's refusal, so the status says the same.
				return fullruntime.PublicationResult{}, &sandboxpolicy.ExecKeepsAuditError{Err: err}
			}
			return fullruntime.PublicationResult{}, err
		}
		if compiled.Program == nil || compiled.Generation == 0 || !reflect.DeepEqual(compiled.Program.Rules, program.Rules) {
			return fullruntime.PublicationResult{}, fmt.Errorf("shared compilation does not match the backend's verdict provenance")
		}
		if err := i.registerScope(); err != nil {
			return fullruntime.PublicationResult{}, err
		}
		i.stage(compiled.Generation, header.Generation)
		state, err := i.session.PublishCompiled(ctx, compiled)
		if errors.Is(err, fullruntime.ErrSharedCompiledStale) {
			if attempt == SharedPublishAttempts-1 && i.generation == 0 && !resuming {
				// A first publication still stale after every attempt is
				// kept pending like a retryable refusal (owner decision):
				// with nothing pending the backend would stop the binding,
				// and IG refuses the cgroup's rebind. Each refresh resumes
				// it (SharedPublishAttempts attempts), and the binding is
				// ProtectionUnconfirmed with this cause meanwhile.
				i.pending, i.pendingRoute, i.pendingPlan, i.pendingProgram = header.Generation, compiled.Generation, plan, program
				return fullruntime.PublicationResult{}, fmt.Errorf("shared compilation stale after %d attempts: %w", SharedPublishAttempts, err)
			}
			// Refused before any command ran: nothing can be committed.
			notCommitted(compiled.Generation)
			continue
		}
		if sharedTerminal(err) {
			// IG withdrew the route or latched it until the cgroup is
			// empty: nothing of this publication can commit later.
			i.endLocked(compiled.Generation, err, plan)
			return fullruntime.PublicationResult{}, terminalBindingError(err)
		}
		var tainted *fullruntime.SharedClassChangeTaintedError
		if switching && errors.As(err, &tainted) {
			// IG's census (or the kernel's taint token) refused the Audit to
			// Strict switch before any commit of this attempt. A fresh
			// publication: definite, nothing is pending, the last-good
			// Audit route stays. A resume keeps the earlier unknown outcome
			// (that publication may have committed Strict): the refusal is
			// reported pending (ErrPublicationPending), never definite.
			notCommitted(compiled.Generation)
			if resuming {
				return fullruntime.PublicationResult{}, fmt.Errorf("publication %d stays pending (its outcome is unknown) after the resume's class-change census refusal: %w: %w", priorPending, sandboxpolicy.ErrPublicationPending, err)
			}
			census := strictCensus(tainted.Census)
			// The kernel's refusal carries the census that passed: the new
			// Audit activity is the token's move, not in the counts.
			census.KernelMoved = tainted.Kernel
			return fullruntime.PublicationResult{}, &sandboxpolicy.ExecModeSwitchTaintedError{Census: census, Err: err}
		}
		if switching && !resuming && errors.Is(err, fullruntime.ErrSharedClassChangeUnstamped) && errors.Is(err, fullruntime.ErrSharedRevisionNotCommitted) {
			// IG's census could not read the route's Audit history (its
			// setns stash missed a call): refused with nothing published
			// and the Audit route still in force. No history is claimed.
			// A resume keeps the earlier unknown outcome (below).
			notCommitted(compiled.Generation)
			return fullruntime.PublicationResult{}, &sandboxpolicy.ExecModeSwitchTaintedError{Census: sandboxpolicy.ExecStrictCensus{Unstamped: true}, Err: err}
		}
		var outcomeUnknown *fullruntime.ErrSharedPublishUnknown
		draining := err != nil && (errors.Is(err, fullruntime.ErrSharedRevisionDraining) || switching && classChange.Draining(err))
		gateRefused := input.ExecMap.Judge && errors.Is(err, fullruntime.ErrSharedImageIndexUnavailable)
		// A revision IG proved not committed (the route read back as the
		// previous one, or a command that never ran) is definite, also one
		// that the end of ctx stopped.
		retryable := draining || errors.Is(err, fullruntime.ErrSharedRetryableRefusal) || errors.Is(err, fullruntime.ErrSharedRevisionNotCommitted)
		if retryable && !gateRefused && (i.generation != 0 || resuming) && !errors.As(err, &outcomeUnknown) {
			// A definite refusal before its commit (a drain past the
			// timeout, no free policy object, a RETRY command result, a
			// revision not committed): IG discarded the staged object. An update leaves nothing
			// pending and the last-good route stays (a pending one would
			// make the next Replace resume it); a resume keeps the earlier
			// unknown outcome. A first publication (no live route, nothing
			// pending) stays pending below: with nothing pending the
			// backend would stop the binding, and IG refuses the rebind.
			notCommitted(compiled.Generation)
			if switching && draining {
				return fullruntime.PublicationResult{}, &sandboxpolicy.ExecModeSwitchDrainingError{Err: err}
			}
			return fullruntime.PublicationResult{}, err
		}
		if gateRefused && !errors.As(err, &outcomeUnknown) {
			// Refused before any command, or a kernel refusal that BPF
			// undid: nothing of this attempt was committed. A resume keeps
			// the earlier unknown outcome until an attempt commits.
			notCommitted(compiled.Generation)
			if errors.Is(err, fullruntime.ErrSharedRetryableRefusal) && !retriedGate {
				// A transient kernel refusal: try the gate once more.
				retriedGate = true
				attempt--
				continue
			}
			// No sealed image set: publish without the gate. IG keeps a
			// binding's image set for the container's life (a revision does
			// not build it again), so the gate returns only with a new
			// binding (a container start). A policy that itself needs the
			// index is refused again.
			input.ExecMap = fullruntime.SharedExecMap{}
			attempt-- // once (Judge is now off): not a stale race
			continue
		}
		if err != nil {
			// The outcome may be unknown (the kernel may have committed):
			// keep the staging pending until Resume or AbortPending. A
			// revision's ErrSharedPublishUnknown also makes IG's session
			// terminal (ErrSharedBindingWithdrawn at the next publish).
			i.pending, i.pendingRoute, i.pendingPlan, i.pendingProgram = header.Generation, compiled.Generation, plan, program
			var unknown *fullruntime.ErrSharedPublishUnknown
			if errors.As(err, &unknown) && unknown.Scope != 0 {
				// Kept for Stop's tombstone only: an unconfirmed scope
				// never attributes an event.
				i.genMu.Lock()
				i.unconfirmedScope = unknown.Scope
				i.genMu.Unlock()
			}
			if errors.As(err, &unknown) && i.generation != 0 {
				// A revision IG could not decide: its session is latched,
				// and the kernel may run this revision until the route is
				// withdrawn. Its staging stays (see latchedRoute).
				i.genMu.Lock()
				i.latchedRoute, i.latchedGeneration = compiled.Generation, header.Generation
				i.genMu.Unlock()
				// Never finalized: the controller reports it at once.
				err = fmt.Errorf("%w: %w", err, sandboxpolicy.ErrPublicationLatched)
			}
			return fullruntime.PublicationResult{}, err
		}
		i.pending, i.pendingRoute, i.pendingPlan, i.pendingProgram = 0, 0, sandboxpolicy.Plan{}, nil
		var mismatch error
		if state.Generation != compiled.Generation {
			// Committed, but at an unexpected generation: keep decoding it and
			// report the protocol fault alongside the committed result.
			i.unstage(compiled.Generation)
			i.stage(state.Generation, header.Generation)
			mismatch = fmt.Errorf("shared route committed generation %d, compiled for %d", state.Generation, compiled.Generation)
		}
		if err := i.commit(state.Generation, state.Scope); err != nil {
			mismatch = errors.Join(mismatch, err)
		}
		i.genMu.Lock()
		i.fault = mismatch
		i.mappingsNotEnforceable = wantGate && !input.ExecMap.Judge
		i.genMu.Unlock()
		i.generation = header.Generation
		// IG epochs are route generations; the backend compiles its
		// provenance at its own generations. A retained IG epoch keeps the
		// policy's backend epoch, a new one is an activation at this one.
		epochs := make(map[string]uint64, len(compiled.Epochs))
		for id, epoch := range compiled.Epochs {
			if previous, ok := i.routeEpochs[id]; ok && previous == epoch && i.epochs[id] != 0 {
				epochs[id] = i.epochs[id]
			} else {
				epochs[id] = header.Generation
			}
		}
		i.epochs, i.routeEpochs = epochs, compiled.Epochs
		if switching {
			// IG froze the new class: later refusals (endLocked, the
			// Audit to Strict refusal above) read it from i.plan.
			i.plan = plan
		}
		return fullruntime.PublicationResult{Committed: true, Generation: header.Generation}, mismatch
	}
	return fullruntime.PublicationResult{}, fmt.Errorf("shared compilation stale after %d attempts: %w", SharedPublishAttempts, fullruntime.ErrSharedCompiledStale)
}

// sharedTerminal reports an IG refusal after which the binding never
// publishes again: a refused root-task adoption (its route withdrawn, or
// under Strict latched fail-closed until the cgroup is empty) or a withdrawn
// route (also IG's answer to every publication after an unconfirmed first
// one, and to a rebind of the cgroup).
func sharedTerminal(err error) bool {
	return errors.As(err, new(*fullruntime.ErrSharedAdoptionRefused)) || errors.Is(err, fullruntime.ErrSharedBindingWithdrawn)
}

// endLocked latches IG's terminal refusal of a publication of plan and
// discards the pending publication with its route staging (route 0: nothing
// of this attempt was staged). The latched route is Audit only if plan and
// the first published plan (i.plan: IG froze the route's class at the first
// publication) were Audit-only and IG did not refuse a Strict adoption
// (AdoptionRefusedIdentity never reports Audit: Strict, the safe direction).
func (i *sharedInstance) endLocked(route uint64, terminal error, plan sandboxpolicy.Plan) {
	if route != 0 {
		i.unstage(route)
	}
	if i.pending != 0 && i.pendingRoute != route {
		i.unstage(i.pendingRoute)
	}
	i.pending, i.pendingRoute, i.pendingPlan, i.pendingProgram = 0, 0, sandboxpolicy.Plan{}, nil
	var adoption *fullruntime.ErrSharedAdoptionRefused
	i.terminal = terminal
	i.terminalAudit = sandboxpolicy.ExecPlanAuditOnly(plan) && sandboxpolicy.ExecPlanAuditOnly(i.plan) && (!errors.As(terminal, &adoption) || adoption.Audit)
}

// TerminalError reports whether the latched route can only audit and IG's
// latched terminal refusal (nil: none).
// LatchedGeneration is the backend generation of a revision IG could not
// decide (latchedGeneration; 0 none): its provenance must stay decodable.
func (i *sharedInstance) LatchedGeneration() uint64 {
	i.genMu.Lock()
	defer i.genMu.Unlock()
	return i.latchedGeneration
}

func (i *sharedInstance) TerminalError() (audit bool, cause error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.terminalAudit, i.terminal
}

// Resume republishes a publication whose outcome was unknown.
func (i *sharedInstance) Resume(ctx context.Context) (fullruntime.PublicationResult, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.terminal != nil {
		return fullruntime.PublicationResult{}, terminalBindingError(i.terminal)
	}
	if i.pending == 0 {
		return fullruntime.PublicationResult{}, fmt.Errorf("shared publication has nothing pending")
	}
	return i.publishLocked(ctx, i.pendingPlan, i.pendingProgram)
}

// AbortPending discards an unknown-outcome publication superseded by the
// backend, with its route staging.
func (i *sharedInstance) AbortPending(context.Context) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.pending == 0 {
		return nil
	}
	i.genMu.Lock()
	if i.generations[i.pendingRoute] == i.pending && i.pendingRoute != i.committed && i.pendingRoute != i.latchedRoute {
		delete(i.generations, i.pendingRoute)
	}
	i.genMu.Unlock()
	i.pending, i.pendingRoute, i.pendingPlan, i.pendingProgram = 0, 0, sandboxpolicy.Plan{}, nil
	return nil
}

func (i *sharedInstance) Generation() uint64 {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.generation
}

func (i *sharedInstance) PendingGeneration() uint64 {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.pending
}

func (i *sharedInstance) Epochs() map[string]uint64 {
	i.mu.Lock()
	defer i.mu.Unlock()
	out := make(map[string]uint64, len(i.epochs))
	for k, v := range i.epochs {
		out[k] = v
	}
	return out
}

// Check confirms the binding's protection. A binding is protected only
// if the node is Ready and IG reports the binding protected at the route
// generation this instance committed (fullruntime.SharedBindingStatus.Protected:
// attached, published, not WithdrawPending, that generation, no refused
// adoption, no fault).
func (i *sharedInstance) Check(ctx context.Context) error {
	_, err := i.attestFenceGeneration(ctx)
	return err
}

// TerminalCheck is Check for a binding IG ended (TerminalError): explained
// holds the binding status faults that the latched refusal itself causes (the
// refused adoption, the unpublished or withdrawn route, its generation, a
// status Fault wrapping the refusal or the withdrawal); other holds every
// other cause (node not Ready, a protocol fault, unattached receipts, any
// other Fault), which a container restart alone does not fix.
func (i *sharedInstance) TerminalCheck(ctx context.Context) (explained, other error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	status := i.session.Inspect()
	i.genMu.Lock()
	committed, fault := i.committed, i.fault
	i.genMu.Unlock()
	if fault != nil {
		fault = fmt.Errorf("shared binding protocol fault: %w", fault)
	}
	// mine: the status with only the refusal's own faults (Protected's
	// text for each); rest: the status without them.
	mine, rest := fullruntime.SharedBindingStatus{Attached: true}, status
	mine.Removed, mine.WithdrawPending, mine.Adoption = status.Removed, status.WithdrawPending, status.Adoption
	mine.RoutePublished, mine.Generation = status.RoutePublished, status.Generation
	rest.Removed, rest.RoutePublished, rest.WithdrawPending, rest.Adoption = false, true, false, nil
	rest.Generation = max(committed, 1)
	if status.Fault != nil && refusalOnly(status.Fault) {
		mine.Fault, rest.Fault = status.Fault, nil
	}
	return mine.Protected(committed), errors.Join(i.engine.nodeReady(), fault, rest.Protected(rest.Generation), ctx.Err())
}

// refusalOnly reports whether every cause in err is IG's adoption refusal
// or its withdrawal: each branch of a multi-%w wrap must reach one, and any
// other leaf (a route read error) is not explained by the refusal.
func refusalOnly(err error) bool {
	if err == fullruntime.ErrSharedBindingWithdrawn {
		return true
	}
	if _, ok := err.(*fullruntime.ErrSharedAdoptionRefused); ok {
		return true
	}
	switch u := err.(type) {
	case interface{ Unwrap() []error }:
		inner := u.Unwrap()
		return len(inner) != 0 && !slices.ContainsFunc(inner, func(e error) bool { return !refusalOnly(e) })
	case interface{ Unwrap() error }:
		return u.Unwrap() != nil && refusalOnly(u.Unwrap())
	}
	return false
}

// attestFenceGeneration observes the same native receipt used by Check.
// committed is the shared route generation, not the backend publication counter.
func (i *sharedInstance) attestFenceGeneration(ctx context.Context) (uint64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	status := i.session.Inspect()
	i.genMu.Lock()
	committed, fault := i.committed, i.fault
	i.genMu.Unlock()
	if fault != nil {
		fault = fmt.Errorf("shared binding protocol fault: %w", fault)
	}
	if err := errors.Join(i.engine.nodeReady(), fault, status.Protected(committed)); err != nil {
		return 0, err
	}
	// IG's Inspect and Ready take no context: a reading that ended after ctx
	// confirms nothing.
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return committed, nil
}

// RootStatus is IG's per-binding root anchor report: exec passes outside the
// anchored root, and whether the kernel recorded the anchor.
func (i *sharedInstance) RootStatus() (uint64, bool) {
	status := i.session.Inspect()
	return status.RootMismatches, status.RootAnchored
}

// ExecLimitLeak reports this binding's own-limit (QUOTA) and account-leak
// state from IG SharedBindingStatus. TaskLimited / WorkLimited are set only
// when the refusal count is readable (RefusalsKnown) and moved within IG's
// refusal window; TaskLimited is also set while IG holds an Audit binding past
// its TASK limit (OverLimitHeld, readable or not), with the count of the
// tasks whose checks could not be verified. Unreaped is meaningful only with the
// TASK share full. A report only, never a Fault.
func (i *sharedInstance) ExecLimitLeak() sandboxpolicy.ExecLimitLeak {
	status := i.session.Inspect()
	out := sandboxpolicy.ExecLimitLeak{
		TaskUsed: status.TaskUsed, WorkUsed: status.WorkUsed,
		TaskLimit: status.TaskLimit, WorkLimit: status.WorkLimit,
	}
	if status.RefusalsKnown {
		out.TaskLimited = status.RefusedTaskActive
		out.WorkLimited = status.RefusedWorkActive
		out.Stalled = status.StalledActive
	}
	if status.OverLimitHeld {
		out.TaskLimited, out.OverLimitHeld = true, true
		out.OverLimitRunning, out.OverLimitKnown = status.OverLimitRunning, status.OverLimitKnown
	}
	if out.TaskLimited {
		out.Unreaped = status.Unreaped
	}
	switch status.LeakState {
	case fullruntime.SharedLeakChecked:
		out.SuspectedLeaks = status.SuspectedLeaks
	case fullruntime.SharedLeakUnreadable:
		out.LeakUnreadable = true
	}
	return out
}

// protocolFault is the latched commit-time protocol fault (nil: none).
func (i *sharedInstance) protocolFault() error {
	i.genMu.Lock()
	defer i.genMu.Unlock()
	return i.fault
}

// nodeReady is the started node's Ready; a node not (yet) started is not.
func (e *SharedEngine) nodeReady() error {
	node := e.startedNode()
	if node == nil {
		return fmt.Errorf("shared node not started: %w", fullruntime.ErrSharedNativeUnavailable)
	}
	return node.Ready()
}

func (i *sharedInstance) Detached() bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.removed
}

// Stop removes the binding at its route's generation. The physical account
// (pins, slot) is released only by node teardown (Close).
func (i *sharedInstance) Stop(ctx context.Context) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.removed {
		return nil
	}
	var generation uint64
	if status := i.session.Inspect(); status.RoutePublished {
		generation = status.Generation
	}
	if err := i.session.Remove(ctx, generation); err != nil {
		return err
	}
	i.removed = true
	scope := i.routeScope()
	if scope == 0 {
		scope = i.session.Inspect().ScopeCookie
	}
	i.genMu.Lock()
	unconfirmed := i.unconfirmedScope
	i.genMu.Unlock()
	// An unconfirmed first publication's late events (its latched route)
	// are dropped as retired, not reported as an unbound cgroup.
	i.engine.unregister(i, scope, unconfirmed)
	return nil
}

// SharedNodeHealth is one reading of the node's health witnesses.
type SharedNodeHealth struct {
	// Unavailable is the product engine's refusal at agent start (wraps
	// fullruntime.ErrSharedNativeUnavailable); nothing was started.
	Unavailable error
	// StartErr is the last failed node start while none succeeded.
	StartErr error
	// AttachRefusal is the native attach capacity refusal IG reported while
	// a node start is still retrying (nil once cleared, or once the start
	// ended). Status only.
	AttachRefusal error
	// BindingFaults joins the bindings' latched commit-time protocol faults
	// (Degraded here; each one also fails its binding's Check).
	BindingFaults                  error
	Started                        bool
	Ready, FailClosedErr, FactsErr error
	// ArgvErr is the argv witness fault: a failed Strict kill of the commit
	// check or an unreadable witness (IG makes the node NotReady for both).
	// HasArgv: the object has argv facts (Argv is read).
	ArgvErr error
	HasArgv bool
	Argv    fullruntime.SharedArgvHealth
	// Degraded is the node's Degraded conditions.
	Degraded    error
	CountersErr error
	FailClosed  fullruntime.SharedFailClosedHealth
	Facts       fullruntime.SharedFactHealth
	Counters    fullruntime.KernelEventCounters
	// HeldLeakDetails are the node-level account-leak Degraded lines (reason
	// ExecSlotLeak), HeldUnreapedDetails the exited-but-unreaped slots (reason
	// ExecTaskLimit, not a leak), one per held exec binding (a gone container's
	// withdrawn route included), named where the name is known. Never NotReady.
	HeldLeakDetails     []string
	HeldUnreapedDetails []string
	// StalledBindings names the live bindings refused within the IG refusal
	// window while the node reaper was stalled (SharedBindingStatus
	// StalledActive): the stall may be the cause (ExecReaperStalled).
	StalledBindings []string
	// StalledEarlier: a stalled refusal that no live binding flags may be in
	// the node QUOTA window (a binding reported stalled has since gone,
	// turned unreadable or cleared, or a binding's stalled count rose).
	StalledEarlier bool
	// RefusalsUnknown counts the live bindings whose refusal counts could
	// not be read: their refusals cannot be attributed.
	RefusalsUnknown int
}

// Health reads the node's witnesses without starting it and never waits on a
// start in progress.
func (e *SharedEngine) Health() SharedNodeHealth {
	e.nodeMu.Lock()
	node, startErr, attachErr := e.node, e.startErr, e.attachErr
	e.nodeMu.Unlock()
	if node == nil {
		return SharedNodeHealth{Unavailable: e.unavailable, StartErr: startErr, AttachRefusal: attachErr}
	}
	h := SharedNodeHealth{Started: true, Ready: node.Ready(), BindingFaults: e.bindingFaults(), Degraded: node.Degraded()}
	h.FailClosed, h.FailClosedErr = node.FailClosedHealth()
	h.Facts, h.FactsErr = node.FactHealth()
	h.Argv, h.ArgvErr = node.ArgvHealth()
	h.HasArgv = !errors.Is(h.ArgvErr, fullruntime.ErrSharedNativeUnavailable)
	if !h.HasArgv {
		h.ArgvErr = nil
	}
	h.Counters, h.CountersErr = node.KernelEventCounters()
	h.HeldLeakDetails, h.HeldUnreapedDetails = e.heldLeakDetails(node)
	var scopes []uint64
	var counts map[uint64]uint64
	h.StalledBindings, scopes, counts, h.RefusalsUnknown = e.stalledBindings()
	h.StalledEarlier = e.stallEarlierHeld(scopes, counts, h.FailClosed, h.FailClosedErr)
	return h
}

// stallEarlierHeld reports whether a stalled refusal that no live binding
// flags may be in the node QUOTA window. It marks the time of this Health
// when a binding instance reported stalled at the last one is no longer
// (gone, unreadable, or readable and clear: its own 60 s flag can clear while
// the node window, which ends at its last sample, still holds the refusals),
// and when the stalled count of a live readable instance rose since the last
// Health, or is nonzero on one not seen readable before (the flag comes from
// a report cached apart from the counts). unregister marks every departure
// too (markStall), since a departed binding's final counts are unknown. Instances are told apart by
// ScopeCookie, so a restarted container with the same name is another one.
// The mark holds while the node window, as of its last sample, still reaches
// back to it. Without a sample, or with an unreadable window, it is kept. An
// empty window ends it only when its last sample is at or after the mark:
// node and binding counters are polled apart, so an older empty sample says
// nothing of the refusals before it. Bounded: one time, the stalled
// instances and one count per live readable instance.
func (e *SharedEngine) stallEarlierHeld(stalled []uint64, counts map[uint64]uint64, fc fullruntime.SharedFailClosedHealth, fcErr error) bool {
	now := e.now()
	e.stallMu.Lock()
	defer e.stallMu.Unlock()
	for scope := range e.stallPrev {
		if !slices.Contains(stalled, scope) {
			// Found at this Health, so it left at or before now.
			e.markStallLocked(now)
		}
	}
	e.stallPrev = make(map[uint64]struct{}, len(stalled))
	for _, scope := range stalled {
		e.stallPrev[scope] = struct{}{}
	}
	for scope, n := range counts {
		if prev, seen := e.stallSeen[scope]; n > prev || !seen && n > 0 {
			e.markStallLocked(now)
		}
	}
	e.stallSeen = counts
	if e.stallMark.IsZero() || fc.LastSample.IsZero() || fcErr != nil && !failClosedDegradedOnly(fcErr) {
		return !e.stallMark.IsZero()
	}
	// The window (from its first sample to LastSample) no longer reaches
	// back to the mark, or, sampled at or after the mark, holds no QUOTA
	// refusal at all.
	if fc.Recent.Quota == 0 && !fc.LastSample.Before(e.stallMark) || fc.LastSample.Add(-fc.RecentSpan).After(e.stallMark) {
		e.stallMark = time.Time{}
		return false
	}
	return true
}

// markStall starts or extends the stall hold at t (stallEarlierHeld).
func (e *SharedEngine) markStall(t time.Time) {
	e.stallMu.Lock()
	defer e.stallMu.Unlock()
	e.markStallLocked(t)
}

// markStallLocked moves stallMark to t, never back: a concurrent Health
// and unregister can mark out of order. Holds stallMu.
func (e *SharedEngine) markStallLocked(t time.Time) {
	if t.After(e.stallMark) {
		e.stallMark = t
	}
}

// failClosedDegradedOnly reports a fail-closed health error that is only the
// Degraded verdict (as IG returns it with readable counts), not an unknown or
// NotReady witness.
func failClosedDegradedOnly(err error) bool {
	return errors.Is(err, fullruntime.ErrSharedFailClosedDegraded) && !errors.Is(err, fullruntime.ErrSharedFailClosedNotReady) && !errors.Is(err, fullruntime.ErrSharedFailClosedUnknown)
}

// stalledBindings names the live bindings whose refusals within the IG
// refusal window were made while the node reaper was stalled (sorted, for
// the status line), with their instances (ScopeCookie) for the memory. It
// also returns the stalled count of every live binding with readable counts,
// by instance, and how many live bindings have unreadable counts.
func (e *SharedEngine) stalledBindings() (names []string, scopes []uint64, counts map[uint64]uint64, unknown int) {
	e.mu.Lock()
	instances := make([]*sharedInstance, 0, len(e.instances))
	for i := range e.instances {
		instances = append(instances, i)
	}
	e.mu.Unlock()
	counts = make(map[uint64]uint64, len(instances))
	for _, i := range instances {
		s := i.session.Inspect()
		if !s.RefusalsKnown {
			unknown++
			continue
		}
		counts[s.ScopeCookie] = s.StalledTask + s.StalledWork
		if !s.StalledActive {
			continue
		}
		name := bindingDisplayName(i.binding)
		if name == "" {
			name = fmt.Sprintf("exec binding slot %d", s.RouteSlot)
		}
		names = append(names, name)
		scopes = append(scopes, s.ScopeCookie)
	}
	slices.Sort(names)
	return names, scopes, counts, unknown
}

// heldLeakDetails resolves the node's held exec accounts to node Degraded
// lines, named per binding. leak lines (ExecSlotLeak) carry a suspected or
// unreadable account; unreaped lines (ExecTaskLimit) carry exited processes the
// container's own parent did not reap (not a leak). A name is remembered from a
// read where the binding was still live (e.leakNames, bounded by the held
// scopes), so a gone container's withdrawn-route account is still named; a
// scope never seen live is "exec binding slot N". A report only, never NotReady.
//
// On a read error the remembered names are kept (one failed read must not lose
// a gone container's name) and the single line says the slots could not be
// read; names are dropped only after a successful read in which a scope is no
// longer held.
func (e *SharedEngine) heldLeakDetails(node sharedNode) (leak, unreaped []string) {
	leaks, err := node.HeldLeaks()
	e.leakMu.Lock()
	defer e.leakMu.Unlock()
	if err != nil {
		return []string{"held exec slots could not be read: " + err.Error()}, nil
	}
	if len(leaks) == 0 {
		e.leakNames = nil // nothing held: forget every name
		return nil, nil
	}
	// Names of the scopes held now, from the live bindings.
	e.mu.Lock()
	live := make(map[uint64]string, len(e.instances))
	for i := range e.instances {
		if name := bindingDisplayName(i.binding); name != "" {
			live[i.routeScope()] = name
		}
	}
	e.mu.Unlock()
	remembered := make(map[uint64]string, len(leaks))
	for _, l := range leaks {
		name := live[l.Scope]
		if name == "" {
			name = e.leakNames[l.Scope] // a gone container, named when live
		}
		if name != "" {
			remembered[l.Scope] = name
		} else {
			name = fmt.Sprintf("exec binding slot %d", l.Slot)
		}
		if line := sharedHeldLeakLine(l, name); line != "" {
			leak = append(leak, line)
		}
		if l.Unreaped > 0 {
			unreaped = append(unreaped, fmt.Sprintf("%d exited process(es) on %s were not reaped by the container's own parent and keep their exec slots", l.Unreaped, name))
		}
	}
	e.leakNames = remembered // drop every scope no longer held
	return leak, unreaped
}

// sharedHeldLeakLine is one account-leak Degraded line (ExecSlotLeak): a
// suspected charge with no live owner, or a leak check that could not read,
// naming the binding and whether its container is gone (a withdrawn route).
// Empty when the held entry carries neither (unreaped only, reported apart).
func sharedHeldLeakLine(l fullruntime.SharedHeldLeak, name string) string {
	gone := ""
	if l.Withdrawn {
		gone = " (container gone)"
	}
	var parts []string
	if l.Suspected > 0 {
		parts = append(parts, fmt.Sprintf("%d account charge(s) with no live owner", l.Suspected))
	}
	if l.State == fullruntime.SharedLeakUnreadable {
		parts = append(parts, "the account leak check could not read")
	}
	if len(parts) == 0 {
		return ""
	}
	return fmt.Sprintf("exec slot leak on %s%s: %s", name, gone, strings.Join(parts, "; "))
}

// bindingFaults joins the latched protocol faults of the live bindings.
func (e *SharedEngine) bindingFaults() error {
	e.mu.Lock()
	instances := make([]*sharedInstance, 0, len(e.instances))
	for i := range e.instances {
		instances = append(instances, i)
	}
	e.mu.Unlock()
	var faults []error
	for _, i := range instances {
		if err := i.protocolFault(); err != nil {
			faults = append(faults, fmt.Errorf("cgroup %d: %w", i.binding.CgroupID, err))
		}
	}
	return errors.Join(faults...)
}

// ApplySharedNodeHealth maps h into status's Ready and Degraded conditions.
//
// Ready: an engine refused at agent start is False (KernelNotQualified when
// the running kernel is not a qualified build, otherwise
// SharedEngineUnavailable, with the typed reason), a node start still
// retrying a native attach capacity refusal is False
// (SharedNodeAttachCapacity, with the refusal), a node whose start failed is
// False (SharedNodeStartFailed, with the error), a node not started is False
// (SharedNodeNotStarted, or any controller Ready=False reason, such as a
// binding refused before the node started)
// and a node whose Ready fails, or whose fail-closed witness is NotReady or
// unknown, is False (SharedNodeNotReady). A Ready node never raises Ready: the
// controller's Ready condition (True only when every binding's Check passed)
// is kept, and absent one Ready is False (ReadyUnreported).
//
// Degraded (D2: never NotReady on its own) is merged into an existing
// Degraded condition: an existing True one keeps its reason and message and
// gains ours; an existing Unknown one is kept, or, when ours is True, becomes
// ours with the Unknown reason and message added to the message. A healthy
// node never turns it into Healthy. Ours reports a fail-closed Degraded
// window, a refused task without birth lineage in that window
// (RuntimeEntry), verdict event loss, the image ledger fault, a missed setns
// stash (SetnsStashMissed: Audit to Strict is refused on the node), any other
// Degraded condition of a product node (SharedNodeDegraded: also a stash miss
// count that IG cannot read), a binding's latched protocol fault
// (BindingProtocolFault) and unavailable witnesses.
func ApplySharedNodeHealth(status *api.NodeStatus, h SharedNodeHealth, observedGeneration int64, now metav1.Time) {
	ready := metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: "ReadyUnreported", ObservedGeneration: observedGeneration, LastTransitionTime: now}
	degraded := metav1.Condition{Type: "Degraded", Status: metav1.ConditionFalse, Reason: "Healthy", ObservedGeneration: observedGeneration, LastTransitionTime: now}
	var notReady, details []string
	reasons := map[string]struct{}{}
	// IG returns an error for a Degraded window too. The witness was read and
	// the window is a warning, so it is the Degraded state, not a failure.
	if failClosedDegradedOnly(h.FailClosedErr) {
		h.FailClosedErr, h.FailClosed.State = nil, fullruntime.SharedFailClosedDegraded
	}
	// An engine that is unavailable or not started enforces nothing,
	// whatever the controller last committed.
	if h.Unavailable != nil || !h.Started {
		status.AppliedGeneration = 0
	}
	switch {
	case errors.Is(h.Unavailable, ErrKernelNotQualified):
		ready.Reason, ready.Message = "KernelNotQualified", h.Unavailable.Error()
	case h.Unavailable != nil:
		ready.Reason, ready.Message = "SharedEngineUnavailable", h.Unavailable.Error()
	case !h.Started && h.AttachRefusal != nil:
		ready.Reason, ready.Message = "SharedNodeAttachCapacity", "native attach refused, start retrying: "+h.AttachRefusal.Error()
	case !h.Started && h.StartErr != nil:
		ready.Reason, ready.Message = "SharedNodeStartFailed", h.StartErr.Error()
	case !h.Started:
		ready.Reason, ready.Message = "SharedNodeNotStarted", "shared node not started"
		// A node that holds nothing of the policy (no selected running
		// container, nothing installed or adopted) has nothing to start
		// the shared node for: it keeps the controller's Ready=True
		// (SUB-10719). The node starts on the first exec binding. A
		// qualification node is never Ready.
		if c, ok := idleReady(status); ok && !h.Qualification {
			ready.Reason, ready.Message = c.Reason, c.Message+"; shared node not started (it starts on the first exec binding)"
			ready.Status = metav1.ConditionTrue
			break
		}
		// The node starts on the first binding. Any controller Ready=False
		// reason (a binding refused before that, such as ExecPolicyTooLarge
		// or a compile error, but also NotReady or CleanupPending) is more
		// specific and is kept. A controller Ready=Unknown is not kept.
		for _, c := range status.Conditions {
			if c.Type == "Ready" && c.Status == metav1.ConditionFalse && c.Reason != "" {
				ready.Reason, ready.Message = c.Reason, c.Message+"; shared node not started"
			}
		}
	default:
		if h.Ready != nil {
			notReady = append(notReady, "node: "+h.Ready.Error())
		}
		// IG Ready is sampled before the argv witness, so it can miss a
		// fault the witness already reports.
		if h.ArgvErr != nil {
			notReady = append(notReady, "argv check fault")
		}
		if h.FailClosedErr != nil {
			notReady = append(notReady, "fail-closed witness: "+h.FailClosedErr.Error())
		} else if h.FailClosed.State == fullruntime.SharedFailClosedUnknown || h.FailClosed.State == fullruntime.SharedFailClosedNotReady {
			notReady = append(notReady, "fail-closed rate "+h.FailClosed.State.String())
		}
		conditions := errors.Join(h.Ready, h.Degraded)
		if h.FailClosedErr == nil && h.FailClosed.State == fullruntime.SharedFailClosedDegraded || errors.Is(conditions, fullruntime.ErrSharedFailClosedDegraded) {
			reasons["FailClosedDegraded"] = struct{}{}
		}
		if errors.Is(conditions, fullruntime.ErrSharedVerdictEventLoss) {
			reasons["VerdictEventLoss"] = struct{}{}
		}
		// ENTRY (a task without birth lineage, such as a runtime exec entry)
		// is outside the fail-closed rate, so it never makes a policy
		// NotReady. It stays visible: Degraded for the 60 s window after one
		// (SUB-10297). A managed task that lost its lineage would show here
		// too.
		if h.FailClosedErr == nil && h.FailClosed.Recent.Entry > 0 {
			reasons["RuntimeEntry"] = struct{}{}
			details = append(details, fmt.Sprintf("tasks without birth lineage refused (ENTRY, outside the fail-closed rate): %d in %s", h.FailClosed.Recent.Entry, h.FailClosed.RecentSpan))
		}
		// QUOTA (cell 14) and UNSUPPORTED (cell 15) are taken out of the
		// fail-closed rate, so like ENTRY they never make the node NotReady;
		// the node is Degraded while they happen (the IG live node reports
		// either as Degraded). A per-container own-share refusal is not a node
		// fault, and a fork IG does not support is counted apart.
		// A refusal made while the node reaper was stalled is counted in
		// QUOTA too.
		// The node QUOTA count and the binding counts come from different
		// polls, so the count never carries a stall claim: it is reported
		// as is. ExecReaperStalled names the live stalled bindings only.
		// ExecOwnLimit needs a certain attribution: no live stalled
		// binding, no earlier stall held (StalledEarlier: a stalled binding
		// left, a stalled count rose, or any binding departed with its final
		// counts unknown, within the window), and every live binding
		// readable. Otherwise the count is ExecShareRefusals.
		//
		//	live stalled | earlier held | unreadable | QUOTA > 0 | reasons
		//	yes          | any          | any        | yes       | ExecReaperStalled, ExecShareRefusals
		//	yes          | any          | any        | no        | ExecReaperStalled
		//	no           | yes          | any        | yes       | ExecShareRefusals
		//	no           | no           | yes        | yes       | ExecShareRefusals
		//	no           | no           | no         | yes       | ExecOwnLimit
		//	no           | any          | any        | no        | none
		//
		// "earlier held" covers a stalled count that rose since the last
		// Health with StalledActive still false; when it ends:
		// stallEarlierHeld.
		if len(h.StalledBindings) > 0 {
			reasons["ExecReaperStalled"] = struct{}{}
			details = append(details, "exec refusals while the node agent's exec slot reaper was stalled (the stall may be the cause; not reported as the containers' own limit) on "+strings.Join(h.StalledBindings, ", "))
		}
		switch {
		case h.FailClosedErr != nil || h.FailClosed.Recent.Quota == 0:
		case len(h.StalledBindings) > 0 || h.StalledEarlier || h.RefusalsUnknown > 0:
			reasons["ExecShareRefusals"] = struct{}{}
			details = append(details, fmt.Sprintf("exec share refusals (QUOTA, not attributed: a container's own limit or an exec slot reaper stall): %d in %s", h.FailClosed.Recent.Quota, h.FailClosed.RecentSpan))
		default:
			reasons["ExecOwnLimit"] = struct{}{}
			details = append(details, fmt.Sprintf("exec own-limit refusals (QUOTA, a container's own share is full or contended, not a node fault): %d in %s", h.FailClosed.Recent.Quota, h.FailClosed.RecentSpan))
		}
		if h.FailClosedErr == nil && h.FailClosed.Recent.Unsupported > 0 {
			reasons["ExecUnsupportedFork"] = struct{}{}
			details = append(details, fmt.Sprintf("exec refusals of a fork that IG does not support (UNSUPPORTED, counted apart from the fail-closed rate): %d in %s", h.FailClosed.Recent.Unsupported, h.FailClosed.RecentSpan))
		}
		// Node-level account leaks, a gone container's withdrawn
		// route included. Degraded, never NotReady: a per-policy ExecSlotLeak
		// covers a live binding's own policy, this is the node's view. Unreaped
		// slots are not a leak: their own reason (ExecTaskLimit).
		if len(h.HeldLeakDetails) > 0 {
			reasons["ExecSlotLeak"] = struct{}{}
			details = append(details, h.HeldLeakDetails...)
		}
		if len(h.HeldUnreapedDetails) > 0 {
			reasons["ExecTaskLimit"] = struct{}{}
			details = append(details, h.HeldUnreapedDetails...)
		}
		if h.Degraded != nil {
			if errors.Is(h.Degraded, fullruntime.ErrSharedImageLedger) {
				reasons["ImageLedger"] = struct{}{}
			}
			if errors.Is(h.Degraded, fullruntime.ErrSharedSetnsStashMissed) {
				reasons["SetnsStashMissed"] = struct{}{}
			}
			if otherNodeDegraded(h.Degraded) {
				reasons["SharedNodeDegraded"] = struct{}{}
			}
			details = append(details, "node degraded: "+h.Degraded.Error())
		}
		if h.BindingFaults != nil {
			reasons["BindingProtocolFault"] = struct{}{}
			details = append(details, "binding protocol faults: "+h.BindingFaults.Error())
		}
		if h.CountersErr != nil {
			reasons["VerdictCountersUnavailable"] = struct{}{}
			details = append(details, "verdict counters: "+h.CountersErr.Error())
		}
		if h.FactsErr != nil {
			reasons["FactWitnessUnavailable"] = struct{}{}
			details = append(details, "fact witness: "+h.FactsErr.Error())
		}
		if h.ArgvErr != nil {
			reasons["ArgvCheckFault"] = struct{}{}
			details = append(details, "argv check: "+h.ArgvErr.Error())
		} else if h.HasArgv {
			details = append(details, fmt.Sprintf("argv read=%d overBound=%d interpreter=%d checked=%d changed=%d unverified=%d killed=%d",
				h.Argv.Read, h.Argv.OverCount+h.Argv.OverBytes, h.Argv.Interp, h.Argv.Armed, h.Argv.Changed, h.Argv.VerifyFault, h.Argv.Killed))
		}
		// An unreadable counter is unknown, never zero.
		if h.CountersErr == nil {
			details = append(details, fmt.Sprintf("verdict events submitted=%d lost=%d observationErrors=%d", h.Counters.Submitted, h.Counters.Lost, h.Counters.ObservationErrors))
		}
		if h.FactsErr == nil {
			details = append(details, fmt.Sprintf("fact passes=%d targetMissing=%d actorMissing=%d fsUnknown=%d stdinUnknown=%d ancestorUnknown=%d", h.Facts.Passes, h.Facts.TargetMissing, h.Facts.ActorMissing, h.Facts.FSUnknown, h.Facts.StdinUnknown, h.Facts.AncestorUnknown))
		}
		// A NotReady node fails every binding's Check: what it enforces
		// cannot be confirmed, so no generation is claimed.
		if len(notReady) != 0 {
			status.AppliedGeneration = 0
		}
		switch {
		case len(notReady) != 0:
			ready.Reason = "SharedNodeNotReady"
		default:
			ready.Reason, ready.Message = "ReadyUnreported", "no binding readiness reported"
			for _, c := range status.Conditions {
				if c.Type == "Ready" {
					ready = c
				}
			}
		}
		if len(notReady) != 0 {
			ready.Message = strings.Join(append(notReady, details...), "; ")
		}
		if len(reasons) != 0 {
			ordered := make([]string, 0, len(reasons))
			for reason := range reasons {
				ordered = append(ordered, reason)
			}
			sort.Strings(ordered)
			degraded.Status, degraded.Reason, degraded.Message = metav1.ConditionTrue, strings.Join(ordered, ","), strings.Join(details, "; ")
		}
	}
	for _, c := range status.Conditions {
		if c.Type == "Degraded" && (c.Status == metav1.ConditionTrue || c.Status == metav1.ConditionUnknown) {
			degraded = mergeDegraded(c, degraded)
		}
	}
	// IG errors and binding faults are unbounded: fit the schema here too.
	readyCut, degradedCut := sandboxpolicy.BoundCondition(&ready), sandboxpolicy.BoundCondition(&degraded)
	if readyCut || degradedCut {
		status.Truncated = true
	}
	conditions := []metav1.Condition{ready, degraded}
	for _, c := range status.Conditions {
		if c.Type != "Ready" && c.Type != "Degraded" {
			conditions = append(conditions, c)
		}
	}
	status.Conditions = conditions
}

// idleReady returns the controller's Ready condition when it reports a policy
// that this node holds nothing of: Ready=True, reason Reconciled (no failure),
// and no ActiveRevision or AdoptedLastGood condition (no binding installed or
// adopted). A truncated report may have lost those conditions to the
// condition cap, so it is never idle.
func idleReady(status *api.NodeStatus) (metav1.Condition, bool) {
	if status.Truncated {
		return metav1.Condition{}, false
	}
	var ready *metav1.Condition
	for i, c := range status.Conditions {
		switch c.Type {
		case "Ready":
			ready = &status.Conditions[i]
		case "ActiveRevision", "AdoptedLastGood":
			return metav1.Condition{}, false
		}
	}
	if ready == nil || ready.Status != metav1.ConditionTrue || ready.Reason != "Reconciled" {
		return metav1.Condition{}, false
	}
	return *ready, true
}

// otherNodeDegraded reports whether err (NodeEnforcer.Degraded, which joins
// one error per condition) has a condition without a reason of its own. Each
// is judged alone: a missed setns stash lasts until node-agent restarts, and
// must not hide a later one, such as a refused adoption.
func otherNodeDegraded(err error) bool {
	conditions := []error{err}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		conditions = joined.Unwrap()
	}
	return slices.ContainsFunc(conditions, func(c error) bool {
		return !errors.Is(c, fullruntime.ErrSharedFailClosedDegraded) && !errors.Is(c, fullruntime.ErrSharedVerdictEventLoss) &&
			!errors.Is(c, fullruntime.ErrSharedImageLedger) && !errors.Is(c, fullruntime.ErrSharedSetnsStashMissed)
	})
}

// mergeDegraded keeps an existing Degraded True or Unknown condition (another
// section's, or an unreadable witness of the controller) and adds ours when it
// is True. A known True wins over Unknown: its reason is ours, and the Unknown
// reason and message move to the message, as the controller does.
func mergeDegraded(existing, ours metav1.Condition) metav1.Condition {
	if ours.Status != metav1.ConditionTrue {
		return existing
	}
	if existing.Status != metav1.ConditionTrue {
		merged := ours
		merged.Message = strings.Join(slices.DeleteFunc([]string{ours.Message, existing.Reason + ": " + existing.Message}, func(m string) bool { return m == "" }), "; ")
		return merged
	}
	var reasons []string
	for reason := range strings.SplitSeq(existing.Reason+","+ours.Reason, ",") {
		if reason != "" && !slices.Contains(reasons, reason) {
			reasons = append(reasons, reason)
		}
	}
	merged := existing
	merged.Reason, _ = sandboxpolicy.BoundConditionReason(strings.Join(reasons, ","))
	merged.Message = strings.Join(slices.DeleteFunc([]string{existing.Message, ours.Message}, func(m string) bool { return m == "" }), "; ")
	merged.ObservedGeneration = ours.ObservedGeneration
	return merged
}

// realSharedNode adapts *fullruntime.NodeEnforcer.
type realSharedNode struct {
	node *fullruntime.NodeEnforcer
	mu   sync.Mutex
	gc   operators.GadgetContext
}

func (n *realSharedNode) setContext(gc operators.GadgetContext) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.gc = gc
}

func (n *realSharedNode) Bind(ctx context.Context, c fullruntime.SharedBindingConfig) (sharedSession, error) {
	s, err := n.node.Bind(ctx, c)
	if s == nil {
		return nil, err
	}
	return s, err
}

func (n *realSharedNode) StopNode(ctx context.Context) error { return n.node.StopNode(ctx) }

func (n *realSharedNode) SupportsClassChange() bool { return n.node.SupportsClassChange() }

func (n *realSharedNode) Ready() error {
	gc, err := n.context()
	if err != nil {
		return err
	}
	return n.node.Ready(gc)
}

func (n *realSharedNode) Degraded() error {
	gc, err := n.context()
	if err != nil {
		return err
	}
	return n.node.Degraded(gc)
}

func (n *realSharedNode) context() (operators.GadgetContext, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.gc == nil {
		return nil, fmt.Errorf("shared node gadget context unavailable: %w", fullruntime.ErrSharedNativeUnavailable)
	}
	return n.gc, nil
}

func (n *realSharedNode) KernelEventCounters() (fullruntime.KernelEventCounters, error) {
	return n.node.KernelEventCounters()
}

func (n *realSharedNode) FailClosedHealth() (fullruntime.SharedFailClosedHealth, error) {
	return n.node.FailClosedHealth()
}

func (n *realSharedNode) ArgvHealth() (fullruntime.SharedArgvHealth, error) {
	return n.node.ArgvHealth()
}

func (n *realSharedNode) FactHealth() (fullruntime.SharedFactHealth, error) {
	return n.node.FactHealth()
}

func (n *realSharedNode) HeldLeaks() ([]fullruntime.SharedHeldLeak, error) {
	return n.node.HeldLeaks()
}

func (n *realSharedNode) BindingSlots() uint64 { return n.node.BindingSlots() }

func (n *realSharedNode) AdoptionReport() ([]fullruntime.SharedAdoptionStatus, map[string]uint64, error) {
	return n.node.AdoptionReport()
}
