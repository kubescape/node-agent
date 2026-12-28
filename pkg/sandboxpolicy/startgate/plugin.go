package startgate

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/containerd/nri/pkg/api"
	"github.com/containerd/nri/pkg/stub"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"k8s.io/apimachinery/pkg/types"
)

// Buildable reports whether this build may run the NRI start gate
// (startGateBuildable). It is true in every build since S9; node-agent runs
// the gate only when sandboxPolicyStartGateEnabled is also set.
func Buildable() bool { return buildable }

// buildable is startGateBuildable, a variable only so that a test can take
// the constant-false branch (ErrNotBuildable); nothing else writes it.
var buildable = startGateBuildable

// buildMarker is the binary-level record of the enablement constant, for
// the release gate (scripts/check-startgate-release.sh, S5 review v2 N3):
// every binary that links this package carries exactly one of the two
// strings below, chosen at compile time from startGateBuildable. The init
// below keeps it linked; -ldflags='-s -w' strips symbols, not string data.
var buildMarker = func() string {
	if startGateBuildable {
		return "kubescape-startgate-buildable=true"
	}
	return "kubescape-startgate-buildable=false"
}()

var buildMarkerSink atomic.Pointer[string]

func init() { buildMarkerSink.Store(&buildMarker) }

// ErrNotBuildable: the build constant is false; the plugin does not exist in
// this build and nothing dials NRI. Unreachable while the constant is true.
var ErrNotBuildable = errors.New("start gate: not buildable in this build (the enablement constant is false)")

// ErrSandboxRemoved: the gate already tombstoned the sandbox (its
// RemovePodSandbox arrived). A Gate returns it wrapped; a removed sandbox
// runs nothing and is never marked again.
var ErrSandboxRemoved = errors.New("start gate: the pod sandbox was removed")

const (
	// PluginName and PluginIndex name the plugin to the runtime
	// (containerd's required_plugins lists "<index>-<name>").
	PluginName  = "kubescape-start-gate"
	PluginIndex = "10"
	// ReturnMargin is the time every handler keeps for its reply before the
	// runtime's request timeout (and the handler context's deadline). A
	// handler that overruns the timeout is fatal at the runtime: its own
	// request context expires (containerd isFatalError: DeadlineExceeded),
	// it closes the plugin and lets that call through, even with
	// containerd's required_plugins naming this plugin (the plugin took part
	// in the request). required_plugins refuses the creates that follow
	// until the plugin reconnects (TestS5WireRegistrationRefusalOverrunReconnect,
	// TestS5WireRequiredPluginsAfterOverrun). The overrunning create is a
	// residual.
	ReturnMargin = 250 * time.Millisecond
	// syncParallel bounds the sandboxes Synchronize reports at a time.
	syncParallel = 8
	// reconnectMin and reconnectMax bound the pause between two
	// registration attempts.
	reconnectMin = time.Second
	reconnectMax = 30 * time.Second
	// alertInterval is the shortest time between two alerts of one kind and
	// key.
	alertInterval = time.Minute
	// statusLimit bounds the pods the status keeps; when it is full the
	// oldest entry is evicted and counted (Evicted).
	statusLimit = 4096
)

// Sandbox is a pod sandbox as the NRI payload names it, with its resolved
// pod cgroup (CgroupID 0: not resolved).
type Sandbox struct {
	UID        types.UID
	Namespace  string
	Name       string
	ID         string
	CgroupID   uint64
	CgroupPath string
	// Annotations are the payload's pod annotations.
	Annotations map[string]string
}

// Gate is the node side of the plugin: the classification, the pod gate
// (integration's podGate) and the backend's NRI sync state. Errors it
// returns may wrap anything; the plugin never passes their identity on.
type Gate interface {
	// Classify is sandboxpolicy.Controller.ClassifyPod with the node's pod
	// source. Every call is a fresh capture.
	Classify(ctx context.Context, req sandboxpolicy.ClassifyRequest) sandboxpolicy.PodClassification
	// Sandbox resolves the payload's pod cgroup (a joined sandbox keeps the
	// cgroup of its join). On an error the returned Sandbox still names the
	// pod and sandbox, with CgroupID 0.
	Sandbox(pod *api.PodSandbox) (Sandbox, error)
	JoinAndMark(ctx context.Context, sb Sandbox, c sandboxpolicy.PodClassification, deadline time.Time) ([]sandboxpolicy.PodSectionResult, error)
	JoinUnselected(sb Sandbox) error
	// PauseAlive reports whether the sandbox's pause process is alive
	// (true when that cannot be decided: fail-closed).
	PauseAlive(pod *api.PodSandbox) bool
	// OnlyPauseTasks proves that the sandbox's pod cgroup (sb: CgroupID and
	// CgroupPath) and every cgroup below it hold no task but the pause
	// process (pod's PID) and the tasks allow accounts for (the pod's other
	// listed sandboxes): nil is the proof; any error, an allowed cgroup not
	// below the pod cgroup included, says it is not proven (FU-N4-1). The
	// runtime's container list cannot prove it: containerd omits EXITED and
	// UNKNOWN containers, and an UNKNOWN container's task may still run.
	OnlyPauseTasks(sb Sandbox, pod *api.PodSandbox, allow TaskAllowance) error
	// NoLiveTasks proves that a sandbox whose pause process is gone runs no
	// task: its pod cgroup is gone, or it and every cgroup below it hold no
	// task but the ones allow accounts for (the pod's other listed
	// sandboxes, which share the pod cgroup). The pod cgroup is the one the
	// gate knows for the sandbox, else the payload's CgroupParent (the
	// pause process cannot place it). nil is the proof; any error, an
	// allowed cgroup not below the pod cgroup included, says it is not
	// proven (FU-N4-1: the runtime lists neither EXITED nor UNKNOWN
	// containers, and an UNKNOWN container's task may still run).
	NoLiveTasks(pod *api.PodSandbox, allow TaskAllowance) error
	// HoldsMark reports whether the gate holds a mark (a plan) for the pod.
	// It takes no I/O and does not wait.
	HoldsMark(uid types.UID) bool
	// HeldMarkStrict reports whether the mark the gate holds for the pod is
	// Strict for some section (known), or that it cannot tell (no plan
	// held, or the pod was released). It takes no I/O and does not wait.
	HeldMarkStrict(uid types.UID) (strict, known bool)
	// AdoptedStrict reports whether a previous run's Strict pending mark
	// (adopted after a restart, not yet retired) is on the sandbox's pod
	// cgroup. The backend retires it at a converged refresh once
	// Synchronize proved the pod (owner batch 12). An error means it
	// cannot tell, or the backend did not answer by deadline (a passed
	// deadline: only an answer it gives at once).
	AdoptedStrict(sb Sandbox, deadline time.Time) (bool, error)
	// Unmark removes the mark the gate wrote for the pod at an older
	// classification; nil when the gate holds no mark for it.
	Unmark(ctx context.Context, sb Sandbox, seq sandboxpolicy.Seq, deadline time.Time) error
	HoldUntilConfirmed(ctx context.Context, sb Sandbox, c sandboxpolicy.PodClassification, deadline time.Time) ([]sandboxpolicy.PodSectionConfirmation, error)
	// ReleaseSandbox tombstones the sandbox, queues the pod's release when
	// it was its last joined sandbox, and waits for it until deadline (a
	// passed deadline: no wait, the release still runs). last: the pod has
	// no live joined sandbox left, whatever the error.
	ReleaseSandbox(ctx context.Context, sb Sandbox, deadline time.Time) (last bool, err error)
	SetNRISynced(epoch uint64, proven map[uint64]bool)
	// ReproveCgroup asks for the cgroup of sb (its CgroupID) to be proven
	// for the Synchronize on epoch, as that Synchronize would have proved
	// it, once the sandboxes that held its proof back are all removed
	// (rev-a MEDIUM on #1176 4802130614: otherwise a previous run's Strict
	// pending mark on it is never retired). The proof comes only from a
	// later classification of the pod that needs no Strict pending mark,
	// at or after that Synchronize's sequence (owner batch 12); until
	// then nothing changes. It takes no I/O and does not wait.
	ReproveCgroup(epoch uint64, sb Sandbox)
	// ClassificationSeq is the classification sequence now (the
	// snapshot's configSeq and the input epoch, the space every mark and
	// bind carries); a classification that starts after it is at or after
	// it. It takes no I/O.
	ClassificationSeq(ctx context.Context) sandboxpolicy.Seq
	// SetNRISyncSeq gives the classification sequence of the Synchronize on
	// epoch (sandboxpolicy.NRISyncSequencer, owner batch 12), right after
	// SetNRISynced for that epoch.
	SetNRISyncSeq(epoch uint64, seq sandboxpolicy.Seq)
	SetNRIDisconnected(epoch uint64)
	// Registration checks the node-level preconditions (design §6): it runs
	// before every dial and again at Configure.
	Registration() error
	// ExecFenceActive reports whether the exec restart fence is active and
	// adopted (owner OD-2(a): only then is a Strict pod with exec rules
	// admitted). It takes no I/O and does not wait.
	ExecFenceActive() bool
	// BindExec binds the container's exec route at StartContainer, before
	// its init runs (S8a): from the NRI container (ID, init PID) and runtime
	// (the runtime's name at Configure), and the informer. It returns by
	// deadline. Only a Confirmed result says the route is committed; any
	// error leaves it unconfirmed.
	BindExec(ctx context.Context, sb Sandbox, ctr *api.Container, runtime string, c sandboxpolicy.PodClassification, deadline time.Time) (ExecBindResult, error)
	// RemoveContainer forgets the container's binding made before start
	// (the refresh withdraws it). It takes no I/O and does not wait.
	RemoveContainer(ctr *api.Container)
	// PrepareUnbound gives a container admitted without its exec bind (an
	// Audit container whose bind failed or was stale twice) its exact exec
	// fence census row, so the pod's fence fallback, which can be Strict
	// for a pod the gate admits as Audit, never denies its exec (S8b
	// LOW-P1). Nothing is published. It returns by deadline.
	PrepareUnbound(ctx context.Context, sb Sandbox, ctr *api.Container, runtime string, deadline time.Time) error
}

// ExecBindResult is BindExec's outcome.
type ExecBindResult struct {
	// Confirmed: Activate committed the container's exec route and the
	// backend's health check after it passed (sandboxpolicy.StartingResult).
	Confirmed bool
	// Reason is the Ready reason of a refused binding when the backend gave
	// one (sandboxpolicy.ExecBindingCapacityExhausted, ExecBindingTerminal).
	Reason string
	// NotSelected: no exec policy selects this container (the pod's exec
	// rules are for its other containers), decided from the controller's
	// policy selection (sandboxpolicy.StartingResult.NotSelected), never
	// from an error. Nothing is to bind; the container is admitted for exec.
	NotSelected bool
	// ExecAudit: the confirmed exec route is Audit only
	// (sandboxpolicy.StartingResult.ExecAudit).
	ExecAudit bool
}

// Alert kinds (owner decision D12: alerts for a broken policy and a section
// that is not ready; design v5.2: an exempt pod that a policy selects).
const (
	AlertBrokenPolicy      = "BrokenPolicy"
	AlertSectionNotReady   = "SectionNotReady"
	AlertExemptButSelected = "ExemptButSelected"
	AlertUnknownPod        = "UnknownPod"
	// AlertDeadSandbox: Synchronize listed a sandbox with no live pause
	// process and no container, proven to run no task (Gate.NoLiveTasks),
	// reported as Unselected (owner ruling F1).
	AlertDeadSandbox = "DeadSandbox"
)

// Alert is one alert. Key is what it is about (a pod, a section).
type Alert struct {
	Kind, Key, Message string
}

// Options configure the plugin.
type Options struct {
	// SocketPath is the runtime's NRI socket (empty: the NRI default).
	SocketPath string
	// OnAlert receives the alerts, at most one per kind and key per
	// alertInterval (nil: dropped).
	OnAlert func(Alert)
	// OnError receives the run loop's diagnostics (nil: dropped).
	OnError func(error)
	// dial replaces the stub's dialer (tests only: unexported, so no
	// configuration can set it).
	dial func(string) (net.Conn, error)
}

// Pod start-gate states in the status (S7). None claims protection: a pod
// whose every section was Confirmed is not listed at all.
type PodState string

const (
	// StatePending: a section holds the pod's pending mark, not its policy
	// slot yet (a Strict mark denies; an Audit one allows).
	StatePending PodState = "Pending"
	// StateFaulted: the last decision refused the pod (a mark or a
	// confirmation failed, or an unsupported Strict shape).
	StateFaulted PodState = "Faulted"
	// StateNotStartGated: a Selected pod that is not Strict for the gate
	// (Audit policies, or an enforce policy whose only section is http:
	// owner batch 7 F2) with no section a pod mark can hold (sources, exec
	// or http only, or different sets per container). A Strict pod whose
	// only Strict section is exec is listed so too until each container's
	// start-time exec bind confirms (strictRefusal).
	StateNotStartGated PodState = "NotStartGated"
	// StateAuditDegraded: an Audit section admitted on its pending mark
	// (owner decision D9(a)): the accounting is degraded until it binds.
	StateAuditDegraded PodState = "AuditDegraded"
	// StateUngatedStart: a container of a Selected pod started while the
	// gate was not connected (no create or start decision of this plugin
	// instance; Plugin.ungated): it runs unconfirmed until re-created
	// through the gate.
	StateUngatedStart PodState = "UngatedStart"
)

// ungatedPod is a pod whose containers started while the gate was not
// connected (Plugin.ungated): its identity and policies for the status,
// and the containers (ID: name).
type ungatedPod struct {
	namespace, name string
	policies        []types.UID
	ctrs            map[string]string
	// epoch is the connection whose Synchronize recorded it: a handler of
	// an older connection does not drop it (drop).
	epoch uint64
}

// seenContainer is what this plugin instance decided for a container
// (Plugin.seen): its create, its start, at status sequence seq; the last
// decision on connection epoch at time at (connLost voids it if the
// connection is lost within ReturnMargin of it).
type seenContainer struct {
	seq           uint64
	create, start bool
	epoch         uint64
	at            time.Time
}

// PodStatus is one pod's start-gate state.
type PodStatus struct {
	UID       types.UID
	Namespace string
	Name      string
	State     PodState
	Reason    string
	// Policies are the UIDs of the policies that select the pod.
	Policies []types.UID
	// seq orders the entries for eviction (oldest first).
	seq uint64
}

// Plugin is the NRI start gate plugin (design §6).
type Plugin struct {
	gate Gate
	opts Options
	// requestTimeout is the runtime's request timeout (Configure), in
	// nanoseconds; 0 before Configure.
	requestTimeout atomic.Int64
	// readTimeout reads the connected stub's request timeout (Run sets it
	// before each connection; tests set it directly).
	readTimeout atomic.Pointer[func() time.Duration]
	// epoch is the connection epoch: one per connection attempt.
	epoch atomic.Uint64
	// lost is the newest connection epoch known lost (connLost): a
	// decision made on it, or on an older one, may not have reached the
	// runtime (FU-UG).
	lost atomic.Uint64
	// runtime is the runtime's name from Configure (BindExec checks it).
	runtime atomic.Pointer[string]

	alertMu sync.Mutex
	alerted map[string]time.Time

	statusMu  sync.Mutex
	status    map[types.UID]PodStatus
	statusSeq uint64
	evicted   uint64
	// execFailed holds, per pod and container ID, the container's name and
	// why its Audit exec bind before start failed (startExec). The pod stays
	// listed NotStartGated while any is unresolved: another container's
	// decision never clears it, only the outcome of that container or of a
	// later instance of its name (a restart), its own removal
	// (RemoveContainer: an earlier instance's removal does not clear it), the
	// pod's last sandbox going, or the pod becoming Unselected. Guarded by
	// statusMu.
	execFailed map[types.UID]map[string]instanceNote
	// execPending holds, per pod and container ID, the Strict containers
	// that a sectionless CreateContainer admitted and whose exec bind at
	// StartContainer has not confirmed yet: forget keeps the pod listed while
	// any is pending, so a sibling's confirmed bind does not hide it. An
	// entry goes on that container's confirmed bind, a later instance of its
	// name, its own removal (RemoveContainer, which drops the pod's
	// pending-only status with the last one), or the pod's drop. Guarded by
	// statusMu.
	execPending map[types.UID]map[string]instanceNote
	// started is when this plugin instance was made: a container the
	// runtime created before it is not judged by ungated (FU-UG).
	started time.Time
	// seen holds the containers (by ID) whose CreateContainer or
	// StartContainer this plugin instance decided (decide), which of the
	// two, and the status sequence of the last (pruned at RemoveContainer
	// and by a registering Synchronize). Guarded by statusMu.
	seen map[string]seenContainer
	// ungated holds, per pod, the containers that a registering
	// Synchronize found running or created with no decision of this
	// plugin instance (the runtime created them while the gate was not
	// connected, after the instance started): the pod is listed
	// UngatedStart (Status) until each is re-created through the gate
	// (a create or start of a container of the same name), removed, no
	// longer listed by a registering Synchronize, or the pod goes. Guarded
	// by statusMu.
	ungated map[types.UID]ungatedPod

	// registered: a Synchronize completed on the current connection (the
	// runtime registered the plugin); Run then resets its backoff. Backoff
	// only: it is not a status claim (Connection reads conn, epoch-guarded).
	registered atomic.Bool

	// held are the sandboxes the last completed Synchronize (on heldEpoch)
	// did not prove, by sandbox ID, with their pod cgroup: they held their
	// cgroup's proof back. RemovePodSandbox drops one; when the last on a
	// cgroup goes, the gate is asked to prove the cgroup again
	// (Gate.ReproveCgroup). The next completed Synchronize replaces them.
	heldMu    sync.Mutex
	held      map[string]uint64
	heldEpoch uint64
	// syncRefused are the sandboxes a registering Synchronize found refused
	// at create time (strictRefusal: D1, D2) with no listed container and
	// with a pod cgroup proven to hold no task but the pause process
	// (Gate.OnlyPauseTasks: the runtime lists neither EXITED nor UNKNOWN
	// containers, and an UNKNOWN one's task may still run), by sandbox ID,
	// with the refusal (FU-N4-1). Typically the runtime created them while
	// the plugin was away (its required_plugins check guards CreateContainer
	// only); a pod admitted earlier whose containers have all exited is
	// recorded too. The pod stays Faulted and its cgroup unproven (held)
	// while the record exists. They do not fail the
	// Synchronize (D10a would then block registration, and every create on
	// the node, until the pods are deleted), but every later CreateContainer
	// or StartContainer in them is refused with that reason, whatever the
	// classification (exemption included) then says (fail-closed: whether
	// they hold a mark is not judged). RemovePodSandbox
	// drops one; a Synchronize of the current or a newer epoch keeps only
	// the sandboxes it lists (an older one prunes nothing). Guarded by
	// heldMu.
	syncRefused map[string]syncRefusal

	// runtimeVersion is the runtime's version from Configure ("" before it).
	runtimeVersion atomic.Pointer[string]
	// conn is the connection state machine (Connection, design §12.2).
	conn ConnTracker
}

// Connection states of the gate (design §12.2). None of them claims that a
// pod is protected; only the per-pod states (Status) speak of pods.
type ConnState string

const (
	// ConnConnected: the runtime registered the plugin (a Synchronize
	// completed on the current connection) and the connection is open;
	// after an expired grace, only once it stayed open StableConnection.
	ConnConnected ConnState = "Connected"
	// ConnConnecting: not connected, within ConnectGrace of Run's start (no
	// registration yet) or of the loss of the last stable registration.
	ConnConnecting ConnState = "Connecting"
	// ConnUnavailable: no stable connection for ConnectGrace or longer (no
	// socket, a refused dial or registration, a connection lost past the
	// grace, or one that keeps registering and dropping).
	ConnUnavailable ConnState = "Unavailable"
)

// ConnStates are the connection states, in a fixed order (metrics).
var ConnStates = []ConnState{ConnConnected, ConnConnecting, ConnUnavailable}

// ConnectGrace is how long the gate may stay unconnected, from Run's start
// or from the loss of a stable registration, before it is Unavailable. A
// node-agent restart or a brief disconnect stays inside it.
const ConnectGrace = 30 * time.Second

// ConnStatus is the gate's connection state.
type ConnStatus struct {
	State ConnState
	// Runtime and Version are the runtime's name and version from
	// Configure, only while Connected ("" otherwise).
	Runtime, Version string
	// LastError is the last connection, registration or Synchronize error
	// ("" if none); every state keeps it. LastErrorAt is when it was
	// recorded (zero: unknown), so a reader can tell an old error (s7r F5).
	LastError   string
	LastErrorAt time.Time
	// Disconnects counts the registered connections that were lost.
	Disconnects uint64
}

// ConnTracker is the gate's connection state machine (design §12.2): it
// records the plugin's connection events and derives the state from them.
// The plugin owns one (Plugin.Connection); it is exported so the service's
// reporting can be tested against the real machine.
type ConnTracker struct {
	mu sync.Mutex
	// now is the clock (tests replace it).
	now func() time.Time
	// started is when the grace of the first attempt runs from: Run's start
	// (Start), or, before Run, the tracker's creation plus RunStartBound.
	started time.Time
	// connected: a Synchronize completed on epoch and its connection is
	// not lost yet; connectedAt is when.
	connected   bool
	epoch       uint64
	connectedAt time.Time
	// ended is the newest epoch whose connection ended: a Synchronize that
	// completes on it afterwards (its reply raced the close) registers
	// nothing.
	ended uint64
	// lost is when the current unconnected streak began: the loss of the
	// last stable registration (connected for StableConnection or longer).
	// A shorter registration's loss keeps it, so a flapping connection's
	// grace is not restarted by every brief registration (zero: no stable
	// registration was lost; the grace runs from started).
	lost        time.Time
	lastErr     string
	lastErrAt   time.Time
	disconnects uint64
	// refusedEpoch is the connection on which a handler (Configure or
	// Synchronize) last refused (0: none); that connection's close keeps
	// the refusal as the last error (Closed).
	refusedEpoch uint64
}

// RunStartBound is how long after the plugin's creation Run is expected to
// start (Start syncs the informers, at most 10 s, and starts the shared exec
// node first). Before Run, the gate is Connecting until RunStartBound plus
// ConnectGrace has passed, so a slow start never makes it Unavailable
// before it dialled, while a Run that never starts still ends Unavailable.
const RunStartBound = 2 * time.Minute

// StableConnection is how long a registration must stay connected before
// its loss restarts the grace. A connection that registers and drops sooner
// (a runtime restart loop, a handler overrun closing the plugin) keeps the
// streak's grace running, so it reaches Unavailable; and after the grace
// expired, a new registration is reported Connected only once it has been
// connected this long.
const StableConnection = 30 * time.Second

// NewConnTracker returns a tracker on clock now (nil: time.Now), started
// as Plugin creation does (Start not called yet).
func NewConnTracker(now func() time.Time) *ConnTracker {
	c := &ConnTracker{}
	c.init(now)
	return c
}

func (c *ConnTracker) init(now func() time.Time) {
	if now == nil {
		now = time.Now
	}
	c.now = now
	c.started = now().Add(RunStartBound)
}

// Start records Run's start: the first attempt's grace runs from now.
func (c *ConnTracker) Start() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.started = c.now()
}

// Registered records a completed Synchronize on epoch.
func (c *ConnTracker) Registered(epoch uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.refusedEpoch == epoch {
		c.refusedEpoch = 0
	}
	if epoch <= c.ended {
		return
	}
	c.connected, c.epoch, c.connectedAt = true, epoch, c.now()
}

// Lost records the end of epoch's connection. Only the registered epoch's
// loss counts (a repeated call, or an older epoch, changes nothing). Only
// the loss of a stable registration (StableConnection) restarts the grace.
func (c *ConnTracker) Lost(epoch uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ended = max(c.ended, epoch)
	if c.connected && c.epoch == epoch {
		c.connected = false
		now := c.now()
		if now.Sub(c.connectedAt) >= StableConnection {
			c.lost = now
		}
		c.disconnects++
	}
}

// Refused records a handler's refusal (Configure or Synchronize) on
// connection epoch as the last error; that connection's close (Closed)
// then keeps it. A refusal from an epoch older than the last refused one,
// or than the last registered one (a late handler), changes nothing: the
// newest refusal is kept, and a registration's clearing of refusedEpoch
// does not let an older connection's refusal back in as the last error.
func (c *ConnTracker) Refused(epoch uint64, err error) {
	if err == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if epoch < c.refusedEpoch || epoch < c.epoch {
		return
	}
	c.lastErr, c.lastErrAt, c.refusedEpoch = err.Error(), c.now(), epoch
}

// Closed records the end of an attempt (err: its error) as the last error.
// epoch is the attempt's connection (0: it made none, e.g. a refused dial
// or registration gate). A handler's refusal on that same connection is
// kept instead: the runtime closes the plugin after a refusal, and the
// refusal is the reason (the D10a Synchronize error, not the ttrpc close).
// A refusal from an earlier connection masks nothing.
func (c *ConnTracker) Closed(epoch uint64, err error) {
	if err == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if epoch == 0 || c.refusedEpoch != epoch {
		c.lastErr, c.lastErrAt = err.Error(), c.now()
	}
}

// Status is the state now, without the runtime (Plugin.Connection adds it).
//   - Connected: registered, and either the registration came inside the
//     streak's grace or it has been connected for StableConnection.
//   - Unavailable: the grace expired, and the gate is unconnected or its
//     registration is not stable yet (a flapping connection).
//   - Connecting: otherwise (unconnected inside the grace).
func (c *ConnTracker) Status() ConnStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := ConnStatus{LastError: c.lastErr, LastErrorAt: c.lastErrAt, Disconnects: c.disconnects}
	now := c.now()
	since := c.started
	if !c.lost.IsZero() {
		since = c.lost
	}
	expired := now.Sub(since) >= ConnectGrace
	switch {
	case c.connected && (c.connectedAt.Sub(since) < ConnectGrace || now.Sub(c.connectedAt) >= StableConnection):
		st.State = ConnConnected
	case expired:
		st.State = ConnUnavailable
	default:
		st.State = ConnConnecting
	}
	return st
}

// Connection is the gate's connection state now (design §12.2), with the
// runtime's name and version from Configure while Connected.
func (p *Plugin) Connection() ConnStatus {
	st := p.conn.Status()
	if st.State == ConnConnected {
		st.Runtime = p.runtimeName()
		if v := p.runtimeVersion.Load(); v != nil {
			st.Version = *v
		}
	}
	return st
}

// NewPlugin returns the plugin, or ErrNotBuildable while the build constant
// is false. It dials nothing; Run does.
func NewPlugin(gate Gate, opts Options) (*Plugin, error) {
	if !buildable {
		return nil, ErrNotBuildable
	}
	if gate == nil {
		return nil, errors.New("start gate: no gate")
	}
	return newPlugin(gate, opts), nil
}

func newPlugin(gate Gate, opts Options) *Plugin {
	p := &Plugin{gate: gate, opts: opts, alerted: map[string]time.Time{}, status: map[types.UID]PodStatus{}, execFailed: map[types.UID]map[string]instanceNote{}, execPending: map[types.UID]map[string]instanceNote{},
		started: time.Now(), seen: map[string]seenContainer{}, ungated: map[types.UID]ungatedPod{}}
	p.conn.init(nil)
	return p
}

// Run registers the plugin with the runtime whenever the registration gate
// (Gate.Registration) holds, and again after every lost connection, until
// ctx ends. Each connection is a new epoch; its loss is recorded
// (Gate.SetNRIDisconnected), so the backend is not synced until the next
// connection's Synchronize completes.
func (p *Plugin) Run(ctx context.Context) error {
	if !buildable {
		return ErrNotBuildable
	}
	p.conn.Start()
	wait := time.Duration(0)
	for {
		p.registered.Store(false)
		// Only connect increments the epoch: unchanged, the attempt made
		// no connection (0 for Closed).
		before := p.epoch.Load()
		err := p.connect(ctx)
		epoch := p.epoch.Load()
		if epoch == before {
			epoch = 0
		}
		if err != nil && ctx.Err() == nil {
			p.conn.Closed(epoch, err)
			p.report(err)
		} else if err == nil && ctx.Err() == nil {
			p.conn.Closed(epoch, errors.New("start gate: the NRI connection closed"))
		}
		wait = nextWait(wait, p.registered.Load())
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}

// nextWait is the pause before the next registration attempt: it doubles
// from reconnectMin up to reconnectMax while attempts fail, and starts over
// after a connection that registered (S5 review v1 F8), so a node that
// loses a long-lived connection reconnects within reconnectMin.
func nextWait(last time.Duration, registered bool) time.Duration {
	if registered || last == 0 {
		return reconnectMin
	}
	return min(2*last, reconnectMax)
}

// newStub is stub.New; a test reads what connect hands it.
var newStub = stub.New

// connect runs one connection: the registration gate, then the stub until
// the connection closes. The stub gets the connection's own handlers
// (forConn), which judge its epoch.
func (p *Plugin) connect(ctx context.Context) error {
	if err := p.gate.Registration(); err != nil {
		return fmt.Errorf("start gate: not registering: %w", err)
	}
	epoch := p.epoch.Add(1)
	opts := []stub.Option{
		stub.WithPluginName(PluginName),
		stub.WithPluginIdx(PluginIndex),
		stub.WithOnClose(func() { p.connLost(epoch) }),
	}
	if p.opts.SocketPath != "" {
		opts = append(opts, stub.WithSocketPath(p.opts.SocketPath))
	}
	if p.opts.dial != nil {
		opts = append(opts, stub.WithDialer(p.opts.dial))
	}
	st, err := newStub(p.forConn(epoch), opts...)
	if err != nil {
		p.connLost(epoch)
		return fmt.Errorf("start gate: %w", err)
	}
	read := st.RequestTimeout
	p.readTimeout.Store(&read)
	err = st.Run(ctx)
	// A connection that failed before the stub saw it close: its epoch
	// ends here too (a repeated call is harmless).
	p.connLost(epoch)
	if err != nil {
		return fmt.Errorf("start gate: NRI connection: %w", err)
	}
	return nil
}

func (p *Plugin) report(err error) {
	if p.opts.OnError != nil {
		p.opts.OnError(err)
	}
}

// reply is every handler's error, as text only. This is defence in depth,
// not the fatal-error guard: ttrpc turns any handler error into a status
// with code Unknown, which containerd's isFatalError never matches. The
// real fatal path is a handler that overruns the runtime's request timeout
// (the runtime's own context expires); every handler works to WorkDeadline
// with ReturnMargin to avoid it (S5 review v1 F4).
func reply(err error) error {
	if err == nil {
		return nil
	}
	return errors.New(err.Error())
}

// connPlugin is the plugin as connection epoch's stub sees it (forConn):
// its handlers that judge their connection (a refusal's, a Synchronize's,
// a decision's, a drop's) judge epoch, the connection that delivered the
// request, not the newest one when the handler's goroutine starts
// (abfa2c8 LOW on #1270). Every other handler is the plugin's.
type connPlugin struct {
	*Plugin
	epoch uint64
}

// forConn is what connect hands connection epoch's stub.
func (p *Plugin) forConn(epoch uint64) any { return connPlugin{p, epoch} }

// The stub subscribes the handlers its plugin implements: connPlugin's
// set is fixed here, so a signature drift fails the build instead of
// silently dropping a handler (TestFUUGCR4ConnPluginHandlers checks no
// other stub interface is implemented).
var (
	_ stub.ConfigureInterface       = connPlugin{}
	_ stub.SynchronizeInterface     = connPlugin{}
	_ stub.RunPodInterface          = connPlugin{}
	_ stub.CreateContainerInterface = connPlugin{}
	_ stub.StartContainerInterface  = connPlugin{}
	_ stub.RemoveContainerInterface = connPlugin{}
	_ stub.RemovePodInterface       = connPlugin{}
)

func (c connPlugin) Configure(ctx context.Context, cfg, runtime, version string) (api.EventMask, error) {
	return c.configureOn(c.epoch, runtime, version)
}

func (c connPlugin) Synchronize(ctx context.Context, pods []*api.PodSandbox, containers []*api.Container) ([]*api.ContainerUpdate, error) {
	return c.synchronizeOn(ctx, c.epoch, pods, containers)
}

func (c connPlugin) RunPodSandbox(ctx context.Context, pod *api.PodSandbox) error {
	return c.runPodSandboxOn(ctx, c.epoch, pod)
}

func (c connPlugin) CreateContainer(ctx context.Context, pod *api.PodSandbox, ctr *api.Container) (*api.ContainerAdjustment, []*api.ContainerUpdate, error) {
	return nil, nil, reply(c.decide(ctx, c.epoch, pod, ctr, true))
}

func (c connPlugin) StartContainer(ctx context.Context, pod *api.PodSandbox, ctr *api.Container) error {
	return reply(c.decide(ctx, c.epoch, pod, ctr, false))
}

func (c connPlugin) RemovePodSandbox(ctx context.Context, pod *api.PodSandbox) error {
	return c.removePodSandboxOn(ctx, c.epoch, pod)
}

// Configure subscribes the start gate's events and reads the runtime's
// request timeout. It refuses (no registration) when the registration gate
// does not hold or the timeout leaves no work budget. The plugin's own
// handlers (Configure, Synchronize, RunPodSandbox, CreateContainer,
// StartContainer; removePodSandbox) judge the newest connection: only
// tests call them (the integration package's too, so the exported ones
// stay exported). A connection's stub gets connPlugin's (forConn), which
// judge its own; the stub never sees the plugin itself.
func (p *Plugin) Configure(_ context.Context, _, runtime, version string) (api.EventMask, error) {
	return p.configureOn(p.epoch.Load(), runtime, version)
}

// configureOn is Configure on connection epoch: a refusal is stamped with
// it, not a later connection's.
func (p *Plugin) configureOn(epoch uint64, runtime, version string) (api.EventMask, error) {
	if err := p.gate.Registration(); err != nil {
		err = fmt.Errorf("start gate: not registering: %w", err)
		p.conn.Refused(epoch, err)
		return 0, reply(err)
	}
	// The stub's default before a connection set it.
	timeout := stub.DefaultRequestTimeout
	if read := p.readTimeout.Load(); read != nil {
		timeout = (*read)()
	}
	if timeout <= 2*ReturnMargin {
		err := fmt.Errorf("start gate: runtime %s %s request timeout %v leaves no work budget (margin %v)", runtime, version, timeout, ReturnMargin)
		p.conn.Refused(epoch, err)
		return 0, reply(err)
	}
	p.requestTimeout.Store(int64(timeout))
	p.runtime.Store(&runtime)
	p.runtimeVersion.Store(&version)
	var mask api.EventMask
	mask.Set(api.Event_RUN_POD_SANDBOX, api.Event_CREATE_CONTAINER, api.Event_START_CONTAINER, api.Event_REMOVE_CONTAINER, api.Event_REMOVE_POD_SANDBOX)
	return mask, nil
}

// connLost ends connection epoch: the tracker, the gate, and lost. Then
// it voids the connection's decisions recorded within ReturnMargin before
// the loss (abfa2c8 LOW on #1270): the runtime closes the plugin for one
// request's overrun, and a reply to another that was still in flight is
// then dropped (the runtime goes on without the plugin), while the stub
// sees the close only after. A voided container is undecided, so the next
// Synchronize may list its pod UngatedStart; voiding only adds listings.
// After lost is raised (under statusMu, decide judges lost), so a decision
// recorded before it is swept here. The window is measured to the loss as
// seen at entry, before anything here blocks (SetNRIDisconnected may wait
// for the backend; CodeRabbit #1270 4871329581): a decision recorded
// later than that, while lost was not raised yet, is in it too.
func (p *Plugin) connLost(epoch uint64) {
	at := time.Now()
	p.conn.Lost(epoch)
	p.gate.SetNRIDisconnected(epoch)
	for {
		old := p.lost.Load()
		if old >= epoch || p.lost.CompareAndSwap(old, epoch) {
			break
		}
	}
	p.statusMu.Lock()
	defer p.statusMu.Unlock()
	for id, seen := range p.seen {
		if seen.epoch == epoch && at.Sub(seen.at) < ReturnMargin {
			delete(p.seen, id)
		}
	}
}

// deadline is the handler's work deadline (WorkDeadline with the runtime's
// request timeout and the handler context's own deadline).
func (p *Plugin) deadline(ctx context.Context, start time.Time) (time.Time, error) {
	parent, _ := ctx.Deadline()
	return WorkDeadline(start, time.Duration(p.requestTimeout.Load()), ReturnMargin, parent)
}

// classify classifies with ctx bounded by the work deadline (the bounded
// GET of an informer miss).
func (p *Plugin) classify(ctx context.Context, req sandboxpolicy.ClassifyRequest, deadline time.Time) sandboxpolicy.PodClassification {
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	return p.gate.Classify(ctx, req)
}

func nriPod(pod *api.PodSandbox) sandboxpolicy.NRIPod {
	return sandboxpolicy.NRIPod{UID: types.UID(pod.GetUid()), Namespace: pod.GetNamespace(), Name: pod.GetName(), Annotations: pod.GetAnnotations()}
}

func podName(pod *api.PodSandbox) string {
	return fmt.Sprintf("%s/%s (%s, sandbox %s)", pod.GetNamespace(), pod.GetName(), pod.GetUid(), pod.GetId())
}

// syncRefusal is a sandbox's refusal recorded at Synchronize (FU-N4-1):
// the reason and the classification that refused it, for its Faulted
// status.
type syncRefusal struct {
	reason string
	class  sandboxpolicy.PodClassification
	// cgroup is the sandbox's pod cgroup ID: never proven while the record
	// exists (commitSynchronize).
	cgroup uint64
	// pod names the sandbox's pod (ID, UID, namespace, name) for its
	// Faulted status (restoreSyncRefusedLocked).
	pod *api.PodSandbox
}

// TaskAllowance is what a pod cgroup census (Gate.OnlyPauseTasks,
// Gate.NoLiveTasks) attributes to the pod's other listed sandboxes
// (FU-N4-1): a pod's sandboxes share its pod cgroup, so after a node
// reboot or a pause death the census of an old sandbox sees the tasks of
// the new one. Every task the census finds must be in one of Dirs (or a
// cgroup below one); any other task is not accounted for (a live pause
// sits in its own cgroup, so no PID is allowed by number: a reused PID
// found anywhere else would pass). Synchronize builds it from its own
// listing (taskAllowance).
type TaskAllowance struct {
	// Dirs are cgroup directories (paths of the runtime's cgroup
	// hierarchy, as the OCI linux.cgroupsPath resolves): the cgroups of the
	// pod's listed containers, and the pause cgroups of the pod's other
	// listed sandboxes with a live pause process.
	Dirs []string
}

// taskAllowance builds the census allowance of pod from Synchronize's
// listing (pods; ctrs by sandbox ID; alive: the sandboxes whose pause
// process is alive): the cgroup of every listed container of a listed
// sandbox of the same pod UID, and the pause cgroup of every other listed
// sandbox of that pod UID whose pause process is alive (PID not 0). A
// dead sibling adds nothing, and neither do the unlisted (EXITED or
// UNKNOWN) containers of any sandbox: their tasks stay unaccounted for.
// A cgroups path that does not resolve (ociCgroupDir) fails it: the census
// is then not proven.
func taskAllowance(pod *api.PodSandbox, pods []*api.PodSandbox, ctrs map[string][]*api.Container, alive map[string]bool) (TaskAllowance, error) {
	var a TaskAllowance
	for _, other := range pods {
		if other.GetUid() != pod.GetUid() {
			continue
		}
		for _, ctr := range ctrs[other.GetId()] {
			dir, err := ociCgroupDir(ctr.GetLinux().GetCgroupsPath(), ctr.GetId())
			if err != nil {
				return TaskAllowance{}, fmt.Errorf("container %s of sandbox %s: %w", ctr.GetId(), other.GetId(), err)
			}
			a.Dirs = append(a.Dirs, dir)
		}
		if other.GetId() == pod.GetId() || other.GetPid() == 0 || !alive[other.GetId()] {
			continue
		}
		dir, err := ociCgroupDir(other.GetLinux().GetCgroupsPath(), other.GetId())
		if err != nil {
			return TaskAllowance{}, fmt.Errorf("sandbox %s: %w", other.GetId(), err)
		}
		a.Dirs = append(a.Dirs, dir)
	}
	return a, nil
}

// ociCgroupDir resolves the OCI linux.cgroupsPath that containerd's CRI
// built for the container or sandbox id (getCgroupsPath, which NRI passes
// on as CgroupsPath) to its cgroup directory, as runc does:
//   - systemd driver: "<slice>:cri-containerd:<id>" is the slice's systemd
//     expansion followed by "cri-containerd-<id>.scope";
//   - cgroupfs driver: "<parent>/<id>", a clean absolute path, is itself.
//
// Anything else (empty, another form, prefix or name, a slice that does
// not expand) is refused: it is not guessed (FU-N4-1).
func ociCgroupDir(cgroupsPath, id string) (string, error) {
	if id == "" || strings.ContainsAny(id, "/:") {
		return "", fmt.Errorf("invalid ID %q", id)
	}
	if strings.HasPrefix(cgroupsPath, "/") {
		if path.Clean(cgroupsPath) != cgroupsPath || path.Base(cgroupsPath) != id {
			return "", fmt.Errorf("cgroups path %q is not <parent>/%s", cgroupsPath, id)
		}
		return cgroupsPath, nil
	}
	parts := strings.Split(cgroupsPath, ":")
	if len(parts) != 3 || parts[1] != "cri-containerd" || parts[2] != id {
		return "", fmt.Errorf("cgroups path %q is not <slice>:cri-containerd:%s", cgroupsPath, id)
	}
	slice, ok := systemdSlicePath(parts[0])
	if !ok {
		return "", fmt.Errorf("cgroups path %q: %q is not a systemd slice", cgroupsPath, parts[0])
	}
	return slice + "/cri-containerd-" + id + ".scope", nil
}

// sandboxOutcome is what reporting one sandbox found.
type sandboxOutcome struct {
	err error
	// refused: err is a create-time refusal (strictRefusal), not a fault;
	// class is the classification that refused it.
	refused bool
	class   sandboxpolicy.PodClassification
	// cgroup is the sandbox's resolved pod cgroup (0: not resolved);
	// proven: the pod is Unselected, or Selected, not Strict and with no
	// section a pod mark holds, and the gate holds no mark for it (its
	// unmark succeeded).
	cgroup uint64
	proven bool
	// marked: a Selected pod with sections, marked (class is its
	// classification): its containers' starts are judged (ungatedAt).
	marked bool
}

// stale reports whether a pod gate write was refused for a newer
// classification (ErrStaleSequence only).
func stale(results []sandboxpolicy.PodSectionResult, err error) bool {
	if err != nil {
		return sandboxpolicy.OnlyStale(err)
	}
	found := false
	for _, r := range results {
		if r.Err == nil {
			continue
		}
		if !sandboxpolicy.OnlyStale(r.Err) {
			return false
		}
		found = true
	}
	return found
}

// strictRefusal is owner decisions D1 and D2 for a Selected pod with a
// Strict policy: the shapes a pod binding cannot express, and exec while
// the exec restart fence is not active (owner OD-2(a): exec is bound at
// StartContainer, S8, but without the fence its enforcement ends at the
// next agent restart). nil when the pod has no Strict policy or none of
// these. fenceActive is Gate.ExecFenceActive.
//
// A Strict pod whose only Strict section is exec (every gate-Strict policy
// is Strict for exec: StrictNotExec false) and no section a pod mark holds
// is admitted while the fence is active and adopted (owner decision
// 2026-12-27, reversing the S8b ruling that refused it, D1). It never has a
// pod mark: the refresh's unmark and the Synchronize proof treat it as a
// pod with no section, as before. Its exec is covered by the container's
// start-time bind (startExec: only a confirmed bind admits a Strict
// container) and, across an agent restart, by the fence, whose census row
// that bind writes; before StartContainer the container runs nothing. Any
// other Strict pod with no section stays refused (D1), and without the
// fence D2 refuses first.
//
// The start gate never covers http: no pod mark holds it, and the gateway
// binds a pod after it starts. An enforce policy whose only section is http
// does not make a pod Strict (sandboxpolicy classification, batch 7 F2), so
// such a pod starts as NotStartGated; next to another section, only that
// section is gated, and StartGatePods says nothing about http.
//
// The handlers that refuse on it (reportSandbox, admitContainer) leave the
// pod's mark as it is: the handler decides only the sandbox or container it
// was asked about, and it fails closed. The refresh decides the mark with
// one rule on both of its paths (integration noPodSections; owner batch 18
// read fail-closed): a Strict pod with no section and no shape (exec
// policies only) is unmarked through the shared backoff; one with a shape
// keeps its mark, which still judges its tasks.
func strictRefusal(c sandboxpolicy.PodClassification, fenceActive bool) error {
	if !c.Strict {
		return nil
	}
	switch {
	case c.Shape&sandboxpolicy.ShapeSources != 0:
		return errors.New("a Strict pod with ContainerProfile sources is refused (D1)")
	case c.Shape&sandboxpolicy.ShapeDifferentSets != 0:
		return errors.New("a Strict pod whose containers get different policy sets is refused (D1)")
	case c.Shape&sandboxpolicy.ShapeContainerInPodCgroup != 0:
		return errors.New("a Strict pod with a container in the pod cgroup (or one the gate cannot place) is refused (D1)")
	case c.Exec && !fenceActive:
		return errors.New("a Strict pod with exec rules is refused: it requires the exec restart fence, which is not active (D2)")
	case len(c.Sections) == 0 && (!c.Exec || c.StrictNotExec):
		return errors.New("a Strict pod with no section a pod mark can hold is refused (D1)")
	}
	return nil
}

// unmarkFailed decides a pod that is admitted as not start-gated (Selected,
// not Strict or Strict for exec only, no section a pod mark holds) when removing its older mark
// failed (unmarkErr). The pod is refused while that mark may deny: when
// the gate holds a Strict one, or cannot tell what it holds (fail-closed).
// An older Audit mark never blocks (D9(a); Copilot round 3 review MEDIUM):
// the pod is admitted, the failure is reported and kept in its status, and
// the refresh's reclassification retries the unmark. nil admits.
func (p *Plugin) unmarkFailed(pod *api.PodSandbox, sb Sandbox, c sandboxpolicy.PodClassification, unmarkErr error) error {
	strict, known := p.gate.HeldMarkStrict(sb.UID)
	if !known || strict {
		held := "a Strict mark"
		if !known {
			held = "a mark the gate cannot tell is Audit"
		}
		p.setStatus(pod, c, StateFaulted, "removing its mark failed: "+unmarkErr.Error())
		return fmt.Errorf("the pod is not start-gated but holds %s; removing it failed: %v", held, unmarkErr)
	}
	p.report(fmt.Errorf("start gate: pod %s: removing its older Audit mark failed (the refresh retries): %w", podName(pod), unmarkErr))
	p.setStatus(pod, c, StateNotStartGated, reasonNoMarkSection+"; removing its older Audit mark failed: "+unmarkErr.Error())
	return nil
}

// adoptedRefusal refuses a container that no mark of this run judges
// (Unselected, or not start-gated) while a previous run's Strict pending
// mark may still deny on its pod cgroup (Copilot #1176 4802130614): until
// the backend retires it (Synchronize's proof, then a converged refresh),
// or when the backend cannot tell (fail-closed). It never runs in
// Synchronize's walk, whose completion is the proof. nil admits.
func (p *Plugin) adoptedRefusal(sb Sandbox, deadline time.Time) error {
	strict, err := p.gate.AdoptedStrict(sb, deadline)
	switch {
	case err != nil:
		return fmt.Errorf("whether a previous run's Strict pending mark remains on its cgroup cannot be told: %v", err)
	case strict:
		return errors.New("a previous run's Strict pending mark remains on its cgroup until the restart retires it")
	}
	return nil
}

// classLabel is "Strict" or "Audit".
func classLabel(strict bool) string {
	if strict {
		return "Strict"
	}
	return "Audit"
}

// markFailure judges JoinAndMark's results: every section of c must have
// one, nil or ErrPolicyEntry (an adopted entry as strict as the plan; it
// never admits by itself: the create still needs ConfirmPod). Any other
// result refuses the pod, Strict or Audit (owner decision D3(a)).
func (p *Plugin) markFailure(c sandboxpolicy.PodClassification, results []sandboxpolicy.PodSectionResult) error {
	var errs []error
	for _, name := range sortedSections(c) {
		sec := c.Sections[name]
		i := slices.IndexFunc(results, func(r sandboxpolicy.PodSectionResult) bool { return r.Section == name })
		switch {
		case i < 0:
			errs = append(errs, fmt.Errorf("%s section %s: no mark result", classLabel(sec.Strict), name))
		case results[i].Err == nil, errors.Is(results[i].Err, sandboxpolicy.ErrPolicyEntry):
		default:
			p.sectionAlert(name, results[i].Err.Error())
			if sec.Strict {
				errs = append(errs, fmt.Errorf("strict section %s: mark failed: %v", name, results[i].Err))
			} else {
				errs = append(errs, fmt.Errorf("audit section %s: mark failed or section unavailable, refused (D3a): %v", name, results[i].Err))
			}
		}
	}
	return errors.Join(errs...)
}

func sortedSections(c sandboxpolicy.PodClassification) []string {
	names := make([]string, 0, len(c.Sections))
	for name := range c.Sections {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// confirmDecision judges a create's (or start's) read-back against the
// handler's own classification:
//   - a Strict section needs Confirmed, or Pending with Strict (the pending
//     mark denies; the S2 contract); anything else refuses;
//   - an Audit section is admitted Confirmed, or Pending under owner
//     decision D9(a): ConfirmPod answers Pending only when the kernel entry
//     reads back as the plan's own (Audit) mark, so a read-back that still
//     shows Strict is Faulted and refused (the D9(a) residual);
//   - Faulted or Unavailable refuses, Strict or Audit (D3(a));
//   - a confirmation whose class differs from the classification's refuses.
//
// It returns the pod's state for the status ("" when every section is
// Confirmed).
func (p *Plugin) confirmDecision(c sandboxpolicy.PodClassification, confs []sandboxpolicy.PodSectionConfirmation, holdErr error) (PodState, error) {
	if len(confs) == 0 {
		if holdErr == nil {
			holdErr = errors.New("no confirmation")
		}
		return StateFaulted, fmt.Errorf("not confirmed: %v", holdErr)
	}
	var state PodState
	var errs []error
	for _, name := range sortedSections(c) {
		sec := c.Sections[name]
		i := slices.IndexFunc(confs, func(cf sandboxpolicy.PodSectionConfirmation) bool { return cf.Section == name })
		if i < 0 {
			errs = append(errs, fmt.Errorf("%s section %s: no confirmation", classLabel(sec.Strict), name))
			continue
		}
		cf := confs[i]
		switch {
		case cf.Strict != sec.Strict:
			errs = append(errs, fmt.Errorf("section %s: the backend's plan is %s, the classification's %s", name, classLabel(cf.Strict), classLabel(sec.Strict)))
		case cf.State == sandboxpolicy.PodSectionConfirmed:
		case cf.State == sandboxpolicy.PodSectionPending && sec.Strict:
			state = StatePending
		case cf.State == sandboxpolicy.PodSectionPending:
			if state == "" {
				state = StateAuditDegraded
			}
		case cf.State == sandboxpolicy.PodSectionUnavailable:
			p.sectionAlert(name, cf.Reason)
			errs = append(errs, fmt.Errorf("%s section %s is unavailable (D1/D3a): %s", classLabel(sec.Strict), name, cf.Reason))
		default:
			if strings.Contains(cf.Reason, "not ready") {
				p.sectionAlert(name, cf.Reason)
			}
			errs = append(errs, fmt.Errorf("%s section %s is not confirmed: %s", classLabel(sec.Strict), name, cf.Reason))
		}
	}
	if len(errs) > 0 {
		if holdErr != nil {
			errs = append(errs, holdErr)
		}
		return StateFaulted, errors.Join(errs...)
	}
	return state, nil
}

// unknown alerts on an Unknown classification and returns its error.
func (p *Plugin) unknown(pod *api.PodSandbox, c sandboxpolicy.PodClassification) error {
	kind := AlertUnknownPod
	for _, broken := range []string{"has an error", "configuration unavailable", "does not compile", "class error"} {
		if strings.Contains(c.Reason, broken) {
			kind = AlertBrokenPolicy
		}
	}
	p.alert(kind, string(pod.GetUid()), c.Reason)
	return fmt.Errorf("pod %s cannot be classified: %s", podName(pod), c.Reason)
}

// reportSandbox reports one sandbox to the gate (RunPodSandbox and
// Synchronize; S3 review v1 #1): JoinAndMark for a Selected pod with
// sections, JoinUnselected for every other one (Unselected, exempt, Unknown
// or refused: the sandbox still counts for "the pod's last sandbox"). A
// mark refused as stale is retried once with a fresh classification.
//
// dead (Synchronize only): the sandbox has no live pause process and no
// container in Synchronize's list. The list omits EXITED and UNKNOWN
// containers, and an UNKNOWN container's task may still run, so it is dead
// only once the gate proves that it runs no task (Gate.NoLiveTasks: its pod
// cgroup is gone or holds no task; FU-N4-1). Then nothing can be created
// in it (the kubelet makes a new sandbox) and, by the owner ruling (batch
// 6, F1), it joins as Unselected, with an alert, whatever its class. It is
// never proven: its cgroup, when the gate knows it, stays held. Unproven,
// it can be judged neither dead nor live: Synchronize fails (D10a). The
// census accounts for the tasks of the pod's other listed sandboxes
// (allow: taskAllowance), which share the pod cgroup; an allowance that
// does not resolve is no proof.
func (p *Plugin) reportSandbox(ctx context.Context, epoch uint64, pod *api.PodSandbox, deadline time.Time, dead bool, allow func(*api.PodSandbox) (TaskAllowance, error)) sandboxOutcome {
	sb, sbErr := p.gate.Sandbox(pod)
	out := sandboxOutcome{cgroup: sb.CgroupID}
	if dead {
		err := errors.New("no listing")
		if allow != nil {
			var a TaskAllowance
			if a, err = allow(pod); err == nil {
				err = p.gate.NoLiveTasks(pod, a)
			}
		}
		if err != nil {
			_ = p.gate.JoinUnselected(sb)
			out.err = fmt.Errorf("pod %s: sandbox %s has no live pause process and no listed container, but it is not proven to run no task (FU-N4-1: the runtime does not list UNKNOWN containers), so it cannot be judged: %v", podName(pod), pod.GetId(), err)
			return out
		}
		if err := p.gate.JoinUnselected(sb); err != nil && !errors.Is(err, ErrSandboxRemoved) {
			out.err = fmt.Errorf("pod %s: dead sandbox: %v", podName(pod), err)
			return out
		}
		p.alert(AlertDeadSandbox, pod.GetId(), fmt.Sprintf("sandbox %s of pod %s has no live pause process and runs no task: reported as Unselected", pod.GetId(), podName(pod)))
		return out
	}
	if sbErr != nil {
		out.cgroup = 0
	}
	req := sandboxpolicy.ClassifyRequest{Pod: nriPod(pod)}
	c := p.classify(ctx, req, deadline)
	for attempt := 0; ; attempt++ {
		retry := attempt == 0
		switch c.Class {
		case sandboxpolicy.PodUnselected:
			if c.ExemptButSelected {
				p.alert(AlertExemptButSelected, string(sb.UID), c.Reason)
			}
			if err := p.gate.JoinUnselected(sb); err != nil {
				if errors.Is(err, ErrSandboxRemoved) {
					// Its RemovePodSandbox arrived: it runs nothing (S5
					// review v1 F5). Not proven: its cgroup stays held.
					return out
				}
				out.err = fmt.Errorf("pod %s: %v", podName(pod), err)
				return out
			}
			if err := p.gate.Unmark(ctx, sb, c.Seq, deadline); err != nil {
				if retry && sandboxpolicy.OnlyStale(err) {
					c = p.classify(ctx, req, deadline)
					continue
				}
				out.err = fmt.Errorf("pod %s is Unselected; removing its mark failed: %v", podName(pod), err)
				return out
			}
			p.drop(sb.UID, epoch)
			out.proven = out.cgroup != 0
			return out
		case sandboxpolicy.PodSelected:
		default:
			_ = p.gate.JoinUnselected(sb)
			out.err = p.unknown(pod, c)
			return out
		}
		if err := strictRefusal(c, p.execFenceActive(c)); err != nil {
			_ = p.gate.JoinUnselected(sb)
			p.setStatus(pod, c, StateFaulted, err.Error())
			out.err = fmt.Errorf("pod %s: %v", podName(pod), err)
			out.refused, out.class = true, c
			return out
		}
		if len(c.Sections) == 0 {
			// Not Strict for the gate (Audit, or an enforce policy whose
			// only section is http: batch 7 F2), or Strict for exec only
			// under the fence (strictRefusal; its containers bind at
			// StartContainer): nothing a pod mark holds. An older mark (a Strict one)
			// goes first, as for an Unselected pod: the pod is never
			// admitted as not start-gated while it still denies (D9(a);
			// Copilot #1176 4792357641).
			if err := p.gate.JoinUnselected(sb); err != nil {
				out.err = fmt.Errorf("pod %s: %v", podName(pod), err)
				return out
			}
			if err := p.gate.Unmark(ctx, sb, c.Seq, deadline); err != nil {
				if retry && sandboxpolicy.OnlyStale(err) {
					c = p.classify(ctx, req, deadline)
					continue
				}
				if err := p.unmarkFailed(pod, sb, c, err); err != nil {
					out.err = fmt.Errorf("pod %s: %v", podName(pod), err)
				}
				return out
			}
			p.setStatus(pod, c, StateNotStartGated, reasonNoMarkSection)
			// Proven, as an Unselected pod (owner batch 12; Copilot #1176
			// 4802130614): this run's classification at Synchronize needs
			// no Strict pending mark, so an inherited one on its cgroup is
			// retired (the backend drops it: keepPending, nriProven).
			out.proven = out.cgroup != 0
			return out
		}
		results, err := p.gate.JoinAndMark(ctx, sb, c, deadline)
		if retry && stale(results, err) {
			c = p.classify(ctx, req, deadline)
			continue
		}
		if err == nil {
			err = p.markFailure(c, results)
		}
		if err == nil && sbErr != nil {
			err = sbErr
		}
		if err != nil {
			p.setStatus(pod, c, StateFaulted, err.Error())
			out.err = fmt.Errorf("%s pod %s: not marked: %v", classLabel(c.Strict), podName(pod), err)
			return out
		}
		// Marked: the create decides the pod's state (S5 review v1 F7: a
		// Pending recorded here was never cleared).
		p.forget(sb.UID)
		out.marked, out.class = true, c
		return out
	}
}

// Synchronize reports every sandbox the runtime lists (Ready and NotReady)
// to the gate and marks the Selected ones. It completes only when every
// sandbox was classified and every Selected one marked (owner decision
// D10(a): one Unknown or unmarkable pod fails it, so the plugin does not
// register and the node refuses creates until it is fixed). Only then does
// it record the epoch as synced, with proven: the cgroups of the pods that
// are Unselected, or Selected with no section a pod mark holds and not
// Strict, that the gate holds no mark for (never one another sandbox that
// is not proven also names: a Selected, Unknown or dead one).
func (p *Plugin) Synchronize(ctx context.Context, pods []*api.PodSandbox, containers []*api.Container) ([]*api.ContainerUpdate, error) {
	return p.synchronizeOn(ctx, p.epoch.Load(), pods, containers)
}

func (p *Plugin) synchronizeOn(ctx context.Context, epoch uint64, pods []*api.PodSandbox, containers []*api.Container) ([]*api.ContainerUpdate, error) {
	err := p.synchronize(ctx, epoch, pods, containers)
	switch {
	case err == nil:
		p.registered.Store(true)
		p.conn.Registered(epoch)
	case errors.Is(err, errStaleSynchronize):
		// An older connection's handler: its error is not the current
		// connection's last error, only reported (logged).
		p.report(err)
	default:
		p.conn.Refused(epoch, err)
	}
	return nil, reply(err)
}

func (p *Plugin) synchronize(ctx context.Context, epoch uint64, pods []*api.PodSandbox, containers []*api.Container) error {
	deadline, err := p.deadline(ctx, time.Now())
	if err != nil {
		return fmt.Errorf("start gate: Synchronize: %v", err)
	}
	// Owner batch 12: the sequence is captured before any sandbox is
	// classified, a lower bound of every classification of this
	// Synchronize. The backend takes this run's Audit classification at or
	// after it as the proof that retires an inherited Strict pending mark.
	// A write classified before the walk at an EQUAL sequence counts too:
	// an equal sequence means the same config snapshot and the same inputs
	// (configSeq and input epoch), so that classification saw exactly what
	// the walk sees.
	syncSeq := p.gate.ClassificationSeq(ctx)
	// The status sequence before the walk: the prune below removes only
	// entries written up to it.
	p.statusMu.Lock()
	statusFrom := p.statusSeq
	p.statusMu.Unlock()
	// The runtime lists every container that has not exited (containerd
	// ListContainers drops EXITED and UNKNOWN): any of them keeps its
	// sandbox live.
	withContainer := map[string]bool{}
	ctrs := map[string][]*api.Container{}
	for _, ctr := range containers {
		withContainer[ctr.GetPodSandboxId()] = true
		ctrs[ctr.GetPodSandboxId()] = append(ctrs[ctr.GetPodSandboxId()], ctr)
	}
	// Whose pause process is alive, before the walk: a census accounts for
	// the live pause processes of the pod's other sandboxes (taskAllowance).
	alive := make(map[string]bool, len(pods))
	for _, pod := range pods {
		alive[pod.GetId()] = p.gate.PauseAlive(pod)
	}
	allow := func(pod *api.PodSandbox) (TaskAllowance, error) { return taskAllowance(pod, pods, ctrs, alive) }
	outcomes := make([]sandboxOutcome, len(pods))
	sem := make(chan struct{}, syncParallel)
	var wg sync.WaitGroup
	for i, pod := range pods {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			dead := !withContainer[pod.GetId()] && !alive[pod.GetId()]
			outcomes[i] = p.reportSandbox(ctx, epoch, pod, deadline, dead, allow)
		}()
	}
	wg.Wait()
	listed := make(map[string]bool, len(pods))
	for _, pod := range pods {
		listed[pod.GetId()] = true
	}
	var errs []error
	refused := map[string]syncRefusal{}
	for i, o := range outcomes {
		if o.refused && !withContainer[pods[i].GetId()] {
			// FU-N4-1: a refused sandbox with no listed container (created
			// while the plugin was away) is recorded, not a Synchronize
			// failure, only when its pod cgroup is proven to hold no task
			// but the pause process: the runtime's list omits UNKNOWN
			// containers, whose task may still run. Its containers stay
			// refused (syncRefused), its cgroup unproven (held, below).
			cgroup, err := p.onlyPauseTasks(pods[i], allow)
			if err == nil && o.cgroup != 0 && o.cgroup != cgroup {
				err = fmt.Errorf("its pod cgroup resolved as %d, then as %d", o.cgroup, cgroup)
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("%v; not recorded as a refused sandbox with no container (FU-N4-1): its pod cgroup is not proven to hold only the pause process: %v", o.err, err))
				continue
			}
			// The cgroup the census proved: the walk's own lookup may have
			// failed (cgroup 0), and a record without its cgroup would be
			// neither held nor reproved (CodeRabbit #1258).
			pod := pods[i]
			refused[pod.GetId()] = syncRefusal{reason: o.err.Error(), class: o.class, cgroup: cgroup,
				pod: &api.PodSandbox{Id: pod.GetId(), Uid: pod.GetUid(), Namespace: pod.GetNamespace(), Name: pod.GetName()}}
			continue
		}
		if o.err != nil {
			errs = append(errs, o.err)
		}
	}
	// The recorded sandboxes this Synchronize keeps (still listed) and the
	// ones it records: their cgroups are never proven, whatever their
	// sandbox classifies now (Unselected or not start-gated included), and
	// their pods stay Faulted (restoreSyncRefusedLocked, at every exit
	// after the walk: commit, stale or failed).
	kept := p.listedSyncRefused(listed)
	proven := map[uint64]bool{}
	held := map[uint64]bool{}
	heldBy := map[string]uint64{}
	for i, o := range outcomes {
		id := pods[i].GetId()
		cgroup := o.cgroup
		r, recorded := refused[id]
		if !recorded {
			r, recorded = kept[id]
		}
		if recorded {
			// A record is held by its own cgroup (never 0: the census
			// proved it), whatever this walk resolved.
			cgroup = r.cgroup
			if cgroup == 0 {
				errs = append(errs, fmt.Errorf("pod sandbox %s: recorded refused with no pod cgroup (FU-N4-1)", id))
				continue
			}
		}
		if cgroup == 0 {
			continue
		}
		if o.proven && !recorded {
			proven[cgroup] = true
		} else {
			held[cgroup] = true
			heldBy[id] = cgroup
		}
	}
	if len(errs) > 0 {
		p.restoreSyncRefused()
		return fmt.Errorf("start gate: Synchronize failed for %d of %d pod sandboxes (D10a, not registering): %v", len(errs), len(pods), errors.Join(errs...))
	}
	if !time.Now().Before(deadline) {
		p.restoreSyncRefused()
		return errors.New("start gate: Synchronize did not complete before its work deadline")
	}
	for id := range held {
		delete(proven, id)
	}
	// Only a Synchronize that registers records (and reports) them: a
	// failed one admits nothing anyway.
	ungated := func() { p.ungatedAt(epoch, statusFrom, pods, ctrs, outcomes) }
	if err := p.commitSynchronize(epoch, listed, refused, heldBy, proven, ungated); err != nil {
		return err
	}
	p.gate.SetNRISynced(epoch, proven)
	// With no classification snapshot yet (Config 0: configSeq counts from
	// the first snapshot) the bound proves nothing: no sequence, so no
	// Audit write retires an inherited Strict mark (fail-closed).
	if syncSeq.Config != 0 {
		p.gate.SetNRISyncSeq(epoch, syncSeq)
	}
	// The status keeps only the pods the runtime still lists (F7), of the
	// entries written before this walk began (statusFrom): a later write
	// (a newer Synchronize's, or a handler's for a pod this listing
	// predates) is not this listing's to judge (CodeRabbit #1258).
	listedUID := make(map[types.UID]bool, len(pods))
	for _, pod := range pods {
		listedUID[types.UID(pod.GetUid())] = true
	}
	p.statusMu.Lock()
	for uid, st := range p.status {
		if !listedUID[uid] && st.seq <= statusFrom {
			delete(p.status, uid)
		}
	}
	p.statusMu.Unlock()
	return nil
}

// onlyPauseTasks proves that the pod's sandbox runs no task but its pause
// process and the tasks of the pod's other listed sandboxes
// (Gate.OnlyPauseTasks, allow: taskAllowance); an unresolved pod cgroup, no
// pause PID, or an allowance that does not resolve proves nothing
// (FU-N4-1).
func (p *Plugin) onlyPauseTasks(pod *api.PodSandbox, allow func(*api.PodSandbox) (TaskAllowance, error)) (uint64, error) {
	sb, err := p.gate.Sandbox(pod)
	switch {
	case err != nil:
		return 0, err
	case sb.CgroupID == 0:
		return 0, errors.New("its pod cgroup is not resolved")
	case pod.GetPid() == 0:
		return 0, errors.New("it has no pause PID")
	}
	a, err := allow(pod)
	if err != nil {
		return 0, err
	}
	if err := p.gate.OnlyPauseTasks(sb, pod, a); err != nil {
		return 0, err
	}
	return sb.CgroupID, nil
}

// listedSyncRefused returns the recorded refused sandboxes that listed
// names.
func (p *Plugin) listedSyncRefused(listed map[string]bool) map[string]syncRefusal {
	p.heldMu.Lock()
	defer p.heldMu.Unlock()
	kept := map[string]syncRefusal{}
	for id, r := range p.syncRefused {
		if listed[id] {
			kept[id] = r
		}
	}
	return kept
}

// errStaleSynchronize is a Synchronize of an older connection than the last
// committed one (commitSynchronize).
var errStaleSynchronize = errors.New("nothing recorded or proven")

// commitSynchronize commits a completed Synchronize on epoch, in one heldMu
// section. A newer epoch's commit is authoritative: a Synchronize of an
// older epoch than the last committed one (an older connection's handler
// that resumed late; its connection is gone) changes nothing and fails,
// so it neither records nor proves anything (CodeRabbit #1258 4847735586).
// The newer Synchronize classified every sandbox it listed itself, and
// recorded or failed on each refused one, so nothing it needs is dropped.
// Otherwise it keeps of the recorded sandboxes only those listed, records
// refused (the refused sandboxes with no container it found, FU-N4-1),
// replaces held and sets heldEpoch, so a later stale commit, also one in
// the window before SetNRISynced runs, is refused. A sandbox stays
// recorded once recorded, even if it classifies otherwise now: it was
// never marked. Each is reported once, when first recorded.
//
// The records are reconciled with proven (the cgroups the caller then
// passes to SetNRISynced) in the same section: the cgroup of every record
// that exists after the commit is removed from proven, and its sandbox is
// held.
func (p *Plugin) commitSynchronize(epoch uint64, listed map[string]bool, refused map[string]syncRefusal, heldBy map[string]uint64, proven map[uint64]bool, ungated func()) error {
	var added []string
	p.heldMu.Lock()
	if epoch < p.heldEpoch {
		committed := p.heldEpoch
		p.restoreSyncRefusedLocked()
		p.heldMu.Unlock()
		return fmt.Errorf("start gate: Synchronize on connection %d is stale (connection %d already synchronized): %w", epoch, committed, errStaleSynchronize)
	}
	for id := range p.syncRefused {
		if !listed[id] {
			delete(p.syncRefused, id)
		}
	}
	p.held, p.heldEpoch = heldBy, epoch
	for id, r := range refused {
		if _, ok := p.syncRefused[id]; ok {
			continue
		}
		if p.syncRefused == nil {
			p.syncRefused = map[string]syncRefusal{}
		}
		p.syncRefused[id] = r
		added = append(added, fmt.Sprintf("sandbox %s: %s", id, r.reason))
	}
	for id, r := range p.syncRefused {
		if r.cgroup == 0 {
			continue
		}
		delete(proven, r.cgroup)
		if p.held == nil {
			p.held = map[string]uint64{}
		}
		p.held[id] = r.cgroup
	}
	p.restoreSyncRefusedLocked()
	// Under the same lock as the stale check: an older listing never
	// replaces a newer one's (FU-UG).
	if ungated != nil {
		ungated()
	}
	p.heldMu.Unlock()
	slices.Sort(added)
	for _, a := range added {
		p.report(fmt.Errorf("start gate: Synchronize: refused sandbox with no container recorded, its containers stay refused (FU-N4-1): %s", a))
	}
	return nil
}

// restoreSyncRefused is restoreSyncRefusedLocked for a Synchronize that
// does not commit (it failed).
func (p *Plugin) restoreSyncRefused() {
	p.heldMu.Lock()
	defer p.heldMu.Unlock()
	p.restoreSyncRefusedLocked()
}

// restoreSyncRefusedLocked keeps Faulted the pod of every sandbox that a
// Synchronize recorded refused (committed records only), at every exit of
// a Synchronize that walked (committed, stale or failed): a walk, its own
// or an older one's that resumed late, may have forgotten or dropped the
// pod's status (an Unselected sibling sandbox of the same pod, classified
// from another snapshot, drops it; CodeRabbit #1258). So a record always
// leaves its pod Faulted when a Synchronize returns. A refused sandbox
// that is not recorded keeps the walk's own reason. Called with heldMu
// held: the lock order is heldMu, then statusMu (setStatus), and no path
// takes heldMu under statusMu.
func (p *Plugin) restoreSyncRefusedLocked() {
	for _, r := range p.syncRefused {
		if r.pod != nil {
			p.setStatus(r.pod, r.class, StateFaulted, syncRefusedStatus(r.reason))
		}
	}
}

// syncRefusedFor is the refusal Synchronize recorded for sandbox id.
func (p *Plugin) syncRefusedFor(id string) (syncRefusal, bool) {
	p.heldMu.Lock()
	defer p.heldMu.Unlock()
	r, ok := p.syncRefused[id]
	return r, ok
}

// syncRefusedReason is the refusal reason Synchronize recorded for sandbox
// id.
func (p *Plugin) syncRefusedReason(id string) (string, bool) {
	r, ok := p.syncRefusedFor(id)
	return r.reason, ok
}

// ungatedAt records, at a registering Synchronize's commit (with heldMu
// held; it takes statusMu), the pods whose containers started while the
// gate was not connected (FU-UG): every listed container of a marked
// Selected pod (outcomes) that no CreateContainer or StartContainer of
// this plugin instance decided, and that the runtime created after the
// instance started (a creation time of 0, unknown, counts as after). It
// replaces the previous set: a pod or container this listing does not
// name is gone (or exited) and leaves it. It prunes the decided
// containers to the listed ones, but keeps a decision made after the walk
// began (statusFrom).
func (p *Plugin) ungatedAt(epoch, statusFrom uint64, pods []*api.PodSandbox, ctrs map[string][]*api.Container, outcomes []sandboxOutcome) {
	p.statusMu.Lock()
	defer p.statusMu.Unlock()
	listedCtr := map[string]bool{}
	ungated := map[types.UID]ungatedPod{}
	for i, pod := range pods {
		for _, ctr := range ctrs[pod.GetId()] {
			listedCtr[ctr.GetId()] = true
		}
		o := outcomes[i]
		uid := types.UID(pod.GetUid())
		if !o.marked {
			// Not marked now (no section a mark holds, or refused): the
			// pod's ungated containers that are still listed stay
			// recorded (CodeRabbit #1270 4871329587); only the clearing
			// events do clear them. An Unselected pod was dropped in the
			// walk (drop), so nothing of it is kept.
			prev, ok := p.ungated[uid]
			if !ok {
				continue
			}
			for _, ctr := range ctrs[pod.GetId()] {
				name, ok := prev.ctrs[ctr.GetId()]
				if !ok {
					continue
				}
				u, ok := ungated[uid]
				if !ok {
					// This commit's record: a handler of a connection
					// older than it does not drop it (drop).
					u = prev
					u.ctrs, u.epoch = map[string]string{}, epoch
				}
				u.ctrs[ctr.GetId()] = name
				ungated[uid] = u
			}
			continue
		}
		for _, ctr := range ctrs[pod.GetId()] {
			// A created container needs its create decided; any other
			// (running, or of an unknown state) its start: a create
			// decided in time says nothing of a start the runtime made
			// without the plugin (CodeRabbit #1270).
			if s, ok := p.seen[ctr.GetId()]; ok && (s.start || s.create && ctr.GetState() == api.ContainerState_CONTAINER_CREATED) {
				continue
			}
			// No creation time (containerd before v2.3 never fills
			// NRI's CreatedAt; Alon #1270 4873474484): not judged, so
			// not listed. Listing it would name every running container
			// of every marked pod after each node-agent start. Status
			// only: nothing claims such a container gated either.
			if at := ctr.GetCreatedAt(); at == 0 || time.Unix(0, at).Before(p.started) {
				continue
			}
			u, ok := ungated[uid]
			if !ok {
				u = ungatedPod{namespace: pod.GetNamespace(), name: pod.GetName(), ctrs: map[string]string{}, epoch: epoch}
				for _, pol := range o.class.Policies {
					u.policies = append(u.policies, pol.UID)
				}
			}
			u.ctrs[ctr.GetId()] = ctr.GetName()
			ungated[uid] = u
		}
	}
	p.ungated = ungated
	for id, seen := range p.seen {
		if !listedCtr[id] && seen.seq <= statusFrom {
			delete(p.seen, id)
		}
	}
}

// sawContainer records that this plugin instance decides ctr's create or
// start (FU-UG): it is not an ungated start, and a pod's ungated container
// of the same name is re-created (or started) through the gate. Runs under
// statusMu (decide).
func (p *Plugin) sawContainer(pod *api.PodSandbox, ctr *api.Container, start bool, epoch uint64) {
	uid := types.UID(pod.GetUid())
	p.statusSeq++
	seen := p.seen[ctr.GetId()]
	seen.seq, seen.epoch, seen.at = p.statusSeq, epoch, time.Now()
	if start {
		seen.start = true
	} else {
		seen.create = true
	}
	p.seen[ctr.GetId()] = seen
	u, ok := p.ungated[uid]
	if !ok {
		return
	}
	for id, name := range u.ctrs {
		if id == ctr.GetId() || name == ctr.GetName() {
			delete(u.ctrs, id)
		}
	}
	if len(u.ctrs) == 0 {
		delete(p.ungated, uid)
	}
}

// ungatedNoteNames is how many container names ungatedNote spells out.
const ungatedNoteNames = 2

// ungatedNote names the pod's ungated containers: the first
// ungatedNoteNames names, sorted, then "+N more". It stays short for the
// StartGatePods message (Alon #1270 4873474493): no IDs.
func ungatedNote(u ungatedPod) string {
	names := slices.Sorted(maps.Values(u.ctrs))
	note := "created or started while the gate was disconnected, no start-gate decision: " + strings.Join(names[:min(len(names), ungatedNoteNames)], ", ")
	if n := len(names) - ungatedNoteNames; n > 0 {
		note += fmt.Sprintf(" +%d more", n)
	}
	return note
}

// syncRefusedStatus is the Faulted status reason of a pod whose sandbox
// Synchronize recorded refused.
func syncRefusedStatus(reason string) string {
	return "its sandbox was refused at Synchronize (delete the pod to retry): " + reason
}

// RunPodSandbox reports the new sandbox and marks a Selected pod:
//   - Unselected or exempt: OK (ExemptButSelected alerts);
//   - Unknown: a non-fatal error (the runtime fails the sandbox);
//   - Selected Strict with a D1 shape, or exec without the active exec
//     restart fence (D2, OD-2(a)): refused;
//   - Selected: the mark; a failure refuses, Strict or Audit (D3(a)).
func (p *Plugin) RunPodSandbox(ctx context.Context, pod *api.PodSandbox) error {
	return p.runPodSandboxOn(ctx, p.epoch.Load(), pod)
}

func (p *Plugin) runPodSandboxOn(ctx context.Context, epoch uint64, pod *api.PodSandbox) error {
	deadline, err := p.deadline(ctx, time.Now())
	if err != nil {
		return reply(fmt.Errorf("start gate: RunPodSandbox %s: %v", podName(pod), err))
	}
	return reply(p.reportSandbox(ctx, epoch, pod, deadline, false, nil).err)
}

// CreateContainer is the create hold: it reclassifies for the container,
// marks again (a class change since RunPodSandbox), and holds until the
// sections confirm or the deadline passes (confirmDecision).
func (p *Plugin) CreateContainer(ctx context.Context, pod *api.PodSandbox, ctr *api.Container) (*api.ContainerAdjustment, []*api.ContainerUpdate, error) {
	return nil, nil, reply(p.decide(ctx, p.epoch.Load(), pod, ctr, true))
}

// StartContainer confirms again, with the same rules as CreateContainer
// (no new mark), then binds a Selected pod's exec route (startExec).
func (p *Plugin) StartContainer(ctx context.Context, pod *api.PodSandbox, ctr *api.Container) error {
	return reply(p.decide(ctx, p.epoch.Load(), pod, ctr, false))
}

// decide is admitContainer, then records the container as decided by this
// plugin instance (sawContainer, FU-UG) only when the runtime must have
// had the answer: the container was admitted, on the connection epoch that
// delivered the request, which was not lost meanwhile, within the runtime's
// request timeout. A handler that stopped waiting, ran past the timeout,
// or lost its connection (the runtime then goes on without the plugin)
// leaves the container undecided, so a registering Synchronize that finds
// it running lists its pod UngatedStart. A refusal records nothing: a
// refused container that runs anyway was not gated either. A start that
// did not count voids its create's decision (the runtime started the
// container without the start's checks). The runtime's timer starts
// before the handler's, so the handler must answer ReturnMargin before
// the timeout, as its work deadline does. The decision is judged and
// published under one hold of statusMu (CodeRabbit #1270 4869691611): a
// handler held off it until its connection was lost (connLost precedes
// the next connection, and so its Synchronize's ungatedAt) or past the
// timeout records nothing, and clears no UngatedStart.
func (p *Plugin) decide(ctx context.Context, epoch uint64, pod *api.PodSandbox, ctr *api.Container, mark bool) error {
	start := time.Now()
	uid := types.UID(pod.GetUid())
	p.statusMu.Lock()
	before := p.status[uid].seq
	p.statusMu.Unlock()
	err := p.admitContainer(ctx, pod, ctr, mark, epoch)
	p.statusMu.Lock()
	defer p.statusMu.Unlock()
	if err == nil && !mark && removeInstanceLocked(p.execPending, uid, ctr.GetId()) && p.status[uid].seq == before {
		// Started on a path that bound no exec (its policy no longer has
		// exec for it): its pending bind is over all the same. A status
		// this admission wrote is the current classification's own (an
		// HTTP-only policy's NotStartGated, say), not the wait's: it stays.
		p.settleLocked(uid)
	}
	if err == nil && p.lost.Load() < epoch && time.Since(start) < time.Duration(p.requestTimeout.Load())-ReturnMargin {
		p.sawContainer(pod, ctr, !mark, epoch)
	} else if seen, ok := p.seen[ctr.GetId()]; !mark && ok && seen.epoch <= epoch {
		// The void reaches only a decision of this handler's connection
		// or an older one, not a newer connection's for the same
		// container (CodeRabbit #1270 4871329597).
		delete(p.seen, ctr.GetId())
	}
	return err
}

// RemoveContainer forgets the container's exec binding made before start
// (Gate.RemoveContainer); the refresh withdraws it. It never fails.
func (p *Plugin) RemoveContainer(_ context.Context, pod *api.PodSandbox, ctr *api.Container) error {
	p.gate.RemoveContainer(ctr)
	uid := types.UID(pod.GetUid())
	p.statusMu.Lock()
	// By ID: an earlier instance of a restarted container's name clears
	// only its own entries, never its replacement's.
	removeInstanceLocked(p.execFailed, uid, ctr.GetId())
	if removeInstanceLocked(p.execPending, uid, ctr.GetId()) {
		p.settleLocked(uid)
	}
	delete(p.seen, ctr.GetId())
	if u, ok := p.ungated[uid]; ok {
		delete(u.ctrs, ctr.GetId())
		if len(u.ctrs) == 0 {
			delete(p.ungated, uid)
		}
	}
	p.statusMu.Unlock()
	return nil
}

// execUnbound decides the final classification c of a start whose exec
// bind was stale twice (the configuration or the pod's labels moved after
// each classification). admitContainer has judged c with every ordinary
// step (Unknown, Unselected, strictRefusal, the sections' read-back: D1,
// D3(a); CodeRabbit #1236 4817874308); only the third bind is left out, so
// the handler stays bounded. Strict is refused (a Strict pod is never
// admitted unbound); anything else is admitted not start-gated for exec,
// recorded and reported like a failed Audit bind (OD-4(b)), with the
// sections' state (state; "" when all were confirmed) and the sections
// still pending (confs) in the status. The admitted container gets its own
// exec fence census row first (unboundCensus).
func (p *Plugin) execUnbound(ctx context.Context, pod *api.PodSandbox, ctr *api.Container, sb Sandbox, c sandboxpolicy.PodClassification, state PodState, confs []sandboxpolicy.PodSectionConfirmation, deadline time.Time) error {
	if c.Strict {
		p.setStatus(pod, c, StateFaulted, "the policy configuration or the pod's labels changed twice while the container's exec was bound, and it is now Strict")
		return fmt.Errorf("start gate: container %s of Strict pod %s refused: the policy configuration or its labels changed twice while its exec was bound", ctr.GetName(), podName(pod))
	}
	why := "exec not bound before start (the policy configuration or the pod's labels changed twice during the start)" + p.unboundCensus(ctx, ctr, sb, deadline)
	p.report(fmt.Errorf("start gate: container %s of %s admitted: %s", ctr.GetName(), podName(pod), why))
	p.setExecFailure(sb.UID, ctr, why)
	reason := ""
	if state != "" && state != StateNotStartGated {
		reason = "sections: " + string(state)
		var pending []string
		for _, cf := range confs {
			if cf.State == sandboxpolicy.PodSectionPending {
				pending = append(pending, cf.Section)
			}
		}
		if len(pending) > 0 {
			slices.Sort(pending)
			reason += " (pending: " + strings.Join(pending, ", ") + ")"
		}
	}
	p.setStatus(pod, c, StateNotStartGated, reason)
	return nil
}

// unboundCensus gives an Audit container admitted without its exec bind
// its exact exec fence census row (Gate.PrepareUnbound, S8b LOW-P1): the
// pod's fence fallback may be Strict (an Audit policy with ContainerProfile
// sources is possibly-Strict for the fence), and a child the census does
// not list falls under it, so without the row its exec would be denied once
// a sibling prepared the pod. If the row cannot be written the container is
// still admitted (Audit never blocks its start; refusing it would block
// more, and weakening the pod's fallback would fail open for its Strict
// siblings). The returned note ("" on success) says its exec may then be
// denied by the fallback until it is bound after start, and is reported
// with the failure.
func (p *Plugin) unboundCensus(ctx context.Context, ctr *api.Container, sb Sandbox, deadline time.Time) string {
	if err := p.gate.PrepareUnbound(ctx, sb, ctr, p.runtimeName(), deadline); err != nil {
		return "; its exec fence census row was not written, so the pod's fence fallback may deny its exec until it is bound after start: " + err.Error()
	}
	return ""
}

// errExecStale: the exec bind found the policy configuration newer than the
// admission's classification (sandboxpolicy.ErrStaleSequence); the caller
// admits again on a fresh classification.
var errExecStale = errors.New("start gate: the classification changed before the exec bind")

// reasonNoMarkSection is the NotStartGated reason of a pod with no section
// a pod mark can hold.
const reasonNoMarkSection = "no section a pod mark can hold"

// instanceNote is a container instance's name and its note.
type instanceNote struct{ name, note string }

// setInstanceLocked records (set) or clears the entry of the container
// instance ctr (by ID) in m, as that container's own outcome: the entries of
// earlier instances of its name (a restart) go too. Runs under statusMu.
func setInstanceLocked(m map[types.UID]map[string]instanceNote, uid types.UID, ctr *api.Container, note string, set bool) {
	for id, e := range m[uid] {
		if e.name == ctr.GetName() {
			delete(m[uid], id)
		}
	}
	if set {
		if m[uid] == nil {
			m[uid] = map[string]instanceNote{}
		}
		m[uid][ctr.GetId()] = instanceNote{name: ctr.GetName(), note: note}
	}
	if len(m[uid]) == 0 {
		delete(m, uid)
	}
}

// removeInstanceLocked drops the entry of the container instance id alone,
// reporting whether there was one. Runs under statusMu.
func removeInstanceLocked(m map[types.UID]map[string]instanceNote, uid types.UID, id string) bool {
	_, ok := m[uid][id]
	delete(m[uid], id)
	if len(m[uid]) == 0 {
		delete(m, uid)
	}
	return ok
}

// setExecFailure records (why != "") or clears a container's failed Audit
// exec bind.
func (p *Plugin) setExecFailure(uid types.UID, ctr *api.Container, why string) {
	p.statusMu.Lock()
	defer p.statusMu.Unlock()
	setInstanceLocked(p.execFailed, uid, ctr, why, why != "")
}

// setExecPending records (pending) or clears the container's exec bind
// still to confirm at its start.
func (p *Plugin) setExecPending(uid types.UID, ctr *api.Container, pending bool) {
	p.statusMu.Lock()
	defer p.statusMu.Unlock()
	setInstanceLocked(p.execPending, uid, ctr, "", pending)
}

// execFailureNote names the pod's unresolved exec bind failures (sorted by
// container), "" for none. Runs under statusMu.
func (p *Plugin) execFailureNoteLocked(uid types.UID) string {
	fails := p.execFailed[uid]
	if len(fails) == 0 {
		return ""
	}
	var parts []string
	for _, e := range fails {
		parts = append(parts, "container "+e.name+": "+e.note)
	}
	slices.Sort(parts)
	return strings.Join(parts, "; ")
}

// withExecFailuresLocked is the shown status of the pod's stored decision
// s: a container's unresolved exec bind failure keeps the pod listed
// NotStartGated, whatever another container decided (a refusal stays
// Faulted), with the failures named. Composed at each read, from the
// failures recorded now, so a cleared failure leaves the text at once.
// Runs under statusMu.
func (p *Plugin) withExecFailuresLocked(s PodStatus) PodStatus {
	if note := p.execFailureNoteLocked(s.UID); note != "" && s.State != StateFaulted {
		s.State = StateNotStartGated
		if s.Reason != "" {
			s.Reason += "; "
		}
		s.Reason += note
	}
	return s
}

// execFenceActive asks the gate only for a Strict pod with exec rules (the
// one strictRefusal reads it for).
func (p *Plugin) execFenceActive(c sandboxpolicy.PodClassification) bool {
	return c.Strict && c.Exec && p.gate.ExecFenceActive()
}

// runtimeName is the runtime's name from Configure ("" before it).
func (p *Plugin) runtimeName() string {
	if r := p.runtime.Load(); r != nil {
		return *r
	}
	return ""
}

// startExec binds a Selected pod's exec route at StartContainer, before the
// container's init runs (S8a), once its sections are admitted (state is
// their state, "" when all were confirmed; keep: leave the status as the
// sections' decision set it).
//   - Strict: only a confirmed bind admits; an error, an unconfirmed result
//     or the deadline refuses (a fault before classification denies).
//   - NotSelected (no exec policy selects this container): admitted as
//     confirmed, with nothing bound and nothing reported.
//   - Audit: never blocks (owner OD-4(b)): a refused bind (capacity, an IG
//     terminal refusal, any error) is admitted as NotStartGated, reported,
//     with the reason (and the sections' own state, if any) in the status.
func (p *Plugin) startExec(ctx context.Context, pod *api.PodSandbox, ctr *api.Container, sb Sandbox, req sandboxpolicy.ClassifyRequest, c sandboxpolicy.PodClassification, deadline time.Time, state PodState, keep bool) error {
	res, err := p.gate.BindExec(ctx, sb, ctr, p.runtimeName(), c, deadline)
	if err != nil && sandboxpolicy.OnlyStale(err) {
		// Nothing was published: the caller admits again on a fresh
		// classification, or, on a second stale, decides on a final one
		// without binding (execUnbound). The registry entry BindExec made
		// goes now (CodeRabbit #1236 4817874305): a later refresh must not
		// publish a route that no admission granted; a new bind registers
		// it again.
		p.gate.RemoveContainer(ctr)
		return errExecStale
	}
	if err == nil && !res.Confirmed && !res.NotSelected {
		err = errors.New("the bind is not confirmed")
	}
	if err != nil {
		why := "exec not bound before start"
		if res.Reason != "" {
			why += " (" + res.Reason + ")"
		}
		if c.Strict {
			p.setStatus(pod, c, StateFaulted, why+": "+err.Error())
			return fmt.Errorf("start gate: container %s of Strict pod %s refused: %s: %v", ctr.GetName(), podName(pod), why, err)
		}
		census := p.unboundCensus(ctx, ctr, sb, deadline)
		p.report(fmt.Errorf("start gate: container %s of Audit pod %s admitted: %s: %w%s", ctr.GetName(), podName(pod), why, err, census))
		// Not start-gated for exec (OD-4(b)), whatever the sections' state,
		// which the reason keeps; the failure stays recorded for this
		// container (Status lists it) until its own outcome changes.
		p.setExecFailure(sb.UID, ctr, why+": "+err.Error()+census)
		reason := ""
		if state != "" && state != StateNotStartGated {
			reason = "sections: " + string(state)
		}
		p.setStatus(pod, c, StateNotStartGated, reason)
		return nil
	}
	if err == nil && res.Confirmed && res.ExecAudit {
		// The route was published Audit. A policy edit or a label change that moved this
		// container's exec class to Strict since (DESIGN 5, Q8) refuses the
		// start where kubelet retries it (not an ephemeral container, not a
		// restartPolicy Never pod: those are admitted and left to the live
		// switch): nothing more is published here, no class change runs in
		// the NRI handler, and kubelet's retry starts a new container
		// Strict from its first publication. A move toward Audit, none, a
		// change of another section (a gate-Strict network policy) or of a
		// sibling container's exec policy starts. A classification that is
		// Unknown now (an informer miss, the deadline) is admitted and
		// reported: an Audit exec binding never blocks a start (OD-4(b)),
		// and if the configuration did move to Strict, the next refresh's
		// live switch moves the container (when it is eligible).
		now := p.classify(ctx, req, deadline)
		switch {
		case now.Class == sandboxpolicy.PodUnknown:
			p.report(fmt.Errorf("start gate: container %s of pod %s admitted on its Audit exec route: %w", ctr.GetName(), podName(pod), p.unknown(pod, now)))
		case now.Class == sandboxpolicy.PodSelected && !c.ContainerExecStrict && now.ContainerExecStrict && !now.StartRetried:
			// kubelet would not retry the start (an ephemeral container, a
			// restartPolicy Never pod): a refusal would fail it for good.
			// Admitted on the Audit route, left to the live switch.
			p.report(fmt.Errorf("start gate: container %s of pod %s admitted on its Audit exec route although its exec class moved to Strict: kubelet does not retry its start (ephemeral container or restartPolicy Never); the live switch applies Strict when it is eligible", ctr.GetName(), podName(pod)))
		case now.Class == sandboxpolicy.PodSelected && !c.ContainerExecStrict && now.ContainerExecStrict:
			why := "the container's exec class moved to Strict after its exec route was published Audit; the start is refused and retried Strict"
			// The container never starts: its Audit binding goes, as on
			// a stale bind, so no refresh censuses, switches or reports
			// it; kubelet's retry binds again.
			p.gate.RemoveContainer(ctr)
			p.setStatus(pod, now, StateFaulted, why)
			return fmt.Errorf("start gate: container %s of pod %s refused: %s", ctr.GetName(), podName(pod), why)
		}
	}
	p.setExecFailure(sb.UID, ctr, "")
	p.setExecPending(sb.UID, ctr, false)
	switch {
	case keep:
	case state == "":
		p.forget(sb.UID)
	default:
		p.setStatus(pod, c, state, "admitted on a pending mark")
	}
	return nil
}

// removePodSandbox is RemovePodSandbox on the newest connection (tests;
// no caller outside the package).
func (p *Plugin) removePodSandbox(ctx context.Context, pod *api.PodSandbox) error {
	return p.removePodSandboxOn(ctx, p.epoch.Load(), pod)
}

// removePodSandboxOn is RemovePodSandbox: it tombstones the sandbox and
// releases the pod when it was its last joined sandbox
// (podGate.ReleaseSandbox). With no work budget the sandbox is still
// tombstoned and the release queued, without a wait (CodeRabbit #1176
// 4810415644): the runtime goes on removing it, and nothing would queue
// that release later.
func (p *Plugin) removePodSandboxOn(ctx context.Context, epoch uint64, pod *api.PodSandbox) error {
	deadline, timing := p.deadline(ctx, time.Now())
	if timing != nil {
		deadline = time.Now()
	}
	sb, _ := p.gate.Sandbox(pod)
	last, err := p.gate.ReleaseSandbox(ctx, sb, deadline)
	p.reproveAfter(sb)
	p.heldMu.Lock()
	delete(p.syncRefused, pod.GetId())
	p.heldMu.Unlock()
	// The pod's status goes with its last sandbox, whatever the release
	// answers (F7): S2 retries a failed unbind on its own. A surviving
	// sandbox keeps it (CodeRabbit #1176 4810415652).
	if last {
		p.drop(sb.UID, epoch)
	}
	if timing != nil {
		return reply(fmt.Errorf("start gate: RemovePodSandbox %s: %v (release queued, not awaited)", podName(pod), timing))
	}
	if err != nil {
		return reply(fmt.Errorf("start gate: RemovePodSandbox %s: %v", podName(pod), err))
	}
	return nil
}

// reproveAfter drops a removed sandbox from the ones the last Synchronize
// held (Plugin.held), and asks the gate to prove its cgroup again when it
// was the last of them on that cgroup (Gate.ReproveCgroup). The sandbox is
// tombstoned, whatever its release answered: it runs nothing. Any other
// sandbox of the cgroup was proven, or joined after Synchronize (its own
// mark is this run's).
func (p *Plugin) reproveAfter(sb Sandbox) {
	p.heldMu.Lock()
	cgroup, ok := p.held[sb.ID]
	delete(p.held, sb.ID)
	last := ok && !slices.Contains(slices.Collect(maps.Values(p.held)), cgroup)
	epoch := p.heldEpoch
	p.heldMu.Unlock()
	if !last {
		return
	}
	sb.CgroupID, sb.CgroupPath = cgroup, ""
	p.gate.ReproveCgroup(epoch, sb)
}

// ContainerInPodCgroup reports whether the container would not get a cgroup
// of its own under the pod cgroup (the D1 shape "container in the pod
// cgroup"). A path the gate cannot place under the pod cgroup counts as in
// it: fail-closed, a Strict pod is refused.
//   - systemd: the container's CgroupsPath is "<slice>:<prefix>:<name>"; it
//     has its own scope when <slice> is the pod's CgroupParent and
//     <prefix>, <name> are set.
//     The kubelet's systemd driver may pass the parent as the expanded
//     absolute path of the slice (/a.slice/a-b.slice/a-b-c.slice, which
//     containerd forwards as is): it counts as its slice only when it is
//     exactly that expansion (Copilot #1176 4799235793).
//   - cgroupfs: the container's CgroupsPath is a path; it has its own
//     cgroup when its parent directory is the pod's CgroupParent.
func ContainerInPodCgroup(pod *api.PodSandbox, ctr *api.Container) bool {
	parent := pod.GetLinux().GetCgroupParent()
	cpath := ctr.GetLinux().GetCgroupsPath()
	if parent == "" || cpath == "" {
		return true
	}
	if strings.HasPrefix(parent, "/") && strings.Contains(cpath, ":") {
		// A systemd container under an absolute parent: the parent must be
		// its last element's systemd expansion, then compares as that slice.
		slice := path.Base(parent)
		if expanded, ok := systemdSlicePath(slice); !ok || expanded != parent {
			return true
		}
		parent = slice
	}
	if strings.HasPrefix(parent, "/") {
		return path.Clean(cpath) != cpath || path.Dir(cpath) != parent || cpath == parent
	}
	parts := strings.Split(cpath, ":")
	return len(parts) != 3 || parts[0] != parent || parts[1] == "" || parts[2] == ""
}

// systemdSlicePath expands a systemd slice name to its cgroup path as
// systemd does: a-b-c.slice is /a.slice/a-b.slice/a-b-c.slice. A name that
// is not a slice, has an empty level, or holds "/" or ":" is refused.
func systemdSlicePath(slice string) (string, bool) {
	name, ok := strings.CutSuffix(slice, ".slice")
	if !ok || name == "" || strings.ContainsAny(name, "/:") {
		return "", false
	}
	parts := strings.Split(name, "-")
	dir := ""
	for i := range parts {
		if parts[i] == "" {
			return "", false
		}
		dir += "/" + strings.Join(parts[:i+1], "-") + ".slice"
	}
	return dir, true
}

// admitContainer is CreateContainer (mark set) and StartContainer.
//   - Unknown: refused.
//   - Unselected: a mark the gate wrote at an older classification is
//     removed, then OK.
//   - Exempt: see exemptContainer.
//   - Selected: D1/D2 refusals for Strict; an Audit pod with no section is
//     not start-gated (OK); otherwise mark (create only), hold and
//     confirmDecision. At StartContainer a pod with exec rules then binds
//     the container's exec route before its init runs (startExec, S8a).
func (p *Plugin) admitContainer(ctx context.Context, pod *api.PodSandbox, ctr *api.Container, mark bool, epoch uint64) error {
	if r, ok := p.syncRefusedFor(pod.GetId()); ok {
		p.setStatus(pod, r.class, StateFaulted, syncRefusedStatus(r.reason))
		return fmt.Errorf("start gate: container %s of %s: %s", ctr.GetName(), podName(pod), syncRefusedStatus(r.reason))
	}
	req := sandboxpolicy.ClassifyRequest{Pod: nriPod(pod), Container: ctr.GetName(), ContainerInPodCgroup: ContainerInPodCgroup(pod, ctr)}
	deadline, err := p.deadline(ctx, time.Now())
	if err != nil {
		return p.noWorkBudget(ctx, pod, ctr, req, err)
	}
	c := p.classify(ctx, req, deadline)
	sb, sbErr := p.gate.Sandbox(pod)
	// unbound: the exec bind was stale twice in this start; c is the final
	// classification, judged by every step below, then decided without a
	// third bind (execUnbound).
	unbound := false
	for attempt := 0; ; attempt++ {
		retry := attempt == 0
		switch c.Class {
		case sandboxpolicy.PodUnselected:
			if c.ExemptButSelected {
				p.alert(AlertExemptButSelected, string(sb.UID), c.Reason)
			}
			if c.Exempt {
				return p.exemptContainer(ctx, pod, ctr, sb, deadline)
			}
			if err := p.gate.Unmark(ctx, sb, c.Seq, deadline); err != nil {
				if retry && sandboxpolicy.OnlyStale(err) {
					c = p.classify(ctx, req, deadline)
					continue
				}
				return fmt.Errorf("start gate: container %s of %s: the pod is Unselected; removing its mark failed: %v", ctr.GetName(), podName(pod), err)
			}
			if err := p.adoptedRefusal(sb, deadline); err != nil {
				return fmt.Errorf("start gate: container %s of %s: the pod is Unselected, but %v", ctr.GetName(), podName(pod), err)
			}
			p.drop(sb.UID, epoch)
			return nil
		case sandboxpolicy.PodSelected:
		default:
			return fmt.Errorf("start gate: container %s: %v", ctr.GetName(), p.unknown(pod, c))
		}
		if err := strictRefusal(c, p.execFenceActive(c)); err != nil {
			p.setStatus(pod, c, StateFaulted, err.Error())
			return fmt.Errorf("start gate: container %s of %s: %v", ctr.GetName(), podName(pod), err)
		}
		// StartContainer binds the exec route before the init runs (S8a).
		bindExec := !mark && c.Exec
		if len(c.Sections) == 0 {
			// An older mark goes first, as in reportSandbox (D9(a);
			// Copilot #1176 4792357641).
			if err := p.gate.Unmark(ctx, sb, c.Seq, deadline); err != nil {
				if retry && sandboxpolicy.OnlyStale(err) {
					c = p.classify(ctx, req, deadline)
					continue
				}
				if err := p.unmarkFailed(pod, sb, c, err); err != nil {
					return fmt.Errorf("start gate: container %s of %s: %v", ctr.GetName(), podName(pod), err)
				}
				// Admitted with an Audit-held mark: a previous run's Strict
				// one must not remain either (rev-a round 10b MEDIUM 1).
				if err := p.adoptedRefusal(sb, deadline); err != nil {
					p.setStatus(pod, c, StateFaulted, err.Error())
					return fmt.Errorf("start gate: container %s of %s: the pod is not start-gated, but %v", ctr.GetName(), podName(pod), err)
				}
				if bindExec {
					if unbound {
						return p.execUnbound(ctx, pod, ctr, sb, c, StateNotStartGated, nil, deadline)
					}
					if err := p.startExec(ctx, pod, ctr, sb, req, c, deadline, StateNotStartGated, true); err != errExecStale {
						return err
					}
					unbound = !retry
					c = p.classify(ctx, req, deadline)
					continue
				}
				return nil
			}
			if err := p.adoptedRefusal(sb, deadline); err != nil {
				p.setStatus(pod, c, StateFaulted, err.Error())
				return fmt.Errorf("start gate: container %s of %s: the pod is not start-gated, but %v", ctr.GetName(), podName(pod), err)
			}
			p.setStatus(pod, c, StateNotStartGated, reasonNoMarkSection)
			if mark && c.Strict && c.Exec {
				// Its exec binds at its start: until then the pod stays
				// listed, whatever a sibling's bind confirms (forget).
				p.setExecPending(sb.UID, ctr, true)
			}
			if bindExec {
				if unbound {
					return p.execUnbound(ctx, pod, ctr, sb, c, "", nil, deadline)
				}
				if err := p.startExec(ctx, pod, ctr, sb, req, c, deadline, "", false); err != errExecStale {
					return err
				}
				unbound = !retry
				c = p.classify(ctx, req, deadline)
				continue
			}
			return nil
		}
		if mark {
			results, err := p.gate.JoinAndMark(ctx, sb, c, deadline)
			if retry && stale(results, err) {
				c = p.classify(ctx, req, deadline)
				continue
			}
			if err == nil {
				err = p.markFailure(c, results)
			}
			if err == nil && sbErr != nil {
				err = sbErr
			}
			if err != nil {
				p.setStatus(pod, c, StateFaulted, err.Error())
				return fmt.Errorf("start gate: container %s of %s pod %s: not marked: %v", ctr.GetName(), classLabel(c.Strict), podName(pod), err)
			}
		}
		confs, holdErr := p.gate.HoldUntilConfirmed(ctx, sb, c, deadline)
		state, err := p.confirmDecision(c, confs, holdErr)
		if err != nil {
			p.setStatus(pod, c, StateFaulted, err.Error())
			return fmt.Errorf("start gate: container %s of %s pod %s refused: %v", ctr.GetName(), classLabel(c.Strict), podName(pod), err)
		}
		if bindExec {
			if unbound {
				return p.execUnbound(ctx, pod, ctr, sb, c, state, confs, deadline)
			}
			if err := p.startExec(ctx, pod, ctr, sb, req, c, deadline, state, false); err != errExecStale {
				return err
			}
			unbound = !retry
			c = p.classify(ctx, req, deadline)
			continue
		}
		if state == "" {
			p.forget(sb.UID)
		} else {
			p.setStatus(pod, c, state, "admitted on a pending mark")
		}
		return nil
	}
}

// noWorkBudget decides a create or start whose timing inputs leave no work
// budget (WorkDeadline's error). Lead ruling under owner decision D3(a)
// (S5 review v2 N2): with no budget there is no mark and no read-back, so
// a Selected pod is refused, Audit as well as Strict (D3(a) refuses an Audit
// pod whose mark failed; D9(a) admits Audit only on a read-back), as are
// Unknown and exempt containers. Only a plain Unselected container of a
// pod the gate holds no mark for is admitted: nothing would judge it. The
// pod is classified from the caches only (an already canceled context: no
// GET, no wait). RunPodSandbox refuses on this error too.
func (p *Plugin) noWorkBudget(ctx context.Context, pod *api.PodSandbox, ctr *api.Container, req sandboxpolicy.ClassifyRequest, timing error) error {
	cached, cancel := context.WithCancel(context.WithoutCancel(ctx))
	cancel()
	c := p.gate.Classify(cached, req)
	if c.Class == sandboxpolicy.PodUnselected && !c.Exempt && !p.gate.HoldsMark(types.UID(pod.GetUid())) {
		// Nor a previous run's Strict pending mark: asked with no wait,
		// and without resolving the pod cgroup (Gate.Sandbox may read
		// procfs; CodeRabbit #1176 4810415658). The unresolved cgroup (0)
		// is clear only when no such mark remains on the node.
		sb := Sandbox{UID: types.UID(pod.GetUid()), Namespace: pod.GetNamespace(), Name: pod.GetName(), ID: pod.GetId()}
		if err := p.adoptedRefusal(sb, time.Now()); err != nil {
			return fmt.Errorf("start gate: container %s of %s: no work budget and %v", ctr.GetName(), podName(pod), err)
		}
		return nil
	}
	if c.Class == sandboxpolicy.PodSelected {
		p.setStatus(pod, c, StateFaulted, "no work budget: refused (D3a)")
	}
	return fmt.Errorf("start gate: container %s of %s: no work budget, refused (D3a): %v", ctr.GetName(), podName(pod), timing)
}

// exemptContainer decides a container the exemption annotation exempts
// (S4 review v1 7(a)). The container's cgroup is created under the pod
// cgroup, so the pod's mark or binding judges it whatever its exemption:
// the exemption cannot lift a Strict pod's mark for one container before
// S8's container binding. Decision (fail-closed): the pod is classified
// without the container; a Strict Selected pod refuses the exempt container
// (instead of admitting it to run under EPERM or under policies it is
// exempt from), an Unknown pod refuses it, and an Unselected, exempt or
// Audit-only pod admits it (Audit never blocks; its tasks are counted under
// the pod's Audit mark).
func (p *Plugin) exemptContainer(ctx context.Context, pod *api.PodSandbox, ctr *api.Container, sb Sandbox, deadline time.Time) error {
	c := p.classify(ctx, sandboxpolicy.ClassifyRequest{Pod: nriPod(pod)}, deadline)
	switch {
	case c.Class == sandboxpolicy.PodUnselected, c.Class == sandboxpolicy.PodSelected && !c.Strict:
		// Admitted only with no Strict mark: none that this run holds
		// (an older classification's, which nothing here removes; the
		// failed-unmark rule, unmarkFailed; CodeRabbit #1176 4810415665),
		// and no previous run's left on the pod cgroup (rev-a round 10b
		// MEDIUM 2).
		if p.gate.HoldsMark(sb.UID) {
			if strict, known := p.gate.HeldMarkStrict(sb.UID); !known || strict {
				return fmt.Errorf("start gate: exempt container %s of %s: the pod holds a mark of this run that may be Strict; refused until it is replaced or removed", ctr.GetName(), podName(pod))
			}
		}
		if err := p.adoptedRefusal(sb, deadline); err != nil {
			return fmt.Errorf("start gate: exempt container %s of %s: %v", ctr.GetName(), podName(pod), err)
		}
		return nil
	case c.Class == sandboxpolicy.PodSelected:
		return fmt.Errorf("start gate: container %s of %s is exempt, but its pod is Strict: the pod's mark would judge it; refused until container binding (S8)", ctr.GetName(), podName(pod))
	}
	return fmt.Errorf("start gate: exempt container %s: %v", ctr.GetName(), p.unknown(pod, c))
}

// alert sends an alert unless one of the same kind and key went out within
// alertInterval.
func (p *Plugin) alert(kind, key, message string) {
	if p.opts.OnAlert == nil {
		return
	}
	id := kind + "/" + key
	now := time.Now()
	p.alertMu.Lock()
	if last, ok := p.alerted[id]; ok && now.Sub(last) < alertInterval {
		p.alertMu.Unlock()
		return
	}
	p.alerted[id] = now
	for k, at := range p.alerted {
		if now.Sub(at) >= alertInterval {
			delete(p.alerted, k)
		}
	}
	p.alertMu.Unlock()
	p.opts.OnAlert(Alert{Kind: kind, Key: key, Message: message})
}

func (p *Plugin) sectionAlert(section, reason string) {
	p.alert(AlertSectionNotReady, section, fmt.Sprintf("section %s: %s", section, reason))
}

// setStatus records the pod's start-gate state from the handler's own
// decision (never from slot counters).
func (p *Plugin) setStatus(pod *api.PodSandbox, c sandboxpolicy.PodClassification, state PodState, reason string) {
	uid := types.UID(pod.GetUid())
	policies := make([]types.UID, 0, len(c.Policies))
	for _, id := range c.Policies {
		policies = append(policies, id.UID)
	}
	p.statusMu.Lock()
	defer p.statusMu.Unlock()
	// The decision's own state and reason are stored; Status adds the
	// unresolved exec bind failures when it reads them (withExecFailures).
	if _, ok := p.status[uid]; !ok && len(p.status) >= statusLimit {
		// Full: the oldest entry goes, and is counted (S5 review v1 F7);
		// a new pod is never dropped silently.
		var oldest types.UID
		first := true
		for k, v := range p.status {
			if first || v.seq < p.status[oldest].seq {
				oldest, first = k, false
			}
		}
		delete(p.status, oldest)
		p.evicted++
	}
	p.statusSeq++
	p.status[uid] = PodStatus{UID: uid, Namespace: pod.GetNamespace(), Name: pod.GetName(), State: state, Reason: reason, Policies: policies, seq: p.statusSeq}
}

// Evicted counts the status entries evicted because the status was full.
func (p *Plugin) Evicted() uint64 {
	p.statusMu.Lock()
	defer p.statusMu.Unlock()
	return p.evicted
}

// forget drops the pod's status entry, unless a container's exec bind
// failure is unresolved (the entry stays, and Status names it) or
// a Strict container's exec bind at its start is still pending.
func (p *Plugin) forget(uid types.UID) {
	p.statusMu.Lock()
	if len(p.execFailed[uid]) == 0 && len(p.execPending[uid]) == 0 {
		delete(p.status, uid)
	}
	p.statusMu.Unlock()
}

// settleLocked drops the pod's pending-only status (NotStartGated,
// reasonNoMarkSection) once no pending bind and no failure keep it: the last
// pending container started on a path without exec, or was removed. Runs
// under statusMu.
func (p *Plugin) settleLocked(uid types.UID) {
	if len(p.execPending[uid]) > 0 || len(p.execFailed[uid]) > 0 {
		return
	}
	if st, ok := p.status[uid]; ok && st.State == StateNotStartGated && st.Reason == reasonNoMarkSection {
		delete(p.status, uid)
	}
}

// drop drops the pod's status entry and its exec bind failures: its last
// sandbox is gone, or it is Unselected (nothing of it is to bind). epoch is
// the connection that delivered the dropping handler's request: an ungated
// start that a newer connection's Synchronize recorded is not its to drop
// (CodeRabbit #1270: an older handler that resumes late).
func (p *Plugin) drop(uid types.UID, epoch uint64) {
	p.statusMu.Lock()
	delete(p.status, uid)
	delete(p.execFailed, uid)
	delete(p.execPending, uid)
	if u, ok := p.ungated[uid]; ok && u.epoch <= epoch {
		delete(p.ungated, uid)
	}
	p.statusMu.Unlock()
}

// Status returns the pods with a start-gate state, sorted by namespace and
// name. A pod whose every section was Confirmed is not listed. A pod with
// a sandbox that Synchronize recorded refused is listed Faulted with the
// record's reason while the record exists, whatever a handler of another
// of its sandboxes wrote or dropped since (FU-N4-1): its creates there stay
// refused. The records are read first and alone (heldMu), then the status
// (statusMu): no lock is taken under the other.
func (p *Plugin) Status() []PodStatus {
	p.heldMu.Lock()
	recorded := make(map[types.UID]PodStatus, len(p.syncRefused))
	for _, id := range slices.Sorted(maps.Keys(p.syncRefused)) {
		r := p.syncRefused[id]
		if r.pod == nil {
			continue
		}
		uid := types.UID(r.pod.GetUid())
		if _, ok := recorded[uid]; ok {
			continue
		}
		policies := make([]types.UID, 0, len(r.class.Policies))
		for _, pol := range r.class.Policies {
			policies = append(policies, pol.UID)
		}
		recorded[uid] = PodStatus{UID: uid, Namespace: r.pod.GetNamespace(), Name: r.pod.GetName(), State: StateFaulted, Reason: syncRefusedStatus(r.reason), Policies: policies}
	}
	p.heldMu.Unlock()
	p.statusMu.Lock()
	out := make([]PodStatus, 0, len(p.status)+len(recorded))
	for uid, s := range p.status {
		if _, ok := recorded[uid]; ok {
			continue
		}
		s.Policies = slices.Clone(s.Policies)
		s = p.withExecFailuresLocked(s)
		if u, ok := p.ungated[uid]; ok {
			// FU-UG: an ungated start outranks every state, Faulted
			// included: the container runs whatever a decision (a late
			// handler's included) answered; the decision's state stays
			// in the reason, its own reason does not (the StartGatePods
			// message bound; Alon #1270 4873474493).
			s.State, s.Reason = StateUngatedStart, ungatedNote(u)+"; last decision: "+string(s.State)
		}
		out = append(out, s)
	}
	for uid, u := range p.ungated {
		if _, ok := recorded[uid]; ok {
			continue
		}
		if _, ok := p.status[uid]; ok {
			continue
		}
		out = append(out, PodStatus{UID: uid, Namespace: u.namespace, Name: u.name, State: StateUngatedStart, Reason: ungatedNote(u), Policies: slices.Clone(u.policies)})
	}
	p.statusMu.Unlock()
	for _, s := range recorded {
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b PodStatus) int {
		return strings.Compare(a.Namespace+"/"+a.Name+"/"+string(a.UID), b.Namespace+"/"+b.Name+"/"+string(b.UID))
	})
	return out
}
