//go:build linux

package integration

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/retirement"
	"golang.org/x/sys/unix"
	"k8s.io/apimachinery/pkg/types"
)

var _ sandboxpolicy.ExecFence = (*ExecFenceManager)(nil)
var _ igbackend.NativeChangeGuard = (*ExecFenceManager)(nil)
var _ igbackend.NativeBindingRetainer = (*ExecFenceManager)(nil)
var _ igbackend.NativeClassChangeGuard = (*ExecFenceManager)(nil)

type FenceGenerationAttester interface {
	AttestFenceGeneration(context.Context, sandboxpolicy.Binding, string) (uint64, error)
}
type execFenceKernel interface {
	PublishCensus(*os.File, uint64, uint64, rf.Mode, []rf.PodMember) (rf.PodRef, error)
	ReadPod(uint64) (rf.PodState, bool, error)
	RefenceChild(rf.PodRef, rf.ChildRef) (rf.PodRef, error)
	MoveChild(rf.PodRef, rf.ChildRef, uint64) (rf.PodRef, error)
	CommitPolicyWithdrawal(rf.PodRef, rf.ChildRef) (rf.PodRef, error)
	DeactivateExecScope(rf.PodRef) (rf.PodRef, error)
	Arm() error
	Snapshot() (rf.Snapshot, error)
	Close() error
}

// classWeakener is the restartfence operation of a live Strict to Audit
// switch (IG kubescape/inspektor-gadget#75, DESIGN 4.3): set a Strict child
// Audit and bind it to (this incarnation, generation) in one row update,
// after its product route committed and attested Audit at generation. The
// manager finds it on its kernel by type assertion (classWeaker): a test
// kernel without it never admits a switch.
type classWeakener interface {
	CommitClassWeaken(rf.PodRef, rf.ChildRef, uint64) (rf.PodRef, error)
}

var _ classWeakener = (*rf.Fence)(nil)

// classStrengthener is the restartfence operation of a live Audit to Strict
// switch (DESIGN 4.3, 4.4 step 2): set an Audit child Strict in place,
// keeping its handover, so the container sees no EPERM window while its
// route switches. Found by type assertion like classWeakener.
type classStrengthener interface {
	StrengthenChild(rf.PodRef, rf.ChildRef) (rf.PodRef, error)
}

var _ classStrengthener = (*rf.Fence)(nil)

// CommittedAuditAttester is a FenceGenerationAttester that attests the
// binding's committed Audit route whatever its revision (FullBackend): the
// rollback of a refused Audit to Strict switch binds the child back to it.
type CommittedAuditAttester interface {
	AttestCommittedAuditGeneration(context.Context, sandboxpolicy.Binding) (uint64, error)
}

type execFenceStartup interface {
	execFenceKernel
	Register() (uint64, error)
}
type fenceBinding struct {
	pod      uint64
	child    rf.ChildRef
	revision string
	mode     rf.Mode
	desired  rf.Mode
	// switching: the census kept a live Strict child for an Audit plan
	// with the switch intent (Plan.ExecClassChange) over this agent's
	// Strict route, and the fence can weaken it: beforeReplace admits the
	// Audit publication, and VerifyAndMove weakens the child after it.
	switching bool
	// routeAudit: a Strict plan over a Strict child whose route committed
	// Audit (a switch whose weaken has not run or failed; custody class
	// Audit): IG froze the route Audit, so beforeReplace refuses the
	// publication (ExecKeepsAuditError) before any refence.
	routeAudit bool
	// adopted: the census kept a Strict child that a previous agent
	// incarnation left (ExecFenceManager.adopted) for an Audit plan:
	// beforeReplace admits the Audit publication over it (the child stays
	// Strict, fail-closed) and VerifyAndMove releases it once IG attests
	// the committed route Audit (releaseAdopted), never moves it.
	adopted bool
	// strengthen: the census kept a live Audit child (or a Strict child
	// left by a refused switch) of this agent's committed Audit route for a
	// Strict plan with the switch intent, bound to this incarnation:
	// BeforeNativeClassChange strengthens it in place (StrengthenChild,
	// handover kept) before the class-change publication, VerifyAndMove
	// moves it to the committed Strict generation, and a refused publication
	// is rolled back (RollbackClassStrengthen).
	strengthen bool
}

// Native custody outlives current-census publication authority. A zero pod
// means the exact current native route never needed a fence child at capture.
// class is the exec class of the route: set at capture (RetainNativeBinding:
// the first publication, where IG freezes the route's class), then at each
// committed publication (NativeCommitted, so a Strict to Audit switch makes
// it Audit at IG's commit, before any fence step can fail); 0 when not known
// (native-only custody of a held pod). A census does not change it. A
// Strict child under an Audit class is a switch whose weaken is still due.
type nativeFenceReceipt struct {
	pod   uint64
	child rf.ChildRef
	class rf.Mode
	// maybeAudit: an Audit-only publication's outcome is unknown, so the
	// route may run Audit whatever class says, until a commit is known.
	maybeAudit bool
	// strengthened: this agent strengthened the child for an Audit to
	// Strict switch (strengthenChild) and neither the move nor a rollback
	// followed yet. Only then is there something to roll back.
	strengthened bool
}

// ExecFenceManager serializes census, native seals, and exact-generation handoff.
// A refusal is sticky for this process. Close never removes pins or lifts marks.
type ExecFenceManager struct {
	mu        sync.Mutex
	kernel    execFenceKernel
	refusal   error
	attester  FenceGenerationAttester
	validator igbackend.Validator
	open      func(sandboxpolicy.Binding) (*FenceCgroups, error)
	pods      map[uint64]rf.PodRef
	bindings  map[uint64]fenceBinding
	scope     map[uint64]bool
	unmarked  map[uint64]string
	// heldNative: bindings of a pod whose census is held, with the exact
	// exec plan revision whose product route may still be published (see
	// RetainNativeBinding). Never a fence classification.
	heldNative map[uint64]string
	native     map[uint64]*nativeFenceReceipt
	// strengthenedGone: bindings (container incarnations, fenceBindingID)
	// whose native custody ended (the route is gone: IG withdrew it) while
	// their child was still strengthened for an Audit to Strict switch:
	// ReleaseStrictChild may still release that child. Pruned at each
	// Prepare to its candidates.
	strengthenedGone map[uint64]bool
	// censused: bindings a committed census of this process classified;
	// adopted: those whose child, at their first such census, was Strict
	// and not bound to this incarnation, with no native custody of a child
	// or strengthen record of this agent (left by a previous incarnation),
	// kept while the child stays so. Both pruned at each Prepare to its
	// candidates.
	censused map[uint64]bool
	adopted  map[uint64]bool
	// Native mutation guards advance even if a child is already fenced
	// and the pinned row revision does not change.
	nativeEpoch uint64
	exitProbe   func() (fenceExitProbe, error)
	gcError     error
	gcCursor    uint64
	// retired is sticky: set under mu after an owner retirement read back
	// retired, or when any successful fence read shows the graph retired;
	// never cleared in this process (after a restart, Register's ErrRetired
	// refusal carries it).
	retired bool

	// fallback classifies a refusal from startup (fixed for the process):
	// whether the product engine runs without the fence, and why.
	fallback      execFenceFallback
	fallbackCause string
	// provisionNote summarizes this start's node-local provisioning run
	// ("" without one), capped; statuses append it after the operator
	// guidance.
	provisionNote string
	// objectMismatch is the ExecFenceObjectMismatch message ("" none),
	// fixed at startup (execFenceObjectCheck). Reporting only.
	objectMismatch string
	// dormant: the runtime gate is off (dormantExecFence). The refusal is
	// errExecFenceDormant and fallbackCause is the whole status message.
	dormant bool
}

func NewExecFenceManager(root, procRoot, cgroupRoot string) *ExecFenceManager {
	return newExecFenceManager(context.Background(), root, procRoot, cgroupRoot, openExecFence)
}

// Adoption retry while another fence incarnation is live (an agent of an
// overlapping rollout that has not armed and exited yet): delays double from
// the first up to the cap, until their sum reaches the bound.
const (
	execFenceRetryFirst = time.Second
	execFenceRetryCap   = 8 * time.Second
	execFenceRetryBound = time.Minute
)

// execFenceProbes classify a refused adoption and pace the live-incarnation
// retry (replaced in tests).
type execFenceProbes struct {
	// graphAbsent: no fence graph and no fence-* sibling in the parent
	// directory of IG's enrolled root, seen on the host bpffs. When it cannot
	// be proven, why names the cause ("" when a fence-* entry exists).
	graphAbsent func() (absent bool, why string)
	// unsupported names why no fence can run on this node, or "". Consulted
	// only once absence is proven, so it only names the cause.
	unsupported func() string
	sleep       func(context.Context, time.Duration) error
	retryBound  time.Duration
	// provision is this start's node-local provisioning run (nil: not
	// run). It only adds its outcome to the cause, never the class.
	provision *execFenceProvision
}

// execFenceParent is the directory of IG's enrolled root, where every
// fence-* set (graph, pending _tmp set, other ABI) lives.
var execFenceParent = filepath.Dir(enrolledFenceRoot)

// nodeExecFenceProbes are the production probes; hostRoot is where the host's
// root (its securityfs, cgroup2 and bpffs mounts) is visible, and
// adoptParent is the fence parent the active fence's open uses (execFenceParent
// in the container's own /sys/fs/bpf). Absence must be proven in both views:
// the container's /sys/fs/bpf can be a private bpffs node-agent mounted
// itself (validator workaroundMounts) when the host had none there at
// container start, and its emptiness proves nothing about the host, while a
// fence-* entry in the view the open used is never ignored either. If either
// view cannot prove absence, why names that view's cause.
func nodeExecFenceProbes(hostRoot, adoptParent string) execFenceProbes {
	hostParent := filepath.Join(hostRoot, execFenceParent)
	return execFenceProbes{
		graphAbsent: func() (bool, string) {
			if absent, why := fenceSetsAbsent(hostParent, fenceFsType); !absent || hostParent == adoptParent {
				return absent, why
			}
			return fenceSetsAbsent(adoptParent, fenceFsType)
		},
		unsupported: func() string { return execFenceNodeUnsupported(hostRoot) },
		sleep:       sleepContext,
		retryBound:  execFenceRetryBound,
	}
}

// dormantFenceSetsAbsent is the dormant fence's read-only presence probe:
// nodeExecFenceProbes' graphAbsent (host view, then the container's view),
// except that a view statfs proves is not bpffs proves absence for that view
// (fenceSetsAbsentIn). A stat, statfs or read error stays unproven.
func dormantFenceSetsAbsent(hostRoot, adoptParent string) (bool, string) {
	hostParent := filepath.Join(hostRoot, execFenceParent)
	if absent, why := fenceSetsAbsentIn(hostParent, fenceFsType, true); !absent || hostParent == adoptParent {
		return absent, why
	}
	return fenceSetsAbsentIn(adoptParent, fenceFsType, true)
}

// fenceFsType is the production filesystem type probe (replaced in tests that
// use a temporary fence parent).
var fenceFsType = bpffsStatfsType

// fenceStatDev is the production st_dev probe (replaced in tests).
var fenceStatDev = func(path string) (uint64, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return 0, err
	}
	return uint64(st.Dev), nil
}

// fenceStatID is a directory's identity (device, inode), from stat, which
// follows no final symlink trap here: both callers pass fixed parents
// (replaced in tests).
var fenceStatID = func(path string) ([2]uint64, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return [2]uint64{}, err
	}
	return [2]uint64{uint64(st.Dev), st.Ino}, nil
}

// execFenceHostView checks that viewRoot, the bpffs the active fence
// provisions and opens the fence in (the container's own /sys/fs/bpf; the
// provisioner child inherits the agent's mount namespace), is the host bpffs
// at hostRoot/sys/fs/bpf: that is bpffs, and both are the same filesystem
// (each bpffs mount is its own instance with its own st_dev). The validator
// (workaroundMounts) mounts a private bpffs over the container's /sys/fs/bpf
// when the host had none there at container start: a graph created or found
// there dies with the container's mount namespace and protects nothing
// across a restart, so it must never be provisioned, adopted or reported as
// restart protection.
//
// runView, the container's /run, must likewise be the host /run at
// hostRoot/run: IG keeps the per-boot record (and the retired-reclaim
// marker) under /run/kubescape/fence-enrollment-v1/ in the child's view, and
// a /run private to the container loses them at every restart, so each
// restart would find an unrecorded graph and end orphaned. /run is a tmpfs,
// which has no type to check, so the test is the same directory (device and
// inode): a /run bound from a subdirectory of the host /run, or from any
// directory on that tmpfs, has the same device but is not the host /run
// (FU-S6-2, as agentLockHostRun). With hostRoot "/" the paths are the same.
func execFenceHostView(hostRoot, viewRoot, runView string) error {
	if err := execFenceHostBPF(hostRoot, viewRoot); err != nil {
		return err
	}
	hostRun := filepath.Join(hostRoot, "run")
	hostID, err := fenceStatID(hostRun)
	if err != nil {
		return fmt.Errorf("cannot verify the host /run at %s: %w", hostRun, err)
	}
	viewID, err := fenceStatID(runView)
	if err != nil {
		return fmt.Errorf("cannot verify the container /run at %s: %w", runView, err)
	}
	if hostID != viewID {
		return fmt.Errorf("container %s is not the host /run (%s): the per-boot fence record would be lost at every restart", runView, hostRun)
	}
	return nil
}

// execFenceHostBPF is execFenceHostView's bpffs half: viewRoot is the host
// bpffs at hostRoot/sys/fs/bpf (bpffs, and the same filesystem). It only
// stats and statfs's.
func execFenceHostBPF(hostRoot, viewRoot string) error {
	hostBPF := filepath.Join(hostRoot, "sys/fs/bpf")
	typ, err := fenceFsType(hostBPF)
	if err != nil {
		return fmt.Errorf("cannot verify the host bpffs at %s: %w", hostBPF, err)
	}
	if typ != unix.BPF_FS_MAGIC {
		return fmt.Errorf("host bpffs not mounted: %s is not bpffs", hostBPF)
	}
	hostDev, err := fenceStatDev(hostBPF)
	if err != nil {
		return fmt.Errorf("cannot verify the host bpffs at %s: %w", hostBPF, err)
	}
	viewDev, err := fenceStatDev(viewRoot)
	if err != nil {
		return fmt.Errorf("cannot verify the container bpffs at %s: %w", viewRoot, err)
	}
	if hostDev != viewDev {
		return fmt.Errorf("container %s is not the host bpffs (%s): a private bpffs dies with the container", viewRoot, hostBPF)
	}
	return nil
}

// bpffsStatfsType is the statfs filesystem type of path.
func bpffsStatfsType(path string) (int64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, err
	}
	return int64(st.Type), nil
}

// fenceSetsAbsent: parent holds no fence-* entry (graph, pending _tmp set or
// another ABI), or does not exist, and the deepest existing ancestor of parent
// is bpffs. Without that, a missing entry proves nothing about the host: the
// agent may not see the host bpffs while an armed fence holds Strict pods. A
// read or statfs error proves nothing either; why then names the cause.
func fenceSetsAbsent(parent string, fsType func(string) (int64, error)) (bool, string) {
	return fenceSetsAbsentIn(parent, fsType, false)
}

// fenceSetsAbsentIn is fenceSetsAbsent; with noBPFFSAbsent, an ancestor that
// statfs proves is not bpffs proves absence too (no pin can live where no
// bpffs is mounted), unless parent itself exists and holds a fence-* entry.
// Only the dormant fence's read-only probe uses it: the active fence must
// see the host bpffs to create or adopt anything.
func fenceSetsAbsentIn(parent string, fsType func(string) (int64, error), noBPFFSAbsent bool) (bool, string) {
	anchor := parent
	for {
		if _, err := os.Stat(anchor); err == nil {
			break
		} else if !errors.Is(err, fs.ErrNotExist) {
			return false, fmt.Sprintf("cannot verify the host bpffs at %s: %v", anchor, err)
		}
		next := filepath.Dir(anchor)
		if next == anchor {
			return false, "cannot verify the host bpffs: no existing ancestor of " + parent
		}
		anchor = next
	}
	typ, err := fsType(anchor)
	if err != nil {
		return false, fmt.Sprintf("cannot verify the host bpffs at %s: %v", anchor, err)
	}
	if typ != unix.BPF_FS_MAGIC && !noBPFFSAbsent {
		return false, fmt.Sprintf("cannot verify the host bpffs: %s is not bpffs", anchor)
	}
	entries, err := os.ReadDir(parent)
	if errors.Is(err, fs.ErrNotExist) {
		return true, ""
	}
	if err != nil {
		return false, fmt.Sprintf("cannot read %s: %v", parent, err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "fence-") {
			return false, ""
		}
	}
	return true, ""
}

// execFenceNodeUnsupported names why no exec restart fence can run on this
// node: IG has no fence object for this architecture, the kernel is below
// IG's release floor for it (execFenceReleaseUnsupported), BPF LSM is not
// active (igbackend.CheckNodeBPFLSM), or the host is not on cgroup v2 (IG
// creates no fence there). "" otherwise.
func execFenceNodeUnsupported(hostRoot string) string {
	if _, err := rf.Object(); err != nil {
		return err.Error()
	}
	if reason := execFenceReleaseUnsupported(); reason != "" {
		return reason
	}
	if err := igbackend.CheckNodeBPFLSM(hostRoot); err != nil {
		return err.Error()
	}
	var st unix.Statfs_t
	if unix.Statfs(filepath.Join(hostRoot, "sys/fs/cgroup"), &st) == nil && st.Type != unix.CGROUP2_SUPER_MAGIC {
		return "the host is not on unified cgroup v2"
	}
	return ""
}

// execFenceKernelAdmit is IG's kernel admission (replaced in tests).
var execFenceKernelAdmit = fullruntime.AdmitKernel

// execFenceReleaseUnsupported is IG's min-release refusal, if any: on arm64
// a release older than 6.0, or one without a readable major.minor (no BPF
// trampolines, so the fence object cannot load). It reuses IG's admission so
// the parsing and the floor are IG's; any other admission failure is left to
// the other checks and to the load itself.
func execFenceReleaseUnsupported() string {
	_, err := execFenceKernelAdmit()
	var check *fullruntime.KernelCheckError
	if errors.As(err, &check) && check.Check == fullruntime.KernelCheckMinRelease {
		return err.Error()
	}
	return ""
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func newExecFenceManager(ctx context.Context, root, procRoot, cgroupRoot string, open func(context.Context, string) (execFenceStartup, error)) *ExecFenceManager {
	return newExecFenceManagerProbed(ctx, root, procRoot, cgroupRoot, open, nodeExecFenceProbes("/", execFenceParent))
}

// newExecFenceManagerProbed opens and registers the fence. A refusal is
// classified once (execFenceFallback) and the opened handle, if any, is
// closed without Arm: an unadopted fence is never armed, registered over or
// changed by this process. Only a live other incarnation is retried, with a
// bounded backoff; if ctx ends meanwhile (during a wait, or seen after any
// wait, as an open canceled by ctx may refuse for that reason only) the
// refusal is ctx's error, without a fallback class (wireExecFence returns
// it).
func newExecFenceManagerProbed(ctx context.Context, root, procRoot, cgroupRoot string, open func(context.Context, string) (execFenceStartup, error), probes execFenceProbes) *ExecFenceManager {
	m := &ExecFenceManager{validator: igbackend.LinuxValidator{ProcRoot: procRoot, CgroupRoot: cgroupRoot}, pods: map[uint64]rf.PodRef{}, bindings: map[uint64]fenceBinding{}, scope: map[uint64]bool{}, provisionNote: probes.provision.note()}
	m.exitProbe = func() (fenceExitProbe, error) { return openFenceExitProbe(cgroupRoot) }
	m.open = func(b sandboxpolicy.Binding) (*FenceCgroups, error) { return OpenFenceCgroups(cgroupRoot, b) }
	var waited time.Duration
	for delay := execFenceRetryFirst; ; delay = min(2*delay, execFenceRetryCap) {
		f, err := open(ctx, root)
		live := false
		if err == nil {
			if _, err = f.Register(); err == nil {
				m.kernel = f
				return m
			}
			live = !errors.Is(err, rf.ErrRetired) && liveOtherIncarnation(f)
			// Never armed: the graph keeps exactly what it holds.
			if closeErr := f.Close(); closeErr != nil {
				err = errors.Join(err, closeErr)
			}
		}
		if live && waited < probes.retryBound {
			if sleepErr := probes.sleep(ctx, delay); sleepErr != nil {
				m.refusal = sleepErr
				return m
			}
			waited += delay
			continue
		}
		if ctxErr := ctx.Err(); waited > 0 && ctxErr != nil {
			m.refusal = ctxErr
			return m
		}
		m.refusal = err
		if live {
			m.fallback, m.fallbackCause = execFenceLiveIncarnation, fmt.Sprintf("another exec fence incarnation stayed live for %s", waited)
		} else {
			m.fallback, m.fallbackCause = classifyExecFenceRefusal(err, probes)
		}
		return m
	}
}

// liveOtherIncarnation: the opened (unregistered) graph reads back a live
// owner that is not retired. Register then refused because another agent
// process still owns the fence; that owner arms it when it stops.
func liveOtherIncarnation(f execFenceStartup) bool {
	s, err := f.Snapshot()
	return err == nil && !s.Retired && s.LiveIncarnation != 0
}

// classifyExecFenceRefusal decides the narrow fallback. The engine runs
// with Ready from it only when nothing can hold exec: a retired graph, or no
// fence graph and no fence-* sibling at all (the cause then names an
// unsupported node when there is one). Any present fence-* entry
// (enrollment mismatch, another boot, object skew, a leftover or pending
// set), also on a node that probes unsupported (a contradiction), or an
// absence that cannot be proven (the host bpffs is not verified), leaves an orphaned graph that may keep
// Strict pods denied: the engine runs, but exec policies stay NotReady.
//
// The provisioning outcome (probes.provision) never changes the class: its
// unsupported-node evidence counts only once absence is proven (a fence-*
// entry left on such a node stays orphaned). Its summary is not part of the
// cause either: statuses append it last (ProvisionNote).
func classifyExecFenceRefusal(err error, probes execFenceProbes) (execFenceFallback, string) {
	if errors.Is(err, rf.ErrRetired) {
		return execFenceRetiredFallback, "retired by a previous uninstall"
	}
	if absent, why := probes.graphAbsent(); !absent {
		return execFenceOrphaned, why
	}
	if why := probes.unsupported(); why != "" {
		return execFenceUnavailable, execFenceUnsupportedCause + why
	}
	if why := probes.provision.unsupported(); why != "" {
		return execFenceUnavailable, execFenceUnsupportedCause + why
	}
	return execFenceUnavailable, "not provisioned"
}

// Fallback reports the startup classification of a refusal and its cause.
func (m *ExecFenceManager) Fallback() (execFenceFallback, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.fallback, m.fallbackCause
}

// ObjectMismatch is the start-time fence object digest check's message (""
// when the chart declared none, or it matches).
func (m *ExecFenceManager) ObjectMismatch() string { return m.objectMismatch }

// Dormant reports a manager of a dormant fence (the runtime gate off): it
// never opened anything and only reports a leftover graph or a gate problem.
func (m *ExecFenceManager) Dormant() bool { return m.dormant }

// ProvisionNote is this start's capped provisioning summary ("" without a
// run). It is fixed at startup.
func (m *ExecFenceManager) ProvisionNote() string { return m.provisionNote }
func (m *ExecFenceManager) SetAttester(a FenceGenerationAttester) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.attester = a
}
func (m *ExecFenceManager) Refusal() error { m.mu.Lock(); defer m.mu.Unlock(); return m.refusal }

// Retired is the sticky retirement flag: lifted by this process, or
// adoption was refused because the graph is retired.
func (m *ExecFenceManager) Retired() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.retiredLocked()
}

func (m *ExecFenceManager) retiredLocked() bool {
	return m.retired || errors.Is(m.refusal, rf.ErrRetired)
}

// Adopted reports whether this process registered as the fence owner.
func (m *ExecFenceManager) Adopted() bool { m.mu.Lock(); defer m.mu.Unlock(); return m.refusal == nil }

// errOwnerRetireNotBuilt: only a binary with fence support has the IG
// owner-retire entry.
var errOwnerRetireNotBuilt = errors.New("exec fence owner retirement refused: this node-agent binary has no exec restart fence support (built without fence_retirement_helper)")

// RetireByOwner calls retire (the IG owner-retire entry) once while holding
// mu, so the agent's own fence operations are serialized with it; IG runs
// recheck under the graph lock. Only a nil error from retire (IG read back
// retired) sets the sticky flag. No status is written here.
func (m *ExecFenceManager) RetireByOwner(ctx context.Context, retire func(context.Context, func(context.Context) error) (retirement.Receipt, error), recheck func(context.Context) error) (retirement.Receipt, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if retire == nil {
		return retirement.Receipt{}, errOwnerRetireNotBuilt
	}
	receipt, err := retire(ctx, recheck)
	if err != nil {
		return retirement.Receipt{}, err
	}
	m.retired = true
	return receipt, nil
}

// Snapshot reads the fence. A successful read that shows the graph retired
// latches the sticky retirement flag (an owner retirement whose readback or
// cleanup failed after IG wrote it is still a retirement): later failed
// reads never clear it.
func (m *ExecFenceManager) Snapshot() (rf.Snapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.refusal != nil {
		return rf.Snapshot{}, m.refusal
	}
	s, err := m.kernel.Snapshot()
	if err == nil && s.Retired {
		m.retired = true
	}
	return s, err
}
func (m *ExecFenceManager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.kernel == nil {
		return nil
	}
	err := m.kernel.Close()
	m.refusal = errors.New("exec fence manager closed")
	return err
}
func (m *ExecFenceManager) ArmAndVerify() (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.refusal != nil {
		return false, m.refusal
	}
	before, err := m.kernel.Snapshot()
	if err != nil {
		return false, err
	}
	if before.Retired {
		m.retired = true // latched, as in Snapshot
		return false, nil
	}
	if err = m.kernel.Arm(); err != nil {
		return false, err
	}
	after, err := m.kernel.Snapshot()
	if err != nil {
		return false, err
	}
	if after.Retired {
		m.retired = true // latched, as in Snapshot
		return false, nil
	}
	if after.LiveIncarnation != 0 {
		return false, errors.New("global fence arm not attested")
	}
	return true, nil
}

func fenceHash(v string) uint64 {
	s := sha256.Sum256([]byte(v))
	n := binary.LittleEndian.Uint64(s[:8])
	if n == 0 {
		return 1
	}
	return n
}

// fenceBindingID keys a child on the pod UID its cgroup is named after (the
// kubelet's for a mirror pod), so re-creating a mirror object for the same
// running static pod keeps the identity.
func fenceBindingID(b sandboxpolicy.Binding) uint64 {
	return fenceHash(fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%d\x00%d\x00%d", b.RuntimePodUID(), b.Runtime, b.ContainerID, b.CgroupPath, b.CgroupID, b.PID, b.MountNamespace))
}

type preparedFenceChild struct {
	candidate sandboxpolicy.ExecFenceCandidate
	cgroups   *FenceCgroups
	lease     igbackend.Lease
	mode      rf.Mode
	identity  uint64
}

// Prepare commits the census pod by pod. A pod whose containers cannot all be
// acquired, opened or classified (a static/mirror pod whose kubelet UID
// fails the cgroup proof, a container that exited since the snapshot), or
// whose row cannot be published, is held on its own: its rows and native receipts stay as they are, none of its containers
// gets a prepared classification (so none publishes, hands over or goes Off),
// and the returned map says why. Every other pod commits. An error refuses
// the whole census.
func (m *ExecFenceManager) Prepare(ctx context.Context, candidates []sandboxpolicy.ExecFenceCandidate) (map[types.UID]error, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.refusal != nil {
		return nil, m.refusal
	}
	m.unmarked = map[uint64]string{}
	m.heldNative = map[uint64]string{}
	// Current authority never flows from a prior census. Only backend-owned
	// native lifetimes retain exact teardown receipts across discovery loss.
	m.bindings = map[uint64]fenceBinding{}
	m.scope = map[uint64]bool{}
	live := map[uint64]bool{}
	for _, c := range candidates {
		live[fenceBindingID(c.Binding)] = true
	}
	for key := range m.strengthenedGone {
		if !live[key] {
			delete(m.strengthenedGone, key)
		}
	}
	for key := range m.censused {
		if !live[key] {
			delete(m.censused, key)
			delete(m.adopted, key)
		}
	}
	held := map[types.UID]error{}
	groups := map[uint64][]preparedFenceChild{}
	for _, c := range candidates {
		uid := c.Binding.PodUID
		if held[uid] != nil {
			continue
		}
		lease, err := m.validator.Acquire(ctx, c.Binding)
		if err != nil {
			held[uid] = err
			continue
		}
		cg, err := m.open(c.Binding)
		if err != nil {
			held[uid] = errors.Join(err, lease.Close())
			continue
		}
		mode := rf.Mode(0)
		if c.Known {
			if c.NoExec {
				mode = rf.Off
			} else {
				mode, err = igbackend.ExecFenceMode(c.Binding, c.Plan)
			}
		}
		if err != nil {
			held[uid] = errors.Join(err, lease.Close(), cg.Close())
			continue
		}
		groups[cg.PodID] = append(groups[cg.PodID], preparedFenceChild{c, cg, lease, mode, fenceBindingID(c.Binding)})
	}
	release := func(children []preparedFenceChild) {
		for _, c := range children {
			_ = c.lease.Close()
			_ = c.cgroups.Close()
		}
	}
	holdGroup := func(children []preparedFenceChild, err error) {
		for _, c := range children {
			uid := c.candidate.Binding.PodUID
			held[uid] = errors.Join(held[uid], err)
		}
	}
	// A pod with one held container is held as a whole.
	for id, children := range groups {
		for _, c := range children {
			if held[c.candidate.Binding.PodUID] != nil {
				holdGroup(children, errors.New("a container of the pod is held"))
				release(children)
				delete(groups, id)
				break
			}
		}
	}
	m.reclaimExited(groups)
	for id, children := range groups {
		if err := m.preparePod(id, children); err != nil {
			holdGroup(children, err)
		}
		// The descriptors stay open only through this pod's publication.
		release(children)
	}
	for _, c := range candidates {
		if held[c.Binding.PodUID] != nil && c.Known && !c.NoExec && c.Plan.Revision != "" {
			m.heldNative[fenceBindingID(c.Binding)] = c.Plan.Revision
		}
	}
	return held, nil
}

// PreparePod is sandboxpolicy.ExecFence.PreparePod: Prepare's per-pod step
// for one candidate, without resetting the census of the other pods (or of
// this pod's other children: PublishCensus retains omitted rows). The
// candidate's own earlier classification, unmarked note and held-native
// revision are dropped first, so a failure leaves it unclassified (its
// publication is then refused). The pod's fallback is the pod-level one: the
// candidate's MayStrict covers every exec policy that selects the pod
// (fenceCandidate), so an Audit child of a pod with a Strict-selected
// sibling still publishes the Strict fallback; a Strict pinned row never
// weakens. The next full Prepare classifies it again
// from the controller's bindings, which include it (the prestart registry
// feeds the snapshot).
func (m *ExecFenceManager) PreparePod(ctx context.Context, c sandboxpolicy.ExecFenceCandidate) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.refusal != nil {
		return m.refusal
	}
	key := fenceBindingID(c.Binding)
	delete(m.bindings, key)
	delete(m.unmarked, key)
	delete(m.heldNative, key)
	if !c.Known {
		return errors.New("an unknown exec classification is never prepared before start")
	}
	lease, err := m.validator.Acquire(ctx, c.Binding)
	if err != nil {
		return err
	}
	cg, err := m.open(c.Binding)
	if err != nil {
		return errors.Join(err, lease.Close())
	}
	mode := rf.Off
	if !c.NoExec {
		mode, err = igbackend.ExecFenceMode(c.Binding, c.Plan)
	}
	prepared := false
	if err == nil {
		err = m.preparePod(cg.PodID, []preparedFenceChild{{c, cg, lease, mode, key}})
		prepared = err == nil
	}
	closeErr := errors.Join(lease.Close(), cg.Close())
	if prepared && closeErr != nil {
		// An error must not leave publication authority behind (CodeRabbit
		// #1237 4818455216): the candidate's classification and unmarked
		// note go, so BeforeReplace refuses it, as after any failed
		// PreparePod. The committed census row stays: it lists the child as
		// itself, and removing it would put the child under the pod's
		// fallback instead; the next full Prepare classifies it again.
		delete(m.bindings, key)
		delete(m.unmarked, key)
	}
	return errors.Join(err, closeErr)
}

// preparePod publishes one pod's census under m.mu. On error nothing of the
// pod is prepared: no classification, no unmarked container, no receipt.
func (m *ExecFenceManager) preparePod(id uint64, children []preparedFenceChild) error {
	state, found, err := m.kernel.ReadPod(id)
	if err != nil {
		return err
	}
	// The row is keyed on the UID the pod cgroup is named after (the kubelet's
	// for a mirror pod), which the cgroup proof attested.
	uid := fenceHash(string(children[0].candidate.Binding.RuntimePodUID()))
	if found && state.UIDHash != uid {
		return rf.ErrStalePod
	}
	scope := false
	fallback := rf.Audit
	for _, c := range children {
		if fenceHash(string(c.candidate.Binding.RuntimePodUID())) != uid {
			return rf.ErrStalePod
		}
		scope = scope || c.candidate.Scope
		if c.candidate.MayStrict || c.mode == rf.Strict {
			fallback = rf.Strict
		}
	}
	// Historical Strict/unknown classifications cannot be silently weakened.
	if found && state.Fallback == rf.Strict {
		fallback = rf.Strict
	}
	if !scope && (!found || state.Inactive) {
		for _, c := range children {
			if !c.candidate.Known || c.mode != rf.Off {
				return errors.New("unscoped pod lacks authoritative Off census")
			}
		}
		for _, c := range children {
			m.unmarked[c.identity] = c.candidate.Plan.Revision
			if native := m.native[c.identity]; native != nil {
				native.pod, native.child = 0, rf.ChildRef{}
			}
		}
		return nil
	}
	members := []rf.PodMember{}
	prepared := map[uint64]fenceBinding{}
	adopted := map[uint64]bool{}
	var refence []rf.ChildRef
	for _, c := range children {
		if err := c.lease.Check(); err != nil {
			return err
		}
		mode := c.mode
		switching, routeAudit, strengthen, adopt := false, false, false, false
		for _, old := range state.Children {
			if old.ID != c.cgroups.ContainerID {
				continue
			}
			if old.Identity != c.identity {
				return rf.ErrStalePod
			}
			if left, err := m.leftByPrevious(c.identity, old); err != nil {
				return err
			} else if left {
				adopted[c.identity] = true
			}
			switch {
			case old.Mode == rf.Off:
			case mode == 0:
				// An unknown classification keeps the last-good one.
				mode = old.Mode
			case mode == rf.Strict && (old.Mode == rf.Audit || old.Mode == rf.Strict) && c.candidate.Plan.ExecClassChange && m.classStrengthenable(c.identity):
				// Audit to Strict switch of this agent's committed Audit
				// route (the controller read IG's census as eligible): the
				// census keeps the child's class (Audit, or Strict after a
				// refused switch whose rollback is pending) and its
				// handover; BeforeNativeClassChange strengthens it in place
				// right before the publication. Only a child bound to this
				// incarnation: an unbound one has no handover to keep, so
				// the publication is refused (keeps-Audit) and nothing is
				// refenced. An unreadable incarnation holds the census.
				bound, err := m.childBound(old)
				if err != nil {
					return err
				}
				mode, strengthen = old.Mode, bound
				routeAudit = !bound && old.Mode == rf.Strict
			case old.Mode == rf.Strict && mode == rf.Strict && m.routeAudit(c.identity):
				// A Strict plan while a committed switch waits for its
				// weaken (whatever stopped it: a failed weaken, a fence
				// that changed during attestation, a refusal): IG froze
				// the route Audit and refuses Strict on it. Keep the child Strict and bound (no refence), and
				// refuse the publication like keepsAudit does; a
				// refenced child next to the Audit route would deny every
				// exec in the container until it restarts.
				routeAudit = true
			case old.Mode == rf.Audit && mode == rf.Strict && m.keepsAudit(c.identity):
				// IG refuses the Strict revision of this agent's live Audit
				// route: keep the last-good Audit class, neither refenced
				// nor strengthened. desired stays Strict, so beforeReplace
				// refuses the native publication before any command runs
				// (ExecKeepsAuditError) and the route stays Audit.
				// Strengthening here would leave a refenced Strict child
				// that denies every exec in the container until it restarts.
				mode = old.Mode
			case old.Mode == rf.Audit && mode == rf.Strict:
				// Strengthening applies to the live child. IG requires a
				// Strict fallback (set above, the child is Strict) and an
				// unbound child; the native Strict route then hands it over.
				if old.Owner != 0 {
					refence = append(refence, old.ChildRef)
				}
			case old.Mode == rf.Strict && mode == rf.Audit && c.candidate.Plan.ExecClassChange && m.classSwitchable(c.identity):
				// Strict to Audit switch of this agent's live Strict
				// route: the child keeps its last-good Strict class (and
				// its handover) until the route commits Audit and
				// CommitClassWeaken weakens it (VerifyAndMove). Only a
				// child still bound to this incarnation (R2): a refenced
				// one has no handover, so the publication is refused as
				// keeps-Strict with Bound false (the deny-all refusal).
				// An unreadable incarnation holds the census: "not bound"
				// would drop a pending weaken's switch (R4).
				bound, err := m.childBound(old)
				if err != nil {
					return err
				}
				mode, switching = old.Mode, bound
			case old.Mode == rf.Strict && mode == rf.Audit && adopted[c.identity]:
				// A previous agent's Strict child under an Audit plan:
				// kept Strict while this agent publishes the Audit route;
				// VerifyAndMove releases it after IG attests the commit.
				mode, adopt = old.Mode, true
			case mode != old.Mode:
				// Weakening (Strict to Audit) or Off keeps the last-good
				// class until the container restarts or an explicit
				// committed withdrawal.
				mode = old.Mode
			}
		}
		if mode == rf.Strict && !slices.ContainsFunc(state.Children, func(old rf.ChildState) bool { return old.ID == c.cgroups.ContainerID && old.Mode != rf.Off }) {
			// The first fence child of a route published while the pod's
			// censuses were held, or one released (Off). Over a committed
			// Audit route it is Audit, as a live child that keepsAudit
			// keeps: a Strict one would be bound to no route and deny every
			// exec. Over an outcome not known it is Strict (R1: the route is
			// not proven Audit) and the publication refused, which says that
			// every exec is denied; the same over a route known withdrawn.
			if m.committedAudit(c.identity) && !c.candidate.ExecWithdrawn {
				mode = rf.Audit
			} else {
				routeAudit = m.routeAudit(c.identity)
			}
		}
		// Unknown new children remain under the pod fallback, not invented Off.
		if mode == 0 {
			continue
		}
		members = append(members, rf.PodMember{Cgroup: c.cgroups.Container, Identity: c.identity, Mode: mode})
		prepared[c.identity] = fenceBinding{
			pod: id, child: rf.ChildRef{ID: c.cgroups.ContainerID, Identity: c.identity},
			revision: c.candidate.Plan.Revision, mode: mode, desired: c.mode, switching: switching, routeAudit: routeAudit, strengthen: strengthen, adopted: adopt,
		}
	}
	ref := state.PodRef
	for _, child := range refence {
		if ref, err = m.kernel.RefenceChild(ref, child); err != nil {
			return err
		}
		m.pods[id] = ref
	}
	ref, err = m.kernel.PublishCensus(children[0].cgroups.Pod, uid, ref.Revision, fallback, members)
	if err != nil {
		return err
	}
	m.pods[id] = ref
	m.scope[id] = scope
	if m.censused == nil {
		m.censused, m.adopted = map[uint64]bool{}, map[uint64]bool{}
	}
	for _, c := range children {
		m.censused[c.identity] = true
		if adopted[c.identity] {
			m.adopted[c.identity] = true
		} else {
			delete(m.adopted, c.identity)
		}
	}
	for k, v := range prepared {
		m.bindings[k] = v
		if native := m.native[k]; native != nil {
			native.pod, native.child = v.pod, v.child
		}
	}
	return nil
}

// leftByPrevious reports whether old, the binding's Strict child, was left
// by a previous agent incarnation: marked at this process's first census
// of the binding (or kept from it), not bound to this incarnation, and with
// no strengthen record of this agent (its own release path covers those).
// Callers hold m.mu.
func (m *ExecFenceManager) leftByPrevious(key uint64, old rf.ChildState) (bool, error) {
	if old.Mode != rf.Strict || m.strengthenedGone[key] {
		return false, nil
	}
	native := m.native[key]
	if native != nil && (native.strengthened || native.class == rf.Strict) {
		// Over this agent's Strict route no Audit commit would release it.
		return false, nil
	}
	// Native-only custody (pod 0) is of a route published while the pod's
	// census was held: it names no child, so it does not make the row's
	// Strict child this agent's (a strengthen needs a pod's custody).
	if !m.adopted[key] && (m.censused[key] || native != nil && native.pod != 0) {
		return false, nil
	}
	// Not bound to this incarnation, under an armed fence (a disarmed one
	// releases nothing).
	s, err := m.kernel.Snapshot()
	if err != nil {
		return false, err
	}
	return s.LiveIncarnation != 0 && (old.Owner != s.LiveIncarnation || old.Generation == 0), nil
}

// keepsAudit reports whether a live Audit child of the binding must keep its
// class for a Strict plan: this agent's native engine holds the binding's
// route, captured Audit (IG froze its class at the first publication), and
// IG cannot switch that live route to Strict (liveClassSwitchEligible). Off
// or unknown custody, and no custody (no route of this agent yet: a
// container the start gate prepares, a first publication that failed, a
// child bound to a previous agent's route after a restart), strengthen as
// before: a first Strict publication is not a class change.
// routeAudit reports whether the binding's route (this agent's native
// custody) committed Audit, or may have (an Audit publication of unknown
// outcome).
func (m *ExecFenceManager) routeAudit(key uint64) bool {
	native := m.native[key]
	return native != nil && (native.class == rf.Audit || native.maybeAudit)
}

// NativeCommitted records the exec class of a committed publication on the
// binding's route (igbackend.NativeClassRecorder). Custody of unknown class
// (a held pod's native-only custody) stays unknown.
func (m *ExecFenceManager) NativeCommitted(b sandboxpolicy.Binding, audit bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	native := m.native[fenceBindingID(b)]
	if native == nil {
		return
	}
	// A custody first published while its pod's census was held has class
	// 0; the commit tells the route's class, so a later census child of it
	// can switch (classSwitchable).
	native.class, native.maybeAudit = rf.Strict, false
	if audit {
		native.class = rf.Audit
	}
}

// NativeOutcomeUnknown records that an Audit-only publication on the
// binding's route has an unknown outcome (igbackend.NativeClassRecorder):
// IG may run the route Audit, so a Strict plan is refused like over a
// committed Audit route (routeAudit) instead of refencing the child. A
// later known commit (NativeCommitted) clears it.
func (m *ExecFenceManager) NativeOutcomeUnknown(b sandboxpolicy.Binding) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if native := m.native[fenceBindingID(b)]; native != nil && native.class != 0 {
		native.maybeAudit = true
	}
}

// committedAudit reports whether this agent's route of the binding is known
// to run Audit: committed, with no Audit publication or switch to Strict of
// unknown outcome.
func (m *ExecFenceManager) committedAudit(key uint64) bool {
	native := m.native[key]
	return native != nil && native.class == rf.Audit && !native.maybeAudit && !native.strengthened
}

func (m *ExecFenceManager) keepsAudit(key uint64) bool {
	native := m.native[key]
	return native != nil && native.class == rf.Audit && !liveClassSwitchEligible(key)
}

// liveClassSwitchEligible: a Strict plan without the switch intent is never
// switched on a live Audit route. The intent (Plan.ExecClassChange) comes
// from the controller only after IG's census read eligible (SUB-10616), and
// preparePod handles it before keepsAudit (classStrengthenable).
func liveClassSwitchEligible(uint64) bool { return false }

// classStrengthenable reports whether the binding's live child can switch to
// Strict: this agent's native engine holds its route, committed Audit (not
// an Audit publication of unknown outcome), with a committed census child,
// and the fence can strengthen it and weaken it back.
func (m *ExecFenceManager) classStrengthenable(key uint64) bool {
	native := m.native[key]
	_, strengthener := m.kernel.(classStrengthener)
	return native != nil && native.pod != 0 && native.class == rf.Audit && !native.maybeAudit && strengthener && m.classWeaker() != nil
}

// ClassStrengthenSupported reports whether this fence can switch a live
// child from Audit to Strict and roll it back (the controller's capability
// check).
func (m *ExecFenceManager) ClassStrengthenSupported() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, strengthener := m.kernel.(classStrengthener)
	return m.refusal == nil && strengthener && m.classWeaker() != nil
}

// classWeaker returns the fence's CommitClassWeaken, or nil (a test kernel).
func (m *ExecFenceManager) classWeaker() classWeakener {
	w, _ := m.kernel.(classWeakener)
	return w
}

// childBound: the census row shows the child bound to a native route of
// the live incarnation (its handover kept). A read error is returned: the
// caller holds the census instead of guessing.
func (m *ExecFenceManager) childBound(c rf.ChildState) (bool, error) {
	s, err := m.kernel.Snapshot()
	if err != nil {
		return false, err
	}
	return s.LiveIncarnation != 0 && c.Owner == s.LiveIncarnation && c.Generation != 0, nil
}

// classSwitchable reports whether the binding's live Strict child can
// switch to Audit: this agent's native engine holds its route, of known
// class (Strict: the switch; Audit: a committed switch whose weaken is
// still due), with a committed census child, and the fence can weaken it.
func (m *ExecFenceManager) classSwitchable(key uint64) bool {
	native := m.native[key]
	return native != nil && native.pod != 0 && native.class != 0 && m.classWeaker() != nil
}

// ClassWeakenSupported reports whether this fence can weaken a live child
// after a Strict to Audit switch (the controller's capability check).
func (m *ExecFenceManager) ClassWeakenSupported() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.refusal == nil && m.classWeaker() != nil
}

func (m *ExecFenceManager) refence(b sandboxpolicy.Binding) error {
	if m.refusal != nil {
		return m.refusal
	}
	key := fenceBindingID(b)
	if _, unmarked := m.unmarked[key]; unmarked {
		return nil // authoritative current census proves no marked exec route
	}
	s, err := m.kernel.Snapshot()
	if err != nil {
		return err
	}
	// Only verified global arm or explicit retirement permits teardown without
	// a child mutation. Arbitrary errors never authorize native destruction.
	if s.LiveIncarnation == 0 {
		return nil
	}
	var receipt nativeFenceReceipt
	if v, ok := m.bindings[key]; ok {
		receipt = nativeFenceReceipt{pod: v.pod, child: v.child}
	} else if native := m.native[key]; native != nil {
		receipt = *native
		if receipt.pod == 0 {
			return nil // retained native-only binding never owned an exec child
		}
	} else {
		return errors.New("unclassified exec fence binding")
	}
	if gone, proofErr := m.bindingExited(receipt.child.ID); gone && proofErr == nil {
		return nil
	}
	ref, err := m.kernel.RefenceChild(m.pods[receipt.pod], receipt.child)
	if err == nil {
		m.pods[receipt.pod] = ref
	}
	return err
}

// Refence is the controller's explicit refence (an unconfirmed exec
// result, a failed attestation). While the route may be Audit over a Strict
// child (refusesRefence) it refuses with no refence (R1): the child keeps its
// Strict handover, and the caller reports the binding unconfirmed.
func (m *ExecFenceManager) Refence(_ context.Context, b sandboxpolicy.Binding) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.refusesRefence(fenceBindingID(b)) {
		return errRefenceOverAudit
	}
	return m.refence(b)
}

// refusesRefence: the route may be Audit (committed Audit, or an Audit
// publication of unknown outcome) and the census does not show the child
// weakened (Audit). Under m.mu.
func (m *ExecFenceManager) refusesRefence(key uint64) bool {
	if !m.routeAudit(key) {
		return false
	}
	if _, unmarked := m.unmarked[key]; unmarked {
		return false // no marked exec route: refence strips nothing
	}
	v, ok := m.bindings[key]
	if !ok {
		// Native-only custody (a held pod's census): no fence child of this
		// agent, so refence strips no handover (it returns nil).
		return m.native[key] == nil || m.native[key].pod != 0
	}
	return v.mode != rf.Audit
}
func (m *ExecFenceManager) BeforeNativeChange(_ context.Context, b sandboxpolicy.Binding) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.nativeEpoch == math.MaxUint64 {
		return fmt.Errorf("native fence mutation epoch exhausted")
	}
	if err := m.refence(b); err != nil {
		return err
	}
	m.nativeEpoch++
	return nil
}

// BeforeNativeUpdate is BeforeNativeChange before an update of the live
// route (igbackend.NativeUpdateGuard): while the route may already be Audit
// (committed Audit, or an Audit publication of unknown outcome) over a
// child the census did not show weakened, it refuses with no refence (R1,
// "Live switch invariants"): a Strict child bound to no route denies every
// exec under an Audit route. The update is not published.
func (m *ExecFenceManager) BeforeNativeUpdate(ctx context.Context, b sandboxpolicy.Binding) error {
	m.mu.Lock()
	refuse := m.refusesRefence(fenceBindingID(b))
	m.mu.Unlock()
	if refuse {
		return errRefenceOverAudit
	}
	return m.BeforeNativeChange(ctx, b)
}

var errRefenceOverAudit = errors.New("exec restart fence refuses the native update: the route may already run Audit over a Strict child, and a refence would deny every exec")

// BeforeNativeClassChange admits a Strict to Audit publication of revision
// without a refence when the census prepared the binding for the switch
// (switching): the child keeps its Strict handover, so while this agent
// lives its route decides, and after an outage the fence denies (Strict,
// not handed over to a live owner). A refence would only add a window in
// which the fence denies every exec of the container. Any other change
// refences as BeforeNativeChange (kept false: the publication must not
// carry the intent). A binding the census did not prepare for this
// revision (beforeReplace's refusal: no exact classification, a held or
// changed census, a kept Strict child) refuses the publication with that
// error and no refence: nothing is published, so the child keeps its
// handover.
func (m *ExecFenceManager) BeforeNativeClassChange(ctx context.Context, b sandboxpolicy.Binding, revision string) (bool, error) {
	m.mu.Lock()
	v, err := m.beforeReplace(fenceBindingID(b), revision)
	if err != nil {
		m.mu.Unlock()
		return false, err
	}
	if v.strengthen {
		defer m.mu.Unlock()
		if err := m.strengthenChild(fenceBindingID(b), v); err != nil {
			return false, err
		}
		return true, nil
	}
	if !v.switching {
		m.mu.Unlock()
		return false, m.BeforeNativeUpdate(ctx, b)
	}
	defer m.mu.Unlock()
	// R2: kept only for a child the row shows bound now, whatever the
	// census prepared. No refence either way.
	if bound, err := m.strictChildBound(v); !bound {
		return false, &sandboxpolicy.ExecFenceKeepsStrictError{Unknown: err != nil}
	}
	if m.nativeEpoch == math.MaxUint64 {
		return false, fmt.Errorf("native fence mutation epoch exhausted")
	}
	m.nativeEpoch++
	return true, nil
}

// errExecFenceKeepsStrict: a live Strict child is never weakened to Audit.
// Its last-good Strict route stays until the container restarts.
var errExecFenceKeepsStrict = sandboxpolicy.ErrExecFenceKeepsStrict

// Native class is fixed for a live binding, except that Prepare applies
// Audit to Strict to a child with no Audit route of this agent (keepsAudit).
// Even a newly constructed native engine after restart must not commit a
// different class than the persistent fence. Refusing publication here
// preserves the predecessor's last good route.
func (m *ExecFenceManager) beforeReplace(key uint64, revision string) (fenceBinding, error) {
	if m.refusal != nil {
		return fenceBinding{}, m.refusal
	}
	if revision == "" {
		return fenceBinding{}, errors.New("empty native exec plan revision")
	}
	if unmarked, ok := m.unmarked[key]; ok && unmarked == revision {
		return fenceBinding{mode: rf.Off}, nil
	}
	v, ok := m.bindings[key]
	if !ok || v.revision != revision || v.desired == 0 {
		return fenceBinding{}, errors.New("native publication has no exact prepared exec classification")
	}
	if v.routeAudit {
		// preparePod kept the Strict child of an Audit route (routeAudit).
		return fenceBinding{}, &sandboxpolicy.ExecKeepsAuditError{}
	}
	if v.strengthen {
		// The census prepared an Audit to Strict switch (strengthen).
		return v, nil
	}
	if v.mode != v.desired {
		if v.mode == rf.Strict && v.desired == rf.Audit {
			if v.switching || v.adopted {
				// The census prepared a Strict to Audit switch, or an
				// Audit route over a previous agent's Strict child.
				return v, nil
			}
			return fenceBinding{}, errExecFenceKeepsStrict
		}
		if v.mode == rf.Audit && v.desired == rf.Strict {
			// preparePod kept the live Audit class (keepsAudit).
			return fenceBinding{}, &sandboxpolicy.ExecKeepsAuditError{}
		}
		return fenceBinding{}, fmt.Errorf("native publication refused: exec fence has class %v, desired %v", v.mode, v.desired)
	}
	return v, nil
}

func (m *ExecFenceManager) BeforeReplace(_ context.Context, b sandboxpolicy.Binding, revision string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := fenceBindingID(b)
	_, err := m.beforeReplace(key, revision)
	if errors.Is(err, errExecFenceKeepsStrict) {
		bound, readErr := m.strictChildBound(m.bindings[key])
		// While the route may be Audit, a bound Strict child is not a
		// confirmed Strict route (R4): unknown, never owned. An unbound one
		// denies every exec whatever the route is.
		return &sandboxpolicy.ExecFenceKeepsStrictError{Bound: bound, Unknown: readErr != nil || bound && m.routeAudit(key)}
	}
	var keepsAudit *sandboxpolicy.ExecKeepsAuditError
	if v := m.bindings[key]; errors.As(err, &keepsAudit) && v.mode == rf.Strict {
		bound, readErr := m.strictChildBound(v)
		keepsAudit.Denied, keepsAudit.Unknown = readErr == nil && !bound, readErr != nil
	}
	return err
}

// switchUnattested is a switching binding whose committed route failed its
// attestation: nothing is refenced (the route may already run Audit) and
// the error is no ExecFenceWeakenPendingError, so the controller reports
// the binding unconfirmed and retries the step at the next refresh.
func switchUnattested(err error) error {
	return errors.Join(err, errors.New("exec restart fence keeps the Strict handover: the committed route failed attestation, retried at the next refresh"))
}

// switchStepFailed is a failed weaken of a switching binding after a
// successful attestation, under m.mu; nothing is refenced. While the row
// shows the child Strict and bound to this agent's route (stricter than the
// Audit route), the failure is ExecFenceWeakenPendingError. A child bound to
// no route (a refence by an older cause, an agent restart) denies every
// exec, so that failure (or an unreadable row) is a plain error and the
// binding's protection unconfirmed.
func (m *ExecFenceManager) switchStepFailed(v fenceBinding, err error) error {
	bound, readErr := m.strictChildBound(v)
	if readErr != nil || !bound {
		return errors.Join(err, readErr, errors.New("exec fence child is not bound to this agent's route: exec denied until the weaken succeeds"))
	}
	return &sandboxpolicy.ExecFenceWeakenPendingError{Err: err}
}

// strictChildBound reports whether the pinned row shows the child Strict and
// bound to a native generation of this agent's live incarnation: only then
// does a route of this agent still serve its exec. A disarmed fence or a
// refenced child (for example after a failed Audit to Strict publication)
// is not bound. A read error establishes neither: it is returned.
func (m *ExecFenceManager) strictChildBound(v fenceBinding) (bool, error) {
	s, err := m.kernel.Snapshot()
	if err != nil {
		return false, err
	}
	if s.LiveIncarnation == 0 {
		return false, nil
	}
	state, found, err := m.kernel.ReadPod(v.pod)
	if err != nil {
		return false, err
	}
	if !found {
		return false, nil
	}
	for _, c := range state.Children {
		if c.ChildRef == v.child {
			return c.Mode == rf.Strict && c.Owner == s.LiveIncarnation && c.Generation != 0, nil
		}
	}
	return false, nil
}

// rollbackChild reads v's child for RollbackClassStrengthen: strict when
// it is Strict and either bound to this incarnation or unbound (refenced
// after the strengthen: CommitClassWeaken binds it back), so it is rolled
// back; unbound reports the latter (every exec of the container is denied
// until it is). Nothing to roll back (false) with no row, no child or a
// child that is not Strict. A Strict child bound to another owner, or no
// live incarnation, is an error: this agent cannot bind it back, so the
// rollback stays pending and the status says so.
func (m *ExecFenceManager) rollbackChild(v fenceBinding) (strict, unbound bool, err error) {
	s, err := m.kernel.Snapshot()
	if err != nil {
		return false, false, err
	}
	state, found, err := m.kernel.ReadPod(v.pod)
	if err != nil || !found {
		return false, false, err
	}
	for _, c := range state.Children {
		if c.ChildRef != v.child || c.Mode != rf.Strict {
			continue
		}
		switch {
		case s.LiveIncarnation == 0:
			return false, false, errors.New("exec fence rollback: no live fence incarnation")
		case c.Owner == 0 || c.Generation == 0:
			return true, true, nil
		case c.Owner != s.LiveIncarnation:
			return false, false, fmt.Errorf("%w: exec fence rollback: child %d is Strict and bound to another owner (owner %d, live incarnation %d)", sandboxpolicy.ErrExecFenceChildBound, c.ID, c.Owner, s.LiveIncarnation)
		}
		return true, false, nil
	}
	return false, false, nil
}

func (m *ExecFenceManager) RetainNativeBinding(_ context.Context, b sandboxpolicy.Binding, revision string) (func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := fenceBindingID(b)
	v, err := m.beforeReplace(key, revision)
	if err != nil {
		// A pod whose census is held still gets its product route, as
		// without the fence: the route enforces while this agent runs. Its
		// custody is native-only (pod 0): no fence child is classified for
		// it, so it is never handed over (BeforeReplace and VerifyAndMove
		// still refuse), and a later native change or teardown has no child
		// of this agent to refence. A committed census of the pod replaces
		// the receipt with its exact child (preparePod).
		if m.refusal != nil || revision == "" || m.heldNative[key] != revision {
			return nil, err
		}
		v = fenceBinding{}
	}
	if v.switching {
		// A switch needs this agent's live Strict route; a first
		// publication is not one.
		return nil, errors.New("exec class change without a live native route")
	}
	if m.native[key] != nil {
		return nil, errors.New("native fence custody already retained")
	}
	if m.native == nil {
		m.native = map[uint64]*nativeFenceReceipt{}
	}
	receipt := &nativeFenceReceipt{pod: v.pod, child: v.child, class: v.mode}
	if v.adopted {
		receipt.class = v.desired // the route's class, not the kept child's
	}
	m.native[key] = receipt
	return func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.endNativeCustody(key, receipt)
	}, nil
}

// endNativeCustody drops receipt, the binding's native custody, when it is
// still the current one. A child still strengthened for an Audit to Strict
// switch stays releasable (strengthenedGone). Callers hold m.mu.
func (m *ExecFenceManager) endNativeCustody(key uint64, receipt *nativeFenceReceipt) {
	if m.native[key] != receipt {
		return
	}
	delete(m.native, key)
	if receipt.strengthened {
		if m.strengthenedGone == nil {
			m.strengthenedGone = map[uint64]bool{}
		}
		m.strengthenedGone[key] = true
	}
}

func (m *ExecFenceManager) VerifyAndMove(ctx context.Context, b sandboxpolicy.Binding, revision string) error {
	key := fenceBindingID(b)
	m.mu.Lock()
	v, prepareErr := m.beforeReplace(key, revision)
	if prepareErr != nil || v.mode == rf.Off {
		m.mu.Unlock()
		return prepareErr
	}
	if v.adopted {
		m.mu.Unlock()
		return m.releaseAdopted(ctx, b, key, v)
	}
	if m.attester == nil {
		err := errors.New("no native generation attester")
		if v.switching {
			err = switchUnattested(err)
		} else {
			err = errors.Join(err, m.refence(b))
		}
		m.mu.Unlock()
		return err
	}
	expectedPod, nativeEpoch, attester, validator := m.pods[v.pod], m.nativeEpoch, m.attester, m.validator
	// Backend mutation takes the native record lock before entering our
	// guard. Never call its attester while holding the manager lock.
	m.mu.Unlock()

	lease, err := validator.Acquire(ctx, b)
	var generation uint64
	if err == nil {
		defer lease.Close()
		generation, err = attester.AttestFenceGeneration(ctx, b, revision)
		if err == nil {
			if generation == 0 {
				err = errors.New("zero native generation")
			} else {
				err = lease.Check()
			}
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.refusal != nil {
		return errors.Join(err, m.refusal)
	}
	if m.bindings[key] != v || m.pods[v.pod] != expectedPod || m.nativeEpoch != nativeEpoch {
		// Do not replay the old witness or refence the successor's receipt.
		return errors.Join(err, errors.New("exec fence changed during native generation attestation"))
	}
	if err != nil {
		if v.switching {
			// The route may already run Audit (the commit preceded this
			// step): a refence would leave a Strict child bound to no
			// route, denying every exec under an Audit policy. The child
			// keeps its Strict handover (stricter than Audit) and the
			// step is retried. A route that may be Audit without the
			// switch never gets here: beforeReplace refuses it. Not a
			// pending weaken: Ready requires a successful attestation of
			// the committed route, so the binding is unconfirmed.
			return switchUnattested(err)
		}
		return errors.Join(err, m.refence(b))
	}
	if v.switching {
		return m.commitClassWeaken(key, v, expectedPod, generation)
	}
	if v.strengthen && v.mode != rf.Strict {
		// A committed Strict route over a child the switch never
		// strengthened (the census changed under it). A refence keeps the
		// child's mode (restartfence refencePodChild clears only its
		// binding), so an Audit child would let the container exec freely
		// after an agent outage: strengthen it in place first (handover
		// kept), then move it to the attested Strict generation below.
		if err := m.strengthenCommitted(key, &v); err != nil {
			// Still Audit: unconfirmed (VerifyAndMove's error), refenced so
			// the next census strengthens the unbound child (PublishCensus).
			return errors.Join(errors.New("exec fence child not strengthened for the committed switch to Strict"), err, m.refence(b))
		}
		expectedPod = m.pods[v.pod]
	}
	ref, err := m.kernel.MoveChild(expectedPod, v.child, generation)
	if err != nil {
		// The committed route is Strict: a Strict child is no longer this
		// switch's strengthen to roll back or release.
		m.clearStrengthened(key)
		return errors.Join(err, m.refence(b))
	}
	m.pods[v.pod] = ref
	if v.strengthen {
		v.strengthen = false
		m.bindings[key] = v
	}
	if r := m.native[key]; r != nil {
		r.strengthened = false
	}
	return nil
}

// The controller's release interfaces (sandboxpolicy's execAdoptedFence
// and execStrictReleaseFence).
var _ interface {
	AdoptedStrictChild(context.Context, sandboxpolicy.Binding) bool
	ReleaseStrictChild(context.Context, sandboxpolicy.Binding) error
	StrictChildReleased(context.Context, sandboxpolicy.Binding) bool
	ReleasedChildKeepsAudit(context.Context, sandboxpolicy.Binding) bool
	BindCommittedAudit(context.Context, sandboxpolicy.Binding) error
	DeniesExec(context.Context, sandboxpolicy.Binding) bool
} = (*ExecFenceManager)(nil)

// DeniesExec reports whether b's fence child reads Strict and not bound to
// this incarnation: it denies every exec. False when it cannot be read.
func (m *ExecFenceManager) DeniesExec(_ context.Context, b sandboxpolicy.Binding) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.bindings[fenceBindingID(b)]
	if !ok || v.pod == 0 {
		return false
	}
	strict, unbound, err := m.rollbackChild(v)
	return err == nil && strict && unbound
}

// AdoptedStrictChild reports whether the last census kept a previous
// agent's Strict child of b for an Audit plan (fenceBinding.adopted), not
// released yet (sandboxpolicy's execAdoptedFence).
func (m *ExecFenceManager) AdoptedStrictChild(_ context.Context, b sandboxpolicy.Binding) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := fenceBindingID(b)
	return m.adopted[key] && m.bindings[key].adopted
}

// releaseAdopted is VerifyAndMove's step for an Audit route committed over a
// previous agent's Strict child (fenceBinding.adopted): never a move (that
// would bind the Strict child to the Audit route). Once IG attests the
// committed route Audit with nothing pending (AttestCommittedAuditGeneration
// under the lease) and this agent's custody of it is a known Audit commit,
// the child is released as by ReleaseStrictChild (refence, then
// CommitPolicyWithdrawal Off); the next census republishes it Audit. Any
// doubt or failure leaves it Strict (fail-closed), retried at each refresh.
func (m *ExecFenceManager) releaseAdopted(ctx context.Context, b sandboxpolicy.Binding, key uint64, v fenceBinding) error {
	kept := func(err error) error { return &sandboxpolicy.ExecFenceAdoptedError{Err: err} }
	m.mu.Lock()
	attester, _ := m.attester.(CommittedAuditAttester)
	expectedPod, nativeEpoch, validator := m.pods[v.pod], m.nativeEpoch, m.validator
	m.mu.Unlock()
	if attester == nil {
		return kept(errors.New("no committed Audit route attester"))
	}
	// Never call the attester under m.mu (as VerifyAndMove).
	lease, err := validator.Acquire(ctx, b)
	if err == nil {
		defer lease.Close()
		var generation uint64
		if generation, err = attester.AttestCommittedAuditGeneration(ctx, b); err == nil {
			if generation == 0 {
				err = errors.New("zero native generation")
			} else {
				err = lease.Check()
			}
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		return kept(err)
	}
	if m.refusal != nil {
		return kept(m.refusal)
	}
	if m.bindings[key] != v || m.pods[v.pod] != expectedPod || m.nativeEpoch != nativeEpoch || !m.adopted[key] {
		return kept(errors.New("exec fence changed during the Audit route's attestation"))
	}
	if native := m.native[key]; native == nil || native.class != rf.Audit || native.maybeAudit || native.strengthened {
		return kept(errors.New("this agent's custody of the exec route is not a known Audit commit"))
	}
	ref, err := m.kernel.RefenceChild(expectedPod, v.child)
	if err != nil {
		return kept(err)
	}
	m.pods[v.pod] = ref
	if ref, err = m.kernel.CommitPolicyWithdrawal(ref, v.child); err != nil {
		return kept(err)
	}
	m.pods[v.pod] = ref
	m.nativeEpoch++
	v.mode, v.adopted = rf.Off, false
	m.bindings[key] = v
	delete(m.adopted, key)
	return &sandboxpolicy.ExecFenceAdoptedError{Released: true}
}

// strengthenCommitted sets a binding's Audit child Strict in place after its
// Strict route committed without the class-change guard's strengthen, under
// m.mu. The handover is kept; the caller moves or refences it.
func (m *ExecFenceManager) strengthenCommitted(key uint64, v *fenceBinding) error {
	strengthen, ok := m.kernel.(classStrengthener)
	if !ok {
		return errors.New("exec restart fence has no class strengthen operation")
	}
	if m.nativeEpoch == math.MaxUint64 {
		return fmt.Errorf("native fence mutation epoch exhausted")
	}
	ref, err := strengthen.StrengthenChild(m.pods[v.pod], v.child)
	if err != nil {
		return err
	}
	m.pods[v.pod] = ref
	m.nativeEpoch++
	v.mode = rf.Strict
	m.bindings[key] = *v
	return nil
}

// strengthenChild is BeforeNativeClassChange's step for an Audit to Strict
// switch, under m.mu (DESIGN 4.4 step 2): the child is set Strict in place,
// its handover kept, so while this agent lives its Audit route still decides
// (no EPERM window) and after an outage the fence denies. A child no longer
// bound to this incarnation refuses the publication with nothing refenced.
func (m *ExecFenceManager) strengthenChild(key uint64, v fenceBinding) error {
	state, found, err := m.kernel.ReadPod(v.pod)
	if err != nil {
		return err
	}
	var child *rf.ChildState
	for i := range state.Children {
		if found && state.Children[i].ChildRef == v.child {
			child = &state.Children[i]
		}
	}
	if child == nil {
		return errors.New("exec fence child of the switch to Strict not found")
	}
	if bound, err := m.childBound(*child); err != nil || !bound {
		return errors.Join(err, errors.New("exec fence child is not bound to this agent's route: the switch to Strict is not published"))
	}
	strengthen, ok := m.kernel.(classStrengthener)
	if !ok {
		return errors.New("exec restart fence has no class strengthen operation")
	}
	if m.nativeEpoch == math.MaxUint64 {
		return fmt.Errorf("native fence mutation epoch exhausted")
	}
	ref, err := strengthen.StrengthenChild(m.pods[v.pod], v.child)
	if err != nil {
		return err
	}
	m.pods[v.pod] = ref
	m.nativeEpoch++
	v.mode = rf.Strict
	m.bindings[key] = v
	if r := m.native[key]; r != nil {
		r.strengthened = true
	}
	return nil
}

// RollbackClassStrengthen binds a Strict child back to this agent's
// committed Audit route (DESIGN 4.4 step 5): after an Audit to Strict
// switch that did not commit (IG's census refusal, a drain timeout, any
// definite refusal), or at a later refresh when that failed. The route is
// attested Audit first (AttestCommittedAuditGeneration), then
// CommitClassWeaken sets the child Audit at that generation in one row
// update: no refence, no EPERM window. Nothing to do (nil) when the child is
// not Strict and bound over a committed Audit route of this agent; an error
// (retried) when this agent holds a committed Audit route but the last
// census did not prepare the pod (held), so the child cannot be read. On a
// failure the child stays Strict and bound (fail-closed: only an agent
// outage denies) and the caller retries at the next refresh.
func (m *ExecFenceManager) RollbackClassStrengthen(ctx context.Context, b sandboxpolicy.Binding) error {
	key := fenceBindingID(b)
	m.mu.Lock()
	if m.refusal != nil {
		m.mu.Unlock()
		return m.refusal
	}
	v, ok := m.bindings[key]
	native := m.native[key]
	if native == nil && m.strengthenedGone[key] {
		// The route went with the child strengthened: never "nothing to
		// roll back" (the child may be Strict, denying every exec).
		m.mu.Unlock()
		return fmt.Errorf("exec fence rollback of container %s: %w", b.ContainerID, sandboxpolicy.ErrExecFenceRouteGone)
	}
	if native == nil || native.class != rf.Audit || native.maybeAudit || !native.strengthened {
		// No committed Audit route of this agent, or a child this agent
		// did not strengthen (the publication never reached
		// BeforeNativeClassChange): nothing to roll back.
		m.mu.Unlock()
		return nil
	}
	if !ok || v.pod == 0 {
		// The last census held the pod (a transient lease or cgroup
		// error) or did not prepare it: the child may still be Strict
		// over the Audit route. Not done: the caller keeps it pending.
		m.mu.Unlock()
		return fmt.Errorf("exec fence rollback of container %s: the pod is not prepared in this census; retried at the next refresh", b.ContainerID)
	}
	strict, unbound, err := m.rollbackChild(v)
	if err != nil || !strict {
		if err == nil {
			m.clearStrengthened(key) // read not Strict: nothing strengthened
		}
		m.mu.Unlock()
		return err
	}
	// The child was read: a failure below says whether it is unbound (a
	// refenced Strict child denies every exec now) or bound.
	failed := func(err error) error {
		if unbound {
			return fmt.Errorf("%w: %w", sandboxpolicy.ErrExecFenceChildUnbound, err)
		}
		return fmt.Errorf("%w: %w", sandboxpolicy.ErrExecFenceChildBound, err)
	}
	attester, _ := m.attester.(CommittedAuditAttester)
	expectedPod, nativeEpoch, validator := m.pods[v.pod], m.nativeEpoch, m.validator
	m.mu.Unlock()
	if attester == nil {
		return failed(errors.New("no committed Audit route attester: the exec fence child stays Strict"))
	}
	// Backend mutation takes the native record lock before entering our
	// guard: never call the attester under m.mu (as VerifyAndMove).
	lease, err := validator.Acquire(ctx, b)
	var generation uint64
	if err == nil {
		defer lease.Close()
		generation, err = attester.AttestCommittedAuditGeneration(ctx, b)
		if err == nil {
			if generation == 0 {
				err = errors.New("zero native generation")
			} else {
				err = lease.Check()
			}
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		return failed(err)
	}
	if m.refusal != nil {
		return m.refusal
	}
	if m.bindings[key] != v || m.pods[v.pod] != expectedPod || m.nativeEpoch != nativeEpoch {
		return failed(errors.New("exec fence changed during the rollback's attestation"))
	}
	weaken := m.classWeaker()
	if weaken == nil {
		return failed(errors.New("exec restart fence has no class weaken operation"))
	}
	// CommitClassWeaken sets the child Audit and binds it to the attested
	// generation in one row update, also a refenced (unbound) one.
	ref, err := weaken.CommitClassWeaken(expectedPod, v.child, generation)
	if err != nil {
		return failed(err)
	}
	m.pods[v.pod] = ref
	v.mode, v.strengthen = rf.Audit, false
	m.bindings[key] = v
	if r := m.native[key]; r != nil {
		r.strengthened = false
	}
	return nil
}

// BindCommittedAudit binds the binding's unbound child to this agent's
// committed Audit route, attested first, for a Strict plan. An Audit child
// (its route failed an attestation, or a census just republished it) is
// moved, as VerifyAndMove does for an Audit plan. A Strict one (a previous
// agent's, not released before the plan became Strict) denies every exec and
// is set Audit and bound in one row update (CommitClassWeaken, as the
// rollback does), never one this agent strengthened (its rollback does that).
// The known Audit custody excludes a route that may be Strict (R1). Nil when the child is bound to this incarnation
// already. An error means the fence would refuse the switch to Strict. The
// row is read at the custody's child, so a held last census does not matter.
func (m *ExecFenceManager) BindCommittedAudit(ctx context.Context, b sandboxpolicy.Binding) error {
	key := fenceBindingID(b)
	m.mu.Lock()
	if m.refusal != nil {
		m.mu.Unlock()
		return m.refusal
	}
	native := m.native[key]
	if native == nil || native.pod == 0 || native.class != rf.Audit || native.maybeAudit {
		m.mu.Unlock()
		return errors.New("no exec fence child of this agent's committed Audit route is known yet, retried at the next refresh")
	}
	receipt := *native
	state, found, err := m.kernel.ReadPod(receipt.pod)
	var child *rf.ChildState
	for i := range state.Children {
		if found && state.Children[i].ChildRef == receipt.child {
			child = &state.Children[i]
		}
	}
	bound := false
	if err == nil && child != nil {
		bound, err = m.childBound(*child)
	}
	attester, _ := m.attester.(CommittedAuditAttester)
	nativeEpoch, validator := m.nativeEpoch, m.validator
	m.mu.Unlock()
	switch {
	case err != nil:
		return err
	case bound:
		return nil
	case child == nil || child.Mode == rf.Off:
		return errors.New("the container has no managed exec fence child to bind to its Audit exec route")
	case child.Mode == rf.Strict && receipt.strengthened:
		return errors.New("a switch to Strict strengthened the container's exec fence child: only its rollback binds it")
	case attester == nil:
		return errors.New("no committed Audit route attester")
	}
	// Never call the attester under m.mu (as VerifyAndMove).
	lease, err := validator.Acquire(ctx, b)
	if err != nil {
		return err
	}
	defer lease.Close()
	generation, err := attester.AttestCommittedAuditGeneration(ctx, b)
	if err == nil && generation == 0 {
		err = errors.New("zero native generation")
	}
	if err == nil {
		err = lease.Check()
	}
	if err != nil {
		return fmt.Errorf("the container's Audit exec route is not attested: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.refusal != nil {
		return m.refusal
	}
	if now := m.native[key]; now != native || *now != receipt || m.nativeEpoch != nativeEpoch {
		return errors.New("exec fence changed during the Audit route's attestation")
	}
	// A row changed since the read refuses the move (its revision).
	var ref rf.PodRef
	if weaken := m.classWeaker(); child.Mode == rf.Audit {
		ref, err = m.kernel.MoveChild(state.PodRef, receipt.child, generation)
	} else if weaken != nil {
		ref, err = weaken.CommitClassWeaken(state.PodRef, receipt.child, generation)
	} else {
		err = errors.New("exec restart fence has no class weaken operation")
	}
	if err != nil {
		return err
	}
	if _, ok := m.pods[receipt.pod]; ok {
		m.pods[receipt.pod] = ref
	}
	if v, ok := m.bindings[key]; ok {
		v.mode, v.adopted = rf.Audit, false
		m.bindings[key] = v
	}
	delete(m.adopted, key)
	return nil
}

// ReleaseStrictChild takes a Strict child that this agent strengthened for
// an Audit to Strict switch out of enforcement when its rollback can never
// attest a committed Audit route (refenced with a broken route, or the
// binding withdrawn) and the binding's plan is Audit again: refence, then
// CommitPolicyWithdrawal (Off), so the next census republishes it Audit
// (an Off child takes the census class). Until then the Off child enforces
// nothing, which is what the Audit plan gives (Audit never blocks).
//
// This is not the general withdrawal, which needs an authoritative Off
// classification: it is authorized only for the exact incarnation's child
// that this agent strengthened (the receipt's strengthened, or
// strengthenedGone once the route is gone; both keyed by fenceBindingID:
// container ID, cgroup, PID), a census that classified it
// Audit or without exec (desired), and a route that is Audit (custody class Audit, not
// maybe-Audit pending) or gone. The controller calls it only with no Audit to Strict
// outcome unknown (R1: the route may be Strict, so the child stays
// Strict). Nil when the child is not Strict (already released). Any
// failure leaves it as it is (fail-closed: Strict).
func (m *ExecFenceManager) ReleaseStrictChild(_ context.Context, b sandboxpolicy.Binding) error {
	key := fenceBindingID(b)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.refusal != nil {
		return m.refusal
	}
	if _, unmarked := m.unmarked[key]; unmarked {
		// The census proved the pod has no exec scope and no child: the
		// withdrawal of the exec plan took the Strict child already.
		m.clearStrengthened(key)
		return nil
	}
	v, ok := m.bindings[key]
	native := m.native[key]
	gone := m.strengthenedGone[key]
	switch {
	case !gone && (native == nil || !native.strengthened):
		return errors.New("exec fence release: no child of this container incarnation that this agent strengthened")
	case !gone && (native.class != rf.Audit || native.maybeAudit):
		return errors.New("exec fence release: the container's exec route is not a committed Audit route")
	case !ok || v.pod == 0 || (v.desired != rf.Audit && v.desired != rf.Off):
		return errors.New("exec fence release: the last census did not classify the container Audit or without exec")
	}
	state, found, err := m.kernel.ReadPod(v.pod)
	if err != nil {
		return err
	}
	var child *rf.ChildState
	for i := range state.Children {
		if found && state.Children[i].ChildRef == v.child {
			child = &state.Children[i]
		}
	}
	if child == nil {
		if found && state.Inactive {
			// Retired since the last census: every child was Off.
			m.clearStrengthened(key)
			return nil
		}
		return errors.New("exec fence release: child not found")
	}
	if child.Mode != rf.Strict {
		m.clearStrengthened(key)
		return nil
	}
	// Refence clears the bound sections that CommitPolicyWithdrawal refuses.
	ref, err := m.kernel.RefenceChild(m.pods[v.pod], v.child)
	if err != nil {
		return err
	}
	m.pods[v.pod] = ref
	if ref, err = m.kernel.CommitPolicyWithdrawal(ref, v.child); err != nil {
		return err
	}
	m.pods[v.pod] = ref
	v.mode, v.strengthen = rf.Off, false
	m.bindings[key] = v
	m.clearStrengthened(key)
	return nil
}

// StrictChildReleased reports whether the census republished a released
// child (ReleaseStrictChild) in its class: Audit for an Audit plan, or Off
// for a plan with no exec (also an unscoped pod's unmarked child).
func (m *ExecFenceManager) StrictChildReleased(_ context.Context, b sandboxpolicy.Binding) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := fenceBindingID(b)
	if _, unmarked := m.unmarked[key]; unmarked {
		return true // authoritative Off census, pod unscoped
	}
	v, ok := m.bindings[key]
	return ok && v.pod != 0 && v.mode == v.desired && (v.mode == rf.Audit || v.mode == rf.Off)
}

// ReleasedChildKeepsAudit reports whether a released child is republished
// Audit and this agent's custody of its exec route is Audit. A Strict plan
// then switches the child in place or keeps it Audit (preparePod:
// classStrengthenable, keepsAudit). Otherwise (Off, or Audit with the route
// gone) a Strict census makes it Strict with no route, denying every exec.
func (m *ExecFenceManager) ReleasedChildKeepsAudit(_ context.Context, b sandboxpolicy.Binding) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := fenceBindingID(b)
	v, ok := m.bindings[key]
	return ok && v.pod != 0 && v.mode == rf.Audit && m.keepsAudit(key)
}

// commitClassWeaken is VerifyAndMove's step for a Strict to Audit switch,
// under m.mu: the route attested Audit (the exact Audit revision) at
// generation, so the child is set Audit and bound to it in one row update
// (DESIGN 4.4, step 5). A failure is never refenced, and the step is
// retried at the next refresh (switchStepFailed).
func (m *ExecFenceManager) commitClassWeaken(key uint64, v fenceBinding, pod rf.PodRef, generation uint64) error {
	var err error
	ref := pod
	if weaken := m.classWeaker(); weaken == nil {
		err = errors.New("exec restart fence has no class weaken operation")
	} else {
		ref, err = weaken.CommitClassWeaken(pod, v.child, generation)
	}
	if err != nil {
		return m.switchStepFailed(v, err)
	}
	m.pods[v.pod] = ref
	v.mode, v.switching = rf.Audit, false
	m.bindings[key] = v
	if native := m.native[key]; native != nil {
		native.class = rf.Audit
	}
	m.clearStrengthened(key)
	return nil
}

// clearStrengthened: the child is no longer one this agent strengthened for
// an Audit to Strict switch (its receipt, and strengthenedGone). Callers
// hold m.mu.
func (m *ExecFenceManager) clearStrengthened(key uint64) {
	if r := m.native[key]; r != nil {
		r.strengthened = false
	}
	delete(m.strengthenedGone, key)
}

func (m *ExecFenceManager) withdrawal(b sandboxpolicy.Binding) (uint64, fenceBinding, bool, error) {
	key := fenceBindingID(b)
	if m.refusal != nil {
		return key, fenceBinding{}, false, m.refusal
	}
	if _, unmarked := m.unmarked[key]; unmarked {
		return key, fenceBinding{}, false, nil
	}
	v, ok := m.bindings[key]
	if !ok || v.desired != rf.Off {
		return key, fenceBinding{}, false, errors.New("withdrawal lacks authoritative Off classification")
	}
	return key, v, v.mode != rf.Off, nil
}

func (m *ExecFenceManager) PrepareWithdrawal(_ context.Context, b sandboxpolicy.Binding) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, v, needed, err := m.withdrawal(b)
	if !needed || err != nil {
		return false, err
	}
	// Refence the exact inherited receipt even if its owner has already
	// stopped. Off rejects any BoundSections, regardless of incarnation.
	ref, err := m.kernel.RefenceChild(m.pods[v.pod], v.child)
	if err != nil {
		return false, err
	}
	m.pods[v.pod] = ref
	return true, nil
}

func (m *ExecFenceManager) Withdrawn(_ context.Context, b sandboxpolicy.Binding) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key, v, needed, err := m.withdrawal(b)
	if !needed || err != nil {
		return err
	}
	ref, err := m.kernel.CommitPolicyWithdrawal(m.pods[v.pod], v.child)
	if err != nil {
		return err
	}
	m.pods[v.pod] = ref
	v.mode = rf.Off
	m.bindings[key] = v
	return nil
}

// NativeOnly: no native custody, or a receipt without a pod (custody taken
// while the pod's census was held, never given its child by a committed
// census since). False while the fence is refused or the binding is
// classified in the current census.
func (m *ExecFenceManager) NativeOnly(_ context.Context, b sandboxpolicy.Binding) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.refusal != nil {
		return false
	}
	key := fenceBindingID(b)
	if _, classified := m.bindings[key]; classified {
		return false
	}
	native := m.native[key]
	return native == nil || native.pod == 0
}

// Classified is sandboxpolicy.ExecFence.Classified: the current census
// holds a classification of the binding (m.bindings), or proves it Off in
// an unscoped pod (m.unmarked). Both are reset by a full Prepare, kept
// only for pods it committed, and dropped by a failed PreparePod.
func (m *ExecFenceManager) Classified(_ context.Context, b sandboxpolicy.Binding) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.refusal != nil {
		return false
	}
	key := fenceBindingID(b)
	_, classified := m.bindings[key]
	_, unmarked := m.unmarked[key]
	return classified || unmarked
}

func (m *ExecFenceManager) Deactivate(_ context.Context, b sandboxpolicy.Binding) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.refusal != nil {
		return m.refusal
	}
	if _, unmarked := m.unmarked[fenceBindingID(b)]; unmarked {
		return nil
	}
	v, ok := m.bindings[fenceBindingID(b)]
	if !ok {
		return nil
	}
	scope, known := m.scope[v.pod]
	if !known || scope {
		return errors.New("pod may still have exec policy scope")
	}
	ref, err := m.kernel.DeactivateExecScope(m.pods[v.pod])
	if err == nil {
		m.pods[v.pod] = ref
	}
	return err
}

var _ igbackend.NativeClassRecorder = (*ExecFenceManager)(nil)
