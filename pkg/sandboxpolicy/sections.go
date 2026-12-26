package sandboxpolicy

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"k8s.io/apimachinery/pkg/types"
)

// Section names of the node-wide section backends.
const (
	SectionPrivilege = "privilege"
	SectionNetwork   = "network"
	SectionFile      = "file"
)

// SectionBackend drives one backend per policy section.
//
// A binding whose old and new plans have only exec sections, and every policy
// of the new plan carries exec, goes straight to the exec backend, unchanged.
// Otherwise the plan is split into an exec plan
// and one plan per other section (privilege, network, file), each with its own
// revision. When no policy object holds exec and another section, the exec
// plan and its revision are what the controller gives the exec policies alone,
// so adding, editing or removing a privilege or network policy does not restart
// exec. When one object holds both, its generation is part of the exec revision
// (as in the exec-only path): an edit of only its other section restarts exec
// once. This is a known limit; the generation must stay in the plan for status
// staleness.
//
// Commit follows the Backend contract of each section: a section that returns
// Committed=true is committed, even with a cleanup error. A section that does
// not commit stays on its previous plan; the others still move (see Replace).
type SectionBackend struct {
	mu       sync.Mutex
	exec     Backend
	sections []*section
	active   map[string]sectionPlans
	// execCleanups: bindings whose WithdrawExec committed with a cleanup
	// error. RetryExecCleanups retries each one whose entry in active still
	// has the cleanup pending and no exec plan, and drops every other one:
	// a later Replace or Withdraw of the binding retries it or runs a new
	// plan.
	execCleanups map[string]execCleanup
	// cgroupGone proves a cgroup no longer exists (SetCgroupGone; nil: no
	// proof); bindingGone proves a binding's container cgroup no longer
	// exists (SetExecCleanupGone; nil: no proof). Guarded by mu.
	cgroupGone  func(cgroup uint64) bool
	bindingGone func(Binding) bool
	// prepareMu guards section.prepared.
	prepareMu sync.Mutex
	// watermark is the cgroup-ID watermark (SetCgroupWatermark; 0: none).
	watermark atomic.Uint64
	// now times the exec backend call (ExecSectionResult.Published); nil:
	// time.Now.
	now func() time.Time
}

func (s *SectionBackend) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// execCleanup is a pending exec cleanup of a WithdrawExec. touched: a
// Replace or Withdraw of the binding ran or was held since the last
// RetryExecCleanups, which skips it once: a call that runs exec retries
// the cleanup itself (or commits an exec plan, which drops the entry), and
// a held call means exec must not change (only the exec fence's steps
// withdraw it while the census is not Off).
type execCleanup struct {
	binding Binding
	touched bool
}

// touchExecCleanup marks the binding's pending exec cleanup as owned by a
// call for this refresh (see execCleanup). The entry stays until the sweep
// sees the cleanup finished or an exec plan committed, so a call that does
// not commit leaves it to the sweep once the binding gets no more calls.
// Runs under mu.
func (s *SectionBackend) touchExecCleanup(k string) {
	if e, ok := s.execCleanups[k]; ok {
		e.touched = true
		s.execCleanups[k] = e
	}
}

// section is one section backend next to exec.
type section struct {
	name    string
	backend Backend // nil: the section is rejected with unavailable
	// unavailable says why the section is rejected (backend == nil).
	unavailable error
	// part returns the section of a policy, nil when the policy has none.
	part func(CompiledPolicy) any
	// strip removes the section from a policy for the exec plan.
	strip func(*CompiledPolicy)
	// prepared: the last PrepareSections call prepared this section.
	prepared bool
	// failing holds the bindings (bindingKey) whose last Replace or
	// Withdraw of this section did not commit; podFailed: the last BindPods
	// of this section failed. Settle waits for this section until both are
	// clear; other sections settle on their own.
	failing   map[string]bool
	podFailed bool
}

// track records, per section, whether the binding's last call committed.
func (s *SectionBackend) track(k string, failed []bool) {
	for i, sec := range s.sections {
		switch {
		case failed[i]:
			if sec.failing == nil {
				sec.failing = map[string]bool{}
			}
			sec.failing[k] = true
		default:
			delete(sec.failing, k)
		}
	}
}

// sectionParts lists the sections next to exec, in SectionBackend order.
var sectionParts = []struct {
	name  string
	part  func(CompiledPolicy) any
	strip func(*CompiledPolicy)
}{
	{name: SectionPrivilege, part: func(p CompiledPolicy) any {
		if p.Privilege == nil {
			return nil
		}
		return p.Privilege
	}, strip: func(p *CompiledPolicy) { p.Privilege = nil }},
	{name: SectionNetwork, part: func(p CompiledPolicy) any {
		if p.Network == nil {
			return nil
		}
		return p.Network
	}, strip: func(p *CompiledPolicy) { p.Network = nil }},
	{name: SectionFile, part: func(p CompiledPolicy) any {
		if p.File == nil {
			return nil
		}
		return p.File
	}, strip: func(p *CompiledPolicy) { p.File = nil }},
}

type sectionPlans struct {
	revision string
	exec     Plan
	// execMappingsNotEnforceable: the exec plan that runs has no
	// executable-mapping gate. Kept with exec: a failed exec move keeps the
	// last-good plan and its state.
	execMappingsNotEnforceable bool
	// execCleanup: an exec withdraw committed with a cleanup error (the
	// binding has no exec plan now); later calls retry it and the binding
	// does not attest until it succeeds.
	execCleanup bool
	// other and cleanup have one entry per SectionBackend.sections. cleanup:
	// a withdraw committed with a cleanup error; later calls retry it.
	other   []Plan
	cleanup []bool
}

var (
	_ Backend            = (*SectionBackend)(nil)
	_ ProtectionAttester = (*SectionBackend)(nil)
)

// NewSectionBackend combines the section backends. When privilege is nil,
// unavailable says why (nil means no privilege image is configured). The
// network and file sections are unavailable until WithNetwork and WithFile set
// them.
func NewSectionBackend(exec, privilege Backend, unavailable error) (*SectionBackend, error) {
	if exec == nil {
		return nil, fmt.Errorf("exec backend is required")
	}
	s := &SectionBackend{exec: exec, active: map[string]sectionPlans{}}
	for _, part := range sectionParts {
		s.sections = append(s.sections, &section{name: part.name, part: part.part, strip: part.strip})
	}
	s.set(SectionPrivilege, privilege, unavailable, "PrivilegeNotConfigured", "no privilege gadget image is configured")
	s.set(SectionNetwork, nil, nil, "NetworkNotConfigured", "no network gadget image is configured")
	s.set(SectionFile, nil, nil, "FileNotConfigured", "no file gadget image is configured")
	return s, nil
}

// WithNetwork sets the network section backend. When network is nil,
// unavailable says why (nil means no network image is configured).
func (s *SectionBackend) WithNetwork(network Backend, unavailable error) *SectionBackend {
	s.set(SectionNetwork, network, unavailable, "NetworkNotConfigured", "no network gadget image is configured")
	return s
}

// WithFile sets the file section backend. When file is nil, unavailable says
// why (nil means no file image is configured).
func (s *SectionBackend) WithFile(file Backend, unavailable error) *SectionBackend {
	s.set(SectionFile, file, unavailable, "FileNotConfigured", "no file gadget image is configured")
	return s
}

func (s *SectionBackend) set(name string, backend Backend, unavailable error, reason, detail string) {
	for _, sec := range s.sections {
		if sec.name != name {
			continue
		}
		if backend == nil && unavailable == nil {
			unavailable = &EnforcementUnavailableError{Section: name, Reason: reason, Detail: detail}
		}
		if backend != nil {
			unavailable = nil
		}
		sec.backend, sec.unavailable = backend, unavailable
	}
}

// SectionUnavailable returns why a section cannot be enforced, or nil.
func (s *SectionBackend) SectionUnavailable(name string) error {
	for _, sec := range s.sections {
		if sec.name != name {
			continue
		}
		return sec.unavailable
	}
	return nil
}

// execOnly reports whether the plans need only the exec backend.
func (p sectionPlans) execOnly() bool {
	for i := range p.other {
		if p.other[i].Revision != "" || p.cleanup[i] {
			return false
		}
	}
	return true
}

// withFailing marks for cleanup each section whose last call for the binding
// failed with no committed plan: the section may hold the plan it was asked
// for (and a reserved slot), so a plan that drops the section, or a
// Withdraw, must still reach it. Runs under mu.
func (s *SectionBackend) withFailing(k string, p sectionPlans) sectionPlans {
	var cleanup []bool
	for i, sec := range s.sections {
		if sec.failing[k] && p.other[i].Revision == "" && !p.cleanup[i] {
			if cleanup == nil {
				cleanup = append([]bool(nil), p.cleanup...)
			}
			cleanup[i] = true
		}
	}
	if cleanup != nil {
		p.cleanup = cleanup
	}
	return p
}

// normalize gives plans without section entries (no state yet) their length.
func (s *SectionBackend) normalize(p sectionPlans) sectionPlans {
	if len(p.other) == 0 {
		p.other, p.cleanup = make([]Plan, len(s.sections)), make([]bool, len(s.sections))
	}
	return p
}

// Prepare passes the plans of pods scheduled to this node, whose containers have
// not finished (running ones included), to each section backend that can create
// their slots before new containers start.
func (s *SectionBackend) Prepare(ctx context.Context, plans []Plan) error {
	return s.PrepareSections(ctx, plans, nil)
}

// PrepareSections prepares like Prepare, but only the sections in active
// (nil: every section). A section with no active policy is not prepared, so
// a backend that loads its gadget before the first plan (privilege, network)
// does not load it for a policy of another section.
func (s *SectionBackend) PrepareSections(ctx context.Context, plans []Plan, active map[string]bool) error {
	s.prepareMu.Lock()
	defer s.prepareMu.Unlock()
	var errs []error
	for _, sec := range s.sections {
		preparer, ok := sec.backend.(SlotPreparer)
		if !ok {
			continue
		}
		if active != nil && !active[sec.name] {
			if clearer, ok := preparer.(PreparedClearer); ok && sec.prepared {
				// The section has just become inactive: drop its prepared
				// set once, without starting an instance.
				errs = append(errs, clearer.ClearPrepared(ctx))
			}
			sec.prepared = false
			continue
		}
		sec.prepared = true
		errs = append(errs, preparer.Prepare(ctx, plans))
	}
	return errors.Join(errs...)
}

// BindPods passes the pod bindings to every available section backend that
// can bind pod cgroups. Each section binds a pod only when the pod plan has
// policies of that section (see Controller.PodPlans).
func (s *SectionBackend) BindPods(ctx context.Context, pods []PodBinding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for _, sec := range s.sections {
		if binder, ok := sec.backend.(PodBinder); ok && sec.unavailable == nil {
			err := binder.BindPods(ctx, pods)
			sec.podFailed = err != nil
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// gatePlan returns the policies of plan that have the section, and whether
// its start gate class is Strict: one of them is in enforce mode, or the
// plan's GateStrict names the section (an Audit policy with an enforce
// override).
func (sec *section) gatePlan(plan Plan) (has, strict bool) {
	for _, p := range plan.Policies {
		if sec.part(p) != nil {
			has, strict = true, strict || p.Mode == api.ModeEnforce
		}
	}
	return has, has && (strict || plan.GateStrict[sec.name])
}

// gate returns the section's pod gate, or why it has none (an unavailable
// section, or a backend without one).
func (sec *section) gate() (PodGate, error) {
	if sec.unavailable != nil {
		return nil, sec.unavailable
	}
	gate, ok := sec.backend.(PodGate)
	if !ok {
		return nil, &EnforcementUnavailableError{Section: sec.name, Reason: "NoPodGate", Detail: "the section backend cannot mark pods"}
	}
	return gate, nil
}

// MarkPod marks the pod in each section whose policies its plan has
// (PodGate.MarkPod). An unavailable section is a failed result: the caller
// decides by the section's class.
func (s *SectionBackend) MarkPod(ctx context.Context, pod PodBinding, seq Seq) []PodSectionResult {
	return s.eachGateSection(pod.Plan, func(gate PodGate) error { return gate.MarkPod(ctx, pod, seq) })
}

// EnsurePodBound moves the pod to its plan's slot in each section whose
// policies plan has (PodGate.EnsurePodBound).
func (s *SectionBackend) EnsurePodBound(ctx context.Context, uid types.UID, plan Plan) []PodSectionResult {
	return s.eachGateSection(plan, func(gate PodGate) error { return gate.EnsurePodBound(ctx, uid) })
}

func (s *SectionBackend) eachGateSection(plan Plan, call func(PodGate) error) []PodSectionResult {
	var out []PodSectionResult
	for _, sec := range s.sections {
		has, strict := sec.gatePlan(plan)
		if !has {
			continue
		}
		r := PodSectionResult{Section: sec.name, Strict: strict}
		gate, err := sec.gate()
		if err == nil {
			err = call(gate)
		}
		r.Err = err
		out = append(out, r)
	}
	return out
}

// ConfirmPod reports, for every section whose policies plan has, whether the
// pod is protected as plan asks (PodGate.ConfirmPod). An unavailable section,
// or one without a pod gate, is Unavailable: never confirmed.
func (s *SectionBackend) ConfirmPod(uid types.UID, cgroupID uint64, plan Plan) []PodSectionConfirmation {
	var out []PodSectionConfirmation
	for _, sec := range s.sections {
		has, strict := sec.gatePlan(plan)
		if !has {
			continue
		}
		gate, err := sec.gate()
		if err != nil {
			out = append(out, PodSectionConfirmation{Section: sec.name, State: PodSectionUnavailable, Strict: strict, Reason: err.Error()})
			continue
		}
		out = append(out, gate.ConfirmPod(uid, cgroupID, plan))
	}
	return out
}

// ReleasePod removes the pod's binding from every available section that
// has a pod gate (PodGate.ReleasePod), whatever its plan.
func (s *SectionBackend) ReleasePod(ctx context.Context, uid types.UID, cgroupID uint64) error {
	var errs []error
	for _, sec := range s.sections {
		if gate, err := sec.gate(); err == nil {
			errs = append(errs, gate.ReleasePod(ctx, uid, cgroupID))
		}
	}
	return errors.Join(errs...)
}

// BindPodsAt is BindPods with the sequence of the classification that gave
// pods (PodGate.BindPodsAt), for every available section with a pod gate.
func (s *SectionBackend) BindPodsAt(ctx context.Context, pods []PodBinding, seq Seq) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for _, sec := range s.sections {
		if gate, err := sec.gate(); err == nil {
			err := gate.BindPodsAt(ctx, pods, seq)
			// A stale write is ordinary race traffic: refused, reported,
			// but it does not hold the section's Settle back.
			sec.podFailed = err != nil && !OnlyStale(err)
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// OnlyStale reports whether every leaf error under err is ErrStaleSequence:
// it descends joined errors and single wrappers alike.
func OnlyStale(err error) bool {
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		for _, inner := range e.Unwrap() {
			if inner != nil && !OnlyStale(inner) {
				return false
			}
		}
		return true
	case interface{ Unwrap() error }:
		if inner := e.Unwrap(); inner != nil {
			return OnlyStale(inner)
		}
	}
	return errors.Is(err, ErrStaleSequence) // a leaf: no wrapper left
}

// SetStartGate turns the start gate's rules on in every section with a pod
// gate (PodGate.SetStartGate).
func (s *SectionBackend) SetStartGate(enabled bool) {
	for _, sec := range s.sections {
		if gate, ok := sec.backend.(PodGate); ok {
			gate.SetStartGate(enabled)
		}
	}
}

// SetNRISynced records in every section with a pod gate that the NRI plugin
// completed Synchronize on connection epoch, with the cgroups it proved
// Unselected or absent (PodGate.SetNRISynced).
func (s *SectionBackend) SetNRISynced(epoch uint64, proven map[uint64]bool) {
	for _, sec := range s.sections {
		if gate, ok := sec.backend.(PodGate); ok {
			gate.SetNRISynced(epoch, proven)
		}
	}
}

// NRISyncSequencer is implemented by a pod gate that accepts this run's
// Audit classification after Synchronize as the proof that retires an
// inherited Strict pending mark (owner batch 12). SetNRISyncSeq gives the
// classification sequence at which Synchronize on epoch completed: a lower
// bound captured before Synchronize classified the sandboxes. Without it, no
// Audit write retires such a mark (fail-closed).
type NRISyncSequencer interface {
	SetNRISyncSeq(epoch uint64, seq Seq)
}

// NRICgroupProver is implemented by a pod gate that takes a cgroup into
// the proof of a completed Synchronize after it (rev-a MEDIUM on #1176
// 4802130614): ProveNRICgroup records cgroup as proven for the Synchronize
// on epoch when seq, this run's classification of its pod needing no
// Strict pending mark, is at or after that Synchronize's sequence (owner
// batch 12). false: not recorded (another completion, no sequence, an
// older classification, or the gate busy until deadline: it waits for it
// until deadline at most, and a passed deadline gets one try; PR #1231
// Copilot 4812087571). The caller keeps an unrecorded cgroup queued.
type NRICgroupProver interface {
	ProveNRICgroup(epoch, cgroup uint64, seq Seq, deadline time.Time) bool
}

// ProveNRICgroup asks every section whose pod gate takes it
// (NRICgroupProver), each bounded by deadline; true only when each of them
// recorded it.
func (s *SectionBackend) ProveNRICgroup(epoch, cgroup uint64, seq Seq, deadline time.Time) bool {
	ok := true
	for _, sec := range s.sections {
		if p, is := sec.backend.(NRICgroupProver); is {
			ok = p.ProveNRICgroup(epoch, cgroup, seq, deadline) && ok
		}
	}
	return ok
}

// AdoptedPendingReader is implemented by a pod gate that can read back a
// previous run's pending marks (Copilot #1176 4802130614): AdoptedPending
// reports whether a Strict one that this run does not hold is still on
// cgroupID (adopted after a restart, not yet retired: Synchronize's proof
// and a converged refresh's Settle drop it). An error means it cannot
// tell, and the caller refuses. cgroupID 0 (unresolved): false only when
// no such mark remains on the node, otherwise an error. It waits for the
// backend until deadline at most (a passed deadline: only when the backend
// is free), and reads memory and the previous runs' pinned binding maps.
type AdoptedPendingReader interface {
	AdoptedPending(cgroupID uint64, deadline time.Time) (strict bool, err error)
}

// ErrPinnedSetsKept marks an unavailable section whose previous runs'
// pinned sets were kept: their links may still enforce, a Strict pending
// mark included, and nothing of this run can read them.
var ErrPinnedSetsKept = errors.New("the pinned sets of the previous node-agent run are kept and may still enforce")

// SetCgroupWatermark sets the cgroup-ID watermark: no previous node-agent
// run can have marked a cgroup whose ID is above it (rev-a MEDIUM on #1176
// round 1; owner batch 17 follow-up). Call it once, before the start gate
// runs; 0 (the default) narrows nothing.
//
// Why that holds for the ID of node-agent's own container cgroup, which is
// what the service passes (Service.EnableNRIStartGate): a previous run
// writes a mark only on a cgroup that exists while it runs, and it stopped
// before this container's cgroup was created (the kubelet starts a
// restarted container only after the old one exited, and a DaemonSet
// update with maxSurge 0 creates the new pod only after the old one is
// gone). A cgroup v2 ID is the kernfs node ID, allocated in increasing
// order and never reused (on 64-bit), so every cgroup such a run could
// mark has a lower ID. A watermark that is too high only refuses more; one
// that is too low (a process moved into an older cgroup, or two
// node-agents on one node) would let a marked cgroup through, so the
// service passes the ID of the cgroup it reads node-agent's own process
// in, and nothing when it cannot read it or reads the root cgroup.
//
// Assumption (rev-b LOW-2): one node-agent per node, never two at once:
// the DaemonSet updates with maxSurge 0 (the old pod is gone before the
// new one is created). Restart survival assumes the same. With an overlap,
// the old run could mark a cgroup created after this run's watermark.
func (s *SectionBackend) SetCgroupWatermark(id uint64) {
	s.watermark.Store(id)
}

// AdoptedPending asks every section whose backend reads them back
// (AdoptedPendingReader): true when any has a Strict one on cgroupID; any
// error is an error (fail-closed). An unavailable section whose previous
// runs' pinned sets were kept (ErrPinnedSetsKept), or whose restart
// survival could not read them (an AdoptedPending error wrapping it),
// cannot tell: an error (Copilot #1176 4810415561, 4810415632), except for
// a cgroup above the watermark (SetCgroupWatermark), which no previous run
// can have marked: clear. Cgroup 0 (unresolved) and every cgroup at or
// below the watermark keep the error.
func (s *SectionBackend) AdoptedPending(cgroupID uint64, deadline time.Time) (bool, error) {
	w := s.watermark.Load()
	newer := w != 0 && cgroupID > w
	var errs []error
	strict := false
	for _, sec := range s.sections {
		if sec.backend == nil && errors.Is(sec.unavailable, ErrPinnedSetsKept) {
			if !newer {
				errs = append(errs, fmt.Errorf("%s: %w", sec.name, sec.unavailable))
			}
			continue
		}
		r, ok := sec.backend.(AdoptedPendingReader)
		if !ok {
			continue
		}
		found, err := r.AdoptedPending(cgroupID, deadline)
		if err != nil && !(newer && errors.Is(err, ErrPinnedSetsKept)) {
			errs = append(errs, fmt.Errorf("%s: %w", sec.name, err))
		}
		strict = strict || found
	}
	return strict, errors.Join(errs...)
}

// SetNRISyncSeq records in every section whose pod gate takes it the
// classification sequence of the Synchronize on epoch (NRISyncSequencer).
func (s *SectionBackend) SetNRISyncSeq(epoch uint64, seq Seq) {
	for _, sec := range s.sections {
		if gate, ok := sec.backend.(NRISyncSequencer); ok {
			gate.SetNRISyncSeq(epoch, seq)
		}
	}
}

// SetNRIDisconnected records in every section with a pod gate that the NRI
// plugin's connection epoch closed (PodGate.SetNRIDisconnected).
func (s *SectionBackend) SetNRIDisconnected(epoch uint64) {
	for _, sec := range s.sections {
		if gate, ok := sec.backend.(PodGate); ok {
			gate.SetNRIDisconnected(epoch)
		}
	}
}

// SetCgroupGone sets the cgroup-gone proof in every section with a pod gate
// (PodGate.SetCgroupGone).
// RetryExecCleanups uses it too: a pending exec cleanup of a container
// whose cgroup is proven gone is dropped.
func (s *SectionBackend) SetCgroupGone(gone func(cgroup uint64) bool) {
	s.mu.Lock()
	s.cgroupGone = gone
	s.mu.Unlock()
	for _, sec := range s.sections {
		if gate, ok := sec.backend.(PodGate); ok {
			gate.SetCgroupGone(gone)
		}
	}
}

// SetExecCleanupGone sets the proof, by binding, that a container's cgroup
// no longer exists, for RetryExecCleanups only (not the pod gates). It
// works without the start gate, which wires SetCgroupGone.
func (s *SectionBackend) SetExecCleanupGone(gone func(Binding) bool) {
	s.mu.Lock()
	s.bindingGone = gone
	s.mu.Unlock()
}

// UnmarkPod removes the pod's start gate binding from every available
// section with a pod gate (PodGate.UnmarkPod), whatever its plan.
func (s *SectionBackend) UnmarkPod(ctx context.Context, uid types.UID, cgroupID uint64, seq Seq) error {
	var errs []error
	for _, sec := range s.sections {
		if gate, err := sec.gate(); err == nil {
			errs = append(errs, gate.UnmarkPod(ctx, uid, cgroupID, seq))
		}
	}
	return errors.Join(errs...)
}

// SectionStarter is a section backend that reports whether one of its
// instance starts holds its lock (the node owners' Starting).
type SectionStarter interface {
	Starting() bool
}

var _ SectionStarter = (*SectionBackend)(nil)

// Starting reports whether any section's instance start holds that
// section's lock (SectionStarter): a caller with a work deadline refuses with
// ErrSectionStarting instead of waiting for it (the pod gate's write lock,
// Controller.BindStarting). It takes no lock.
func (s *SectionBackend) Starting() bool {
	for _, sec := range s.sections {
		if st, ok := sec.backend.(SectionStarter); ok && st.Starting() {
			return true
		}
	}
	return false
}

// BindsPods reports whether an available section backend can bind pod cgroups.
func (s *SectionBackend) BindsPods() bool {
	for _, sec := range s.sections {
		if _, ok := sec.backend.(PodBinder); ok && sec.unavailable == nil {
			return true
		}
	}
	return false
}

// SnapshotComplete is called after a refresh whose binding snapshot was
// complete. bindings is that snapshot: a failed binding that is no longer in
// it (its container is gone) stops holding its section back. Each section
// backend that observes snapshots is told (SnapshotObserver).
func (s *SectionBackend) SnapshotComplete(bindings []Binding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	present := make(map[string]bool, len(bindings))
	for _, b := range bindings {
		present[bindingKey(b)] = true
	}
	for _, sec := range s.sections {
		for k := range sec.failing {
			if !present[k] {
				delete(sec.failing, k)
			}
		}
		if observer, ok := sec.backend.(SnapshotObserver); ok {
			observer.SnapshotComplete()
		}
	}
}

// Settle passes a converged refresh to each section backend that settles. A
// section settles when every binding and pod binding of its own committed;
// a failing binding of another section, or a failed status write, does not
// hold it back.
func (s *SectionBackend) Settle(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for _, sec := range s.sections {
		if settler, ok := sec.backend.(Settler); ok && len(sec.failing) == 0 && !sec.podFailed {
			errs = append(errs, settler.Settle(ctx))
		}
	}
	return errors.Join(errs...)
}

// Adopted returns the adopted slots of every available section backend that
// reports them.
func (s *SectionBackend) Adopted() []AdoptedSlot {
	var out []AdoptedSlot
	for _, sec := range s.sections {
		if reporter, ok := sec.backend.(AdoptionReporter); ok && sec.unavailable == nil {
			out = append(out, reporter.Adopted()...)
		}
	}
	return out
}

// BoundPodPlans returns the plans bound to pod cgroups by every available
// section backend that reports them.
func (s *SectionBackend) BoundPodPlans() (confirmed, faulted []Plan) {
	for _, sec := range s.sections {
		if reporter, ok := sec.backend.(PodPlanReporter); ok && sec.unavailable == nil {
			c, f := reporter.BoundPodPlans()
			confirmed, faulted = append(confirmed, c...), append(faulted, f...)
		}
	}
	return confirmed, faulted
}

// RuntimeHelperStatus joins the runtime helper reports of the sections that
// have one (the arming sections). One unreadable count makes the total
// unknown.
func (s *SectionBackend) RuntimeHelperStatus() (enabled bool, plans []Plan, exempt uint64, err error) {
	var errs []error
	for _, sec := range s.sections {
		reporter, ok := sec.backend.(RuntimeHelperReporter)
		if !ok || sec.unavailable != nil {
			continue
		}
		on, p, n, e := reporter.RuntimeHelperStatus()
		if !on {
			continue
		}
		enabled, plans, exempt = true, append(plans, p...), exempt+n
		if e != nil {
			errs = append(errs, fmt.Errorf("%s: %w", sec.name, e))
		}
	}
	return enabled, plans, exempt, errors.Join(errs...)
}

// Exec returns the exec section backend.
func (s *SectionBackend) Exec() Backend { return s.exec }

// ExecPlan returns the plan that Replace gives the exec backend for plan,
// with its own revision (empty when no policy reaches exec). The exec restart
// fence classifies and hands over exactly this plan.
func (s *SectionBackend) ExecPlan(plan Plan) Plan {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.split(plan).exec
}

// sectionRevision is the revision of one section of a plan (part selects
// it): a section compiler reads each policy's identity, mode and section,
// so it digests those, with Generation zeroed (an edit of another section
// must not change this revision), sorted by UID. "" when no policy has the
// section. split and SectionDigest use it.
func sectionRevision(policies []CompiledPolicy, part func(CompiledPolicy) any) string {
	type sectionPart struct {
		Identity PolicyIdentity
		Mode     api.PolicyMode
		Section  any
	}
	var parts []sectionPart
	for _, p := range policies {
		if section := part(p); section != nil {
			id := p.Identity
			id.Generation = 0
			parts = append(parts, sectionPart{id, p.Mode, section})
		}
	}
	if len(parts) == 0 {
		return ""
	}
	sort.Slice(parts, func(a, b int) bool { return parts[a].Identity.UID < parts[b].Identity.UID })
	return digest(parts)
}

func (s *SectionBackend) split(plan Plan) sectionPlans {
	out := s.splitPlan(plan)
	out.exec.ExecClassChange = plan.ExecClassChange && out.exec.Revision != ""
	return out
}

// ExecModeSwitchSupported is the exec backend's (ExecModeSwitcher).
func (s *SectionBackend) ExecModeSwitchSupported() bool {
	switcher, ok := s.exec.(ExecModeSwitcher)
	return ok && switcher.ExecModeSwitchSupported()
}

func (s *SectionBackend) splitPlan(plan Plan) sectionPlans {
	out := s.normalize(sectionPlans{revision: plan.Revision})
	found := false
	for i, sec := range s.sections {
		for _, p := range plan.Policies {
			if sec.part(p) != nil {
				out.other[i].Policies = append(out.other[i].Policies, p)
			}
		}
		if len(out.other[i].Policies) == 0 {
			continue
		}
		found = true
		out.other[i].Revision = sectionRevision(out.other[i].Policies, sec.part)
	}
	if !found {
		out.exec = plan
		// Only exec policies reach exec: a policy with no section, or with
		// only http, would be merged into the binding's exec policy
		// (igbackend mergeFull) and change its revision for nothing.
		if exec := execPolicies(plan); len(exec) != len(plan.Policies) {
			out.exec.Policies, out.exec.Revision = exec, ""
			if len(exec) > 0 {
				out.exec.Revision = digest(exec)
			}
		}
		return out
	}
	shared := false
	for _, p := range plan.Policies {
		if p.carriesExec() && s.hasOtherSection(p) {
			shared = true
		}
	}
	if !shared {
		// No policy object carries exec and another section: the exec plan is
		// the plan of the exec policies, with the revision the controller
		// gives that plan alone. Adding or removing a privilege, network or
		// http-only policy then keeps the exec revision, so exec does not
		// restart.
		out.exec.Policies = execPolicies(plan)
		if len(out.exec.Policies) > 0 {
			out.exec.Revision = digest(out.exec.Policies)
		}
		return out
	}
	type execPart struct {
		Identity PolicyIdentity
		Mode     api.PolicyMode
		RootRole string
		Exec     api.ExecSection
	}
	var execParts []execPart
	for _, p := range plan.Policies {
		if !p.carriesExec() {
			continue
		}
		e := p
		for _, sec := range s.sections {
			sec.strip(&e)
		}
		out.exec.Policies = append(out.exec.Policies, e)
		execParts = append(execParts, execPart{p.Identity, p.Mode, p.RootRole, p.Exec})
	}
	if len(execParts) > 0 {
		out.exec.Revision = digest(execParts)
	}
	return out
}

// hasOtherSection reports whether a policy has a section other than exec.
func (s *SectionBackend) hasOtherSection(p CompiledPolicy) bool {
	for _, sec := range s.sections {
		if sec.part(p) != nil {
			return true
		}
	}
	return false
}

type sectionResult struct {
	committed, unconfirmed, ioUringHeld bool
	// mappingsNotEnforceable: the exec section runs without the
	// executable-mapping gate (ReplaceResult.ExecMappingsNotEnforceable).
	mappingsNotEnforceable bool
	err                    error
}

// apply moves one section from old to want.
func apply(ctx context.Context, backend Backend, binding Binding, old, want Plan) sectionResult {
	switch {
	case want.Revision == old.Revision:
		if want.Revision == "" {
			return sectionResult{committed: true}
		}
		fallthrough // same plan: retry cleanup and confirm protection
	case want.Revision != "":
		r, err := backend.Replace(ctx, binding, want)
		committed := r.Committed && r.ActiveRevision == want.Revision
		if !committed && err == nil {
			err = fmt.Errorf("replace not committed")
		}
		return sectionResult{committed, r.ProtectionUnconfirmed, r.IoUringHeld, r.ExecMappingsNotEnforceable, err}
	default:
		r, err := backend.Withdraw(ctx, binding)
		if !r.Committed && err == nil {
			err = fmt.Errorf("withdraw not committed")
		}
		return sectionResult{r.Committed, r.ProtectionUnconfirmed, false, false, err}
	}
}

func (s *SectionBackend) Replace(ctx context.Context, binding Binding, plan Plan) (ReplaceResult, error) {
	r, _, err := s.replace(ctx, binding, plan, nil)
	return r, err
}

// ExecSectionResult is the exec section's own outcome of a SectionBackend
// call. The exec restart fence acts on it, never on the other sections: a
// failing network section does not refence a committed exec section.
type ExecSectionResult struct {
	// Held: exec was held; the exec backend was not called and keeps its
	// last-good plan, which nothing attests now.
	Held bool
	// Committed: the exec backend runs the wanted exec plan.
	Committed bool
	// Unconfirmed: the exec backend reported its protection unconfirmed.
	Unconfirmed bool
	// FencePending: set by the controller, not the backend: the exec
	// section committed but its fence step (ExecFence.VerifyAndMove) did
	// not succeed.
	FencePending bool
	// WeakenPending: set by the controller: the fence step left only the
	// weaken of a committed Strict to Audit switch (ExecFenceWeakenPendingError).
	WeakenPending bool
	// Published: how long the exec backend call took: the other sections'
	// work, the fence and attestation steps are not in it. Set by
	// SectionBackend around its exec call, by the controller for a plain
	// backend.
	Published time.Duration
}

// ReplaceExec is Replace that also returns the exec section's own outcome.
// With held (not nil: says why), exec must not change: the exec backend is
// not called and keeps its last-good plan, which is then unconfirmed. The
// other sections move as in Replace, so the binding commits only in part,
// never confirmed, while exec is involved.
func (s *SectionBackend) ReplaceExec(ctx context.Context, binding Binding, plan Plan, held error) (ReplaceResult, ExecSectionResult, error) {
	return s.replace(ctx, binding, plan, held)
}

func (s *SectionBackend) replace(ctx context.Context, binding Binding, plan Plan, held error) (ReplaceResult, ExecSectionResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := bindingKey(binding)
	s.touchExecCleanup(k) // every Replace runs exec or holds it
	old := s.withFailing(k, s.normalize(s.active[k]))
	want := s.split(plan)
	// A partial commit (revision "") stays unconfirmed until a Replace
	// moves every section.
	_, exists := s.active[k]
	partial := exists && old.revision == ""
	// Exec runs the plan itself only when every policy carries exec; a
	// policy without exec (http only) leaves exec a smaller plan, which the
	// path below gives it.
	// A pending exec cleanup (execCleanup) needs no Withdraw here: the exec
	// backend's Replace finishes it first and commits only when it succeeds
	// (igbackend.FullBackend.Replace runs stop on a retiring record), so a
	// committed Replace replaces the entry and its flag.
	if old.execOnly() && want.execOnly() && want.exec.Revision == plan.Revision {
		s.track(k, make([]bool, len(s.sections))) // no section is involved
		if held != nil {
			return ReplaceResult{ProtectionUnconfirmed: exists}, ExecSectionResult{Held: true}, fmt.Errorf("exec section: %w", held)
		}
		start := s.clock()
		r, err := s.exec.Replace(ctx, binding, plan)
		exec := ExecSectionResult{Committed: r.Committed && r.ActiveRevision == plan.Revision, Unconfirmed: r.ProtectionUnconfirmed, Published: s.clock().Sub(start)}
		if r.Committed {
			want.execMappingsNotEnforceable = r.ExecMappingsNotEnforceable
			s.active[k] = want
		} else {
			r.ProtectionUnconfirmed = r.ProtectionUnconfirmed || partial
		}
		return r, exec, err
	}
	// Each section moves on its own. A section that fails (unavailable, a
	// refused exec plan, a slot that does not fit, a failed bind) stays on
	// its last-good plan, and its error names it; it never blocks another
	// section. The binding attests only when every section runs the desired
	// plan. Known limit: when the new plan moves a deny from one section to
	// another (a privilege rule that only audits a mount, under a Strict file
	// section whose root barrier denies it), a failure of the receiving
	// section leaves the call allowed until a retry; status reports the
	// binding unconfirmed meanwhile.
	next := old
	next.other, next.cleanup = append([]Plan(nil), old.other...), append([]bool(nil), old.cleanup...)
	unconfirmed, moved, ioUringHeld := false, false, false
	othersUnconfirmed := false // a section other than exec
	var failed, errs []error
	var exec ExecSectionResult
	skip := make([]bool, len(s.sections))
	sectionFailed := make([]bool, len(s.sections))
	defer func() { s.track(k, sectionFailed) }()
	for i, sec := range s.sections {
		if sec.backend == nil && want.other[i].Revision != "" {
			skip[i] = true
			failed = append(failed, sec.unavailable)
		}
	}
	// Prepare first: a section's slot is ready before exec commits, so its
	// live bind below is a map write.
	for i, sec := range s.sections {
		preparer, ok := sec.backend.(ReplacePreparer)
		if skip[i] || !ok || want.other[i].Revision == "" || want.other[i].Revision == old.other[i].Revision {
			continue
		}
		if err := preparer.PrepareReplace(ctx, binding, want.other[i]); err != nil {
			skip[i], sectionFailed[i] = true, true
			failed = append(failed, fmt.Errorf("%s section: %w", sec.name, err))
		}
	}
	// A removed section is withdrawn first: also when its last call for this
	// container failed (no committed plan, but the section may hold its
	// desired plan, and a reserved slot).
	for i, sec := range s.sections {
		oldPlan := old.other[i]
		if old.cleanup[i] && oldPlan.Revision == "" {
			oldPlan.Revision = "cleanup" // forces a Withdraw retry
		}
		if sec.backend == nil || want.other[i].Revision != "" || oldPlan.Revision == "" {
			continue
		}
		skip[i] = true // done here
		r := apply(ctx, sec.backend, binding, oldPlan, want.other[i])
		unconfirmed = unconfirmed || r.unconfirmed
		othersUnconfirmed = othersUnconfirmed || r.unconfirmed
		if !r.committed {
			sectionFailed[i] = true
			failed = append(failed, fmt.Errorf("%s section: %w", sec.name, r.err))
			continue
		}
		moved = moved || old.other[i].Revision != ""
		next.other[i], next.cleanup[i] = Plan{}, r.err != nil
		errs = append(errs, r.err)
	}
	oldExec := old.exec
	if old.execCleanup && oldExec.Revision == "" {
		oldExec.Revision = "cleanup" // forces a Withdraw retry
	}
	if held != nil && (oldExec.Revision != "" || want.exec.Revision != "") {
		// Exec keeps its last-good plan, which nothing attests now.
		unconfirmed = unconfirmed || oldExec.Revision != ""
		failed = append(failed, fmt.Errorf("exec section: %w", held))
		exec.Held = true
	} else {
		start := s.clock()
		e := apply(ctx, s.exec, binding, oldExec, want.exec)
		if oldExec.Revision != "" || want.exec.Revision != "" {
			// No exec plan before or after (noExec): no exec call, so
			// nothing was published (zero).
			exec.Published = s.clock().Sub(start)
		}
		exec.Committed, exec.Unconfirmed = e.committed, e.unconfirmed
		unconfirmed = unconfirmed || e.unconfirmed
		if e.committed {
			moved = moved || want.exec.Revision != old.exec.Revision
			next.exec = want.exec
			// A committed exec plan proves an earlier cleanup finished: the
			// exec backend's Replace runs it first (FullBackend's stop on a
			// retiring record) and does not commit when it fails.
			next.execCleanup = want.exec.Revision == "" && e.err != nil
			next.execMappingsNotEnforceable = e.mappingsNotEnforceable
			errs = append(errs, e.err)
		} else {
			failed = append(failed, fmt.Errorf("exec section: %w", e.err))
		}
	}
	for i, sec := range s.sections {
		if sec.backend == nil || skip[i] {
			continue
		}
		oldPlan := old.other[i]
		if old.cleanup[i] && oldPlan.Revision == "" {
			oldPlan.Revision = "cleanup" // forces a Withdraw retry
		}
		r := apply(ctx, sec.backend, binding, oldPlan, want.other[i])
		unconfirmed = unconfirmed || r.unconfirmed
		othersUnconfirmed = othersUnconfirmed || r.unconfirmed
		ioUringHeld = ioUringHeld || r.ioUringHeld
		if !r.committed {
			sectionFailed[i] = true
			failed = append(failed, fmt.Errorf("%s section: %w", sec.name, r.err))
			continue
		}
		moved = moved || want.other[i].Revision != old.other[i].Revision
		next.other[i] = want.other[i]
		next.cleanup[i] = want.other[i].Revision == "" && r.err != nil
		errs = append(errs, r.err)
	}
	if len(failed) == 0 {
		next.revision = want.revision
		s.active[k] = next
		return ReplaceResult{Committed: true, ActiveRevision: plan.Revision, ProtectionUnconfirmed: unconfirmed, IoUringHeld: ioUringHeld, ExecMappingsNotEnforceable: next.execMappingsNotEnforceable, OtherSectionsUnconfirmed: othersUnconfirmed}, exec, errors.Join(errs...)
	}
	err := errors.Join(append(failed, errs...)...)
	if !moved {
		// Nothing moved: the binding keeps its last-good plan (a new
		// binding keeps none).
		if exists {
			next.revision = old.revision
			s.active[k] = next
		}
		return ReplaceResult{ProtectionUnconfirmed: unconfirmed || partial, OtherSectionsUnconfirmed: othersUnconfirmed}, exec, err
	}
	// In part: the sections that moved enforce the desired plan, the others
	// their last-good plan. Committed, so the caller owns (and later
	// withdraws) the binding, but never confirmed.
	next.revision = "" // Attest fails until every section runs the desired plan
	s.active[k] = next
	return ReplaceResult{Committed: true, ActiveRevision: plan.Revision, ProtectionUnconfirmed: true, IoUringHeld: ioUringHeld, ExecMappingsNotEnforceable: next.execMappingsNotEnforceable, OtherSectionsUnconfirmed: othersUnconfirmed}, exec, err
}

// AttestExec attests, read-only, the exec section's active plan for the
// binding. Nil when exec has no plan for it: there is no exec route.
func (s *SectionBackend) AttestExec(ctx context.Context, binding Binding) error {
	s.mu.Lock()
	plans, ok := s.active[bindingKey(binding)]
	s.mu.Unlock()
	plans = s.normalize(plans)
	if !ok || plans.exec.Revision == "" {
		return nil
	}
	a, isAttester := s.exec.(ProtectionAttester)
	if !isAttester {
		return fmt.Errorf("exec backend cannot attest")
	}
	return a.Attest(ctx, binding, plans.exec.Revision)
}

// OwnsExec reports whether the exec section runs a plan for the binding in
// this process (committed by this backend, not inherited).
func (s *SectionBackend) OwnsExec(binding Binding) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	plans, ok := s.active[bindingKey(binding)]
	return ok && s.normalize(plans).exec.Revision != ""
}

// WithdrawExec withdraws only the exec section of the binding, also an exec
// route this backend does not track (inherited): the other sections keep
// their plans and are never withdrawn. The binding's plan then runs only in
// part until the next Replace moves every section.
func (s *SectionBackend) WithdrawExec(ctx context.Context, binding Binding) (WithdrawResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := bindingKey(binding)
	s.touchExecCleanup(k) // an attempt, also when it does not commit
	r, err := s.exec.Withdraw(ctx, binding)
	if !r.Committed {
		if err == nil {
			err = fmt.Errorf("exec section: withdraw not committed")
		}
		return r, err
	}
	// A cleanup error stays pending (execCleanup): the binding's next
	// Replace or Withdraw retries it, Attest refuses until then, and
	// RetryExecCleanups retries it when the caller drops the binding.
	old, exists := s.active[k]
	old = s.normalize(old)
	switch {
	case err != nil:
		old.exec, old.revision, old.execMappingsNotEnforceable, old.execCleanup = Plan{}, "", false, true
		s.active[k] = old
		if s.execCleanups == nil {
			s.execCleanups = map[string]execCleanup{}
		}
		s.execCleanups[k] = execCleanup{binding: binding, touched: true}
	case !exists:
	case old.execOnly():
		delete(s.active, k)
	default:
		old.exec, old.revision, old.execMappingsNotEnforceable, old.execCleanup = Plan{}, "", false, false
		s.active[k] = old
	}
	return r, err
}

// execCleanupGone: a proof says the binding's container cgroup is gone.
// Runs under mu.
func (s *SectionBackend) execCleanupGone(b Binding) bool {
	if s.bindingGone != nil && s.bindingGone(b) {
		return true
	}
	return s.cgroupGone != nil && b.CgroupID != 0 && s.cgroupGone(b.CgroupID)
}

// RetryExecCleanups retries the exec cleanup of each binding whose
// WithdrawExec committed with a cleanup error and that still has it pending
// with no exec plan. It never withdraws a binding that runs an exec plan:
// that entry is dropped, as is one whose cleanup a Replace or Withdraw
// finished. A binding that another call ran or held since the last
// RetryExecCleanups is skipped once, reported as pending; one still
// pending after a failed retry stays until its container's cgroup is
// proven gone (SetExecCleanupGone or SetCgroupGone): then the entry is
// dropped without a retry, as is an exec-only record, so a cleanup that
// never succeeds does not fail every reconcile for the life of the node;
// an exec backend that is a RetiredRetrier keeps retrying its own record
// (RetryRetired, called at the end of every sweep). A container that is
// only unselected (no policy, no hold) is not gone: it keeps being
// retried. Without a proof nothing is dropped.
//
// held reports a binding whose exec must not change this reconcile (its
// exec fence census was not committed; nil: none): its entry is reported
// as pending and not retried, and the exec backend's own retry
// (RetiredRetrier) skips its record too.
func (s *SectionBackend) RetryExecCleanups(ctx context.Context, held func(Binding) bool) error {
	if held == nil {
		held = func(Binding) bool { return false }
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for k, pending := range s.execCleanups {
		plans, ok := s.active[k]
		if !ok || !plans.execCleanup || plans.exec.Revision != "" {
			delete(s.execCleanups, k)
			continue
		}
		if s.execCleanupGone(pending.binding) {
			// The exec backend's record of the gone container is its own
			// to retry (RetiredRetrier, below); one with other sections
			// stays: the controller's Withdraw of the gone binding retries
			// it.
			delete(s.execCleanups, k)
			if plans = s.normalize(plans); plans.execOnly() {
				delete(s.active, k)
			}
			continue
		}
		if held(pending.binding) {
			// The call this sweep follows was held too: it counts as the
			// skip, so the first unheld sweep retries.
			pending.touched = false
			s.execCleanups[k] = pending
			errs = append(errs, fmt.Errorf("exec section: container %s: cleanup of the withdrawn exec route is pending (exec held)", pending.binding.ContainerID))
			continue
		}
		if pending.touched {
			pending.touched = false
			s.execCleanups[k] = pending
			errs = append(errs, fmt.Errorf("exec section: container %s: cleanup of the withdrawn exec route is pending", pending.binding.ContainerID))
			continue
		}
		r, err := s.exec.Withdraw(ctx, pending.binding)
		if r.Committed && err == nil {
			delete(s.execCleanups, k)
			plans = s.normalize(plans)
			plans.execCleanup = false
			if plans.execOnly() {
				delete(s.active, k)
			} else {
				s.active[k] = plans
			}
			continue
		}
		if err == nil {
			err = fmt.Errorf("withdraw not committed")
		}
		errs = append(errs, fmt.Errorf("exec section: container %s: cleanup of the withdrawn exec route: %w", pending.binding.ContainerID, err))
	}
	if r, ok := s.exec.(RetiredRetrier); ok {
		r.RetryRetired(ctx, held)
	}
	return errors.Join(errs...)
}

// RetiredRetrier is an exec backend that owns the retry of its withdrawn
// records whose cleanup failed (igbackend.FullBackend: a record with no
// attached route left, such as a lease whose Close failed, keeps its
// reservation until its stop succeeds), also after the section
// backend forgot the binding. RetryExecCleanups calls it once per sweep,
// with the sweep's held check: a record of a held binding is not stopped.
// It reports its own failures.
type RetiredRetrier interface {
	RetryRetired(ctx context.Context, held func(Binding) bool)
}

func (s *SectionBackend) Withdraw(ctx context.Context, binding Binding) (WithdrawResult, error) {
	return s.withdraw(ctx, binding, nil)
}

// WithdrawHoldingExec is Withdraw while exec must not change (held says why):
// the exec backend is not called and keeps its last-good plan, unconfirmed,
// so the withdrawal commits only when exec has no plan for the binding.
func (s *SectionBackend) WithdrawHoldingExec(ctx context.Context, binding Binding, held error) (WithdrawResult, error) {
	if held == nil {
		return WithdrawResult{}, fmt.Errorf("exec hold requires a reason")
	}
	return s.withdraw(ctx, binding, held)
}

func (s *SectionBackend) withdraw(ctx context.Context, binding Binding, held error) (WithdrawResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := bindingKey(binding)
	s.touchExecCleanup(k) // runs exec, holds it, or the binding has no exec state
	old := s.withFailing(k, s.normalize(s.active[k]))
	if old.execOnly() {
		s.track(k, make([]bool, len(s.sections))) // no section is involved
		if held != nil {
			return WithdrawResult{ProtectionUnconfirmed: old.exec.Revision != "" || old.execCleanup}, fmt.Errorf("exec section: %w", held)
		}
		r, err := s.exec.Withdraw(ctx, binding)
		switch {
		case r.Committed && err != nil:
			s.active[k] = s.normalize(sectionPlans{execCleanup: true}) // retried by the next call
		case r.Committed:
			delete(s.active, k)
		}
		return r, err
	}
	e, eerr := WithdrawResult{Committed: true}, error(nil)
	if held != nil && (old.exec.Revision != "" || old.execCleanup) {
		e, eerr = WithdrawResult{ProtectionUnconfirmed: true}, fmt.Errorf("exec section: %w", held)
	} else if held == nil {
		e, eerr = s.exec.Withdraw(ctx, binding)
	}
	result := WithdrawResult{Committed: e.Committed, ProtectionUnconfirmed: e.ProtectionUnconfirmed}
	errs := []error{eerr}
	left := s.normalize(sectionPlans{})
	someCommitted, cleanup := e.Committed, false
	switch {
	case !e.Committed:
		left.exec, left.execMappingsNotEnforceable, left.execCleanup = old.exec, old.execMappingsNotEnforceable, old.execCleanup
	case eerr != nil:
		left.execCleanup, cleanup = true, true
	}
	sectionFailed := make([]bool, len(s.sections))
	defer func() { s.track(k, sectionFailed) }()
	for i, sec := range s.sections {
		if sec.backend == nil || (old.other[i].Revision == "" && !old.cleanup[i]) {
			continue
		}
		r, err := sec.backend.Withdraw(ctx, binding)
		errs = append(errs, err)
		result.Committed = result.Committed && r.Committed
		result.ProtectionUnconfirmed = result.ProtectionUnconfirmed || r.ProtectionUnconfirmed
		someCommitted = someCommitted || r.Committed
		switch {
		case r.Committed && err != nil:
			left.cleanup[i], cleanup = true, true
		case !r.Committed:
			left.other[i], left.cleanup[i] = old.other[i], old.cleanup[i]
			sectionFailed[i] = true
		}
	}
	// One section removed and another not: the old protection is gone.
	result.ProtectionUnconfirmed = result.ProtectionUnconfirmed || (someCommitted && !result.Committed)
	switch {
	case result.Committed && !cleanup:
		delete(s.active, k)
	case someCommitted:
		s.active[k] = left
	}
	return result, errors.Join(errs...)
}

// Attest checks each section that is active for the binding.
func (s *SectionBackend) Attest(ctx context.Context, binding Binding, revision string) error {
	s.mu.Lock()
	plans, ok := s.active[bindingKey(binding)]
	s.mu.Unlock()
	plans = s.normalize(plans)
	if !ok || (plans.execOnly() && plans.exec.Revision == plans.revision && !plans.execCleanup) {
		if a, isAttester := s.exec.(ProtectionAttester); isAttester {
			return a.Attest(ctx, binding, revision)
		}
		return fmt.Errorf("exec backend cannot attest")
	}
	if plans.revision != revision {
		return fmt.Errorf("revision %q is not active", revision)
	}
	if plans.execCleanup {
		return fmt.Errorf("exec section: cleanup of the withdrawn exec route is pending")
	}
	var errs []error
	check := func(backend Backend, plan Plan) {
		if plan.Revision == "" {
			return
		}
		a, isAttester := backend.(ProtectionAttester)
		if !isAttester {
			errs = append(errs, fmt.Errorf("backend cannot attest"))
			return
		}
		errs = append(errs, a.Attest(ctx, binding, plan.Revision))
	}
	check(s.exec, plans.exec)
	for i, sec := range s.sections {
		check(sec.backend, plans.other[i])
	}
	return errors.Join(errs...)
}

func (s *SectionBackend) Close(ctx context.Context) error {
	var errs []error
	backends := []Backend{s.exec}
	for _, sec := range s.sections {
		backends = append(backends, sec.backend)
	}
	for _, backend := range backends {
		if c, ok := backend.(interface{ Close(context.Context) error }); ok {
			errs = append(errs, c.Close(ctx))
		}
	}
	return errors.Join(errs...)
}

// SampleRates samples the reporting counters of every section that has them.
func (s *SectionBackend) SampleRates(now time.Time) {
	for _, sec := range s.sections {
		if r, ok := sec.backend.(RateReporter); ok && sec.unavailable == nil {
			r.SampleRates(now)
		}
	}
}

// PolicyRates joins the reports of the sections that have the policy in a
// slot: Degraded or NotReady when any is, Unknown when any is; the suppressed
// verdicts add up.
func (s *SectionBackend) PolicyRates(uid types.UID, now time.Time) (RateReport, bool) {
	var joined RateReport
	var unknown []error
	var messages, notes, lossUnknown []string
	found := false
	for _, sec := range s.sections {
		r, ok := sec.backend.(RateReporter)
		if !ok || sec.unavailable != nil {
			continue
		}
		rep, ok := r.PolicyRates(uid, now)
		if !ok {
			continue
		}
		found = true
		joined.Degraded = joined.Degraded || rep.Degraded
		joined.NotReady = joined.NotReady || rep.NotReady
		if rep.Unknown != nil {
			unknown = append(unknown, rep.Unknown)
		}
		messages = append(messages, rep.Message)
		if rep.Suppressed > 0 {
			joined.Suppressed += rep.Suppressed
			joined.SummaryOverflow += rep.SummaryOverflow
			notes = append(notes, rep.SuppressedNote)
		}
		if rep.SuppressedUnknown != "" {
			lossUnknown = append(lossUnknown, rep.SuppressedUnknown)
		}
	}
	joined.Unknown = errors.Join(unknown...)
	joined.Message = strings.Join(messages, "; ")
	joined.SuppressedNote = strings.Join(notes, ", ")
	joined.SuppressedUnknown = strings.Join(lossUnknown, ", ")
	return joined, found
}

// ExecRootStatus is the exec backend's ExecRootReporter, if it has one.
func (s *SectionBackend) ExecRootStatus(uid types.UID) (ExecRootReport, bool) {
	if r, ok := s.exec.(ExecRootReporter); ok {
		return r.ExecRootStatus(uid)
	}
	return ExecRootReport{}, false
}

// RestartSurvival lists, per section with restart survival on, whether its
// enforcement survives a node-agent restart. Exec enforcement is not pinned:
// it is listed as not surviving whenever the slot sections are.
func (s *SectionBackend) RestartSurvival() []SectionRestart {
	var out []SectionRestart
	for _, sec := range s.sections {
		if r, ok := sec.backend.(RestartReporter); ok && sec.unavailable == nil {
			if st, ok := r.RestartStatus(); ok {
				out = append(out, st)
			}
		}
	}
	if len(out) > 0 {
		out = append(out, SectionRestart{Section: "exec", Err: errExecNotPinned})
	}
	return out
}

// errExecNotPinned: exec enforcement is not pinned, so a node-agent restart
// stops it until the new node-agent binds again.
var errExecNotPinned = errors.New("exec enforcement is not pinned: it stops during a node-agent restart until the new node-agent binds")

// ExecStrictEligibility is the exec backend's (ExecStrictEligibilityReader).
func (s *SectionBackend) ExecStrictEligibility(ctx context.Context, b Binding) (ExecStrictCensus, error) {
	reader, ok := s.exec.(ExecStrictEligibilityReader)
	if !ok {
		return ExecStrictCensus{}, errors.New("the exec backend reads no class-change census")
	}
	return reader.ExecStrictEligibility(ctx, b)
}
