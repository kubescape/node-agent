package integration

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/containerd/nri/pkg/api"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/utils/host"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	sandboxapi "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
)

// nriSyncer is the backend's NRI sync state (sandboxpolicy.PodGate).
type nriSyncer interface {
	SetNRISynced(epoch uint64, proven map[uint64]bool)
	SetNRIDisconnected(epoch uint64)
}

// reclassifyBudget bounds one refresh's reclassification of the
// unbound marked pods (nriGate.reclassifyUnbound).
const reclassifyBudget = 5 * time.Second

// reclassifyBackoffMin and reclassifyBackoffMax bound the delay before a
// pod whose reclassification keeps failing at one sequence is tried again
// (nriGate.reclassifyUnbound; S5 review v4 V4-2).
const (
	reclassifyBackoffMin = 5 * time.Second
	reclassifyBackoffMax = 60 * time.Second
)

// nriGate is startgate.Gate on the service: the classification snapshot with
// the node's informers, the pod cgroup resolver and the pod gate (S5).
type nriGate struct {
	s        *Service
	gate     *podGate
	sync     nriSyncer
	procRoot string
	source   sandboxpolicy.PodSource
	resolve  func(podSandbox) (string, uint64, error)
	// cgroupTasks is Service.podCgroupTasks (OnlyPauseTasks).
	cgroupTasks func(path string, id uint64) ([]cgroupProcs, error)
	// cgroupCensus is Service.podCgroupCensus (NoLiveTasks).
	cgroupCensus func(path string, id uint64) ([]cgroupProcs, error)
	// alive reports whether a host PID's process exists (pidfd_open;
	// replaced in tests). restartSurvival reports whether restart survival
	// is on (RestartPinRoot; replaced in tests).
	alive           func(pid uint32) bool
	restartSurvival func() bool
	// lifetimeLock takes or confirms the lifetime lock (L2,
	// Service.agentLock; replaced in tests).
	lifetimeLock func() error
	// now is the reclassification backoff's clock (replaced in tests).
	now func() time.Time

	// payloads are the NRI payloads of the marked pods, for the
	// reclassification of pods the API path never lists (S3 review v1
	// LOW 7). Released pods are dropped, and so are pods whose gate entry
	// prune removed (reclassifyUnbound). mu is taken before gate.podMu
	// when both are held.
	mu       sync.Mutex
	payloads map[types.UID]nriPayload
	// mayStrict are, per pod and section, the sequences of the Strict
	// plans a mark was sent for (only the maximal ones) that no accepted
	// write has been proven to replace: the backend may hold a Strict
	// record even when the gate entry's plan is Audit, since JoinAndMark
	// records its plan before its MarkPod job runs and keeps it when the
	// job fails or is refused as stale (round 3d). HeldMarkStrict answers
	// Strict while any is left. A section's sequences go when a write at a
	// strictly newer sequence than each of them is accepted (an Audit mark
	// of that section, or an unmark of the pod): a Strict job run after it
	// at an older sequence is refused, so the order of the jobs does not
	// matter. A release, or prune, drops the pod. Under mu.
	mayStrict map[types.UID]map[string][]sandboxpolicy.Seq
	// batchStrict are, per pod and section, the sequences of the Strict
	// plans a refresh's BindPodsAt sent (only the maximal ones), noted
	// before the write for every pod of the batch, tracked or not (rev-a
	// round 7 LOW 1 and 2: a pod may join, or be released and join again,
	// while the write runs). HeldMarkStrict counts them as mayStrict, and
	// they clear by the same rule (clearStrictLocked); a release keeps them
	// (the API path binds the pod again whatever its sandboxes), and a pod
	// the gate does not track is forgotten once a batch no longer has it
	// and gate.sent holds no binding of it.
	// Under mu.
	batchStrict map[types.UID]map[string][]sandboxpolicy.Seq
	// meta orders the drops of a pod's payload and mayStrict against its
	// marks (Copilot #1176 4796599256; round 3d review LOW 1 and 2): a
	// mark is in flight from before it notes or joins until it returns,
	// and every mark and payload store moves the pod's generation. An
	// unmark drops the payload only when no mark started or stored since
	// it began and none is in flight; a release or prune drops the pod's
	// metadata only when no mark is in flight, deciding under mu and podMu
	// together. Under mu.
	meta map[types.UID]*nriPodMeta
	// lastGen is the node-wide generation counter: every pod generation
	// is a new value of it, so a pod's generation never comes back after
	// its meta is dropped and recreated (no ABA; rev-a round 5 HIGH).
	lastGen uint64
	// unmarked, when set, runs after an Unmark's gate write succeeded and
	// before its metadata update (tests).
	unmarked func(uid types.UID)
	// syncEpoch is the epoch of the last completed Synchronize
	// (SetNRISynced), and reprove the pod cgroups to prove for a completed
	// Synchronize after it (ReproveCgroup), by cgroup ID. An entry goes
	// once proven, once its pod has no gate entry (prune), or once it is
	// not of syncEpoch (a later Synchronize proved what it could). Under
	// mu.
	syncEpoch  uint64
	reprove    map[uint64]reproveItem
	reproveGen uint64
	// reproveAfter is the cgroup reproveHeld tried last: the next pass
	// starts after it, so one slow lookup cannot hold the rest of the
	// queue back (PR #1231 Copilot 4811942065). Under mu.
	reproveAfter uint64
}

// reproveItem is a pod cgroup to prove again: the Synchronize it is for,
// and the pod to classify.
type reproveItem struct {
	epoch uint64
	pod   sandboxpolicy.NRIPod
	// gen tells a queued item from a later one for the same cgroup.
	gen uint64
}

// bumpLocked gives m a new generation. Runs under mu.
func (n *nriGate) bumpLocked(m *nriPodMeta) {
	n.lastGen++
	m.gen = n.lastGen
}

// nriPodMeta is a pod's mark generation and its marks in flight.
type nriPodMeta struct {
	gen      uint64
	inFlight int
}

// metaLocked returns uid's meta, created. Runs under mu.
func (n *nriGate) metaLocked(uid types.UID) *nriPodMeta {
	if n.meta == nil {
		n.meta = map[types.UID]*nriPodMeta{}
	}
	m := n.meta[uid]
	if m == nil {
		m = &nriPodMeta{}
		n.meta[uid] = m
	}
	return m
}

// dropPodLocked forgets uid's payload, Strict notes and meta, unless a
// mark is in flight. Runs under mu.
func (n *nriGate) dropPodLocked(uid types.UID) {
	if m := n.meta[uid]; m != nil && m.inFlight > 0 {
		return
	}
	delete(n.payloads, uid)
	delete(n.mayStrict, uid)
	delete(n.meta, uid)
}

// noteStrictLocked records that a Strict plan of section was sent for uid
// at seq. Runs under mu.
func (n *nriGate) noteStrictLocked(uid types.UID, section string, seq sandboxpolicy.Seq) {
	if n.mayStrict == nil {
		n.mayStrict = map[types.UID]map[string][]sandboxpolicy.Seq{}
	}
	noteSeq(n.mayStrict, uid, section, seq)
}

// noteSeq adds seq to m[uid][section], keeping only the maximal
// sequences: a write newer than seq is newer than any it is newer than.
func noteSeq(m map[types.UID]map[string][]sandboxpolicy.Seq, uid types.UID, section string, seq sandboxpolicy.Seq) {
	if m[uid] == nil {
		m[uid] = map[string][]sandboxpolicy.Seq{}
	}
	kept := []sandboxpolicy.Seq{seq}
	for _, old := range m[uid][section] {
		if o := seq.Compare(old); o != sandboxpolicy.SeqNewer && o != sandboxpolicy.SeqEqual {
			kept = append(kept, old)
		}
	}
	m[uid][section] = kept
}

// clearStrictLocked drops the Strict sequences of uid's sections (nil: all
// of them) that seq, the sequence of an accepted write that replaced them,
// is strictly newer than: the gate's notes and the refresh's (batchStrict).
// Runs under mu.
func (n *nriGate) clearStrictLocked(uid types.UID, sections []string, seq sandboxpolicy.Seq) {
	clearSeqs(n.mayStrict, uid, sections, seq)
	clearSeqs(n.batchStrict, uid, sections, seq)
}

func clearSeqs(all map[types.UID]map[string][]sandboxpolicy.Seq, uid types.UID, sections []string, seq sandboxpolicy.Seq) {
	m := all[uid]
	if m == nil {
		return
	}
	for section, seqs := range m {
		if sections != nil && !slices.Contains(sections, section) {
			continue
		}
		seqs = slices.DeleteFunc(seqs, func(old sandboxpolicy.Seq) bool { return seq.Compare(old) == sandboxpolicy.SeqNewer })
		if len(seqs) == 0 {
			delete(m, section)
		} else {
			m[section] = seqs
		}
	}
	if len(m) == 0 {
		delete(all, uid)
	}
}

// noteRefreshStrict records, before a refresh's BindPodsAt writes them,
// the Strict sections of the plans it sends, for every pod of the batch,
// tracked by the gate or not (Copilot #1176 4799235745; rev-a round 7 LOW
// 1 and 2): such a bind can raise a pod's binding to Strict without going
// through the gate entry's plan, and the pod may join, or be released and
// join again, while the write runs. A section is Strict when a policy of
// the plan that has it enforces, or the plan's GateStrict names it. The
// notes (batchStrict) clear only by an accepted write at a strictly newer
// sequence; a pod the gate does not track is forgotten once the batch no
// longer has it and no binding the refresh sent is left for it
// (gate.sent): then the backend holds nothing of it, and it has no gate
// entry for HeldMarkStrict to answer for.
func (n *nriGate) noteRefreshStrict(pods []sandboxpolicy.PodBinding, seq sandboxpolicy.Seq) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.batchStrict == nil {
		n.batchStrict = map[types.UID]map[string][]sandboxpolicy.Seq{}
	}
	inBatch := make(map[types.UID]bool, len(pods))
	for _, p := range pods {
		inBatch[p.PodUID] = true
		for _, section := range strictSections(p.Plan) {
			noteSeq(n.batchStrict, p.PodUID, section, seq)
		}
	}
	n.gate.podMu.Lock()
	for uid := range n.batchStrict {
		// Kept while the backend may still hold a binding the refresh sent
		// (gate.sent: cleared by an accepted unmark, a release or the gone
		// proof), so an informer miss does not forget it (rev-a round 7b
		// residual LOW).
		if e := n.gate.pods[uid]; !inBatch[uid] && (e == nil || e.released) && len(n.gate.sent[uid]) == 0 {
			delete(n.batchStrict, uid)
		}
	}
	n.gate.podMu.Unlock()
}

// strictSections are the pod-bindable sections of plan that are Strict:
// one a policy of the plan that has it enforces, or that GateStrict names.
func strictSections(plan sandboxpolicy.Plan) []string {
	var out []string
	for _, section := range []string{sandboxpolicy.SectionPrivilege, sandboxpolicy.SectionNetwork, sandboxpolicy.SectionFile} {
		has, enforced := false, false
		for _, p := range plan.Policies {
			in := section == sandboxpolicy.SectionPrivilege && p.Privilege != nil ||
				section == sandboxpolicy.SectionNetwork && p.Network != nil ||
				section == sandboxpolicy.SectionFile && p.File != nil
			has = has || in
			enforced = enforced || in && p.Mode == sandboxapi.ModeEnforce
		}
		if has && (enforced || plan.GateStrict[section]) {
			out = append(out, section)
		}
	}
	return out
}

// mark is the pod gate's JoinAndMark with mayStrict kept: the Strict
// sections are noted before the job is queued; the Audit sections whose
// mark was accepted (no error, not an adopted entry) are cleared after.
func (n *nriGate) mark(ctx context.Context, sb gateSandbox, c sandboxpolicy.PodClassification, deadline time.Time) ([]sandboxpolicy.PodSectionResult, error) {
	gateStrict := classificationPlan(c).GateStrict
	n.mu.Lock()
	m := n.metaLocked(sb.UID)
	n.bumpLocked(m)
	m.inFlight++
	if sb.CgroupID != 0 {
		for name, sec := range c.Sections {
			if sec.Strict || gateStrict[name] {
				n.noteStrictLocked(sb.UID, name, c.Seq)
			}
		}
	}
	n.mu.Unlock()
	defer func() {
		n.mu.Lock()
		m := n.metaLocked(sb.UID)
		n.bumpLocked(m)
		m.inFlight--
		n.mu.Unlock()
	}()
	res, err := n.gate.JoinAndMark(ctx, sb, c, deadline)
	if err != nil {
		return res, err
	}
	var accepted []string
	for _, r := range res {
		if sec, ok := c.Sections[r.Section]; ok && r.Err == nil && !sec.Strict && !gateStrict[r.Section] {
			accepted = append(accepted, r.Section)
		}
	}
	if len(accepted) > 0 {
		n.mu.Lock()
		n.clearStrictLocked(sb.UID, accepted, c.Seq)
		n.mu.Unlock()
	}
	return res, err
}

type nriPayload struct {
	pod sandboxpolicy.NRIPod
	sb  startgate.Sandbox
	// seq is the sequence of the pod's last classification here (its mark,
	// or its last definitive reclassification).
	seq sandboxpolicy.Seq
	// fails counts the pod's failed marks or unmarks in a row of one
	// outcome, failKey, and retryAt is the earliest time of the next try
	// (S5 review v4 V4-2). A definitive outcome, a refusal as stale or a
	// new mark clears them; an Unknown classification leaves them (S5b
	// review v2 C2).
	fails   int
	retryAt time.Time
	// failKey is the outcome that failed (outcomeKey): the backoff holds
	// only while a new classification gives the same one (Copilot #1178
	// 4792363978). It is the history's only identity: the refresh
	// sequence moves at every refresh, changed or not (configSeq), so a
	// sequence in it would restart the schedule each time (CodeRabbit
	// #1178 4811231571). failCgroup is the target the write failed on (the
	// payload's cgroup then): a payload moved to another cgroup
	// (followSurvivorLocked) is a new write, tried at once (rev-a #1178
	// review LOW 1).
	failKey    string
	failCgroup uint64
}

// outcomeKey identifies what a reclassification writes: the class, the
// strictness and the section plans (their digests).
func outcomeKey(c sandboxpolicy.PodClassification) string {
	return fmt.Sprintf("%d/%t/%s", c.Class, c.Strict, planKey(c))
}

// unselectedKey is the outcomeKey of an Unselected classification (an
// unmark).
var unselectedKey = outcomeKey(sandboxpolicy.PodClassification{Class: sandboxpolicy.PodUnselected})

// backingOff reports whether a write of outcome key for the pod waits for
// the reclassification's backoff (reclassifyUnbound). The refresh's
// unmarkDeselected asks it too, so a failing unmark of a pod the API lists
// is throttled on both paths (Copilot #1178 4792364036).
func (n *nriGate) backingOff(uid types.UID, key string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	p, ok := n.payloads[uid]
	return ok && p.fails > 0 && p.failKey == key && p.failCgroup == p.sb.CgroupID && n.now().Before(p.retryAt)
}

var _ startgate.Gate = (*nriGate)(nil)

// ErrStartGateNotEnabled: sandboxPolicyStartGateEnabled is not set.
var ErrStartGateNotEnabled = errors.New("start gate: not enabled (sandboxPolicyStartGateEnabled is false)")

// EnableNRIStartGate turns the NRI start gate on. While the build constant
// is false (startgate.Buildable), it returns startgate.ErrNotBuildable, and
// without ServiceOptions.StartGate (sandboxPolicyStartGateEnabled unset, the
// default) ErrStartGateNotEnabled; either changes nothing: no gate, no
// goroutine, no socket, and neither is reported Unavailable (the gate is
// off). Otherwise any failure is kept for the status (recordStartGateEnable).
// It runs the prerequisite checks (startGatePrerequisites: the exemption
// annotation key, the pod informers, the NRI sync backend, and that
// host.HostRoot/proc, a hostPath mount of the node's /proc, is a procfs of
// node-agent's own PID namespace:
// HostPIDNamespace, statfs then NSpid), so a node whose gate can never
// start gets no record. Then it writes the node's start gate record
// (writeStartGateRecord; on a failure it returns errStartGateRecord and
// enables nothing), before anything that can mark or admit. Then it
// enables the pod gate (enableStartGate, which refuses once Start ran) and
// creates the plugin; Start runs it after the informers synced. Call it once, before Start, from the goroutine that calls Start
// (S3 review v3 R2).
func (s *Service) EnableNRIStartGate(ctx context.Context) error {
	if !startgate.Buildable() {
		return startgate.ErrNotBuildable
	}
	if !s.options.StartGate {
		return ErrStartGateNotEnabled
	}
	return s.recordStartGateEnable(s.enableRecordedNRIStartGate(ctx, linuxHandleSyscalls, filepath.Join(host.HostRoot, "proc"), filepath.Join(host.HostRoot, "var/run/nri/nri.sock")))
}

// recordStartGateEnable keeps an enable failure: the gate was meant to be
// on (EnableNRIStartGate was called with sandboxPolicyStartGateEnabled set,
// in a build that has the gate), so a failure of any step after the key
// check (a prerequisite, the record write, the enable) is reported
// Unavailable with this error (startGateConn), never as gate off. The
// build and key refusals before it are the gate off: they are not kept.
func (s *Service) recordStartGateEnable(err error) error {
	if err != nil {
		msg := "start gate not enabled: " + err.Error()
		s.startGateEnableErr.Store(&msg)
	}
	return err
}

// enableRecordedNRIStartGate is EnableNRIStartGate after the build and key
// checks: the prerequisites, then the record, then the gate.
func (s *Service) enableRecordedNRIStartGate(ctx context.Context, sys handleSyscalls, procRoot, socket string) error {
	if _, err := s.startGatePrerequisites(procRoot); err != nil {
		return err
	}
	// From here on a Strict mark may be pinned, and a later run (the key
	// or the feature off) must keep the sets.
	if err := writeStartGateRecord(); err != nil {
		return err
	}
	return s.enableNRIStartGate(ctx, sys, procRoot, socket)
}

// startGatePrerequisites are the start gate's checks that have no side
// effect and fail the same way on every attempt: the exemption annotation
// key is a qualified name, a section with the pod informers, a backend
// with NRI sync state, and a procfs of node-agent's own PID namespace at
// procRoot. A node that fails one gets no start gate record. It returns
// the backend's NRI sync state.
func (s *Service) startGatePrerequisites(procRoot string) (nriSyncer, error) {
	if key := s.options.StartGateExemptionAnnotation; key != "" {
		// An annotation key the API server rejects is a misconfiguration:
		// no gate, so the runtime refuses what it requires the plugin for.
		// The /pod form needs a DNS subdomain key: otherwise the /pod and
		// /container.<name> forms could never be set (exk review LOW-3).
		for _, k := range []string{key, key + "/pod"} {
			if errs := validation.IsQualifiedName(k); len(errs) != 0 {
				return nil, fmt.Errorf("start gate: exemption annotation %q: %q is not a qualified name: %s", key, k, strings.Join(errs, "; "))
			}
		}
	}
	if s.Controller == nil || s.pods == nil || s.namespaces == nil {
		return nil, errors.New("start gate: needs a privilege, network or file section (the pod informers)")
	}
	syncer, ok := s.backend.(nriSyncer)
	if !ok {
		return nil, errors.New("start gate: the backend has no NRI sync state")
	}
	if err := HostPIDNamespace(procRoot); err != nil {
		return nil, fmt.Errorf("start gate: %w", err)
	}
	return syncer, nil
}

func (s *Service) enableNRIStartGate(ctx context.Context, sys handleSyscalls, procRoot, socket string) error {
	syncer, err := s.startGatePrerequisites(procRoot)
	if err != nil {
		return err
	}
	s.setCgroupWatermark(func(pid uint32) ([]byte, error) { return igbackend.ReadHostProcessCgroup(procRoot, pid) })
	n := s.newNRIGate(syncer, procRoot)
	plugin, err := startgate.NewPlugin(n, startgate.Options{
		SocketPath: socket,
		OnAlert: func(a startgate.Alert) {
			logger.L().Error("sandbox start gate alert", helpers.String("kind", a.Kind), helpers.String("key", a.Key), helpers.String("message", a.Message))
		},
		OnError: s.report,
	})
	if err != nil {
		return err
	}
	if err := s.enableStartGate(ctx, sys); err != nil {
		return err
	}
	// The exec bind at StartContainer (S8a): only a binding it registered
	// may be prepared while its task is Created.
	s.execStart = s.newExecStarter(procRoot)
	if s.fullSource != nil {
		s.fullSource.SetPrestart(s.prestart.matches)
	}
	n.gate = s.gate.Load()
	s.nriGate = n
	s.nriPlugin.Store(plugin)
	// To compare with the runtime's tolerate_missing_plugins_annotation.
	exemption := s.options.StartGateExemptionAnnotation
	if exemption == "" {
		exemption = "none"
	}
	logger.L().Info("sandbox start gate enabled", helpers.String("exemptionAnnotation", exemption))
	return nil
}

// cgroupWatermarker takes the cgroup-ID watermark
// (sandboxpolicy.SectionBackend.SetCgroupWatermark).
type cgroupWatermarker interface {
	SetCgroupWatermark(id uint64)
}

// setCgroupWatermark gives the backend the ID of node-agent's own cgroup,
// read in the host cgroup namespace (read: /proc/<pid>/cgroup there) and
// resolved as a pod cgroup is (podCgroupID): no previous run can have
// marked a cgroup above it (SetCgroupWatermark says why). When it cannot
// be read, the backend gets none and narrows nothing (fail-closed), and
// the reason is reported.
func (s *Service) setCgroupWatermark(read func(pid uint32) ([]byte, error)) {
	w, ok := s.backend.(cgroupWatermarker)
	if !ok {
		return
	}
	id, err := ownCgroupID(read, s.podCgroupID)
	if err != nil {
		s.report(fmt.Errorf("start gate: node-agent's own cgroup ID not read, so while a previous run's pinned sets cannot be read every Unselected, sectionless and exempt container is refused: %w", err))
		return
	}
	w.SetCgroupWatermark(id)
}

// ownCgroupID returns the cgroup ID of node-agent's own process.
func ownCgroupID(read func(pid uint32) ([]byte, error), id func(string) (uint64, error)) (uint64, error) {
	if read == nil || id == nil {
		return 0, errors.New("no cgroup reader")
	}
	path, err := processCgroup(read, uint32(os.Getpid()))
	if err != nil {
		return 0, err
	}
	if path == "/" {
		// The root cgroup is older than every pod cgroup: as a watermark
		// it would clear nearly every cgroup. Under Kubernetes node-agent
		// is never there, so this is a misread or a hand-run binary:
		// no watermark (fail-closed; rev-b LOW-1).
		return 0, errors.New("node-agent's own cgroup reads as the root cgroup, which is no watermark")
	}
	cgroup, err := id(path)
	if err != nil {
		return 0, fmt.Errorf("cgroup %s: %w", path, err)
	}
	if cgroup == 0 {
		return 0, fmt.Errorf("cgroup %s has no ID", path)
	}
	return cgroup, nil
}

// newNRIGate builds the gate's sources from the service: the informers (the
// classification's Lookup), a bounded API GET for an informer miss (Fetch),
// and the pod cgroup resolver with the learned layout.
func (s *Service) newNRIGate(syncer nriSyncer, procRoot string) *nriGate {
	n := &nriGate{s: s, sync: syncer, procRoot: procRoot, payloads: map[types.UID]nriPayload{}, alive: pidAlive, cgroupTasks: s.podCgroupTasks, cgroupCensus: s.podCgroupCensus, restartSurvival: func() bool { return RestartPinRoot() != "" }, now: time.Now,
		lifetimeLock: func() error { return s.agentLock.hold(host.HostRoot, execFenceRunView) }}
	pods := s.pods.Core().V1().Pods().Lister()
	namespaces := s.namespaces.Core().V1().Namespaces().Lister()
	n.source = sandboxpolicy.PodSource{
		ExemptionKey: s.options.StartGateExemptionAnnotation,
		InputEpoch:   s.inputEpoch.Load,
		Lookup: func(namespace, name string) (sandboxpolicy.PodFacts, bool) {
			pod, err := pods.Pods(namespace).Get(name)
			if err != nil {
				return sandboxpolicy.PodFacts{}, false
			}
			ns, err := namespaces.Get(namespace)
			if err != nil {
				return sandboxpolicy.PodFacts{}, false
			}
			return podFacts(pod, ns.Labels), true
		},
		Fetch: func(ctx context.Context, namespace, name string) (sandboxpolicy.PodFacts, bool) {
			pod, err := s.options.Kubernetes.CoreV1().Pods(namespace).Get(ctx, name, metav1.GetOptions{})
			if err != nil {
				return sandboxpolicy.PodFacts{}, false
			}
			ns, err := s.options.Kubernetes.CoreV1().Namespaces().Get(ctx, namespace, metav1.GetOptions{})
			if err != nil {
				return sandboxpolicy.PodFacts{}, false
			}
			return podFacts(pod, ns.Labels), true
		},
	}
	n.resolve = func(pod podSandbox) (string, uint64, error) {
		layout, known, _, _, _ := s.podCgroupLayout()
		return newPodCgroupResolver(layout, known, procRoot, s.podCgroupID).resolve(pod)
	}
	return n
}

// podFacts is the classification's view of a pod: init, regular and
// ephemeral containers, by kind.
func podFacts(pod *corev1.Pod, namespaceLabels map[string]string) sandboxpolicy.PodFacts {
	f := sandboxpolicy.PodFacts{UID: pod.UID, Labels: pod.Labels, Annotations: pod.Annotations, NamespaceLabels: namespaceLabels, RestartNever: pod.Spec.RestartPolicy == corev1.RestartPolicyNever}
	// A container's own restartPolicy overrides the pod's (a sidecar init
	// container: Always).
	restart := func(c corev1.Container) string {
		if c.RestartPolicy == nil {
			return ""
		}
		return string(*c.RestartPolicy)
	}
	for _, c := range pod.Spec.InitContainers {
		f.Containers = append(f.Containers, sandboxpolicy.PodContainer{Name: c.Name, Kind: "init", RestartPolicy: restart(c)})
	}
	for _, c := range pod.Spec.Containers {
		f.Containers = append(f.Containers, sandboxpolicy.PodContainer{Name: c.Name, Kind: "regular", RestartPolicy: restart(c)})
	}
	for _, c := range pod.Spec.EphemeralContainers {
		f.Containers = append(f.Containers, sandboxpolicy.PodContainer{Name: c.Name, Kind: "ephemeral"})
	}
	return f
}

func (n *nriGate) Classify(ctx context.Context, req sandboxpolicy.ClassifyRequest) sandboxpolicy.PodClassification {
	return n.s.Controller.ClassifyPod(ctx, req, n.source)
}

// toGate converts the plugin's sandbox. Static is ClassifyPod's rule
// (sandboxpolicy.StaticPod). Only a static pod's entry may be correlated
// with a mirror pod (staticPodMirrors), so a missing or "api" source never
// correlates.
func toGate(sb startgate.Sandbox) gateSandbox {
	return gateSandbox{UID: sb.UID, Namespace: sb.Namespace, Name: sb.Name, SandboxID: sb.ID, CgroupID: sb.CgroupID, CgroupPath: sb.CgroupPath, Static: sandboxpolicy.StaticPod(sb.Annotations)}
}

// Sandbox resolves the payload's pod cgroup. A joined sandbox keeps the
// cgroup of its join (its pause process may be gone by RemovePodSandbox),
// and its known path: the entry's own, or the one a mark noted for that
// cgroup (markedPaths, as followSurvivorLocked; CodeRabbit #1176
// 4810415593: an empty path would overwrite it at the next mark).
func (n *nriGate) Sandbox(pod *api.PodSandbox) (startgate.Sandbox, error) {
	sb := startgate.Sandbox{UID: types.UID(pod.GetUid()), Namespace: pod.GetNamespace(), Name: pod.GetName(), ID: pod.GetId(), Annotations: pod.GetAnnotations()}
	sb.CgroupID, sb.CgroupPath = n.knownCgroup(sb.UID, sb.ID)
	if sb.CgroupID != 0 {
		return sb, nil
	}
	var qos corev1.PodQOSClass
	if p, err := n.s.pods.Core().V1().Pods().Lister().Pods(sb.Namespace).Get(sb.Name); err == nil && p.UID == sb.UID {
		qos = p.Status.QOSClass
	}
	path, id, err := n.resolve(podSandbox{UID: sb.UID, QoS: qos, CgroupParent: pod.GetLinux().GetCgroupParent(), PausePID: pod.GetPid()})
	if err != nil {
		return sb, fmt.Errorf("pod cgroup of sandbox %s: %w", sb.ID, err)
	}
	sb.CgroupID, sb.CgroupPath = id, path
	return sb, nil
}

func (n *nriGate) JoinAndMark(ctx context.Context, sb startgate.Sandbox, c sandboxpolicy.PodClassification, deadline time.Time) ([]sandboxpolicy.PodSectionResult, error) {
	res, err := n.mark(ctx, toGate(sb), c, deadline)
	// A removed sandbox's mark stores no payload: its release may have
	// moved the payload to a surviving sandbox (rev-a round 6 LOW 2). That
	// is ErrSandboxRemoved (the gate wrote nothing), or a sandbox
	// tombstoned meanwhile, decided under the lock with the store: a mark
	// that timed out while RemovePodSandbox ran returns a timeout, not
	// ErrSandboxRemoved (rev-a round 6b residual LOW).
	//
	// The payload's memo is the mark's sequence only when the mark is a
	// definitive outcome, by reclassifyUnbound's rule (every section
	// settled: sectionSettled): a failed one stays eligible for the
	// refresh's reclassification at that same sequence (CodeRabbit #1176
	// 4810415611).
	if sb.CgroupID != 0 && !errors.Is(err, errSandboxRemoved) {
		memo := c.Seq
		if err != nil || len(res) == 0 || slices.ContainsFunc(res, func(r sandboxpolicy.PodSectionResult) bool {
			return !sectionSettled(r.Err)
		}) {
			memo = sandboxpolicy.Seq{}
		}
		n.mu.Lock()
		n.gate.podMu.Lock()
		removed := n.gate.tombstonedLocked(sb.ID)
		n.gate.podMu.Unlock()
		if !removed {
			n.payloads[sb.UID] = nriPayload{pod: sandboxpolicy.NRIPod{UID: sb.UID, Namespace: sb.Namespace, Name: sb.Name, Annotations: sb.Annotations}, sb: sb, seq: memo}
			n.bumpLocked(n.metaLocked(sb.UID))
		}
		n.mu.Unlock()
	}
	return res, err
}

// noPodSections reports whether a classification wants no pod mark: Selected
// with no section a pod mark holds, and either not Strict (Audit, or http
// only: batch 7 F2) or with no shape (exec or http policies only). Owner
// batch 18, read fail-closed (rev-b HIGH-1 on fu2): a Strict pod with a
// shape (sources, different sets per container) keeps its mark, which
// still judges a task whose container binding is missing or failed (an
// unresolved ContainerProfile, a failed bind) under a Strict rule that is
// in force. The refresh (unmarkDeselected) and the reclassification
// (reclassifyUnbound) both use it, so they agree.
func noPodSections(c sandboxpolicy.PodClassification) bool {
	return c.Class == sandboxpolicy.PodSelected && len(c.Sections) == 0 && (!c.Strict || c.Shape == 0)
}

// sectionSettled reports whether a section's mark result is definitive:
// accepted, or an adopted policy-slot entry at least as strict as the plan
// (ErrPolicyEntry), which stays until the refresh's bind moves the pod. An
// inherited Strict pending mark that refused an Audit mark
// (ErrInheritedStrictMark) is not: a proof retires it later, and only a
// retry then writes the Audit mark (CodeRabbit #1176 4810415619).
func sectionSettled(err error) bool {
	return err == nil || errors.Is(err, sandboxpolicy.ErrPolicyEntry) && !errors.Is(err, sandboxpolicy.ErrInheritedStrictMark)
}

func (n *nriGate) JoinUnselected(sb startgate.Sandbox) error {
	return n.gate.JoinUnselected(toGate(sb))
}

// knownCgroup returns the pod cgroup (ID and path) the gate knows for the
// sandbox id of pod uid: the cgroup of its join; 0 when none.
func (n *nriGate) knownCgroup(uid types.UID, id string) (uint64, string) {
	if n.gate == nil {
		return 0, ""
	}
	n.gate.podMu.Lock()
	defer n.gate.podMu.Unlock()
	p := n.gate.pods[uid]
	if p == nil || p.released {
		return 0, ""
	}
	cg := p.sandboxes[id]
	switch {
	case cg == 0:
		return 0, ""
	case p.sandbox.CgroupID == cg:
		return cg, p.sandbox.CgroupPath
	default:
		return cg, p.markedPaths[cg]
	}
}

// NoLiveTasks proves that a sandbox whose pause process is gone runs no
// task (FU-N4-1): its pod cgroup is gone, or it and every cgroup below it
// hold no task but the ones allow accounts for, the pod's other listed
// sandboxes (Service.podCgroupCensus: cgroup.procs read in the host cgroup
// namespace; unaccounted). The pod cgroup is the one the gate knows for
// the sandbox (its join; still that cgroup ID), else the one the payload's
// CgroupParent names (cgroupParentPath; the resolver cannot be used: it
// places the pod cgroup by the pause process, which is gone, and the
// learned layout needs the pod's QoS class). A path that cannot be
// derived, an allowed cgroup not below it, no reader, any read error, or
// any task allow does not account for is no proof.
func (n *nriGate) NoLiveTasks(pod *api.PodSandbox, allow startgate.TaskAllowance) error {
	uid := types.UID(pod.GetUid())
	id, cgPath := n.knownCgroup(uid, pod.GetId())
	if id != 0 && cgPath == "" {
		return fmt.Errorf("pod cgroup %d has no known path", id)
	}
	if id == 0 {
		p, err := cgroupParentPath(pod.GetLinux().GetCgroupParent(), uid)
		if err != nil {
			return fmt.Errorf("pod cgroup not derived: %w", err)
		}
		cgPath = p
	}
	if n.cgroupCensus == nil {
		return errors.New("no cgroup reader")
	}
	if err := allowedBelow(cgPath, allow); err != nil {
		return err
	}
	census, err := n.cgroupCensus(cgPath, id)
	if err != nil {
		return fmt.Errorf("pod cgroup %s: %w", cgPath, err)
	}
	if others, _ := unaccounted(census, allow, 0); len(others) > 0 {
		return fmt.Errorf("pod cgroup %s holds tasks of no listed sandbox or container: %s", cgPath, others)
	}
	return nil
}

// allowedBelow checks that every cgroup allow names is a clean path below
// the pod cgroup podPath (a resolved path elsewhere, or the pod cgroup
// itself, would account for tasks that are not the pod's other sandboxes':
// FU-N4-1).
func allowedBelow(podPath string, allow startgate.TaskAllowance) error {
	for _, dir := range allow.Dirs {
		if path.Clean(dir) != dir || !strings.HasPrefix(dir, podPath+"/") {
			return fmt.Errorf("cgroup %q of a listed container or sandbox is not below the pod cgroup %s", dir, podPath)
		}
	}
	return nil
}

// unaccounted returns the tasks of census that allow does not account for
// (FU-N4-1): a task is accounted for when its cgroup is one of allow.Dirs
// or below one, or its PID is own (the pause process of OnlyPauseTasks; 0:
// none). Attribution is by the cgroup path the walk
// read it at. ownSeen reports whether own was listed. At most 8 tasks are
// returned, as "PID in cgroup".
func unaccounted(census []cgroupProcs, allow startgate.TaskAllowance, own uint32) (others []string, ownSeen bool) {
	for _, c := range census {
		if slices.ContainsFunc(allow.Dirs, func(dir string) bool { return c.path == dir || strings.HasPrefix(c.path, dir+"/") }) {
			continue
		}
		for _, pid := range c.pids {
			switch {
			case own != 0 && pid == own:
				ownSeen = true
			case len(others) < 8:
				others = append(others, fmt.Sprintf("%d in %s", pid, c.path))
			}
		}
	}
	return others, ownSeen
}

// PauseAlive reports whether the sandbox's pause process exists. A PID of
// 0 is not alive. The process is looked up in node-agent's PID namespace,
// which Registration checked is the host's.
func (n *nriGate) PauseAlive(pod *api.PodSandbox) bool {
	return pod.GetPid() != 0 && n.alive(pod.GetPid())
}

// OnlyPauseTasks proves that the sandbox's pod cgroup and every cgroup
// below it hold no task but the pause process and the tasks allow accounts
// for, the pod's other listed sandboxes (FU-N4-1): the census
// (cgroup.procs, read in the host cgroup namespace, and so in the host PID
// namespace Registration checked) lists the pause PID and no other
// unaccounted PID (unaccounted). No pause PID, an unresolved cgroup, an
// allowed cgroup not below it, any read error, or any other PID (a task of
// a container the runtime does not list, an UNKNOWN one, or a PID not
// visible here, read as 0) is no proof.
func (n *nriGate) OnlyPauseTasks(sb startgate.Sandbox, pod *api.PodSandbox, allow startgate.TaskAllowance) error {
	pause := pod.GetPid()
	switch {
	case pause == 0:
		return errors.New("no pause PID")
	case sb.CgroupID == 0 || sb.CgroupPath == "":
		return errors.New("pod cgroup not resolved")
	case n.cgroupTasks == nil:
		return errors.New("no cgroup reader")
	}
	if err := allowedBelow(sb.CgroupPath, allow); err != nil {
		return err
	}
	census, err := n.cgroupTasks(sb.CgroupPath, sb.CgroupID)
	if err != nil {
		return fmt.Errorf("pod cgroup %s: %w", sb.CgroupPath, err)
	}
	others, seen := unaccounted(census, allow, pause)
	if len(others) > 0 {
		return fmt.Errorf("pod cgroup %s holds tasks other than the pause process %d: %v", sb.CgroupPath, pause, others)
	}
	if !seen {
		return fmt.Errorf("pod cgroup %s does not hold the pause process %d", sb.CgroupPath, pause)
	}
	return nil
}

// pidAlive reports whether pid names a process: only ESRCH says it does
// not; any other answer (a permission error, a lack of pidfd support) says
// it may, which keeps the sandbox live (fail-closed).
func pidAlive(pid uint32) bool { return pidAliveWith(unix.PidfdOpen, pid) }

// pidAliveWith is pidAlive with the pidfd_open call injected (tests).
func pidAliveWith(pidfdOpen func(pid, flags int) (int, error), pid uint32) bool {
	fd, err := pidfdOpen(int(pid), 0)
	if err != nil {
		return !errors.Is(err, unix.ESRCH)
	}
	_ = unix.Close(fd)
	return true
}

// HoldsMark reports whether the gate holds a mark or binding for the pod
// that an unmark must remove: a plan (a mark) in its entry, or a binding a
// refresh sent that the backend may still hold (gate.sent; Copilot #1176
// 4800270715: a refresh can bind the pod before it has an NRI plan, and
// Unmark must then remove that binding, not report success with nothing
// done). The pod gate's Unmark unmarks every such owner cgroup.
func (n *nriGate) HoldsMark(uid types.UID) bool {
	n.gate.podMu.Lock()
	defer n.gate.podMu.Unlock()
	p := n.gate.pods[uid]
	return p != nil && !p.released && len(p.plan.Policies) > 0 || len(n.gate.sent[uid]) > 0
}

// HeldMarkStrict reports whether the mark held for the pod may be Strict
// for some section: the plan the gate holds is Strict, or a Strict plan
// sent for it was not proven replaced (mayStrict, round 3d); known is false
// when the gate holds no plan (no entry, a released pod, or no plan).
func (n *nriGate) HeldMarkStrict(uid types.UID) (strict, known bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.gate.podMu.Lock()
	defer n.gate.podMu.Unlock()
	p := n.gate.pods[uid]
	if p == nil || p.released || len(p.plan.Policies) == 0 {
		return false, false
	}
	return planStrict(p.plan) || len(n.mayStrict[uid]) > 0 || len(n.batchStrict[uid]) > 0, true
}

// planStrict reports whether a held plan is Strict for some section: a
// policy in enforce mode, or a section its GateStrict names (an Audit policy
// with an enforce rule or default override), as the backend classes the
// mark (igbackend nodeOwner strict). It errs Strict for an enforce policy
// whose only section is http, which a mark plan does not carry.
func planStrict(plan sandboxpolicy.Plan) bool {
	if slices.Contains(slices.Collect(maps.Values(plan.GateStrict)), true) {
		return true
	}
	return slices.ContainsFunc(plan.Policies, func(p sandboxpolicy.CompiledPolicy) bool { return p.Mode == sandboxapi.ModeEnforce })
}

// Unmark removes the mark the gate holds for the pod (an older
// classification's plan); nil when it holds none.
func (n *nriGate) Unmark(ctx context.Context, sb startgate.Sandbox, seq sandboxpolicy.Seq, deadline time.Time) error {
	if !n.HoldsMark(sb.UID) {
		return nil
	}
	n.mu.Lock()
	gen := n.metaLocked(sb.UID).gen
	n.mu.Unlock()
	if err := n.gate.Unmark(ctx, toGate(sb), seq, deadline); err != nil {
		return err
	}
	if n.unmarked != nil {
		n.unmarked(sb.UID)
	}
	// Unselected and unmarked: nothing left to reclassify (S5 review v1 F6),
	// unless a mark started or stored its payload meanwhile: that payload
	// is the new mark's, and the refresh must keep tracking it (Copilot
	// #1176 4796599256). The accepted unmark replaced every Strict plan
	// older than seq, whatever the order (clearStrictLocked).
	n.mu.Lock()
	if m := n.metaLocked(sb.UID); m.gen == gen && m.inFlight == 0 {
		delete(n.payloads, sb.UID)
	}
	n.clearStrictLocked(sb.UID, nil, seq)
	n.mu.Unlock()
	return nil
}

func (n *nriGate) HoldUntilConfirmed(ctx context.Context, sb startgate.Sandbox, c sandboxpolicy.PodClassification, deadline time.Time) ([]sandboxpolicy.PodSectionConfirmation, error) {
	return n.gate.HoldUntilConfirmed(ctx, sb.UID, sb.ID, c, deadline)
}

// ReleaseSandbox releases the sandbox (podGate.ReleaseSandbox) and reports
// whether the pod has no live joined sandbox left (last), whatever the
// release's error: the plugin keeps a surviving sandbox's status
// (CodeRabbit #1176 4810415652).
func (n *nriGate) ReleaseSandbox(ctx context.Context, sb startgate.Sandbox, deadline time.Time) (last bool, err error) {
	// The sandbox's containers bound before start leave with it (S8a).
	n.s.prestart.removeSandbox(sb.ID)
	err = n.gate.ReleaseSandbox(ctx, toGate(sb), deadline)
	// Decided under both locks, with no mark in flight: a new sandbox's
	// mark either joined first (the entry is no longer released) or has
	// not noted yet (Copilot #1176 4796599256; round 3d review LOW 1).
	n.mu.Lock()
	n.gate.podMu.Lock()
	p := n.gate.pods[sb.UID]
	released := p == nil || p.released
	if !released {
		n.followSurvivorLocked(sb, p)
	}
	n.gate.podMu.Unlock()
	if released {
		n.dropPodLocked(sb.UID)
	}
	n.mu.Unlock()
	return released, err
}

// followSurvivorLocked moves the pod's payload off removed, a sandbox
// that was not the pod's last, to a surviving joined sandbox (Copilot #1176
// 4797638483): with the removed one, every refresh write would fail with
// ErrSandboxRemoved, and an NRI-only pod would keep its old mark. The
// survivor must have a known cgroup and a known path for it (rev-a round 6
// LOW 1: an empty path would be copied into the entry by the next mark and
// the backend would refuse it): a survivor on the entry's own cgroup (its
// path) first, then one whose cgroup a mark noted (markedPaths); the lowest
// sandbox ID of each kind, so the choice is stable. With none, the payload
// stays where it was (fail-closed: its writes fail until the pod's next
// sandbox event replaces it). The payload's memo and backoff are kept, and
// no generation moves: this is the same pod and the same mark. Runs under
// mu and gate.podMu.
func (n *nriGate) followSurvivorLocked(removed startgate.Sandbox, e *gatePod) {
	q, ok := n.payloads[removed.UID]
	if !ok || q.sb.ID != removed.ID {
		return
	}
	pathOf := func(cgroup uint64, own bool) string {
		if own {
			if e.sandbox.CgroupID == cgroup {
				return e.sandbox.CgroupPath
			}
			return ""
		}
		return e.markedPaths[cgroup]
	}
	for _, own := range []bool{true, false} {
		for _, id := range slices.Sorted(maps.Keys(e.sandboxes)) {
			cgroup := e.sandboxes[id]
			if id == removed.ID || cgroup == 0 || n.gate.tombstonedLocked(id) {
				continue
			}
			path := pathOf(cgroup, own)
			if path == "" {
				continue
			}
			q.sb.ID, q.sb.CgroupID, q.sb.CgroupPath = id, cgroup, path
			n.payloads[removed.UID] = q
			return
		}
	}
}

func (n *nriGate) SetNRISynced(epoch uint64, proven map[uint64]bool) {
	n.mu.Lock()
	n.syncEpoch = max(n.syncEpoch, epoch)
	n.mu.Unlock()
	n.sync.SetNRISynced(epoch, proven)
	// A converged refresh retires the previous run's pending marks the
	// proof covers (Settle): run one now rather than at the next tick, so
	// the containers AdoptedStrict refuses meanwhile wait less (Copilot
	// #1176 4802130614). Non-blocking.
	if n.s != nil {
		n.s.queueRefresh()
	}
}

// ReproveCgroup queues the sandbox's pod cgroup for the proof of the
// Synchronize on epoch (startgate.Gate), which the next refresh tries
// (reproveHeld); a refresh is queued now. No I/O, no wait.
func (n *nriGate) ReproveCgroup(epoch uint64, sb startgate.Sandbox) {
	if sb.CgroupID == 0 || sb.UID == "" {
		return
	}
	n.mu.Lock()
	if n.reprove == nil {
		n.reprove = map[uint64]reproveItem{}
	}
	// A newer Synchronize's item stays: a removal still in flight from an
	// older connection must not replace it (its epoch would be dropped
	// unproven; PR #1231 CodeRabbit 4813351911).
	if q, ok := n.reprove[sb.CgroupID]; !ok || q.epoch <= epoch {
		n.reproveGen++
		n.reprove[sb.CgroupID] = reproveItem{epoch: epoch, pod: sandboxpolicy.NRIPod{UID: sb.UID, Namespace: sb.Namespace, Name: sb.Name, Annotations: sb.Annotations}, gen: n.reproveGen}
	}
	n.mu.Unlock()
	if n.s != nil {
		n.s.queueRefresh()
	}
}

// reproveHeld tries the proof of each queued cgroup (ReproveCgroup), as
// Synchronize would have proved it: this run's classification of its pod
// is Unselected, or Selected, not Strict and with no section a pod mark
// holds, and the gate holds no mark for the pod. An exempt pod is
// Unselected, ExemptButSelected included, and is proven as Synchronize
// proves it (rev-b LOW-4): the exemption means this run puts no mark on
// it, so an inherited Strict mark would judge only containers the policy
// does not apply to; the conflict itself is admission's (N1 §3) and
// alerts (AlertExemptButSelected). The backend records it
// only at or after that Synchronize's sequence, for that same completion
// (sandboxpolicy.NRICgroupProver, owner batch 12); the next converged
// refresh then retires the previous run's pending marks it covers
// (Settle). Any other answer, an Unknown classification included, leaves
// the cgroup queued for the next refresh (fail-closed: the mark stays).
// Bounded by reclassifyBudget, on the gate's clock (now) between items
// and on the wall clock for the lookups' context. The queue is walked in cgroup order from the
// one after the last tried (reproveAfter), wrapping around: a lookup that
// takes the whole budget costs one pass, and the next pass goes on with
// the rest.
func (n *nriGate) reproveHeld(ctx context.Context) {
	prover, ok := n.sync.(sandboxpolicy.NRICgroupProver)
	n.mu.Lock()
	n.gate.podMu.Lock()
	for cgroup, it := range n.reprove {
		if it.epoch != n.syncEpoch || n.gate.pods[it.pod.UID] == nil {
			delete(n.reprove, cgroup)
		}
	}
	n.gate.podMu.Unlock()
	todo := maps.Clone(n.reprove)
	n.mu.Unlock()
	if !ok || len(todo) == 0 {
		return
	}
	deadline := n.now().Add(reclassifyBudget)
	ctx, cancel := context.WithTimeout(ctx, reclassifyBudget)
	defer cancel()
	// The prove waits for a busy backend until the wall-clock end of the
	// pass at most (PR #1231 Copilot 4812087571).
	wall, _ := ctx.Deadline()
	order := slices.Sorted(maps.Keys(todo))
	n.mu.Lock()
	after := n.reproveAfter
	n.mu.Unlock()
	if i, _ := slices.BinarySearch(order, after+1); i > 0 && i < len(order) {
		order = append(order[i:], order[:i]...)
	}
	for _, cgroup := range order {
		if !n.now().Before(deadline) {
			return
		}
		n.mu.Lock()
		n.reproveAfter = cgroup
		n.mu.Unlock()
		it := todo[cgroup]
		c := n.Classify(ctx, sandboxpolicy.ClassifyRequest{Pod: it.pod})
		if c.Class != sandboxpolicy.PodUnselected && (c.Class != sandboxpolicy.PodSelected || len(c.Sections) > 0 || c.Strict) {
			continue
		}
		if n.HoldsMark(it.pod.UID) || !prover.ProveNRICgroup(it.epoch, cgroup, c.Seq, wall) {
			continue
		}
		n.mu.Lock()
		if q, ok := n.reprove[cgroup]; ok && q.gen == it.gen {
			delete(n.reprove, cgroup)
		}
		n.mu.Unlock()
		if n.s != nil {
			n.s.queueRefresh() // the converged refresh that retires the mark
		}
	}
}

// adoptedPendingReader is the backend's read-back of a previous run's
// pending marks (sandboxpolicy.AdoptedPendingReader): whether the one on
// cgroup is Strict and not yet retired.
type adoptedPendingReader interface {
	AdoptedPending(cgroupID uint64, deadline time.Time) (strict bool, err error)
}

// AdoptedStrict reports whether a previous run's Strict pending mark is on
// the sandbox's pod cgroup (startgate.Gate). A backend that cannot tell, or
// does not answer by deadline, is an error (fail-closed). It takes no lock
// of the gate's.
func (n *nriGate) AdoptedStrict(sb startgate.Sandbox, deadline time.Time) (bool, error) {
	r, ok := n.sync.(adoptedPendingReader)
	if !ok {
		return false, errors.New("the backend cannot report a previous run's pending marks")
	}
	return r.AdoptedPending(sb.CgroupID, deadline)
}
func (n *nriGate) SetNRIDisconnected(epoch uint64) { n.sync.SetNRIDisconnected(epoch) }

// SetNRISyncSeq passes Synchronize's classification sequence to the
// backend's pod gates (owner batch 12). A backend that does not take it
// gets no proof: no Audit write retires an inherited Strict pending mark
// (fail-closed).
func (n *nriGate) SetNRISyncSeq(epoch uint64, seq sandboxpolicy.Seq) {
	if q, ok := n.sync.(sandboxpolicy.NRISyncSequencer); ok {
		q.SetNRISyncSeq(epoch, seq)
	}
}

// ClassificationSeq is the sequence a classification starting now would
// carry at the least: ClassifyPod of no pod (a lookup miss, Unknown) reads
// the snapshot's configSeq and then the input epoch, as every
// classification does, and returns them with no I/O (no Fetch). Both are
// monotonic, so every later classification is at or after it.
func (n *nriGate) ClassificationSeq(ctx context.Context) sandboxpolicy.Seq {
	return n.s.Controller.ClassifyPod(ctx, sandboxpolicy.ClassifyRequest{}, sandboxpolicy.PodSource{
		InputEpoch: n.source.InputEpoch,
		Lookup:     func(string, string) (sandboxpolicy.PodFacts, bool) { return sandboxpolicy.PodFacts{}, false },
	}).Seq
}

// Registration is the node-level registration gate (design §6, v5): the
// pod gate is enabled (enableStartGate, with its cgroup-gone self-test),
// procRoot is a procfs of node-agent's own PID namespace
// (HostPIDNamespace), restart survival is on (a mark must outlive
// node-agent), the informers synced once, this process holds the lifetime
// lock (L2, taken here on the first attempt that can), and no authorized
// fence retirement lifted the sections' pinned sets (sectionsLifted: the
// release is being uninstalled, and a mark would not outlive node-agent).
func (n *nriGate) Registration() error {
	if n.gate == nil || n.s.gate.Load() != n.gate {
		return errors.New("the pod gate is not enabled")
	}
	if n.s.sectionsLifted.Load() {
		return errors.New("the sections' pinned sets were lifted by an authorized fence retirement (uninstall)")
	}
	if err := n.lifetimeLock(); err != nil {
		return fmt.Errorf("the node-agent lifetime lock (L2) is not held: %w", err)
	}
	if err := HostPIDNamespace(n.procRoot); err != nil {
		return err
	}
	if !n.restartSurvival() {
		return errors.New("restart survival is off (no BPF filesystem)")
	}
	if !n.s.pods.Core().V1().Pods().Informer().HasSynced() || !n.s.namespaces.Core().V1().Namespaces().Informer().HasSynced() {
		return errors.New("the pod and namespace informers have not synced")
	}
	return nil
}

// reclassifyUnbound reclassifies the marked pods (those with a payload)
// that the refresh's bind does not send with a plan (bound):
//   - a pod the API never lists (S3 review v1 LOW 7): the refresh never
//     sends it at a newer sequence, so it would keep its last NRI plan;
//   - a pod the API lists with no plan (S5 review v2 N1): its policy was
//     deleted, set to off, or no longer matches its labels. BindPodsAt
//     keeps a start gate record that is missing from its list, so only
//     this unmarks it.
//
// A Selected pod is marked at the new classification, an Unselected one,
// or a Selected one that wants no pod mark (noPodSections), unmarked
// (which drops its payload), and a Strict one with a shape and no section,
// or an Unknown one, keeps its mark (fail-closed). A pod whose gate entry prune removed is dropped. The refresh stays bounded (S5 review v1 F6): a pod is
// reclassified only when the refresh's sequence (seq: configSeq and input
// epoch) differs from its payload's memo, and the whole pass stops at
// reclassifyBudget. The memo advances only on a definitive outcome (S5
// review v3 V3-1, V3-2): an unmark succeeded, or a Selected pod's mark
// succeeded in every section. An Unknown classification (often a transient GET failure, or the
// budget expiring mid-GET), a write error, a section's mark failure, or a
// budget cut-off leaves the memo unchanged, so a later refresh tries the
// pod again. (For a failed section of a Selected pod, merge would also
// send the entry's new plan in the next BindPodsAt while the refresh
// sequence is not newer than the entry's; the retry here does not rely on
// it.)
//
// A pod whose Audit mark or unmark keeps failing (a write error or a
// section's mark failure) with one outcome backs off (S5 review v4 V4-2):
// the first retry runs on the next refresh, later ones wait
// reclassifyBackoffMin, doubling up to reclassifyBackoffMax. This thins
// its error reports and writes while nothing changed. The history is keyed
// by the outcome (outcomeKey: class, strictness and the section plans'
// digests) and its target cgroup (a payload moved to another cgroup
// retries at once), not by the refresh sequence, which every refresh moves even
// when nothing changed (CodeRabbit #1178 4811231571): a refresh, or a
// container event elsewhere, keeps the schedule; a change of the pod's
// policies or inputs that changes what is written (a new digest, class or
// strictness) is a new outcome, written at once with no backoff. A pod in
// backoff is still classified on every refresh, so such a change is seen
// at the next one (Copilot #1178 4792363978). A write refused as stale
// (ErrStaleSequence only: a newer classification wrote the pod) does not
// back off: its retry at the next, newer sequence is what resolves it. The refresh's
// unmarkDeselected shares the backoff of a failed unmark (backingOff;
// Copilot #1178 4792364036). Neither failure it covers weakens a pod: a
// failed Audit mark leaves an Audit or stricter mark, and a failed unmark
// keeps an old mark of a pod no policy selects, which only over-enforces.
// A failed Strict mark never backs off (Copilot #1178 4792364075): a
// running pod with no record of a Strict section gets none from
// BindPodsAt, so it is retried on every refresh, bounded by
// reclassifyBudget. An Unknown classification never backs off either (S5b
// review v1 B1): only its retry can strengthen an Audit-marked pod that the
// API path never lists once the API answers again, so it is retried on
// every refresh. It leaves the backoff of a failing write as it is, which
// holds back only that same write (S5b review v2 C2). A definitive outcome
// or a new mark clears it.
func (n *nriGate) reclassifyUnbound(ctx context.Context, bound map[types.UID]bool, seq sandboxpolicy.Seq) {
	n.reproveHeld(ctx)
	n.mu.Lock()
	var todo []nriPayload
	// A pod with no gate entry is dead (prune proved its cgroups gone
	// after a missed RemovePodSandbox): it has no mark to reclassify.
	// Both locks are held, so a concurrent join, which creates the entry
	// before it stores its payload, is never dropped (Copilot round 1).
	n.gate.podMu.Lock()
	// A mark in flight keeps the pod (dropPodLocked): it may note before
	// it joins (round 3d review LOW 2).
	for _, uids := range [][]types.UID{slices.Collect(maps.Keys(n.payloads)), slices.Collect(maps.Keys(n.mayStrict)), slices.Collect(maps.Keys(n.meta))} {
		for _, uid := range uids {
			if n.gate.pods[uid] == nil {
				n.dropPodLocked(uid)
			}
		}
	}
	// A pod kept only for a mark in flight is not reclassified: that would
	// join it again.
	for uid, p := range n.payloads {
		if bound[uid] || p.seq == seq || n.gate.pods[uid] == nil {
			continue
		}
		todo = append(todo, p)
	}
	n.gate.podMu.Unlock()
	n.mu.Unlock()
	if len(todo) == 0 {
		return
	}
	deadline := time.Now().Add(reclassifyBudget)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	for _, p := range todo {
		if !time.Now().Before(deadline) {
			n.s.report(fmt.Errorf("start gate: reclassification stopped at its %v budget; the rest waits for the next refresh", reclassifyBudget))
			return
		}
		// A pod in backoff is classified too: only a write of the outcome
		// that failed waits (Copilot #1178 4792363978).
		c := n.Classify(ctx, sandboxpolicy.ClassifyRequest{Pod: p.pod})
		key := outcomeKey(c)
		if c.Class != sandboxpolicy.PodUnknown && n.backingOff(p.pod.UID, key) {
			continue
		}
		// held: the refresh listed the pod as a keep entry (bound holds it,
		// false): its mark may still be needed, so the reclassification only
		// raises it (a Strict mark) or leaves it; it never unmarks or lowers
		// it (rev-b MEDIUM-3; the omission allowlist, podPlansAt).
		_, held := bound[p.pod.UID]
		if held && (c.Class != sandboxpolicy.PodSelected || !c.Strict || len(c.Sections) == 0) {
			continue
		}
		var err error
		switch c.Class {
		case sandboxpolicy.PodSelected:
			if len(c.Sections) > 0 {
				var results []sandboxpolicy.PodSectionResult
				results, err = n.mark(ctx, toGate(p.sb), c, deadline)
				// Every failed section counts (Copilot #1178 4811386257,
				// CodeRabbit 4811426290): a stale refusal in one section
				// must not hide another's write error from the backoff
				// (OnlyStale holds only when all of them are stale).
				for _, r := range results {
					if !sectionSettled(r.Err) {
						err = errors.Join(err, fmt.Errorf("section %s: %w", r.Section, r.Err))
					}
				}
			} else if noPodSections(c) {
				// No section a pod mark holds, and nothing a pod mark
				// still judges (noPodSections): an older mark goes, as for
				// an Unselected pod, through the shared failure accounting
				// that the refresh's unmarkDeselected backoff reads
				// (Copilot #1178 4802098741). A Strict pod with a shape
				// keeps its mark (fail-closed).
				err = n.Unmark(ctx, p.sb, c.Seq, deadline)
			}
		case sandboxpolicy.PodUnselected:
			err = n.Unmark(ctx, p.sb, c.Seq, deadline)
		default:
			// Unknown: the mark and the memo stay, and the pod is classified
			// again on the next refresh, with no backoff (S5b review v1 B1).
			// The retry history of a failing write is left as it is: an
			// Unknown between two failures of the same write would restart
			// its schedule, and a pod whose GET flaps would be written on
			// every refresh (S5b review v2 C2). It holds back only that same
			// write (failKey, failCgroup): another outcome, or another
			// cgroup, is written at once.
			continue
		}
		if err != nil && !errors.Is(err, errSandboxRemoved) {
			n.s.report(fmt.Errorf("start gate: reclassifying pod %s/%s: %w", p.pod.Namespace, p.pod.Name, err))
		}
		n.mu.Lock()
		if q, ok := n.payloads[p.pod.UID]; ok && q.sb.ID == p.sb.ID {
			if err == nil {
				q.seq, q.fails, q.retryAt, q.failKey = seq, 0, time.Time{}, ""
			} else if c.Class == sandboxpolicy.PodSelected && c.Strict && len(c.Sections) > 0 || sandboxpolicy.OnlyStale(err) {
				// A failed Strict mark never backs off (Copilot #1178
				// 4792364075): a running pod with no record of the section
				// gets none from BindPodsAt (its containers started), so
				// only this retry can protect it. Nor does a refusal as
				// stale: the next refresh's newer sequence resolves it.
				q.fails, q.retryAt, q.failKey = 0, time.Time{}, ""
			} else {
				if q.failKey != key || q.failCgroup != q.sb.CgroupID {
					q.fails = 0
				}
				q.fails++
				q.failKey, q.failCgroup = key, q.sb.CgroupID
				q.retryAt = n.now()
				// The shift is clamped to [0, 4] on its own, so no edit of the
				// guard can make it negative (S5b review v1 B7).
				if q.fails > 1 {
					q.retryAt = q.retryAt.Add(min(reclassifyBackoffMin<<min(max(q.fails-2, 0), 4), reclassifyBackoffMax))
				}
			}
			n.payloads[p.pod.UID] = q
		}
		n.mu.Unlock()
	}
}

// startGateStatus is the plugin's per-pod start-gate state (nil with the
// gate off).
func (s *Service) startGateStatus() []startgate.PodStatus {
	if p := s.nriPlugin.Load(); p != nil {
		return p.Status()
	}
	return nil
}

// startGateEvicted is the plugin's evicted status entries (0 with the gate
// off).
func (s *Service) startGateEvicted() uint64 {
	if p := s.nriPlugin.Load(); p != nil {
		return p.Evicted()
	}
	return 0
}

// startGateConn is the gate's connection state: the plugin's, or a static
// Unavailable carrying the enable error when EnableNRIStartGate failed (ok
// false with the gate off: not attempted).
func (s *Service) startGateConn() (startgate.ConnStatus, bool) {
	if p := s.nriPlugin.Load(); p != nil {
		return p.Connection(), true
	}
	if msg := s.startGateEnableErr.Load(); msg != nil {
		return startgate.ConnStatus{State: startgate.ConnUnavailable, LastError: *msg}, true
	}
	return startgate.ConnStatus{}, false
}

// startGateWriter wraps inner with the start-gate status writer (the pods'
// start-gate states and the gate's connection).
func (s *Service) startGateWriter(inner sandboxpolicy.StatusWriter) startGateStatusWriter {
	return startGateStatusWriter{inner: inner, states: s.startGateStatus, evicted: s.startGateEvicted, conn: s.startGateConn, nodeRuntime: s.nodeRuntime, gateOff: !startgate.Buildable() || !s.options.StartGate}
}

// startGateStatusLimit bounds the pods one condition lists.
const startGateStatusLimit = 20

// startGateStatusWriter adds the start-gate state of the pods a policy
// selects to its node status (S7): one condition, StartGatePods, False,
// listing pending, faulted, not start-gated, Audit-degraded and ungated-start
// pods (UngatedStart: created or started while the gate was not
// connected). It comes from the plugin's own decisions, never from slot
// counters, and it claims no protection: Confirmed pods are not listed and
// the condition is never True. With the gate off (no states) the report
// passes unchanged.
//
// It also reports the gate's connection (design §12.2, applyStartGateConn):
// StartGateUnavailable, and Strict policies Degraded, while the gate is not
// connected. With the gate off (conn reports no plugin) nothing changes,
// except that a policy that is Strict for exec is Degraded
// (ExecBoundAfterStartReason, gateOff).
type startGateStatusWriter struct {
	inner  sandboxpolicy.StatusWriter
	states func() []startgate.PodStatus
	// evicted counts the entries the plugin evicted when its status was
	// full (nil: none).
	evicted func() uint64
	// conn is the gate's connection state (nil, or ok false: gate off).
	conn func() (startgate.ConnStatus, bool)
	// nodeRuntime is the Node's status.nodeInfo.containerRuntimeVersion
	// (the runtime named while the gate is not connected).
	nodeRuntime string
	// gateOff: the gate is off on this node (not built, or
	// sandboxPolicyStartGateEnabled unset, the default), so exec is bound
	// after each container starts. A gate that is configured but failed to
	// enable is not off: conn reports it Unavailable.
	gateOff bool
}

func (w startGateStatusWriter) WriteStatus(ctx context.Context, report *sandboxapi.SandboxPolicyNodeStatus) error {
	var states []startgate.PodStatus
	var evicted uint64
	var conn startgate.ConnStatus
	gated := false
	if report != nil && report.Status != nil {
		if w.conn != nil {
			conn, gated = w.conn()
			gated = gated && conn.State != startgate.ConnConnected
		}
		if w.states != nil {
			for _, st := range w.states() {
				if slices.Contains(st.Policies, report.Spec.PolicyRef.UID) {
					states = append(states, st)
				}
			}
		}
		if w.evicted != nil {
			evicted = w.evicted()
		}
	}
	afterStart := w.gateOff && report != nil && report.Status != nil &&
		sandboxpolicy.PolicyGateFrom(ctx) != sandboxpolicy.PolicyGateOff && sandboxpolicy.PolicyExecStrictFrom(ctx)
	// The overflow notice goes on every policy's report, even one whose
	// entries were all evicted (S5 review v2 N5).
	if len(states) == 0 && evicted == 0 && !gated && !afterStart {
		return w.inner.WriteStatus(ctx, report)
	}
	out := report.DeepCopy()
	if gated {
		applyStartGateConn(out.Status, conn, w.nodeRuntime, sandboxpolicy.PolicyGateFrom(ctx))
	}
	if afterStart {
		setExecFenceDegraded(out.Status, ExecBoundAfterStartReason, execBoundAfterStartMessage)
	}
	if len(states) == 0 && evicted == 0 {
		return w.inner.WriteStatus(ctx, out)
	}
	// The status keeps the first api.MaxStatusDiagnosticLength runes of a
	// message: the head and the overflow notice are reserved first, and a
	// pod entry is added only while the "and N more" after it still fits
	// (CodeRabbit #1176 4810415622).
	head := fmt.Sprintf("%d pods selected by this policy were not confirmed by the start gate at its last decision: ", len(states))
	var notice string
	budget := sandboxapi.MaxStatusDiagnosticLength - utf8.RuneCountInString(head)
	if evicted > 0 {
		notice = fmt.Sprintf("the node's start-gate status overflowed: %d older entries evicted, so pods of this policy may be missing from this list", evicted)
		budget -= utf8.RuneCountInString(notice) + len("; ")
	}
	parts := startGateEntries(states, budget)
	if notice != "" {
		parts = append(parts, notice)
	}
	out.Status.Conditions = append(out.Status.Conditions, metav1.Condition{
		Type: "StartGatePods", Status: metav1.ConditionFalse, Reason: "StartGateStates",
		Message:            head + strings.Join(parts, "; "),
		LastTransitionTime: out.Status.LastReported,
	})
	return w.inner.WriteStatus(ctx, out)
}

// startGateEntryFloor is the fewest runes an entry is cut to while
// startGateEntries places two pods or more; below it, the rest go to "and
// N more". It leaves every cut form room for its State.
const startGateEntryFloor = 48

// startGateEntries are the StartGatePods entries ("ns/name: State
// (reason)"), joined by "; " within budget runes: as many pods as fit, up
// to startGateStatusLimit, with every entry longer than one common length
// c cut to exactly c runes, then "and N more" for the rest. c is at least
// startGateEntryFloor when two pods or more are placed; one pod is placed
// whenever any cut form of it fits. A cut entry keeps its State: the reason
// is cut first ("ns/name: State (rea…"), and a key longer than c is cut in
// the middle of its "ns/name" ("ns/na…me: State"; CodeRabbit #1270
// 4873994865). So no single entry hides every pod (Alon #1270 4873474493),
// though the floor can move pods into "and N more" when the budget is tight
// (CodeRabbit #1270 4874608610).
func startGateEntries(states []startgate.PodStatus, budget int) []string {
	if len(states) == 0 {
		return nil // the eviction notice alone (abfa2c8, CR6)
	}
	more := func(n int) string { return fmt.Sprintf("and %d more", n) }
	entries := make([][]rune, len(states))
	ids := make([][]rune, len(states))   // "ns/name"
	tails := make([][]rune, len(states)) // ": State"
	for i, st := range states {
		ids[i] = []rune(st.Namespace + "/" + st.Name)
		tails[i] = []rune(": " + string(st.State))
		entries[i] = []rune(fmt.Sprintf("%s/%s: %s (%s)", st.Namespace, st.Name, st.State, st.Reason))
	}
	// least is the shortest cut form of entry i: "…: State".
	least := func(i int) int { return min(len(entries[i]), 1+len(tails[i])) }
	// cut is entry i cut to c runes (c >= least(i)).
	cut := func(i, c int) string {
		e := entries[i]
		switch key := len(ids[i]) + len(tails[i]); {
		case len(e) <= c:
			return string(e)
		case key+1 <= c:
			return string(e[:c-1]) + "…"
		default:
			m := c - len(tails[i]) - 1 // the runes of "ns/name" kept
			head := (m + 1) / 2
			return string(ids[i][:head]) + "…" + string(ids[i][len(ids[i])-(m-head):]) + string(tails[i])
		}
	}
	for k := min(len(states), startGateStatusLimit); k > 0; k-- {
		avail := budget - 2*(k-1)
		if rest := len(states) - k; rest > 0 {
			avail -= len("; ") + utf8.RuneCountInString(more(rest))
		}
		// The longest common length c that fits (binary search: the
		// total grows with c).
		lo, hi, floor, fits := 0, 0, 0, false
		for i := range k {
			hi, floor = max(hi, len(entries[i])), max(floor, least(i))
		}
		for lo <= hi {
			c, total := (lo+hi)/2, 0
			for i := range k {
				total += min(len(entries[i]), c)
			}
			if total <= avail {
				lo, fits = c+1, true
			} else {
				hi = c - 1
			}
		}
		c, whole := hi, true
		for i := range k {
			whole = whole && len(entries[i]) <= c
		}
		if k > 1 {
			floor = max(floor, startGateEntryFloor)
		}
		if !fits || (c < floor && !whole) {
			continue
		}
		parts := make([]string, 0, k+1)
		for i := range k {
			parts = append(parts, cut(i, c))
		}
		if rest := len(states) - k; rest > 0 {
			parts = append(parts, more(rest))
		}
		return parts
	}
	return []string{more(len(states))}
}

// ExecBoundAfterStartReason is the Degraded reason of a policy that is
// Strict for exec on a node with the start gate off: exec is bound after
// each container starts, so a container that forks before its bind is
// refused (owner decision 3 on SUB-10285). Ready is not changed.
const ExecBoundAfterStartReason = "ExecBoundAfterStart"

const execBoundAfterStartMessage = "the NRI start gate is off on this node (sandboxPolicyStartGateEnabled), so Strict exec is bound after each container starts: " +
	"a container that forks before its bind is refused, and its execs fail closed (it may crash-loop); " +
	"enable the start gate (containerd 2.0 or later) to bind exec before the container starts"

// StartGateUnavailableReason is the condition type, and the Ready and
// Degraded reason of a Strict policy, while the start gate is not
// connected (design §12.2). StartGateConnectingReason is the condition's
// reason (Unknown) inside the grace.
const (
	StartGateUnavailableReason = "StartGateUnavailable"
	StartGateConnectingReason  = "StartGateConnecting"
)

// startGateLastErrorAt is " (at <UTC time>)" for the time of conn's last
// error, or "" when it is unknown (s7r F5: an old error is told apart). It
// is when the error was last recorded: a repeat of the same error (each
// failed reconnect) moves it, and status writes coalesce such changes.
func startGateLastErrorAt(conn startgate.ConnStatus) string {
	if conn.LastErrorAt.IsZero() {
		return ""
	}
	return " (at " + conn.LastErrorAt.UTC().Format(time.RFC3339) + ")"
}

// startGateErrorLimit bounds the last error in the condition message, so
// the gaps after it survive the status bound.
const startGateErrorLimit = 120

// startGateGaps are the gaps of a node without the gate (design §12.4).
// Slot loss on a refused adoption (IG #44) is not named: the pinned IG
// carries its fix (kubescape/inspektor-gadget#49).
const startGateGaps = "not covered: early fork or in-place restart (adoption refused: Strict denies the container's execs, Audit misses them); " +
	"pods created while node-agent is down (unenforced until bound); required_plugins cannot require the gate"

// startGateStrictMessage is the Ready and Degraded message of a Strict
// policy while the gate is unavailable.
const startGateStrictMessage = "the NRI start gate is unavailable, so Strict pods created on this node are not held before they start (see StartGateUnavailable)"

// startGateRuntime names the runtime: its name and version from NRI
// Configure while connected, otherwise the Node's containerRuntimeVersion.
func startGateRuntime(conn startgate.ConnStatus, nodeRuntime string) string {
	if conn.State == startgate.ConnConnected && conn.Runtime != "" {
		return strings.TrimSpace(conn.Runtime + " " + conn.Version)
	}
	if nodeRuntime != "" {
		return nodeRuntime
	}
	return "unknown runtime"
}

// applyStartGateConn adds the gate's connection state to a report (design
// §12.2): Connecting adds StartGateUnavailable Unknown; Unavailable adds it
// True with the runtime, the last error and the gaps, and makes a Strict
// policy Degraded and never Ready (a stop report keeps its Ready). An Off
// policy gets nothing: the gate holds nothing for it.
func applyStartGateConn(status *sandboxapi.NodeStatus, conn startgate.ConnStatus, nodeRuntime string, class sandboxpolicy.PolicyGateClass) {
	if class == sandboxpolicy.PolicyGateOff {
		return
	}
	lastErr := ""
	if conn.LastError != "" {
		e := conn.LastError
		if utf8.RuneCountInString(e) > startGateErrorLimit {
			e = string([]rune(e)[:startGateErrorLimit]) + "..."
		}
		lastErr = "; last error" + startGateLastErrorAt(conn) + ": " + e
	}
	runtime := startGateRuntime(conn, nodeRuntime)
	condition := metav1.Condition{Type: StartGateUnavailableReason, ObservedGeneration: status.ObservedGeneration, LastTransitionTime: status.LastReported}
	switch conn.State {
	case startgate.ConnConnecting:
		condition.Status, condition.Reason = metav1.ConditionUnknown, StartGateConnectingReason
		condition.Message = fmt.Sprintf("the NRI start gate is connecting to the container runtime (%s)%s", runtime, lastErr)
	default:
		condition.Status, condition.Reason = metav1.ConditionTrue, StartGateUnavailableReason
		condition.Message = fmt.Sprintf("the NRI start gate has not been connected to the container runtime (%s) for %v%s; %s", runtime, startgate.ConnectGrace, lastErr, startGateGaps)
	}
	status.Truncated = sandboxpolicy.BoundCondition(&condition) || status.Truncated
	status.Conditions = append(status.Conditions, condition)
	if condition.Status != metav1.ConditionTrue || class != sandboxpolicy.PolicyGateStrict {
		return
	}
	for i, c := range status.Conditions {
		if c.Type != "Ready" || c.Status == metav1.ConditionFalse || c.Reason == sandboxpolicy.AgentStoppingReason || c.Reason == sandboxpolicy.AgentStoppingUnconfirmedReason {
			continue
		}
		c.Status, c.Reason, c.Message = metav1.ConditionFalse, StartGateUnavailableReason, startGateStrictMessage
		status.Conditions[i] = c
	}
	setExecFenceDegraded(status, StartGateUnavailableReason, startGateStrictMessage)
}
