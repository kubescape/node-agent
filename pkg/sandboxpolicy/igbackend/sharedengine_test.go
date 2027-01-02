package igbackend

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type fakeSharedSession struct {
	node     *fakeSharedNode
	cgroup   uint64
	scope    uint64
	route    uint64 // last committed route generation
	epoch    uint64 // root epoch of the committed policy
	lease    fullruntime.BindingLease
	compiles int
	// stale: PublishCompiled refusals as stale (another commit moved the route).
	stale      int
	publishErr error
	// inputs records every policy Compile saw; publishErrFor, when set,
	// refuses a publication of the last compiled input before any commit.
	inputs        []fullruntime.SharedBindingPolicy
	publishErrFor func(fullruntime.SharedBindingPolicy) error
	// compileErr fails Compile (IG answers ErrSharedBindingWithdrawn there).
	compileErr error
	// withdrawn: like IG, an ErrSharedPublishUnknown answer latches the
	// session withdrawn: Compile and PublishCompiled then answer
	// ErrSharedBindingWithdrawn.
	withdrawn bool
	onPublish func(fullruntime.SharedCompiled)
	// receiptScope overrides the scope PublishCompiled reports;
	// receiptGeneration (nonzero) offsets the generation it reports.
	receiptScope      *uint64
	receiptGeneration uint64
	removedAt         []uint64
	removeErr         error
	// status amends what Inspect reports (product receipts, faults).
	status func(*fullruntime.SharedBindingStatus)
	// eligibility answers ClassChangeEligibility (eligibilityErr first).
	eligibility    fullruntime.SharedClassChangeEligibility
	eligibilityErr error
	// eligibilityReads counts ClassChangeEligibility calls.
	eligibilityReads int
}

func (s *fakeSharedSession) ClassChangeEligibility(context.Context) (fullruntime.SharedClassChangeEligibility, error) {
	s.eligibilityReads++
	return s.eligibility, s.eligibilityErr
}

func (s *fakeSharedSession) Compile(p fullruntime.SharedBindingPolicy) (fullruntime.SharedCompiled, error) {
	s.compiles++
	s.inputs = append(s.inputs, p)
	if s.withdrawn {
		return fullruntime.SharedCompiled{}, fmt.Errorf("fake: %w", fullruntime.ErrSharedBindingWithdrawn)
	}
	if s.compileErr != nil {
		return fullruntime.SharedCompiled{}, s.compileErr
	}
	if p.Source == nil || p.Container == "" {
		return fullruntime.SharedCompiled{}, fmt.Errorf("fake: invalid policy")
	}
	// Like IG: a revision of the same policy UID retains its root epoch.
	activated := map[string]uint64{}
	if s.epoch != 0 {
		activated[p.Source.ID] = s.epoch
	}
	program, err := fullpolicy.CompileKernelWithRoleEpochs([]fullpolicy.Policy{*p.Source}, s.route+1, p.Container, activated)
	if err != nil {
		return fullruntime.SharedCompiled{}, err
	}
	kp, err := fullpolicy.Decode[fullpolicy.KernelPolicy](program.Entries[fullpolicy.KernelPolicyBase])
	if err != nil {
		return fullruntime.SharedCompiled{}, err
	}
	return fullruntime.SharedCompiled{Generation: s.route + 1, Program: program, Epochs: map[string]uint64{p.Source.ID: kp.RootEpoch}}, nil
}

func (s *fakeSharedSession) PublishCompiled(_ context.Context, c fullruntime.SharedCompiled) (fullruntime.SharedRouteState, error) {
	if c.Generation != s.route+1 {
		return fullruntime.SharedRouteState{}, fmt.Errorf("fake: %w", fullruntime.ErrSharedCompiledStale)
	}
	if s.stale > 0 {
		s.stale--
		s.route++ // a concurrent commit moved the route
		return fullruntime.SharedRouteState{}, fmt.Errorf("fake race: %w", fullruntime.ErrSharedCompiledStale)
	}
	if s.withdrawn {
		return fullruntime.SharedRouteState{}, fmt.Errorf("fake: %w", fullruntime.ErrSharedBindingWithdrawn)
	}
	if s.publishErr != nil {
		s.withdrawn = errors.As(s.publishErr, new(*fullruntime.ErrSharedPublishUnknown))
		return fullruntime.SharedRouteState{}, s.publishErr
	}
	if s.publishErrFor != nil && len(s.inputs) > 0 {
		if err := s.publishErrFor(s.inputs[len(s.inputs)-1]); err != nil {
			return fullruntime.SharedRouteState{}, err
		}
	}
	if s.onPublish != nil {
		s.onPublish(c) // kernel commit precedes the Go receipt
	}
	s.route = c.Generation
	for _, epoch := range c.Epochs {
		s.epoch = epoch
	}
	scope := s.scope
	if s.receiptScope != nil {
		scope = *s.receiptScope
	}
	s.route += s.receiptGeneration
	return fullruntime.SharedRouteState{Cgroup: s.cgroup, Scope: scope, Generation: s.route, Class: 2}, nil
}

func (s *fakeSharedSession) Inspect() fullruntime.SharedBindingStatus {
	status := fullruntime.SharedBindingStatus{ScopeCookie: s.scope, CgroupID: s.cgroup, Generation: s.route, RoutePublished: s.route != 0}
	if s.status != nil {
		s.status(&status)
	}
	return status
}

func (s *fakeSharedSession) Remove(_ context.Context, generation uint64) error {
	s.removedAt = append(s.removedAt, generation)
	if generation != s.route {
		return fmt.Errorf("fake: remove at %d, route %d", generation, s.route)
	}
	return s.removeErr
}

// heldLeakDetails names a live binding's leak, remembers a gone container's
// name for its withdrawn-route leak, falls back to the slot for an unseen
// scope, and forgets every name once a scope is no longer held.
func TestSharedEngineHeldLeakDetails(t *testing.T) {
	node := &fakeSharedNode{}
	e := &SharedEngine{node: node, instances: map[*sharedInstance]struct{}{}}
	live := &sharedInstance{binding: sandboxpolicy.Binding{Namespace: "ns", PodName: "p", ContainerName: "c"}, scope: 7}
	e.instances[live] = struct{}{}

	// Read 1: a live binding's leak (named) and an unseen scope (slot fallback).
	// Scope 7 also has unreaped slots: an own ExecTaskLimit line, not a leak.
	node.held = []fullruntime.SharedHeldLeak{
		{Slot: 1, Scope: 7, Suspected: 2, Unreaped: 4},
		{Slot: 3, Scope: 9, State: fullruntime.SharedLeakUnreadable},
	}
	leak, unreaped := e.heldLeakDetails(node)
	if len(leak) != 2 || !strings.Contains(leak[0], "ns/p/c") || !strings.Contains(leak[0], "no live owner") {
		t.Fatalf("read1 leak lines: %v", leak)
	}
	if !strings.Contains(leak[1], "exec binding slot 3") || !strings.Contains(leak[1], "could not read") {
		t.Fatalf("read1 unseen slot fallback: %v", leak)
	}
	if len(unreaped) != 1 || !strings.Contains(unreaped[0], "ns/p/c") || !strings.Contains(unreaped[0], "were not reaped") || strings.Contains(unreaped[0], "leak") {
		t.Fatalf("read1 unreaped line (not a leak): %v", unreaped)
	}
	e.leakMu.Lock()
	_, remembered9 := e.leakNames[9]
	e.leakMu.Unlock()
	if remembered9 {
		t.Fatal("an unnamed scope must not be remembered")
	}

	// Read 2 (error): the names from read 1 must survive, one line says so.
	node.heldErr = errors.New("map read failed")
	leak, unreaped = e.heldLeakDetails(node)
	if len(leak) != 1 || !strings.Contains(leak[0], "could not be read") || unreaped != nil {
		t.Fatalf("read2 error line: %v / %v", leak, unreaped)
	}
	e.leakMu.Lock()
	kept7 := e.leakNames[7]
	e.leakMu.Unlock()
	if kept7 != "ns/p/c" {
		t.Fatalf("a failed read must keep the gone container's name, got %q", kept7)
	}
	node.heldErr = nil

	// Read 3: the scope-7 container is gone (binding removed) but still held
	// and withdrawn; its name is remembered from read 1, no unreaped now.
	delete(e.instances, live)
	node.held = []fullruntime.SharedHeldLeak{{Slot: 1, Scope: 7, Suspected: 2, Withdrawn: true}}
	leak, unreaped = e.heldLeakDetails(node)
	if len(leak) != 1 || !strings.Contains(leak[0], "ns/p/c") || !strings.Contains(leak[0], "container gone") || unreaped != nil {
		t.Fatalf("read3 remembered gone name: %v / %v", leak, unreaped)
	}

	// Read 4: an entry with only unreaped slots is not a leak (no leak line).
	node.held = []fullruntime.SharedHeldLeak{{Slot: 1, Scope: 7, Unreaped: 2, Withdrawn: true}}
	leak, unreaped = e.heldLeakDetails(node)
	if len(leak) != 0 || len(unreaped) != 1 {
		t.Fatalf("read4 unreaped-only must not be a leak: %v / %v", leak, unreaped)
	}

	// Read 5: nothing held (slot recycled); every name forgotten, no detail.
	node.held = nil
	if leak, unreaped := e.heldLeakDetails(node); leak != nil || unreaped != nil {
		t.Fatalf("read5 cleared: %v / %v", leak, unreaped)
	}
	e.leakMu.Lock()
	n := len(e.leakNames)
	e.leakMu.Unlock()
	if n != 0 {
		t.Fatalf("names not cleared after recycle: %d", n)
	}
}

// ExecLimitLeak maps SharedBindingStatus to the report: a limit only when the
// refusal count is readable, Unreaped only with the TASK share full, and the
// leak only when a check completed (not NotDue) or was unreadable.
func TestSharedInstanceExecLimitLeak(t *testing.T) {
	leak := func(mut func(*fullruntime.SharedBindingStatus)) sandboxpolicy.ExecLimitLeak {
		return (&sharedInstance{session: &fakeSharedSession{route: 1, status: mut}}).ExecLimitLeak()
	}
	// RefusalsKnown false: no limit asserted, but used/limit still carried.
	if got := leak(func(s *fullruntime.SharedBindingStatus) {
		s.RefusedTaskActive, s.RefusedWorkActive = true, true
		s.TaskUsed, s.TaskLimit = 90, 128
	}); got.TaskLimited || got.WorkLimited || got.TaskUsed != 90 || got.TaskLimit != 128 {
		t.Fatalf("refusals unknown must not assert a limit: %+v", got)
	}
	// TASK active with the share full: TaskLimited and Unreaped; WORK inactive.
	if got := leak(func(s *fullruntime.SharedBindingStatus) {
		s.RefusalsKnown, s.RefusedTaskActive = true, true
		s.TaskUsed, s.TaskLimit, s.Unreaped = 128, 128, 5
	}); !got.TaskLimited || got.WorkLimited || got.Unreaped != 5 {
		t.Fatalf("task-limited mapping: %+v", got)
	}
	// Unreaped is meaningful only with the TASK share full (WORK only here).
	if got := leak(func(s *fullruntime.SharedBindingStatus) {
		s.RefusalsKnown, s.RefusedWorkActive, s.Unreaped = true, true, 7
	}); got.TaskLimited || !got.WorkLimited || got.Unreaped != 0 {
		t.Fatalf("unreaped only with task full: %+v", got)
	}
	// StalledActive is carried only with readable refusal counts.
	if got := leak(func(s *fullruntime.SharedBindingStatus) {
		s.RefusalsKnown, s.RefusedTaskActive, s.StalledActive = true, true, true
	}); !got.Stalled || !got.TaskLimited {
		t.Fatalf("stalled mapping: %+v", got)
	}
	if got := leak(func(s *fullruntime.SharedBindingStatus) {
		s.RefusedTaskActive, s.StalledActive = true, true
	}); got.Stalled {
		t.Fatalf("refusals unknown must not assert a stall: %+v", got)
	}
	// An Audit binding held past its TASK limit stays TaskLimited also with
	// unreadable refusal counts, and carries the running count and whether it
	// is known.
	if got := leak(func(s *fullruntime.SharedBindingStatus) {
		s.OverLimitHeld, s.OverLimitRunning, s.OverLimitKnown = true, 13, true
		s.TaskUsed, s.TaskLimit, s.Unreaped = 128, 128, 2
	}); !got.TaskLimited || !got.OverLimitHeld || got.OverLimitRunning != 13 || !got.OverLimitKnown || got.Unreaped != 2 || got.Stalled {
		t.Fatalf("over-limit hold with refusals unknown: %+v", got)
	}
	if got := leak(func(s *fullruntime.SharedBindingStatus) {
		s.OverLimitHeld = true
	}); !got.TaskLimited || !got.OverLimitHeld || got.OverLimitKnown {
		t.Fatalf("over-limit hold with an unknown count: %+v", got)
	}
	// LeakState Checked reports SuspectedLeaks; NotDue reports nothing.
	if got := leak(func(s *fullruntime.SharedBindingStatus) {
		s.LeakState, s.SuspectedLeaks = fullruntime.SharedLeakChecked, 3
	}); got.SuspectedLeaks != 3 || got.LeakUnreadable {
		t.Fatalf("checked leak: %+v", got)
	}
	if got := leak(func(s *fullruntime.SharedBindingStatus) {
		s.LeakState, s.SuspectedLeaks = fullruntime.SharedLeakNotDue, 9
	}); got.SuspectedLeaks != 0 || got.LeakUnreadable {
		t.Fatalf("not-due leak must report nothing: %+v", got)
	}
	// Unreadable sets the flag, no count.
	if got := leak(func(s *fullruntime.SharedBindingStatus) {
		s.LeakState = fullruntime.SharedLeakUnreadable
	}); !got.LeakUnreadable || got.SuspectedLeaks != 0 {
		t.Fatalf("unreadable leak: %+v", got)
	}
}

type fakeSharedNode struct {
	mu         sync.Mutex
	sessions   []*fakeSharedSession
	route0     uint64 // initial route generation of new sessions (retained account)
	nextScope  uint64
	stopErr    error
	stops      int
	ready      error
	degraded   error
	fail       fullruntime.SharedFailClosedHealth
	failErr    error
	counters   fullruntime.KernelEventCounters
	onBind     func(*fakeSharedSession)
	bindErr    error // Bind refuses, closing the lease if it acquired one
	preAcquire bool  // bindErr refuses before Acquire (IG's capacity check)
	held       []fullruntime.SharedHeldLeak
	heldErr    error
	adoptions  []fullruntime.SharedAdoptionStatus
	adoptErr   error
	slots      uint64 // BindingSlots
}

func (n *fakeSharedNode) BindingSlots() uint64 { return n.slots }

func (n *fakeSharedNode) HeldLeaks() ([]fullruntime.SharedHeldLeak, error) {
	return n.held, n.heldErr
}

func (n *fakeSharedNode) AdoptionReport() ([]fullruntime.SharedAdoptionStatus, map[string]uint64, error) {
	if n.adoptErr != nil {
		return nil, nil, n.adoptErr
	}
	return n.adoptions, map[string]uint64{}, nil
}

func (n *fakeSharedNode) Bind(ctx context.Context, c fullruntime.SharedBindingConfig) (sharedSession, error) {
	if n.bindErr != nil && n.preAcquire {
		return nil, n.bindErr
	}
	lease, err := c.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	if n.bindErr != nil {
		_ = lease.Close()
		return nil, n.bindErr
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.nextScope++
	s := &fakeSharedSession{node: n, cgroup: c.CgroupID, scope: 100 + n.nextScope, route: n.route0, lease: lease}
	n.sessions = append(n.sessions, s)
	if n.onBind != nil {
		n.onBind(s)
	}
	return s, nil
}

func (n *fakeSharedNode) StopNode(context.Context) error {
	n.stops++
	if n.stopErr != nil {
		return n.stopErr
	}
	for _, s := range n.sessions {
		if s.lease != nil {
			_ = s.lease.Close() // pins are released with the node
			s.lease = nil
		}
	}
	return nil
}
func (n *fakeSharedNode) Ready() error    { return n.ready }
func (n *fakeSharedNode) Degraded() error { return n.degraded }
func (n *fakeSharedNode) KernelEventCounters() (fullruntime.KernelEventCounters, error) {
	return n.counters, nil
}
func (n *fakeSharedNode) FailClosedHealth() (fullruntime.SharedFailClosedHealth, error) {
	return n.fail, n.failErr
}
func (n *fakeSharedNode) ArgvHealth() (fullruntime.SharedArgvHealth, error) {
	return fullruntime.SharedArgvHealth{}, fullruntime.ErrSharedNativeUnavailable
}

func (n *fakeSharedNode) FactHealth() (fullruntime.SharedFactHealth, error) {
	return fullruntime.SharedFactHealth{Passes: 3}, nil
}

type collectingReceiver struct {
	mu       sync.Mutex
	verdicts []sandboxpolicy.Verdict
}

func (r *collectingReceiver) ReportVerdict(_ context.Context, v sandboxpolicy.Verdict) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.verdicts = append(r.verdicts, v)
	return nil
}

func singlePlan() sandboxpolicy.Plan {
	p := verdictPlan()
	p.Policies = p.Policies[:1]
	return p
}

type sharedFixture struct {
	engine   *SharedEngine
	node     *fakeSharedNode
	backend  *FullBackend
	source   *fullTestSource
	receiver *collectingReceiver
	errs     []error
	starts   int
	binding  sandboxpolicy.Binding
}

// newSharedFixture is an engine over a fake Ready node whose binding
// receipts are attached (newProductFixture).
func newSharedFixture(t *testing.T) *sharedFixture {
	t.Helper()
	return newProductFixture(t)
}

func newEngineFixture(t *testing.T) *sharedFixture {
	t.Helper()
	f := &sharedFixture{node: &fakeSharedNode{route0: 9}, source: &fullTestSource{lease: &fullTestLease{}}, receiver: &collectingReceiver{}}
	f.engine = newSharedEngine(func(context.Context) (sharedNode, error) { f.starts++; return f.node, nil }, func(err error) { f.errs = append(f.errs, err) })
	var err error
	f.backend, err = NewFull(f.engine, f.source, f.receiver, func(err error) { f.errs = append(f.errs, err) })
	if err != nil {
		t.Fatal(err)
	}
	f.binding = sandboxpolicy.Binding{Runtime: "containerd", ContainerID: "id", ContainerName: "app", CgroupID: 19, PID: 20, MountNamespace: 21}
	return f
}

// event is one shared verdict of rule bit 2 (enforce-deny) at route generation.
func sharedEvent(scope, route uint64) RawFullVerdict { return sharedEventFor(19, scope, route) }

func sharedEventFor(cgroup, scope, route uint64) RawFullVerdict {
	return RawFullVerdict{RawVerdict: RawVerdict{Generation: route, Cgroup: cgroup, Deny: 1, Mode: 2, PID: 7, PathResult: -1}, MatchedRules: [4]uint64{4}, Shared: true, ExecClass: 2, Scope: scope, ExecID: 3, Pass: 1, FactsUnknown: 1, HasTaskCookie: true, TaskCookie: 77, LoadEpoch: 0x5eed}
}

func TestSharedEngineBackendLifecycle(t *testing.T) {
	f := newSharedFixture(t)
	ctx := context.Background()
	r, err := f.backend.Replace(ctx, f.binding, singlePlan())
	if !r.Committed || r.ProtectionUnconfirmed || r.ActiveRevision != "combined-revision" || err != nil {
		t.Fatalf("first replace %+v %v", r, err)
	}
	if f.starts != 1 || len(f.node.sessions) != 1 || f.source.calls != 1 {
		t.Fatalf("starts %d sessions %d prepares %d", f.starts, len(f.node.sessions), f.source.calls)
	}
	s := f.node.sessions[0]
	if s.route != 10 || s.lease == nil {
		t.Fatalf("route %d lease %v", s.route, s.lease)
	}
	// Route generation 10 decodes with the backend's generation-1 provenance.
	f.engine.route(sharedEvent(s.scope, 10))
	if len(f.receiver.verdicts) != 1 || len(f.errs) != 0 {
		t.Fatalf("verdicts %+v errors %v", f.receiver.verdicts, f.errs)
	}
	v := f.receiver.verdicts[0]
	if v.Rule != "enforce-deny" || v.Verdict != api.ActionDeny || v.PID != 7 || v.Pass == nil || *v.Pass != 1 || v.ExecID == nil || *v.ExecID != 3 || v.TaskCookie == nil || *v.TaskCookie != 77 || v.LoadEpoch == nil || *v.LoadEpoch != 0x5eed {
		t.Fatalf("verdict %+v", v)
	}
	// D1: an Audit fault event decodes as a would-deny operational error.
	fault := sharedEvent(s.scope, 10)
	fault.Mode, fault.Error, fault.Pass, fault.MatchedRules = 1, 1, sharedVerdictPassUnknown, [4]uint64{}
	f.engine.route(fault)
	if len(f.receiver.verdicts) != 2 || len(f.errs) != 0 {
		t.Fatalf("fault verdicts %d errors %v", len(f.receiver.verdicts), f.errs)
	}
	if v := f.receiver.verdicts[1]; !v.WouldDeny || v.Reason != "operational_error" || v.Pass != nil || v.MatchesComplete {
		t.Fatalf("audit fault %+v", v)
	}
	// SUB-10297: the fault of a refused runtime entry (kubectl exec) has no
	// receipt but carries its route's scope and generation (IG takes them
	// from the pass's claim), and error 4: it routes like any event and
	// exports as reason runtime_entry (Strict: enforced deny; Audit:
	// would-deny), with exec_id 0 and no task cookie.
	entry := sharedEvent(s.scope, 10)
	entry.Error, entry.Pass, entry.MatchedRules, entry.ExecID, entry.HasTaskCookie, entry.TaskCookie = sharedVerdictErrorEntry, sharedVerdictPassUnknown, [4]uint64{}, 0, false, 0
	f.engine.route(entry)
	auditEntry := entry
	auditEntry.Mode, auditEntry.ExecClass = 1, 1
	f.engine.route(auditEntry)
	if len(f.receiver.verdicts) != 4 || len(f.errs) != 0 {
		t.Fatalf("entry fault verdicts %d errors %v", len(f.receiver.verdicts), f.errs)
	}
	if v := f.receiver.verdicts[2]; v.Verdict != api.ActionDeny || v.WouldDeny || v.Mode != api.RuleEnforce || v.Reason != "runtime_entry" || v.Revision != "combined-revision" || v.Scope == nil || *v.Scope != s.scope || v.ExecID == nil || *v.ExecID != 0 || v.TaskCookie != nil {
		t.Fatalf("strict entry fault %+v", v)
	}
	if v := f.receiver.verdicts[3]; !v.WouldDeny || v.Mode != api.RuleAudit || v.Reason != "runtime_entry" {
		t.Fatalf("audit entry fault %+v", v)
	}
	// A fault without a route identity (scope 0) is never attributed: a
	// stopped binding's buffered fault cannot reach a replacement binding.
	noID := entry
	noID.Scope, noID.Generation = 0, 0
	f.engine.route(noID)
	if len(f.receiver.verdicts) != 4 || len(f.errs) != 1 || !strings.Contains(f.errs[0].Error(), "does not match") {
		t.Fatalf("fault without identity: verdicts %d errors %v", len(f.receiver.verdicts), f.errs)
	}
	f.receiver.verdicts, f.errs = f.receiver.verdicts[:2], nil

	// Reload: one stale race is recompiled at the moved route generation.
	next := singlePlan()
	next.Revision, next.Policies[0].Revision = "next", "policy-next"
	s.stale = 1
	r, err = f.backend.Replace(ctx, f.binding, next)
	if !r.Committed || r.ActiveRevision != "next" || err != nil {
		t.Fatalf("reload %+v %v", r, err)
	}
	if s.route != 12 || s.compiles != 3 || f.starts != 1 || f.source.calls != 1 {
		t.Fatalf("route %d compiles %d starts %d", s.route, s.compiles, f.starts)
	}
	// Root epochs stay in backend generations (IG retained its route epoch 10).
	if epochs := f.backend.records[key(f.binding)].instance.Epochs(); epochs["uid-one"] != 1 || s.epoch != 10 {
		t.Fatalf("epochs %v, IG epoch %d", epochs, s.epoch)
	}
	// The raced generation 11 was never this binding's: dropped, not decoded.
	f.engine.route(sharedEvent(s.scope, 11))
	f.engine.route(sharedEvent(s.scope, 12))
	f.engine.route(sharedEvent(s.scope, 10)) // previous generation still decodes
	if len(f.receiver.verdicts) != 4 || len(f.errs) != 1 || !strings.Contains(f.errs[0].Error(), "unknown route generation 11") {
		t.Fatalf("verdicts %d errors %v", len(f.receiver.verdicts), f.errs)
	}
	if f.receiver.verdicts[2].Revision != "next" || f.receiver.verdicts[3].Revision != "combined-revision" {
		t.Fatalf("provenance %q %q", f.receiver.verdicts[2].Revision, f.receiver.verdicts[3].Revision)
	}

	// Close refuses while a binding is live; Withdraw removes at the route generation.
	if err := f.engine.Close(ctx); err == nil {
		t.Fatal("closed with a live binding")
	}
	w, err := f.backend.Withdraw(ctx, f.binding)
	if err != nil || !w.Committed || len(s.removedAt) != 1 || s.removedAt[0] != 12 {
		t.Fatalf("withdraw %+v %v removed %v", w, err, s.removedAt)
	}
	// The retired scope's in-flight events are dropped silently; another
	// scope of the unbound cgroup is reported.
	f.engine.route(sharedEvent(s.scope, 12))
	f.engine.route(sharedEvent(s.scope+50, 12))
	if len(f.receiver.verdicts) != 4 || len(f.errs) != 2 || !strings.Contains(f.errs[1].Error(), "unbound cgroup") {
		t.Fatalf("event after removal: %v", f.errs)
	}
	f.node.stopErr = errors.New("teardown pending")
	if err := f.backend.Close(ctx); err == nil || f.source.lease.closed != 0 {
		t.Fatalf("close %v lease closed %d", err, f.source.lease.closed)
	}
	f.node.stopErr = nil
	if err := f.backend.Close(ctx); err != nil || f.node.stops != 2 || f.source.lease.closed != 1 {
		t.Fatalf("close %v stops %d lease closed %d", err, f.node.stops, f.source.lease.closed)
	}
	if _, err := f.engine.Start(ctx, "x", FullStartConfig{}, nil); err == nil {
		t.Fatal("started after close")
	}
}

// A failed stop leaves its route bound: Close stops the other binding, and
// the engine refuses to stop the node until a retry removed the route.
func TestSharedEngineCloseKeepsNodeWhileRouteBound(t *testing.T) {
	f := newProductFixture(t)
	ctx := context.Background()
	other := f.binding
	other.ContainerID, other.CgroupID = "other", f.binding.CgroupID+1
	for _, b := range []sandboxpolicy.Binding{f.binding, other} {
		f.source.lease = &fullTestLease{}
		if r, err := f.backend.Replace(ctx, b, singlePlan()); err != nil || !r.Committed {
			t.Fatalf("replace %+v %v", r, err)
		}
	}
	stuck := f.node.sessions[0]
	stuck.removeErr = errors.New("withdraw refused")
	err := f.backend.Close(ctx)
	if !errors.Is(err, stuck.removeErr) || !strings.Contains(err.Error(), "still owns 1 bindings") {
		t.Fatalf("close: %v", err)
	}
	if f.node.stops != 0 || f.engine.startedNode() == nil || len(f.node.sessions[1].removedAt) != 1 {
		t.Fatalf("node stops %d, other binding removed at %v", f.node.stops, f.node.sessions[1].removedAt)
	}
	stuck.removeErr = nil
	for range 2 { // the second Close repeats nothing
		if err := f.backend.Close(ctx); err != nil || f.node.stops != 1 {
			t.Fatalf("retried close %v, node stops %d", err, f.node.stops)
		}
	}
}

// A failed stop that leaves no route (only a node-agent lease whose Close
// fails) does not keep the node open.
func TestSharedEngineClosesNodeAfterFailedLeaseClose(t *testing.T) {
	f := newProductFixture(t)
	ctx := context.Background()
	if err := f.engine.StartNode(ctx); err != nil {
		t.Fatal(err)
	}
	f.source.prepareErr, f.source.lease.failClose = errors.New("prepare"), true
	if _, err := f.backend.Replace(ctx, f.binding, singlePlan()); !errors.Is(err, f.source.prepareErr) {
		t.Fatalf("replace %v", err)
	}
	if err := f.backend.Close(ctx); err == nil || !strings.Contains(err.Error(), "lease close") || f.node.stops != 1 {
		t.Fatalf("close %v, node stops %d", err, f.node.stops)
	}
	f.source.lease.failClose = false
	if err := f.backend.Close(ctx); err != nil || f.node.stops != 1 || f.source.lease.closed != 1 {
		t.Fatalf("retried close %v, node stops %d, lease closed %d", err, f.node.stops, f.source.lease.closed)
	}
}

// A Replace inside a node start that ignores its cancellation holds its
// record lock and the engine's start lock: Close ends with its context,
// reports the engine close that did not run, and a later Close finishes.
func TestSharedEngineCloseDuringNodeStartEndsWithContext(t *testing.T) {
	f := newProductFixture(t)
	entered, release := make(chan struct{}), make(chan struct{})
	f.engine.start = func(context.Context) (sharedNode, error) {
		close(entered)
		<-release
		return f.node, nil
	}
	replaced := make(chan error, 1)
	go func() {
		_, err := f.backend.Replace(context.Background(), f.binding, singlePlan())
		replaced <- err
	}()
	select {
	case <-entered:
	case err := <-replaced:
		t.Fatalf("Replace ended before the node start: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("Replace did not reach the node start")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	closed := make(chan error, 1)
	go func() { closed <- f.backend.Close(ctx) }()
	var err error
	select {
	case err = <-closed:
	case <-time.After(10 * time.Second):
		t.Error("Close waited for the node start past its context")
	}
	close(release)
	select {
	case replaceErr := <-replaced:
		if replaceErr == nil {
			t.Error("Replace committed on a closing backend")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Replace did not end after the node start")
	}
	if t.Failed() {
		return
	}
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "close exec engine") {
		t.Fatalf("close during a node start: %v", err)
	}
	if err := f.backend.Close(context.Background()); err != nil || f.node.stops != 1 {
		t.Fatalf("retried close %v, node stops %d", err, f.node.stops)
	}
}

func TestSharedEngineStaleRetryIsBounded(t *testing.T) {
	f := newSharedFixture(t)
	f.node.route0 = 0
	ctx := context.Background()
	if _, err := f.backend.Replace(ctx, f.binding, singlePlan()); err != nil {
		t.Fatal(err)
	}
	s := f.node.sessions[0]
	next := singlePlan()
	next.Revision = "next"
	s.stale = SharedPublishAttempts
	r, err := f.backend.Replace(ctx, f.binding, next)
	if r.Committed || !errors.Is(err, fullruntime.ErrSharedCompiledStale) || s.compiles != 1+SharedPublishAttempts {
		t.Fatalf("stale replace %+v %v compiles %d", r, err, s.compiles)
	}
	instance := f.backend.records[key(f.binding)].instance.(*sharedInstance)
	if instance.Generation() != 1 || len(instance.generations) != 1 || instance.generations[1] != 1 {
		t.Fatalf("staged provenance leaked: generation %d map %v", instance.Generation(), instance.generations)
	}
	// A non-stale publication refusal keeps last-good without retrying. Its
	// outcome may be unknown, so the staging stays: an event the kernel
	// produced at that route generation still decodes.
	s.publishErr = errors.New("refused")
	compiles := s.compiles
	if _, err := f.backend.Replace(ctx, f.binding, next); err == nil || s.compiles != compiles+1 || len(instance.generations) != 2 || instance.generations[s.route+1] == 0 {
		t.Fatalf("refusal %v compiles %d map %v", err, s.compiles-compiles, instance.generations)
	}
	f.engine.route(sharedEvent(s.scope, s.route+1))
	if len(f.receiver.verdicts) != 1 || f.receiver.verdicts[0].Revision != "next" {
		t.Fatalf("unknown-outcome verdicts %+v errors %v", f.receiver.verdicts, f.errs)
	}
	// A later publication at the same route generation replaces the staging.
	s.publishErr = nil
	if _, err := f.backend.Replace(ctx, f.binding, next); err != nil || instance.generations[s.route] != instance.Generation() {
		t.Fatalf("resolved %v map %v generation %d", err, instance.generations, instance.Generation())
	}
	// A superseded unknown-outcome publication is aborted with its staging.
	s.publishErr = errors.New("refused")
	if _, err := f.backend.Replace(ctx, f.binding, singlePlan()); err == nil || instance.PendingGeneration() == 0 {
		t.Fatalf("second refusal %v pending %d", err, instance.PendingGeneration())
	}
	pendingRoute := s.route + 1
	s.publishErr = nil
	third := singlePlan()
	third.Revision = "third"
	if r, err := f.backend.Replace(ctx, f.binding, third); !r.Committed || err != nil || instance.PendingGeneration() != 0 || instance.generations[pendingRoute] != instance.Generation() {
		t.Fatalf("superseded %+v %v map %v", r, err, instance.generations)
	}
}

// M10: a reused cgroup ID never receives a retired binding's in-flight events.
func TestSharedEngineReusedCgroupDropsRetiredScope(t *testing.T) {
	f := newSharedFixture(t)
	ctx := context.Background()
	if _, err := f.backend.Replace(ctx, f.binding, singlePlan()); err != nil {
		t.Fatal(err)
	}
	old := f.node.sessions[0]
	if _, err := f.backend.Withdraw(ctx, f.binding); err != nil {
		t.Fatal(err)
	}
	if f.engine.cgroups[19] != nil {
		t.Fatal("cgroup still bound after withdraw")
	}
	// A new container reuses cgroup 19 with the same route generations. The
	// retired scope's event at the shared route generation must reach the
	// new binding neither between its Bind and commit nor after it.
	f.binding.ContainerID, f.binding.PID = "id2", 30
	var fresh *fakeSharedSession
	f.node.onBind = func(s *fakeSharedSession) {
		fresh = s
		s.status = func(st *fullruntime.SharedBindingStatus) { st.Attached = true }
		s.onPublish = func(fullruntime.SharedCompiled) {
			f.engine.route(sharedEvent(old.scope, 10))
			f.engine.route(sharedEvent(s.scope, 10)) // the new commit's event
		}
	}
	errs := len(f.errs)
	r, err := f.backend.Replace(ctx, f.binding, singlePlan())
	if !r.Committed || err != nil || fresh == nil || fresh.scope == old.scope {
		t.Fatalf("rebind %+v %v", r, err)
	}
	f.engine.route(sharedEvent(old.scope, 10))
	if len(f.receiver.verdicts) != 1 || f.receiver.verdicts[0].Scope == nil || *f.receiver.verdicts[0].Scope != fresh.scope || len(f.errs) != errs {
		t.Fatalf("verdicts %+v errors %v", f.receiver.verdicts, f.errs[errs:])
	}
}

// The live product publisher mints the route scope in the first publication
// (IG's ScopeCookie stays 0, EKS run 16): the binding publishes and learns
// the scope from the receipt. Until then no event is attributed, so a verdict
// raced between the kernel commit and the receipt is reported, not
// delivered. A protocol scope cookie is still registered before staging, and
// a zero receipt scope is a fault that keeps checks on.
func TestSharedEngineScopeBeforeStaging(t *testing.T) {
	const minted = uint64(0x5c09e)
	f := newSharedFixture(t)
	ctx := context.Background()
	var instance *sharedInstance
	f.node.onBind = func(s *fakeSharedSession) {
		s.scope = 0
		scope := minted
		s.receiptScope = &scope
		s.onPublish = func(fullruntime.SharedCompiled) {
			instance = f.engine.cgroups[19]
			f.engine.route(sharedEvent(minted, 10)) // kernel commit precedes the receipt
		}
	}
	errs := len(f.errs)
	r, err := f.backend.Replace(ctx, f.binding, singlePlan())
	if !r.Committed || err == nil || strings.Contains(err.Error(), "scope") {
		t.Fatalf("live-minted scope publish %+v %v", r, err)
	}
	if instance == nil || instance.routeScope() != minted || len(f.receiver.verdicts) != 0 || len(f.errs) != errs+1 || !strings.Contains(f.errs[errs].Error(), "route scope 0") {
		t.Fatalf("pre-receipt verdicts %+v errors %v", f.receiver.verdicts, f.errs[errs:])
	}
	errs = len(f.errs)
	f.engine.route(sharedEvent(minted, 10))
	f.engine.route(sharedEvent(minted+1, 10))
	if len(f.receiver.verdicts) != 1 || *f.receiver.verdicts[0].Scope != minted || len(f.errs) != errs+1 {
		t.Fatalf("post-receipt verdicts %+v errors %v", f.receiver.verdicts, f.errs[errs:])
	}

	// Without a cookie, a zero receipt scope is a fault and nothing is
	// ever attributed; unknown-scope reports are rate-limited and counted.
	g := newSharedFixture(t)
	g.node.onBind = func(s *fakeSharedSession) { s.scope = 0; s.receiptScope = new(uint64) }
	if r, err := g.backend.Replace(ctx, g.binding, singlePlan()); !r.Committed || err == nil || !strings.Contains(err.Error(), "without a scope") {
		t.Fatalf("zero receipt scope without cookie %+v %v", r, err)
	}
	unknown := g.backend.records[key(g.binding)].instance.(*sharedInstance)
	clock := time.Unix(1000, 0)
	g.engine.now = func() time.Time { return clock }
	errs = len(g.errs)
	for range 5 {
		g.engine.route(sharedEvent(0, 10))
	}
	if unknown.routeScope() != 0 || len(g.receiver.verdicts) != 0 || len(g.errs) != errs+1 || !strings.Contains(g.errs[errs].Error(), "0 earlier verdicts suppressed") {
		t.Fatalf("unknown scope verdicts %+v errors %v", g.receiver.verdicts, g.errs[errs:])
	}
	clock = clock.Add(sharedUnboundReportInterval)
	g.engine.route(sharedEvent(9, 10))
	if len(g.receiver.verdicts) != 0 || len(g.errs) != errs+2 || !strings.Contains(g.errs[errs+1].Error(), "4 earlier verdicts suppressed") {
		t.Fatalf("rate-limited unknown scope errors %v", g.errs[errs:])
	}

	// With a protocol cookie, the scope is registered before staging and a
	// zero receipt scope is a fault; events stay checked against the cookie.
	h := newSharedFixture(t)
	h.node.onBind = func(s *fakeSharedSession) { s.receiptScope = new(uint64) }
	if r, err := h.backend.Replace(ctx, h.binding, singlePlan()); !r.Committed || err == nil || !strings.Contains(err.Error(), "without a scope") {
		t.Fatalf("zero receipt scope %+v %v", r, err)
	}
	s := h.node.sessions[0]
	registered := h.backend.records[key(h.binding)].instance.(*sharedInstance)
	errs = len(h.errs)
	h.engine.route(sharedEvent(0, 10))
	h.engine.route(sharedEvent(s.scope, 10))
	if len(h.receiver.verdicts) != 1 || registered.routeScope() != s.scope || len(h.errs) != errs+1 {
		t.Fatalf("verdicts %d scope %d errors %v", len(h.receiver.verdicts), registered.routeScope(), h.errs)
	}
}

// C3: a first publication with an unknown outcome (a lost reply) carries
// the scope IG minted, typed. It never attributes an event (the binding has
// no registered scope), and Stop tombstones it, so the latched route's late
// events are dropped as retired instead of reported as an unbound cgroup.
func TestSharedEngineUnconfirmedPublishTombstonesMintedScope(t *testing.T) {
	const minted = uint64(0x5c09e)
	f := newSharedFixture(t)
	ctx := context.Background()
	f.node.onBind = func(s *fakeSharedSession) {
		s.scope = 0 // product: IG mints the scope inside the first publication
		s.publishErr = fmt.Errorf("publish route slot 0: %w", &fullruntime.ErrSharedPublishUnknown{Slot: 0, Cgroup: 19, Scope: minted, Err: errors.New("reply lost")})
	}
	var unknown *fullruntime.ErrSharedPublishUnknown
	if r, err := f.backend.Replace(ctx, f.binding, singlePlan()); r.Committed || !errors.As(err, &unknown) {
		t.Fatalf("unconfirmed publish %+v %v", r, err)
	}
	instance := f.engine.cgroups[19]
	if instance == nil || instance.routeScope() != 0 || instance.unconfirmedScope != minted {
		t.Fatalf("unconfirmed binding %+v", instance)
	}
	// Bound but unconfirmed: never attributed by the minted scope.
	errs := len(f.errs)
	f.engine.route(sharedEvent(minted, 10))
	if len(f.receiver.verdicts) != 0 || len(f.errs) != errs+1 || !strings.Contains(f.errs[errs].Error(), "route scope 0") {
		t.Fatalf("unconfirmed verdicts %+v errors %v", f.receiver.verdicts, f.errs[errs:])
	}
	if _, err := f.backend.Withdraw(ctx, f.binding); err != nil {
		t.Fatal(err)
	}
	if f.engine.cgroups[19] != nil || len(f.engine.instances) != 0 {
		t.Fatal("binding still registered after stop")
	}
	if _, ok := f.engine.retired[retiredScope{19, minted}]; !ok {
		t.Fatalf("minted scope not tombstoned: %v", f.engine.retired)
	}
	errs = len(f.errs)
	f.engine.route(sharedEvent(minted, 10))
	if len(f.receiver.verdicts) != 0 || len(f.errs) != errs {
		t.Fatalf("late latched-route verdicts %+v errors %v", f.receiver.verdicts, f.errs[errs:])
	}
	// Another scope on the cgroup is still reported as unbound.
	f.engine.route(sharedEvent(minted+1, 10))
	if len(f.errs) != errs+1 || !strings.Contains(f.errs[errs].Error(), "unbound cgroup") {
		t.Fatalf("unbound errors %v", f.errs[errs:])
	}
}

func TestSharedEngineRateLimitsUnboundReports(t *testing.T) {
	f := newSharedFixture(t)
	now := time.Unix(1000, 0)
	f.engine.now = func() time.Time { return now }
	for range 5 {
		f.engine.route(sharedEventFor(42, 7, 1))
	}
	now = now.Add(sharedUnboundReportInterval)
	f.engine.route(sharedEventFor(43, 7, 1))
	if len(f.errs) != 2 || !strings.Contains(f.errs[1].Error(), "4 earlier unbound verdicts suppressed") {
		t.Fatalf("errors %v", f.errs)
	}
}

// An argv predicate on an image that does not advertise argv facts
// (SUB-10871, imageArgv false) is refused before Bind with IG's own error
// type, so the refused container takes no route slot and the Ready reason
// is unchanged. Stdin alone (StdinIsPipe) is not argv and still binds.
func TestSharedEngineRefusesArgvPlans(t *testing.T) {
	for _, argv := range []*api.ArgvPredicate{{Contains: []string{"--x"}}, {Prefix: []string{"sh"}}} {
		f := newSharedFixture(t)
		plan := singlePlan()
		plan.Policies[0].Exec.Rules[1].Target.Argv = argv
		_, err := f.backend.Replace(context.Background(), f.binding, plan)
		var unsupported *fullruntime.SharedPredicateUnsupportedError
		if !errors.Is(err, fullruntime.ErrSharedPredicateUnsupported) || !errors.As(err, &unsupported) || unsupported.Kind != fullruntime.SharedPredicateTargetArgv || unsupported.Rule != 1 {
			t.Fatalf("argv plan %+v: %v", argv, err)
		}
		if len(f.node.sessions) != 0 || len(f.backend.records) != 0 || f.source.lease.closed != 1 {
			t.Fatalf("argv plan %+v bound %d sessions, records %d, lease closed %d", argv, len(f.node.sessions), len(f.backend.records), f.source.lease.closed)
		}
	}
	f := newSharedFixture(t)
	plan := singlePlan()
	pipe := true
	plan.Policies[0].Exec.Rules[1].Target.Argv = &api.ArgvPredicate{StdinIsPipe: &pipe}
	if _, err := f.backend.Replace(context.Background(), f.binding, plan); errors.Is(err, fullruntime.ErrSharedPredicateUnsupported) || len(f.node.sessions) != 1 {
		t.Fatalf("stdin-only plan: %v, %d sessions", err, len(f.node.sessions))
	}
}

func TestSharedEngineRoutesEventsByCgroup(t *testing.T) {
	var errs []error
	node := &fakeSharedNode{}
	e := newSharedEngine(func(context.Context) (sharedNode, error) { return node, nil }, func(err error) { errs = append(errs, err) })
	ctx := context.Background()
	got := map[uint64][]RawFullVerdict{}
	plan := singlePlan()
	for _, cgroup := range []uint64{19, 29} {
		binding := sandboxpolicy.Binding{ContainerName: "app", CgroupID: cgroup, PID: 20}
		program, err := CompileFull(binding, plan, 40, nil)
		if err != nil {
			t.Fatal(err)
		}
		cgroup := cgroup
		i, err := e.Start(ctx, "x", FullStartConfig{Binding: binding, Program: program, Plan: plan, Acquire: func(context.Context) (fullruntime.BindingLease, error) { return &fullTestLease{}, nil }}, func(r RawFullVerdict) { got[cgroup] = append(got[cgroup], r) })
		if err != nil {
			t.Fatal(err)
		}
		s := node.sessions[len(node.sessions)-1]
		// Events between the kernel commit and PublishCompiled's return
		// (before any scope is known to Go) reach the right binding.
		s.onPublish = func(c fullruntime.SharedCompiled) { e.route(sharedEventFor(cgroup, s.scope, c.Generation)) }
		if p, err := i.Activate(ctx); err != nil || !p.Committed || p.Generation != 40 {
			t.Fatalf("activate %+v %v", p, err)
		}
	}
	if len(errs) != 0 || len(got[19]) != 1 || len(got[29]) != 1 || got[19][0].Generation != 40 || got[29][0].Cgroup != 29 {
		t.Fatalf("pre-receipt delivery %v errors %v", got, errs)
	}
	a, b := node.sessions[0], node.sessions[1]
	e.route(sharedEventFor(29, b.scope, 1))
	e.route(sharedEventFor(19, a.scope, 1))
	if len(got[19]) != 2 || len(got[29]) != 2 || len(errs) != 0 {
		t.Fatalf("routing %v errors %v", got, errs)
	}
	legacy := sharedEventFor(19, a.scope, 1)
	legacy.Shared = false
	for _, raw := range []RawFullVerdict{
		sharedEventFor(19, b.scope, 1), // scope mismatch: another binding's route
		sharedEventFor(39, a.scope, 1), // foreign cgroup
		sharedEventFor(19, a.scope, 2), // unknown generation
		legacy,
	} {
		e.route(raw)
	}
	if len(errs) != 4 || len(got[19]) != 2 || len(got[29]) != 2 || !strings.Contains(errs[0].Error(), "does not match") || !strings.Contains(errs[1].Error(), "unbound cgroup") {
		t.Fatalf("unroutable events delivered or unreported: %v", errs)
	}
	// One cgroup is bound at most once.
	binding := sandboxpolicy.Binding{ContainerName: "app", CgroupID: 19, PID: 20}
	program, _ := CompileFull(binding, plan, 41, nil)
	if _, err := e.Start(ctx, "dup", FullStartConfig{Binding: binding, Program: program, Plan: plan, Acquire: func(context.Context) (fullruntime.BindingLease, error) { return &fullTestLease{}, nil }}, nil); err == nil || len(node.sessions) != 2 {
		t.Fatalf("rebound cgroup: %v", err)
	}
}

func TestSharedEngineStartFailureKeepsLease(t *testing.T) {
	var starts int
	startErr := errors.New("collection refused")
	e := newSharedEngine(func(context.Context) (sharedNode, error) { starts++; return nil, startErr }, nil)
	clock := time.Unix(1000, 0)
	e.now = func() time.Time { return clock }
	source := &fullTestSource{lease: &fullTestLease{}}
	b, err := NewFull(e, source, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	binding := sandboxpolicy.Binding{ContainerID: "id", ContainerName: "app", CgroupID: 19, PID: 20}
	for range 2 {
		if _, err := b.Replace(context.Background(), binding, singlePlan()); !errors.Is(err, startErr) {
			t.Fatal(err)
		}
		clock = clock.Add(sharedStartBackoffMax) // past the retry backoff
	}
	// Lazy start is retried; the untransferred lease is closed by the backend.
	if starts != 2 || source.lease.closed != 2 || len(b.records) != 0 {
		t.Fatalf("starts %d lease closed %d records %d", starts, source.lease.closed, len(b.records))
	}
	if err := b.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestApplySharedNodeHealth(t *testing.T) {
	now := metav1.Now()
	condition := func(s *api.NodeStatus, kind string) metav1.Condition {
		for _, c := range s.Conditions {
			if c.Type == kind {
				return c
			}
		}
		t.Fatalf("no %s condition in %+v", kind, s.Conditions)
		return metav1.Condition{}
	}
	healthy := SharedNodeHealth{Started: true, FailClosed: fullruntime.SharedFailClosedHealth{State: fullruntime.SharedFailClosedHealthy}}
	loss := healthy
	loss.Degraded = fmt.Errorf("lost=3: %w", fullruntime.ErrSharedVerdictEventLoss)
	loss.Counters = fullruntime.KernelEventCounters{Submitted: 10, Lost: 3}
	degraded := healthy
	degraded.FailClosed.State = fullruntime.SharedFailClosedDegraded
	notReady := healthy
	notReady.FailClosed.State = fullruntime.SharedFailClosedNotReady
	entry := healthy
	entry.FailClosed.Recent.Entry, entry.FailClosed.RecentSpan = 2, time.Minute
	unknown := healthy
	unknown.FailClosedErr = fullruntime.ErrSharedFailClosedUnknown
	unknown.FactsErr = errors.New("facts unreadable")
	// SUB-10871: a failed Strict kill makes the node NotReady and the reason
	// names the argv check. Ready is left nil: Health samples IG Ready before
	// the argv witness, so the witness can see the fault first.
	argvKill := healthy
	argvKill.HasArgv = true
	argvKill.ArgvErr = errors.New("shared argv commit check: 1 Strict kills failed, node not ready")
	for _, tc := range []struct {
		name                    string
		health                  SharedNodeHealth
		readyReason, degradedOn string
	}{
		{"not started", SharedNodeHealth{}, "SharedNodeNotStarted", ""},
		{"healthy", healthy, "", ""},
		{"event loss is Degraded only", loss, "", "VerdictEventLoss"},
		{"fail-closed degraded", degraded, "", "FailClosedDegraded"},
		{"fail-closed not ready", notReady, "SharedNodeNotReady", ""},
		{"runtime entry is Degraded only", entry, "", "RuntimeEntry"},
		{"unknown witness", unknown, "SharedNodeNotReady", "FactWitnessUnavailable"},
		{"argv kill failed", argvKill, "SharedNodeNotReady", "ArgvCheckFault"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := &api.NodeStatus{AppliedGeneration: 3, Conditions: []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue}, {Type: "ActiveRevision", Status: metav1.ConditionTrue}}}
			ApplySharedNodeHealth(status, tc.health, 4, now)
			// Only a started engine that is not NotReady keeps the committed generation.
			if want := map[bool]int64{true: 3, false: 0}[tc.health.Started && tc.readyReason != "SharedNodeNotReady"]; status.AppliedGeneration != want {
				t.Fatalf("appliedGeneration %d, want %d", status.AppliedGeneration, want)
			}
			ready, deg := condition(status, "Ready"), condition(status, "Degraded")
			// A node that is not NotReady keeps the controller's Ready (True here).
			if tc.readyReason == "" {
				if ready.Status != metav1.ConditionTrue {
					t.Fatalf("ready %+v, want the controller's", ready)
				}
			} else if ready.Status != metav1.ConditionFalse || ready.Reason != tc.readyReason || ready.ObservedGeneration != 4 {
				t.Fatalf("ready %+v", ready)
			}
			if (tc.degradedOn != "") != (deg.Status == metav1.ConditionTrue) || !strings.Contains(deg.Reason, tc.degradedOn) {
				t.Fatalf("degraded %+v", deg)
			}
			if len(status.Conditions) != 3 || condition(status, "ActiveRevision").Status != metav1.ConditionTrue {
				t.Fatalf("conditions %+v", status.Conditions)
			}
		})
	}
	notReadyLoss := notReady
	notReadyLoss.Counters = loss.Counters
	if !strings.Contains(condition(func() *api.NodeStatus {
		s := &api.NodeStatus{}
		ApplySharedNodeHealth(s, notReadyLoss, 1, now)
		return s
	}(), "Ready").Message, "lost=3") {
		t.Fatal("NotReady message omits verdict counters")
	}
	// The argv counts, like the verdict counters, are in diagnostic reports
	// only: a healthy node writes no message.
	argvCounts := healthy
	argvCounts.HasArgv, argvCounts.Argv.Read = true, 17
	s := &api.NodeStatus{Conditions: []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue}}}
	ApplySharedNodeHealth(s, argvCounts, 1, now)
	if ready, deg := condition(s, "Ready"), condition(s, "Degraded"); ready.Message != "" || deg.Message != "" {
		t.Fatalf("healthy node wrote a message: %+v %+v", ready, deg)
	}
	argvCounts.FailClosed.State = fullruntime.SharedFailClosedNotReady
	s = &api.NodeStatus{}
	ApplySharedNodeHealth(s, argvCounts, 1, now)
	if !strings.Contains(condition(s, "Ready").Message, "argv read=17 ") {
		t.Fatalf("NotReady message omits argv counts: %+v", condition(s, "Ready"))
	}
	unreadable := healthy
	unreadable.CountersErr = errors.New("counters map unreadable")
	s = &api.NodeStatus{}
	ApplySharedNodeHealth(s, unreadable, 1, now)
	deg, ready := condition(s, "Degraded"), condition(s, "Ready")
	if !strings.Contains(deg.Reason, "VerdictCountersUnavailable") || !strings.Contains(deg.Message, "counters map unreadable") {
		t.Fatalf("degraded %+v", deg)
	}
	for _, c := range []metav1.Condition{ready, deg} {
		if strings.Contains(c.Message, "verdict events submitted=") {
			t.Fatalf("unreadable verdict counters printed: %+v", c)
		}
	}
}

// An existing Degraded=Unknown (an unreadable witness of the controller) is
// never replaced by Healthy; a degraded node makes it True with the node's
// reason and keeps the Unknown one in the message. An existing False is
// replaced as before.
func TestApplySharedNodeHealthKeepsDegradedUnknown(t *testing.T) {
	now := metav1.Now()
	healthy := SharedNodeHealth{Started: true, FailClosed: fullruntime.SharedFailClosedHealth{State: fullruntime.SharedFailClosedHealthy}}
	loss := healthy
	loss.Degraded = fmt.Errorf("lost=3: %w", fullruntime.ErrSharedVerdictEventLoss)
	for _, tc := range []struct {
		name     string
		existing metav1.Condition
		health   SharedNodeHealth
		status   metav1.ConditionStatus
		reasons  []string
	}{
		{"unknown, healthy node", metav1.Condition{Type: "Degraded", Status: metav1.ConditionUnknown, Reason: "WitnessUnknown", Message: "counter unreadable"}, healthy, metav1.ConditionUnknown, []string{"WitnessUnknown"}},
		{"loss unknown, healthy node", metav1.Condition{Type: "Degraded", Status: metav1.ConditionUnknown, Reason: "VerdictLossUnknown"}, healthy, metav1.ConditionUnknown, []string{"VerdictLossUnknown"}},
		{"unknown, degraded node", metav1.Condition{Type: "Degraded", Status: metav1.ConditionUnknown, Reason: "WitnessUnknown", Message: "counter unreadable"}, loss, metav1.ConditionTrue, []string{"VerdictEventLoss"}},
		{"false, healthy node", metav1.Condition{Type: "Degraded", Status: metav1.ConditionFalse, Reason: "NoRecentFailures"}, healthy, metav1.ConditionFalse, []string{"Healthy"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := &api.NodeStatus{Conditions: []metav1.Condition{tc.existing}}
			ApplySharedNodeHealth(status, tc.health, 2, now)
			var deg *metav1.Condition
			for i := range status.Conditions {
				if status.Conditions[i].Type == "Degraded" {
					deg = &status.Conditions[i]
				}
			}
			if deg == nil || deg.Status != tc.status || deg.Reason != strings.Join(tc.reasons, ",") {
				t.Fatalf("degraded %+v, want %s %v", deg, tc.status, tc.reasons)
			}
			if tc.existing.Message != "" && !strings.Contains(deg.Message, tc.existing.Message) {
				t.Fatalf("existing message lost: %+v", deg)
			}
		})
	}
}

// A binding refused before the node started (an oversize exec-only first
// install) keeps the controller's Ready=False reason and message; without
// one the node reports SharedNodeNotStarted.
func TestApplySharedNodeHealthNotStartedKeepsRefusal(t *testing.T) {
	now := metav1.Now()
	refused := metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: ExecPolicyTooLarge, Message: "exec binding refused: exec policy p needs 257 cells; largest shared policy object holds 256"}
	for _, tc := range []struct {
		name       string
		health     SharedNodeHealth
		existing   []metav1.Condition
		reason     string
		inMessages []string
	}{
		{"refused before start", SharedNodeHealth{}, []metav1.Condition{refused}, ExecPolicyTooLarge, []string{"257 cells", "shared node not started"}},
		{"no controller reason", SharedNodeHealth{}, nil, "SharedNodeNotStarted", []string{"shared node not started"}},
		{"controller ready", SharedNodeHealth{}, []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Enforcing"}}, "SharedNodeNotStarted", []string{"shared node not started"}},
		{"controller unknown", SharedNodeHealth{}, []metav1.Condition{{Type: "Ready", Status: metav1.ConditionUnknown, Reason: "WitnessUnknown"}}, "SharedNodeNotStarted", []string{"shared node not started"}},
		{"start failed wins", SharedNodeHealth{StartErr: errors.New("start boom")}, []metav1.Condition{refused}, "SharedNodeStartFailed", []string{"start boom"}},
		{"attach refusal wins", SharedNodeHealth{AttachRefusal: errors.New("attach full")}, []metav1.Condition{refused}, "SharedNodeAttachCapacity", []string{"attach full"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := &api.NodeStatus{Conditions: tc.existing}
			ApplySharedNodeHealth(status, tc.health, 1, now)
			ready := status.Conditions[0]
			if ready.Type != "Ready" || ready.Status != metav1.ConditionFalse || ready.Reason != tc.reason {
				t.Fatalf("ready %+v, want reason %s", ready, tc.reason)
			}
			for _, m := range tc.inMessages {
				if !strings.Contains(ready.Message, m) {
					t.Fatalf("ready message %q lacks %q", ready.Message, m)
				}
			}
		})
	}
}

// SUB-10719: a node that holds nothing of the policy (the controller reports
// Ready=True, Reconciled, with no installed or adopted binding) keeps that
// Ready while the shared node is not started: it starts on the first exec
// binding. Every node fault, a qualification node, a controller Ready=False
// and an installed or adopted binding still report the node state.
func TestApplySharedNodeHealthIdleNodeKeepsReady(t *testing.T) {
	now := metav1.Now()
	idle := metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Reconciled", Message: "No selected running containers"}
	off := metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Reconciled", Message: "Policy is off"}
	installed := metav1.Condition{Type: "ActiveRevision", Status: metav1.ConditionTrue, Reason: "Installed", Message: "generation=1 scope=exact"}
	adopted := metav1.Condition{Type: "AdoptedLastGood", Status: metav1.ConditionTrue, Reason: "RestartAdopted"}
	pending := metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: "BindingPending", Message: "1 live container(s) selected by policies on this node are not yet bound"}
	terminal := metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: sandboxpolicy.ExecBindingTerminal, Message: "exec coverage ended for this container"}
	notQualified := SharedNodeHealth{Unavailable: fmt.Errorf("btf: %w", ErrKernelNotQualified)}
	for _, tc := range []struct {
		name     string
		health   SharedNodeHealth
		existing []metav1.Condition
		status   metav1.ConditionStatus
		reason   string
		message  string
	}{
		{"idle node", SharedNodeHealth{}, []metav1.Condition{idle}, metav1.ConditionTrue, "Reconciled", "No selected running containers; shared node not started (it starts on the first exec binding)"},
		{"policy off", SharedNodeHealth{}, []metav1.Condition{off}, metav1.ConditionTrue, "Reconciled", "Policy is off; shared node not started (it starts on the first exec binding)"},
		{"installed binding", SharedNodeHealth{}, []metav1.Condition{idle, installed}, metav1.ConditionFalse, "SharedNodeNotStarted", "shared node not started"},
		{"adopted binding", SharedNodeHealth{}, []metav1.Condition{idle, adopted}, metav1.ConditionFalse, "SharedNodeNotStarted", "shared node not started"},
		{"pending binding", SharedNodeHealth{}, []metav1.Condition{pending}, metav1.ConditionFalse, "BindingPending", pending.Message + "; shared node not started"},
		{"terminal exec binding", SharedNodeHealth{}, []metav1.Condition{terminal}, metav1.ConditionFalse, sandboxpolicy.ExecBindingTerminal, terminal.Message + "; shared node not started"},
		{"qualification node", SharedNodeHealth{Qualification: true}, []metav1.Condition{idle}, metav1.ConditionFalse, "SharedNodeNotStarted", "shared node not started"},
		{"kernel not qualified", notQualified, []metav1.Condition{idle}, metav1.ConditionFalse, "KernelNotQualified", notQualified.Unavailable.Error()},
		{"start failed", SharedNodeHealth{StartErr: errors.New("start boom")}, []metav1.Condition{idle}, metav1.ConditionFalse, "SharedNodeStartFailed", "start boom"},
		{"attach refused", SharedNodeHealth{AttachRefusal: errors.New("attach full")}, []metav1.Condition{idle}, metav1.ConditionFalse, "SharedNodeAttachCapacity", "native attach refused, start retrying: attach full"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := &api.NodeStatus{Conditions: tc.existing}
			ApplySharedNodeHealth(status, tc.health, 1, now)
			ready := status.Conditions[0]
			if ready.Type != "Ready" || ready.Status != tc.status || ready.Reason != tc.reason || ready.Message != tc.message {
				t.Fatalf("ready %+v, want %s %s %q", ready, tc.status, tc.reason, tc.message)
			}
			if ready.ObservedGeneration != 1 || status.AppliedGeneration != 0 {
				t.Fatalf("ready %+v, applied %d", ready, status.AppliedGeneration)
			}
		})
	}
	// A truncated report may have lost ActiveRevision to the condition cap:
	// never idle.
	status := &api.NodeStatus{Conditions: []metav1.Condition{idle}, Truncated: true}
	ApplySharedNodeHealth(status, SharedNodeHealth{}, 1, now)
	if ready := status.Conditions[0]; ready.Status != metav1.ConditionFalse || ready.Reason != "SharedNodeNotStarted" {
		t.Fatalf("truncated report: ready %+v", ready)
	}
}

func TestSharedEngineHealthReadsNode(t *testing.T) {
	node := &fakeSharedNode{ready: fullruntime.ErrSharedNativeUnavailable, counters: fullruntime.KernelEventCounters{Submitted: 2}}
	e := newSharedEngine(func(context.Context) (sharedNode, error) { return node, nil }, nil)
	if h := e.Health(); h.Started {
		t.Fatal("health started the node")
	}
	if _, err := e.ensureNode(context.Background()); err != nil {
		t.Fatal(err)
	}
	if h := e.Health(); !h.Started || h.Counters.Submitted != 2 || h.Facts.Passes != 3 || !errors.Is(h.Ready, fullruntime.ErrSharedNativeUnavailable) {
		t.Fatalf("health %+v", h)
	}
}

func TestSharedEngineConfigDefaults(t *testing.T) {
	c := SharedEngineConfig{Image: "img:abi3-development", ContainerdAddress: "/host/run/containerd/containerd.sock"}.nodeConfig()
	if !c.ABI3Development || c.RecoveryDevelopment || c.ImageProcRoot != "/host/proc" || c.ImageHostRoot != "/host" || c.ContainerdAddress != "/host/run/containerd/containerd.sock" {
		t.Fatalf("node config %+v", c)
	}
	if !(SharedEngineConfig{Image: "img:abi3-recovery-development"}).nodeConfig().RecoveryDevelopment {
		t.Fatal("recovery image without opt-in")
	}
	if fullruntime.SharedNodeAPIVersion != SharedEngineAPIVersion {
		t.Fatalf("IG shared API %d, engine %d", fullruntime.SharedNodeAPIVersion, SharedEngineAPIVersion)
	}
}

// IG's AttachState reports every capacity refusal of a node start's bounded
// attach retry: the first after a clear is reported at once, repeats at most
// once per sharedAttachReportInterval with the suppressed count, and nil
// only clears.
func TestSharedEngineAttachState(t *testing.T) {
	var reported []error
	e := newSharedEngine(nil, func(err error) { reported = append(reported, err) })
	now := time.Unix(1000, 0)
	e.now = func() time.Time { return now }
	e.starting = true // as during ensureNode's start
	refused := errors.New("native attach capacity: 16 links in use")
	for _, step := range []struct {
		name    string
		err     error
		advance time.Duration
		reports int
		want    string // in the last report
		state   error
	}{
		{"first refusal reported", refused, 0, 1, "attach refused, retrying: native attach capacity", refused},
		{"repeat suppressed", refused, time.Second, 1, "", refused},
		{"repeat suppressed again", refused, time.Second, 1, "", refused},
		{"repeat after the interval", refused, sharedAttachReportInterval, 2, "(2 more refusals since the last report)", refused},
		{"nil clears silently", nil, time.Second, 2, "", nil},
		{"refusal after a clear reported at once, again", refused, time.Second, 3, "attach refused, retrying", refused},
		{"suppressed", refused, time.Second, 3, "", refused},
		{"nil after suppressed refusals reports the count", nil, time.Second, 4, "", nil},
		{"refusal after a clear reported at once", refused, time.Second, 5, "attach refused, retrying", refused},
		{"nil clears again", nil, 0, 5, "", nil},
	} {
		now = now.Add(step.advance)
		e.attachState(step.err)
		if len(reported) != step.reports {
			t.Fatalf("%s: reports %v", step.name, reported)
		}
		if step.want != "" && (!strings.Contains(reported[len(reported)-1].Error(), step.want) || !errors.Is(reported[len(reported)-1], refused)) {
			t.Fatalf("%s: report %v", step.name, reported[len(reported)-1])
		}
		e.nodeMu.Lock()
		state := e.attachErr
		e.nodeMu.Unlock()
		if state != step.state {
			t.Fatalf("%s: state %v", step.name, state)
		}
		// Status follows the stored refusal: SharedNodeAttachCapacity while
		// it is stored, SharedNodeNotStarted once cleared.
		h := e.Health()
		if h.AttachRefusal != step.state {
			t.Fatalf("%s: health %+v", step.name, h)
		}
		status := &api.NodeStatus{}
		ApplySharedNodeHealth(status, h, 1, metav1.Now())
		ready := status.Conditions[0]
		switch {
		case step.state != nil && (ready.Reason != "SharedNodeAttachCapacity" || !strings.Contains(ready.Message, refused.Error())):
			t.Fatalf("%s: ready %+v", step.name, ready)
		case step.state == nil && ready.Reason != "SharedNodeNotStarted":
			t.Fatalf("%s: ready %+v", step.name, ready)
		}
	}
}

// A start that ends clears the stored attach refusal: a failed start then
// reports SharedNodeStartFailed, a successful one the node's own health.
func TestSharedEngineAttachStateClearedByStartEnd(t *testing.T) {
	refused := errors.New("native attach capacity: 16 links in use")
	reason := func(e *SharedEngine) string {
		status := &api.NodeStatus{}
		ApplySharedNodeHealth(status, e.Health(), 1, metav1.Now())
		return status.Conditions[0].Reason
	}
	var e *SharedEngine
	var during string
	e = newSharedEngine(func(context.Context) (sharedNode, error) {
		e.attachState(refused)
		during = reason(e)
		return nil, refused
	}, nil)
	if _, err := e.ensureNode(context.Background()); !errors.Is(err, refused) {
		t.Fatal(err)
	}
	if during != "SharedNodeAttachCapacity" || reason(e) != "SharedNodeStartFailed" || e.Health().AttachRefusal != nil {
		t.Fatalf("during %s, after %s %+v", during, reason(e), e.Health())
	}
	node := &fakeSharedNode{}
	e = newSharedEngine(func(context.Context) (sharedNode, error) {
		e.attachState(refused)
		return node, nil
	}, nil)
	if _, err := e.ensureNode(context.Background()); err != nil {
		t.Fatal(err)
	}
	if h := e.Health(); !h.Started || h.AttachRefusal != nil {
		t.Fatalf("started health %+v", h)
	}
}

// Outside a start a refusal is still reported but never stored for Health.
func TestSharedEngineAttachStateOutsideStart(t *testing.T) {
	var reported []error
	e := newSharedEngine(nil, func(err error) { reported = append(reported, err) })
	e.attachState(errors.New("late refusal"))
	if h := e.Health(); h.AttachRefusal != nil || len(reported) != 1 {
		t.Fatalf("health %+v reported %v", h, reported)
	}
}

// The final clear after suppressed refusals says how many were suppressed.
func TestSharedEngineAttachStateClearReport(t *testing.T) {
	var reported []error
	e := newSharedEngine(nil, func(err error) { reported = append(reported, err) })
	e.attachState(errors.New("refused"))
	e.attachState(errors.New("refused"))
	e.attachState(errors.New("refused"))
	e.attachState(nil)
	if len(reported) != 2 || !strings.Contains(reported[1].Error(), "cleared after 2 more refusals") {
		t.Fatalf("reported %v", reported)
	}
}

// startNode passes sharedNodeConfig to IG: its AttachState is this engine's.
func TestSharedNodeConfigWiresAttachState(t *testing.T) {
	var reported []error
	e := newSharedEngine(nil, func(err error) { reported = append(reported, err) })
	e.starting = true
	n := e.sharedNodeConfig(SharedEngineConfig{Image: "img:abi3-development"})
	if n.AttachState == nil || n.Image != "img:abi3-development" || n.ImageProcRoot != SharedDefaultImageProcRoot {
		t.Fatalf("node config %+v", n)
	}
	refused := errors.New("refused")
	n.AttachState(refused)
	if e.Health().AttachRefusal != refused || len(reported) != 1 {
		t.Fatalf("callback not wired: %+v %v", e.Health(), reported)
	}
}

// IG calls AttachState from its retry goroutine while status writers poll
// Health: run both concurrently through a real ensureNode start (-race).
func TestSharedEngineAttachStateConcurrentHealth(t *testing.T) {
	refused := errors.New("refused")
	var e *SharedEngine
	e = newSharedEngine(func(context.Context) (sharedNode, error) {
		var wg sync.WaitGroup
		stop := make(chan struct{})
		for range 4 {
			wg.Go(func() {
				for {
					select {
					case <-stop:
						return
					default:
						h := e.Health()
						status := &api.NodeStatus{}
						ApplySharedNodeHealth(status, h, 1, metav1.Now())
					}
				}
			})
		}
		var callers sync.WaitGroup
		for range 4 {
			callers.Go(func() {
				for i := range 200 {
					if i%10 == 9 {
						e.attachState(nil)
					} else {
						e.attachState(refused)
					}
				}
			})
		}
		callers.Wait()
		close(stop)
		wg.Wait()
		return nil, refused
	}, func(error) {})
	if _, err := e.ensureNode(context.Background()); !errors.Is(err, refused) {
		t.Fatal(err)
	}
	if h := e.Health(); h.AttachRefusal != nil || !errors.Is(h.StartErr, refused) {
		t.Fatalf("health after start %+v", h)
	}
}

// A third exec binding on a node is refused by IG (binding capacity), before
// Acquire or after it (a live route reserved late): the error keeps IG's
// sentinel and names the Ready reason, the lease is closed and the cgroup
// reservation is released for the next refresh.
func TestSharedEngineBindingCapacityRefusal(t *testing.T) {
	capacity := fmt.Errorf("bind: %w", fullruntime.ErrSharedBindingCapacity)
	for _, tc := range []struct {
		name       string
		bindErr    error
		preAcquire bool
		refused    bool
	}{
		{"capacity before acquire", capacity, true, true},
		{"capacity after acquire", capacity, false, true},
		{"other", errors.New("bind: route publish failed"), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSharedFixture(t)
			f.node.bindErr, f.node.preAcquire = tc.bindErr, tc.preAcquire
			r, err := f.backend.Replace(context.Background(), f.binding, singlePlan())
			if r.Committed || r.ProtectionUnconfirmed || !errors.Is(err, tc.bindErr) || f.source.lease.closed != 1 {
				t.Fatalf("replace %+v %v", r, err)
			}
			var refused *sandboxpolicy.BindingRefusedError
			if got := errors.As(err, &refused); got != tc.refused {
				t.Fatalf("BindingRefusedError %v, want %v: %v", got, tc.refused, err)
			}
			if tc.refused && (refused.Section != "exec" || refused.Reason != sandboxpolicy.ExecBindingCapacityExhausted) {
				t.Fatalf("refusal %+v", refused)
			}
			f.engine.mu.Lock()
			reserved := len(f.engine.cgroups)
			f.engine.mu.Unlock()
			if reserved != 0 {
				t.Fatalf("cgroup reservations %d after a refused bind", reserved)
			}
		})
	}
}

// The node start retries only the kernel witness attach race, at once with
// a fresh load and within a bound; every other refusal fails the start (and
// ensureNode's backoff applies). The node configuration, with its native
// attach refusal callback, reaches every load unchanged.
func TestSharedNodeStartRetriesOnlyTheWitnessRace(t *testing.T) {
	race := fmt.Errorf("kernel witness: unmarked exec (%w)", fullruntime.ErrSharedKernelWitnessRetryable)
	permanent := errors.New("kernel witness: ftrace seen off")
	node := new(fullruntime.NodeEnforcer)
	for _, tc := range []struct {
		name    string
		results []error // one per load; nil starts the node
		loads   int
		want    error
	}{
		{"race then start", []error{race, race, nil}, 3, nil},
		{"permanent refusal not retried", []error{permanent}, 1, permanent},
		{"race on every load is bounded", []error{race, race, race, race, race}, sharedWitnessStartAttempts, fullruntime.ErrSharedKernelWitnessRetryable},
		{"race then permanent", []error{race, permanent}, 2, permanent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			saved := startSharedNode
			t.Cleanup(func() { startSharedNode = saved })
			loads, attached := 0, 0
			startSharedNode = func(_ context.Context, config fullruntime.SharedNodeConfig) (*fullruntime.NodeEnforcer, error) {
				if config.AttachState == nil {
					t.Fatal("attach refusal callback lost")
				}
				config.AttachState(nil)
				err := tc.results[loads]
				loads++
				if err != nil {
					return nil, err
				}
				return node, nil
			}
			n, err := startSharedNodeRetrying(t.Context(), fullruntime.SharedNodeConfig{AttachState: func(error) { attached++ }})
			if loads != tc.loads || attached != tc.loads {
				t.Fatalf("loads %d (callbacks %d), want %d", loads, attached, tc.loads)
			}
			if tc.want == nil {
				if err != nil || n != node {
					t.Fatalf("start = %v, %v; want the node", n, err)
				}
			} else if !errors.Is(err, tc.want) || n != nil {
				t.Fatalf("start = %v, %v; want %v", n, err, tc.want)
			}
		})
	}
	// A canceled context ends the wait after a race: no further load.
	saved := startSharedNode
	t.Cleanup(func() { startSharedNode = saved })
	ctx, cancel := context.WithCancel(t.Context())
	loads := 0
	startSharedNode = func(context.Context, fullruntime.SharedNodeConfig) (*fullruntime.NodeEnforcer, error) {
		loads++
		cancel()
		return nil, race
	}
	if _, err := startSharedNodeRetrying(ctx, fullruntime.SharedNodeConfig{}); loads != 1 || !errors.Is(err, context.Canceled) || !errors.Is(err, race) {
		t.Fatalf("canceled: loads %d err %v", loads, err)
	}
}

// IG's root contract adoption refusals carry node-agent's exec reasons;
// other adoption refusals and other errors are unchanged.
func TestAdoptionRefusalReason(t *testing.T) {
	for reason, want := range map[string]string{fullruntime.AdoptionRootRefused: ExecContainerRootMoved, fullruntime.AdoptionUserNamespaceNotHost: ExecUserNamespaceNotHost} {
		err := adoptionRefusalReason(fmt.Errorf("publish: %w", &fullruntime.ErrSharedAdoptionRefused{Reason: reason, Err: errors.New("finish")}))
		var refused *sandboxpolicy.BindingRefusedError
		if !errors.As(err, &refused) || refused.Reason != want || refused.Section != "exec" {
			t.Fatalf("%s: %v", reason, err)
		}
		// An Audit-only plan reports this message as its Ready message: it
		// says the refusal lasts until the container restarts.
		if !strings.Contains(refused.Error(), "until the container restarts") {
			t.Fatalf("%s: message %q", reason, refused.Error())
		}
		var adoption *fullruntime.ErrSharedAdoptionRefused
		if !errors.As(err, &adoption) {
			t.Fatalf("%s: the IG refusal must stay in the chain: %v", reason, err)
		}
	}
	other := &fullruntime.ErrSharedAdoptionRefused{Reason: fullruntime.AdoptionCloneRefused}
	var refused *sandboxpolicy.BindingRefusedError
	if err := adoptionRefusalReason(other); err != other || errors.As(err, &refused) {
		t.Fatalf("clone refusal changed: %v", err)
	}
	if adoptionRefusalReason(nil) != nil {
		t.Fatal("nil changed")
	}
}
