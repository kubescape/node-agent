package igbackend

import (
	"context"
	"errors"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	execruntime "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"k8s.io/apimachinery/pkg/types"
)

// fullTestLease is a binding lease; failClose fails its Close.
type fullTestLease struct {
	closed    int
	failClose bool
}

func (*fullTestLease) Check(context.Context) error                    { return nil }
func (*fullTestLease) InitProc() *os.File                             { return nil }
func (*fullTestLease) Cgroup() *os.File                               { return nil }
func (*fullTestLease) MountNamespace() *os.File                       { return nil }
func (*fullTestLease) HostMountNamespace() *os.File                   { return nil }
func (*fullTestLease) ImageOrigins() *execruntime.ImageOriginSnapshot { return nil }
func (l *fullTestLease) Close() error {
	if l.failClose {
		return errors.New("lease close")
	}
	l.closed++
	return nil
}

type fullTestSource struct {
	lease *fullTestLease
	calls int
	// prepareErr fails Prepare, which still returns the lease (a lease the
	// backend must close).
	prepareErr error
}

func (s *fullTestSource) Prepare(context.Context, sandboxpolicy.Binding) (FullBindingLease, error) {
	s.calls++
	return s.lease, s.prepareErr
}

type fullTestEngine struct {
	instance *fullTestInstance
	starts   int
	startErr error
	transfer bool
}

func (e *fullTestEngine) Start(ctx context.Context, _ string, c FullStartConfig, emit func(RawFullVerdict)) (FullInstance, error) {
	e.starts++
	e.instance.program = c.Program
	e.instance.emit = emit
	if e.transfer {
		l, err := c.Acquire(ctx)
		if err != nil {
			return e.instance, err
		}
		e.instance.lease = l
	}
	return e.instance, e.startErr
}

type fullTestInstance struct {
	stallUpdate                         bool
	program                             *fullpolicy.KernelProgram
	generation, pending                 uint64
	epochs                              map[string]uint64
	failUpdate, commitFailure, failStop bool
	// removed: a Stop succeeded (as sharedInstance.removed: Detached only
	// after a successful Stop).
	removed                 bool
	rootMismatches          uint64
	limitLeak               sandboxpolicy.ExecLimitLeak
	updates, stops, resumes int
	lease                   fullruntime.BindingLease
	emit                    func(RawFullVerdict)
}

func (i *fullTestInstance) publish() (fullruntime.PublicationResult, error) {
	h, _ := fullpolicy.Decode[fullpolicy.KernelHeader](i.program.Entries[0])
	if i.failUpdate {
		i.failUpdate = false
		return fullruntime.PublicationResult{}, errors.New("rejected")
	}
	i.generation = h.Generation
	i.epochs = map[string]uint64{}
	for j := uint32(0); j < h.PolicyCount; j++ {
		p, _ := fullpolicy.Decode[fullpolicy.KernelPolicy](i.program.Entries[fullpolicy.KernelPolicyBase+j])
		i.epochs[i.program.Identities[p.UID]] = p.RootEpoch
	}
	if i.commitFailure {
		i.pending = h.Generation
		return fullruntime.PublicationResult{Committed: true, Generation: h.Generation}, errors.New("finalization")
	}
	i.pending = 0
	return fullruntime.PublicationResult{Committed: true, Generation: h.Generation, Admitting: true}, nil
}
func (i *fullTestInstance) Activate(context.Context) (fullruntime.PublicationResult, error) {
	return i.publish()
}
func (i *fullTestInstance) Update(ctx context.Context, p *fullpolicy.KernelProgram) (fullruntime.PublicationResult, error) {
	i.updates++
	if i.stallUpdate {
		<-ctx.Done()
		return fullruntime.PublicationResult{}, ctx.Err()
	}
	i.program = p
	return i.publish()
}
func (i *fullTestInstance) Resume(context.Context) (fullruntime.PublicationResult, error) {
	i.resumes++
	i.commitFailure = false
	return i.publish()
}
func (i *fullTestInstance) Generation() uint64        { return i.generation }
func (i *fullTestInstance) PendingGeneration() uint64 { return i.pending }
func (i *fullTestInstance) Detached() bool            { return i.removed }
func (i *fullTestInstance) Epochs() map[string]uint64 { return i.epochs }
func (i *fullTestInstance) Check(context.Context) error {
	if i.pending != 0 {
		return errors.New("closed gate")
	}
	return nil
}
func (i *fullTestInstance) Stop(context.Context) error {
	i.stops++
	if i.failStop {
		return errors.New("drain")
	}
	if i.lease != nil {
		err := i.lease.Close()
		i.lease = nil
		if err != nil {
			return err
		}
	}
	i.removed = true
	return nil
}
func fullBackendFixture(t *testing.T) (*FullBackend, *fullTestEngine, *fullTestSource, sandboxpolicy.Binding) {
	t.Helper()
	e := &fullTestEngine{instance: &fullTestInstance{}, transfer: true}
	s := &fullTestSource{lease: &fullTestLease{}}
	b, err := NewFull(e, s, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return b, e, s, sandboxpolicy.Binding{Runtime: "containerd", ContainerID: "id", ContainerName: "app", CgroupID: 19, PID: 20, MountNamespace: 21}
}
func TestFullBackendPersistentReloadAndResume(t *testing.T) {
	b, e, s, binding := fullBackendFixture(t)
	ctx := context.Background()
	p := verdictPlan()
	r, err := b.Replace(ctx, binding, p)
	if err != nil || !r.Committed {
		t.Fatal(r, err)
	}
	original := e.instance.epochs["uid-one"]
	p.Revision = "next"
	p.Policies[0].Revision = "policy-next"
	e.instance.commitFailure = true
	r, err = b.Replace(ctx, binding, p)
	if err == nil || !r.Committed || !r.ProtectionUnconfirmed || r.ActiveRevision != "next" {
		t.Fatal(r, err)
	}
	generation := e.instance.generation
	r, err = b.Replace(ctx, binding, p)
	if err != nil || !r.Committed || r.ProtectionUnconfirmed || e.instance.generation != generation || e.instance.resumes != 1 {
		t.Fatal(r, err)
	}
	if e.starts != 1 || s.calls != 1 || e.instance.updates != 1 || e.instance.epochs["uid-one"] != original {
		t.Fatal("owner or role epoch reset")
	}
	r, err = b.Replace(ctx, binding, p)
	if err != nil || !r.Committed || e.instance.updates != 1 {
		t.Fatal(r, err)
	}
}
func TestFullBackendRejectedRevisionKeepsLastGood(t *testing.T) {
	b, e, _, binding := fullBackendFixture(t)
	ctx := context.Background()
	p := verdictPlan()
	if _, err := b.Replace(ctx, binding, p); err != nil {
		t.Fatal(err)
	}
	old := e.instance.generation
	p.Revision = "bad"
	e.instance.failUpdate = true
	r, err := b.Replace(ctx, binding, p)
	if err == nil || r.Committed || r.ProtectionUnconfirmed || e.instance.generation != old {
		t.Fatal(r, err)
	}
	p.Revision = "good"
	r, err = b.Replace(ctx, binding, p)
	if err != nil || !r.Committed || e.starts != 1 {
		t.Fatal(r, err)
	}
}
func TestFullBackendRetainsFailedStartupAndUntransferredLease(t *testing.T) {
	for _, transfer := range []bool{false, true} {
		t.Run(map[bool]string{false: "untransferred", true: "transferred"}[transfer], func(t *testing.T) {
			b, e, s, binding := fullBackendFixture(t)
			ctx := context.Background()
			e.transfer = transfer
			e.startErr = errors.New("startup")
			e.instance.failStop = true
			if _, err := b.Replace(ctx, binding, verdictPlan()); err == nil {
				t.Fatal("accepted failed startup")
			}
			if s.lease.closed != 0 || len(b.records) != 1 {
				t.Fatal("released resources before confirmed cleanup")
			}
			if r, err := b.Withdraw(ctx, binding); err == nil || r.Committed {
				t.Fatal(r, err)
			}
			e.instance.failStop = false
			if r, err := b.Withdraw(ctx, binding); err != nil || !r.Committed {
				t.Fatal(r, err)
			}
			if s.lease.closed != 1 || len(b.records) != 0 {
				t.Fatal("leaked or double closed lease")
			}
		})
	}
}

func TestFullBackendRetiringOwnerIsNotHealthyLastGood(t *testing.T) {
	b, e, _, binding := fullBackendFixture(t)
	ctx := context.Background()
	p := verdictPlan()
	if _, err := b.Replace(ctx, binding, p); err != nil {
		t.Fatal(err)
	}
	e.instance.failStop = true
	if _, err := b.Withdraw(ctx, binding); err == nil {
		t.Fatal("expected stop refusal")
	}
	r, err := b.Replace(ctx, binding, p)
	if err == nil || r.Committed || !r.ProtectionUnconfirmed {
		t.Fatal(r, err)
	}
}

func TestFullBackendBoundsStalledPublication(t *testing.T) {
	b, e, _, binding := fullBackendFixture(t)
	ctx := context.Background()
	p := verdictPlan()
	if _, err := b.Replace(ctx, binding, p); err != nil {
		t.Fatal(err)
	}
	old := e.instance.Generation()
	b.operationTimeout = 20 * time.Millisecond
	e.instance.stallUpdate = true
	p.Revision = "stalled"
	started := time.Now()
	r, err := b.Replace(ctx, binding, p)
	if !errors.Is(err, context.DeadlineExceeded) || r.Committed || e.instance.Generation() != old || time.Since(started) > time.Second {
		t.Fatal(r, err)
	}
	e.instance.stallUpdate = false
	r, err = b.Replace(ctx, binding, p)
	if err != nil || !r.Committed || e.starts != 1 {
		t.Fatal(r, err)
	}
}

func TestFullBackendDecodeErrorIsTyped(t *testing.T) {
	b, e, _, binding := fullBackendFixture(t)
	var reported []error
	b.onError = func(err error) { reported = append(reported, err) }
	if _, err := b.Replace(context.Background(), binding, verdictPlan()); err != nil {
		t.Fatal(err)
	}
	e.instance.emit(RawFullVerdict{Generation: e.instance.generation + 100, Cgroup: binding.CgroupID})
	if len(reported) != 1 || !errors.Is(reported[0], ErrVerdictDecode) {
		t.Fatalf("decode failure not typed: %v", reported)
	}
}

type rootReportingInstance struct {
	FullInstance
	mismatches uint64
	anchored   bool
	limitLeak  sandboxpolicy.ExecLimitLeak
}

func (i rootReportingInstance) RootStatus() (uint64, bool) { return i.mismatches, i.anchored }

func (i rootReportingInstance) ExecLimitLeak() sandboxpolicy.ExecLimitLeak { return i.limitLeak }

// ExecRootStatus sums the committed bindings of one policy; uncommitted
// records and other policies do not count.
func TestFullBackendExecRootStatus(t *testing.T) {
	b := &FullBackend{records: map[identity]*fullRecord{}}
	add := func(cgroup uint64, policies []types.UID, instance FullInstance) {
		r := &fullRecord{}
		if instance != nil {
			r.committed.Store(&fullCommitted{policies: policies, instance: instance})
		}
		b.records[identity{cgroup: cgroup}] = r
	}
	add(1, []types.UID{"a"}, rootReportingInstance{mismatches: 2, anchored: true})
	add(2, []types.UID{"a"}, rootReportingInstance{anchored: false})
	add(3, []types.UID{"b"}, rootReportingInstance{mismatches: 9, anchored: true})
	add(4, []types.UID{"a"}, nil)
	report, ok := b.ExecRootStatus("a")
	if !ok || report != (sandboxpolicy.ExecRootReport{Bindings: 2, Unanchored: 1, RootMismatches: 2}) {
		t.Fatalf("report %+v ok %v", report, ok)
	}
	if _, ok := b.ExecRootStatus("c"); ok {
		t.Fatal("a policy without bindings reported")
	}
}

// ExecRootStatus splits the own-limit bindings by committed class, names the
// lead container deterministically, and sums unreaped and suspected leaks.
func TestFullBackendExecRootStatusOwnLimit(t *testing.T) {
	b := &FullBackend{records: map[identity]*fullRecord{}}
	add := func(cgroup uint64, audit bool, binding sandboxpolicy.Binding, ll sandboxpolicy.ExecLimitLeak) {
		r := &fullRecord{binding: binding}
		r.committed.Store(&fullCommitted{policies: []types.UID{"a"}, instance: rootReportingInstance{anchored: true, limitLeak: ll}, audit: audit})
		b.records[identity{cgroup: cgroup}] = r
	}
	// Two Strict-class TASK-limited (one with unreaped) and one Audit-class
	// WORK-limited that also reports a suspected leak.
	add(1, false, sandboxpolicy.Binding{Namespace: "ns", PodName: "p1", ContainerName: "c1"},
		sandboxpolicy.ExecLimitLeak{TaskLimited: true, TaskUsed: 90, TaskLimit: 128, Unreaped: 4})
	add(3, false, sandboxpolicy.Binding{Namespace: "ns", PodName: "p3", ContainerName: "c3"},
		sandboxpolicy.ExecLimitLeak{TaskLimited: true, TaskUsed: 128, TaskLimit: 128})
	add(2, true, sandboxpolicy.Binding{Namespace: "ns", PodName: "p2", ContainerName: "c2"},
		sandboxpolicy.ExecLimitLeak{WorkLimited: true, WorkUsed: 64, WorkLimit: 64, SuspectedLeaks: 2})
	rep, ok := b.ExecRootStatus("a")
	if !ok {
		t.Fatal("ok")
	}
	if rep.TaskStrict.Count != 2 || rep.TaskStrict.More != 1 {
		t.Fatalf("task strict count/more: %+v", rep.TaskStrict)
	}
	if rep.TaskStrict.Lead != "ns/p1/c1" || rep.TaskStrict.Used != 90 || rep.TaskStrict.Limit != 128 {
		t.Fatalf("task strict lead (deterministic by name): %+v", rep.TaskStrict)
	}
	if rep.TaskAudit.Count != 0 {
		t.Fatalf("no audit-class task limit: %+v", rep.TaskAudit)
	}
	if rep.WorkAudit.Count != 1 || rep.WorkAudit.Lead != "ns/p2/c2" {
		t.Fatalf("work audit: %+v", rep.WorkAudit)
	}
	if rep.TaskStrict.Unreaped != 4 {
		t.Fatalf("unreaped belongs to the strict TASK class: %+v", rep.TaskStrict)
	}
	if rep.SuspectedCharges != 2 || rep.SuspectedLeak.Count != 1 || rep.SuspectedLeak.Lead != "ns/p2/c2" {
		t.Fatalf("suspected charges %d / leak agg %+v", rep.SuspectedCharges, rep.SuspectedLeak)
	}

	// A binding refused while the node reaper was stalled is reported as
	// stalled, in its class, and never as its own limit.
	add(4, false, sandboxpolicy.Binding{Namespace: "ns", PodName: "p4", ContainerName: "c4"},
		sandboxpolicy.ExecLimitLeak{TaskLimited: true, Stalled: true, TaskUsed: 128, TaskLimit: 128})
	add(5, true, sandboxpolicy.Binding{Namespace: "ns", PodName: "p5", ContainerName: "c5"},
		sandboxpolicy.ExecLimitLeak{WorkLimited: true, Stalled: true, TaskUsed: 7, TaskLimit: 128})
	rep, _ = b.ExecRootStatus("a")
	if rep.StalledStrict.Count != 1 || rep.StalledStrict.Lead != "ns/p4/c4" || rep.StalledAudit.Count != 1 || rep.StalledAudit.Lead != "ns/p5/c5" {
		t.Fatalf("stalled strict %+v audit %+v", rep.StalledStrict, rep.StalledAudit)
	}
	if rep.TaskStrict.Count != 2 || rep.WorkAudit.Count != 1 {
		t.Fatalf("a stalled binding counted as its own limit: task strict %+v work audit %+v", rep.TaskStrict, rep.WorkAudit)
	}
}

// The Audit bindings held past their TASK limit are summed into TaskAudit: the
// known counts add up, an unknown count is counted apart and never as 0. The
// mapping runs through the shared instance, so a hold with unreadable refusal
// counts still reaches the report.
func TestFullBackendExecRootStatusOverLimit(t *testing.T) {
	b := &FullBackend{records: map[identity]*fullRecord{}}
	add := func(cgroup uint64, mut func(*fullruntime.SharedBindingStatus)) {
		r := &fullRecord{binding: sandboxpolicy.Binding{Namespace: "ns", PodName: "p" + strconv.FormatUint(cgroup, 10), ContainerName: "c"}}
		inst := &sharedInstance{session: &fakeSharedSession{route: 1, status: mut}}
		r.committed.Store(&fullCommitted{policies: []types.UID{"a"}, instance: inst, audit: true})
		b.records[identity{cgroup: cgroup}] = r
	}
	add(1, func(s *fullruntime.SharedBindingStatus) {
		s.OverLimitHeld, s.OverLimitRunning, s.OverLimitKnown = true, 13, true
		s.TaskUsed, s.TaskLimit = 40, 128
	})
	add(2, func(s *fullruntime.SharedBindingStatus) { s.OverLimitHeld, s.OverLimitRunning = true, 99 })
	add(3, func(s *fullruntime.SharedBindingStatus) { s.RefusalsKnown, s.RefusedTaskActive = true, true })
	rep, ok := b.ExecRootStatus("a")
	if !ok {
		t.Fatal("ok")
	}
	if rep.TaskAudit.Count != 3 || rep.TaskAudit.Held != 2 || rep.TaskAudit.Running != 13 || rep.TaskAudit.RunningUnknown != 1 {
		t.Fatalf("task audit over-limit: %+v", rep.TaskAudit)
	}
	// A held binding that is also stalled is reported as stalled, and keeps
	// its held count there (known and unknown).
	add(4, func(s *fullruntime.SharedBindingStatus) {
		s.RefusalsKnown, s.RefusedTaskActive, s.StalledActive = true, true, true
		s.OverLimitHeld, s.OverLimitRunning, s.OverLimitKnown = true, 6, true
	})
	add(5, func(s *fullruntime.SharedBindingStatus) {
		s.RefusalsKnown, s.RefusedTaskActive, s.StalledActive = true, true, true
		s.OverLimitHeld = true
	})
	rep, _ = b.ExecRootStatus("a")
	if rep.StalledAudit.Count != 2 || rep.StalledAudit.Held != 2 || rep.StalledAudit.Running != 6 || rep.StalledAudit.RunningUnknown != 1 {
		t.Fatalf("stalled audit over-limit: %+v", rep.StalledAudit)
	}
	if rep.TaskAudit.Count != 3 || rep.TaskAudit.Held != 2 {
		t.Fatalf("a stalled binding counted as its own limit: %+v", rep.TaskAudit)
	}
}

// RootStatus reports rootMismatches; the zero value reports nothing to the
// status (anchored, no mismatches).
func (i *fullTestInstance) RootStatus() (uint64, bool) { return i.rootMismatches, true }

func (i *fullTestInstance) ExecLimitLeak() sandboxpolicy.ExecLimitLeak { return i.limitLeak }

// A stopped instance, or a record that starts a new instance, reports no
// stale root state.
func TestFullBackendExecRootStatusClearedOnStopAndRestart(t *testing.T) {
	b, e, _, binding := fullBackendFixture(t)
	e.instance.rootMismatches = 1
	ctx := context.Background()
	p := verdictPlan()
	uid := p.Policies[0].Identity.UID
	if _, err := b.Replace(ctx, binding, p); err != nil {
		t.Fatal(err)
	}
	if report, ok := b.ExecRootStatus(uid); !ok || report != (sandboxpolicy.ExecRootReport{Bindings: 1, RootMismatches: 1}) {
		t.Fatalf("committed: %+v %v", report, ok)
	}
	var k identity
	var r *fullRecord
	for key, record := range b.records {
		k, r = key, record
	}
	if err := b.stop(ctx, k, r); err != nil {
		t.Fatal(err)
	}
	if report, ok := b.ExecRootStatus(uid); ok {
		t.Fatalf("stopped instance still reports %+v", report)
	}
	// A new instance that fails to start leaves no committed root state.
	r.committed.Store(&fullCommitted{policies: []types.UID{uid}, instance: e.instance})
	e.startErr = errors.New("start refused")
	r.revision = ""
	_, _ = b.Replace(ctx, binding, p)
	if report, ok := b.ExecRootStatus(uid); ok {
		t.Fatalf("failed restart still reports %+v", report)
	}
}

// A withdrawal whose instance stopped but whose lease Close failed keeps
// the record (lease only, no attached route) and its reservation;
// RetryRetired owns retrying it, with backoff, also when no caller
// withdraws the binding again (its container exited), and releases the
// reservation once the lease closes (SUB-10632).
func TestFullBackendRetryRetiredReleasesLeaseOnlyRecord(t *testing.T) {
	b, e, s, binding := fullBackendFixture(t)
	e.transfer = false // the backend keeps the lease (closed after Stop)
	ctx := context.Background()
	at := time.Unix(1000, 0)
	b.now = func() time.Time { return at }
	var reported []error
	b.onError = func(err error) { reported = append(reported, err) }
	if _, err := b.Replace(ctx, binding, verdictPlan()); err != nil {
		t.Fatal(err)
	}
	s.lease.failClose = true
	if _, err := b.Withdraw(ctx, binding); err == nil {
		t.Fatal("lease close failure not reported")
	}
	if len(b.records) != 1 || e.instance.stops != 1 || !e.instance.removed {
		t.Fatalf("lease-only record: %d records, %d stops", len(b.records), e.instance.stops)
	}
	step := func(d time.Duration, wantRecords int) {
		t.Helper()
		at = at.Add(d)
		b.RetryRetired(ctx, nil)
		if len(b.records) != wantRecords {
			t.Fatalf("after %s: %d records (want %d), reported %v", d, len(b.records), wantRecords, reported)
		}
	}
	step(0, 1)               // the Withdraw's failed stop backs off
	step(retiredRetryMin, 1) // retried, fails again: backoff doubles
	if len(reported) != 1 {
		t.Fatalf("failures reported: %v", reported)
	}
	step(retiredRetryMin, 1) // not due yet
	if len(reported) != 1 {
		t.Fatalf("retried before due: %v", reported)
	}
	s.lease.failClose = false
	step(retiredRetryMin, 0) // due: released, the slot counts no more
	if s.lease.closed != 1 || e.instance.stops != 1 {
		t.Fatalf("lease closed %d times, %d instance stops", s.lease.closed, e.instance.stops)
	}
}

// A Replace whose Prepare fails with a lease whose Close fails too never
// committed: the controller has no record, and once the container exits no
// call for the key comes again. RetryRetired releases the reservation
// (SUB-10632).
func TestFullBackendRetryRetiredReleasesFailedPrepareLease(t *testing.T) {
	b, _, s, binding := fullBackendFixture(t)
	ctx := context.Background()
	at := time.Unix(1000, 0)
	b.now = func() time.Time { return at }
	s.prepareErr, s.lease.failClose = errors.New("prepare"), true
	if r, err := b.Replace(ctx, binding, verdictPlan()); err == nil || r.Committed {
		t.Fatalf("replace: %+v %v", r, err)
	}
	if len(b.records) != 1 {
		t.Fatalf("lease-only record: %d records", len(b.records))
	}
	s.lease.failClose = false
	at = at.Add(retiredRetryMin)
	b.RetryRetired(ctx, nil)
	if len(b.records) != 0 || s.lease.closed != 1 {
		t.Fatalf("reservation not released: %d records, lease closed %d", len(b.records), s.lease.closed)
	}
}

// A withdrawal whose stop fails before the route detaches does not commit:
// the route is still live and its caller keeps it as last-good (also while
// exec is held). RetryRetired never stops it; only the caller's next call
// does (SUB-10632).
func TestFullBackendRetryRetiredLeavesUncommittedRetirement(t *testing.T) {
	b, e, _, binding := fullBackendFixture(t)
	ctx := context.Background()
	at := time.Unix(1000, 0)
	b.now = func() time.Time { return at }
	if _, err := b.Replace(ctx, binding, verdictPlan()); err != nil {
		t.Fatal(err)
	}
	e.instance.failStop = true
	if r, err := b.Withdraw(ctx, binding); err == nil || r.Committed {
		t.Fatalf("withdraw: %+v %v", r, err)
	}
	e.instance.failStop = false // a retry would now succeed
	for _, d := range []time.Duration{retiredRetryMin, retiredRetryMax, retiredRetryMax} {
		at = at.Add(d)
		b.RetryRetired(ctx, nil)
		if e.instance.stops != 1 || len(b.records) != 1 {
			t.Fatalf("live route stopped in the background: %d stops, %d records", e.instance.stops, len(b.records))
		}
	}
	if r, err := b.Withdraw(ctx, binding); err != nil || !r.Committed || len(b.records) != 0 {
		t.Fatalf("caller's retry: %+v %v, %d records", r, err, len(b.records))
	}
}

// A retired record (no attached route) whose binding's exec is held (the caller's census was
// not committed) is not stopped: its stop runs the native change guard,
// which refences. It is stopped once the hold ends (SUB-10632).
func TestFullBackendRetryRetiredSkipsHeldBinding(t *testing.T) {
	b, e, s, binding := fullBackendFixture(t)
	e.transfer = false
	ctx := context.Background()
	at := time.Unix(1000, 0)
	b.now = func() time.Time { return at }
	if _, err := b.Replace(ctx, binding, verdictPlan()); err != nil {
		t.Fatal(err)
	}
	s.lease.failClose = true
	if _, err := b.Withdraw(ctx, binding); err == nil {
		t.Fatal("lease close failure not reported")
	}
	s.lease.failClose = false
	held := true
	isHeld := func(c sandboxpolicy.Binding) bool { return held && c.ContainerID == binding.ContainerID }
	at = at.Add(retiredRetryMax)
	b.RetryRetired(ctx, isHeld)
	if s.lease.closed != 0 || len(b.records) != 1 {
		t.Fatalf("held record stopped: lease closed %d, %d records", s.lease.closed, len(b.records))
	}
	held = false
	b.RetryRetired(ctx, isHeld)
	if s.lease.closed != 1 || len(b.records) != 0 {
		t.Fatalf("record not released after the hold: lease closed %d, %d records", s.lease.closed, len(b.records))
	}
}
