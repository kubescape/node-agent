package igbackend

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/oci"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime/local"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"oras.land/oras-go/v2/content/memory"
)

const testSharedProductProfile = `{"Version":1,"CandidateBytes":1048576,"Bindings":2,"PolicySlots":[4,2,1,1],"Tasks":20000,"Scratch":128,"InodeFacts":1024,"AcceptedUIDs":128,"Images":2,"CompileBytes":8388608,"CompileConcurrency":2,"TelemetryBytes":4096,"RolloutBytes":4096,"PossibleCPUs":64,"PerBinding":{"Tasks":10000,"Scratch":64,"InodeFacts":512,"AcceptedUIDs":64,"Images":1}}`

const testKernelBTF = "1111111111111111111111111111111111111111111111111111111111111111"

// newProductFixture is a product engine whose fake receipts are attached.
func newProductFixture(t *testing.T) *sharedFixture {
	t.Helper()
	f := newEngineFixture(t, sharedProduct)
	f.node.onBind = func(s *fakeSharedSession) {
		s.status = func(st *fullruntime.SharedBindingStatus) { st.Attached = true }
	}
	return f
}

// Plan Q6/F4: a product binding is protected only when the node is Ready and
// IG reports it attached, published at the committed route generation, not
// WithdrawPending, with no refused adoption and no fault.
func TestSharedProductCheckContract(t *testing.T) {
	ctx := context.Background()
	f := newProductFixture(t)
	r, err := f.backend.Replace(ctx, f.binding, singlePlan())
	if err != nil || !r.Committed || r.ProtectionUnconfirmed {
		t.Fatalf("protected replace %+v %v", r, err)
	}
	if err := f.backend.Attest(ctx, f.binding, "combined-revision"); err != nil {
		t.Fatalf("attest: %v", err)
	}
	s := f.node.sessions[0]
	instance := f.backend.records[key(f.binding)].instance
	for _, tc := range []struct {
		name   string
		ready  error
		status func(*fullruntime.SharedBindingStatus)
		want   string
	}{
		{"node not ready", fmt.Errorf("receipt gone: %w", fullruntime.ErrSharedNodeNotReady), nil, "receipt gone"},
		{"not attached", nil, func(st *fullruntime.SharedBindingStatus) { st.Attached = false }, "not attached"},
		{"unpublished", nil, func(st *fullruntime.SharedBindingStatus) { st.RoutePublished = false }, "not published"},
		{"withdraw pending", nil, func(st *fullruntime.SharedBindingStatus) { st.WithdrawPending = true }, "withdrawal pending"},
		{"generation mismatch", nil, func(st *fullruntime.SharedBindingStatus) { st.Generation++ }, "generation"},
		{"adoption refused", nil, func(st *fullruntime.SharedBindingStatus) {
			st.Adoption = &fullruntime.SharedAdoptionStatus{Reason: "init outside cgroup"}
		}, "adoption refused"},
		{"fault", nil, func(st *fullruntime.SharedBindingStatus) { st.Fault = errors.New("route fault") }, "route fault"},
		{"removed", nil, func(st *fullruntime.SharedBindingStatus) { st.Removed = true }, "removed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.node.ready = tc.ready
			s.status = func(st *fullruntime.SharedBindingStatus) {
				st.Attached = true
				if tc.status != nil {
					tc.status(st)
				}
			}
			err := instance.Check(ctx)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("check: %v", err)
			}
			if tc.ready != nil && !errors.Is(err, fullruntime.ErrSharedNodeNotReady) {
				t.Fatalf("node NotReady not typed: %v", err)
			}
			if err := f.backend.Attest(ctx, f.binding, "combined-revision"); err == nil {
				t.Fatal("attested an unprotected binding")
			}
		})
	}
	// Back to protected.
	f.node.ready = nil
	s.status = func(st *fullruntime.SharedBindingStatus) { st.Attached = true }
	if err := instance.Check(ctx); err != nil {
		t.Fatalf("restored check: %v", err)
	}
	// A reload is checked at its own committed route generation.
	next := singlePlan()
	next.Revision = "next"
	if r, err := f.backend.Replace(ctx, f.binding, next); err != nil || r.ProtectionUnconfirmed {
		t.Fatalf("reload %+v %v", r, err)
	}
	s.status = func(st *fullruntime.SharedBindingStatus) { st.Attached = true; st.Generation = 10 } // the previous route generation
	if err := instance.Check(ctx); err == nil {
		t.Fatal("protected at a superseded generation")
	}
}

func TestSharedProductCheckRequiresStartedNode(t *testing.T) {
	e := newSharedEngine(sharedProduct, nil, nil)
	if err := e.nodeReady(); !errors.Is(err, fullruntime.ErrSharedNativeUnavailable) {
		t.Fatalf("unstarted node ready: %v", err)
	}
}

func TestApplySharedNodeHealthProduct(t *testing.T) {
	now := metav1.Now()
	controllerReady := metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Reconciled", Message: "Selected containers have active enforcement"}
	apply := func(h SharedNodeHealth, conditions ...metav1.Condition) map[string]metav1.Condition {
		status := &api.NodeStatus{Conditions: append(conditions, metav1.Condition{Type: "ActiveRevision", Status: metav1.ConditionTrue})}
		ApplySharedNodeHealth(status, h, 4, now)
		out := map[string]metav1.Condition{}
		for _, c := range status.Conditions {
			out[c.Type] = c
		}
		if len(out) != 3 || out["ActiveRevision"].Status != metav1.ConditionTrue {
			t.Fatalf("conditions %+v", status.Conditions)
		}
		return out
	}
	healthy := SharedNodeHealth{Started: true, FailClosed: fullruntime.SharedFailClosedHealth{State: fullruntime.SharedFailClosedHealthy}}
	ledger := healthy
	ledger.Degraded = fmt.Errorf("image facts: %w", fullruntime.ErrSharedImageLedger)
	loss := healthy
	loss.Degraded = errors.Join(fmt.Errorf("lost=3: %w", fullruntime.ErrSharedVerdictEventLoss), fmt.Errorf("window: %w", fullruntime.ErrSharedFailClosedDegraded))
	adoption := healthy
	adoption.Degraded = errors.New("degraded: slot 1 cgroup 2 init 3 adoption refused")
	// As fullruntime.NodeEnforcer.Degraded joins them.
	missedErr := fmt.Errorf("live Audit to Strict switch refused on this node until the agent restarts: 1 times: %w", fullruntime.ErrSharedSetnsStashMissed)
	missed := healthy
	missed.Degraded = errors.Join(nil, missedErr)
	missUnread := healthy
	missUnread.Degraded = errors.Join(errors.New("live Audit to Strict switch refused on this node: recursion misses: permission denied"))
	missedAdoption := healthy
	missedAdoption.Degraded = errors.Join(adoption.Degraded, missedErr)
	missedLedger := healthy
	missedLedger.Degraded = errors.Join(ledger.Degraded, missedErr)
	notReady := healthy
	notReady.Ready = fmt.Errorf("%w: reaper stopped", fullruntime.ErrSharedNodeNotReady)
	notReady.Degraded = adoption.Degraded
	quota := healthy
	quota.FailClosed.State = fullruntime.SharedFailClosedDegraded
	quota.FailClosedErr = fmt.Errorf("window: %w", fullruntime.ErrSharedFailClosedDegraded) // as IG returns it
	quota.Degraded = quota.FailClosedErr
	quota.FailClosed.Recent.Quota = 2
	quota.FailClosed.RecentSpan = 60 * time.Second
	unsupported := healthy
	unsupported.FailClosed.State = fullruntime.SharedFailClosedDegraded
	unsupported.FailClosedErr = fmt.Errorf("window: %w", fullruntime.ErrSharedFailClosedDegraded) // as IG returns it
	unsupported.Degraded = unsupported.FailClosedErr
	unsupported.FailClosed.Recent.Unsupported = 3
	unsupported.FailClosed.RecentSpan = 60 * time.Second
	degradedAndUnknown := quota
	degradedAndUnknown.FailClosedErr = errors.Join(quota.FailClosedErr, fullruntime.ErrSharedFailClosedUnknown)
	degradedAndNotReady := quota
	degradedAndNotReady.FailClosedErr = errors.Join(quota.FailClosedErr, fullruntime.ErrSharedFailClosedNotReady)
	stalled := quota
	stalled.StalledBindings = []string{"ns/p/c"}
	heldLeak := healthy
	heldLeak.HeldLeakDetails = []string{"exec slot leak on ns/p/c (container gone): 2 account charge(s) with no live owner"}
	heldUnreaped := healthy
	heldUnreaped.HeldUnreapedDetails = []string{"3 exited process(es) on ns/p/c were not reaped by the container's own parent and keep their exec slots"}
	witness := healthy
	witness.FailClosed.State = fullruntime.SharedFailClosedNotReady
	unavailable := SharedNodeHealth{Unavailable: fmt.Errorf("shared product engine unavailable: no image entry: %w", fullruntime.ErrSharedNativeUnavailable)}
	notQualified := SharedNodeHealth{Unavailable: fmt.Errorf("shared product engine unavailable: %w: btf check: %w", ErrKernelNotQualified, fullruntime.ErrSharedNativeUnavailable)}
	for _, tc := range []struct {
		name               string
		health             SharedNodeHealth
		controller         []metav1.Condition
		ready, readyReason string
		degradedReason     string
	}{
		{"unavailable at start", unavailable, []metav1.Condition{controllerReady}, "False", "SharedEngineUnavailable", ""},
		{"kernel not qualified", notQualified, []metav1.Condition{controllerReady}, "False", "KernelNotQualified", ""},
		{"not started", SharedNodeHealth{}, []metav1.Condition{controllerReady}, "False", "SharedNodeNotStarted", ""},
		{"attach capacity while starting", SharedNodeHealth{AttachRefusal: errors.New("16 links in use"), StartErr: errors.New("earlier start")}, []metav1.Condition{controllerReady}, "False", "SharedNodeAttachCapacity", ""},
		{"unavailable beats attach capacity", SharedNodeHealth{Unavailable: unavailable.Unavailable, AttachRefusal: errors.New("16 links in use")}, []metav1.Condition{controllerReady}, "False", "SharedEngineUnavailable", ""},
		{"ready keeps the controller's Ready", healthy, []metav1.Condition{controllerReady}, "True", "Reconciled", ""},
		{"ready keeps the controller's False", healthy, []metav1.Condition{{Type: "Ready", Status: metav1.ConditionFalse, Reason: "ProtectionUnconfirmed"}}, "False", "ProtectionUnconfirmed", ""},
		{"ready without controller Ready", healthy, nil, "False", "ReadyUnreported", ""},
		{"image ledger is Degraded only", ledger, []metav1.Condition{controllerReady}, "True", "Reconciled", "ImageLedger"},
		{"loss and fail-closed Degraded", loss, []metav1.Condition{controllerReady}, "True", "Reconciled", "FailClosedDegraded,VerdictEventLoss"},
		{"other Degraded", adoption, []metav1.Condition{controllerReady}, "True", "Reconciled", "SharedNodeDegraded"},
		{"missed setns stash", missed, []metav1.Condition{controllerReady}, "True", "Reconciled", "SetnsStashMissed"},
		{"unread setns stash misses", missUnread, []metav1.Condition{controllerReady}, "True", "Reconciled", "SharedNodeDegraded"},
		{"missed setns stash and a refused adoption", missedAdoption, []metav1.Condition{controllerReady}, "True", "Reconciled", "SetnsStashMissed,SharedNodeDegraded"},
		{"missed setns stash and image ledger", missedLedger, []metav1.Condition{controllerReady}, "True", "Reconciled", "ImageLedger,SetnsStashMissed"},
		{"node NotReady", notReady, []metav1.Condition{controllerReady}, "False", "SharedNodeNotReady", "SharedNodeDegraded"},
		{"fail-closed witness NotReady", witness, []metav1.Condition{controllerReady}, "False", "SharedNodeNotReady", ""},
		{"exec own-limit QUOTA (cell 14)", quota, []metav1.Condition{controllerReady}, "True", "Reconciled", "ExecOwnLimit,FailClosedDegraded"},
		{"exec refusals while the reaper was stalled", stalled, []metav1.Condition{controllerReady}, "True", "Reconciled", "ExecReaperStalled,ExecShareRefusals,FailClosedDegraded"},
		{"exec unsupported fork UNSUPPORTED (cell 15)", unsupported, []metav1.Condition{controllerReady}, "True", "Reconciled", "ExecUnsupportedFork,FailClosedDegraded"},
		{"Degraded window and an unknown witness", degradedAndUnknown, []metav1.Condition{controllerReady}, "False", "SharedNodeNotReady", "FailClosedDegraded"},
		{"Degraded window and a NotReady rate", degradedAndNotReady, []metav1.Condition{controllerReady}, "False", "SharedNodeNotReady", "FailClosedDegraded"},
		{"held account leak (gone container)", heldLeak, []metav1.Condition{controllerReady}, "True", "Reconciled", "ExecSlotLeak"},
		{"held unreaped slots (not a leak)", heldUnreaped, []metav1.Condition{controllerReady}, "True", "Reconciled", "ExecTaskLimit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := apply(tc.health, tc.controller...)
			ready, degraded := c["Ready"], c["Degraded"]
			if string(ready.Status) != tc.ready || ready.Reason != tc.readyReason {
				t.Fatalf("ready %+v", ready)
			}
			if (tc.degradedReason != "") != (degraded.Status == metav1.ConditionTrue) || tc.degradedReason != "" && degraded.Reason != tc.degradedReason {
				t.Fatalf("degraded %+v", degraded)
			}
		})
	}
	if c := apply(unavailable); !strings.Contains(c["Ready"].Message, "no image entry") {
		t.Fatalf("unavailable reason not reported: %+v", c["Ready"])
	}
	if c := apply(quota, controllerReady); !strings.Contains(c["Degraded"].Message, "a container's own share is full or contended") {
		t.Fatalf("QUOTA text not reported: %+v", c["Degraded"])
	}
	// Refusals made while the node reaper was stalled may be caused by the
	// stall: the QUOTA count is not called the containers' own limit.
	if c := apply(stalled, controllerReady); !strings.Contains(c["Degraded"].Message, "reaper was stalled (the stall may be the cause; not reported as the containers' own limit) on ns/p/c") ||
		strings.Contains(c["Degraded"].Message, "own share is full") || strings.Contains(c["Degraded"].Message, "own-limit refusals") {
		t.Fatalf("stalled text: %+v", c["Degraded"])
	}
	if c := apply(unsupported, controllerReady); !strings.Contains(c["Degraded"].Message, "a fork that IG does not support") {
		t.Fatalf("UNSUPPORTED text not reported: %+v", c["Degraded"])
	}
	if c := apply(heldLeak, controllerReady); !strings.Contains(c["Degraded"].Message, "no live owner") || c["Ready"].Status != metav1.ConditionTrue {
		t.Fatalf("held leak must be Degraded, never NotReady: %+v / %+v", c["Degraded"], c["Ready"])
	}
	if c := apply(notReady, controllerReady); !strings.Contains(c["Ready"].Message, "reaper stopped") {
		t.Fatalf("NotReady reason not reported: %+v", c["Ready"])
	}
}

// Health names the live bindings IG reports as refused while the node reaper
// was stalled, and only those whose refusal counts are readable.
func TestSharedEngineHealthStalledBindings(t *testing.T) {
	node := &fakeSharedNode{}
	e := newSharedEngine(sharedProduct, func(context.Context) (sharedNode, error) { return node, nil }, nil)
	if _, err := e.ensureNode(context.Background()); err != nil {
		t.Fatal(err)
	}
	add := func(name string, known, stalled bool) {
		i := &sharedInstance{binding: sandboxpolicy.Binding{Namespace: "ns", PodName: name, ContainerName: "c"}, session: &fakeSharedSession{route: 1, status: func(s *fullruntime.SharedBindingStatus) {
			s.RefusalsKnown, s.StalledActive = known, stalled
		}}}
		e.mu.Lock()
		e.instances[i] = struct{}{}
		e.mu.Unlock()
	}
	add("b", true, true)
	add("a", true, true)
	add("own", true, false)
	add("unknown", false, true)
	if got := e.Health().StalledBindings; !slices.Equal(got, []string{"ns/a/c", "ns/b/c"}) {
		t.Fatalf("stalled bindings %q, want ns/a/c, ns/b/c", got)
	}
}

// TestSharedEngineHealthKeepsStallAttribution: the node QUOTA count covers
// its window, which ends at its last sample, and is read in another poll
// than the binding counts, so it never carries a stall claim. The node
// reasons, per Health (the table in ApplySharedNodeHealth; "held" is a
// stalled refusal no live binding flags that may be in the window: a binding
// instance reported stalled that has since gone, turned unreadable, cleared
// its own 60 s flag or been replaced by a restarted container of the same
// name, a stalled count that rose since the last Health while StalledActive
// is still false, or any binding departure, whose final counts are unknown):
//
//	live stalled | held | unreadable | QUOTA > 0 | reasons                               | subtest
//	yes          | any  | any        | yes       | ExecReaperStalled + ExecShareRefusals | every first step, "live and held", "node polled first" at 0.3 s
//	yes          | any  | any        | no        | ExecReaperStalled                     | "old empty sample" at 0.3 s
//	no           | yes  | any        | yes       | ExecShareRefusals                     | gone/clear/restarted, window clock, no sample, "old empty sample" at 1 s, "unrelated own limit", "binding polled first" at 0.6 s, "unreadable departs", "stalled then departs"
//	no           | no   | yes        | yes       | ExecShareRefusals                     | "unreadable" past the leave, "unreadable binding"
//	no           | no   | no         | yes       | ExecOwnLimit                          | gone/clear/restarted past the leave, window clock at 60.3 s, "empty sample after leave", "unrelated own limit" at 126 s, "node polled first" at 0, "binding polled first" at 62 s, "unreadable departs" at 62 s, "stalled then departs" at 0
//	no           | any  | any        | no        | none of the three                     | "old empty sample" at 0.7 s, "empty sample after leave" at 1 s, "binding polled first" at 0
//
// The hold ends when the window as of its last sample starts after the
// Health that found the leave or the rise, or when a sample at or after
// that Health holds no QUOTA refusal ("empty sample after leave"); an older
// empty sample keeps it ("old empty sample"), and so does a missing one ("no
// sample").
func TestSharedEngineHealthKeepsStallAttribution(t *testing.T) {
	t0 := time.Unix(1_000_000, 0)
	type binding struct {
		known, stalled bool
		count          uint64 // StalledTask
	}
	type fixture struct {
		e     *SharedEngine
		node  *fakeSharedNode
		at    *time.Time
		add   func(scope uint64, b binding) *sharedInstance
		state map[*sharedInstance]*binding
		msg   string
	}
	setup := func(t *testing.T) *fixture {
		node := &fakeSharedNode{
			fail:    fullruntime.SharedFailClosedHealth{State: fullruntime.SharedFailClosedDegraded, Recent: fullruntime.FailClosedRateVerdict{Quota: 2}, RecentSpan: 60 * time.Second},
			failErr: fmt.Errorf("window: %w", fullruntime.ErrSharedFailClosedDegraded), // as IG returns it
		}
		f := &fixture{node: node, at: new(time.Time), state: map[*sharedInstance]*binding{}}
		*f.at = t0
		f.e = newSharedEngine(sharedProduct, func(context.Context) (sharedNode, error) { return node, nil }, nil)
		f.e.now = func() time.Time { return *f.at }
		if _, err := f.e.ensureNode(context.Background()); err != nil {
			t.Fatal(err)
		}
		f.add = func(scope uint64, b binding) *sharedInstance {
			st := &b
			i := &sharedInstance{binding: sandboxpolicy.Binding{Namespace: "ns", PodName: "p", ContainerName: "c"}, session: &fakeSharedSession{route: 1, status: func(s *fullruntime.SharedBindingStatus) {
				s.ScopeCookie, s.RefusalsKnown, s.StalledActive, s.StalledTask = scope, st.known, st.stalled, st.count
				s.RefusedTask = st.count
			}}}
			f.state[i] = st
			f.e.mu.Lock()
			f.e.instances[i] = struct{}{}
			f.e.mu.Unlock()
			return i
		}
		return f
	}
	stalled := binding{known: true, stalled: true, count: 1}
	// remove unregisters i at the time of the last Health, as Stop does.
	remove := func(f *fixture, i *sharedInstance) { f.e.unregister(i) }
	// reason runs one Health at time at, with the node window's last sample
	// at sample (noSample: none), and keeps the Degraded message in f.msg.
	reason := func(f *fixture, at, sample time.Duration, noSample bool) string {
		*f.at = t0.Add(at)
		f.node.fail.LastSample = t0.Add(sample)
		if noSample {
			f.node.fail.LastSample = time.Time{}
		}
		status := &api.NodeStatus{}
		ApplySharedNodeHealth(status, f.e.Health(), 1, metav1.Now())
		for _, c := range status.Conditions {
			if c.Type == "Degraded" {
				f.msg = c.Message
				return c.Reason
			}
		}
		f.msg = ""
		return ""
	}
	all := []string{"ExecReaperStalled", "ExecShareRefusals", "ExecOwnLimit"}
	want := func(t *testing.T, what, r string, w ...string) {
		t.Helper()
		for _, x := range all {
			if strings.Contains(r, x) != slices.Contains(w, x) {
				t.Fatalf("%s: Degraded reason %q, want %v and no other of %v", what, r, w, all)
			}
		}
	}
	stalledWant := func(t *testing.T, what, r string) {
		t.Helper()
		want(t, what, r, "ExecReaperStalled", "ExecShareRefusals")
	}
	neutralWant := func(t *testing.T, what, r string) { t.Helper(); want(t, what, r, "ExecShareRefusals") }
	ownWant := func(t *testing.T, what, r string) { t.Helper(); want(t, what, r, "ExecOwnLimit") }
	// noClaim: the message makes no stall claim about the QUOTA count and
	// claims no refusal of an earlier binding.
	noClaim := func(t *testing.T, what string, f *fixture) {
		t.Helper()
		for _, x := range []string{"some or all", "while the reaper was stalled)", "stalled earlier", "still in this window"} {
			if strings.Contains(f.msg, x) {
				t.Fatalf("%s: message %q makes a stall claim (%q)", what, f.msg, x)
			}
		}
	}
	for _, leave := range []string{"gone", "unreadable", "clear", "restarted"} {
		t.Run(leave, func(t *testing.T) {
			f := setup(t)
			i := f.add(7, stalled)
			stalledWant(t, "stalled binding", reason(f, 0, 0, false))
			noClaim(t, "stalled binding", f)
			switch leave {
			case "gone":
				remove(f, i)
			case "unreadable":
				f.state[i].known = false
			case "clear":
				f.state[i].stalled = false
			default:
				// The container restarts between two Health calls: a new
				// instance (scope) with the same display name, clear.
				remove(f, i)
				f.add(8, binding{known: true})
			}
			// Left at 1 s; the window still starts before it.
			neutralWant(t, "binding "+leave+", same QUOTA window", reason(f, time.Second, time.Second, false))
			noClaim(t, "binding "+leave, f)
			if leave == "gone" && len(f.e.stallSeen) != 0 {
				t.Fatalf("stalled counts of a gone binding kept: %v", f.e.stallSeen)
			}
			// The window as of its last sample starts after the leave: what
			// QUOTA holds now came after it. An unreadable binding still
			// cannot be attributed.
			r := reason(f, 62*time.Second, 61500*time.Millisecond, false)
			if leave == "unreadable" {
				neutralWant(t, "binding still unreadable, window past the leave", r)
				return
			}
			ownWant(t, "binding "+leave+", window past the leave", r)
		})
	}
	// The window ends at its last sample, not at the Health call: a refusal
	// at 0, the leave found at 0.1 s, a last sample at 59.9 s (window from
	// -0.1 s) and Health at 60.2 s keep the hold.
	t.Run("window clock", func(t *testing.T) {
		f := setup(t)
		i := f.add(7, stalled)
		stalledWant(t, "stalled binding", reason(f, 0, 0, false))
		remove(f, i)
		neutralWant(t, "leave found", reason(f, 100*time.Millisecond, 0, false))
		neutralWant(t, "Health at 60.2 s, last sample 59.9 s", reason(f, 60200*time.Millisecond, 59900*time.Millisecond, false))
		ownWant(t, "last sample 60.2 s", reason(f, 60300*time.Millisecond, 60200*time.Millisecond, false))
	})
	// No sample: the window cannot age the memory out.
	t.Run("no sample", func(t *testing.T) {
		f := setup(t)
		i := f.add(7, stalled)
		stalledWant(t, "stalled binding", reason(f, 0, 0, false))
		remove(f, i)
		neutralWant(t, "leave found", reason(f, time.Second, time.Second, false))
		neutralWant(t, "no sample, long after", reason(f, time.Hour, 0, true))
	})
	// The node sampled QUOTA 0 at 0, Health sees the stalled binding at 0.3 s
	// and finds it gone at 0.7 s with the same sample. That sample predates
	// the leave, so it does not end the hold: the first sample after it
	// (1 s, QUOTA 2) is not the containers' own limit.
	t.Run("old empty sample", func(t *testing.T) {
		f := setup(t)
		f.node.fail.Recent.Quota = 0
		i := f.add(7, stalled)
		want(t, "stalled binding, QUOTA 0 sampled at 0", reason(f, 300*time.Millisecond, 0, false), "ExecReaperStalled")
		remove(f, i)
		want(t, "gone at 0.7 s, same sample", reason(f, 700*time.Millisecond, 0, false))
		f.node.fail.Recent.Quota = 2
		neutralWant(t, "first sample after the leave", reason(f, time.Second, time.Second, false))
		noClaim(t, "first sample after the leave", f)
	})
	// An empty sample taken at or after the leave was found ends the hold.
	t.Run("empty sample after leave", func(t *testing.T) {
		f := setup(t)
		i := f.add(7, stalled)
		stalledWant(t, "stalled binding", reason(f, 0, 0, false))
		remove(f, i)
		f.node.fail.Recent.Quota = 0
		want(t, "leave found with an empty sample", reason(f, time.Second, time.Second, false))
		f.node.fail.Recent.Quota = 2
		ownWant(t, "refusals after the empty sample", reason(f, 2*time.Second, 2*time.Second, false))
	})
	// The stall at 0 clears at 65 s; another container hits its own limit at
	// 50 s. At 100 s the window (40-100 s) holds only that refusal, but the
	// hold cannot tell: the reason is neutral and the message claims nothing
	// of the earlier binding. Past 125 s (window after the leave) it is the
	// own limit. QUOTA stays nonzero throughout.
	t.Run("unrelated own limit", func(t *testing.T) {
		f := setup(t)
		i := f.add(7, stalled)
		stalledWant(t, "stalled binding", reason(f, 0, 0, false))
		f.state[i].stalled = false
		neutralWant(t, "cleared at 65 s", reason(f, 65*time.Second, 65*time.Second, false))
		f.node.fail.Recent.Quota = 1
		neutralWant(t, "only the unrelated refusal at 100 s", reason(f, 100*time.Second, 100*time.Second, false))
		noClaim(t, "only the unrelated refusal at 100 s", f)
		ownWant(t, "window past the leave", reason(f, 126*time.Second, 126*time.Second, false))
	})
	// A live stalled binding and a held one: the stall is reported on the
	// live binding only, and the count carries no claim.
	t.Run("live and held", func(t *testing.T) {
		f := setup(t)
		i := f.add(7, stalled)
		f.add(9, stalled)
		stalledWant(t, "two stalled bindings", reason(f, 0, 0, false))
		remove(f, i)
		stalledWant(t, "one left", reason(f, time.Second, time.Second, false))
		noClaim(t, "one left", f)
	})
	// Polling order 1: the node samples QUOTA 1 at 0 from an unrelated
	// own-limit refusal; a stalled refusal comes after that sample and the
	// binding poll sees it by 0.3 s. The count (the earlier refusal) gets no
	// stall claim. No binding leaves.
	t.Run("node polled first", func(t *testing.T) {
		f := setup(t)
		f.node.fail.Recent.Quota = 1
		f.add(7, binding{known: true})
		ownWant(t, "own-limit refusal sampled at 0", reason(f, 0, 0, false))
		f.add(9, stalled)
		stalledWant(t, "stalled refusal after the sample", reason(f, 300*time.Millisecond, 0, false))
		noClaim(t, "stalled refusal after the sample", f)
	})
	// Polling order 2: the node samples the first stalled refusal before the
	// binding poll flags it: StalledTask is 1 but StalledActive is still
	// false (a report cached apart from the counts). The rise alone keeps the
	// count from ExecOwnLimit, until the window passes it. No binding leaves.
	t.Run("binding polled first", func(t *testing.T) {
		f := setup(t)
		f.node.fail.Recent.Quota = 0
		i := f.add(7, binding{known: true})
		want(t, "no refusal", reason(f, 0, 0, false))
		f.node.fail.Recent.Quota = 1
		f.state[i].count = 1
		neutralWant(t, "stalled count rose, flag not set yet", reason(f, 600*time.Millisecond, 500*time.Millisecond, false))
		noClaim(t, "stalled count rose", f)
		ownWant(t, "window past the rise", reason(f, 62*time.Second, 61*time.Second, false))
	})
	// A binding whose counts were unreadable departs: its refusals may stay
	// in the window, so the same node sample a second later is still not
	// the containers' own limit.
	t.Run("unreadable departs", func(t *testing.T) {
		f := setup(t)
		f.node.fail.Recent.Quota = 1
		f.add(7, binding{known: true})
		i := f.add(9, binding{})
		neutralWant(t, "scope 9 unreadable", reason(f, 0, 0, false))
		remove(f, i)
		neutralWant(t, "scope 9 gone, same sample", reason(f, time.Second, 0, false))
		ownWant(t, "window past the departure", reason(f, 62*time.Second, 61*time.Second, false))
	})
	// A binding read at zero gets a stalled refusal and departs before the
	// next Health: its final counts were never read.
	t.Run("stalled then departs", func(t *testing.T) {
		f := setup(t)
		f.node.fail.Recent.Quota = 1
		f.add(7, binding{known: true})
		i := f.add(9, binding{known: true})
		ownWant(t, "both read at zero", reason(f, 0, 0, false))
		f.state[i].count = 1
		remove(f, i)
		f.node.fail.Recent.Quota = 2
		neutralWant(t, "scope 9 refused stalled and departed", reason(f, time.Second, time.Second, false))
	})
	// A live binding whose counts cannot be read: its refusals cannot be
	// attributed.
	t.Run("unreadable binding", func(t *testing.T) {
		f := setup(t)
		f.add(7, binding{known: true})
		f.add(9, binding{})
		neutralWant(t, "one binding unreadable", reason(f, 0, 0, false))
	})
}

func TestSharedEngineHealthReadsProductDegraded(t *testing.T) {
	node := &fakeSharedNode{degraded: fullruntime.ErrSharedImageLedger}
	start := func(context.Context) (sharedNode, error) { return node, nil }
	e := newSharedEngine(sharedProduct, start, nil)
	if _, err := e.ensureNode(context.Background()); err != nil {
		t.Fatal(err)
	}
	if h := e.Health(); h.Qualification || h.Ready != nil || !errors.Is(h.Degraded, fullruntime.ErrSharedImageLedger) {
		t.Fatalf("health %+v", h)
	}
	e = newSharedEngine(sharedQualification, start, nil)
	if _, err := e.ensureNode(context.Background()); err != nil {
		t.Fatal(err)
	}
	if h := e.Health(); !h.Qualification || h.Degraded != nil {
		t.Fatalf("qualification health %+v", h)
	}
}

// testImageStore holds one image index tagged ref with the given platforms;
// it returns the store and the digest of the first manifest.
func testImageStore(t *testing.T, ref string, platforms ...*ocispec.Platform) (*memory.Store, string) {
	t.Helper()
	store, manifests := testImageStoreManifests(t, ref, platforms...)
	var first string
	if len(manifests) > 0 {
		first = manifests[0].Digest.String()
	}
	return store, first
}

// testImageStoreManifests is testImageStore returning every manifest
// descriptor; each manifest has its own config and layer.
func testImageStoreManifests(t *testing.T, ref string, platforms ...*ocispec.Platform) (*memory.Store, []ocispec.Descriptor) {
	t.Helper()
	ctx := context.Background()
	store := memory.New()
	push := func(mediaType string, data []byte) ocispec.Descriptor {
		desc := ocispec.Descriptor{MediaType: mediaType, Digest: digest.FromBytes(data), Size: int64(len(data))}
		if err := store.Push(ctx, desc, bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		return desc
	}
	var manifests []ocispec.Descriptor
	for i, platform := range platforms {
		config := push(ocispec.MediaTypeImageConfig, fmt.Appendf(nil, `{"manifest":%d}`, i))
		layer := push("application/vnd.gadget.ebpf.program.v1+binary", fmt.Appendf(nil, "elf-%d", i))
		data, err := json.Marshal(ocispec.Manifest{Versioned: specs.Versioned{SchemaVersion: 2}, MediaType: ocispec.MediaTypeImageManifest, Config: config, Layers: []ocispec.Descriptor{layer}})
		if err != nil {
			t.Fatal(err)
		}
		desc := push(ocispec.MediaTypeImageManifest, data)
		desc.Platform = platform
		manifests = append(manifests, desc)
	}
	data, err := json.Marshal(ocispec.Index{Versioned: specs.Versioned{SchemaVersion: 2}, MediaType: ocispec.MediaTypeImageIndex, Manifests: manifests})
	if err != nil {
		t.Fatal(err)
	}
	index := push(ocispec.MediaTypeImageIndex, data)
	if err := store.Tag(ctx, index, ref); err != nil {
		t.Fatal(err)
	}
	return store, manifests
}

func TestVerifySharedManifest(t *testing.T) {
	ctx := context.Background()
	host := &ocispec.Platform{OS: "linux", Architecture: goruntime.GOARCH}
	other := &ocispec.Platform{OS: "linux", Architecture: "s390x"}
	// IG normalizes a name without a registry to its default registry and
	// adds the tag latest; the store holds the normalized name.
	store, manifest := testImageStore(t, "ghcr.io/inspektor-gadget/gadget/shared:abi3-development", host, other)
	if err := verifySharedManifest(ctx, store, "shared:abi3-development", manifest); err != nil {
		t.Fatalf("matching manifest: %v", err)
	}
	if err := verifySharedManifest(ctx, store, "ghcr.io/inspektor-gadget/gadget/shared:abi3-development", manifest); err != nil {
		t.Fatalf("matching normalized manifest: %v", err)
	}
	mismatch := digest.FromString("another manifest").String()
	if err := verifySharedManifest(ctx, store, "shared:abi3-development", mismatch); !errors.Is(err, ErrSharedManifestMismatch) {
		t.Fatalf("mismatching manifest: %v", err)
	}
	if err := verifySharedManifest(ctx, store, "shared:other", manifest); err == nil {
		t.Fatal("unknown tag accepted")
	}
	twice, first := testImageStore(t, "ghcr.io/inspektor-gadget/gadget/shared:latest", host, host)
	if err := verifySharedManifest(ctx, twice, "shared", first); err == nil || !strings.Contains(err.Error(), "2 manifests") {
		t.Fatalf("ambiguous index: %v", err)
	}
	none, _ := testImageStore(t, "ghcr.io/inspektor-gadget/gadget/shared:latest", other)
	if err := verifySharedManifest(ctx, none, "shared", manifest); err == nil || !strings.Contains(err.Error(), "0 manifests") {
		t.Fatalf("no manifest for this architecture: %v", err)
	}
	noPlatform, first := testImageStore(t, "ghcr.io/inspektor-gadget/gadget/shared:latest", nil, host)
	if err := verifySharedManifest(ctx, noPlatform, "shared", first); err == nil || !strings.Contains(err.Error(), "no platform") {
		t.Fatalf("manifest without platform: %v", err)
	}
	// A tag on a manifest (not an index) is refused, as IG refuses it.
	direct, _ := testImageStore(t, "ghcr.io/inspektor-gadget/gadget/shared:latest", host)
	desc, err := direct.Resolve(ctx, "ghcr.io/inspektor-gadget/gadget/shared:latest")
	if err != nil {
		t.Fatal(err)
	}
	data, err := direct.Fetch(ctx, desc)
	if err != nil {
		t.Fatal(err)
	}
	var index ocispec.Index
	if err := json.NewDecoder(data).Decode(&index); err != nil {
		t.Fatal(err)
	}
	_ = data.Close()
	if err := direct.Tag(ctx, index.Manifests[0], "ghcr.io/inspektor-gadget/gadget/direct:latest"); err != nil {
		t.Fatal(err)
	}
	if err := verifySharedManifest(ctx, direct, "direct", index.Manifests[0].Digest.String()); err == nil || !strings.Contains(err.Error(), "not an image index") {
		t.Fatalf("manifest tag: %v", err)
	}
}

// hidingStore is a read-only store that reports one digest as missing.
type hidingStore struct {
	*memory.Store
	hidden digest.Digest
}

func (h hidingStore) Fetch(ctx context.Context, desc ocispec.Descriptor) (io.ReadCloser, error) {
	if desc.Digest == h.hidden {
		return nil, fmt.Errorf("%s: not found", desc.Digest)
	}
	return h.Store.Fetch(ctx, desc)
}

// corruptingStore is a read-only store that serves altered bytes for one
// digest: the same length with the first byte flipped, or truncated.
type corruptingStore struct {
	*memory.Store
	target   digest.Digest
	truncate bool
}

func (c corruptingStore) Fetch(ctx context.Context, desc ocispec.Descriptor) (io.ReadCloser, error) {
	rc, err := c.Store.Fetch(ctx, desc)
	if err != nil || desc.Digest != c.target {
		return rc, err
	}
	data, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		return nil, err
	}
	if c.truncate {
		data = data[:len(data)-1]
	} else {
		data[0] ^= 0xff
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

// TestVerifySharedImage: the build-time check selects the manifest for the
// kernel entry's architecture, not the builder's, and requires every blob
// the manifest references.
func TestVerifySharedImage(t *testing.T) {
	ctx := context.Background()
	const ref = "ghcr.io/inspektor-gadget/gadget/shared:latest"
	host := &ocispec.Platform{OS: "linux", Architecture: goruntime.GOARCH}
	other := &ocispec.Platform{OS: "linux", Architecture: "s390x"}

	// Only a manifest for another architecture: the start check refuses
	// it on this host, the build-time check for that architecture accepts.
	store, manifests := testImageStoreManifests(t, ref, other)
	want := manifests[0].Digest.String()
	if err := verifySharedManifest(ctx, store, "shared", want); err == nil {
		t.Fatal("start check accepted a manifest for another architecture")
	}
	if err := VerifySharedImage(ctx, store, "shared", want, "s390x"); err != nil {
		t.Fatalf("build-time check for the entry's architecture: %v", err)
	}
	if err := VerifySharedImage(ctx, store, "shared", want, goruntime.GOARCH); err == nil || !strings.Contains(err.Error(), "0 manifests") {
		t.Fatalf("build-time check for an absent architecture: %v", err)
	}

	// A blob the manifest references is missing: refused.
	store, manifests = testImageStoreManifests(t, ref, host)
	data, err := store.Fetch(ctx, manifests[0])
	if err != nil {
		t.Fatal(err)
	}
	var manifest ocispec.Manifest
	if err := json.NewDecoder(data).Decode(&manifest); err != nil {
		t.Fatal(err)
	}
	_ = data.Close()
	want = manifests[0].Digest.String()
	if err := VerifySharedImage(ctx, store, "shared", want, goruntime.GOARCH); err != nil {
		t.Fatalf("complete image: %v", err)
	}
	for _, blob := range append([]ocispec.Descriptor{manifest.Config}, manifest.Layers...) {
		hiding := hidingStore{Store: store, hidden: blob.Digest}
		if err := VerifySharedImage(ctx, hiding, "shared", want, goruntime.GOARCH); err == nil || !strings.Contains(err.Error(), blob.Digest.String()) {
			t.Fatalf("missing blob %s: %v", blob.Digest, err)
		}
	}

	// A poisoned archive: the manifest, its config or a layer is present
	// under its digest but with other bytes, or truncated. Refused.
	for _, blob := range append([]ocispec.Descriptor{manifests[0], manifest.Config}, manifest.Layers...) {
		for _, truncate := range []bool{false, true} {
			corrupt := corruptingStore{Store: store, target: blob.Digest, truncate: truncate}
			if err := VerifySharedImage(ctx, corrupt, "shared", want, goruntime.GOARCH); err == nil {
				t.Fatalf("corrupted blob %s (truncate=%v) accepted", blob.Digest, truncate)
			}
		}
	}
}

func writeTestProfile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "profile.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadSharedProfile(t *testing.T) {
	profile, err := LoadSharedProfile(writeTestProfile(t, testSharedProductProfile))
	if err != nil || profile.Bindings != 2 || profile.PerBinding.Tasks != 10000 {
		t.Fatalf("profile %+v %v", profile, err)
	}
	for name, body := range map[string]string{
		"unknown field": strings.Replace(testSharedProductProfile, `"Version":1`, `"Version":1,"Extra":1`, 1),
		"invalid":       strings.Replace(testSharedProductProfile, `"Bindings":2`, `"Bindings":0`, 1),
		"broken":        "{",
	} {
		if _, err := LoadSharedProfile(writeTestProfile(t, body)); err == nil || !strings.Contains(err.Error(), "shared profile") {
			t.Fatalf("%s accepted: %v", name, err)
		}
	}
	if _, err := LoadSharedProfile(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("missing profile accepted")
	}
}

// withSharedProductKernel replaces IG's product kernel gate for one test.
func withSharedProductKernel(t *testing.T, gate func() (fullruntime.KernelIdentity, error)) {
	old := sharedProductKernel
	t.Cleanup(func() { sharedProductKernel = old })
	sharedProductKernel = gate
}

// testProductKernel is a kernel IG's product gate admits in these tests.
var testProductKernel = fullruntime.KernelIdentity{Arch: goruntime.GOARCH, Release: "6.1.158", BTF: testKernelBTF, BuildID: "00"}

// IG's gate and the image binding run at construction (agent start). Any
// refusal, a malformed admission included, leaves an engine that never
// starts and reports the typed reason; nothing falls back.
func TestSharedProductEngineSelection(t *testing.T) {
	ctx := context.Background()
	const ref = "ghcr.io/inspektor-gadget/gadget/shared:abi3-development"
	store, manifest := testImageStore(t, ref, &ocispec.Platform{OS: "linux", Architecture: goruntime.GOARCH})
	profile := writeTestProfile(t, testSharedProductProfile)
	entry := SharedProductImage{Image: ref, ProfileFile: profile, ManifestDigest: manifest}
	config := SharedProductConfig{Image: entry, Store: store, ContainerdAddress: "/run/containerd/containerd.sock"}
	admitted := func() (fullruntime.KernelIdentity, error) { return testProductKernel, nil }
	refused := func() (fullruntime.KernelIdentity, error) {
		return fullruntime.KernelIdentity{}, fmt.Errorf("fake: %w: %w", &fullruntime.KernelCheckError{Check: fullruntime.KernelCheckFtrace, Err: errors.New("ftrace off")}, fullruntime.ErrSharedNativeUnavailable)
	}
	untyped := func() (fullruntime.KernelIdentity, error) {
		return fullruntime.KernelIdentity{}, errors.New("fake: untyped")
	}
	malformed := func(mutate func(*fullruntime.KernelIdentity)) func() (fullruntime.KernelIdentity, error) {
		return func() (fullruntime.KernelIdentity, error) {
			k := testProductKernel
			mutate(&k)
			return k, nil
		}
	}
	withSharedProductKernel(t, admitted)
	if _, err := NewSharedProductEngine(ctx, nil, config, nil); err == nil {
		t.Fatal("engine without runtime")
	}
	withEntry := func(mutate func(*SharedProductImage)) SharedProductConfig {
		c := config
		mutate(&c.Image)
		return c
	}
	for _, tc := range []struct {
		name   string
		config SharedProductConfig
		gate   func() (fullruntime.KernelIdentity, error)
		want   string
	}{
		{"refused kernel", config, refused, "ftrace off"},
		{"untyped gate error", config, untyped, "untyped"},
		{"malformed admission: another architecture", config, malformed(func(k *fullruntime.KernelIdentity) { k.Arch = otherProductArch() }), "malformed"},
		{"malformed admission: unknown architecture", config, malformed(func(k *fullruntime.KernelIdentity) { k.Arch = "riscv64" }), "malformed"},
		{"malformed admission: no release", config, malformed(func(k *fullruntime.KernelIdentity) { k.Release = "" }), "malformed"},
		{"malformed admission: no BTF", config, malformed(func(k *fullruntime.KernelIdentity) { k.BTF = "" }), "malformed"},
		{"malformed admission: no build-id", config, malformed(func(k *fullruntime.KernelIdentity) { k.BuildID = "" }), "malformed"},
		{"manifest digest mismatch", withEntry(func(e *SharedProductImage) { e.ManifestDigest = digest.FromString("x").String() }), admitted, "manifest digest mismatch"},
		{"missing image", withEntry(func(e *SharedProductImage) { e.Image = "ghcr.io/x/missing:latest" }), admitted, "missing"},
		{"bad profile", withEntry(func(e *SharedProductImage) { e.ProfileFile = writeTestProfile(t, "{") }), admitted, "shared profile"},
		// An image whose profile IG did not pin (nil) and that has no profile
		// file is refused, never started with a zero profile.
		{"image without a profile", withEntry(func(e *SharedProductImage) { e.ProfileFile, e.Profile = "", nil }), admitted, "shared profile"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withSharedProductKernel(t, tc.gate)
			var reported []error
			e, err := NewSharedProductEngine(ctx, local.New(), tc.config, func(err error) { reported = append(reported, err) })
			if err != nil {
				t.Fatal(err)
			}
			h := e.Health()
			if h.Started || h.Qualification || !errors.Is(h.Unavailable, fullruntime.ErrSharedNativeUnavailable) || !strings.Contains(h.Unavailable.Error(), tc.want) {
				t.Fatalf("health %+v", h)
			}
			if tc.name == "manifest digest mismatch" && !errors.Is(h.Unavailable, ErrSharedManifestMismatch) {
				t.Fatalf("mismatch not typed: %v", h.Unavailable)
			}
			if len(reported) != 1 {
				t.Fatalf("reported %v", reported)
			}
			if _, err := e.ensureNode(ctx); !errors.Is(err, fullruntime.ErrSharedNativeUnavailable) {
				t.Fatalf("unavailable engine started: %v", err)
			}
			status := &api.NodeStatus{Conditions: []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue}}}
			ApplySharedNodeHealth(status, h, 1, metav1.Now())
			if status.Conditions[0].Status != metav1.ConditionFalse || status.Conditions[0].Reason != "SharedEngineUnavailable" {
				t.Fatalf("ready %+v", status.Conditions[0])
			}
		})
	}
	e, err := NewSharedProductEngine(ctx, local.New(), config, nil)
	if err != nil || e.unavailable != nil || e.start == nil || e.mode != sharedProduct {
		t.Fatalf("selected engine %+v %v", e, err)
	}
	// The start runs IG's gate again: a kernel refused (or malformed) after
	// agent start never starts the node.
	for name, gate := range map[string]func() (fullruntime.KernelIdentity, error){
		"refused":   refused,
		"malformed": malformed(func(k *fullruntime.KernelIdentity) { k.Arch = "" }),
	} {
		withSharedProductKernel(t, gate)
		if n, err := e.start(ctx); n != nil || !errors.Is(err, fullruntime.ErrSharedNativeUnavailable) {
			t.Fatalf("%s gate at start: %v %v", name, n, err)
		}
	}
	withSharedProductKernel(t, admitted)
	// An image that carries its profile: no profile file is read.
	compiledProfile, err := LoadSharedProfile(writeTestProfile(t, testSharedProductProfile))
	if err != nil {
		t.Fatal(err)
	}
	compiled := withEntry(func(e *SharedProductImage) { e.ProfileFile, e.Profile = "/nonexistent", &compiledProfile })
	if e, err := NewSharedProductEngine(ctx, local.New(), compiled, nil); err != nil || e.unavailable != nil {
		t.Fatalf("compiled-in profile %+v %v", e, err)
	}
}

// An engine refused at agent selection (IG's gate refused the kernel) never
// starts, wraps ErrSharedNativeUnavailable, keeps a typed reason and is
// reported once.
func TestNewUnavailableSharedEngine(t *testing.T) {
	for name, tc := range map[string]struct {
		reason error
		want   string
	}{
		"kernel not qualified": {fmt.Errorf("%w: btf check: kernel BTF sha256 x", ErrKernelNotQualified), "KernelNotQualified"},
		"control check":        {errors.New("ftrace is not enabled"), "SharedEngineUnavailable"},
	} {
		t.Run(name, func(t *testing.T) {
			var reported []error
			e := NewUnavailableSharedEngine(tc.reason, func(err error) { reported = append(reported, err) })
			h := e.Health()
			if h.Started || h.Qualification || !errors.Is(h.Unavailable, fullruntime.ErrSharedNativeUnavailable) || !errors.Is(h.Unavailable, tc.reason) || len(reported) != 1 {
				t.Fatalf("health %+v reported %v", h, reported)
			}
			if _, err := e.ensureNode(context.Background()); !errors.Is(err, fullruntime.ErrSharedNativeUnavailable) {
				t.Fatalf("unavailable engine started: %v", err)
			}
			status := &api.NodeStatus{Conditions: []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue}}}
			ApplySharedNodeHealth(status, h, 1, metav1.Now())
			if c := status.Conditions[0]; c.Status != metav1.ConditionFalse || c.Reason != tc.want || !strings.Contains(c.Message, tc.reason.Error()) {
				t.Fatalf("ready %+v", c)
			}
		})
	}
}

// IG's real gate on whatever kernel runs the test: whether it admits the
// kernel or not, an image absent from the store (and an unreadable profile)
// leaves the engine unavailable with IG's typed reason.
func TestSharedProductEngineRealGateRefuses(t *testing.T) {
	store, manifest := testImageStore(t, "ghcr.io/inspektor-gadget/gadget/shared:latest", &ocispec.Platform{OS: "linux", Architecture: goruntime.GOARCH})
	config := SharedProductConfig{Image: SharedProductImage{Image: "shared", ProfileFile: "/nonexistent", ManifestDigest: manifest}, Store: store}
	e, err := NewSharedProductEngine(context.Background(), local.New(), config, nil)
	if err != nil {
		t.Fatal(err)
	}
	if h := e.Health(); !errors.Is(h.Unavailable, fullruntime.ErrSharedNativeUnavailable) {
		t.Fatalf("health %+v", h)
	}
	empty, err := NewSharedProductEngine(context.Background(), local.New(), SharedProductConfig{Store: store}, nil)
	if err != nil || !errors.Is(empty.Health().Unavailable, fullruntime.ErrSharedNativeUnavailable) {
		t.Fatalf("empty image %v", err)
	}
}

// A commit whose receipt carries another generation than compiled, or a zero
// receipt scope, is committed with an error. The fault latches: Check fails
// after it and on every later re-attestation, and Health reports it, until a
// clean commit (the compiled generation, the registered nonzero scope).
func TestSharedProductLatchesCommitFaults(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		induce func(*fakeSharedSession)
		fix    func(*fakeSharedSession)
		want   string
	}{
		{"zero receipt scope", func(s *fakeSharedSession) { s.receiptScope = new(uint64) }, func(s *fakeSharedSession) { s.receiptScope = nil }, "without a scope"},
		{"receipt generation", func(s *fakeSharedSession) { s.receiptGeneration = 1 }, func(s *fakeSharedSession) { s.receiptGeneration = 0 }, "committed generation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProductFixture(t)
			var s *fakeSharedSession
			f.node.onBind = func(session *fakeSharedSession) {
				s = session
				session.status = func(st *fullruntime.SharedBindingStatus) { st.Attached = true }
				tc.induce(session)
			}
			r, err := f.backend.Replace(ctx, f.binding, singlePlan())
			if !r.Committed || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("faulted commit %+v %v", r, err)
			}
			instance := f.backend.records[key(f.binding)].instance
			// IG reports the binding protected at its route generation: only
			// the latched fault fails Check.
			if err := s.Inspect().Protected(s.route); err != nil {
				t.Fatalf("fake not protected: %v", err)
			}
			for range 2 {
				if err := instance.Check(ctx); err == nil || !strings.Contains(err.Error(), "protocol fault") || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("check after fault: %v", err)
				}
				// A no-op re-Replace re-attests and stays unprotected.
				if r, err := f.backend.Replace(ctx, f.binding, singlePlan()); err == nil || !r.ProtectionUnconfirmed {
					t.Fatalf("re-replace %+v %v", r, err)
				}
			}
			if h := f.engine.Health(); !strings.Contains(fmt.Sprint(h.BindingFaults), tc.want) {
				t.Fatalf("health %+v", h)
			}
			status := &api.NodeStatus{}
			ApplySharedNodeHealth(status, f.engine.Health(), 1, metav1.Now())
			if status.Conditions[1].Status != metav1.ConditionTrue || !strings.Contains(status.Conditions[1].Reason, "BindingProtocolFault") {
				t.Fatalf("degraded %+v", status.Conditions[1])
			}
			// A clean commit clears it.
			tc.fix(s)
			next := singlePlan()
			next.Revision = "next"
			if r, err := f.backend.Replace(ctx, f.binding, next); err != nil || r.ProtectionUnconfirmed {
				t.Fatalf("clean commit %+v %v", r, err)
			}
			if err := instance.Check(ctx); err != nil {
				t.Fatalf("check after clean commit: %v", err)
			}
			if h := f.engine.Health(); h.BindingFaults != nil {
				t.Fatalf("health after clean commit %+v", h)
			}
		})
	}
}

// Health never waits on a node start in progress.
func TestSharedEngineHealthDuringStart(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	node := &fakeSharedNode{}
	e := newSharedEngine(sharedProduct, func(context.Context) (sharedNode, error) {
		close(entered)
		<-release
		return node, nil
	}, nil)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = e.ensureNode(context.Background())
	}()
	<-entered
	done := make(chan SharedNodeHealth)
	go func() { done <- e.Health() }()
	select {
	case h := <-done:
		if h.Started {
			t.Fatalf("health %+v", h)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Health waited on the start")
	}
	if err := e.nodeReady(); err == nil {
		t.Fatal("node Ready during its start")
	}
	close(release)
	wg.Wait()
	if h := e.Health(); !h.Started {
		t.Fatalf("health after start %+v", h)
	}
}

// A failed start is reported (SharedNodeStartFailed) and retried only after
// a growing backoff; a later successful start clears it.
func TestSharedEngineStartFailureBackoff(t *testing.T) {
	ctx := context.Background()
	clock := time.Unix(1000, 0)
	starts, startErr := 0, errors.New("collection refused")
	node := &fakeSharedNode{}
	e := newSharedEngine(sharedProduct, func(context.Context) (sharedNode, error) {
		starts++
		if startErr != nil {
			return nil, startErr
		}
		return node, nil
	}, nil)
	e.now = func() time.Time { return clock }
	if _, err := e.ensureNode(ctx); !errors.Is(err, startErr) || starts != 1 {
		t.Fatalf("first start %v (%d)", err, starts)
	}
	h := e.Health()
	if !errors.Is(h.StartErr, startErr) {
		t.Fatalf("health %+v", h)
	}
	status := &api.NodeStatus{}
	ApplySharedNodeHealth(status, h, 1, metav1.Now())
	if ready := status.Conditions[0]; ready.Status != metav1.ConditionFalse || ready.Reason != "SharedNodeStartFailed" || !strings.Contains(ready.Message, "collection refused") {
		t.Fatalf("ready %+v", ready)
	}
	// Within the backoff no start runs; the last error is returned.
	if _, err := e.ensureNode(ctx); !errors.Is(err, startErr) || !strings.Contains(err.Error(), "retry in") || starts != 1 {
		t.Fatalf("start within backoff %v (%d)", err, starts)
	}
	clock = clock.Add(sharedStartBackoffMin)
	if _, err := e.ensureNode(ctx); !errors.Is(err, startErr) || starts != 2 {
		t.Fatalf("start after backoff %v (%d)", err, starts)
	}
	// The backoff doubles: one minimum later is still too early.
	clock = clock.Add(sharedStartBackoffMin)
	if _, err := e.ensureNode(ctx); err == nil || starts != 2 {
		t.Fatalf("start within doubled backoff %v (%d)", err, starts)
	}
	for range 10 {
		clock = clock.Add(sharedStartBackoffMax)
		_, _ = e.ensureNode(ctx)
	}
	if e.startBackoff != sharedStartBackoffMax {
		t.Fatalf("backoff %s", e.startBackoff)
	}
	startErr = nil
	clock = clock.Add(sharedStartBackoffMax)
	if n, err := e.ensureNode(ctx); err != nil || n != node {
		t.Fatalf("recovered start %v", err)
	}
	if h := e.Health(); !h.Started || h.StartErr != nil {
		t.Fatalf("health %+v", h)
	}
}

// Close refuses while a Start holds a cgroup reservation (its Bind may run
// on the node), and no Start reserves a cgroup after Close found none.
func TestSharedEngineCloseStartRace(t *testing.T) {
	ctx := context.Background()
	f := newProductFixture(t)
	var closeErr error
	f.node.onBind = func(s *fakeSharedSession) {
		s.status = func(st *fullruntime.SharedBindingStatus) { st.Attached = true }
		closeErr = f.engine.Close(ctx) // races the Bind in progress
	}
	program, err := CompileFull(f.binding, singlePlan(), 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	config := FullStartConfig{Binding: f.binding, Program: program, Plan: singlePlan(), Acquire: func(context.Context) (fullruntime.BindingLease, error) { return &fullTestLease{}, nil }}
	i, err := f.engine.Start(ctx, "x", config, nil)
	if err != nil || closeErr == nil || !strings.Contains(closeErr.Error(), "still owns") || f.node.stops != 0 {
		t.Fatalf("start %v, close during bind %v, stops %d", err, closeErr, f.node.stops)
	}
	if err := i.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	// Close found no binding: a Start that already holds the node (it passed
	// ensureNode before Close) is refused at its reservation.
	f.node.onBind = nil
	if err := f.engine.Close(ctx); err != nil || f.node.stops != 1 {
		t.Fatalf("close %v stops %d", err, f.node.stops)
	}
	f.engine.nodeMu.Lock()
	f.engine.node = f.node // as if Start read it before Close
	f.engine.nodeMu.Unlock()
	f.engine.closed = false
	sessions := len(f.node.sessions)
	if _, err := f.engine.Start(ctx, "y", config, nil); err == nil || !strings.Contains(err.Error(), "closed") || len(f.node.sessions) != sessions {
		t.Fatalf("start after close %v sessions %d", err, len(f.node.sessions))
	}
}

// Drift guard: IG's own manifest selection (oci.GetManifestForHost, what the
// OCI handler loads) picks the manifest verifySharedManifest accepted, for a
// short name, a ghcr.io name and a registry with a port.
func TestVerifySharedManifestMatchesIG(t *testing.T) {
	ctx := context.Background()
	host := &ocispec.Platform{OS: "linux", Architecture: goruntime.GOARCH}
	other := &ocispec.Platform{OS: "linux", Architecture: "s390x"}
	for _, tc := range []struct{ image, stored string }{
		{"shared:abi3-development", "ghcr.io/inspektor-gadget/gadget/shared:abi3-development"},
		{"shared", "ghcr.io/inspektor-gadget/gadget/shared:latest"},
		{"ghcr.io/kubescape/shared:6.12", "ghcr.io/kubescape/shared:6.12"},
		{"localhost:5000/kubescape/shared:6.18", "localhost:5000/kubescape/shared:6.18"},
	} {
		t.Run(tc.image, func(t *testing.T) {
			store, manifests := testImageStoreManifests(t, tc.stored, other, host)
			accepted := manifests[1]
			if err := verifySharedManifest(ctx, store, tc.image, accepted.Digest.String()); err != nil {
				t.Fatalf("verify: %v", err)
			}
			data, err := store.Fetch(ctx, accepted)
			if err != nil {
				t.Fatal(err)
			}
			var want ocispec.Manifest
			if err := json.NewDecoder(data).Decode(&want); err != nil {
				t.Fatal(err)
			}
			_ = data.Close()
			got, err := oci.GetManifestForHost(ctx, store, tc.image)
			if err != nil {
				t.Fatalf("IG: %v", err)
			}
			if got.Config.Digest != want.Config.Digest || got.Layers[0].Digest != want.Layers[0].Digest {
				t.Fatalf("IG loads config %s, verified %s", got.Config.Digest, want.Config.Digest)
			}
		})
	}
}

// After an agent restart the new engine starts from nothing: the binding is
// not protected (ProtectionUnconfirmed, Attest fails) until the node is Ready
// and IG reports the binding attached and published at the committed
// generation; only then does the backend confirm protection (the controller
// reports Ready True only from confirmed bindings).
func TestSharedProductRestartUnprotectedUntilProtected(t *testing.T) {
	ctx := context.Background()
	f := newProductFixture(t)
	attached := false
	f.node.ready = fmt.Errorf("%w: capsule witness not yet sampled", fullruntime.ErrSharedNodeNotReady)
	f.node.onBind = func(s *fakeSharedSession) {
		s.status = func(st *fullruntime.SharedBindingStatus) { st.Attached = attached }
	}
	r, err := f.backend.Replace(ctx, f.binding, singlePlan())
	if !r.Committed || !r.ProtectionUnconfirmed || !errors.Is(err, fullruntime.ErrSharedNodeNotReady) {
		t.Fatalf("first replace after restart %+v %v", r, err)
	}
	// Node Ready, receipts not yet attached: still unprotected.
	f.node.ready = nil
	if r, err := f.backend.Replace(ctx, f.binding, singlePlan()); err == nil || !r.ProtectionUnconfirmed {
		t.Fatalf("unattached %+v %v", r, err)
	}
	if err := f.backend.Attest(ctx, f.binding, "combined-revision"); err == nil {
		t.Fatal("attested before the receipts")
	}
	attached = true
	if r, err := f.backend.Replace(ctx, f.binding, singlePlan()); err != nil || r.ProtectionUnconfirmed {
		t.Fatalf("protected %+v %v", r, err)
	}
	if err := f.backend.Attest(ctx, f.binding, "combined-revision"); err != nil {
		t.Fatalf("attest: %v", err)
	}
}

// An engine that is unavailable, not started or NotReady cannot confirm what
// it enforces, so the report must not claim an applied generation; a started,
// Ready product node keeps the controller's.
func TestApplySharedNodeHealthProductAppliedGeneration(t *testing.T) {
	healthy := SharedNodeHealth{Started: true, FailClosed: fullruntime.SharedFailClosedHealth{State: fullruntime.SharedFailClosedHealthy}}
	unavailable := healthy
	unavailable.Unavailable = ErrKernelNotQualified
	notReady := healthy
	notReady.Ready = errors.New("node not ready")
	for _, tc := range []struct {
		name   string
		health SharedNodeHealth
		want   int64
	}{
		{"started and Ready", healthy, 2},
		{"started, node NotReady", notReady, 0},
		{"unavailable", unavailable, 0},
		{"not started", SharedNodeHealth{}, 0},
		{"start failed", SharedNodeHealth{StartErr: errors.New("boom")}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := &api.NodeStatus{AppliedGeneration: 2, Conditions: []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue}}}
			ApplySharedNodeHealth(status, tc.health, 2, metav1.Now())
			if status.AppliedGeneration != tc.want {
				t.Fatalf("appliedGeneration %d, want %d", status.AppliedGeneration, tc.want)
			}
		})
	}
}

func TestProductLoaderPolicyCellCapacity(t *testing.T) {
	f := newProductFixture(t)
	profile := fullruntime.SharedProductImagePins()[0].SharedProfile
	f.engine.profile = &profile
	rule := execRule("allow-tool", api.ActionAllow, "/bin/tool")
	rule.Actor = &api.Actor{UID: []int64{0}}
	plan := loaderPlan(api.ActionDeny, rule)
	encodedCells := func() int {
		t.Helper()
		policies, err := fullPolicies(f.binding, plan)
		if err != nil {
			t.Fatal(err)
		}
		object, err := fullpolicy.CompileSharedPolicy(policies[0])
		if err != nil {
			t.Fatal(err)
		}
		return int(object.EntryCount())
	}
	// Each additional UID occupies one cell. Size the fixture using the
	// shared-object encoder independently of the backend's size check.
	for i, more := 1, 256-encodedCells(); i <= more; i++ {
		rule.Actor.UID = append(rule.Actor.UID, int64(i))
	}
	if cells := encodedCells(); cells != 256 {
		t.Fatalf("fixture has %d cells", cells)
	}
	if result, err := f.backend.Replace(t.Context(), f.binding, plan); err != nil || !result.Committed {
		t.Fatalf("256-cell policy: %+v, %v", result, err)
	}
	rule.Actor.UID = append(rule.Actor.UID, int64(len(rule.Actor.UID)))
	plan.Revision = "oversized"
	plan.Policies[0].Revision = "oversized"
	if cells := encodedCells(); cells != 257 {
		t.Fatalf("fixture has %d cells", cells)
	}
	session := f.node.sessions[0]
	route := session.route
	if result, err := f.backend.Replace(t.Context(), f.binding, plan); result.Committed || !isRefusal(err, ExecPolicyTooLarge) || !strings.Contains(err.Error(), "257 cells including the generated loader deny") || !strings.Contains(err.Error(), "stays enforced") || session.route != route {
		t.Fatalf("257-cell update: %+v, %v, route %d", result, err, session.route)
	}
	fresh := newProductFixture(t)
	fresh.engine.profile = &profile
	if _, err := fresh.backend.Replace(t.Context(), fresh.binding, plan); !isRefusal(err, ExecPolicyTooLarge) || fresh.source.calls != 0 || fresh.starts != 0 {
		t.Fatalf("oversized first install: %v, lease preparations %d, starts %d", err, fresh.source.calls, fresh.starts)
	}
	// The same revision fits an image with a larger policy-object class.
	larger := newProductFixture(t)
	largerProfile := profile
	largerProfile.PolicySlots[1] = 1
	larger.engine.profile = &largerProfile
	if result, err := larger.backend.Replace(t.Context(), larger.binding, plan); err != nil || !result.Committed {
		t.Fatalf("257 cells in a larger object: %+v, %v", result, err)
	}
	// Without a path deny the same authored rule still fits.
	plan.Policies[0].Exec.Default = api.ActionAllow
	plan.Revision = "fits"
	plan.Policies[0].Revision = "fits"
	if result, err := f.backend.Replace(t.Context(), f.binding, plan); err != nil || !result.Committed {
		t.Fatalf("policy without the loader rule: %+v, %v", result, err)
	}
}

// isRefusal reports whether err carries a BindingRefusedError with reason.
func isRefusal(err error, reason string) bool {
	var refused *sandboxpolicy.BindingRefusedError
	return errors.As(err, &refused) && refused.Section == "exec" && refused.Reason == reason
}
