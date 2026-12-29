package igbackend

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// holdSlot registers a binding of the engine as IG would hold it: bound (a
// session), removed with cleanup pending, or still being bound (no session).
func holdSlot(f *sharedFixture, cgroup uint64, ns, pod, state string) {
	i := &sharedInstance{engine: f.engine, binding: sandboxpolicy.Binding{Namespace: ns, PodName: pod, ContainerName: "c", CgroupID: cgroup}}
	f.engine.mu.Lock()
	defer f.engine.mu.Unlock()
	f.engine.cgroups[cgroup] = i
	if state == "pending" {
		return
	}
	s := &fakeSharedSession{node: f.node, cgroup: cgroup}
	slot := uint32(cgroup - 99) // 101 holds route slot 2, 102 slot 3, ...
	s.status = func(st *fullruntime.SharedBindingStatus) {
		st.RouteReserved, st.RouteSlot, st.Removed = true, slot, state == "removed"
		switch state {
		case "released": // IG released its refused adoption: the slot is free
			st.RouteReserved, st.Fault = false, errors.New("binding has no route slot")
		case "not live":
			st.RouteReserved, st.Fault = false, fullruntime.ErrSharedNativeUnavailable
		}
	}
	i.session = s
	f.engine.instances[i] = struct{}{}
}

// A capacity refusal names who holds the node's exec slots (SUB-10935):
// bound bindings of the refused container's namespace by pod/container,
// other namespaces by count only, a refused adoption with no live binding,
// and the rest IG holds with no live node-agent binding, exact with no
// binding pending and a lower bound ("at least") with one. A binding being
// bound and a refused adoption of a live binding are not counted twice; an
// unreadable adoption report reads unknown, never zero.
func TestSharedEngineCapacityRefusalNamesSlotHolders(t *testing.T) {
	for _, tc := range []struct {
		name     string
		pending  bool
		notLive  bool
		adoptErr error
		want     []string
		absent   []string
	}{
		{name: "exact", want: []string{
			"exec slots at the refusal: 2 bound in this namespace, 1 bound in other namespaces, 1 removed with cleanup pending, 1 refused adoption(s) with no live binding, 27 of 32 held by IG with no live node-agent binding",
			"held in this namespace: pod-a/c, pod-b/c, pod-r/c (removed, cleanup pending)",
		}, absent: []string{"pod-x", "pod-gone", "at least", "may hold"}},
		{name: "pending", pending: true, want: []string{
			", 1 being bound (may hold a slot), 1 refused adoption(s) with no live binding, at least 26 of 32 held by IG",
		}, absent: []string{"pod-p"}},
		{name: "node not live", notLive: true, want: []string{
			", 1 bound with slot unknown (may hold a slot), 1 refused adoption(s) with no live binding, at least 26 of 32 held by IG",
		}, absent: []string{"pod-nl"}},
		{name: "adoption report unreadable", adoptErr: errors.New("no live publisher"), want: []string{
			"refused adoptions unknown (IG adoption report not read), 28 of 32 held by IG with no live node-agent binding (removed route retained or recycling, or refused adoption)",
		}, absent: []string{"refused adoption(s) with no live binding"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSharedFixture(t)
			profile := fullruntime.SharedProductImages()[0].SharedProfile
			if profile.Bindings != 32 {
				t.Fatalf("product profile binds %d, the docs say 32", profile.Bindings)
			}
			f.engine.profile = &profile
			f.node.slots = 32
			holdSlot(f, 101, "ns", "pod-a", "bound")
			holdSlot(f, 102, "ns", "pod-b", "bound")
			holdSlot(f, 103, "other", "pod-x", "bound")
			holdSlot(f, 104, "ns", "pod-r", "removed")
			// A live session whose refused adoption IG released holds no
			// slot: not counted, not named; the rest grows by one.
			holdSlot(f, 106, "ns", "pod-gone", "released")
			if tc.pending {
				holdSlot(f, 105, "ns", "pod-p", "pending")
			}
			if tc.notLive {
				holdSlot(f, 107, "ns", "pod-nl", "not live")
			}
			// 101's adoption is its live binding's; 900's container is gone.
			// 901 is history: its slot 7 was recycled (MigratedAfterRelease);
			// 902's slot 3 is reused by 102's live binding; 903 repeats slot 7.
			f.node.adoptions = []fullruntime.SharedAdoptionStatus{{Cgroup: 101, Slot: 1}, {Cgroup: 900, Slot: 7}, {Cgroup: 901, Slot: 7, Reason: fullruntime.MigratedAfterRelease}, {Cgroup: 902, Slot: 3}, {Cgroup: 903, Slot: 7}}
			f.node.adoptErr = tc.adoptErr
			f.node.bindErr, f.node.preAcquire = fmt.Errorf("bind: %w", fullruntime.ErrSharedBindingCapacity), true
			f.binding.Namespace, f.binding.PodName = "ns", "pod-new"
			_, err := f.backend.Replace(context.Background(), f.binding, singlePlan())
			var refused *sandboxpolicy.BindingRefusedError
			if !errors.As(err, &refused) || refused.Reason != sandboxpolicy.ExecBindingCapacityExhausted {
				t.Fatalf("refusal %v", err)
			}
			for _, w := range tc.want {
				if !strings.Contains(refused.Detail, w) {
					t.Errorf("detail %q\nmissing %q", refused.Detail, w)
				}
			}
			for _, a := range append(tc.absent, "pod-new") {
				if strings.Contains(refused.Detail, a) {
					t.Errorf("detail %q\nnames %q", refused.Detail, a)
				}
			}
			// The log line lists every holder, other namespaces included.
			var logged string
			for _, e := range f.errs {
				if strings.Contains(e.Error(), "binding limit") {
					logged = e.Error()
				}
			}
			if !strings.Contains(logged, "other/pod-x/c bound") || !strings.Contains(logged, "ns/pod-r/c removed, cleanup pending") || !strings.Contains(logged, "ns/pod-gone/c released, holds no route slot") {
				t.Errorf("log %q", logged)
			}
			if tc.adoptErr == nil && (strings.Count(logged, "refused adoption, no live binding") != 1 || !strings.Contains(logged, "slot 7 refused adoption, no live binding")) {
				t.Errorf("log %q: want exactly slot 7's report", logged)
			}
		})
	}
}

// At most sharedCapacityNames holders are named, then "+N more"; the log
// line is rate-limited.
func TestSharedEngineCapacityRefusalBoundsNames(t *testing.T) {
	f := newSharedFixture(t)
	f.node.slots = 0 // the limit unknown: the rest is unknown, not 0
	for i := range 11 {
		holdSlot(f, uint64(200+i), "ns", fmt.Sprintf("pod-%02d", i), "bound")
	}
	f.node.bindErr, f.node.preAcquire = fmt.Errorf("bind: %w", fullruntime.ErrSharedBindingCapacity), true
	f.binding.Namespace = "ns"
	var refused *sandboxpolicy.BindingRefusedError
	for range 2 {
		_, err := f.backend.Replace(context.Background(), f.binding, singlePlan())
		if !errors.As(err, &refused) {
			t.Fatalf("refusal %v", err)
		}
	}
	if !strings.Contains(refused.Detail, "pod-07/c (+3 more)") || strings.Contains(refused.Detail, "pod-08") {
		t.Fatalf("detail %q", refused.Detail)
	}
	if !strings.Contains(refused.Detail, "the rest unknown (binding limit unknown)") {
		t.Fatalf("detail without a profile %q", refused.Detail)
	}
	logs := 0
	for _, e := range f.errs {
		if strings.Contains(e.Error(), "binding limit") {
			logs++
		}
	}
	if logs != 1 {
		t.Fatalf("%d capacity log lines, want 1: %v", logs, f.errs)
	}
}

// The counts line fits the Ready condition bound with its prefix at 32
// slots in the worst case: every bucket set, two-digit counts.
func TestSlotHoldersCountsFitTheCondition(t *testing.T) {
	h := slotHolders{here: 10, other: 10, removing: 10, pending: 10, unknown: 10, adoptions: 10, adoptionsKnown: true, limit: 32}
	ready := (&sandboxpolicy.BindingRefusedError{Section: "exec", Detail: h.counts()}).Error()
	if n := utf8.RuneCountInString(ready); n > api.MaxStatusDiagnosticLength {
		t.Fatalf("%d runes > %d: %q", n, api.MaxStatusDiagnosticLength, ready)
	}
	h.adoptionsKnown = false
	if n := utf8.RuneCountInString(h.counts()) + len("exec binding refused: "); n > api.MaxStatusDiagnosticLength {
		t.Fatalf("%d runes with adoptions unknown", n)
	}
}

// A capacity refusal never waits on another session (SUB-10935): Inspect
// takes the session lock a publish holds under another caller's context. A
// session whose Inspect blocks is reported with its slot unknown and the rest
// "at least", within sharedCapacityInspectBound. While that collection is
// still blocked, a second refusal starts none and reports every holder
// unknown; once Inspect returns, the collection ends and the next refusal
// collects again.
func TestSharedEngineCapacityRefusalDoesNotWaitOnInspect(t *testing.T) {
	f := newSharedFixture(t)
	profile := fullruntime.SharedProductImages()[0].SharedProfile
	f.engine.profile = &profile
	f.node.slots = 32
	holdSlot(f, 101, "ns", "pod-a", "bound")
	holdSlot(f, 102, "ns", "pod-busy", "bound")
	release := make(chan struct{})
	busy := f.engine.cgroups[102].session.(*fakeSharedSession)
	reserved := busy.status
	busy.status = func(st *fullruntime.SharedBindingStatus) { <-release; reserved(st) }
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	f.node.bindErr, f.node.preAcquire = fmt.Errorf("bind: %w", fullruntime.ErrSharedBindingCapacity), true
	f.binding.Namespace = "ns"
	refuse := func() string {
		t.Helper()
		type result struct{ err error }
		out := make(chan result, 1)
		started := time.Now()
		go func() {
			_, err := f.backend.Replace(context.Background(), f.binding, singlePlan())
			out <- result{err}
		}()
		select {
		case r := <-out:
			if took := time.Since(started); took > sharedCapacityInspectBound+time.Second {
				t.Fatalf("refusal took %v", took)
			}
			var refused *sandboxpolicy.BindingRefusedError
			if !errors.As(r.err, &refused) {
				t.Fatalf("refusal %v", r.err)
			}
			return refused.Detail
		case <-time.After(5 * time.Second):
			t.Fatal("the capacity refusal waits on a blocked Inspect")
			return ""
		}
	}
	first := refuse()
	if !strings.Contains(first, "1 bound in this namespace, 0 bound in other namespaces, 1 bound with slot unknown (may hold a slot), at least 30 of 32 held by IG") || strings.Contains(first, "pod-busy") {
		t.Fatalf("first refusal %q", first)
	}
	second := refuse()
	if n := f.engine.collections.Load(); n != 1 {
		t.Fatalf("%d collections while the first is blocked, want 1", n)
	}
	if !strings.Contains(second, "0 bound in this namespace, 0 bound in other namespaces, 2 bound with slot unknown (may hold a slot), refused adoptions unknown (IG adoption report not read), at least 30 of 32") {
		t.Fatalf("second refusal %q", second)
	}
	close(release)
	for deadline := time.Now().Add(5 * time.Second); f.engine.collecting.Load(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the collection never ended after Inspect returned")
		}
	}
	third := refuse()
	if n := f.engine.collections.Load(); n != 2 || !strings.Contains(third, "2 bound in this namespace") {
		t.Fatalf("after release: %d collections, %q", n, third)
	}
}

// The remainder counts from the binding count the node loaded
// (sandboxPolicyExecBindingSlots, NodeEnforcer.BindingSlots), not from the
// object's 32 or the image profile: a node loaded with 12 slots reads "of 12".
func TestSharedEngineCapacityRefusalUsesLoadedSlots(t *testing.T) {
	f := newSharedFixture(t)
	profile := fullruntime.SharedProductImages()[0].SharedProfile // 32 bindings
	f.engine.profile = &profile
	f.node.slots = 12
	holdSlot(f, 101, "ns", "pod-a", "bound")
	f.node.bindErr, f.node.preAcquire = fmt.Errorf("bind: %w", fullruntime.ErrSharedBindingCapacity), true
	f.binding.Namespace = "ns"
	_, err := f.backend.Replace(context.Background(), f.binding, singlePlan())
	var refused *sandboxpolicy.BindingRefusedError
	if !errors.As(err, &refused) || !strings.Contains(refused.Detail, ", 11 of 12 held by IG with no live node-agent binding") {
		t.Fatalf("refusal %v", err)
	}
}
