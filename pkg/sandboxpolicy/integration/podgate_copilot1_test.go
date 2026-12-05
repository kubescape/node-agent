package integration

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"k8s.io/apimachinery/pkg/types"
)

// Copilot #1165 4790513478: a completed unmark stops being "done" once a
// refresh binds the pod again at a sequence not older than it, or when a
// newer mark was queued before the unmark finished.
func TestPodGateUnmarkDoneOnlyWhileNothingNewer(t *testing.T) {
	t.Run("refresh rebinds", func(t *testing.T) {
		b := newFakeGateBackend()
		g := newPodGate(t.Context(), b, nil)
		c := selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce))
		if _, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), c, soon()); err != nil {
			t.Fatal(err)
		}
		at := sandboxpolicy.Seq{Config: 3, Input: 3}
		if err := g.Unmark(t.Context(), testSandbox("sb1"), at, soon()); err != nil {
			t.Fatal(err)
		}
		// A newer refresh lists the pod Selected and binds it again.
		newer := sandboxpolicy.Seq{Config: 4, Input: 4}
		listed := []sandboxpolicy.PodBinding{{PodUID: "pod-uid", Namespace: "ns", PodName: "pod", CgroupID: 77, Plan: c.Sections[sandboxpolicy.SectionPrivilege].Plan}}
		pods, releases := g.merge(listed, newer, nil)
		if err := b.BindPodsAt(t.Context(), pods, newer); err != nil {
			t.Fatal(err)
		}
		g.afterBind(pods, releases)
		if err := g.Unmark(t.Context(), testSandbox("sb1"), at, soon()); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
			t.Fatalf("a retried unmark after a newer rebind must stay stale: %v", err)
		}
		g.wait()
	})
	t.Run("newer mark queued", func(t *testing.T) {
		b := newFakeGateBackend()
		g := newPodGate(t.Context(), b, nil)
		if _, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce)), soon()); err != nil {
			t.Fatal(err)
		}
		// Hold the worker on a mark, queue the unmark, then a newer mark.
		hold, entered := make(chan struct{}), make(chan struct{}, 4)
		b.mu.Lock()
		b.markGate, b.markEntered = hold, entered
		b.mu.Unlock()
		errs := make(chan error, 3)
		go func() {
			_, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), selected(sandboxpolicy.Seq{Config: 2, Input: 2}, gatePolicy("p2", api.ModeEnforce)), soon())
			errs <- err
		}()
		<-entered
		at := sandboxpolicy.Seq{Config: 3, Input: 3}
		go func() { errs <- g.Unmark(t.Context(), testSandbox("sb1"), at, soon()) }()
		waitQueued(t, g, "pod-uid", 1)
		go func() {
			_, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), selected(sandboxpolicy.Seq{Config: 5, Input: 5}, gatePolicy("p1", api.ModeEnforce)), soon())
			errs <- err
		}()
		waitQueued(t, g, "pod-uid", 2)
		close(hold) // entered has room for the marks still to come
		for range 3 {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}
		if r := b.rec("pod-uid"); r == nil || r.seq != (sandboxpolicy.Seq{Config: 5, Input: 5}) {
			t.Fatalf("the newer mark is not the record: %+v", r)
		}
		if err := g.Unmark(t.Context(), testSandbox("sb1"), at, soon()); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
			t.Fatalf("an unmark older than a newer mark must stay refused: %v", err)
		}
		g.wait()
	})
}

func waitQueued(t *testing.T, g *podGate, uid types.UID, n int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		g.podMu.Lock()
		w := g.workers[uid]
		got := w != nil && len(w.queue) >= n
		g.podMu.Unlock()
		if got {
			return
		}
	}
	t.Fatalf("pod %s: %d jobs not queued", uid, n)
}

// Copilot #1165 4790513541: no pod gate write runs while a refresh writes:
// a release and a new sandbox's mark decided during the refresh's
// BindPodsAt are written after it, never under it.
func TestServiceStartGateRefreshOrdersLifecycleWrites(t *testing.T) {
	b := newFakeGateBackend()
	s := gateTestService(t, b)
	if err := s.enableStartGate(t.Context(), startGateSyscalls()); err != nil {
		t.Fatal(err)
	}
	g := s.gate.Load()
	c := selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce))
	if _, err := g.JoinAndMark(t.Context(), testSandbox("A"), c, soon()); err != nil {
		t.Fatal(err)
	}
	errs := make(chan error, 2)
	b.onBindAt = func() {
		b.onBindAt = nil
		go func() { errs <- g.ReleaseSandbox(t.Context(), testSandbox("A"), soon()) }()
		for released := false; !released; time.Sleep(time.Millisecond) {
			g.podMu.Lock()
			released = g.pods["pod-uid"].released
			g.podMu.Unlock()
		}
		sb := testSandbox("B")
		sb.CgroupID, sb.CgroupPath = 88, "/kubepods/podpod_uid_b"
		go func() {
			_, err := g.JoinAndMark(t.Context(), sb, c, soon())
			errs <- err
		}()
		// Give a worker the time to write during the refresh's call.
		for deadline := time.Now().Add(200 * time.Millisecond); time.Now().Before(deadline) && b.count("MarkPod") < 2; time.Sleep(time.Millisecond) {
		}
		b.record("BindPodsAt-end")
	}
	s.bindPods(t.Context())
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	g.wait()
	calls := b.callNames()
	end := slices.Index(calls, "BindPodsAt-end")
	for i, name := range calls {
		if i > slices.Index(calls, "BindPodsAt") && i < end && (name == "ReleasePod" || name == "MarkPod") {
			t.Fatalf("a pod gate write ran during the refresh's BindPodsAt: %v", calls)
		}
	}
	if r := b.rec("pod-uid"); r == nil || r.cgroup != 88 {
		t.Fatalf("the new sandbox's mark is not the record: %+v (%v)", r, calls)
	}
}

// Copilot #1165 4790513803: released entries that track no cgroup are
// bounded (prune can never prove them gone).
func TestPodGateRetiresReleasedUnresolvedEntries(t *testing.T) {
	b := newFakeGateBackend()
	g := newPodGate(t.Context(), b, nil)
	for i := range maxTombstones + 10 {
		sb := gateSandbox{UID: types.UID(fmt.Sprintf("u%d", i)), Namespace: "ns", Name: "p", SandboxID: fmt.Sprintf("sb%d", i)}
		if err := g.JoinUnselected(sb); err != nil {
			t.Fatal(err)
		}
		if err := g.ReleaseSandbox(t.Context(), sb, soon()); err != nil {
			t.Fatal(err)
		}
	}
	g.wait()
	g.podMu.Lock()
	n := len(g.pods)
	_, oldest := g.pods["u0"]
	_, newest := g.pods[types.UID(fmt.Sprintf("u%d", maxTombstones+9))]
	g.podMu.Unlock()
	if n > maxTombstones || oldest || !newest {
		t.Fatalf("released unresolved entries: %d kept (bound %d), oldest kept %v, newest kept %v", n, maxTombstones, oldest, newest)
	}
}
