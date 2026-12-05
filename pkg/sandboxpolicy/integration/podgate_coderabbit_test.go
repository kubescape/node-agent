package integration

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// CodeRabbit #1165 4803927724: an unmark accepted while a newer mark for
// another cgroup (88) is queued behind it retires only the cgroups it
// covered (77). When 88's sandbox goes and a later sandbox (99, whose mark
// the backend refuses: the record holds 88) is the last one, the final
// release still names 88 and removes its binding.
func TestUnmarkKeepsOwnersOfLaterMarks(t *testing.T) {
	b := newFakeGateBackend()
	g := newPodGate(t.Context(), b, nil)
	// mark returns its error: it also runs in a goroutine, where t.Fatal
	// must not be called (CodeRabbit #1165 4805380136).
	mark := func(id string, cgroup uint64, seq int) error {
		sb := testSandbox(id)
		sb.CgroupID = cgroup
		_, err := g.JoinAndMark(t.Context(), sb, selected(sandboxpolicy.Seq{Config: uint64(seq), Input: uint64(seq)}, gatePolicy("p1", api.ModeEnforce)), soon())
		return err
	}
	if err := mark("sb1", 77, 1); err != nil {
		t.Fatal(err)
	}
	// Hold the pod's worker, so the unmark (owners [77]) and then a newer
	// mark on 88 queue behind it.
	release := holdWorker(t, g)
	unmarked := make(chan error, 1)
	go func() {
		unmarked <- g.Unmark(t.Context(), testSandbox("sb1"), sandboxpolicy.Seq{Config: 3, Input: 3}, soon())
	}()
	waitQueued(t, g, "pod-uid", 1)
	marked := make(chan error, 1)
	go func() { marked <- mark("sb2", 88, 4) }()
	waitQueued(t, g, "pod-uid", 2)
	release()
	if err := <-unmarked; err != nil {
		t.Fatal(err)
	}
	if err := <-marked; err != nil {
		t.Fatal(err)
	}
	if r := b.rec("pod-uid"); r == nil || r.cgroup != 88 {
		t.Fatalf("setup: the newer mark must hold 88: %+v", r)
	}
	// A later sandbox on 99: its mark is refused (the record holds 88).
	sb3 := testSandbox("sb3")
	sb3.CgroupID = 99
	res, err := g.JoinAndMark(t.Context(), sb3, selected(sandboxpolicy.Seq{Config: 5, Input: 5}, gatePolicy("p1", api.ModeEnforce)), soon())
	if err != nil || len(res) != 1 || res[0].Err == nil {
		t.Fatalf("setup: the mark on 99 must be refused: %+v %v", res, err)
	}
	for _, sb := range []gateSandbox{testSandbox("sb1"), {UID: "pod-uid", SandboxID: "sb2", CgroupID: 88}, sb3} {
		if err := g.ReleaseSandbox(t.Context(), sb, soon()); err != nil {
			t.Fatal(err)
		}
	}
	g.wait()
	if r := b.rec("pod-uid"); r != nil {
		t.Fatalf("the last release leaked the binding on 88: %+v (%v)", r, b.callNames())
	}
}

// holdWorker runs a job on the pod's worker that holds it until the
// returned func is called; it returns once the job runs (the queue is
// empty behind it). The release is idempotent and registered as cleanup
// before any wait, so a test that fails during setup never leaves the
// worker blocked (CodeRabbit #1165 4806793351); the hold also ends with the
// gate's context.
func holdWorker(t *testing.T, g *podGate) func() {
	t.Helper()
	hold, holding := make(chan struct{}), make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(hold) }) }
	t.Cleanup(release)
	g.podMu.Lock()
	g.enqueueLocked("pod-uid", &gateJob{key: "hold", run: func(ctx context.Context) gateResult {
		close(holding)
		select {
		case <-hold:
		case <-ctx.Done():
		}
		return gateResult{}
	}})
	g.podMu.Unlock()
	select {
	case <-holding:
	case <-time.After(5 * time.Second):
		t.Fatal("the hold job never ran")
	}
	return release
}

// rev-c MEDIUM: the unmark covers 77, and a sandbox restart on the same pod
// cgroup marks 77 again after the unmark was queued: 77 stays an owner.
// The last sandbox (99, its mark refused) releases 77 too.
func TestUnmarkKeepsACoveredCgroupMarkedAgain(t *testing.T) {
	b := newFakeGateBackend()
	g := newPodGate(t.Context(), b, nil)
	mark := func(sb gateSandbox, seq int) ([]sandboxpolicy.PodSectionResult, error) {
		return g.JoinAndMark(t.Context(), sb, selected(sandboxpolicy.Seq{Config: uint64(seq), Input: uint64(seq)}, gatePolicy("p1", api.ModeEnforce)), soon())
	}
	if _, err := mark(testSandbox("sb1"), 1); err != nil {
		t.Fatal(err)
	}
	release := holdWorker(t, g)
	unmarked := make(chan error, 1)
	go func() {
		unmarked <- g.Unmark(t.Context(), testSandbox("sb1"), sandboxpolicy.Seq{Config: 3, Input: 3}, soon())
	}()
	waitQueued(t, g, "pod-uid", 1)
	marked := make(chan error, 1)
	go func() { _, err := mark(testSandbox("sb2"), 4); marked <- err }() // the same pod cgroup, 77
	waitQueued(t, g, "pod-uid", 2)
	release()
	if err := <-unmarked; err != nil {
		t.Fatal(err)
	}
	if err := <-marked; err != nil {
		t.Fatal(err)
	}
	if r := b.rec("pod-uid"); r == nil || r.cgroup != 77 {
		t.Fatalf("setup: the restarted sandbox's mark must hold 77: %+v", r)
	}
	sb3 := testSandbox("sb3")
	sb3.CgroupID = 99
	if res, err := mark(sb3, 5); err != nil || len(res) != 1 || res[0].Err == nil {
		t.Fatalf("setup: the mark on 99 must be refused: %+v %v", res, err)
	}
	for _, sb := range []gateSandbox{testSandbox("sb1"), testSandbox("sb2"), sb3} {
		if err := g.ReleaseSandbox(t.Context(), sb, soon()); err != nil {
			t.Fatal(err)
		}
	}
	g.wait()
	if r := b.rec("pod-uid"); r != nil {
		t.Fatalf("the last release leaked the re-marked binding on 77: %+v (%v)", r, b.callNames())
	}
}

// rev-c MEDIUM: the unmark covers 77, and a refresh merge sends 77 again
// after the unmark was queued (it binds after the unmark): 77 stays in
// sent, and the release of the pod's sandbox (99) releases it too.
func TestUnmarkKeepsACoveredCgroupSentAgain(t *testing.T) {
	b := newFakeGateBackend()
	g := newPodGate(t.Context(), b, nil)
	sb := testSandbox("sb9")
	sb.CgroupID = 99
	if err := g.JoinUnselected(sb); err != nil {
		t.Fatal(err)
	}
	pods := []sandboxpolicy.PodBinding{{PodUID: "pod-uid", Namespace: "ns", PodName: "pod", CgroupID: 77, CgroupPath: "/kubepods/podpod_uid", Plan: sandboxpolicy.Plan{Policies: []sandboxpolicy.CompiledPolicy{gatePolicy("p1", api.ModeEnforce)}}}}
	refresh := func(seq sandboxpolicy.Seq) []sandboxpolicy.PodBinding {
		sent, _ := g.merge(pods, seq, nil)
		return sent
	}
	first := sandboxpolicy.Seq{Config: 1, Input: 1}
	if err := b.BindPodsAt(t.Context(), refresh(first), first); err != nil {
		t.Fatal(err)
	}
	release := holdWorker(t, g)
	unmarked := make(chan error, 1)
	go func() { unmarked <- g.Unmark(t.Context(), sb, sandboxpolicy.Seq{Config: 3, Input: 3}, soon()) }()
	waitQueued(t, g, "pod-uid", 1)
	newer := sandboxpolicy.Seq{Config: 5, Input: 5}
	sent := refresh(newer) // merged while the unmark is queued
	release()
	if err := <-unmarked; err != nil {
		t.Fatal(err)
	}
	if err := b.BindPodsAt(t.Context(), sent, newer); err != nil { // bound after it
		t.Fatal(err)
	}
	if r := b.rec("pod-uid"); r == nil || r.cgroup != 77 {
		t.Fatalf("setup: the newer refresh must hold 77: %+v", r)
	}
	if err := g.ReleaseSandbox(t.Context(), sb, soon()); err != nil {
		t.Fatal(err)
	}
	g.wait()
	if r := b.rec("pod-uid"); r != nil {
		t.Fatalf("the release leaked the re-sent binding on 77: %+v (%v)", r, b.callNames())
	}
}
