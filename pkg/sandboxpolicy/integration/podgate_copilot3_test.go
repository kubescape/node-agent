package integration

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"strings"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
)

// Copilot #1165 4792385009: a gate worker waits on its context while it
// holds writeMu shared, and the loop's refresh waits for writeMu. Close
// stops the gate before it joins the loop, so both end.
func TestServiceCloseStopsGateBeforeJoiningTheLoop(t *testing.T) {
	s, _ := testService(t)
	b := newFakeGateBackend()
	s.backend = b
	if err := s.enableStartGate(t.Context(), startGateSyscalls()); err != nil {
		t.Fatal(err)
	}
	g := s.gate.Load()
	b.markWaitsCtx, b.markEntered = true, make(chan struct{}, 1)
	c := selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce))
	if _, err := g.JoinAndMark(t.Context(), testSandbox("A"), c, time.Now().Add(20*time.Millisecond)); !errors.Is(err, errWorkDeadline) {
		t.Fatal(err)
	}
	<-b.markEntered // the worker holds writeMu shared, waiting on g.ctx
	loopCtx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	s.mu.Lock()
	s.cancel, s.done = cancel, done
	s.mu.Unlock()
	go func() {
		defer close(done)
		// The loop's refresh: bindPodPlans takes writeMu.
		g.writeMu.Lock()
		g.writeMu.Unlock() //nolint:staticcheck // the refresh's write is empty here
		<-loopCtx.Done()
	}()
	ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	if err := s.Close(ctx); err != nil {
		t.Fatalf("close did not end the loop and the gate worker: %v", err)
	}
	if g.ctx.Err() == nil {
		t.Fatal("close did not cancel the workers' context")
	}
}

// Copilot #1165 4792384890: a pod the gate marked, whose last policy goes
// before any refresh sent it, is a deselection candidate too.
func TestDeselectMarkedBeforeAnyRefresh(t *testing.T) {
	b := newFakeGateBackend()
	s, client := gateTestServiceClient(t, b)
	s.inputEpoch.Store(1)
	if err := s.enableStartGate(t.Context(), startGateSyscalls()); err != nil {
		t.Fatal(err)
	}
	g := s.gate.Load()
	if _, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce)), soon()); err != nil {
		t.Fatal(err)
	}
	deletePolicy(t, client, "priv")
	resync(t, s)
	if b.rec("pod-uid") != nil {
		t.Fatalf("a mark no refresh sent stays after its pod was deselected: %v", b.callNames())
	}
}

// Copilot #1165 4792384951: a refresh moved the binding from the gate
// entry's cgroup (77) to 88; both unmark paths find it on 88.
func TestUnmarkFollowsAMovedBinding(t *testing.T) {
	setup := func(t *testing.T) (*fakeGateBackend, *Service, *podGate, *dynamicfake.FakeDynamicClient) {
		b, s, client := deselectService(t)
		g := s.gate.Load()
		if _, err := g.JoinAndMark(t.Context(), testSandbox("sb1"), selected(sandboxpolicy.Seq{Config: 1, Input: 1}, gatePolicy("p1", api.ModeEnforce)), soon()); err != nil {
			t.Fatal(err)
		}
		first := s.podCgroupID
		s.podCgroupID = func(path string) (uint64, error) {
			if strings.HasSuffix(path, "-podpod_uid.slice") {
				return 88, nil
			}
			return first(path)
		}
		s.inputEpoch.Add(1)
		s.bindPods(t.Context())
		g.wait()
		if r := b.rec("pod-uid"); r == nil || r.cgroup != 88 {
			t.Fatalf("the refresh did not move the binding to 88: %+v", r)
		}
		return b, s, g, client
	}
	t.Run("deselected", func(t *testing.T) {
		b, s, _, client := setup(t)
		deletePolicy(t, client, "priv")
		resync(t, s)
		if r := b.rec("pod-uid"); r != nil {
			t.Fatalf("the deselection unmark missed the moved binding: %+v (%v)", r, b.callNames())
		}
	})
	t.Run("Unmark", func(t *testing.T) {
		b, _, g, _ := setup(t)
		if err := g.Unmark(t.Context(), testSandbox("sb1"), sandboxpolicy.Seq{Config: 1 << 40, Input: 1 << 40}, soon()); err != nil {
			t.Fatalf("Unmark of a moved binding: %v", err)
		}
		if r := b.rec("pod-uid"); r != nil {
			t.Fatalf("Unmark missed the moved binding: %+v", r)
		}
	})
}

// twoSectionBackend models SectionBackend.UnmarkPod over two node owners
// (privilege, file): each section checks the cgroup first, then the
// sequence, as nodeOwner.UnmarkPod; the results are joined per section.
type twoSectionBackend struct {
	*fakeGateBackend
	sections map[string]*gateRecord
	removed  map[string]map[uint64]sandboxpolicy.Seq
}

func (b *twoSectionBackend) UnmarkPod(_ context.Context, uid types.UID, cgroupID uint64, seq sandboxpolicy.Seq) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	var errs []error
	for _, name := range []string{sandboxpolicy.SectionPrivilege, sandboxpolicy.SectionFile} {
		r := b.sections[name]
		switch {
		case r == nil:
			if last, ok := b.removed[name][cgroupID]; ok && !seq.Admits(last, true, true) {
				errs = append(errs, fmt.Errorf("%s pod %s: %w", name, uid, sandboxpolicy.ErrStaleSequence))
				continue
			}
			b.removed[name][cgroupID] = seq
		case r.cgroup != cgroupID:
			errs = append(errs, fmt.Errorf("%s pod ns/pod: its record holds cgroup %d, not %d", name, r.cgroup, cgroupID))
		case !seq.Admits(r.seq, true, true):
			errs = append(errs, fmt.Errorf("%s pod ns/pod: %w", name, sandboxpolicy.ErrStaleSequence))
		default:
			delete(b.sections, name)
			b.removed[name][cgroupID] = seq
		}
	}
	return errors.Join(errs...)
}

// Copilot #1165 review MEDIUM-1 and LOW-1: a partial move leaves privilege
// on cgroup 88 and file on 77. The unmark removes both; with privilege at a
// newer sequence, the result is only stale and privilege keeps its record.
func TestUnmarkPartialMoveTwoSections(t *testing.T) {
	setup := func(privilegeSeq sandboxpolicy.Seq) (*twoSectionBackend, *podGate) {
		b := &twoSectionBackend{fakeGateBackend: newFakeGateBackend(),
			sections: map[string]*gateRecord{sandboxpolicy.SectionPrivilege: {cgroup: 88, seq: privilegeSeq}, sandboxpolicy.SectionFile: {cgroup: 77, seq: sandboxpolicy.Seq{Config: 1, Input: 1}}},
			removed:  map[string]map[uint64]sandboxpolicy.Seq{sandboxpolicy.SectionPrivilege: {}, sandboxpolicy.SectionFile: {}}}
		g := newPodGate(t.Context(), b, nil)
		g.sent["pod-uid"] = []uint64{77, 88} // the refresh sent 77, then 88
		return b, g
	}
	at := sandboxpolicy.Seq{Config: 2, Input: 2}
	t.Run("both removed", func(t *testing.T) {
		b, g := setup(sandboxpolicy.Seq{Config: 1, Input: 1})
		if err := g.Unmark(t.Context(), testSandbox("sb1"), at, soon()); err != nil {
			t.Fatalf("unmark of a partial move: %v", err)
		}
		if len(b.sections) != 0 {
			t.Fatalf("records left: %v", b.sections)
		}
		if _, kept := g.sent["pod-uid"]; kept {
			t.Fatal("an accepted unmark kept the pod in sent")
		}
	})
	t.Run("one section newer", func(t *testing.T) {
		b, g := setup(sandboxpolicy.Seq{Config: 9, Input: 9})
		err := g.Unmark(t.Context(), testSandbox("sb1"), at, soon())
		if !errors.Is(err, sandboxpolicy.ErrStaleSequence) || !sandboxpolicy.OnlyStale(err) {
			t.Fatalf("want only stale, got %v", err)
		}
		if r := b.sections[sandboxpolicy.SectionPrivilege]; r == nil || r.cgroup != 88 {
			t.Fatalf("the newer section's record was not kept: %v", b.sections)
		}
		if _, kept := b.sections[sandboxpolicy.SectionFile]; kept {
			t.Fatal("the older section's record was not removed")
		}
	})
}
