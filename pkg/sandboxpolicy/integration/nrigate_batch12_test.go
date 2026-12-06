package integration

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"

	nriapi "github.com/containerd/nri/pkg/api"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	"k8s.io/apimachinery/pkg/types"
)

// batch12Backend is the test pod gate with a previous run's Strict pending
// mark (adopted) on the test pod's cgroup, modelling the node owner's owner
// batch 12 rule (igbackend nodeOwner.auditRetires, proven there by S2's
// tests): an Audit mark over the adopted Strict mark is refused
// (ErrPolicyEntry) unless Synchronize completed on an epoch whose sequence
// was given (SetNRISyncSeq) and the write is at or after it; then it
// retires the adopted mark. ConfirmPod reads the adopted mark as Strict and
// pending.
type batch12Backend struct {
	*nriTestBackend
	b12     sync.Mutex
	adopted bool
	epoch   uint64
	synced  bool
	syncSeq *sandboxpolicy.Seq
}

func (b *batch12Backend) MarkPod(ctx context.Context, pod sandboxpolicy.PodBinding, seq sandboxpolicy.Seq) []sandboxpolicy.PodSectionResult {
	b.b12.Lock()
	if b.adopted && !strictPlan(pod.Plan) {
		proof := b.synced && b.syncSeq != nil
		if proof {
			o := seq.Compare(*b.syncSeq)
			proof = o == sandboxpolicy.SeqNewer || o == sandboxpolicy.SeqEqual
		}
		if !proof {
			b.b12.Unlock()
			b.record(fmt.Sprintf("MarkPod %s refused", pod.PodUID))
			return []sandboxpolicy.PodSectionResult{{Section: sandboxpolicy.SectionPrivilege, Err: fmt.Errorf("privilege pod %s: %w", pod.PodUID, sandboxpolicy.ErrPolicyEntry)}}
		}
		b.adopted = false // retired by this run's Audit classification
	}
	b.b12.Unlock()
	return b.nriTestBackend.MarkPod(ctx, pod, seq)
}

func (b *batch12Backend) ConfirmPod(uid types.UID, cgroupID uint64, plan sandboxpolicy.Plan) []sandboxpolicy.PodSectionConfirmation {
	b.b12.Lock()
	adopted := b.adopted
	b.b12.Unlock()
	if adopted {
		return []sandboxpolicy.PodSectionConfirmation{{Section: sandboxpolicy.SectionPrivilege, State: sandboxpolicy.PodSectionPending, Strict: true}}
	}
	return b.nriTestBackend.ConfirmPod(uid, cgroupID, plan)
}

func (b *batch12Backend) SetNRISynced(epoch uint64, proven map[uint64]bool) {
	b.b12.Lock()
	b.epoch, b.synced, b.syncSeq = epoch, true, nil
	b.b12.Unlock()
	b.nriTestBackend.SetNRISynced(epoch, proven)
}

func (b *batch12Backend) SetNRISyncSeq(epoch uint64, seq sandboxpolicy.Seq) {
	b.b12.Lock()
	defer b.b12.Unlock()
	if b.synced && epoch == b.epoch {
		b.syncSeq = &seq
	}
}

// called reports whether a call was recorded exactly so.
func (b *nriTestBackend) called(call string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Contains(b.calls, call)
}

func (b *batch12Backend) state() (adopted bool, syncSeq *sandboxpolicy.Seq) {
	b.b12.Lock()
	defer b.b12.Unlock()
	return b.adopted, b.syncSeq
}

// TestBatch12AuditRetiresAdoptedStrictAfterSynchronize (owner batch 12),
// through the plugin, the real nriGate and the pod gate: the test pod's
// cgroup holds a previous run's Strict pending mark and its policy is now
// Audit. Before Synchronize, its container is refused (the Audit write is
// refused; the adopted Strict mark stays and denies). Synchronize gives its
// classification sequence; the next Audit classification retires the
// adopted mark and the container is admitted (Audit, D9(a)).
func TestBatch12AuditRetiresAdoptedStrictAfterSynchronize(t *testing.T) {
	requireStartGateBuildable(t)
	s, inner := nriTestService(t)
	useAuditPolicy(t, s, inner.fakeGateBackend)
	backend := &batch12Backend{nriTestBackend: inner, adopted: true}
	s.backend = backend
	n := readyNRIGate(t, s, inner)
	n.sync = backend
	p, err := startgate.NewPlugin(n, startgate.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Configure(t.Context(), "", "containerd", "v2.3.7"); err != nil {
		t.Fatal(err)
	}
	ctr := &nriapi.Container{Id: "c-app", Name: "app", PodSandboxId: "sb1", Linux: &nriapi.LinuxContainer{CgroupsPath: "kubepods-besteffort-podpod_uid.slice:cri-containerd:c-app"}}

	if _, _, err := p.CreateContainer(t.Context(), nriTestPod("sb1", 42), ctr); err == nil {
		t.Fatal("before Synchronize, an Audit pod holding an adopted Strict mark was admitted")
	}
	if adopted, _ := backend.state(); !adopted || !inner.called("MarkPod pod-uid refused") {
		t.Fatalf("before Synchronize, the Audit write was not refused: calls %v", inner.calls)
	}

	if _, err := p.Synchronize(t.Context(), []*nriapi.PodSandbox{nriTestPod("sb1", 42)}, []*nriapi.Container{{Id: "c-app", PodSandboxId: "sb1", State: nriapi.ContainerState_CONTAINER_RUNNING}}); err != nil {
		t.Fatalf("Synchronize: %v", err)
	}
	adopted, syncSeq := backend.state()
	if syncSeq == nil || !adopted {
		t.Fatalf("Synchronize: sequence %v, adopted %v (its own walk precedes the sequence)", syncSeq, adopted)
	}

	if _, _, err := p.CreateContainer(t.Context(), nriTestPod("sb1", 42), ctr); err != nil {
		t.Fatalf("after Synchronize, the Audit pod was refused: %v (calls %v)", err, inner.calls)
	}
	if adopted, _ := backend.state(); adopted {
		t.Fatal("after Synchronize, this run's Audit classification did not retire the adopted Strict mark")
	}
	if r := inner.rec("pod-uid"); r == nil || r.strict {
		t.Fatalf("the pod's record after retirement: %+v", r)
	}
}
