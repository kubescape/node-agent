package integration

// fu1270 overrun, plugin level: through the real startgate.Plugin, nriGate
// and podGate, a RunPodSandbox, CreateContainer, StartContainer or
// Synchronize that meets a section instance start (directly, or behind a
// refresh's pod bind that holds the gate's write lock during it) is refused
// in milliseconds, with a reply that names the start, never at the work
// deadline (about 1.75 s here) and never admitted.

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	nriapi "github.com/containerd/nri/pkg/api"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	"k8s.io/apimachinery/pkg/types"
)

// pluginReply bounds a refusal during a start: far below the work budget
// (the runtime's 2 s timeout minus ReturnMargin).
const pluginReply = 300 * time.Millisecond

// startingGateBackend is the gate's backend while a section starts: it
// reports SectionStarter, and with bindStarting the create bind and its
// read-back answer as the node owner does then (ErrSectionStarting,
// Faulted).
type startingGateBackend struct {
	gateBackend
	starting     atomic.Bool
	bindStarting atomic.Bool
}

func (b *startingGateBackend) Starting() bool { return b.starting.Load() }

func (b *startingGateBackend) EnsurePodBound(ctx context.Context, uid types.UID, plan sandboxpolicy.Plan) []sandboxpolicy.PodSectionResult {
	if !b.bindStarting.Load() {
		return b.gateBackend.EnsurePodBound(ctx, uid, plan)
	}
	return []sandboxpolicy.PodSectionResult{{Section: sandboxpolicy.SectionPrivilege, Strict: true, Err: errOwnerStarting}}
}

func (b *startingGateBackend) ConfirmPod(uid types.UID, cgroupID uint64, plan sandboxpolicy.Plan) []sandboxpolicy.PodSectionConfirmation {
	if !b.bindStarting.Load() {
		return b.gateBackend.ConfirmPod(uid, cgroupID, plan)
	}
	return []sandboxpolicy.PodSectionConfirmation{{Section: sandboxpolicy.SectionPrivilege, State: sandboxpolicy.PodSectionFaulted, Strict: true, Reason: errOwnerStarting.Error()}}
}

// overrunPlugin is a ready plugin over the real gate, whose backend can
// report a start.
func overrunPlugin(t *testing.T) (*startgate.Plugin, *nriGate, *nriTestBackend, *startingGateBackend) {
	t.Helper()
	requireStartGateBuildable(t)
	s, backend := nriTestService(t)
	n := readyNRIGate(t, s, backend)
	n.cgroupCensus = func(string, uint64) ([]cgroupProcs, error) { return nil, nil }
	sb := &startingGateBackend{gateBackend: n.gate.backend}
	n.gate.backend = sb // before any job: no worker reads it yet
	return readyPlugin(t, n), n, backend, sb
}

var overrunCtr = &nriapi.Container{Id: "c-app", Name: "app", PodSandboxId: "sb1", Linux: &nriapi.LinuxContainer{CgroupsPath: "kubepods-besteffort-podpod_uid.slice:cri-containerd:c-app"}}

// refusedFast fails the test unless call is refused within pluginReply with
// a reply that contains every one of want and does not name the work
// deadline.
func refusedFast(t *testing.T, name string, call func() error, want ...string) {
	t.Helper()
	began := time.Now()
	err := call()
	took := time.Since(began)
	t.Logf("%s: %s: %v", name, took, err)
	if err == nil {
		t.Fatalf("%s admitted during a section start", name)
	}
	if took > pluginReply {
		t.Errorf("%s took %s during a section start, want at most %s: %v", name, took, pluginReply, err)
	}
	for _, w := range want {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("%s reply %q does not contain %q", name, err, w)
		}
	}
	if strings.Contains(err.Error(), "work deadline") {
		t.Errorf("%s reply names the work deadline: %v", name, err)
	}
}

// TestPluginRunPodSandboxDuringStartBehindRefresh: a refresh's pod bind
// holds the write lock while a section starts. RunPodSandbox of a Strict pod
// is refused at once ("not marked: … write lock: section instance starting;
// retry"), and nothing is marked. After the start and the refresh, the
// kubelet's retry is marked.
func TestPluginRunPodSandboxDuringStartBehindRefresh(t *testing.T) {
	p, n, backend, sb := overrunPlugin(t)
	pod := nriTestPod("sb1", 42)
	sb.starting.Store(true)
	n.gate.lockRefresh()
	refusedFast(t, "RunPodSandbox", func() error { return p.RunPodSandbox(t.Context(), pod) },
		"not marked", "the gate's write lock", "section instance starting; retry")
	if c := backend.count("MarkPod"); c != 0 {
		t.Errorf("a refused RunPodSandbox called MarkPod %d times", c)
	}
	n.gate.unlockRefresh()
	sb.starting.Store(false)
	if err := p.RunPodSandbox(t.Context(), pod); err != nil {
		t.Fatalf("RunPodSandbox after the start: %v", err)
	}
	if r := backend.rec("pod-uid"); r == nil || !r.strict {
		t.Fatalf("the retry was not marked Strict: %+v", r)
	}
	n.gate.wait()
}

// TestPluginCreateAndStartDuringStart: after the pod's mark, a section
// start refuses CreateContainer and StartContainer at once, both when the
// bind meets the start ("the bind was not tried: section instance starting;
// retry") and when a refresh's pod bind holds the write lock during it. Once
// the start ends, the create and the start are admitted.
func TestPluginCreateAndStartDuringStart(t *testing.T) {
	p, n, _, sb := overrunPlugin(t)
	pod := nriTestPod("sb1", 42)
	if err := p.RunPodSandbox(t.Context(), pod); err != nil {
		t.Fatalf("RunPodSandbox: %v", err)
	}
	create := func() error { _, _, err := p.CreateContainer(t.Context(), pod, overrunCtr); return err }
	start := func() error { return p.StartContainer(t.Context(), pod, overrunCtr) }

	sb.bindStarting.Store(true)
	refusedFast(t, "CreateContainer (bind meets the start)", create, "the bind was not tried", "section instance starting; retry")
	refusedFast(t, "StartContainer (bind meets the start)", start, "the bind was not tried", "section instance starting; retry")
	sb.bindStarting.Store(false)

	sb.starting.Store(true)
	n.gate.lockRefresh()
	refusedFast(t, "CreateContainer (behind a refresh)", create, "the gate's write lock", "section instance starting; retry")
	refusedFast(t, "StartContainer (behind a refresh)", start, "the gate's write lock", "section instance starting; retry")
	n.gate.unlockRefresh()
	sb.starting.Store(false)

	if err := create(); err != nil {
		t.Fatalf("CreateContainer after the start: %v", err)
	}
	if err := start(); err != nil {
		t.Fatalf("StartContainer after the start: %v", err)
	}
	n.gate.wait()
}

// TestPluginSynchronizeDuringStartBehindRefresh: a Synchronize whose mark
// meets a refresh's pod bind during a section start fails at once with the
// start named (D10(a): the plugin does not register), not at the work
// deadline. After the start, the same Synchronize completes.
func TestPluginSynchronizeDuringStartBehindRefresh(t *testing.T) {
	p, n, backend, sb := overrunPlugin(t)
	pods := []*nriapi.PodSandbox{nriTestPod("sb1", 42)}
	sb.starting.Store(true)
	n.gate.lockRefresh()
	refusedFast(t, "Synchronize", func() error { _, err := p.Synchronize(t.Context(), pods, nil); return err },
		"the gate's write lock", "section instance starting; retry")
	if c := backend.count("MarkPod"); c != 0 {
		t.Errorf("a refused Synchronize called MarkPod %d times", c)
	}
	n.gate.unlockRefresh()
	sb.starting.Store(false)
	if _, err := p.Synchronize(t.Context(), pods, nil); err != nil {
		t.Fatalf("Synchronize after the start: %v", err)
	}
	n.gate.wait()
}
