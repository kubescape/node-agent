package integration

import (
	"testing"

	nriapi "github.com/containerd/nri/pkg/api"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
)

// TestCopilot9SecondCreateRefusedWhileRemovalPending (Copilot #1176
// 4801294391), through the plugin and the real nriGate and pod gate: a
// Strict-marked pod becomes Unselected while the backend's removal is
// pending (instance not ready). Two creates at one sequence are both
// refused, and the gate keeps holding the mark; with the old S2 answer
// (nil on the pending retry) the second create would be admitted.
func TestCopilot9SecondCreateRefusedWhileRemovalPending(t *testing.T) {
	requireStartGateBuildable(t)
	for _, retryNil := range []bool{false, true} {
		_, backend, n := c9MarkedThenUnselected(t, retryNil)
		p, err := startgate.NewPlugin(n, startgate.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Configure(t.Context(), "", "containerd", "v2.3.7"); err != nil {
			t.Fatal(err)
		}
		ctr := &nriapi.Container{Id: "c-app", Name: "app", PodSandboxId: "sb1", Linux: &nriapi.LinuxContainer{CgroupsPath: "kubepods-besteffort-podpod_uid.slice:cri-containerd:c-app"}}
		var errs [2]error
		for i := range errs {
			_, _, errs[i] = p.CreateContainer(t.Context(), nriTestPod("sb1", 42), ctr)
		}
		refused := errs[0] != nil && errs[1] != nil && n.HoldsMark("pod-uid")
		switch {
		case !retryNil && !refused:
			t.Fatalf("with the removal pending: creates %v, gate holds the mark %v; want both refused and the mark held (tries %d)", errs, n.HoldsMark("pod-uid"), backend.tries.Load())
		case retryNil && refused:
			t.Fatalf("the old S2 answer (nil on the pending retry) did not reproduce the admission: %v", errs)
		}
	}
}

// TestCopilot9bCreateAdmittedOnceTheRefreshCompletedTheRemoval (rev-b on
// round 9, liveness): the pending removal's creates are refused; once the
// refresh completed the removal (the backend answers a retry at its
// sequence as done), the next create at the same sequence is admitted, not
// refused until a newer sequence.
func TestCopilot9bCreateAdmittedOnceTheRefreshCompletedTheRemoval(t *testing.T) {
	requireStartGateBuildable(t)
	_, backend, n := c9MarkedThenUnselected(t, false)
	p, err := startgate.NewPlugin(n, startgate.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Configure(t.Context(), "", "containerd", "v2.3.7"); err != nil {
		t.Fatal(err)
	}
	ctr := &nriapi.Container{Id: "c-app", Name: "app", PodSandboxId: "sb1", Linux: &nriapi.LinuxContainer{CgroupsPath: "kubepods-besteffort-podpod_uid.slice:cri-containerd:c-app"}}
	if _, _, err := p.CreateContainer(t.Context(), nriTestPod("sb1", 42), ctr); err == nil {
		t.Fatal("a create while the removal is pending was admitted")
	}
	// The refresh completes the removal: the record is gone.
	backend.mu.Lock()
	delete(backend.records, "pod-uid")
	backend.mu.Unlock()
	backend.completed.Store(true)
	if _, _, err := p.CreateContainer(t.Context(), nriTestPod("sb1", 42), ctr); err != nil {
		t.Fatalf("after the removal completed, the create at the same sequence was refused: %v", err)
	}
	if n.HoldsMark("pod-uid") {
		t.Fatal("the gate still holds the completed removal's mark")
	}
}
