package integration

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	nriapi "github.com/containerd/nri/pkg/api"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
)

// requireStartGateBuildable skips a test that needs the start gate built
// (startgate.Buildable) when the build constant is false (the kill
// switch). In the normal build it is true and nothing skips; the default-off
// tests never call it.
func requireStartGateBuildable(t *testing.T) {
	t.Helper()
	if !startgate.Buildable() {
		t.Skip("the start gate is not buildable: startGateBuildable is false")
	}
}

// TestS5EnableNRIStartGateWiring: the wiring
// enables the pod gate and creates the plugin once; it refuses a procfs of
// another PID namespace before it changes anything, and a second call.
// Nothing dials: Start is not called.
func TestS5EnableNRIStartGateWiring(t *testing.T) {
	requireStartGateBuildable(t)
	s, _ := nriTestService(t)
	socket := t.TempDir() + "/nri.sock"
	if err := s.enableNRIStartGate(t.Context(), startGateSyscalls(), t.TempDir(), socket); err == nil || s.gate.Load() != nil || s.nriPlugin.Load() != nil || s.gateEnabling.Load() {
		t.Fatalf("another PID namespace: %v (the gate changed)", err)
	}
	if err := s.enableNRIStartGate(t.Context(), startGateSyscalls(), "/proc", socket); err != nil {
		t.Fatal(err)
	}
	if s.gate.Load() == nil || s.nriPlugin.Load() == nil || s.nriGate == nil || s.nriGate.gate != s.gate.Load() {
		t.Fatal("the gate or the plugin is missing")
	}
	if err := s.enableNRIStartGate(t.Context(), startGateSyscalls(), "/proc", socket); err == nil || !strings.Contains(err.Error(), "already enabled") {
		t.Fatalf("second enable = %v", err)
	}
}

// TestS5ReviewF1SynchronizeThroughNRIGate (S5 review v1
// F1, owner ruling batch 6): the plugin over the real nriGate and podGate.
// A dead Selected sandbox (no live pause process, no container), Strict and
// Audit, joins as Unselected and Synchronize completes with it unproven,
// once its pod cgroup (from the payload's CgroupParent: the pause process is
// gone) is proven to hold no task (FU-N4-1); a sandbox with a live pause
// process, or with a container in Synchronize's list, that cannot be marked,
// and a dead one whose census is not proven, still fail Synchronize (D10a).
func TestS5ReviewF1SynchronizeThroughNRIGate(t *testing.T) {
	requireStartGateBuildable(t)
	for _, audit := range []bool{false, true} {
		s, backend := nriTestService(t)
		if audit {
			useAuditPolicy(t, s, backend.fakeGateBackend)
		}
		n := readyNRIGate(t, s, backend)
		var censused []string
		var censusErr error
		n.cgroupCensus = func(path string, id uint64) ([]cgroupProcs, error) {
			censused = append(censused, fmt.Sprintf("%s:%d", path, id))
			return nil, censusErr
		}
		p, err := startgate.NewPlugin(n, startgate.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Configure(t.Context(), "", "containerd", "v2.3.7"); err != nil {
			t.Fatal(err)
		}
		pods := []*nriapi.PodSandbox{nriTestPod("sb1", 42), nriTestPod("sb-done", 0)}
		if _, err := p.Synchronize(t.Context(), pods, nil); err != nil {
			t.Fatalf("audit=%v: a dead sandbox failed Synchronize: %v", audit, err)
		}
		if !slices.Equal(backend.synced, []string{"0:0"}) || backend.count("MarkPod") != 1 {
			t.Fatalf("audit=%v: synced %v, calls %v", audit, backend.synced, backend.calls)
		}
		if want := []string{"/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-podpod_uid.slice:0"}; !slices.Equal(censused, want) {
			t.Fatalf("audit=%v: census of %v, want %v", audit, censused, want)
		}
		n.gate.podMu.Lock()
		joined := len(n.gate.pods["pod-uid"].sandboxes)
		n.gate.podMu.Unlock()
		if joined != 2 {
			t.Fatalf("audit=%v: %d sandboxes joined, want 2", audit, joined)
		}
		// Live but unmarkable: the pause process lives (43) but does not
		// resolve; or it is gone and a container still runs in the sandbox.
		for name, tc := range map[string]struct {
			pod  *nriapi.PodSandbox
			ctrs []*nriapi.Container
		}{
			"live pause":        {nriTestPod("sb-live", 43), nil},
			"running container": {nriTestPod("sb-ctr", 0), []*nriapi.Container{{Id: "c1", PodSandboxId: "sb-ctr", State: nriapi.ContainerState_CONTAINER_RUNNING}}},
		} {
			_, err := p.Synchronize(t.Context(), []*nriapi.PodSandbox{nriTestPod("sb1", 42), tc.pod}, tc.ctrs)
			if err == nil || !strings.Contains(err.Error(), "D10a") {
				t.Fatalf("audit=%v %s: Synchronize = %v", audit, name, err)
			}
		}
		censusErr = errors.New("cgroup.procs: permission denied")
		if _, err := p.Synchronize(t.Context(), []*nriapi.PodSandbox{nriTestPod("sb1", 42), nriTestPod("sb-gone", 0)}, nil); err == nil || !strings.Contains(err.Error(), "D10a") || !strings.Contains(err.Error(), "sb-gone") || !strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("audit=%v: a dead sandbox with an unproven census: Synchronize = %v", audit, err)
		}
		if len(backend.synced) != 1 {
			t.Fatalf("audit=%v: a failed Synchronize synced: %v", audit, backend.synced)
		}
	}
}

// rev-e HIGH-2: EnableNRIStartGate with sandboxPolicyStartGateEnabled set,
// in a build that has the gate, records its failure, so the gate is
// reported Unavailable with the error instead of looking off. With the key
// unset the gate is off: ErrStartGateNotEnabled is not recorded, and the
// status has no connection to report.
func TestS7REnableNRIStartGateRecordsFailure(t *testing.T) {
	requireStartGateBuildable(t)
	off := &Service{}
	if err := off.EnableNRIStartGate(t.Context()); !errors.Is(err, ErrStartGateNotEnabled) {
		t.Fatalf("key unset: %v", err)
	}
	if st, ok := off.startGateConn(); ok {
		t.Fatalf("key unset: the gate is reported %+v", st)
	}
	s := &Service{options: ServiceOptions{StartGate: true}}
	err := s.EnableNRIStartGate(t.Context())
	if err == nil {
		t.Fatal("enable succeeded without informers")
	}
	st, ok := s.startGateConn()
	if !ok || st.State != startgate.ConnUnavailable || !strings.Contains(st.LastError, err.Error()) {
		t.Fatalf("connection %+v ok %v", st, ok)
	}
}
