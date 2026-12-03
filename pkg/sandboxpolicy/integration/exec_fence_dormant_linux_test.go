//go:build linux

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/retirement"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// dormantTestEngine is a product engine stand-in: productEngine must return
// exactly what build returned.
type dormantTestEngine struct{ igbackend.FullEngine }

// A dormant fence, as before the fence existed: the product engine is always
// built (no fence refusal selects the unavailable engine), in either build.
func TestDormantBuildsProductEngineWithoutFence(t *testing.T) {
	stubExecFenceGate(t, sandboxpolicy.ExecFenceGate{})
	want := &dormantTestEngine{}
	built := 0
	engine, err := productEngine(nil, nil, func() (igbackend.FullEngine, error) {
		built++
		return want, nil
	})
	if err != nil || built != 1 || engine != igbackend.FullEngine(want) {
		t.Fatalf("productEngine() = %T %v, built %d; want the built engine", engine, err, built)
	}
	// A refused manager (a dormant one, or as NewExecFenceManager returns
	// without fence support) does not select the unavailable engine either.
	// A synthetic refusal: with fence_retirement_helper the real
	// openExecFence opens the host's enrolled graph, which a unit test must
	// never touch.
	refused := newExecFenceManager(t.Context(), t.TempDir(), "/", "/", func(context.Context, string) (execFenceStartup, error) {
		return nil, errExecFenceDormant
	})
	engine, err = productEngine(refused, nil, func() (igbackend.FullEngine, error) {
		built++
		return want, nil
	})
	if err != nil || built != 2 || engine != igbackend.FullEngine(want) {
		t.Fatalf("productEngine(refused) = %T %v, built %d; want the built engine", engine, err, built)
	}
	buildErr := errors.New("engine build failed")
	if _, err := productEngine(nil, nil, func() (igbackend.FullEngine, error) { return nil, buildErr }); !errors.Is(err, buildErr) {
		t.Fatalf("productEngine() error %v, want the build error", err)
	}
}

// With a dormant fence a failed NewService closes its backends and the
// runtime, as before the fence existed (nothing is armed or retained), and
// discards their errors like main did.
func TestDormantCleanupClosesWithoutFence(t *testing.T) {
	stubExecFenceGate(t, sandboxpolicy.ExecFenceGate{})
	calls := []string{}
	s := &Service{closeRuntime: func() error { calls = append(calls, "runtime-close"); return nil }}
	b1 := &serviceTestBackend{onClose: func() { calls = append(calls, "backend-close-1") }}
	b2 := &serviceTestBackend{onClose: func() { calls = append(calls, "backend-close-2") }}
	if err := s.cleanupAfterProduct(context.Background(), b1, b2); err != nil {
		t.Fatalf("cleanupAfterProduct() = %v", err)
	}
	if want := []string{"backend-close-1", "backend-close-2", "runtime-close"}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls %v, want %v", calls, want)
	}
	runtimeErr := errors.New("runtime close failed")
	closed := false
	s.closeRuntime = func() error { closed = true; return runtimeErr }
	if err := s.cleanupAfterProduct(context.Background()); err != nil || !closed {
		t.Fatalf("cleanupAfterProduct() = %v (runtime closed %v), want the runtime closed and its error discarded", err, closed)
	}
}

// dormantRig is a host root and an adoption parent (the container's view)
// whose bpffs probes are stubbed, with the provisioner command and the
// provision callback set to fail the test if anything runs them.
type dormantRig struct {
	host, adopt, parent string
	provisions          int
}

func newDormantRig(t *testing.T, fsType func(string) (int64, error)) *dormantRig {
	t.Helper()
	r := &dormantRig{host: t.TempDir(), adopt: t.TempDir()}
	r.parent = filepath.Join(r.adopt, "kubescape")
	prev := fenceFsType
	fenceFsType = fsType
	t.Cleanup(func() { fenceFsType = prev })
	stubFenceStatDev(t, func(string) (uint64, error) { return 1, nil })
	prevCommand := fenceProvisionCommand
	fenceProvisionCommand = func(context.Context, string, []string) ([]byte, []byte, error) {
		t.Error("the dormant fence ran fence-provision")
		return nil, nil, errors.New("not allowed")
	}
	t.Cleanup(func() { fenceProvisionCommand = prevCommand })
	stubDormantRetired(t, func(context.Context) (bool, string) { return false, "" })
	// One fence parent seen in both views by default.
	stubFenceStatID(t, func(string) ([2]uint64, error) { return [2]uint64{1, 7}, nil })
	return r
}

func stubFenceStatID(t *testing.T, stat func(string) ([2]uint64, error)) {
	t.Helper()
	prev := fenceStatID
	fenceStatID = stat
	t.Cleanup(func() { fenceStatID = prev })
}

// stubDormantRetired replaces IG's read-only graph inspection (an armed graph
// by default in newDormantRig, so the probe tests see the plain orphan).
func stubDormantRetired(t *testing.T, inspect func(context.Context) (bool, string)) {
	t.Helper()
	prev := dormantRetiredFenceGraph
	dormantRetiredFenceGraph = inspect
	t.Cleanup(func() { dormantRetiredFenceGraph = prev })
}

func (r *dormantRig) wire(t *testing.T, inner sandboxpolicy.StatusWriter) (*ExecFenceManager, sandboxpolicy.StatusWriter) {
	t.Helper()
	fence, writer, controllerFence, err := serviceExecFence(t.Context(), r.host, r.parent, "/", inner, func(ctx context.Context) *execFenceProvision {
		r.provisions++
		return provisionExecFence(ctx, ServiceOptions{}, execFenceReclaimGate{getenv: func(string) string { return "" }})
	})
	if err != nil || controllerFence != nil || r.provisions != 0 {
		t.Fatalf("dormant wiring: controller fence %v, err %v, provisions %d; want none", controllerFence, err, r.provisions)
	}
	return fence, writer
}

// tree lists every path under the roots, to prove the probe created nothing.
func tree(t *testing.T, roots ...string) []string {
	t.Helper()
	var out []string
	for _, root := range roots {
		if err := filepath.WalkDir(root, func(p string, _ os.DirEntry, err error) error {
			out = append(out, p)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func writeReadyReport(t *testing.T, writer sandboxpolicy.StatusWriter) *api.NodeStatus {
	t.Helper()
	capture := &fenceStatusCapture{}
	w, ok := writer.(execFenceStatusWriter)
	if !ok {
		t.Fatalf("writer %T: want the fence status", writer)
	}
	w.inner = capture
	report := &api.SandboxPolicyNodeStatus{Status: &api.NodeStatus{AppliedGeneration: 5, Conditions: []metav1.Condition{
		{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Reconciled", Message: "engine ready"},
	}}}
	if err := w.WriteStatus(context.Background(), report); err != nil {
		t.Fatal(err)
	}
	return capture.last.Status
}

const dormantGuidance = " but the exec restart fence is not enabled for this node-agent, so it may deny exec in Strict pods; re-enable nodeAgent.sandboxPolicy.fenceRetirement, or reboot or break-glass the node"

// A dormant fence with a leftover fence-* entry in either view: exec policies
// report ExecFenceOrphaned (Ready False, Degraded), nothing is provisioned,
// opened or changed, and the entries stay as they are.
func TestDormantLeftoverGraphReportsOrphaned(t *testing.T) {
	stubExecFenceGate(t, sandboxpolicy.ExecFenceGate{})
	for _, tc := range []struct {
		name       string
		host, open []string
	}{
		{"graph on the host", []string{"fence-v3-enrolled-v1"}, nil},
		{"pending set on the host", []string{"fence-v3-enrolled-v1_tmp"}, nil},
		{"other ABI in the container view", nil, []string{"fence-v2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newDormantRig(t, func(string) (int64, error) { return unix.BPF_FS_MAGIC, nil })
			for dir, entries := range map[string][]string{filepath.Join(r.host, execFenceParent): tc.host, r.parent: tc.open} {
				for _, e := range entries {
					if err := os.MkdirAll(filepath.Join(dir, e, "pin"), 0o700); err != nil {
						t.Fatal(err)
					}
				}
			}
			before := tree(t, r.host, r.adopt)
			fence, writer := r.wire(t, &fenceStatusCapture{})
			if fence == nil || !fence.Dormant() || fence.kernel != nil || fence.Adopted() || !errors.Is(fence.Refusal(), errExecFenceDormant) {
				t.Fatalf("fence %+v: want a dormant refused manager", fence)
			}
			status := writeReadyReport(t, writer)
			want := "a fence graph is pinned on this node" + dormantGuidance
			ready, _ := condition(status, "Ready")
			degraded, _ := condition(status, "Degraded")
			if ready.Status != metav1.ConditionFalse || ready.Reason != ExecFenceOrphanedReason || ready.Message != want || status.AppliedGeneration != 0 {
				t.Fatalf("Ready %+v (generation %d), want False %s %q", ready, status.AppliedGeneration, ExecFenceOrphanedReason, want)
			}
			if degraded.Status != metav1.ConditionTrue || degraded.Reason != ExecFenceOrphanedReason || degraded.Message != want {
				t.Fatalf("Degraded %+v, want %s", degraded, ExecFenceOrphanedReason)
			}
			if after := tree(t, r.host, r.adopt); !reflect.DeepEqual(after, before) {
				t.Fatalf("the probe changed the fence parents:\n%v\n%v", before, after)
			}
		})
	}
}

// A dormant fence with no fence-* entry and a sound probe leaves no trace, as
// before the fence: no manager, the writer unchanged, and nothing created
// (not even the fence parent).
func TestDormantNoLeftoverHasNoFenceReason(t *testing.T) {
	stubExecFenceGate(t, sandboxpolicy.ExecFenceGate{})
	for name, mkParent := range map[string]bool{"no parent": false, "empty parent": true} {
		t.Run(name, func(t *testing.T) {
			r := newDormantRig(t, func(string) (int64, error) { return unix.BPF_FS_MAGIC, nil })
			if mkParent {
				for _, dir := range []string{filepath.Join(r.host, execFenceParent), r.parent} {
					if err := os.MkdirAll(filepath.Join(dir, "other-pins"), 0o700); err != nil {
						t.Fatal(err)
					}
				}
			}
			before := tree(t, r.host, r.adopt)
			inner := &fenceStatusCapture{}
			fence, writer := r.wire(t, inner)
			if fence != nil || writer != sandboxpolicy.StatusWriter(inner) {
				t.Fatalf("fence %v, writer %T: want none and the writer unchanged", fence, writer)
			}
			if after := tree(t, r.host, r.adopt); !reflect.DeepEqual(after, before) {
				t.Fatalf("the probe created paths:\n%v\n%v", before, after)
			}
		})
	}
}

// A dormant fence whose host view statfs proves is not bpffs has proven
// absence (no pin can live there): no fence reason, nothing created. A stat or
// statfs error proves nothing: it fails closed, ExecFenceOrphaned naming why.
func TestDormantUnprovableAbsenceReportsOrphaned(t *testing.T) {
	stubExecFenceGate(t, sandboxpolicy.ExecFenceGate{})
	t.Run("not bpffs", func(t *testing.T) {
		r := newDormantRig(t, func(string) (int64, error) { return unix.TMPFS_MAGIC, nil })
		before := tree(t, r.host, r.adopt)
		inner := &fenceStatusCapture{}
		if fence, writer := r.wire(t, inner); fence != nil || writer != sandboxpolicy.StatusWriter(inner) {
			t.Fatalf("fence %+v, writer %T: want no fence reason", fence, writer)
		}
		if after := tree(t, r.host, r.adopt); !reflect.DeepEqual(after, before) {
			t.Fatalf("the probe created paths:\n%v\n%v", before, after)
		}
	})
	t.Run("not bpffs but a fence-* entry", func(t *testing.T) {
		r := newDormantRig(t, func(string) (int64, error) { return unix.TMPFS_MAGIC, nil })
		if err := os.MkdirAll(filepath.Join(r.host, execFenceParent, "fence-v3-enrolled-v1"), 0o700); err != nil {
			t.Fatal(err)
		}
		fence, _ := r.wire(t, &fenceStatusCapture{})
		if got, _ := fence.Fallback(); fence == nil || got != execFenceOrphaned {
			t.Fatalf("fence %+v: want orphaned", fence)
		}
	})
	t.Run("statfs failed", func(t *testing.T) {
		r := newDormantRig(t, func(string) (int64, error) { return 0, errors.New("statfs failed") })
		before := tree(t, r.host, r.adopt)
		fence, writer := r.wire(t, &fenceStatusCapture{})
		if fence == nil || !fence.Dormant() || fence.kernel != nil {
			t.Fatalf("fence %+v: want a dormant manager", fence)
		}
		ready, _ := condition(writeReadyReport(t, writer), "Ready")
		if ready.Status != metav1.ConditionFalse || ready.Reason != ExecFenceOrphanedReason ||
			!strings.HasPrefix(ready.Message, "a fence graph may be pinned on this node (its absence cannot be proven: cannot verify the host bpffs") ||
			!strings.Contains(ready.Message, "statfs failed") || !strings.HasSuffix(ready.Message, dormantGuidance) {
			t.Fatalf("Ready %+v: want ExecFenceOrphaned naming the unproven absence", ready)
		}
		if after := tree(t, r.host, r.adopt); !reflect.DeepEqual(after, before) {
			t.Fatalf("the probe created paths:\n%v\n%v", before, after)
		}
	})
	t.Run("stat failed", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads through a 0 mode directory")
		}
		r := newDormantRig(t, func(string) (int64, error) { return unix.BPF_FS_MAGIC, nil })
		locked := filepath.Join(r.host, "sys")
		if err := os.MkdirAll(filepath.Join(locked, "fs"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(locked, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
		fence, _ := r.wire(t, &fenceStatusCapture{})
		if got, cause := fence.Fallback(); fence == nil || got != execFenceOrphaned || !strings.Contains(cause, "its absence cannot be proven") {
			t.Fatalf("fence %+v: want orphaned (unproven)", fence)
		}
	})
}

// A misconfigured gate leaves the fence dormant and is reported: alone as
// Degraded ExecFenceUnavailable (Ready from the engine stands), and after the
// guidance of an orphaned leftover.
func TestDormantGateProblemIsReported(t *testing.T) {
	const problem = `EXEC_RESTART_FENCE="yes" is invalid (only "enabled" turns the exec restart fence on)`
	stubExecFenceGate(t, sandboxpolicy.ExecFenceGate{Problem: problem})
	t.Run("no leftover", func(t *testing.T) {
		r := newDormantRig(t, func(string) (int64, error) { return unix.BPF_FS_MAGIC, nil })
		fence, writer := r.wire(t, &fenceStatusCapture{})
		if fence == nil || !fence.Dormant() {
			t.Fatalf("fence %+v: want a dormant manager", fence)
		}
		status := writeReadyReport(t, writer)
		ready, _ := condition(status, "Ready")
		degraded, _ := condition(status, "Degraded")
		want := "exec restart fence not adopted (" + problem + "); exec policies are enforced only while node-agent runs, with no restart protection"
		if ready.Status != metav1.ConditionTrue || status.AppliedGeneration != 5 || degraded.Reason != ExecFenceUnavailableReason || degraded.Message != want {
			t.Fatalf("Ready %+v, Degraded %+v; want Ready and Degraded %s %q", ready, degraded, ExecFenceUnavailableReason, want)
		}
	})
	t.Run("leftover", func(t *testing.T) {
		r := newDormantRig(t, func(string) (int64, error) { return unix.BPF_FS_MAGIC, nil })
		if err := os.MkdirAll(filepath.Join(r.host, execFenceParent, "fence-v3-enrolled-v1"), 0o700); err != nil {
			t.Fatal(err)
		}
		_, writer := r.wire(t, &fenceStatusCapture{})
		ready, _ := condition(writeReadyReport(t, writer), "Ready")
		if want := "a fence graph is pinned on this node" + dormantGuidance + "; " + problem; ready.Reason != ExecFenceOrphanedReason || ready.Message != want {
			t.Fatalf("Ready %+v, want %q", ready, want)
		}
	})
}

// The retirement consumer starts only with the active fence: a dormant one
// never runs it, even with FENCE_RETIREMENT_NAME set (the chart's name), and
// never reaches the consumer or reports it not started.
func TestDormantStartsNoRetirementConsumer(t *testing.T) {
	for _, active := range []bool{false, true} {
		t.Run(fmt.Sprintf("active=%v", active), func(t *testing.T) {
			stubExecFenceGate(t, sandboxpolicy.ExecFenceGate{Active: active})
			savedEnv, savedNew := fenceRetirementGetenv, newFenceRetirementConsumer
			t.Cleanup(func() { fenceRetirementGetenv, newFenceRetirementConsumer = savedEnv, savedNew })
			env := map[string]string{retirement.EnvName: "kubescape.ks", retirement.EnvReleaseName: "ks"}
			fenceRetirementGetenv = func(k string) string { return env[k] }
			var built atomic.Int32
			newFenceRetirementConsumer = func(*Service, string, string) (*retirement.Consumer, error) {
				built.Add(1)
				return nil, errors.New("test consumer")
			}
			s, _ := testService(t)
			var mu sync.Mutex
			var reported []error
			s.options.OnError = func(err error) { mu.Lock(); reported = append(reported, err); mu.Unlock() }
			ctx, cancel := context.WithCancel(t.Context())
			if err := s.Start(ctx); err != nil {
				t.Fatal(err)
			}
			s.mu.Lock()
			started := s.retireDone != nil
			s.mu.Unlock()
			cancel()
			if err := s.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			if started != active {
				t.Fatalf("retirement consumer started %v", started)
			}
			if active {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			for _, err := range reported {
				if strings.Contains(err.Error(), "consumer not started") {
					t.Fatalf("dormant fence reported %v", err)
				}
			}
			if built.Load() != 0 {
				t.Fatal("dormant fence built the retirement consumer")
			}
		})
	}
}

// Alon's case on #1209: the documented way off (uninstall with the fence
// active, then the fence turned off) leaves the retired graph pinned until a
// reboot. A dormant agent that IG proves sees exactly that tombstone reports
// it like an active one does (Degraded ExecFenceRetired and
// ExecFenceUnavailable, Ready from the engine), never ExecFenceOrphaned.
// Anything short of that proof stays ExecFenceOrphaned.
func TestDormantOverRetiredGraph(t *testing.T) {
	stubExecFenceGate(t, sandboxpolicy.ExecFenceGate{})
	const retiredCause = "a retired exec restart fence graph, which denies nothing, stays pinned until the node reboots, and the exec restart fence is not enabled for this node-agent"
	graph := func(t *testing.T, r *dormantRig) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(r.host, execFenceParent, "fence-v3-enrolled-v1", "pin"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("retired tombstone keeps Ready", func(t *testing.T) {
		r := newDormantRig(t, func(string) (int64, error) { return unix.BPF_FS_MAGIC, nil })
		graph(t, r)
		calls := 0
		stubDormantRetired(t, func(context.Context) (bool, string) { calls++; return true, "" })
		before := tree(t, r.host, r.adopt)
		fence, writer := r.wire(t, &fenceStatusCapture{})
		if fence == nil || !fence.Dormant() || fence.Adopted() || !fence.Retired() || calls != 1 {
			t.Fatalf("fence %+v, inspections %d: want a dormant retired manager, inspected once", fence, calls)
		}
		status := writeReadyReport(t, writer)
		ready, _ := condition(status, "Ready")
		degraded, _ := condition(status, "Degraded")
		if ready.Status != metav1.ConditionTrue || ready.Reason != "Reconciled" || status.AppliedGeneration != 5 {
			t.Fatalf("Ready %+v (generation %d), want the engine's Ready kept", ready, status.AppliedGeneration)
		}
		if degraded.Status != metav1.ConditionTrue || !strings.HasPrefix(degraded.Reason, ExecFenceRetiredReason) ||
			!strings.Contains(degraded.Reason, ExecFenceUnavailableReason) || strings.Contains(degraded.Reason, ExecFenceOrphanedReason) ||
			!strings.Contains(degraded.Message, retiredCause) {
			t.Fatalf("Degraded %+v, want %s then %s naming the tombstone", degraded, ExecFenceRetiredReason, ExecFenceUnavailableReason)
		}
		if after := tree(t, r.host, r.adopt); !reflect.DeepEqual(after, before) {
			t.Fatalf("the probe changed the fence parents:\n%v\n%v", before, after)
		}
	})
	t.Run("retired with a gate problem names both", func(t *testing.T) {
		stubExecFenceGate(t, sandboxpolicy.ExecFenceGate{Problem: "EXEC_RESTART_FENCE=yes is not a valid value"})
		r := newDormantRig(t, func(string) (int64, error) { return unix.BPF_FS_MAGIC, nil })
		graph(t, r)
		stubDormantRetired(t, func(context.Context) (bool, string) { return true, "" })
		_, writer := r.wire(t, &fenceStatusCapture{})
		status := writeReadyReport(t, writer)
		ready, _ := condition(status, "Ready")
		degraded, _ := condition(status, "Degraded")
		if ready.Status != metav1.ConditionTrue || !strings.Contains(degraded.Message, retiredCause+"; EXEC_RESTART_FENCE=yes is not a valid value") {
			t.Fatalf("Ready %+v, Degraded %+v: want Ready kept and both causes", ready, degraded)
		}
	})
	for _, tc := range []struct {
		name, why string
		// statDev splits the container view from the host bpffs.
		privateView bool
		// The container's fence parent is another directory on the same
		// bpffs (bind-mounted from elsewhere): Copilot on #1209.
		otherParent bool
		// The inspection must not run: the view is not the host's.
		wantCalls  int
		wantPinned string
	}{
		{name: "not proven retired", why: "fence entries other than the enrolled graph: fence-v3-enrolled-v1, fence-v3-enrolled-v1_tmp", wantCalls: 1,
			wantPinned: "a fence graph is pinned on this node (not proven retired: fence entries other than the enrolled graph: fence-v3-enrolled-v1, fence-v3-enrolled-v1_tmp)"},
		{name: "armed", wantCalls: 1, wantPinned: "a fence graph is pinned on this node"},
		{name: "private bpffs in the container", privateView: true,
			wantPinned: "a fence graph is pinned on this node (not proven retired: container "},
		{name: "fence parent bind-mounted from elsewhere on the host bpffs", otherParent: true,
			wantPinned: "a fence graph is pinned on this node (not proven retired: container "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newDormantRig(t, func(string) (int64, error) { return unix.BPF_FS_MAGIC, nil })
			graph(t, r)
			if tc.privateView {
				hostBPF := filepath.Join(r.host, "sys/fs/bpf")
				stubFenceStatDev(t, func(path string) (uint64, error) {
					if path == hostBPF {
						return 1, nil
					}
					return 2, nil
				})
			}
			if tc.otherParent {
				hostParent := filepath.Join(r.host, execFenceParent)
				stubFenceStatID(t, func(path string) ([2]uint64, error) {
					if path == hostParent {
						return [2]uint64{1, 7}, nil
					}
					return [2]uint64{1, 8}, nil
				})
			}
			calls := 0
			retired := tc.why == "" && !strings.HasPrefix(tc.name, "armed")
			stubDormantRetired(t, func(context.Context) (bool, string) { calls++; return retired, tc.why })
			fence, writer := r.wire(t, &fenceStatusCapture{})
			if fence == nil || fence.Retired() || calls != tc.wantCalls {
				t.Fatalf("fence %+v, inspections %d (want %d): want a dormant orphan", fence, calls, tc.wantCalls)
			}
			status := writeReadyReport(t, writer)
			ready, _ := condition(status, "Ready")
			if ready.Status != metav1.ConditionFalse || ready.Reason != ExecFenceOrphanedReason ||
				!strings.HasPrefix(ready.Message, tc.wantPinned) || !strings.HasSuffix(ready.Message, dormantGuidance) {
				t.Fatalf("Ready %+v, want False %s starting %q", ready, ExecFenceOrphanedReason, tc.wantPinned)
			}
		})
	}
	t.Run("unprovable absence is never inspected", func(t *testing.T) {
		r := newDormantRig(t, func(string) (int64, error) { return 0, errors.New("statfs failed") })
		calls := 0
		stubDormantRetired(t, func(context.Context) (bool, string) { calls++; return true, "" })
		fence, writer := r.wire(t, &fenceStatusCapture{})
		status := writeReadyReport(t, writer)
		ready, _ := condition(status, "Ready")
		if fence == nil || fence.Retired() || calls != 0 || ready.Reason != ExecFenceOrphanedReason {
			t.Fatalf("fence %+v, inspections %d, Ready %+v: want an uninspected orphan", fence, calls, ready)
		}
	})
}
