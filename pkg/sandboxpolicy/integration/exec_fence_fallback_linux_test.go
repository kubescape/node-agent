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
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// fakeExecFenceProbes proves absence and unsupported as given; sleeps never
// wait.
func fakeExecFenceProbes(absent bool, unsupported string) execFenceProbes {
	return execFenceProbes{
		graphAbsent: func() bool { return absent },
		unsupported: func() string { return unsupported },
		sleep:       func(context.Context, time.Duration) error { return nil },
		retryBound:  execFenceRetryBound,
	}
}

var errLiveIncarnation = errors.New("another fence incarnation is live")

// Each refused adoption is classified once, and an opened handle is closed
// without Arm. Only "nothing can hold exec" (no graph and no fence-* sibling,
// an unsupported node, a retired graph) runs the engine with Ready from it;
// a graph that exists but cannot be adopted is orphaned.
func TestExecFenceRefusalClassification(t *testing.T) {
	enrollment := errors.New("fence graph does not match independent enrollment")
	absent := fmt.Errorf("existing enrolled fence is absent: %w", unix.ENOENT)
	for _, tc := range []struct {
		name        string
		openErr     error
		registerErr error
		snapshot    rf.Snapshot
		absent      bool
		unsupported string
		want        execFenceFallback
		cause       string
		calls       []string
	}{
		{name: "not provisioned", openErr: absent, absent: true, want: execFenceUnavailable, cause: "not provisioned", calls: []string{"open"}},
		{name: "unsupported node", openErr: errors.New("exec restart fence requires a unified cgroup v2 host"), unsupported: "BPF LSM is not active",
			want: execFenceUnavailable, cause: "unsupported node: BPF LSM is not active", calls: []string{"open"}},
		{name: "unsupported wins over a leftover set", openErr: absent, unsupported: "no embedded exec restart fence for linux/arm64",
			want: execFenceUnavailable, cause: "unsupported node: no embedded exec restart fence for linux/arm64", calls: []string{"open"}},
		{name: "retired at register", registerErr: rf.ErrRetired, want: execFenceRetiredFallback, cause: "retired by a previous uninstall", calls: []string{"open", "register", "close"}},
		{name: "retired at open", openErr: fmt.Errorf("open: %w", rf.ErrRetired), absent: true, want: execFenceRetiredFallback, cause: "retired by a previous uninstall", calls: []string{"open"}},
		{name: "enrollment mismatch", openErr: enrollment, want: execFenceOrphaned, calls: []string{"open"}},
		{name: "graph present, register refused", registerErr: rf.ErrFenced, snapshot: rf.Snapshot{Owner: 9}, want: execFenceOrphaned,
			calls: []string{"open", "register", "snapshot", "close"}},
		{name: "absence not proven", openErr: absent, want: execFenceOrphaned, calls: []string{"open"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			m := newExecFenceManagerProbed(t.Context(), "root", "proc", "cgroup", func(context.Context, string) (execFenceStartup, error) {
				calls = append(calls, "open")
				if tc.openErr != nil {
					return nil, tc.openErr
				}
				return &startupFenceFake{calls: &calls, registerErr: tc.registerErr, snapshot: tc.snapshot}, nil
			}, fakeExecFenceProbes(tc.absent, tc.unsupported))
			if m.Adopted() || m.Refusal() == nil || m.kernel != nil {
				t.Fatalf("adopted %v refusal %v kernel %v", m.Adopted(), m.Refusal(), m.kernel)
			}
			got, cause := m.Fallback()
			if got != tc.want || cause != tc.cause || !got.runsEngine() {
				t.Fatalf("Fallback() = %v %q, want %v %q", got, cause, tc.want, tc.cause)
			}
			if !reflect.DeepEqual(calls, tc.calls) {
				t.Fatalf("calls %v, want %v (never armed)", calls, tc.calls)
			}
			if err := m.Close(); err != nil || !reflect.DeepEqual(calls, tc.calls) {
				t.Fatalf("Close() = %v, calls %v", err, calls)
			}
		})
	}
}

// Another live incarnation is retried with a bounded backoff (each handle
// closed without Arm), then adopted; one that outlasts the bound, or a
// cancelled context, ends as execFenceLiveIncarnation and NewService fails
// (wireExecFence), so kubelet restarts the agent.
func TestExecFenceLiveIncarnationRetry(t *testing.T) {
	for _, tc := range []struct {
		name     string
		liveFor  int // opens that see a live other incarnation
		sleepErr error
		want     execFenceFallback
		adopted  bool
		sleeps   []time.Duration
	}{
		{name: "adopted after retry", liveFor: 2, adopted: true, sleeps: []time.Duration{time.Second, 2 * time.Second}},
		{name: "bounded", liveFor: 1000, want: execFenceLiveIncarnation,
			sleeps: []time.Duration{1, 2, 4, 8, 8, 8, 8, 8, 8, 8}},
		{name: "context ends", liveFor: 1000, sleepErr: context.Canceled, want: execFenceLiveIncarnation, sleeps: []time.Duration{time.Second}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls, sleptLog []string
			var slept []time.Duration
			opens := 0
			probes := fakeExecFenceProbes(false, "")
			probes.sleep = func(_ context.Context, d time.Duration) error {
				slept = append(slept, d)
				sleptLog = append(sleptLog, "sleep")
				return tc.sleepErr
			}
			m := newExecFenceManagerProbed(t.Context(), "root", "proc", "cgroup", func(context.Context, string) (execFenceStartup, error) {
				opens++
				calls = append(calls, "open")
				if opens <= tc.liveFor {
					return &startupFenceFake{calls: &calls, registerErr: errLiveIncarnation, snapshot: rf.Snapshot{Owner: 4, LiveIncarnation: 4}}, nil
				}
				return &startupFenceFake{calls: &calls}, nil
			}, probes)
			if slices.Contains(calls, "arm") {
				t.Fatalf("armed while retrying: %v", calls)
			}
			want := tc.sleeps
			if tc.name == "bounded" {
				want = nil
				for _, s := range tc.sleeps {
					want = append(want, s*time.Second)
				}
			}
			if !reflect.DeepEqual(slept, want) {
				t.Fatalf("slept %v, want %v", slept, want)
			}
			if m.Adopted() != tc.adopted {
				t.Fatalf("adopted %v, refusal %v", m.Adopted(), m.Refusal())
			}
			_, _, controllerFence, err := wireExecFence(m, &fenceStatusCapture{})
			if tc.adopted {
				if err != nil || controllerFence == nil {
					t.Fatalf("adopted wiring: %v %v", controllerFence, err)
				}
				return
			}
			if got, _ := m.Fallback(); got != tc.want || got.runsEngine() {
				t.Fatalf("Fallback() = %v, want %v", got, tc.want)
			}
			if err == nil || !errors.Is(err, errLiveIncarnation) || controllerFence != nil {
				t.Fatalf("wiring after a live incarnation: %v %v; want an error", controllerFence, err)
			}
		})
	}
}

// Exec-policy statuses per fallback. The engine's Ready stands unless the
// graph is orphaned; nothing claims restart protection.
func TestExecFenceFallbackStatus(t *testing.T) {
	refusal := errors.New("adoption refused")
	for _, tc := range []struct {
		name        string
		fence       execFenceStatus
		readyStatus metav1.ConditionStatus
		readyReason string
		degraded    []string
		messagePart string
		appliedGen  int64
	}{
		{"not provisioned", fallbackFence{refusal: refusal, fallback: execFenceUnavailable, cause: "not provisioned"},
			metav1.ConditionTrue, "Reconciled", []string{ExecFenceUnavailableReason}, "not provisioned", 5},
		{"unsupported node", fallbackFence{refusal: refusal, fallback: execFenceUnavailable, cause: "unsupported node: BPF LSM is not active"},
			metav1.ConditionTrue, "Reconciled", []string{ExecFenceUnavailableReason}, "unsupported node", 5},
		{"retired", fallbackFence{refusal: fmt.Errorf("register: %w", rf.ErrRetired), fallback: execFenceRetiredFallback, cause: "retired by a previous uninstall"},
			metav1.ConditionTrue, "Reconciled", []string{ExecFenceRetiredReason, ExecFenceUnavailableReason}, "retired by a previous uninstall", 5},
		{"orphaned", fallbackFence{refusal: refusal, fallback: execFenceOrphaned},
			metav1.ConditionFalse, ExecFenceOrphanedReason, nil, "adoption refused", 0},
		{"orphaned then retired", fallbackFence{refusal: refusal, fallback: execFenceOrphaned, retired: true},
			metav1.ConditionTrue, "Reconciled", []string{ExecFenceRetiredReason, ExecFenceUnavailableReason}, "retired by uninstall", 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := &api.SandboxPolicyNodeStatus{Status: &api.NodeStatus{AppliedGeneration: 5, Conditions: []metav1.Condition{
				{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Reconciled"},
			}}}
			inner := &fenceStatusCapture{}
			if err := (execFenceStatusWriter{inner: inner, fence: tc.fence}).WriteStatus(context.Background(), report); err != nil {
				t.Fatal(err)
			}
			got := inner.last.Status
			ready, _ := condition(got, "Ready")
			if ready.Status != tc.readyStatus || ready.Reason != tc.readyReason || got.AppliedGeneration != tc.appliedGen {
				t.Fatalf("Ready %+v applied %d", ready, got.AppliedGeneration)
			}
			degraded, ok := condition(got, "Degraded")
			if tc.degraded == nil {
				if ok {
					t.Fatalf("unexpected Degraded %+v", degraded)
				}
				if !strings.Contains(ready.Message, tc.messagePart) {
					t.Fatalf("Ready message %q", ready.Message)
				}
				return
			}
			if !ok || degraded.Status != metav1.ConditionTrue || degraded.Reason != strings.Join(tc.degraded, ",") || !strings.Contains(degraded.Message, tc.messagePart) {
				t.Fatalf("Degraded %+v", degraded)
			}
			if strings.Contains(degraded.Message, "armed") || !strings.Contains(degraded.Message, "no restart protection") {
				t.Fatalf("Degraded message %q must not claim restart protection", degraded.Message)
			}
		})
	}
}

type fallbackFence struct {
	refusal  error
	fallback execFenceFallback
	cause    string
	retired  bool
}

func (f fallbackFence) Refusal() error                        { return f.refusal }
func (f fallbackFence) Snapshot() (rf.Snapshot, error)        { return rf.Snapshot{}, f.refusal }
func (f fallbackFence) Fallback() (execFenceFallback, string) { return f.fallback, f.cause }
func (f fallbackFence) Retired() bool                         { return f.retired || errors.Is(f.refusal, rf.ErrRetired) }

// Only an adopted fence coordinates the controller; any fallback leaves no
// controller ExecFence, so routes publish as in the default build.
func TestWireExecFenceControllerOnlyWhenAdopted(t *testing.T) {
	adopted := newExecFenceManagerProbed(t.Context(), "root", "proc", "cgroup", func(context.Context, string) (execFenceStartup, error) {
		return &startupFenceFake{calls: &[]string{}}, nil
	}, fakeExecFenceProbes(false, ""))
	for name, m := range map[string]*ExecFenceManager{
		"adopted": adopted,
		"not provisioned": newExecFenceManagerProbed(t.Context(), "root", "proc", "cgroup", func(context.Context, string) (execFenceStartup, error) {
			return nil, errors.New("absent")
		}, fakeExecFenceProbes(true, "")),
		"orphaned": newExecFenceManagerProbed(t.Context(), "root", "proc", "cgroup", func(context.Context, string) (execFenceStartup, error) {
			return nil, errors.New("enrollment")
		}, fakeExecFenceProbes(false, "")),
	} {
		inner := &fenceStatusCapture{}
		fence, writer, controllerFence, err := wireExecFence(m, inner)
		if err != nil || fence != m {
			t.Fatalf("%s: %v", name, err)
		}
		if w, ok := writer.(execFenceStatusWriter); !ok || w.inner != sandboxpolicy.StatusWriter(inner) || w.fence != execFenceStatus(m) {
			t.Fatalf("%s: writer %#v", name, writer)
		}
		if (controllerFence != nil) != (name == "adopted") {
			t.Fatalf("%s: controller fence %v", name, controllerFence)
		}
	}
}

// Absence needs proof: a missing parent or one without any fence-* entry.
func TestFenceSetsAbsent(t *testing.T) {
	dir := t.TempDir()
	if !fenceSetsAbsent(filepath.Join(dir, "missing")) || !fenceSetsAbsent(dir) {
		t.Fatal("missing or empty parent not absent")
	}
	if err := os.Mkdir(filepath.Join(dir, "kubescape-sandbox"), 0o700); err != nil {
		t.Fatal(err)
	}
	if !fenceSetsAbsent(dir) {
		t.Fatal("a non-fence entry is not a fence")
	}
	for _, name := range []string{"fence-v3-enrolled-v1_tmp", "fence-v3-enrolled-v1", "fence-v2"} {
		sub := t.TempDir()
		if err := os.Mkdir(filepath.Join(sub, name), 0o700); err != nil {
			t.Fatal(err)
		}
		if fenceSetsAbsent(sub) {
			t.Fatalf("%s counted as absent", name)
		}
	}
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if fenceSetsAbsent(file) {
		t.Fatal("a read error proved absence")
	}
}

// Unsupported needs positive evidence: an inactive BPF LSM is; an unreadable
// lsm list or cgroup mount is not.
func TestExecFenceNodeUnsupported(t *testing.T) {
	host := t.TempDir()
	if runtime.GOARCH != "amd64" {
		if !strings.Contains(execFenceNodeUnsupported(host), runtime.GOARCH) {
			t.Fatal("no fence object is not unsupported")
		}
		return
	}
	if got := execFenceNodeUnsupported(host); got != "" {
		t.Fatalf("nothing readable: %q", got)
	}
	lsm := filepath.Join(host, "sys/kernel/security/lsm")
	if err := os.MkdirAll(filepath.Dir(lsm), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lsm, []byte("lockdown,capability,bpf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := execFenceNodeUnsupported(host); got != "" {
		t.Fatalf("bpf active: %q", got)
	}
	if err := os.WriteFile(lsm, []byte("lockdown,capability,selinux\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := execFenceNodeUnsupported(host); got != "BPF LSM is not active" {
		t.Fatalf("bpf inactive: %q", got)
	}
	// A cgroup path that is not cgroup2 (a tmp directory).
	if err := os.WriteFile(lsm, []byte("bpf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(host, "sys/fs/cgroup"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := execFenceNodeUnsupported(host); got != "the host is not on unified cgroup v2" {
		t.Fatalf("non-cgroup2 mount: %q", got)
	}
}

// Close of a service whose product engine ran without the fence writes the
// default build's withdrawn AgentStopping, never arms and never claims
// fencing, for every engine-running fallback.
func TestServiceCloseWithoutAdoptedFenceReportsWithdrawn(t *testing.T) {
	for name, probes := range map[string]execFenceProbes{
		"not provisioned": fakeExecFenceProbes(true, ""),
		"unsupported":     fakeExecFenceProbes(false, "BPF LSM is not active"),
		"orphaned":        fakeExecFenceProbes(false, ""),
	} {
		t.Run(name, func(t *testing.T) {
			s, _, writer, calls := fencedStopService(t, rf.Snapshot{Owner: 17}, nil)
			*calls = nil
			s.execFence = newExecFenceManagerProbed(t.Context(), "root", "proc", "cgroup", func(context.Context, string) (execFenceStartup, error) {
				return nil, errors.New("refused")
			}, probes)
			if err := s.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			if slices.Contains(*calls, "arm") {
				t.Fatalf("calls %v", *calls)
			}
			var stops []metav1.Condition
			for _, w := range writer.snapshot() {
				if c := w.conditions[0]; c.Reason == sandboxpolicy.AgentStoppingReason || c.Reason == sandboxpolicy.AgentStoppingUnconfirmedReason {
					stops = append(stops, c)
				}
			}
			if len(stops) != 1 || stops[0].Reason != sandboxpolicy.AgentStoppingReason || stops[0].Message != "node-agent is stopping; enforcement is withdrawn until it restarts" {
				t.Fatalf("stop reports %+v, want withdrawn", stops)
			}
		})
	}
}
