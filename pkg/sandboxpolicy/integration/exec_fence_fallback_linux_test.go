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

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/retirement"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// fakeExecFenceProbes proves absence and unsupported as given; sleeps never
// wait.
func fakeExecFenceProbes(absent bool, unsupported string) execFenceProbes {
	return execFenceProbes{
		graphAbsent: func() (bool, string) { return absent, "" },
		unsupported: func() string { return unsupported },
		sleep:       func(context.Context, time.Duration) error { return nil },
		retryBound:  execFenceRetryBound,
	}
}

var errLiveIncarnation = errors.New("another fence incarnation is live")

// Each refused adoption is classified once, and an opened handle is closed
// without Arm. Only "nothing can hold exec" (a retired graph, or no graph and
// no fence-* sibling, the cause naming an unsupported node when there is one)
// runs the engine with Ready from it; any present fence-* entry, also on a
// node that probes unsupported, is orphaned.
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
		{name: "unsupported node", openErr: errors.New("exec restart fence requires a unified cgroup v2 host"), absent: true, unsupported: "BPF LSM is not active",
			want: execFenceUnavailable, cause: "unsupported node: BPF LSM is not active", calls: []string{"open"}},
		{name: "a leftover set wins over unsupported", openErr: absent, unsupported: "no embedded exec restart fence for linux/arm64",
			want: execFenceOrphaned, calls: []string{"open"}},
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
// closed without Arm), then adopted; one that outlasts the bound ends as
// execFenceLiveIncarnation and NewService fails (wireExecFence), so kubelet
// restarts the agent. A context that ends during the retry is the refusal
// itself (no fallback class), and NewService returns it.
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
		{name: "context ends", liveFor: 1000, sleepErr: context.Canceled, want: execFenceNoFallback, sleeps: []time.Duration{time.Second}},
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
			wantErr := errLiveIncarnation
			if tc.sleepErr != nil {
				wantErr = tc.sleepErr
				if m.Refusal() != tc.sleepErr {
					t.Fatalf("refusal %v, want exactly the context error", m.Refusal())
				}
			}
			if err == nil || !errors.Is(err, wantErr) || controllerFence != nil {
				t.Fatalf("wiring after a live incarnation: %v %v; want %v", controllerFence, err, wantErr)
			}
		})
	}
}

// A context that ends after a retry wait, seen by the next open (which may
// refuse only because of it) or after the retry bound, is the refusal
// itself: no fallback class, so NewService returns it and never builds the
// product engine, even when the fence parent is absent or orphaned.
func TestExecFenceContextEndsAfterRetryWait(t *testing.T) {
	for _, tc := range []struct {
		name    string
		liveFor int
		bound   time.Duration
	}{
		{name: "open refused by the canceled context", liveFor: 1, bound: execFenceRetryBound},
		{name: "retry bound reached", liveFor: 1000, bound: time.Second},
	} {
		for _, absent := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s absent=%v", tc.name, absent), func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				probes := fakeExecFenceProbes(absent, "")
				probes.retryBound = tc.bound
				probes.sleep = func(context.Context, time.Duration) error { cancel(); return nil }
				var calls []string
				opens := 0
				m := newExecFenceManagerProbed(ctx, "root", "proc", "cgroup", func(ctx context.Context, _ string) (execFenceStartup, error) {
					opens++
					calls = append(calls, "open")
					if opens <= tc.liveFor {
						return &startupFenceFake{calls: &calls, registerErr: errLiveIncarnation, snapshot: rf.Snapshot{Owner: 4, LiveIncarnation: 4}}, nil
					}
					return nil, fmt.Errorf("open: %w", ctx.Err())
				}, probes)
				if slices.Contains(calls, "arm") {
					t.Fatalf("armed: %v", calls)
				}
				if m.Adopted() || !errors.Is(m.Refusal(), context.Canceled) {
					t.Fatalf("adopted %v refusal %v; want the context error", m.Adopted(), m.Refusal())
				}
				if got, cause := m.Fallback(); got != execFenceNoFallback || cause != "" {
					t.Fatalf("Fallback() = %v %q, want none", got, cause)
				}
				built := false
				if _, _, controllerFence, err := wireExecFence(m, &fenceStatusCapture{}); !errors.Is(err, context.Canceled) || controllerFence != nil {
					t.Fatalf("wiring: %v %v; want the context error", controllerFence, err)
				}
				stubExecFenceGate(t, sandboxpolicy.ExecFenceGate{Active: true})
				if _, err := productEngine(m, func(error) {}, func() (igbackend.FullEngine, error) { built = true; return nil, nil }); err != nil || built {
					t.Fatalf("productEngine built %v, err %v", built, err)
				}
			})
		}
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
			metav1.ConditionFalse, ExecFenceOrphanedReason, []string{ExecFenceOrphanedReason}, "keeps denying exec in the Strict pods", 0},
		{"unclassified", fenceStatusProbe{refusal: refusal},
			metav1.ConditionFalse, ExecFenceOrphanedReason, []string{ExecFenceOrphanedReason}, "keeps denying exec in the Strict pods", 0},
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
			if tc.readyStatus == metav1.ConditionFalse {
				if !strings.Contains(ready.Message, tc.messagePart) {
					t.Fatalf("Ready message %q", ready.Message)
				}
				return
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
// controller ExecFence, so routes publish as with a dormant fence.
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
	isBPFFS := func(string) (int64, error) { return unix.BPF_FS_MAGIC, nil }
	absent := func(parent string) bool { a, _ := fenceSetsAbsent(parent, isBPFFS); return a }
	dir := t.TempDir()
	if !absent(filepath.Join(dir, "missing", "deeper")) || !absent(dir) {
		t.Fatal("missing or empty parent on bpffs not absent")
	}
	if err := os.Mkdir(filepath.Join(dir, "kubescape-sandbox"), 0o700); err != nil {
		t.Fatal(err)
	}
	if !absent(dir) {
		t.Fatal("a non-fence entry is not a fence")
	}
	for _, name := range []string{"fence-v3-enrolled-v1_tmp", "fence-v3-enrolled-v1", "fence-v2"} {
		sub := t.TempDir()
		if err := os.Mkdir(filepath.Join(sub, name), 0o700); err != nil {
			t.Fatal(err)
		}
		if absent(sub) {
			t.Fatalf("%s counted as absent", name)
		}
	}
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if absent(file) {
		t.Fatal("a read error proved absence")
	}
}

// A missing fence proves nothing unless the deepest existing ancestor is the
// host bpffs.
func TestFenceSetsAbsentRequiresBPFFS(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "kubescape")
	var asked string
	tmpfs := func(p string) (int64, error) { asked = p; return unix.TMPFS_MAGIC, nil }
	if a, why := fenceSetsAbsent(missing, tmpfs); a || !strings.Contains(why, "bpffs") || asked != dir {
		t.Fatalf("non-bpffs root: absent=%v why=%q asked=%q", a, why, asked)
	}
	if a, why := fenceSetsAbsent(dir, tmpfs); a || why == "" {
		t.Fatalf("empty existing non-bpffs parent: absent=%v why=%q", a, why)
	}
	failing := func(string) (int64, error) { return 0, errors.New("boom") }
	if a, why := fenceSetsAbsent(missing, failing); a || !strings.Contains(why, "boom") {
		t.Fatalf("statfs error: absent=%v why=%q", a, why)
	}
	// Classification: orphaned, with the cause, when bpffs is unverified.
	probes := fakeExecFenceProbes(true, "")
	probes.graphAbsent = func() (bool, string) { return fenceSetsAbsent(missing, tmpfs) }
	if class, cause := classifyExecFenceRefusal(errors.New("refused"), probes); class != execFenceOrphaned || !strings.Contains(cause, "bpffs") {
		t.Fatalf("class=%v cause=%q", class, cause)
	}
	probes.graphAbsent = func() (bool, string) {
		return fenceSetsAbsent(missing, func(string) (int64, error) { return unix.BPF_FS_MAGIC, nil })
	}
	if class, cause := classifyExecFenceRefusal(errors.New("refused"), probes); class != execFenceUnavailable || cause != "not provisioned" {
		t.Fatalf("class=%v cause=%q", class, cause)
	}
}

// The unsupported cause (consulted only once absence is proven): no fence
// object, BPF LSM not active per igbackend.CheckNodeBPFLSM (also when the lsm
// list is unreadable), or a cgroup mount that is not cgroup2. An unreadable
// cgroup mount names nothing.
func TestExecFenceNodeUnsupported(t *testing.T) {
	stubExecFenceKernelAdmit(t, nil)
	host := t.TempDir()
	// An architecture IG embeds no fence object for (not amd64 or arm64).
	if _, err := rf.Object(); err != nil {
		if !strings.Contains(execFenceNodeUnsupported(host), runtime.GOARCH) {
			t.Fatal("no fence object is not unsupported")
		}
		return
	}
	if got := execFenceNodeUnsupported(host); !strings.Contains(got, "securityfs not mounted") {
		t.Fatalf("no lsm list: %q", got)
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
	if got := execFenceNodeUnsupported(host); !strings.Contains(got, "BPF LSM is not active") {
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

// stubExecFenceKernelAdmit replaces IG's kernel admission for one test.
func stubExecFenceKernelAdmit(t *testing.T, err error) {
	t.Helper()
	saved := execFenceKernelAdmit
	execFenceKernelAdmit = func() (fullruntime.KernelIdentity, error) { return fullruntime.KernelIdentity{}, err }
	t.Cleanup(func() { execFenceKernelAdmit = saved })
}

// IG's min-release refusal (arm64 below 6.0, or an unparseable release) is
// the unsupported cause, before the BPF LSM check; any other admission
// failure is not.
func TestExecFenceNodeUnsupportedReleaseFloor(t *testing.T) {
	if _, err := rf.Object(); err != nil {
		t.Skipf("%s has no fence object", runtime.GOARCH)
	}
	host := t.TempDir()
	lsm := filepath.Join(host, "sys/kernel/security/lsm")
	if err := os.MkdirAll(filepath.Dir(lsm), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lsm, []byte("bpf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"arm64 5.15", &fullruntime.KernelCheckError{Check: fullruntime.KernelCheckMinRelease, Err: errors.New("kernel 5.15.0-1051-aws is older than 6.0, the oldest arm64 kernel with BPF trampolines (BPF LSM)")}, "older than 6.0"},
		{"unparseable release", &fullruntime.KernelCheckError{Check: fullruntime.KernelCheckMinRelease, Err: errors.New(`kernel release "linux-aws" has no major.minor version; arm64 needs 6.0 or newer`)}, "no major.minor version"},
		{"other check", &fullruntime.KernelCheckError{Check: fullruntime.KernelCheckBTF, Err: errors.New("kernel BTF: missing")}, ""},
		{"admitted", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubExecFenceKernelAdmit(t, tc.err)
			got := execFenceNodeUnsupported(host)
			if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// Close of a service whose product engine ran without the fence writes the
// withdrawn AgentStopping, never arms and never claims
// fencing, for every engine-running fallback. With an orphaned graph (not
// retired by this agent) the message adds that it keeps denying.
func TestServiceCloseWithoutAdoptedFenceReportsWithdrawn(t *testing.T) {
	withdrawn := "node-agent is stopping; enforcement is withdrawn until it restarts"
	for _, tc := range []struct {
		name    string
		probes  execFenceProbes
		retire  bool
		message string
	}{
		{"not provisioned", fakeExecFenceProbes(true, ""), false, withdrawn},
		{"unsupported", fakeExecFenceProbes(true, "BPF LSM is not active"), false, withdrawn},
		{"orphaned", fakeExecFenceProbes(false, ""), false, withdrawn + "; " + execFenceOrphanedStopNote},
		{"orphaned, retired by this agent", fakeExecFenceProbes(false, ""), true, withdrawn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, writer, calls := fencedStopService(t, rf.Snapshot{Owner: 17}, nil)
			*calls = nil
			s.execFence = newExecFenceManagerProbed(t.Context(), "root", "proc", "cgroup", func(context.Context, string) (execFenceStartup, error) {
				return nil, errors.New("refused")
			}, tc.probes)
			if tc.retire {
				if _, err := s.execFence.RetireByOwner(t.Context(), func(context.Context, func(context.Context) error) (retirement.Receipt, error) {
					return retirement.Receipt{}, nil
				}, nil); err != nil {
					t.Fatal(err)
				}
			}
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
			if len(stops) != 1 || stops[0].Reason != sandboxpolicy.AgentStoppingReason || stops[0].Message != tc.message {
				t.Fatalf("stop reports %+v, want withdrawn", stops)
			}
		})
	}
}

// guardRecorder records the native fence handoff.
type guardRecorder struct {
	calls []string
}

func (g *guardRecorder) AttestFenceGeneration(context.Context, sandboxpolicy.Binding, string) (uint64, error) {
	return 0, nil
}
func (g *guardRecorder) SetNativeChangeGuard(igbackend.NativeChangeGuard) error {
	g.calls = append(g.calls, "guard")
	return nil
}

// Only an adopted fence gets the backend's attester and becomes its native
// change guard (active fence); a fallback manager gets neither, and a dormant
// fence never does.
func TestGuardNativeChangesOnlyWhenAdopted(t *testing.T) {
	for _, active := range []bool{false, true} {
		t.Run(fmt.Sprintf("active=%v", active), func(t *testing.T) {
			stubExecFenceGate(t, sandboxpolicy.ExecFenceGate{Active: active})
			guardNativeChangesByAdoption(t, active)
		})
	}
}

func guardNativeChangesByAdoption(t *testing.T, active bool) {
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
		g := &guardRecorder{}
		if err := guardNativeChanges(m, g); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		m.mu.Lock()
		attester := m.attester
		m.mu.Unlock()
		want := active && name == "adopted"
		if (len(g.calls) == 1) != want || (attester != nil) != want {
			t.Fatalf("%s: guard calls %v, attester %v; want set %v", name, g.calls, attester, want)
		}
	}
}

// The refresh snapshots bindings with the fence census only for an adopted
// fence; a fallback manager snapshots as a dormant fence.
func TestRefreshBindingSnapshotByAdoption(t *testing.T) {
	for name, adopt := range map[string]bool{"adopted": true, "fallback": false} {
		t.Run(name, func(t *testing.T) {
			var used []string
			oldFence, oldPlain := snapshotSelectedFenceBindings, snapshotSelectedBindings
			snapshotSelectedFenceBindings = func(context.Context, kubernetes.Interface, *containercollection.ContainerCollection, string, func(sandboxpolicy.Binding) bool, *prestartView) (FenceBindingCensus, error) {
				used = append(used, "census")
				return FenceBindingCensus{}, nil
			}
			snapshotSelectedBindings = func(context.Context, kubernetes.Interface, *containercollection.ContainerCollection, string, func(sandboxpolicy.Binding) bool, *prestartView) ([]sandboxpolicy.Binding, error) {
				used = append(used, "plain")
				return nil, nil
			}
			t.Cleanup(func() { snapshotSelectedFenceBindings, snapshotSelectedBindings = oldFence, oldPlain })
			s, _ := testService(t)
			s.snapshot = nil
			s.execFence = newExecFenceManagerProbed(t.Context(), "root", "proc", "cgroup", func(context.Context, string) (execFenceStartup, error) {
				if adopt {
					return &startupFenceFake{calls: &[]string{}}, nil
				}
				return nil, errors.New("absent")
			}, fakeExecFenceProbes(true, ""))
			s.refresh(t.Context())
			want := "plain"
			if adopt {
				want = "census"
			}
			if len(used) == 0 || slices.ContainsFunc(used, func(u string) bool { return u != want }) {
				t.Fatalf("snapshots %v, want only %s", used, want)
			}
		})
	}
}
