package igbackend

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime/local"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/fake"
	orasoci "oras.land/oras-go/v2/content/oci"
)

// switchE2E runs the production controller on the shared product engine for
// the live exec mode switch kernel tests (SUB-10615) on a disposable
// containerd guest. Pods are created with pods.sh (IG_EXEC_E2E_PODS) and
// selected by every policy of namespace rc, as discovery does without the
// fence census (snapshotBindings). Opt-in, root, BPF LSM; see
// docs/features/sandbox-policy-kernel-e2e.md.
type switchE2E struct {
	t          *testing.T
	ctx        context.Context
	profile    *fullruntime.SharedProfile
	engine     *SharedEngine
	source     *ContainerdFullSource
	full       *FullBackend
	sections   *sandboxpolicy.SectionBackend
	controller *sandboxpolicy.Controller
	policies   dynamic.ResourceInterface
	writer     *e2eStatusWriter
	verdicts   *e2eReceiver
	podsScript string
	// decodeErrors counts verdicts the backend failed to decode
	// (ErrVerdictDecode).
	decodeErrors atomic.Int64

	mu       sync.Mutex
	pods     map[string]sandboxpolicy.Binding
	ids      map[string]string // pod name -> container ID this run created
	failures []string
}

func newSwitchE2E(t *testing.T, ctx context.Context) *switchE2E {
	h := &switchE2E{t: t, ctx: ctx, verdicts: &e2eReceiver{}, podsScript: os.Getenv("IG_EXEC_E2E_PODS"), pods: map[string]sandboxpolicy.Binding{}, ids: map[string]string{}}
	store, err := orasoci.New(os.Getenv("IG_EXEC_E2E_LAYOUT"))
	require.NoError(t, err)
	for _, pin := range fullruntime.SharedProductImages() {
		if pin.Image == os.Getenv("IG_EXEC_E2E_IMAGE") {
			h.profile = &pin.SharedProfile
			require.Equal(t, productLayoutManifest(t, store, pin.Image), os.Getenv("IG_EXEC_E2E_DIGEST"))
		}
	}
	require.NotNil(t, h.profile)
	rt := local.New()
	require.NoError(t, rt.Init(nil))
	h.engine, err = NewSharedProductEngine(ctx, rt, SharedProductConfig{
		Image: SharedProductImage{Image: os.Getenv("IG_EXEC_E2E_IMAGE"), ManifestDigest: os.Getenv("IG_EXEC_E2E_DIGEST"), Profile: h.profile},
		Store: store, ContainerdAddress: "/run/containerd/containerd.sock", ImageProcRoot: "/proc", ImageHostRoot: "/",
	}, func(err error) { t.Logf("engine report: %v", err) })
	require.NoError(t, err)
	source, err := NewContainerdFullSource("/run/containerd/containerd.sock", "/", "/proc", "/sys/fs/cgroup", ImageIndexLimits{})
	require.NoError(t, err)
	h.source = source
	h.full, err = NewFull(h.engine, &e2eSource{inner: source}, h.verdicts, func(err error) {
		if errors.Is(err, ErrVerdictDecode) {
			h.decodeErrors.Add(1)
		}
		t.Logf("backend report: %v", err)
	})
	require.NoError(t, err)
	// Registered first, so it runs after the pods' removal.
	t.Cleanup(func() {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), time.Minute)
		defer closeCancel()
		closeSwitchE2E(closeCtx, t.Errorf, h.full, source, rt)
	})
	h.sections, err = sandboxpolicy.NewSectionBackend(h.full, nil, nil)
	require.NoError(t, err)
	client := fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		sandboxpolicy.PolicyGVR: "SandboxPolicyList", sandboxpolicy.ClusterPolicyGVR: "ClusterSandboxPolicyList",
		sandboxpolicy.ClassesGVR: "SandboxPolicyClassesList", sandboxpolicy.NodeStatusGVR: "SandboxPolicyNodeStatusList"})
	h.policies = client.Resource(sandboxpolicy.PolicyGVR).Namespace("rc")
	h.writer = &e2eStatusWriter{reports: map[string]*api.SandboxPolicyNodeStatus{}}
	// noExecs: a sources policy's profiles resolve no exec rule.
	h.controller, err = sandboxpolicy.NewController(client, h.sections, noExecs{}, h.writer, sandboxpolicy.Options{Node: api.NodeReference{Name: "node", UID: "node-uid"}, AgentNamespace: "agent", ExecHoldGrace: 2 * time.Minute})
	require.NoError(t, err)
	return h
}

// createPod starts pods.sh pod slot-<name> (serve) and adds it to the
// snapshot; its removal is registered first.
func (h *switchE2E) createPod(name string) sandboxpolicy.Binding {
	t := h.t
	out, err := exec.Command(h.podsScript, "create", name, "serve").Output()
	require.NoError(t, err, "create %s", name)
	id := strings.TrimSpace(string(out))
	require.True(t, fullContainerID(id), "create %s: %q", name, id)
	// Registered only once this run created the pod, and by its container
	// ID: a failed create never removes another run's pod of the same name.
	h.mu.Lock()
	h.ids[name] = id
	h.mu.Unlock()
	t.Cleanup(func() {
		if err := h.removePod(name); err != nil {
			t.Errorf("cleanup: remove %s (container %s): %v", name, id, err)
		}
	})
	b := e2eBinding(t, h.ctx, h.source, id)
	b.ContainerName, b.PodUID, b.Namespace, b.PodName, b.Kind = "c", types.UID("uid-slot-"+name), "rc", "slot-"+name, "regular"
	b.PodLabels, b.NamespaceLabels = map[string]string{"app": "e2e"}, map[string]string{}
	h.mu.Lock()
	h.pods[name] = b
	h.mu.Unlock()
	return b
}

// removePod drops the pod from the snapshot and removes the pod this run
// created under that name. The container ID is kept until the removal
// succeeds, so the cleanup retries a failed removal; after a success later
// calls do nothing.
func (h *switchE2E) removePod(name string) error {
	h.mu.Lock()
	delete(h.pods, name)
	id, ok := h.ids[name]
	h.mu.Unlock()
	if !ok {
		return nil
	}
	out, err := exec.Command(h.podsScript, "remove-container", id).CombinedOutput()
	h.t.Logf("remove %s: %v %s", name, err, strings.TrimSpace(string(out)))
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	h.mu.Lock()
	delete(h.ids, name)
	h.mu.Unlock()
	return nil
}

// e2eBinding is the runtime identity of a running container: init PID,
// cgroup and mount namespace.
func e2eBinding(t *testing.T, ctx context.Context, source *ContainerdFullSource, id string) sandboxpolicy.Binding {
	evidence, err := source.source.Evidence(ctx, id)
	require.NoError(t, err)
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", evidence.PID))
	require.NoError(t, err)
	var cg string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "0::") {
			cg = strings.TrimPrefix(line, "0::")
		}
	}
	var cgroup, mountns unix.Stat_t
	require.NoError(t, unix.Stat("/sys/fs/cgroup"+cg, &cgroup))
	require.NoError(t, unix.Stat(fmt.Sprintf("/proc/%d/ns/mnt", evidence.PID), &mountns))
	return sandboxpolicy.Binding{Runtime: "containerd", ContainerID: id, PID: evidence.PID, CgroupID: cgroup.Ino, CgroupPath: cg, MountNamespace: mountns.Ino}
}

// refresh runs one controller refresh over the current pods, selected on
// their API metadata.
func (h *switchE2E) refresh(label string) error {
	err := h.controller.Refresh(h.ctx, func(_ context.Context, selected func(sandboxpolicy.Binding) bool) ([]sandboxpolicy.Binding, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		var out []sandboxpolicy.Binding
		for _, b := range h.pods {
			metadata := sandboxpolicy.Binding{PodUID: b.PodUID, Namespace: b.Namespace, PodName: b.PodName, ContainerName: b.ContainerName, Kind: b.Kind, PodLabels: b.PodLabels, NamespaceLabels: b.NamespaceLabels}
			if selected(metadata) {
				out = append(out, b)
			}
		}
		return out, nil
	})
	h.t.Logf("REFRESH %s: err=%.400v", label, err)
	return err
}

// policy is SandboxPolicy name (UID uid, generation) in mode m: deny
// /tmp/x/true, allow the rest, every container of namespace rc.
func (h *switchE2E) policy(name, uid string, m api.PolicyMode, generation int64) *unstructured.Unstructured {
	p := &api.SandboxPolicy{TypeMeta: metav1.TypeMeta{APIVersion: api.SchemeGroupVersion.String(), Kind: "SandboxPolicy"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "rc", UID: types.UID(uid), Generation: generation},
		Spec: api.SandboxPolicySpec{PolicySpec: api.PolicySpec{Containers: []string{"*"}, Mode: m,
			Exec: &api.ExecSection{Default: api.ActionAllow, Rules: []api.ExecRule{{Rule: api.Rule{Name: "deny-x", Action: api.ActionDeny}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/tmp/x/true"}}}}}}}}}
	raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(p)
	require.NoError(h.t, err)
	return &unstructured.Unstructured{Object: raw}
}

func (h *switchE2E) create(name, uid string, m api.PolicyMode) {
	_, err := h.policies.Create(h.ctx, h.policy(name, uid, m, 1), metav1.CreateOptions{})
	require.NoError(h.t, err)
}

// edit changes the policy's mode in place (same UID, the given generation).
func (h *switchE2E) edit(name, uid string, m api.PolicyMode, generation int64) {
	_, err := h.policies.Update(h.ctx, h.policy(name, uid, m, generation), metav1.UpdateOptions{})
	require.NoError(h.t, err)
}

func (h *switchE2E) delete(name string) {
	require.NoError(h.t, h.policies.Delete(h.ctx, name, metav1.DeleteOptions{}))
}

func (h *switchE2E) fail(format string, args ...any) {
	h.mu.Lock()
	h.failures = append(h.failures, fmt.Sprintf(format, args...))
	h.mu.Unlock()
	h.t.Logf("MISMATCH "+format, args...)
}

func (h *switchE2E) done() {
	h.mu.Lock()
	defer h.mu.Unlock()
	require.Empty(h.t, h.failures)
}

// closeSwitchE2E closes the backend, the source and the runtime, and reports
// every failure with errorf. Every step runs after a failure. FullBackend.Close
// closes the engine too, or reports why it did not.
func closeSwitchE2E(ctx context.Context, errorf func(string, ...any), full interface{ Close(context.Context) error }, source, rt interface{ Close() error }) {
	if err := full.Close(ctx); err != nil {
		errorf("backend close: %v", err)
	}
	if err := source.Close(); err != nil {
		errorf("source close: %v", err)
	}
	if err := rt.Close(); err != nil {
		errorf("runtime close: %v", err)
	}
}

// ready checks the policy's Ready condition, and that it was written for
// generation: a stale condition of an earlier generation does not count.
func (h *switchE2E) ready(label, uid string, want metav1.ConditionStatus, reason string, generation int64) {
	c, ok := h.writer.ready(uid)
	h.t.Logf("READY %s %s: %s %s gen %d %.300q", label, uid, c.Status, c.Reason, c.ObservedGeneration, c.Message)
	if !ok || c.Status != want || (reason != "" && c.Reason != reason) || c.ObservedGeneration != generation {
		h.fail("%s: %s Ready %s/%s gen %d, want %s/%s gen %d", label, uid, c.Status, c.Reason, c.ObservedGeneration, want, reason, generation)
	}
}

// probe runs the denied and the allowed path once in the pod ("go"). want is
// "enforce" (denied, deny verdict) or "audit" (runs, would-deny verdict);
// the verdict must be attributed to policy uid at generation.
func (h *switchE2E) probe(pod sandboxpolicy.Binding, label, want, uid string, generation int64) {
	mark := h.verdicts.count()
	before, _ := os.ReadFile(fmt.Sprintf("/proc/%d/root/tmp/result", pod.PID))
	require.NoError(h.t, e2eSend(h.ctx, pod.PID, "go"))
	var out string
	for range 200 {
		data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/root/tmp/result", pod.PID))
		if out = strings.TrimPrefix(string(data), string(before)); strings.Count(out, "\n") >= 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	got := h.waitVerdict(mark, pod.CgroupID, func(v sandboxpolicy.Verdict) bool { return v.Verdict == api.ActionDeny || v.WouldDeny })
	desc := "no verdict"
	if got != nil {
		desc = fmt.Sprintf("verdict %s would_deny=%v policy %s/%d", got.Verdict, got.WouldDeny, got.Policy.UID, got.Policy.Generation)
	}
	h.t.Logf("EXEC %s: %q %s", label, out, desc)
	denied := !strings.Contains(out, "deny rc=0")
	if !strings.Contains(out, "allow rc=0") {
		h.fail("%s: allowed path refused: %q", label, out)
	}
	switch want {
	case "enforce":
		if !denied || got == nil || got.Verdict != api.ActionDeny {
			h.fail("%s: not enforced (Strict): %q, %s", label, out, desc)
		}
	case "audit":
		if denied || got == nil || !got.WouldDeny {
			h.fail("%s: not audited: %q, %s", label, out, desc)
		}
	}
	if got != nil && (string(got.Policy.UID) != uid || got.Policy.Generation != generation) {
		h.fail("%s: verdict attributed to %s/%d, want %s/%d", label, got.Policy.UID, got.Policy.Generation, uid, generation)
	}
}

// waitVerdict waits up to 3 s for a verdict on /tmp/x/true in cgroup that
// match accepts, among those reported from mark on.
func (h *switchE2E) waitVerdict(mark int, cgroup uint64, match func(sandboxpolicy.Verdict) bool) *sandboxpolicy.Verdict {
	for range 60 {
		for _, v := range h.verdicts.since(mark) {
			if v.TargetPath == "/tmp/x/true" && v.CgroupID == cgroup && match(v) {
				return &v
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return nil
}

// waitLine waits up to timeout for a line of the pod's /tmp/result that
// starts with prefix, and returns it.
func waitLine(pod sandboxpolicy.Binding, prefix string, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	for {
		data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/root/tmp/result", pod.PID))
		for line := range strings.SplitSeq(string(data), "\n") {
			if strings.HasPrefix(line, prefix) {
				return line, nil
			}
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("no %q line in %s: %q", prefix, timeout, data)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// switchE2EEnabled reports the common opt-in: a disposable guest with
// pods.sh.
func switchE2EEnabled() bool {
	return os.Getenv("IG_EXEC_E2E") == "1" && os.Getenv("IG_EXEC_E2E_PODS") != ""
}

// TestExecSwitchDrainE2EKernel: the Strict -> Audit switch of a route with a
// task blocked inside its exec (SUB-10615 drain-then-flip). The task holds
// the claim IG's bprm_check_security took until bprm_execve returns, so the
// class-change commit finds the route busy:
//
//   - ptrace: the pod's "hold" child, seized by the test with
//     PTRACE_O_TRACEEXEC, is stopped at its exec event (inside bprm_execve).
//   - fuse: a child execs a file on a FUSE mount (holdFS) whose program
//     header read is held.
//
// Expected while it is held: a refresh whose publication time ends before the
// drain timeout is refused as ExecModeSwitching, proven not committed
// (ErrSharedRevisionNotCommitted) with nothing pending; each later one is
// refused with
// ExecModeSwitchDraining (wrapping IG's ErrSharedRevisionDraining), Ready
// False with that reason, and the last-good Strict route still enforced
// (EPERM, deny verdict of generation 1). Once released (and the exec
// finished), the next refresh commits the switch: Ready True, would-deny
// verdicts of generation 2.
//
// Environment: IG_EXEC_E2E=1, IG_EXEC_E2E_PODS, IG_EXEC_E2E_DRAIN_CASE
// (ptrace | fuse); layout, image and digest as in
// TestExecRootContractE2EKernel.
func TestExecSwitchDrainE2EKernel(t *testing.T) {
	how := os.Getenv("IG_EXEC_E2E_DRAIN_CASE")
	if !switchE2EEnabled() || how == "" {
		t.Skip("explicit disposable containerd guest opt-in required")
	}
	require.Contains(t, []string{"ptrace", "fuse"}, how)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	h := newSwitchE2E(t, ctx)
	pod := h.createPod("drain-" + how)
	h.create("drain", "uid-drain", api.ModeEnforce)
	require.NoError(t, h.refresh("bind"))
	h.ready("bind", "uid-drain", metav1.ConditionTrue, "", 1)
	h.probe(pod, "bind", "enforce", "uid-drain", 1)
	require.True(t, h.sections.ExecModeSwitchSupported(), "the product image must advertise the class change")

	var release func() error
	switch how {
	case "ptrace":
		release = holdByPtrace(t, ctx, pod.PID)
	case "fuse":
		release = holdByFUSE(t, ctx, pod)
	}
	h.edit("drain", "uid-drain", api.ModeAudit, 2)
	// The publication's time ends inside IG's drain wait: IG proves the
	// revision not committed, so nothing stays pending.
	timeout := h.full.operationTimeout
	h.full.operationTimeout = SharedRevisionDrainTimeout / 3
	err := h.refresh("cut short")
	h.full.operationTimeout = timeout
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, fullruntime.ErrSharedRevisionNotCommitted) || errors.Is(err, sandboxpolicy.ErrPublicationPending) {
		h.fail("cut short: refresh error %v, want the deadline, not committed and nothing pending", err)
	}
	h.ready("cut short", "uid-drain", metav1.ConditionFalse, sandboxpolicy.ExecModeSwitching, 2)
	h.probe(pod, "cut short", "enforce", "uid-drain", 1)
	for i := 1; i <= 2; i++ {
		label := fmt.Sprintf("held %d", i)
		start := time.Now()
		err := h.refresh(label)
		t.Logf("DRAIN %s: refresh took %s", label, time.Since(start).Round(time.Millisecond))
		var draining *sandboxpolicy.ExecModeSwitchDrainingError
		if !errors.As(err, &draining) || !errors.Is(err, fullruntime.ErrSharedRevisionDraining) {
			h.fail("%s: refresh error %v, want ExecModeSwitchDraining wrapping ErrSharedRevisionDraining", label, err)
		}
		h.ready(label, "uid-drain", metav1.ConditionFalse, sandboxpolicy.ExecModeSwitchDraining, 2)
		h.probe(pod, label, "enforce", "uid-drain", 1)
	}
	require.NoError(t, release(), "release the held exec")
	if err := h.refresh("released"); err != nil {
		h.fail("released: %v", err)
	}
	h.ready("released", "uid-drain", metav1.ConditionTrue, "", 2)
	h.probe(pod, "released", "audit", "uid-drain", 2)
	h.done()
}

// holdByPtrace sends the pod "hold", seizes its child with
// PTRACE_O_TRACEEXEC, lets it exec and waits (10 s) for its exec event
// stop. The returned release detaches it and waits (10 s) until it has
// exited (true runs and returns). ptrace runs on one locked thread, the
// tracer; the thread exits with its goroutine (never unlocked), which
// detaches a tracee still attached.
func holdByPtrace(t *testing.T, ctx context.Context, init uint32) func() error {
	require.NoError(t, e2eSend(ctx, init, "hold"))
	var nspid int
	require.Eventually(t, func() bool {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/root/tmp/hold.pid", init))
		n, perr := strconv.Atoi(strings.TrimSpace(string(data)))
		nspid = n
		return err == nil && perr == nil
	}, 10*time.Second, 20*time.Millisecond, "hold.pid")
	pid, err := hostPID(init, nspid)
	require.NoError(t, err)
	tracer := make(chan func(), 1)
	go func() {
		goruntime.LockOSThread()
		for fn := range tracer {
			fn()
		}
	}()
	on := func(fn func() error) error {
		errc := make(chan error, 1)
		tracer <- func() { errc <- fn() }
		return <-errc
	}
	require.NoError(t, on(func() error {
		_, _, e := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_SEIZE, uintptr(pid), 0, unix.PTRACE_O_TRACEEXEC, 0, 0)
		if e != 0 {
			return fmt.Errorf("PTRACE_SEIZE %d: %w", pid, e)
		}
		return nil
	}))
	require.NoError(t, e2eSendPath(ctx, fmt.Sprintf("/proc/%d/root/tmp/hold", init), "go"))
	require.NoError(t, on(func() error {
		deadline := time.Now().Add(10 * time.Second)
		for {
			var ws unix.WaitStatus
			wpid, err := unix.Wait4(pid, &ws, unix.WALL|unix.WNOHANG, nil)
			if err != nil {
				return fmt.Errorf("wait4 %d: %w", pid, err)
			}
			if wpid == pid {
				switch {
				case ws.Stopped() && ws.StopSignal() == unix.SIGTRAP && ws.TrapCause() == unix.PTRACE_EVENT_EXEC:
					return nil
				case ws.Stopped():
					// A signal-delivery stop: deliver it and go on.
					if err := unix.PtraceCont(pid, int(ws.StopSignal())); err != nil {
						return err
					}
				default:
					return fmt.Errorf("tracee %d ended before its exec event: %#x", pid, ws)
				}
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("tracee %d: no exec event stop within 10 s", pid)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}), "the held exec stops at its exec event")
	t.Logf("HOLD ptrace: task %d (pid %d in the pod) stopped at its exec event", pid, nspid)
	var once sync.Once
	var result error
	release := func() error {
		once.Do(func() {
			result = on(func() error { return unix.PtraceDetach(pid) })
			close(tracer)
			if result == nil {
				result = waitExited(pid, 10*time.Second)
			}
			t.Logf("HOLD ptrace: released %d: %v", pid, result)
		})
		return result
	}
	t.Cleanup(func() { _ = release() })
	return release
}

// holdByFUSE mounts a holdFS serving the pod's busybox as /tmp/f/true, sends
// the pod "fuse" and waits (10 s) until the exec's read is held. The
// returned release answers it and waits (10 s) for the exec's "fuse rc=0".
func holdByFUSE(t *testing.T, ctx context.Context, pod sandboxpolicy.Binding) func() error {
	root := fmt.Sprintf("/proc/%d/root", pod.PID)
	content, err := os.ReadFile(root + "/bin/busybox")
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(root+"/tmp/f", 0o755))
	fs, err := mountHoldFS(pod.PID, "/tmp/f", "true", content)
	require.NoError(t, err)
	t.Cleanup(fs.close)
	require.NoError(t, e2eSend(ctx, pod.PID, "fuse"))
	select {
	case <-fs.blocked:
	case <-time.After(10 * time.Second):
		data, _ := os.ReadFile(root + "/tmp/result")
		t.Fatalf("the exec of /tmp/f/true never read past its first page (result %q)", data)
	}
	t.Logf("HOLD fuse: the exec of /tmp/f/true is held in its program header read")
	return func() error {
		fs.release()
		line, err := waitLine(pod, "fuse rc=", 10*time.Second)
		t.Logf("HOLD fuse: released: %q %v", line, err)
		if err == nil && line != "fuse rc=0" {
			err = fmt.Errorf("the released exec: %q", line)
		}
		return err
	}
}

// hostPID maps pid nspid of the PID namespace of init to its host PID: a
// process whose NSpid ends in nspid and whose PID namespace is init's.
func hostPID(init uint32, nspid int) (int, error) {
	ns, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/pid", init))
	if err != nil {
		return 0, err
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0, err
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if other, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/pid", pid)); err != nil || other != ns {
			continue
		}
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil {
			continue
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			if f := strings.Fields(strings.TrimPrefix(line, "NSpid:")); strings.HasPrefix(line, "NSpid:") && len(f) > 0 && f[len(f)-1] == strconv.Itoa(nspid) {
				return pid, nil
			}
		}
	}
	return 0, fmt.Errorf("no process %d in the PID namespace of %d", nspid, init)
}

// waitExited waits up to timeout until pid is gone or a zombie.
func waitExited(pid int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if i := strings.LastIndexByte(string(data), ')'); err == nil && i > 0 && len(data) > i+2 && data[i+2] == 'Z' {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("task %d still running after %s: %q", pid, timeout, data)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// cgroupProcs counts the processes of a cgroup.
func cgroupProcs(path string) (int, error) {
	data, err := os.ReadFile("/sys/fs/cgroup" + path + "/cgroup.procs")
	if err != nil {
		return 0, err
	}
	return len(strings.Fields(string(data))), nil
}

// TestExecSwitchForkAfterFlipE2EKernel: a child and a grandchild forked
// under Strict (birth receipts of the old generation) wait, with no exec,
// across the Strict -> Audit switch, then exec the denied path (K2 in IG's
// se_birth_receipt_admits: a receipt of an older generation is admitted
// across a class change). Expected: both execs run (rc 0) with would-deny
// verdicts attributed to the new policy generation; none is refused by its
// stale-class receipt.
//
// Environment: IG_EXEC_E2E=1, IG_EXEC_E2E_PODS, IG_EXEC_E2E_K2=1; layout,
// image and digest as in TestExecRootContractE2EKernel.
func TestExecSwitchForkAfterFlipE2EKernel(t *testing.T) {
	if !switchE2EEnabled() || os.Getenv("IG_EXEC_E2E_K2") != "1" {
		t.Skip("explicit disposable containerd guest opt-in required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	h := newSwitchE2E(t, ctx)
	pod := h.createPod("k2")
	h.create("k2", "uid-k2", api.ModeEnforce)
	require.NoError(t, h.refresh("bind"))
	h.ready("bind", "uid-k2", metav1.ConditionTrue, "", 1)
	h.probe(pod, "bind", "enforce", "uid-k2", 1)
	require.True(t, h.sections.ExecModeSwitchSupported(), "the product image must advertise the class change")

	// The init, the collector, the child, the grandchild's waiter and the
	// grandchild: all forked under Strict. The child and the grandchild
	// exec the denied path in place after the switch.
	require.NoError(t, e2eSend(ctx, pod.PID, "k2"))
	require.Eventually(t, func() bool {
		n, err := cgroupProcs(pod.CgroupPath)
		return err == nil && n == 5
	}, 10*time.Second, 20*time.Millisecond, "the k2 child and grandchild are forked")
	t.Logf("K2: child and grandchild forked under Strict")

	h.edit("k2", "uid-k2", api.ModeAudit, 2)
	if err := h.refresh("switched"); err != nil {
		h.fail("switched: %v", err)
	}
	h.ready("switched", "uid-k2", metav1.ConditionTrue, "", 2)
	mark := h.verdicts.count()
	cross0 := h.crossGeneration()
	root := fmt.Sprintf("/proc/%d/root", pod.PID)
	require.NoError(t, e2eSendPath(ctx, root+"/tmp/k2g", "go"))
	require.NoError(t, e2eSendPath(ctx, root+"/tmp/k2", "go"))
	for _, who := range []string{"k2", "k2g"} {
		line, err := waitLine(pod, who+" deny rc=", 10*time.Second)
		t.Logf("K2 %s: %q %v", who, line, err)
		if err != nil || line != who+" deny rc=0" {
			h.fail("%s: the exec after the flip was refused: %q %v", who, line, err)
		}
	}
	// Two would-deny verdicts of generation 2 (child and grandchild), and
	// no other verdict on the denied path.
	var seen []sandboxpolicy.Verdict
	audited := func() (n int) {
		seen = seen[:0]
		for _, v := range h.verdicts.since(mark) {
			if v.TargetPath == "/tmp/x/true" && v.CgroupID == pod.CgroupID {
				seen = append(seen, v)
				if v.WouldDeny && v.Policy.UID == "uid-k2" && v.Policy.Generation == 2 {
					n++
				}
			}
		}
		return n
	}
	require.Eventually(t, func() bool { return audited() >= 2 }, 3*time.Second, 50*time.Millisecond, "two would-deny verdicts")
	for _, v := range seen {
		t.Logf("K2 verdict %s would_deny=%v policy %s/%d", v.Verdict, v.WouldDeny, v.Policy.UID, v.Policy.Generation)
	}
	if n := audited(); n != 2 || len(seen) != 2 {
		h.fail("K2: %d verdicts on the denied path, %d would-deny of uid-k2/2; want 2 and 2", len(seen), n)
	}
	// IG's birth park witness: both execs took the cross-generation path
	// (a receipt of generation 1 admitted after the class change).
	cross := h.crossGeneration()
	t.Logf("K2: birth park cross-generation %d -> %d", cross0, cross)
	if cross-cross0 != 2 {
		h.fail("K2: birth park cross-generation grew by %d, want 2", cross-cross0)
	}
	h.probe(pod, "after", "audit", "uid-k2", 2)
	h.done()
}

// crossGeneration reads IG's birth park witness cell of receipts of an older
// generation admitted across a class change (the K2 path).
func (h *switchE2E) crossGeneration() uint64 {
	node, ok := h.engine.startedNode().(*realSharedNode)
	require.True(h.t, ok, "the shared engine runs a real node")
	health, err := node.node.BirthParkHealth()
	require.NoError(h.t, err, "birth park witness")
	return health.CrossGeneration
}

// births is one pod's births loops' counters (pods.sh "births").
type births struct{ turns, failed, refused, ran, stopped int }

func readBirths(pod sandboxpolicy.Binding, loops int) (births, error) {
	var total births
	for i := 1; i <= loops; i++ {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/root/tmp/births.%d", pod.PID, i))
		if err != nil {
			return total, err
		}
		var b births
		f := strings.Fields(string(data))
		if len(f) < 4 {
			return total, fmt.Errorf("births.%d: %q", i, data)
		}
		for j, p := range []*int{&b.turns, &b.failed, &b.refused, &b.ran} {
			if *p, err = strconv.Atoi(f[j]); err != nil {
				return total, fmt.Errorf("births.%d: %q", i, data)
			}
		}
		total.turns += b.turns
		total.failed += b.failed
		total.refused += b.refused
		total.ran += b.ran
		if len(f) == 5 && f[4] == "done" {
			total.stopped++
		}
	}
	return total, nil
}

// TestExecSwitchSoakE2EKernel: a steady birth rate across repeated
// Strict -> Audit switches. Each cycle creates IG_EXEC_E2E_SOAK_PODS pods
// (default 2; the g19pkg512 binding capacity is 32) and a Strict policy (a new
// UID), binds them, starts the births loops (pods.sh "births": each loop
// forks /tmp/y/true and runs /tmp/x/true every 100th turn), switches the
// policy to Audit in place, then stops the loops, removes the pods and
// deletes the policy. Each mode runs IG_EXEC_E2E_SOAK_PHASE (default 3 s).
//
// With IG_EXEC_E2E_SOAK_STRICT=1 each cycle also switches the running pods
// back to Strict in place (SUB-10616) and runs a second Strict phase before
// the loops stop: the births keep running, so a denied-path process that is
// alive at the census, or starts during the commit, refuses the switch. Such
// a refusal is retried and counted; any other refusal fails the cycle.
//
// Asserted: every bind and switch commits (a Draining refresh is retried,
// up to 5 times, and counted); no allowed exec or fork is refused (the
// loops' failures); IG's fail-closed witness does not move (a refusal Strict
// does not explain); every verdict decodes, and each cycle has deny
// verdicts of generation 1 (and 3, back in Strict) and would-deny verdicts of
// generation 2; no
// binding is left (engine instances, backend records, IG slots in the node
// status) after each cycle. The births rate is logged per cycle and the
// whole run must reach 90% of IG_EXEC_E2E_SOAK_RATE (default 400/s).
//
// Environment: IG_EXEC_E2E=1, IG_EXEC_E2E_PODS, IG_EXEC_E2E_SOAK (the
// duration, e.g. 10m), IG_EXEC_E2E_SOAK_PODS, IG_EXEC_E2E_SOAK_LOOPS (per
// pod, default 1), IG_EXEC_E2E_SOAK_SLEEP (seconds between turns, default
// 0.004), IG_EXEC_E2E_SOAK_RATE, IG_EXEC_E2E_SOAK_PHASE,
// IG_EXEC_E2E_SOAK_STRICT; layout, image and digest as in
// TestExecRootContractE2EKernel.
func TestExecSwitchSoakE2EKernel(t *testing.T) {
	soak := os.Getenv("IG_EXEC_E2E_SOAK")
	if !switchE2EEnabled() || soak == "" {
		t.Skip("explicit disposable containerd guest opt-in required")
	}
	duration, err := time.ParseDuration(soak)
	require.NoError(t, err)
	env := func(name string, def int) int {
		v := os.Getenv(name)
		if v == "" {
			return def
		}
		n, err := strconv.Atoi(v)
		require.NoError(t, err, name)
		require.Positive(t, n, name)
		return n
	}
	podCount, loops, target := env("IG_EXEC_E2E_SOAK_PODS", 2), env("IG_EXEC_E2E_SOAK_LOOPS", 1), env("IG_EXEC_E2E_SOAK_RATE", 400)
	sleep := os.Getenv("IG_EXEC_E2E_SOAK_SLEEP")
	if sleep == "" {
		sleep = "0.004"
	}
	_, err = strconv.ParseFloat(sleep, 64)
	require.NoError(t, err, "IG_EXEC_E2E_SOAK_SLEEP")
	phase := 3 * time.Second
	if v := os.Getenv("IG_EXEC_E2E_SOAK_PHASE"); v != "" {
		phase, err = time.ParseDuration(v)
		require.NoError(t, err)
	}
	back := os.Getenv("IG_EXEC_E2E_SOAK_STRICT") == "1"
	ctx, cancel := context.WithTimeout(context.Background(), duration+10*time.Minute)
	defer cancel()
	h := newSwitchE2E(t, ctx)
	t.Logf("SOAK %s, %d pods x %d loops, sleep %s, phase %s, back to Strict %v, profile bindings %d policy slots %v", duration, podCount, loops, sleep, phase, back, h.profile.Bindings, h.profile.PolicySlots)

	var failClosed0 *fullruntime.SharedFailClosedHealth
	var totalBirths int
	var birthTime time.Duration
	var cycles, drainRetries int
	strictRetries := map[string]int{} // refused switches back to Strict, by Ready reason
	var stopped time.Time
	end := time.Now().Add(duration)
	for cycle := 1; time.Now().Before(end); cycle++ {
		cycles = cycle
		uid := fmt.Sprintf("uid-soak-%d", cycle)
		var pods []sandboxpolicy.Binding
		var names []string
		for i := 1; i <= podCount; i++ {
			name := fmt.Sprintf("soak-%d-%d", cycle, i)
			names = append(names, name)
			pods = append(pods, h.createPod(name))
		}
		h.create("soak", uid, api.ModeEnforce)
		// With SOAK_PODS equal to the slots, this bind is the capacity check
		// of the previous cycle's withdraw (see capacityProbe).
		if err := h.bindRetry(fmt.Sprintf("cycle %d bind", cycle)); err != nil {
			h.fail("cycle %d: bind: %v", cycle, err)
		}
		h.ready(fmt.Sprintf("cycle %d bind", cycle), uid, metav1.ConditionTrue, "", 1)
		if failClosed0 == nil {
			health := h.engine.Health()
			require.NoError(t, health.FailClosedErr, "fail-closed witness baseline")
			failClosed0 = &health.FailClosed
		}
		h.verdicts.reset()
		start := time.Now()
		for _, pod := range pods {
			require.NoError(t, e2eSend(ctx, pod.PID, fmt.Sprintf("births %d %s", loops, sleep)))
		}
		time.Sleep(phase) // the Strict phase: births run, nothing is asserted on time
		h.edit("soak", uid, api.ModeAudit, 2)
		switched := false
		for attempt := 1; attempt <= 5 && !switched; attempt++ {
			err := h.refresh(fmt.Sprintf("cycle %d switch %d", cycle, attempt))
			var draining *sandboxpolicy.ExecModeSwitchDrainingError
			switch {
			case err == nil:
				switched = true
			case errors.As(err, &draining):
				drainRetries++
			default:
				h.fail("cycle %d: switch: %v", cycle, err)
				attempt = 5
			}
		}
		if !switched {
			h.fail("cycle %d: the switch did not commit", cycle)
		}
		h.ready(fmt.Sprintf("cycle %d switched", cycle), uid, metav1.ConditionTrue, "", 2)
		time.Sleep(phase) // the Audit phase
		if back {
			h.edit("soak", uid, api.ModeEnforce, 3)
			h.switchToStrict(fmt.Sprintf("cycle %d back", cycle), uid, 3, strictRetries)
			time.Sleep(phase) // the second Strict phase
		}
		for _, pod := range pods {
			require.NoError(t, e2eSend(ctx, pod.PID, "stop"))
		}
		var sum births
		perPod := make([]births, len(pods))
		for i, pod := range pods {
			var b births
			if !waitFor(10*time.Second, func() bool {
				b, err = readBirths(pod, loops)
				return err == nil && b.stopped == loops
			}) {
				// A refused fork ends the loop's shell: name the refusal class.
				health := h.engine.Health()
				t.Fatalf("cycle %d pod %d: births loops did not stop (%+v, %v); fail-closed %+v (err %v)", cycle, i+1, b, err, health.FailClosed, health.FailClosedErr)
			}
			perPod[i] = b
			sum.turns += b.turns
			sum.failed += b.failed
			sum.refused += b.refused
			sum.ran += b.ran
		}
		elapsed := time.Since(start)
		stopped = time.Now()
		totalBirths += sum.turns
		birthTime += elapsed
		if sum.failed != 0 {
			h.fail("cycle %d: %d allowed execs or forks refused", cycle, sum.failed)
		}
		// Per pod, every refusal of the denied path is a Strict deny of
		// generation 1 (or 3, back in Strict) and every run is a would-deny
		// of generation 2: an
		// Audit route that still blocks, or a pod left Strict after the
		// switch, breaks one of the equalities. Verdicts arrive
		// asynchronously, so the counts may catch up for 10 s.
		var deny, wouldDeny int
		for i, pod := range pods {
			var d1, w2, d3, other int
			ok := waitFor(10*time.Second, func() bool {
				d1, w2, d3, other = 0, 0, 0, 0
				for _, v := range h.verdicts.since(0) {
					if v.TargetPath != "/tmp/x/true" || v.CgroupID != pod.CgroupID {
						continue
					}
					switch {
					case string(v.Policy.UID) == uid && !v.WouldDeny && v.Verdict == api.ActionDeny && v.Policy.Generation == 1:
						d1++
					case string(v.Policy.UID) == uid && v.WouldDeny && v.Policy.Generation == 2:
						w2++
					case back && string(v.Policy.UID) == uid && !v.WouldDeny && v.Verdict == api.ActionDeny && v.Policy.Generation == 3:
						d3++
					default:
						other++
					}
				}
				return d1+d3 == perPod[i].refused && w2 == perPod[i].ran && other == 0
			})
			if !ok || d1 == 0 || w2 == 0 || (back && d3 == 0) {
				h.fail("cycle %d pod %d (cgroup %d): refused %d ran %d, verdicts deny gen 1 %d, would-deny gen 2 %d, deny gen 3 %d, other %d; want refused == deny, ran == would-deny, each generation > 0, other 0",
					cycle, i+1, pod.CgroupID, perPod[i].refused, perPod[i].ran, d1, w2, d3, other)
			}
			deny += d1 + d3
			wouldDeny += w2
		}
		t.Logf("SOAK cycle %d: %d births in %s (%.0f/s), denied path refused %d ran %d, verdicts deny %d would-deny %d",
			cycle, sum.turns, elapsed.Round(time.Millisecond), float64(sum.turns)/elapsed.Seconds(), sum.refused, sum.ran, deny, wouldDeny)

		for _, name := range names {
			require.NoError(t, h.removePod(name))
		}
		h.delete("soak")
		if err := h.refresh(fmt.Sprintf("cycle %d removed", cycle)); err != nil {
			h.fail("cycle %d: withdraw: %v", cycle, err)
		}
		h.mustBeEmpty(fmt.Sprintf("cycle %d", cycle))
		if podCount < int(h.profile.Bindings) {
			// The next cycle's bind does not need every slot: probe them now.
			h.capacityProbe(fmt.Sprintf("cycle-%d", cycle))
		}
	}
	// Every cycle's bind needed the slots the previous cycle withdrew; the
	// last cycle's slots are checked here.
	h.capacityProbe("final")

	// Health holds IG's last periodic fail-closed sample: wait for one taken
	// after the last births stopped.
	var health SharedNodeHealth
	require.Eventually(t, func() bool {
		health = h.engine.Health()
		return health.FailClosedErr != nil || health.FailClosed.LastSample.After(stopped)
	}, time.Minute, 100*time.Millisecond, "a fail-closed sample after the last births")
	require.NoError(t, health.FailClosedErr, "fail-closed witness at the end")
	for i := range health.FailClosed.Counters {
		if d := health.FailClosed.Counters[i] - failClosed0.Counters[i]; d != 0 {
			h.fail("fail-closed witness cell %d moved by %d", i, d)
		}
	}
	if d := health.FailClosed.Barrier - failClosed0.Barrier; d != 0 {
		h.fail("root barrier faults moved by %d", d)
	}
	if d := health.FailClosed.ExecMap - failClosed0.ExecMap; d != 0 {
		h.fail("exec mapping gate faults moved by %d", d)
	}
	if n := h.decodeErrors.Load(); n != 0 {
		h.fail("%d verdicts failed to decode", n)
	}
	rate := float64(totalBirths) / birthTime.Seconds()
	t.Logf("SOAK RESULT %d cycles, %d births at %.0f/s, %d draining refreshes retried, refused switches back to Strict retried %v, fail-closed %v", cycles, totalBirths, rate, drainRetries, strictRetries, health.FailClosed.State)
	if rate < 0.9*float64(target) {
		h.fail("births rate %.0f/s, below 90%% of %d/s", rate, target)
	}
	h.done()
}

// switchToStrict refreshes until the policy's edit to Strict is Ready at
// generation (awaitStrict); any other outcome fails the run.
func (h *switchE2E) switchToStrict(label, uid string, generation int64, retries map[string]int) {
	err := awaitStrict(h.writer, uid, generation, retries, func(attempt int) error {
		err := h.refresh(fmt.Sprintf("%s %d", label, attempt))
		c, _ := h.writer.ready(uid)
		h.t.Logf("SWITCH %s %d: %s %s gen %d %.400q", label, attempt, c.Status, c.Reason, c.ObservedGeneration, c.Message)
		return err
	})
	if err != nil {
		h.fail("%s: %v", label, err)
	}
}

// awaitStrict calls refresh until uid is Ready True at generation, up to 20
// times. Only a refusal that can clear (strictRefusalClears) is retried, and
// counted in retries by its Ready reason. The report is dropped before each
// refresh, so a refresh that fails before it writes status is never judged by
// an earlier report.
func awaitStrict(w *e2eStatusWriter, uid string, generation int64, retries map[string]int, refresh func(attempt int) error) error {
	for attempt := 1; attempt <= 20; attempt++ {
		w.forget(uid)
		err := refresh(attempt)
		c, ok := w.ready(uid)
		if err == nil && ok && c.Status == metav1.ConditionTrue && c.ObservedGeneration == generation {
			return nil
		}
		if !ok || c.Status != metav1.ConditionFalse || c.ObservedGeneration != generation || !strictRefusalClears(c, err) {
			return fmt.Errorf("unexpected refusal of the switch to Strict: refresh error %v, Ready written %v: %s %s gen %d %q", err, ok, c.Status, c.Reason, c.ObservedGeneration, c.Message)
		}
		retries[c.Reason]++
		time.Sleep(50 * time.Millisecond)
	}
	return errors.New("the switch to Strict did not commit")
}

// strictRefusalClears reports whether a refused switch to Strict can clear at
// a later refresh: every cause in err is live Audit activity, a drain, or
// Audit history that could not be read. The status alone can't tell: it joins
// the causes of all pods in one message.
func strictRefusalClears(c metav1.Condition, err error) bool {
	switch c.Reason {
	case sandboxpolicy.ExecModeSwitchRestartRequired, sandboxpolicy.ExecModeSwitchDraining, sandboxpolicy.ExecModeSwitching:
	default:
		return false
	}
	// ExecKeepsAuditError does not export its census: the status says when
	// the history is lasting, or when the node can't switch at all.
	if strings.Contains(c.Message, "an unchecked birth): yes") || strings.Contains(c.Message, "cannot change class") {
		return false
	}
	return everyCauseClears(err)
}

// everyCauseClears walks err, the controller's joined refresh error. A cause
// of any other type does not clear.
func everyCauseClears(err error) bool {
	switch e := err.(type) {
	case nil:
		return false
	case *sandboxpolicy.ExecModeSwitchTaintedError:
		return !e.Census.Sticky
	case *sandboxpolicy.ExecModeSwitchDrainingError:
		return true
	case *sandboxpolicy.ExecKeepsAuditError:
		return !e.Denied && !e.Unknown
	case interface{ Unwrap() []error }:
		causes := e.Unwrap()
		return len(causes) > 0 && !slices.ContainsFunc(causes, func(cause error) bool { return !everyCauseClears(cause) })
	}
	if cause := errors.Unwrap(err); cause != nil {
		return everyCauseClears(cause)
	}
	// The switch state the controller joins next to the cause it describes.
	return strings.HasSuffix(err.Error(), "; last-good Audit exec policy enforced, retried at the next refresh")
}

// mustBeEmpty checks that no binding is left after the pods were removed
// and their policy deleted: no engine instance, no backend record, and none
// of the pods' cgroups in IG's node status (waits up to 30 s).
func (h *switchE2E) mustBeEmpty(label string) {
	h.engine.mu.Lock()
	instances := len(h.engine.instances)
	h.engine.mu.Unlock()
	h.full.mu.Lock()
	records := len(h.full.records)
	h.full.mu.Unlock()
	if instances != 0 || records != 0 {
		h.fail("%s: %d engine instances, %d backend records left", label, instances, records)
	}
}

// waitFor polls cond every 50 ms until it holds or timeout passes.
func waitFor(timeout time.Duration, cond func() bool) bool {
	for deadline := time.Now().Add(timeout); ; time.Sleep(50 * time.Millisecond) {
		if cond() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
	}
}

// bindRetry refreshes until the bind commits or 30 s pass: a recycle of a
// slot withdrawn just before may still be contended. A slot left reserved
// still fails, with the last refresh's error.
func (h *switchE2E) bindRetry(label string) error {
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		err := h.refresh(label)
		if err == nil || time.Now().After(deadline) {
			return err
		}
	}
}

// capacityProbe binds as many pods as the profile has binding slots. IG
// exposes no slot occupancy, so a slot that a withdraw left reserved (or a
// recycle that never finished) shows here as a refused bind
// ("shared binding capacity exhausted"). A recycle still contended right after
// the withdraw is retried for 30 s.
func (h *switchE2E) capacityProbe(label string) {
	var names []string
	for i := 1; i <= int(h.profile.Bindings); i++ {
		name := fmt.Sprintf("probe-%s-%d", label, i)
		names = append(names, name)
		h.createPod(name)
	}
	uid := "uid-probe-" + label
	h.create("probe", uid, api.ModeEnforce)
	if err := h.bindRetry(label + " capacity probe"); err != nil {
		h.fail("%s: binding all %d slots after the withdraw: %v", label, h.profile.Bindings, err)
	} else {
		h.ready(label+" capacity probe", uid, metav1.ConditionTrue, "", 1)
	}
	for _, name := range names {
		require.NoError(h.t, h.removePod(name))
	}
	h.delete("probe")
	if err := h.refresh(label + " capacity probe removed"); err != nil {
		h.fail("%s: capacity probe withdraw: %v", label, err)
	}
	h.mustBeEmpty(label + " capacity probe")
}
