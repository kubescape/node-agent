package igbackend

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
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
	"k8s.io/client-go/dynamic/fake"
	orasoci "oras.land/oras-go/v2/content/oci"
)

// TestExecRefusalControllerE2EKernel runs a refused exec binding through the
// production controller (Controller.Refresh, SectionBackend, FullBackend,
// ContainerdFullSource, the shared product engine, IG adoption) on a
// disposable containerd guest, and checks the policy's Ready reason across
// refreshes and the refused container's exec binding slot. Opt-in, root, BPF
// LSM; see docs/features/sandbox-policy-kernel-e2e.md.
//
// Two kinds of refusal:
//
//   - node-agent's own (no IG_EXEC_E2E_RACE_AT; the init chrooted or left the
//     host user namespace before Prepare): Ready is the exec reason in either
//     mode, IG never binds, so the refused container holds no slot and two
//     fresh pods bind while it runs.
//   - IG's adoption finish (IG_EXEC_E2E_RACE_AT=N: the init is sent "race"
//     after node-agent's N-th lease Check, the last one before adoption):
//     an Audit-only plan reports the exec reason, a Strict plan reports
//     ProtectionUnconfirmed (the latched route fails closed); status.error
//     names IG's reason in both. The refused container keeps its slot until
//     it is removed, so only one of two fresh pods binds while it runs.
//
// In both, both fresh pods bind and are protected once the refused container
// is removed.
//
// Environment:
//
//	IG_EXEC_E2E=1
//	IG_EXEC_E2E_CTRL_REASON     ExecUserNamespaceNotHost | ExecContainerRootMoved
//	                            | baseline (a normal container binds; logs the
//	                            lease Checks one bind takes: the race point)
//	IG_IMAGE_EVIDENCE_CONTAINER_ID, IG_EXEC_E2E_POD_NAME, IG_EXEC_E2E_POD_UID
//	                            the refused container and its CRI pod
//	IG_EXEC_E2E_PODS            pod script (testdata/kernel-e2e/pods.sh)
//	IG_EXEC_E2E_RACE_AT         optional, as above
//
// Layout, image, digest and mode as in TestExecRootContractE2EKernel.
func TestExecRefusalControllerE2EKernel(t *testing.T) {
	if os.Getenv("IG_EXEC_E2E") != "1" || os.Getenv("IG_EXEC_E2E_CTRL_REASON") == "" {
		t.Skip("explicit disposable containerd guest opt-in required")
	}
	id := os.Getenv("IG_IMAGE_EVIDENCE_CONTAINER_ID")
	want := os.Getenv("IG_EXEC_E2E_CTRL_REASON")
	mode := api.PolicyMode(os.Getenv("IG_EXEC_E2E_MODE"))
	pods := os.Getenv("IG_EXEC_E2E_PODS")
	require.True(t, fullContainerID(id))
	require.NotEmpty(t, pods)
	require.Contains(t, []api.PolicyMode{api.ModeEnforce, api.ModeAudit}, mode)
	igReason := map[string]string{ExecUserNamespaceNotHost: fullruntime.AdoptionUserNamespaceNotHost, ExecContainerRootMoved: fullruntime.AdoptionRootRefused}[want]
	require.True(t, want == "baseline" || igReason != "", "unknown IG_EXEC_E2E_CTRL_REASON %q", want)
	raceAt := 0
	if v := os.Getenv("IG_EXEC_E2E_RACE_AT"); v != "" {
		_, err := fmt.Sscan(v, &raceAt)
		require.NoError(t, err)
	}
	igRefusal := raceAt != 0
	wantReady := want
	if igRefusal && mode == api.ModeEnforce {
		wantReady = "ProtectionUnconfirmed"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	store, err := orasoci.New(os.Getenv("IG_EXEC_E2E_LAYOUT"))
	require.NoError(t, err)
	var profile *fullruntime.SharedProfile
	for _, pin := range fullruntime.SharedProductImagePins() {
		if pin.Image == os.Getenv("IG_EXEC_E2E_IMAGE") {
			profile = &pin.SharedProfile
			require.Equal(t, pin.ManifestDigest, os.Getenv("IG_EXEC_E2E_DIGEST"))
		}
	}
	require.NotNil(t, profile)
	rt := local.New()
	require.NoError(t, rt.Init(nil))
	defer rt.Close()
	engine, err := NewSharedProductEngine(ctx, rt, SharedProductConfig{
		Image: SharedProductImage{Image: os.Getenv("IG_EXEC_E2E_IMAGE"), ManifestDigest: os.Getenv("IG_EXEC_E2E_DIGEST"), Profile: profile},
		Store: store, ContainerdAddress: "/run/containerd/containerd.sock", ImageProcRoot: "/proc", ImageHostRoot: "/",
	}, func(err error) { t.Logf("engine report: %v", err) })
	require.NoError(t, err)
	source, err := NewContainerdFullSource("/run/containerd/containerd.sock", "/", "/proc", "/sys/fs/cgroup", ImageIndexLimits{})
	require.NoError(t, err)

	bindingOf := func(cid, pod, podUID string) sandboxpolicy.Binding {
		evidence, err := source.source.Evidence(ctx, cid)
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
		return sandboxpolicy.Binding{Runtime: "containerd", ContainerID: cid, PID: evidence.PID, CgroupID: cgroup.Ino, CgroupPath: cg, MountNamespace: mountns.Ino,
			ContainerName: "c", PodUID: types.UID(podUID), Namespace: "rc", PodName: pod, Kind: "regular", PodLabels: map[string]string{"app": "e2e"}, NamespaceLabels: map[string]string{}}
	}
	refused := bindingOf(id, os.Getenv("IG_EXEC_E2E_POD_NAME"), os.Getenv("IG_EXEC_E2E_POD_UID"))
	proc := func(pid uint32, name string) string { return fmt.Sprintf("/proc/%d/%s", pid, name) }

	wrapped := &e2eSource{inner: source, raceAt: raceAt, race: func() error {
		read := func() string {
			u, _ := os.Readlink(proc(refused.PID, "ns/user"))
			m, _ := os.Readlink(proc(refused.PID, "ns/mnt"))
			r, _ := os.Readlink(proc(refused.PID, "root"))
			return u + " " + m + " root=" + r
		}
		before := read()
		if err := os.WriteFile(proc(refused.PID, "root/tmp/ctl"), []byte("race\n"), 0); err != nil {
			return err
		}
		for range 300 {
			if now := read(); now != before {
				t.Logf("RACE: init changed after lease Check %d: %s -> %s", raceAt, before, now)
				return nil
			}
			time.Sleep(10 * time.Millisecond)
		}
		return fmt.Errorf("race trigger: init did not change")
	}}
	verdicts := &e2eReceiver{}
	full, err := NewFull(engine, wrapped, verdicts, func(err error) { t.Logf("backend report: %v", err) })
	require.NoError(t, err)
	sections, err := sandboxpolicy.NewSectionBackend(full, nil, nil)
	require.NoError(t, err)
	defer func() {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), time.Minute)
		defer closeCancel()
		t.Logf("backend close: %v", full.Close(closeCtx))
		t.Logf("source close: %v", source.Close())
	}()

	policy := &api.SandboxPolicy{TypeMeta: metav1.TypeMeta{APIVersion: api.SchemeGroupVersion.String(), Kind: "SandboxPolicy"},
		ObjectMeta: metav1.ObjectMeta{Name: "e2e", Namespace: "rc", UID: "uid-e2e", Generation: 1},
		Spec: api.SandboxPolicySpec{PolicySpec: api.PolicySpec{Containers: []string{"*"}, Mode: mode,
			Exec: &api.ExecSection{Default: api.ActionAllow, Rules: []api.ExecRule{{Rule: api.Rule{Name: "deny-x", Action: api.ActionDeny}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/tmp/x/true"}}}}}}}}}
	raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(policy)
	require.NoError(t, err)
	client := fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		sandboxpolicy.PolicyGVR: "SandboxPolicyList", sandboxpolicy.ClusterPolicyGVR: "ClusterSandboxPolicyList",
		sandboxpolicy.ClassesGVR: "SandboxPolicyClassesList", sandboxpolicy.NodeStatusGVR: "SandboxPolicyNodeStatusList"}, &unstructured.Unstructured{Object: raw})
	writer := &e2eStatusWriter{reports: map[string]*api.SandboxPolicyNodeStatus{}}
	controller, err := sandboxpolicy.NewController(client, sections, nil, writer, sandboxpolicy.Options{Node: api.NodeReference{Name: "node", UID: "node-uid"}, AgentNamespace: "agent"})
	require.NoError(t, err)
	refresh := func(set ...sandboxpolicy.Binding) error {
		return controller.Refresh(ctx, func(context.Context, func(sandboxpolicy.Binding) bool) ([]sandboxpolicy.Binding, error) {
			return set, nil
		})
	}

	if want == "baseline" {
		err := refresh(refused)
		ready, _ := writer.ready("uid-e2e")
		t.Logf("BASELINE refresh err=%v Ready=%s reason=%s lease_checks=%d", err, ready.Status, ready.Reason, wrapped.checks.Load())
		require.NoError(t, err)
		require.Equal(t, metav1.ConditionTrue, ready.Status)
		return
	}

	health := func() string {
		status := &api.NodeStatus{Conditions: []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Reconciled"}}}
		ApplySharedNodeHealth(status, engine.Health(), 1, metav1.Now())
		out := ""
		for _, c := range status.Conditions {
			out += fmt.Sprintf("%s=%s %s: %.300s; ", c.Type, c.Status, c.Reason, c.Message)
		}
		return out
	}
	marker := fmt.Sprintf("cgroup %d ", refused.CgroupID)
	var failures []string
	fail := func(format string, args ...any) {
		failures = append(failures, fmt.Sprintf(format, args...))
		t.Logf("MISMATCH "+format, args...)
	}
	// checkReady checks the policy's Ready reason and, for an IG refusal,
	// that status.error names IG's reason.
	checkReady := func(label string, err error) {
		ready, ok := writer.ready("uid-e2e")
		statusErr := writer.statusError("uid-e2e")
		t.Logf("READY %s: refresh err=%.300v | Ready=%s reason=%s message=%.300q status.error=%.300q lease_checks=%d", label, err, ready.Status, ready.Reason, ready.Message, statusErr, wrapped.checks.Load())
		if !ok || ready.Status != metav1.ConditionFalse || ready.Reason != wantReady {
			fail("%s: Ready %s/%s, want False/%s", label, ready.Status, ready.Reason, wantReady)
		}
		if igRefusal && !strings.Contains(statusErr, igReason) {
			fail("%s: status.error does not name %s", label, igReason)
		}
	}
	for i := 1; i <= 4; i++ {
		checkReady(fmt.Sprintf("refused-only %d", i), refresh(refused))
	}
	if listed := strings.Contains(health(), marker); listed != igRefusal {
		fail("refused cgroup %d listed in IG's slot status: %v, want %v", refused.CgroupID, listed, igRefusal)
	}

	create := func(name string) sandboxpolicy.Binding {
		out, err := exec.Command(pods, "create", name, "serve").Output()
		require.NoError(t, err, "create %s", name)
		cid := strings.TrimSpace(string(out))
		require.True(t, fullContainerID(cid), "create %s: %q", name, cid)
		return bindingOf(cid, "slot-"+name, "uid-slot-"+name)
	}
	a, b := create("fresh-a"), create("fresh-b")
	defer func() {
		for _, n := range []string{"fresh-a", "fresh-b"} {
			out, err := exec.Command(pods, "remove", n).CombinedOutput()
			t.Logf("remove %s: %v %s", n, err, strings.TrimSpace(string(out)))
		}
	}()
	// protected runs the denied path in each fresh pod and counts the pods
	// whose exec was enforced (Strict: denied; Audit: ran) and reported a
	// deny / would-deny verdict from their own cgroup.
	protected := func(label string) int {
		mark := verdicts.count()
		outs := map[uint64]string{}
		for _, f := range []sandboxpolicy.Binding{a, b} {
			before, _ := os.ReadFile(proc(f.PID, "root/tmp/result"))
			require.NoError(t, os.WriteFile(proc(f.PID, "root/tmp/ctl"), []byte("go\n"), 0))
			var out string
			for range 200 {
				data, _ := os.ReadFile(proc(f.PID, "root/tmp/result"))
				if out = strings.TrimPrefix(string(data), string(before)); strings.Count(out, "\n") >= 2 {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			outs[f.CgroupID] = out
		}
		time.Sleep(2 * time.Second)
		verdicts.mu.Lock()
		seen := map[uint64]bool{}
		for _, v := range verdicts.verdicts[mark:] {
			if v.TargetPath == "/tmp/x/true" && ((mode == api.ModeEnforce && v.Verdict == api.ActionDeny) || (mode == api.ModeAudit && v.WouldDeny)) {
				seen[v.CgroupID] = true
			}
		}
		verdicts.mu.Unlock()
		n := 0
		for _, f := range []sandboxpolicy.Binding{a, b} {
			out := outs[f.CgroupID]
			ok := seen[f.CgroupID] && strings.Contains(out, "allow rc=0") && (mode == api.ModeEnforce) == !strings.Contains(out, "deny rc=0")
			if ok {
				n++
			}
			t.Logf("FRESH %s %s cgroup=%d exec %q verdict=%v protected=%v", label, f.PodName, f.CgroupID, out, seen[f.CgroupID], ok)
		}
		return n
	}
	for i := 1; i <= 3; i++ {
		err := refresh(refused, a, b)
		if igRefusal {
			// The fresh pod without a slot may name the capacity refusal.
			ready, _ := writer.ready("uid-e2e")
			t.Logf("READY refused+2 fresh %d: refresh err=%.300v | Ready=%s reason=%s", i, err, ready.Status, ready.Reason)
			continue
		}
		checkReady(fmt.Sprintf("refused+2 fresh %d", i), err)
	}
	// Two slots per node: a refused container that keeps its slot leaves
	// one for the two fresh pods.
	wantAlive := map[bool]int{false: 2, true: 1}[igRefusal]
	if n := protected("alive"); n != wantAlive {
		fail("%d/2 fresh pods protected while the refused container runs, want %d", n, wantAlive)
	}

	// Remove the refused container; it leaves the snapshot (the controller
	// withdraws it). Its slot is released and both fresh pods bind.
	out, err := exec.Command(pods, "remove-pod", refused.PodName).CombinedOutput()
	t.Logf("remove refused %s: %v %s", refused.PodName, err, strings.TrimSpace(string(out)))
	released := false
	for i := 0; i < 24; i++ {
		err := refresh(a, b)
		ready, _ := writer.ready("uid-e2e")
		state := health()
		if !strings.Contains(state, marker) && err == nil {
			t.Logf("SLOT released after removal (%ds): Ready=%s reason=%s node %s", i*5, ready.Status, ready.Reason, state)
			released = true
			break
		}
		t.Logf("SLOT t=%ds after removal: refresh err=%.300v Ready=%s reason=%s listed=%v", i*5, err, ready.Status, ready.Reason, strings.Contains(state, marker))
		time.Sleep(5 * time.Second)
	}
	if !released {
		fail("refused slot not released 120 s after removal: %s", health())
	}
	if n := protected("after-removal"); n != 2 {
		fail("%d/2 fresh pods protected after removal", n)
	}
	require.Empty(t, failures)
}

type e2eStatusWriter struct {
	mu      sync.Mutex
	reports map[string]*api.SandboxPolicyNodeStatus
}

func (w *e2eStatusWriter) WriteStatus(_ context.Context, r *api.SandboxPolicyNodeStatus) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.reports[string(r.Spec.PolicyRef.UID)] = r.DeepCopy()
	return nil
}

func (w *e2eStatusWriter) ready(uid string) (metav1.Condition, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if r := w.reports[uid]; r != nil {
		for _, c := range r.Status.Conditions {
			if c.Type == "Ready" {
				return c, true
			}
		}
	}
	return metav1.Condition{}, false
}

func (w *e2eStatusWriter) statusError(uid string) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if r := w.reports[uid]; r != nil {
		return r.Status.Error
	}
	return ""
}
