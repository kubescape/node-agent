package igbackend

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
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

// TestExecHoldControllerE2EKernel runs the exec binding hold (SUB-10610)
// through the production controller on the shared product engine, on a
// disposable containerd guest, for one running "serve" pod. Opt-in, root,
// BPF LSM; see docs/features/sandbox-policy-kernel-e2e.md.
//
// Every case binds policy uid-hold-1 (deny /tmp/x/true), deletes it (the
// route is held: the denied path runs, no error), then:
//
//   - same: re-creates it as uid-hold-2 in the same mode. IG accepts the
//     revision (published under the route's native ID uid-hold-1), the
//     policy is Ready, and the denied path is enforced again with verdicts
//     attributed to uid-hold-2.
//   - modechange: re-creates it in the other mode. Held Audit, Strict back:
//     the census reads no live Audit history, so the held route switches
//     to Strict in place (Ready, enforced, deny verdicts attributed to
//     uid-hold-2), SUB-10616. Held Strict,
//     Audit back: the product image supports the live switch, so the held
//     route is switched to Audit in place (Ready, would-deny verdicts
//     attributed to uid-hold-2), SUB-10615.
//   - expiry: waits past the grace period; the route is withdrawn, and a
//     re-created same-mode policy reports ExecHoldExpired at each refresh.
//   - switch (Strict only): no hold. The bound policy is edited in place
//     to Audit: the live route switches (Ready, would-deny verdicts, no
//     refused exec at any probe), then an edit back to Strict switches it
//     in place again (SUB-10616: no live Audit history), Ready and
//     enforced.
//   - switch-tainted (Strict only): as switch, but a live process started
//     by a would-deny exec under Audit (pods.sh "taint") is Audit history:
//     the edit back to Strict reports ExecModeSwitchRestartRequired with
//     the counts at each refresh and the route stays Audit; once the
//     process is killed ("untaint") the next refresh switches.
//   - switch-untracked, switch-chroot, switch-mnt (Strict only): as
//     switch-tainted with another source of Audit history: a crictl exec
//     shell held open (an untracked task, no lasting history: it switches
//     after the shell exits), a chroot
//     and a user and mount namespace under Audit (sticky: still refused
//     after the process exits). switch-mnt needs an Unconfined pod
//     (pods.sh kind blind).
//
// Environment: IG_EXEC_E2E=1, IG_EXEC_E2E_HOLD_CASE (same | modechange |
// expiry | switch | switch-<tainted|untracked|chroot|mnt>, the switch cases
// Strict only), IG_IMAGE_EVIDENCE_CONTAINER_ID, IG_EXEC_E2E_POD_NAME and
// IG_EXEC_E2E_POD_UID (a serve pod and its CRI pod), IG_EXEC_E2E_MODE;
// layout, image and digest as in TestExecRootContractE2EKernel.
func TestExecHoldControllerE2EKernel(t *testing.T) {
	hold := os.Getenv("IG_EXEC_E2E_HOLD_CASE")
	if os.Getenv("IG_EXEC_E2E") != "1" || hold == "" {
		t.Skip("explicit disposable containerd guest opt-in required")
	}
	require.Contains(t, []string{"same", "modechange", "expiry", "switch", "switch-tainted", "switch-untracked", "switch-chroot", "switch-mnt"}, hold)
	id := os.Getenv("IG_IMAGE_EVIDENCE_CONTAINER_ID")
	mode := api.PolicyMode(os.Getenv("IG_EXEC_E2E_MODE"))
	require.True(t, fullContainerID(id))
	require.Contains(t, []api.PolicyMode{api.ModeEnforce, api.ModeAudit}, mode)
	other := map[api.PolicyMode]api.PolicyMode{api.ModeEnforce: api.ModeAudit, api.ModeAudit: api.ModeEnforce}[mode]
	grace := 2 * time.Minute
	if hold == "expiry" {
		grace = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	store, err := orasoci.New(os.Getenv("IG_EXEC_E2E_LAYOUT"))
	require.NoError(t, err)
	var profile *fullruntime.SharedProfile
	for _, pin := range fullruntime.SharedProductImages() {
		if pin.Image == os.Getenv("IG_EXEC_E2E_IMAGE") {
			profile = &pin.SharedProfile
			require.Equal(t, productLayoutManifest(t, store, pin.Image), os.Getenv("IG_EXEC_E2E_DIGEST"))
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
	pod := sandboxpolicy.Binding{Runtime: "containerd", ContainerID: id, PID: evidence.PID, CgroupID: cgroup.Ino, CgroupPath: cg, MountNamespace: mountns.Ino,
		ContainerName: "c", PodUID: types.UID(os.Getenv("IG_EXEC_E2E_POD_UID")), Namespace: "rc", PodName: os.Getenv("IG_EXEC_E2E_POD_NAME"), Kind: "regular", PodLabels: map[string]string{"app": "e2e"}, NamespaceLabels: map[string]string{}}

	verdicts := &e2eReceiver{}
	full, err := NewFull(engine, &e2eSource{inner: source}, verdicts, func(err error) { t.Logf("backend report: %v", err) })
	require.NoError(t, err)
	sections, err := sandboxpolicy.NewSectionBackend(full, nil, nil)
	require.NoError(t, err)
	defer func() {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), time.Minute)
		defer closeCancel()
		t.Logf("backend close: %v", full.Close(closeCtx))
		t.Logf("source close: %v", source.Close())
	}()

	client := fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		sandboxpolicy.PolicyGVR: "SandboxPolicyList", sandboxpolicy.ClusterPolicyGVR: "ClusterSandboxPolicyList",
		sandboxpolicy.ClassesGVR: "SandboxPolicyClassesList", sandboxpolicy.NodeStatusGVR: "SandboxPolicyNodeStatusList"})
	policies := client.Resource(sandboxpolicy.PolicyGVR).Namespace("rc")
	policy := func(uid string, m api.PolicyMode) *unstructured.Unstructured {
		p := &api.SandboxPolicy{TypeMeta: metav1.TypeMeta{APIVersion: api.SchemeGroupVersion.String(), Kind: "SandboxPolicy"},
			ObjectMeta: metav1.ObjectMeta{Name: "hold", Namespace: "rc", UID: types.UID(uid), Generation: 1},
			Spec: api.SandboxPolicySpec{PolicySpec: api.PolicySpec{Containers: []string{"*"}, Mode: m,
				Exec: &api.ExecSection{Default: api.ActionAllow, Rules: []api.ExecRule{{Rule: api.Rule{Name: "deny-x", Action: api.ActionDeny}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/tmp/x/true", "/tmp/x/sleep"}}}}}}}}}
		raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(p)
		require.NoError(t, err)
		return &unstructured.Unstructured{Object: raw}
	}
	create := func(uid string, m api.PolicyMode) {
		_, err := policies.Create(ctx, policy(uid, m), metav1.CreateOptions{})
		require.NoError(t, err)
	}
	// edit changes the mode of the bound policy in place (same UID, next
	// generation).
	edit := func(uid string, m api.PolicyMode, generation int64) {
		u := policy(uid, m)
		u.SetGeneration(generation)
		_, err := policies.Update(ctx, u, metav1.UpdateOptions{})
		require.NoError(t, err)
	}
	writer := &e2eStatusWriter{reports: map[string]*api.SandboxPolicyNodeStatus{}}
	controller, err := sandboxpolicy.NewController(client, sections, nil, writer, sandboxpolicy.Options{Node: api.NodeReference{Name: "node", UID: "node-uid"}, AgentNamespace: "agent", ExecHoldGrace: grace})
	require.NoError(t, err)
	// refresh applies the controller's selector as discovery does without
	// the fence census (snapshotBindings): to the container's API metadata,
	// before its runtime identity is known. The pod stays in the snapshot
	// only while a policy selects it or a hold keeps it.
	metadata := sandboxpolicy.Binding{PodUID: pod.PodUID, KubeletPodUID: pod.KubeletPodUID, Namespace: pod.Namespace, PodName: pod.PodName, ContainerName: pod.ContainerName, Kind: pod.Kind, PodLabels: pod.PodLabels, NamespaceLabels: pod.NamespaceLabels}
	refresh := func(label string) error {
		err := controller.Refresh(ctx, func(_ context.Context, selected func(sandboxpolicy.Binding) bool) ([]sandboxpolicy.Binding, error) {
			if selected(metadata) {
				return []sandboxpolicy.Binding{pod}, nil
			}
			t.Logf("SNAPSHOT %s: pod not selected", label)
			return nil, nil
		})
		t.Logf("REFRESH %s: err=%.400v", label, err)
		return err
	}
	var failures []string
	fail := func(format string, args ...any) {
		failures = append(failures, fmt.Sprintf(format, args...))
		t.Logf("MISMATCH "+format, args...)
	}
	ready := func(label, uid string, want metav1.ConditionStatus, reason string) {
		c, ok := writer.ready(uid)
		t.Logf("READY %s %s: %s %s %q", label, uid, c.Status, c.Reason, c.Message)
		if !ok || c.Status != want || (reason != "" && c.Reason != reason) {
			fail("%s: %s Ready %s/%s, want %s/%s", label, uid, c.Status, c.Reason, want, reason)
		}
	}
	refused := func(label string, err error, reason string) {
		var r *sandboxpolicy.BindingRefusedError
		if !errors.As(err, &r) || r.Reason != reason {
			fail("%s: refresh error %v, want %s", label, err, reason)
		}
	}
	// probe runs the denied and the allowed path once in the pod. want is
	// "enforce" (denied, deny verdict), "audit" (runs, would-deny verdict)
	// or "none" (both run, no refusal). uid, when set, is the policy the
	// verdict must be attributed to.
	probe := func(label, want, uid string) {
		mark := verdicts.count()
		before, _ := os.ReadFile(fmt.Sprintf("/proc/%d/root/tmp/result", pod.PID))
		require.NoError(t, e2eSend(ctx, pod.PID, "go"))
		var out string
		for range 200 {
			data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/root/tmp/result", pod.PID))
			if out = strings.TrimPrefix(string(data), string(before)); strings.Count(out, "\n") >= 2 {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		var got *sandboxpolicy.Verdict
		for i := 0; i < 60 && want != "none"; i++ {
			for _, v := range verdicts.since(mark) {
				if v.TargetPath == "/tmp/x/true" && v.CgroupID == pod.CgroupID && (v.Verdict == api.ActionDeny || v.WouldDeny) {
					got = &v
				}
			}
			if got != nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		denied := !strings.Contains(out, "deny rc=0")
		desc := "no verdict"
		if got != nil {
			desc = fmt.Sprintf("verdict %s would_deny=%v policy %s", got.Verdict, got.WouldDeny, got.Policy.UID)
		}
		t.Logf("EXEC %s: %q %s", label, out, desc)
		if !strings.Contains(out, "allow rc=0") {
			fail("%s: allowed path refused: %q", label, out)
		}
		switch want {
		case "enforce":
			if !denied || got == nil || got.Verdict != api.ActionDeny {
				fail("%s: not enforced (Strict): %q, %s", label, out, desc)
			}
		case "audit":
			if denied || got == nil || !got.WouldDeny {
				fail("%s: not audited: %q, %s", label, out, desc)
			}
		case "none":
			if denied {
				fail("%s: exec refused with no exec policy (EPERM window): %q", label, out)
			}
		}
		if got != nil && uid != "" && string(got.Policy.UID) != uid {
			fail("%s: verdict attributed to %s, want %s", label, got.Policy.UID, uid)
		}
	}
	class := map[api.PolicyMode]string{api.ModeEnforce: "enforce", api.ModeAudit: "audit"}

	create("uid-hold-1", mode)
	require.NoError(t, refresh("bind"))
	ready("bind", "uid-hold-1", metav1.ConditionTrue, "")
	probe("bind", class[mode], "uid-hold-1")

	if source, ok := strings.CutPrefix(hold, "switch-"); ok {
		require.Equal(t, api.ModeEnforce, mode, "the switch cases start Strict")
		require.True(t, sections.ExecModeSwitchSupported(), "the product image must advertise the class change")
		edit("uid-hold-1", api.ModeAudit, 2)
		if err := refresh("switched"); err != nil {
			fail("switched: %v", err)
		}
		ready("switched", "uid-hold-1", metav1.ConditionTrue, "")
		probe("switched", "audit", "uid-hold-1")
		send := func(cmd string) string {
			before, _ := os.ReadFile(fmt.Sprintf("/proc/%d/root/tmp/result", pod.PID))
			require.NoError(t, e2eSend(ctx, pod.PID, cmd))
			// The command's own line is its last ("chroot deny rc=0" comes
			// before "chroot rc=0").
			done := regexp.MustCompile(`(?m)^` + cmd + ` rc=.*\n`)
			var out string
			for range 200 {
				data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/root/tmp/result", pod.PID))
				if out = strings.TrimPrefix(string(data), string(before)); done.MatchString(out) {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			t.Logf("EXEC %s: %q", cmd, out)
			return out
		}
		census := func(label string) sandboxpolicy.ExecStrictCensus {
			c, err := sections.ExecStrictEligibility(ctx, pod)
			t.Logf("CENSUS %s: %+v err=%v", label, c, err)
			require.NoError(t, err)
			return c
		}
		// Each source of Audit history (DESIGN 4.4 step 1): the count the
		// refusal must name, and how a live one clears (nil: sticky for
		// the container's life).
		var want string
		var clear func()
		// No history before the source runs: what the refusals below name
		// comes from it.
		if census, err := sections.ExecStrictEligibility(ctx, pod); err != nil || !census.Eligible() {
			fail("census before %s: %v %v, want eligible", source, census, err)
		}
		switch source {
		case "tainted":
			// A live process started by a would-deny exec under Audit.
			want = "1 live processes"
			if out := send("taint"); !strings.Contains(out, "taint rc=0") {
				fail("taint: %q", out)
			}
			clear = func() {
				if out := send("untaint"); !strings.Contains(out, "untaint rc=0") {
					fail("untaint: %q", out)
				}
			}
		case "untracked":
			// A shell entered with crictl exec (ENTRY: no TASK), held open:
			// 1 untracked live task while it runs, and no lasting Audit
			// history, so once it exits the switch commits (the shipped
			// guarantee: a benign exec into an Audit container is not a
			// sandbox input change; DESIGN Q6, measured on 6.12 and 6.18).
			want = "1 untracked tasks; lasting Audit history (a root or mount change, a mapping-gate would-deny or an unchecked birth): no"
			if c := census("before crictl exec"); c.Sticky || c.Untracked != 0 {
				fail("before crictl exec: %+v", c)
			}
			shellCtx, kill := context.WithCancel(ctx)
			shell := exec.CommandContext(shellCtx, "crictl", "exec", "-i", id, "sh", "-c", "echo up; read x")
			stdin, err := shell.StdinPipe()
			require.NoError(t, err)
			stdout, err := shell.StdoutPipe()
			require.NoError(t, err)
			require.NoError(t, shell.Start())
			wait := sync.OnceValue(shell.Wait)
			t.Cleanup(func() { kill(); _ = wait() })
			line, err := bufio.NewReader(stdout).ReadString('\n')
			t.Logf("EXEC crictl exec shell: %q %v", line, err)
			require.Equal(t, "up\n", line)
			if c := census("crictl exec shell open"); c.Sticky || c.Untracked != 1 {
				fail("crictl exec shell open: %+v", c)
			}
			clear = func() {
				_ = stdin.Close()
				t.Logf("EXEC crictl exec shell exited: %v", wait())
				if c := census("crictl exec shell exited"); c.Sticky {
					fail("crictl exec shell exited: %+v", c)
				}
			}
		case "chroot":
			// A chroot under Audit: sticky, also after the process exits.
			want = "lasting Audit history (a root or mount change, a mapping-gate would-deny or an unchecked birth): yes"
			if out := send("chroot"); !strings.Contains(out, "chroot deny rc=") || !strings.Contains(out, "chroot rc=0") {
				fail("chroot: %q", out)
			}
		case "mnt":
			// A user and mount namespace under Audit (an Unconfined pod,
			// created with pods.sh kind blind): sticky.
			want = "lasting Audit history (a root or mount change, a mapping-gate would-deny or an unchecked birth): yes"
			if out := send("mnt"); !strings.Contains(out, "mnt deny rc=") || !strings.Contains(out, "mnt rc=0") {
				fail("mnt: %q", out)
			}
		default:
			t.Fatalf("unknown switch source %q", source)
		}
		edit("uid-hold-1", api.ModeEnforce, 3)
		refusedUntil := func(prefix string, n int) {
			for i := 1; i <= n; i++ {
				label := fmt.Sprintf("%s %d", prefix, i)
				_ = refresh(label)
				ready(label, "uid-hold-1", metav1.ConditionFalse, sandboxpolicy.ExecModeSwitchRestartRequired)
				if c, _ := writer.ready("uid-hold-1"); !strings.Contains(c.Message, "Audit history") || !strings.Contains(c.Message, want) || !strings.Contains(c.Message, "last-good Audit exec policy") {
					fail("%s: message %q, want the Audit history with %q and the kept Audit route", label, c.Message, want)
				}
				probe(label, "audit", "")
			}
		}
		refusedUntil(source, 2)
		if clear == nil {
			// Sticky: the process that caused it has exited.
			refusedUntil(source+", sticky", 2)
			require.Empty(t, failures)
			return
		}
		clear()
		// The live source is gone: a refresh switches in place once IG's
		// census no longer sees it (bounded wait, no fixed sleep).
		switched := false
		for i := 1; i <= 20 && !switched; i++ {
			label := fmt.Sprintf("cleared %d", i)
			err := refresh(label)
			c, _ := writer.ready("uid-hold-1")
			switched = err == nil && c.Status == metav1.ConditionTrue
			if !switched {
				time.Sleep(250 * time.Millisecond)
			}
		}
		if !switched {
			fail("cleared: never switched")
		}
		for i := 1; i <= 2; i++ {
			label := fmt.Sprintf("cleared, switched %d", i)
			if err := refresh(label); err != nil {
				fail("%s: %v", label, err)
			}
			ready(label, "uid-hold-1", metav1.ConditionTrue, "")
			probe(label, "enforce", "uid-hold-1")
		}
		require.Empty(t, failures)
		return
	}
	if hold == "switch" {
		require.Equal(t, api.ModeEnforce, mode, "the switch case starts Strict")
		require.True(t, sections.ExecModeSwitchSupported(), "the product image must advertise the class change")
		edit("uid-hold-1", api.ModeAudit, 2)
		for i := 1; i <= 2; i++ {
			label := fmt.Sprintf("switched %d", i)
			if err := refresh(label); err != nil {
				fail("%s: %v", label, err)
			}
			ready(label, "uid-hold-1", metav1.ConditionTrue, "")
			probe(label, "audit", "uid-hold-1")
		}
		// Back to Strict (SUB-10616): the audited probes have exited, so
		// IG's census reads no live Audit history and the route switches in
		// place.
		edit("uid-hold-1", api.ModeEnforce, 3)
		for i := 1; i <= 2; i++ {
			label := fmt.Sprintf("back to Strict %d", i)
			if err := refresh(label); err != nil {
				fail("%s: %v", label, err)
			}
			ready(label, "uid-hold-1", metav1.ConditionTrue, "")
			probe(label, "enforce", "uid-hold-1")
		}
		require.Empty(t, failures)
		return
	}

	require.NoError(t, policies.Delete(ctx, "hold", metav1.DeleteOptions{}))
	if err := refresh("held"); err != nil {
		fail("held: %v", err)
	}
	probe("held", "none", "")
	if err := refresh("held again"); err != nil {
		fail("held again: %v", err)
	}

	switch hold {
	case "same":
		create("uid-hold-2", mode)
		for i := 1; i <= 3; i++ {
			label := fmt.Sprintf("re-created %d", i)
			if err := refresh(label); err != nil {
				fail("%s: IG refused the re-created policy: %v", label, err)
			}
			ready(label, "uid-hold-2", metav1.ConditionTrue, "")
			probe(label, class[mode], "uid-hold-2")
		}
	case "modechange":
		create("uid-hold-2", other)
		probe("other class created", "none", "")
		if mode == api.ModeEnforce {
			// Held Strict, Audit back: switched in place (SUB-10615).
			for i := 1; i <= 2; i++ {
				label := fmt.Sprintf("switched back %d", i)
				if err := refresh(label); err != nil {
					fail("%s: %v", label, err)
				}
				ready(label, "uid-hold-2", metav1.ConditionTrue, "")
				probe(label, "audit", "uid-hold-2")
			}
			break
		}
		// Held Audit, Strict back: IG's census reads no live Audit history
		// (the audited probes exited), so the held route is switched to
		// Strict in place (SUB-10616, Q12).
		for i := 1; i <= 2; i++ {
			label := fmt.Sprintf("switched to Strict %d", i)
			if err := refresh(label); err != nil {
				fail("%s: %v", label, err)
			}
			ready(label, "uid-hold-2", metav1.ConditionTrue, "")
			probe(label, "enforce", "uid-hold-2")
		}
	case "expiry":
		time.Sleep(grace + time.Second)
		if err := refresh("expired"); err != nil {
			fail("expired: %v", err)
		}
		probe("expired", "none", "")
		create("uid-hold-2", mode)
		for i := 1; i <= 2; i++ {
			label := fmt.Sprintf("after expiry %d", i)
			refused(label, refresh(label), sandboxpolicy.ExecHoldExpired)
			ready(label, "uid-hold-2", metav1.ConditionFalse, sandboxpolicy.ExecHoldExpired)
			probe(label, "none", "")
		}
	}
	require.Empty(t, failures)
}
