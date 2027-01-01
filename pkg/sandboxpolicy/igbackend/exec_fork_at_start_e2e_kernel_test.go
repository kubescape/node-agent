package igbackend

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	nriapi "github.com/containerd/nri/pkg/api"
	"github.com/containerd/nri/pkg/stub"
	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime/local"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	orasoci "oras.land/oras-go/v2/content/oci"
)

// TestExecForkAtStartE2EKernel (SUB-10285) shows why a Strict exec binding
// must be made before the container starts: a container whose init forks
// at once (pods.sh kind fork-serve: a background sleep, then the serve
// loop) is
//
//	at start     bound Strict from an NRI StartContainer handler (the start
//	             gate's point: the task is Created, its init has not run;
//	             ContainerdFullSource.SetPrestart, as the gate's
//	             BindStarting does), then started: the bind commits, the
//	             fork happens under the binding, the denied path is refused
//	             with a deny verdict and the allowed path runs;
//	after start  bound only once it runs (the gate off): IG's first
//	             adoption pass finds the forked sleep and refuses the bind
//	             (AdoptionIdentity).
//
// Opt-in, root, BPF LSM, on a disposable containerd 2 guest with NRI on its
// default socket and no other NRI plugin that refuses starts:
// IG_EXEC_E2E=1, IG_EXEC_E2E_PODS (testdata/kernel-e2e/pods.sh), layout,
// image and digest as in TestExecRootContractE2EKernel. The mode is
// enforce. The handler must answer within containerd's NRI request timeout
// (2 s by default); a slower bind fails the test.
func TestExecForkAtStartE2EKernel(t *testing.T) {
	if os.Getenv("IG_EXEC_E2E") != "1" || os.Getenv("IG_EXEC_E2E_PODS") == "" {
		t.Skip("explicit disposable containerd guest opt-in required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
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
	verdicts := &e2eReceiver{}
	backend, err := NewFull(engine, source, verdicts, func(err error) { t.Logf("backend report: %v", err) })
	require.NoError(t, err)
	defer func() {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), time.Minute)
		defer closeCancel()
		t.Logf("backend close: %v", backend.Close(closeCtx))
		t.Logf("source close: %v", source.Close())
	}()
	pods := os.Getenv("IG_EXEC_E2E_PODS")
	// podsCmd is bounded by ctx; WaitDelay bounds the wait for pipes a
	// killed pods.sh left to its children.
	podsCmd := func(ctx context.Context, args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, pods, args...)
		cmd.WaitDelay = 10 * time.Second
		return cmd
	}
	// cleanup removes a pod with its own bounded context: the test's ctx is
	// canceled (deferred) before t.Cleanup runs.
	cleanup := func(name string) {
		t.Cleanup(func() {
			cctx, ccancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer ccancel()
			out, err := podsCmd(cctx, "remove", name).CombinedOutput()
			t.Logf("remove %s: %v %s", name, err, strings.TrimSpace(string(out)))
		})
	}
	run := func(args ...string) string {
		t.Helper()
		out, err := podsCmd(ctx, args...).Output()
		require.NoError(t, err, "pods.sh %v", args)
		return strings.TrimSpace(string(out))
	}
	pod := func(cmd, name string) string {
		cleanup(name)
		id := run(cmd, name, "fork-serve")
		require.True(t, fullContainerID(id), "%s %s: %q", cmd, name, id)
		return id
	}
	plan := func(id string) sandboxpolicy.Plan {
		return sandboxpolicy.Plan{Revision: "fas-" + id[:8], Policies: []sandboxpolicy.CompiledPolicy{{
			Identity: sandboxpolicy.PolicyIdentity{UID: "uid-fas", Namespace: "rc", Name: "fas"}, Revision: "r1", Mode: api.ModeEnforce, RootRole: "root",
			Exec: api.ExecSection{Default: api.ActionAllow, Rules: []api.ExecRule{{Rule: api.Rule{Name: "deny-x", Action: api.ActionDeny}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/tmp/x/true"}}}}}},
		}}}
	}
	bind := func(b sandboxpolicy.Binding) error {
		result, err := backend.Replace(ctx, b, plan(b.ContainerID))
		if err == nil && !result.Committed {
			err = errors.New("not committed")
		}
		return err
	}
	tasks := func(b sandboxpolicy.Binding) int {
		data, err := os.ReadFile("/sys/fs/cgroup" + b.CgroupPath + "/cgroup.procs")
		require.NoError(t, err)
		return len(strings.Fields(string(data)))
	}

	// After start (first: its bind also starts the engine, which an NRI
	// handler has no time for): the fork is already there, IG refuses the
	// adoption.
	after := e2eBinding(t, ctx, source, pod("create", "fas-after"))
	after.ContainerName = "c"
	require.GreaterOrEqual(t, tasks(after), 2, "the init did not fork")
	err = bind(after)
	var refused *fullruntime.ErrSharedAdoptionRefused
	t.Logf("FAS after start: %v", err)
	require.True(t, errors.As(err, &refused) && refused.Reason == fullruntime.AdoptionRefusedIdentity, "after start: %v, want an AdoptionIdentity refusal", err)
	_, _ = backend.Withdraw(ctx, after)
	removed, err := podsCmd(ctx, "remove", "fas-after").CombinedOutput()
	require.NoError(t, err, "remove fas-after: %s", removed)

	// At start: an NRI plugin binds the container in its StartContainer
	// handler, before containerd starts the task.
	type startBind struct {
		b    sandboxpolicy.Binding
		err  error
		took time.Duration
	}
	bound := make(chan startBind, 1)
	plugin := &fasPlugin{start: func(pod *nriapi.PodSandbox, ctr *nriapi.Container) error {
		if pod.GetName() != "slot-fas-start" {
			return nil
		}
		begin := time.Now()
		b, err := fasBinding(ctx, source, ctr.GetId())
		if err == nil && b.PID != ctr.GetPid() {
			err = fmt.Errorf("evidence PID %d, NRI init PID %d", b.PID, ctr.GetPid())
		}
		if err != nil {
			bound <- startBind{b: b, err: err}
			return err
		}
		source.SetPrestart(func(x sandboxpolicy.Binding) bool { return x.ContainerID == ctr.GetId() && x.PID == ctr.GetPid() })
		bindCtx, bindCancel := context.WithTimeout(ctx, 1800*time.Millisecond)
		defer bindCancel()
		result, err := backend.Replace(bindCtx, b, plan(b.ContainerID))
		if err == nil && !result.Committed {
			err = errors.New("not committed")
		}
		bound <- startBind{b: b, err: err, took: time.Since(begin)}
		return err
	}}
	nri, err := stub.New(plugin, stub.WithPluginName("fork-at-start-e2e"), stub.WithPluginIdx("90"), stub.WithSocketPath("/var/run/nri/nri.sock"))
	require.NoError(t, err)
	require.NoError(t, nri.Start(ctx))
	t.Cleanup(nri.Stop)
	cleanup("fas-start")
	created, createErr := podsCmd(ctx, "create", "fas-start", "fork-serve").Output()
	nri.Stop()
	var at startBind
	select {
	case at = <-bound:
	case <-time.After(10 * time.Second):
		t.Fatalf("the NRI StartContainer handler never ran for slot-fas-start (create: %v)", createErr)
	}
	t.Logf("FAS at start: bind %v in %v", at.err, at.took)
	require.NoError(t, at.err, "bind at StartContainer")
	require.NoError(t, createErr, "create fas-start")
	b := at.b
	require.Equal(t, strings.TrimSpace(string(created)), b.ContainerID)
	require.GreaterOrEqual(t, tasks(b), 2, "the init did not fork")
	mark := verdicts.count()
	require.NoError(t, e2eSend(ctx, b.PID, "go"))
	var out string
	for range 200 {
		data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/root/tmp/result", b.PID))
		if out = string(data); strings.Count(out, "\n") >= 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("FAS at start: tasks %d result %q", tasks(b), out)
	require.Contains(t, strings.Split(out, "\n"), "deny rc=126", "the denied exec did not fail with EACCES")
	require.Contains(t, out, "allow rc=0")
	var denied *sandboxpolicy.Verdict
	for range 60 {
		for _, v := range verdicts.since(mark) {
			if v.TargetPath == "/tmp/x/true" && v.CgroupID == b.CgroupID && v.Verdict == api.ActionDeny && !v.WouldDeny {
				denied = &v
			}
		}
		if denied != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	require.NotNil(t, denied, "no deny verdict for /tmp/x/true")
	t.Logf("FAS at start: deny verdict policy %s rule %s", denied.Policy.UID, denied.Rule)
	_, err = backend.Withdraw(ctx, b)
	t.Logf("FAS at start: withdraw %v", err)
}

// fasPlugin is an NRI plugin that handles StartContainer only.
type fasPlugin struct {
	start func(*nriapi.PodSandbox, *nriapi.Container) error
}

func (p *fasPlugin) StartContainer(_ context.Context, pod *nriapi.PodSandbox, ctr *nriapi.Container) error {
	return p.start(pod, ctr)
}

// fasBinding is e2eBinding for a handler goroutine: it returns its error.
func fasBinding(ctx context.Context, source *ContainerdFullSource, id string) (sandboxpolicy.Binding, error) {
	evidence, err := source.source.Evidence(ctx, id)
	if err != nil {
		return sandboxpolicy.Binding{}, err
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", evidence.PID))
	if err != nil {
		return sandboxpolicy.Binding{}, err
	}
	var cg string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "0::") {
			cg = strings.TrimPrefix(line, "0::")
		}
	}
	var cgroup, mountns unix.Stat_t
	if err := unix.Stat("/sys/fs/cgroup"+cg, &cgroup); err != nil {
		return sandboxpolicy.Binding{}, err
	}
	if err := unix.Stat(fmt.Sprintf("/proc/%d/ns/mnt", evidence.PID), &mountns); err != nil {
		return sandboxpolicy.Binding{}, err
	}
	return sandboxpolicy.Binding{Runtime: "containerd", ContainerID: id, PID: evidence.PID, CgroupID: cgroup.Ino, CgroupPath: cg, MountNamespace: mountns.Ino, ContainerName: "c"}, nil
}
