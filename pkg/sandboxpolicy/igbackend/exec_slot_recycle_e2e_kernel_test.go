package igbackend

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime/local"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	orasoci "oras.land/oras-go/v2/content/oci"
)

// TestExecSlotRecycleE2EKernel checks that a refused adoption frees its
// binding slot: one engine, IG_EXEC_E2E_ROUNDS rounds, each for two refusals:
//
//	fork    the init forked before Bind: IG's first adoption pass finds a
//	        second task in the cgroup (AdoptionIdentity)
//	userns  the init enters a new user namespace after node-agent's last
//	        lease Check, before IG's adoption finish
//	        (AdoptionUserNamespaceNotHost)
//
// For each: bind the pod (adoption refused), then bind fresh pods into every
// other slot (the profile's Bindings - 1): all must commit. IG releases a
// refused slot once its TASK account drained: under Strict when the cgroup is
// empty, under Audit at once for fork (no task marked) and when the marked
// init exits for userns. So while the refused pod runs, one more pod must be
// refused with ErrSharedBindingCapacity (the slot is held), except Audit
// fork, where it must bind (the slot was released at once). Remove the
// refused pod, wait for its cgroup to empty and its slot to leave IG's
// status: a pod left out must then commit (the slot was released). Every
// fresh pod is then withdrawn and removed. Opt-in, root,
// BPF LSM. IG_EXEC_E2E_PODS is a script (testdata/kernel-e2e/pods.sh):
// "<script> create <name> <fork|serve|userns>" prints the container ID,
// "<script> remove <name>" removes the pod. IG_EXEC_E2E_RACE_AT (default 2,
// the lease Checks one bind takes) is the lease Check after which the userns
// pod is sent "race". Layout, image, digest and mode as in
// TestExecRootContractE2EKernel.
func TestExecSlotRecycleE2EKernel(t *testing.T) {
	if os.Getenv("IG_EXEC_E2E") != "1" || os.Getenv("IG_EXEC_E2E_PODS") == "" {
		t.Skip("explicit disposable containerd guest opt-in required")
	}
	mode := api.PolicyMode(os.Getenv("IG_EXEC_E2E_MODE"))
	rounds, raceAt := 3, 2
	if v := os.Getenv("IG_EXEC_E2E_ROUNDS"); v != "" {
		_, err := fmt.Sscan(v, &rounds)
		require.NoError(t, err)
	}
	require.Positive(t, rounds, "IG_EXEC_E2E_ROUNDS")
	if v := os.Getenv("IG_EXEC_E2E_RACE_AT"); v != "" {
		_, err := fmt.Sscan(v, &raceAt)
		require.NoError(t, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Minute)
	defer cancel()
	store, err := orasoci.New(os.Getenv("IG_EXEC_E2E_LAYOUT"))
	require.NoError(t, err)
	var profile *fullruntime.SharedProfile
	for _, pin := range fullruntime.SharedProductImages() {
		if pin.Image == os.Getenv("IG_EXEC_E2E_IMAGE") {
			profile = &pin.SharedProfile
			require.Equal(t, productLayoutManifest(t, store, pin.Image), os.Getenv("IG_EXEC_E2E_DIGEST"))
			// IG_EXEC_E2E_SLOTS loads the node with that many binding slots
			// (sandboxPolicyExecBindingSlots), through IG's ProfileWithBindings.
			if v := os.Getenv("IG_EXEC_E2E_SLOTS"); v != "" {
				var n int
				_, err := fmt.Sscan(v, &n)
				require.NoError(t, err, "IG_EXEC_E2E_SLOTS")
				sized, err := pin.ProfileWithBindings(n)
				require.NoError(t, err, "IG_EXEC_E2E_SLOTS")
				profile = &sized
			}
		}
	}
	require.NotNil(t, profile)
	t.Logf("SLOT profile %s: %d binding slots, TASK share %d", os.Getenv("IG_EXEC_E2E_IMAGE"), profile.Bindings, profile.PerBinding.Tasks)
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
	// The userns refusal races IG's adoption: after the raceAt-th lease
	// Check of its bind, the init enters a new user namespace.
	wrapped := &e2eSource{inner: source}
	backend, err := NewFull(engine, wrapped, nil, func(err error) { t.Logf("backend report: %v", err) })
	require.NoError(t, err)
	defer func() {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), time.Minute)
		defer closeCancel()
		t.Logf("backend close: %v", backend.Close(closeCtx))
		t.Logf("source close: %v", source.Close())
	}()
	pods := os.Getenv("IG_EXEC_E2E_PODS")
	remove := func(name string) error {
		out, err := exec.Command(pods, "remove", name).CombinedOutput()
		t.Logf("remove %s: %v %s", name, err, strings.TrimSpace(string(out)))
		return err
	}
	// create registers the pod's removal before it starts it, so a failure
	// later in the round never leaves it running; the round still removes
	// it explicitly where it checks the slot release.
	create := func(name, kind string) string {
		t.Cleanup(func() { _ = remove(name) })
		out, err := exec.Command(pods, "create", name, kind).Output()
		require.NoError(t, err, "create %s", name)
		id := strings.TrimSpace(string(out))
		require.True(t, fullContainerID(id), "create %s: %q", name, id)
		return id
	}
	var bind func(id string, race bool) (sandboxpolicy.Binding, error)
	// bindRetry retries a capacity refusal for 30 s: a slot withdrawn just
	// before may still be recycling. IG refuses capacity before node-agent's
	// first lease Check, so a retried race bind still races at raceAt.
	bindRetry := func(id string, race bool) (sandboxpolicy.Binding, error) {
		deadline := time.Now().Add(30 * time.Second)
		for {
			b, err := bind(id, race)
			if !errors.Is(err, fullruntime.ErrSharedBindingCapacity) || time.Now().After(deadline) {
				return b, err
			}
			_, _ = backend.Withdraw(ctx, b)
			time.Sleep(500 * time.Millisecond)
		}
	}
	bind = func(id string, race bool) (sandboxpolicy.Binding, error) {
		evidence, err := source.source.Evidence(ctx, id)
		require.NoError(t, err)
		wrapped.checks.Store(0)
		wrapped.raceAt, wrapped.race = 0, nil
		if race {
			wrapped.raceAt, wrapped.race = raceAt, e2eRaceTrigger(t, evidence.PID, raceAt)
		}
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
		b := sandboxpolicy.Binding{Runtime: "containerd", ContainerID: id, PID: evidence.PID, CgroupID: cgroup.Ino, CgroupPath: cg, MountNamespace: mountns.Ino, ContainerName: "c"}
		plan := sandboxpolicy.Plan{Revision: "slot-" + id[:8], Policies: []sandboxpolicy.CompiledPolicy{{
			Identity: sandboxpolicy.PolicyIdentity{UID: "uid-slot", Namespace: "rc", Name: "slot"}, Revision: "r1", Mode: mode, RootRole: "root",
			Exec: api.ExecSection{Default: api.ActionAllow, Rules: []api.ExecRule{{Rule: api.Rule{Name: "deny-x", Action: api.ActionDeny}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/tmp/x/true"}}}}}},
		}}}
		result, err := backend.Replace(ctx, b, plan)
		if err == nil && !result.Committed {
			err = fmt.Errorf("not committed")
		}
		return b, err
	}
	degraded := func() string {
		status := &api.NodeStatus{Conditions: []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Reconciled"}}}
		ApplySharedNodeHealth(status, engine.Health(), 1, metav1.Now())
		out := ""
		for _, c := range status.Conditions {
			out += fmt.Sprintf("%s=%s %s: %.400s; ", c.Type, c.Status, c.Reason, c.Message)
		}
		return out
	}
	health := func(label string) { t.Logf("SLOT %s node %s", label, degraded()) }
	// waitEmpty waits up to 30 s for the cgroup to be empty or gone; any
	// other read error never counts as empty.
	waitEmpty := func(path string) {
		var last error
		for range 300 {
			data, err := os.ReadFile("/sys/fs/cgroup" + path + "/cgroup.procs")
			switch {
			case errors.Is(err, fs.ErrNotExist):
				t.Logf("cgroup %s gone", path)
				return
			case err == nil && strings.TrimSpace(string(data)) == "":
				t.Logf("cgroup %s empty", path)
				return
			}
			last = err
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("cgroup %s did not empty in 30 s (last read error: %v)", path, last)
	}
	// recycle runs one refusal of kind and reports whether its slot was
	// released and both fresh pods then bound.
	recycle := func(round int, kind string) bool {
		ok := true
		name := fmt.Sprintf("%s-%d", kind, round)
		refusedBinding, err := bindRetry(create(name, kind), kind == "userns")
		var adoption *fullruntime.ErrSharedAdoptionRefused
		reason := ""
		if errors.As(err, &adoption) {
			reason = adoption.Reason
		}
		t.Logf("SLOT round %d %s init: err=%v adoption=%q", round, kind, err, reason)
		want := map[string]string{"fork": fullruntime.AdoptionRefusedIdentity, "userns": fullruntime.AdoptionUserNamespaceNotHost}[kind]
		if err == nil || reason != want {
			t.Logf("SLOT round %d %s: want an adoption refusal %q", round, kind, want)
			ok = false
		}
		health(fmt.Sprintf("round %d %s after refusal", round, kind))
		// Fill every other slot; the pod after them must be left out.
		var bound []sandboxpolicy.Binding
		var pods []string
		for j := 1; j < int(profile.Bindings); j++ {
			pod := fmt.Sprintf("fill-%s-%d-%d", kind, round, j)
			pods = append(pods, pod)
			b, err := bindRetry(create(pod, "serve"), false)
			if err != nil {
				t.Logf("SLOT round %d %s fill pod %d: err=%v", round, kind, j, err)
				ok = false
				_, _ = backend.Withdraw(ctx, b)
				continue
			}
			bound = append(bound, b)
		}
		t.Logf("SLOT round %d %s filled %d/%d other slots", round, kind, len(bound), profile.Bindings-1)
		extraPod := fmt.Sprintf("extra-%s-%d", kind, round)
		pods = append(pods, extraPod)
		extraID := create(extraPod, "serve")
		held := mode == api.ModeEnforce || kind == "userns"
		var extra sandboxpolicy.Binding
		if held {
			extra, err = bind(extraID, false)
			t.Logf("SLOT round %d %s extra pod while the refused pod runs: err=%v", round, kind, err)
			if !errors.Is(err, fullruntime.ErrSharedBindingCapacity) {
				t.Logf("SLOT round %d %s: the extra pod was not refused for capacity: the refused pod's slot is not held", round, kind)
				ok = false
			}
			// The refusal counts the slots the node loaded, not the object's.
			var refused *sandboxpolicy.BindingRefusedError
			if of := fmt.Sprintf(" of %d held by IG", profile.Bindings); !errors.As(err, &refused) || refused.Reason != sandboxpolicy.ExecBindingCapacityExhausted || !strings.Contains(refused.Detail, of) {
				t.Logf("SLOT round %d %s: the capacity refusal is not ExecBindingCapacityExhausted %q: %v", round, kind, of, err)
				ok = false
			} else {
				t.Logf("SLOT round %d %s CAPACITY %s", round, kind, refused.Detail)
			}
		} else {
			extra, err = bindRetry(extraID, false)
			t.Logf("SLOT round %d %s extra pod while the refused pod runs (Audit fork: released at once): err=%v", round, kind, err)
			if err != nil {
				t.Logf("SLOT round %d %s: the extra pod did not bind: the refused pod's slot was not released", round, kind)
				ok = false
			}
		}
		if err == nil {
			bound = append(bound, extra)
		} else {
			_, _ = backend.Withdraw(ctx, extra)
		}
		require.NoError(t, remove(name), "remove refused pod %s", name)
		waitEmpty(refusedBinding.CgroupPath)
		_, werr := backend.Withdraw(ctx, refusedBinding)
		t.Logf("SLOT round %d %s withdraw refused binding: %v", round, kind, werr)
		// Wait for the refused slot to leave IG's status (up to 120 s).
		marker := fmt.Sprintf("cgroup %d ", refusedBinding.CgroupID)
		start, released := time.Now(), false
		for i := 0; i <= 120; i++ {
			state := degraded()
			if !strings.Contains(state, marker) {
				t.Logf("SLOT round %d %s RELEASED after %.0fs: %s", round, kind, time.Since(start).Seconds(), state)
				released = true
				break
			}
			if i%10 == 0 {
				t.Logf("SLOT round %d %s t=%ds still listed: %s", round, kind, i, state)
			}
			time.Sleep(time.Second)
		}
		if !released {
			t.Logf("SLOT round %d %s RELEASED never (120 s): %s", round, kind, degraded())
			ok = false
		}
		// The released slot takes the pod left out.
		if held {
			extra, err = bindRetry(extraID, false)
			t.Logf("SLOT round %d %s extra pod after the release: err=%v", round, kind, err)
			if err != nil {
				ok = false
				_, _ = backend.Withdraw(ctx, extra)
			} else {
				bound = append(bound, extra)
			}
		}
		for _, b := range bound {
			_, err := backend.Withdraw(ctx, b)
			if err != nil {
				t.Logf("SLOT round %d %s withdraw fresh %s: %v", round, kind, b.ContainerID[:8], err)
			}
		}
		for _, pod := range pods {
			require.NoError(t, remove(pod), "remove fresh pod %s", pod)
		}
		for _, b := range bound {
			waitEmpty(b.CgroupPath)
		}
		time.Sleep(2 * time.Second)
		health(fmt.Sprintf("round %d %s end", round, kind))
		return ok
	}
	failures := 0
	for round := 1; round <= rounds; round++ {
		for _, kind := range []string{"fork", "userns"} {
			if !recycle(round, kind) {
				failures++
			}
		}
	}
	require.Zero(t, failures, "refusals whose slot was not held while the pod ran, or not released after it was removed")
}
