package igbackend

import (
	"context"
	"errors"
	"fmt"
	"os"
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
	orasoci "oras.land/oras-go/v2/content/oci"
)

// TestExecRootContractE2EKernel binds one running containerd CRI container
// through node-agent's production exec path (FullBackend, ContainerdFullSource,
// the shared product engine on IG's product image, IG adoption) and checks
// the outcome. Opt-in, root, BPF LSM, a disposable host. The driver creates
// the container; its init must serve a FIFO at /tmp/ctl:
//
//	go    run /tmp/x/true (denied by the policy) and /tmp/y/true (allowed),
//	      appending "deny rc=N" and "allow rc=N" to /tmp/result
//	race  exec the race variant's command (unshare -U, unshare -U -m, or
//	      chroot)
//
// Environment:
//
//	IG_EXEC_E2E=1
//	IG_EXEC_E2E_LAYOUT         OCI layout holding the product image
//	IG_EXEC_E2E_IMAGE          image reference (enforce-exec-shared:g19pkg128)
//	IG_EXEC_E2E_DIGEST         its amd64 manifest digest
//	IG_IMAGE_EVIDENCE_CONTAINER_ID
//	IG_EXEC_E2E_MODE           enforce (Strict) or audit
//	IG_EXEC_E2E_EXPECT         enforce | refused:<Reason> | error:<text> |
//	                           root-blind | any
//	IG_EXEC_E2E_RACE_AT        optional N: after IG's N-th lease Check passes,
//	                           send "race" and wait for the init's user or
//	                           mount namespace or root to change before
//	                           returning
//
// A race that leaves the host user namespace after the last lease Check
// (unshare -U) is refused by IG's adoption finish
// (AdoptionUserNamespaceNotHost): expect refused:ExecUserNamespaceNotHost in
// either mode. One that also unshares the mount namespace is caught by
// node-agent's lease, which pins the init's mount namespace: expect
// error:init mount namespace changed. A chroot
// after the last lease Check is refused by IG (AdoptionRootNotNamespaceRoot):
// expect refused:ExecContainerRootMoved. See
// docs/features/sandbox-policy-kernel-e2e.md for a guest run.
func TestExecRootContractE2EKernel(t *testing.T) {
	if os.Getenv("IG_EXEC_E2E") != "1" {
		t.Skip("explicit disposable containerd guest opt-in required")
	}
	id := os.Getenv("IG_IMAGE_EVIDENCE_CONTAINER_ID")
	mode := api.PolicyMode(os.Getenv("IG_EXEC_E2E_MODE"))
	expect := os.Getenv("IG_EXEC_E2E_EXPECT")
	require.True(t, fullContainerID(id))
	require.Contains(t, []api.PolicyMode{api.ModeEnforce, api.ModeAudit}, mode)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	store, err := orasoci.New(os.Getenv("IG_EXEC_E2E_LAYOUT"))
	require.NoError(t, err)
	var profile *fullruntime.SharedProfile
	for _, pin := range fullruntime.SharedProductImagePins() {
		if pin.Image == os.Getenv("IG_EXEC_E2E_IMAGE") {
			profile = &pin.SharedProfile
			require.Equal(t, pin.ManifestDigest, os.Getenv("IG_EXEC_E2E_DIGEST"), "image digest is not IG's pin")
		}
	}
	require.NotNil(t, profile, "IG pins no such image")
	rt := local.New()
	require.NoError(t, rt.Init(nil))
	defer rt.Close()
	var errs []error
	var errMu sync.Mutex
	onError := func(err error) {
		errMu.Lock()
		errs = append(errs, err)
		errMu.Unlock()
		t.Logf("engine report: %v", err)
	}
	engine, err := NewSharedProductEngine(ctx, rt, SharedProductConfig{
		Image:             SharedProductImage{Image: os.Getenv("IG_EXEC_E2E_IMAGE"), ManifestDigest: os.Getenv("IG_EXEC_E2E_DIGEST"), Profile: profile},
		Store:             store,
		ContainerdAddress: "/run/containerd/containerd.sock",
		ImageProcRoot:     "/proc", ImageHostRoot: "/",
	}, onError)
	require.NoError(t, err)
	source, err := NewContainerdFullSource("/run/containerd/containerd.sock", "/", "/proc", "/sys/fs/cgroup", ImageIndexLimits{})
	require.NoError(t, err)
	evidence, err := source.source.Evidence(ctx, id)
	require.NoError(t, err)
	pid := evidence.PID
	proc := func(name string) string { return fmt.Sprintf("/proc/%d/%s", pid, name) }

	raceAt := 0
	if v := os.Getenv("IG_EXEC_E2E_RACE_AT"); v != "" {
		_, err = fmt.Sscan(v, &raceAt)
		require.NoError(t, err)
	}
	wrapped := &e2eSource{inner: source, raceAt: raceAt, race: func() error {
		read := func() string {
			user, _ := os.Readlink(proc("ns/user"))
			mnt, _ := os.Readlink(proc("ns/mnt"))
			root, _ := os.Readlink(proc("root"))
			return user + " " + mnt + " root=" + root
		}
		before := read()
		if err := os.WriteFile(proc("root/tmp/ctl"), []byte("race\n"), 0); err != nil {
			return err
		}
		for range 300 {
			if now := read(); now != before {
				t.Logf("RACE: init changed after lease Check %d: %s -> %s", raceAt, before, now)
				return nil
			}
			time.Sleep(10 * time.Millisecond)
		}
		return fmt.Errorf("race trigger: init user namespace, mount namespace and root did not change")
	}}
	verdicts := &e2eReceiver{}
	backend, err := NewFull(engine, wrapped, verdicts, onError)
	require.NoError(t, err)

	data, err := os.ReadFile(proc("cgroup"))
	require.NoError(t, err)
	var cg string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "0::") {
			cg = strings.TrimPrefix(line, "0::")
		}
	}
	var cgroup, mountns unix.Stat_t
	require.NoError(t, unix.Stat("/sys/fs/cgroup"+cg, &cgroup))
	require.NoError(t, unix.Stat(proc("ns/mnt"), &mountns))
	binding := sandboxpolicy.Binding{Runtime: "containerd", ContainerID: id, PID: pid, CgroupID: cgroup.Ino, CgroupPath: cg, MountNamespace: mountns.Ino, ContainerName: "c"}
	uid := "uid-e2e"
	plan := sandboxpolicy.Plan{Revision: "e2e-1", Policies: []sandboxpolicy.CompiledPolicy{{
		Identity: sandboxpolicy.PolicyIdentity{UID: "uid-e2e", Namespace: "rc", Name: "e2e"}, Revision: "r1", Mode: mode, RootRole: "root",
		Exec: api.ExecSection{Default: api.ActionAllow, Rules: []api.ExecRule{{Rule: api.Rule{Name: "deny-x", Action: api.ActionDeny}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/tmp/x/true"}}}}}},
	}}}
	result, err := backend.Replace(ctx, binding, plan)
	var refused *sandboxpolicy.BindingRefusedError
	reason := ""
	if errors.As(err, &refused) {
		reason = refused.Reason
	}
	t.Logf("RESULT replace committed=%v unconfirmed=%v err=%v reason=%q lease_checks=%d", result.Committed, result.ProtectionUnconfirmed, err, reason, wrapped.checks.Load())
	defer func() {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), time.Minute)
		defer closeCancel()
		if _, err := backend.Withdraw(closeCtx, binding); err != nil {
			t.Logf("withdraw: %v", err)
		}
		if err := backend.Close(closeCtx); err != nil {
			t.Logf("backend close: %v", err)
		}
		if err := source.Close(); err != nil {
			t.Logf("source close: %v", err)
		}
	}()
	switch {
	case expect == "any":
		return
	case strings.HasPrefix(expect, "refused:"):
		require.Error(t, err)
		require.Equal(t, strings.TrimPrefix(expect, "refused:"), reason, "replace error: %v", err)
		return
	case strings.HasPrefix(expect, "error:"):
		require.ErrorContains(t, err, strings.TrimPrefix(expect, "error:"))
		return
	case expect == "root-blind":
		rootBlind(t, ctx, backend, binding, plan, verdicts, proc, mode)
		return
	case expect != "enforce":
		t.Fatalf("unknown IG_EXEC_E2E_EXPECT %q", expect)
	}
	require.NoError(t, err)
	require.True(t, result.Committed)
	require.NoError(t, backend.Attest(ctx, binding, plan.Revision), "committed binding must attest (IG Protected)")
	root, ok := backend.ExecRootStatus("uid-e2e")
	t.Logf("RESULT root status %+v ok=%v", root, ok)
	require.True(t, ok)
	require.Zero(t, root.Unanchored, "kernel root anchor must be recorded")

	require.NoError(t, os.WriteFile(proc("root/tmp/ctl"), []byte("go\n"), 0))
	var out string
	for range 200 {
		b, _ := os.ReadFile(proc("root/tmp/result"))
		if out = string(b); strings.Count(out, "\n") >= 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("RESULT exec: %q", out)
	if mode == api.ModeEnforce {
		require.Contains(t, out, "allow rc=0")
		require.NotContains(t, out, "deny rc=0", "Strict must deny /tmp/x/true")
	} else {
		require.Contains(t, out, "allow rc=0")
		require.Contains(t, out, "deny rc=0", "Audit must not block")
	}
	var match *sandboxpolicy.Verdict
	for range 100 {
		if match = verdicts.find(uid, "/tmp/x/true"); match != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	require.NotNil(t, match, "no verdict for /tmp/x/true (got %d verdicts)", verdicts.count())
	t.Logf("RESULT verdict target=%s verdict=%s wouldDeny=%v mode=%s rule=%s reason=%q", match.TargetPath, match.Verdict, match.WouldDeny, match.Mode, match.Rule, match.Reason)
	if mode == api.ModeEnforce {
		require.Equal(t, api.ActionDeny, match.Verdict)
	} else {
		require.True(t, match.WouldDeny)
	}
	root, _ = backend.ExecRootStatus("uid-e2e")
	t.Logf("RESULT root status after exec %+v", root)
}

type e2eReceiver struct {
	mu       sync.Mutex
	verdicts []sandboxpolicy.Verdict
}

func (r *e2eReceiver) ReportVerdict(_ context.Context, v sandboxpolicy.Verdict) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.verdicts = append(r.verdicts, v)
	return nil
}
func (r *e2eReceiver) find(_ string, target string) *sandboxpolicy.Verdict {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.verdicts {
		if r.verdicts[i].TargetPath == target {
			v := r.verdicts[i]
			return &v
		}
	}
	return nil
}
func (r *e2eReceiver) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.verdicts)
}

// e2eSource counts the lease Checks IG makes and can run the race trigger
// after the N-th passes (no Check runs after the last one before adoption).
type e2eSource struct {
	inner  *ContainerdFullSource
	raceAt int
	race   func() error
	checks atomic.Int64
}

func (s *e2eSource) Prepare(ctx context.Context, b sandboxpolicy.Binding) (FullBindingLease, error) {
	lease, err := s.inner.Prepare(ctx, b)
	if lease == nil {
		return nil, err
	}
	return &e2eLease{containerdFullLease: lease.(*containerdFullLease), source: s}, err
}

type e2eLease struct {
	*containerdFullLease
	source *e2eSource
}

func (l *e2eLease) Check(ctx context.Context) error {
	if err := l.containerdFullLease.Check(ctx); err != nil {
		return err
	}
	if n := l.source.checks.Add(1); l.source.raceAt != 0 && n == int64(l.source.raceAt) {
		return l.source.race()
	}
	return nil
}

// rootBlind records every verdict field of execs that leave the binding's
// anchored root after adoption: "mnt" (a child unshares user and mount
// namespaces, then execs the denied path) and "chroot" (a child chroots into
// /w/fake, which holds a copy of the denied path, and execs it). Observe only.
func rootBlind(t *testing.T, ctx context.Context, backend *FullBackend, binding sandboxpolicy.Binding, plan sandboxpolicy.Plan, verdicts *e2eReceiver, proc func(string) string, mode api.PolicyMode) {
	t.Logf("BLIND attest: %v", backend.Attest(ctx, binding, plan.Revision))
	command := func(cmd string, lines int) string {
		before, _ := os.ReadFile(proc("root/tmp/result"))
		require.NoError(t, os.WriteFile(proc("root/tmp/ctl"), []byte(cmd+"\n"), 0))
		var out string
		for range 200 {
			b, _ := os.ReadFile(proc("root/tmp/result"))
			if out = strings.TrimPrefix(string(b), string(before)); strings.Count(out, "\n") >= lines {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		return out
	}
	dump := func(label string, from int) int {
		time.Sleep(time.Second)
		verdicts.mu.Lock()
		defer verdicts.mu.Unlock()
		for _, v := range verdicts.verdicts[from:] {
			u, fu, pass, class := "nil", "nil", "nil", "nil"
			if v.Uncertain != nil {
				u = fmt.Sprint(*v.Uncertain)
			}
			if v.FactsUnknown != nil {
				fu = fmt.Sprintf("%#x", *v.FactsUnknown)
			}
			if v.Pass != nil {
				pass = fmt.Sprint(*v.Pass)
			}
			if v.ExecClass != nil {
				class = fmt.Sprint(*v.ExecClass)
			}
			t.Logf("BLIND %s verdict pid=%d pass=%s class=%s target=%q actor=%q verdict=%s wouldDeny=%v mode=%s rule=%q reason=%q complete=%v uncertain=%s factsUnknown=%s matches=%d", label, v.PID, pass, class, v.TargetPath, v.ActorPath, v.Verdict, v.WouldDeny, v.Mode, v.Rule, v.Reason, v.MatchesComplete, u, fu, len(v.Matches))
		}
		return len(verdicts.verdicts)
	}
	mark := verdicts.count()
	for _, cmd := range []string{"go", "mnt", "chroot"} {
		out := command(cmd, 2)
		t.Logf("BLIND exec %s: %q", cmd, out)
		from := mark
		mark = dump(cmd, mark)
		root, _ := backend.ExecRootStatus("uid-e2e")
		t.Logf("BLIND root status after %s %+v", cmd, root)
		if cmd == "go" {
			continue
		}
		if mode == api.ModeEnforce {
			// The root barrier refuses the namespace or root change.
			require.NotContains(t, out, "deny rc=0", "%s: Strict let the denied path run", cmd)
			continue
		}
		// Audit: every pass outside the anchored root is uncertain, reported
		// as uncertain_facts and may-deny; never a known default allow.
		verdicts.mu.Lock()
		uncertain := 0
		for _, v := range verdicts.verdicts[from:mark] {
			if v.Uncertain != nil && *v.Uncertain {
				uncertain++
				require.Equal(t, "uncertain_facts", v.Reason, "%s: %+v", cmd, v)
				require.True(t, v.WouldDeny, "%s: an undecided deny rule must report may-deny: %+v", cmd, v)
				require.False(t, v.MatchesComplete)
			}
			require.False(t, v.TargetPath == "" && v.Reason == "section_default", "%s: unknown target reported as a known default: %+v", cmd, v)
		}
		verdicts.mu.Unlock()
		require.NotZero(t, uncertain, "%s: no uncertain verdict", cmd)
		require.NotZero(t, root.RootMismatches)
	}
}
