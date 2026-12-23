package igbackend

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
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
//	                           root-blind (a "blind" pod; see rootBlind) | any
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
// expect refused:ExecContainerRootMoved. After the execs, enforce also runs
// barrierSyscallNumbers. See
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
	switch {
	case expect == "enforce", expect == "root-blind", expect == "any":
	case strings.HasPrefix(expect, "refused:") && expect != "refused:", strings.HasPrefix(expect, "error:") && expect != "error:":
	default:
		t.Fatalf("IG_EXEC_E2E_EXPECT %q: want enforce, root-blind, any, refused:<Reason> or error:<text>", expect)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	store, err := orasoci.New(os.Getenv("IG_EXEC_E2E_LAYOUT"))
	require.NoError(t, err)
	var profile *fullruntime.SharedProfile
	for _, pin := range fullruntime.SharedProductImages() {
		if pin.Image == os.Getenv("IG_EXEC_E2E_IMAGE") {
			profile = &pin.SharedProfile
			require.Equal(t, productLayoutManifest(t, store, pin.Image), os.Getenv("IG_EXEC_E2E_DIGEST"), "image digest is not the layout manifest")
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
	wrapped := &e2eSource{inner: source, raceAt: raceAt, race: e2eRaceTrigger(t, pid, raceAt)}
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
	}
	// enforce and root-blind: the binding must be committed, attested and
	// anchored before any exec is judged.
	require.NoError(t, err)
	require.True(t, result.Committed)
	require.NoError(t, backend.Attest(ctx, binding, plan.Revision), "committed binding must attest (IG Protected)")
	root, ok := backend.ExecRootStatus("uid-e2e")
	t.Logf("RESULT root status %+v ok=%v", root, ok)
	require.True(t, ok)
	require.Zero(t, root.Unanchored, "kernel root anchor must be recorded")
	if expect == "root-blind" {
		rootBlind(ctx, t, backend, verdicts, pid, uid, mode)
		return
	}

	require.NoError(t, e2eSend(ctx, pid, "go"))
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
	barrierSyscallNumbers(ctx, t, cg, mode)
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

// find returns the first verdict for target attributed to the policy with UID
// policyUID ("" matches any policy).
func (r *e2eReceiver) find(policyUID, target string) *sandboxpolicy.Verdict {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.verdicts {
		if r.verdicts[i].TargetPath == target && (policyUID == "" || string(r.verdicts[i].Policy.UID) == policyUID) {
			v := r.verdicts[i]
			return &v
		}
	}
	return nil
}

// since returns a copy of the verdicts from index from on, so callers assert
// without holding the lock ReportVerdict needs.
func (r *e2eReceiver) since(from int) []sandboxpolicy.Verdict {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]sandboxpolicy.Verdict(nil), r.verdicts[from:]...)
}

// reset drops the collected verdicts. A long soak needs it: growing a list of
// hundreds of MB froze the whole test process for about a second on amd64, and
// allowed forks were refused meanwhile.
func (r *e2eReceiver) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.verdicts = nil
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
	race   func(context.Context) error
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
		return l.source.race(ctx)
	}
	return nil
}

// rootBlind runs execs that leave the binding's anchored root after adoption,
// on a "blind" pod (Unconfined seccomp and AppArmor, so only the root barrier
// can refuse): "mnt" (a child unshares a user and mount namespace and runs
// the denied path there) and "chroot" (a child chroots into /w/fake, which
// holds a copy of the denied path, and runs it). Strict: the barrier refuses
// the unshare or chroot with EPERM, the child never gets in, and no pass is
// uncertain or counted as a root mismatch. Audit: the child gets in, each of
// its execs is reported uncertain (uncertain_facts, may-deny, never a known
// default), and each command adds root mismatches.
func rootBlind(ctx context.Context, t *testing.T, backend *FullBackend, verdicts *e2eReceiver, pid uint32, uid string, mode api.PolicyMode) {
	result := func() string {
		b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/root/tmp/result", pid))
		return string(b)
	}
	// command sends cmd and waits up to 10 s for the init's line starting
	// with ack; it returns the command's output and that line. A fixture
	// that ignores cmd fails here.
	command := func(cmd, ack string) (string, string) {
		before := result()
		require.NoError(t, e2eSend(ctx, pid, cmd), "send %s", cmd)
		for range 200 {
			out := strings.TrimPrefix(result(), before)
			for _, line := range strings.SplitAfter(out, "\n") {
				if strings.HasPrefix(line, ack) && strings.HasSuffix(line, "\n") {
					return out, strings.TrimSpace(line)
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("%s: no %q line from the init in 10 s (output %q)", cmd, ack, strings.TrimPrefix(result(), before))
		return "", ""
	}
	logVerdicts := func(label string, vs []sandboxpolicy.Verdict) {
		for _, v := range vs {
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
	}
	uncertain := func(vs []sandboxpolicy.Verdict) int {
		n := 0
		for _, v := range vs {
			if v.Uncertain != nil && *v.Uncertain {
				n++
			}
		}
		return n
	}

	// The binding enforces before any probe leaves the root.
	from := verdicts.count()
	out, _ := command("go", "allow rc=")
	t.Logf("BLIND exec go: %q", out)
	require.Contains(t, out, "allow rc=0")
	if mode == api.ModeEnforce {
		require.NotContains(t, out, "deny rc=0", "Strict must deny /tmp/x/true")
	} else {
		require.Contains(t, out, "deny rc=0", "Audit must not block")
	}
	for range 200 {
		if verdicts.find(uid, "/tmp/x/true") != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	logVerdicts("go", verdicts.since(from))
	require.NotNil(t, verdicts.find(uid, "/tmp/x/true"), "no verdict for /tmp/x/true")

	for _, cmd := range []string{"mnt", "chroot"} {
		before, _ := backend.ExecRootStatus("uid-e2e")
		from := verdicts.count()
		out, ack := command(cmd, cmd+" rc=")
		t.Logf("BLIND exec %s: %q", cmd, out)
		rc := strings.TrimPrefix(strings.Fields(ack)[1], "rc=")
		var window []sandboxpolicy.Verdict
		var root sandboxpolicy.ExecRootReport
		if mode == api.ModeEnforce {
			// The root barrier refuses the unshare or chroot itself.
			require.NotEqual(t, "0", rc, "%s: Strict let the %s succeed: %q", cmd, cmd, ack)
			require.Contains(t, ack, "Operation not permitted", "%s: the refusal is not the root barrier's EPERM: %q", cmd, ack)
			require.NotContains(t, out, cmd+" deny rc=", "%s: Strict let the child leave the anchored root", cmd)
			// Wait for the verdict of the refused tool's own exec (in the
			// root), so the window holds this command's verdicts.
			tool := map[string]string{"mnt": "/bin/unshare", "chroot": "/bin/chroot"}[cmd]
			for range 200 {
				if window = verdicts.since(from); slices.ContainsFunc(window, func(v sandboxpolicy.Verdict) bool { return v.TargetPath == tool }) {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			root, _ = backend.ExecRootStatus("uid-e2e")
			logVerdicts(cmd, window)
			t.Logf("BLIND root status after %s %+v", cmd, root)
			require.True(t, slices.ContainsFunc(window, func(v sandboxpolicy.Verdict) bool { return v.TargetPath == tool }), "%s: no verdict for %s", cmd, tool)
			require.Zero(t, uncertain(window), "%s: an uncertain pass under Strict", cmd)
			require.Equal(t, before.RootMismatches, root.RootMismatches, "%s: a root mismatch under Strict", cmd)
			continue
		}
		require.Equal(t, "0", rc, "%s: Audit: %q", cmd, ack)
		require.Contains(t, out, cmd+" deny rc=0", "%s: Audit must not block", cmd)
		// Every pass outside the anchored root is uncertain and counted as
		// a root mismatch of this command.
		for range 200 {
			window = verdicts.since(from)
			root, _ = backend.ExecRootStatus("uid-e2e")
			if uncertain(window) > 0 && root.RootMismatches > before.RootMismatches {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		logVerdicts(cmd, window)
		t.Logf("BLIND root status after %s %+v (before %+v)", cmd, root, before)
		require.NotZero(t, uncertain(window), "%s: no uncertain verdict", cmd)
		require.Greater(t, root.RootMismatches, before.RootMismatches, "%s: no root mismatch counted", cmd)
		for _, v := range window {
			if v.Uncertain != nil && *v.Uncertain {
				require.Equal(t, "uncertain_facts", v.Reason, "%s: %+v", cmd, v)
				require.True(t, v.WouldDeny, "%s: an undecided deny rule must report may-deny: %+v", cmd, v)
				require.False(t, v.MatchesComplete, "%s: %+v", cmd, v)
			}
			require.False(t, v.TargetPath == "" && v.Reason == "section_default", "%s: unknown target reported as a known default: %+v", cmd, v)
		}
	}
}

// e2eSend writes one command line to the init's control FIFO
// (/proc/<pid>/root/tmp/ctl).
func e2eSend(ctx context.Context, pid uint32, cmd string) error {
	return e2eSendPath(ctx, fmt.Sprintf("/proc/%d/root/tmp/ctl", pid), cmd)
}

// e2eSendPath writes cmd and a newline to the FIFO at path. It never creates
// the file and refuses anything but a FIFO. The whole send, the open and the
// write, ends after 10 s or when ctx ends, whichever is first: under
// O_NONBLOCK an open for writing of a FIFO with no reader fails at once
// (ENXIO) and is retried, and the write waits in Go's poller under a write
// deadline, so a full FIFO whose reader stopped reading cannot block it.
func e2eSendPath(ctx context.Context, path, cmd string) error {
	deadline := time.Now().Add(10 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	for {
		fd, err := unix.Open(path, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.ENXIO) {
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("send %q: no reader on %s: %w", cmd, path, err)
			}
			if time.Now().After(deadline) {
				// ctx's timer may not have fired yet when deadline is ctx's
				// own, so name the cause instead of relying on ctx.Err().
				return fmt.Errorf("send %q: no reader on %s by the deadline: %w", cmd, path, context.DeadlineExceeded)
			}
			time.Sleep(20 * time.Millisecond)
			continue
		}
		if err != nil {
			return fmt.Errorf("send %q: open %s: %w", cmd, path, err)
		}
		// The fd is non-blocking, so os.NewFile registers it with the poller
		// and the write deadline applies.
		f := os.NewFile(uintptr(fd), path)
		defer f.Close()
		if st, err := f.Stat(); err != nil || st.Mode()&os.ModeNamedPipe == 0 {
			return fmt.Errorf("send %q: %s is not a FIFO (%v)", cmd, path, err)
		}
		if err := f.SetWriteDeadline(deadline); err != nil {
			return fmt.Errorf("send %q: %w", cmd, err)
		}
		stop := context.AfterFunc(ctx, func() { _ = f.SetWriteDeadline(time.Unix(1, 0)) })
		defer stop()
		if _, err = f.Write([]byte(cmd + "\n")); err != nil {
			return fmt.Errorf("send %q: write %s: %w", cmd, path, errors.Join(err, ctx.Err()))
		}
		return nil
	}
}

// TestE2ESendBounded runs without root: the sender never blocks past its
// deadline or a cancelled context, whether no reader opened the FIFO or the
// FIFO is full and its reader stopped reading.
func TestE2ESendBounded(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "ctl")
	require.NoError(t, unix.Mkfifo(fifo, 0o600))
	bounded := func(timeout time.Duration, send func(context.Context) error) error {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		start := time.Now()
		err := send(ctx)
		require.Less(t, time.Since(start), 5*time.Second, "send outlived its context")
		return err
	}

	// No reader: the open retry ends with the context.
	err := bounded(200*time.Millisecond, func(ctx context.Context) error { return e2eSendPath(ctx, fifo, "go") })
	require.ErrorIs(t, err, context.DeadlineExceeded)

	// Never creates the path, refuses a regular file.
	missing := filepath.Join(dir, "missing")
	require.ErrorIs(t, e2eSendPath(context.Background(), missing, "go"), unix.ENOENT)
	require.NoFileExists(t, missing)
	regular := filepath.Join(dir, "regular")
	require.NoError(t, os.WriteFile(regular, nil, 0o600))
	require.ErrorContains(t, e2eSendPath(context.Background(), regular, "go"), "is not a FIFO")

	// A reader that never reads, and a FIFO filled to capacity.
	reader, err := os.OpenFile(fifo, os.O_RDONLY|unix.O_NONBLOCK, 0)
	require.NoError(t, err)
	defer reader.Close()
	filler, err := unix.Open(fifo, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	chunk := make([]byte, 4096)
	for {
		if _, err := unix.Write(filler, chunk); err != nil {
			require.ErrorIs(t, err, unix.EAGAIN)
			break
		}
	}
	require.NoError(t, unix.Close(filler))

	// Full FIFO: the write ends at the context's deadline.
	err = bounded(300*time.Millisecond, func(ctx context.Context) error { return e2eSendPath(ctx, fifo, "go") })
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)

	// Full FIFO: a cancelled context ends the write before its deadline.
	err = bounded(time.Minute, func(ctx context.Context) error {
		ctx, cancel := context.WithCancel(ctx)
		time.AfterFunc(100*time.Millisecond, cancel)
		return e2eSendPath(ctx, fifo, "go")
	})
	require.ErrorIs(t, err, context.Canceled)

	// Drained (EOF: no writer holds the FIFO open): the command arrives whole.
	_, err = io.Copy(io.Discard, reader)
	require.NoError(t, err)
	require.NoError(t, e2eSendPath(context.Background(), fifo, "go"))
	got := make([]byte, 16)
	n, err := reader.Read(got)
	require.NoError(t, err)
	require.Equal(t, "go\n", string(got[:n]))
}

// e2eInitState reads the init's user and mount namespace and root. A failed
// read is an error, never a changed state.
func e2eInitState(pid uint32) (string, error) {
	var state []string
	for _, name := range []string{"ns/user", "ns/mnt", "root"} {
		v, err := os.Readlink(fmt.Sprintf("/proc/%d/%s", pid, name))
		if err != nil {
			return "", fmt.Errorf("observe init %d: %w", pid, err)
		}
		state = append(state, name+"="+v)
	}
	return strings.Join(state, " "), nil
}

// e2eRaceTrigger sends the init "race" and waits up to 3 s for its user or
// mount namespace or root to change.
func e2eRaceTrigger(t *testing.T, pid uint32, raceAt int) func(context.Context) error {
	return func(ctx context.Context) error {
		before, err := e2eInitState(pid)
		if err != nil {
			return err
		}
		if err := e2eSend(ctx, pid, "race"); err != nil {
			return err
		}
		for range 300 {
			now, err := e2eInitState(pid)
			if err != nil {
				return err
			}
			if now != before {
				t.Logf("RACE: init %d changed after lease Check %d: %s -> %s", pid, raceAt, before, now)
				return nil
			}
			time.Sleep(10 * time.Millisecond)
		}
		return fmt.Errorf("race trigger: init %d user namespace, mount namespace and root did not change", pid)
	}
}
