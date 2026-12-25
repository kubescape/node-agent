package igbackend

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"github.com/stretchr/testify/require"
)

// failOnceSource wraps the containerd source: the first Close of each lease
// it prepares fails (the injected fault) and keeps the lease; the next one
// closes it.
type failOnceSource struct {
	inner  *ContainerdFullSource
	closes atomic.Int64
}

func (s *failOnceSource) Prepare(ctx context.Context, b sandboxpolicy.Binding) (FullBindingLease, error) {
	lease, err := s.inner.Prepare(ctx, b)
	if lease == nil {
		return nil, err
	}
	return &failOnceLease{FullBindingLease: lease, source: s}, err
}

type failOnceLease struct {
	FullBindingLease
	source *failOnceSource
	failed bool
}

func (l *failOnceLease) Close() error {
	l.source.closes.Add(1)
	if !l.failed {
		l.failed = true
		return errors.New("injected lease close failure")
	}
	return l.FullBindingLease.Close()
}

// TestExecRetryRetiredE2EKernel: the retry of a withdrawn exec record's
// cleanup (#1287, SUB-10632) against the real shared engine. Backend A binds
// one serve pod. Backend B (a second FullBackend on the same engine, under
// a SectionBackend) binds the same container: its lease is prepared, the
// engine refuses the Start (the cgroup is already bound) before taking the
// lease, and B's stop of the lease fails once (failOnceSource). B keeps a
// retiring, lease-only record, which holds its source reservation. Then,
// through SectionBackend.RetryExecCleanups (which ends with
// FullBackend.RetryRetired):
//
//   - a sweep whose held check names the binding does not close the lease;
//   - an unheld sweep before the backoff (10 s, on B's clock) does not;
//   - an unheld sweep after it closes it: the record and its reservation
//     are released.
//
// A's route is enforced throughout (EPERM on the denied path).
//
// Environment: IG_EXEC_E2E=1, IG_EXEC_E2E_PODS, IG_EXEC_E2E_RETRY=1,
// IG_EXEC_E2E_MODE ignored (Strict); layout, image and digest as in
// TestExecRootContractE2EKernel.
func TestExecRetryRetiredE2EKernel(t *testing.T) {
	if !switchE2EEnabled() || os.Getenv("IG_EXEC_E2E_RETRY") != "1" {
		t.Skip("explicit disposable containerd guest opt-in required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	h := newSwitchE2E(t, ctx)
	pod := h.createPod("retry")
	plan := sandboxpolicy.Plan{Revision: "retry-1", Policies: []sandboxpolicy.CompiledPolicy{{
		Identity: sandboxpolicy.PolicyIdentity{UID: "uid-retry", Namespace: "rc", Name: "retry"}, Revision: "r1", Mode: api.ModeEnforce, RootRole: "root",
		Exec: api.ExecSection{Default: api.ActionAllow, Rules: []api.ExecRule{{Rule: api.Rule{Name: "deny-x", Action: api.ActionDeny}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/tmp/x/true"}}}}}},
	}}}
	result, err := h.full.Replace(ctx, pod, plan)
	require.NoError(t, err)
	require.True(t, result.Committed)
	// enforced: the denied path is refused by A's route, proven by a fresh
	// Strict deny verdict of A's policy for this cgroup and path; a nonzero
	// rc alone (127: a missing executable) proves nothing.
	enforced := func(label string) {
		mark := h.verdicts.count()
		before, _ := os.ReadFile(fmt.Sprintf("/proc/%d/root/tmp/result", pod.PID))
		require.NoError(t, e2eSend(ctx, pod.PID, "go"))
		var out string
		require.Eventually(t, func() bool {
			data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/root/tmp/result", pod.PID))
			out = strings.TrimPrefix(string(data), string(before))
			return strings.Count(out, "\n") >= 2
		}, 10*time.Second, 50*time.Millisecond)
		t.Logf("EXEC %s: %q", label, out)
		got := h.waitVerdict(mark, pod.CgroupID, func(v sandboxpolicy.Verdict) bool {
			return v.TargetPath == "/tmp/x/true" && v.Policy.UID == "uid-retry" && v.Verdict == api.ActionDeny && !v.WouldDeny
		})
		if strings.Contains(out, "deny rc=0") || !strings.Contains(out, "allow rc=0") || got == nil {
			h.fail("%s: A's route is not enforced: %q, deny verdict of uid-retry %v", label, out, got != nil)
		}
	}
	enforced("A bound")

	src := &failOnceSource{inner: h.source}
	var reports atomic.Int64
	b, err := NewFull(h.engine, src, nil, func(err error) { reports.Add(1); t.Logf("backend B report: %v", err) })
	require.NoError(t, err)
	now := time.Now()
	b.now = func() time.Time { return now }
	sections, err := sandboxpolicy.NewSectionBackend(b, nil, nil)
	require.NoError(t, err)
	outstanding := func() uint64 {
		h.source.mu.Lock()
		defer h.source.mu.Unlock()
		return h.source.outstanding
	}
	state := func(label string) (records int, retiringLease bool) {
		b.mu.Lock()
		defer b.mu.Unlock()
		for _, r := range b.records {
			records++
			retiringLease = retiringLease || (r.retiring && r.lease != nil && r.instance == nil)
		}
		t.Logf("RETRY %s: B records %d (retiring lease-only %v), closes %d, source leases %d", label, records, retiringLease, src.closes.Load(), outstanding())
		return records, retiringLease
	}
	base := outstanding()

	_, err = b.Replace(ctx, pod, plan)
	t.Logf("RETRY B replace: %v", err)
	require.Error(t, err, "the engine refuses a second binding of the cgroup")
	if n, ok := state("B refused"); n != 1 || !ok || src.closes.Load() != 1 || outstanding() != base+1 {
		h.fail("B refused: want one retiring lease-only record after one failed close, a reservation more than %d", base)
	}
	enforced("B refused")
	refusedReports := reports.Load()

	sweep := func(label string, held func(sandboxpolicy.Binding) bool, wantCloses int64) {
		err := sections.RetryExecCleanups(ctx, held)
		t.Logf("RETRY %s sweep: %v", label, err)
		if got := src.closes.Load(); got != wantCloses {
			h.fail("%s: %d lease closes, want %d", label, got, wantCloses)
		}
	}
	sweep("held", func(sandboxpolicy.Binding) bool { return true }, 1)
	sweep("before the backoff", nil, 1)
	if n, _ := state("kept"); n != 1 {
		h.fail("kept: the record is gone before its retry")
	}
	now = now.Add(retiredRetryMin + time.Second)
	sweep("held after the backoff", func(sandboxpolicy.Binding) bool { return true }, 1)
	sweep("after the backoff", nil, 2)
	if n, _ := state("retried"); n != 0 || outstanding() != base {
		h.fail("retried: %d records, %d source leases, want 0 and %d", n, outstanding(), base)
	}
	sweep("again", nil, 2)
	enforced("retried")
	if n := reports.Load() - refusedReports; n != 0 {
		h.fail("backend B reported %d errors after its refused Replace", n)
	}
	// B is not closed: Close would also close the engine A still uses, and B
	// holds nothing left to stop.
	h.done()
}
