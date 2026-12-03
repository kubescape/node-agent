package sandboxpolicy

import (
	"context"
	"errors"
	"testing"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// RewriteExecStatuses replays each exec policy's last report (so it claims
// nothing new), writes a never-reported exec policy as not Ready, skips
// non-exec policies, returns an error if any write fails, and refuses after
// StopReporting.
func TestRewriteExecStatuses(t *testing.T) {
	ctx := context.Background()
	reported, fresh, noExec := policy("reported", "ns"), policy("fresh", "ns"), policy("noexec", "ns")
	noExec.Spec.Exec = nil
	c, _, w, _ := setup(t, reported, fresh, noExec)
	// Before the first listing the exec policies are unknown.
	if err := c.RewriteExecStatuses(ctx); !errors.Is(err, errExecPoliciesNotListed) || len(w.reports) != 0 {
		t.Fatalf("before listing: %v, %d writes", err, len(w.reports))
	}
	if err := c.Refresh(ctx, func(context.Context, func(Binding) bool) ([]Binding, error) { return []Binding{binding()}, nil }); err != nil {
		t.Fatal(err)
	}
	last := w.reports["reported"].DeepCopy()
	// Forget "fresh"'s report, as for a policy listed before its first report.
	c.mu.Lock()
	delete(c.lastExecReports, "fresh")
	_, cachedNoExec := c.lastExecReports["noexec"]
	c.mu.Unlock()
	if cachedNoExec {
		t.Fatal("non-exec report cached")
	}
	w.reports = map[string]*api.SandboxPolicyNodeStatus{}
	if err := c.RewriteExecStatuses(ctx); err != nil {
		t.Fatal(err)
	}
	if got := w.reports["reported"]; got == nil || got.Status.Conditions[0] != last.Status.Conditions[0] || w.exec["reported"] != "true" {
		t.Fatalf("reported policy not replayed: %+v", got)
	}
	if got := w.reports["fresh"]; got == nil || got.Status.Conditions[0].Status == metav1.ConditionTrue {
		t.Fatalf("never-reported policy written Ready: %+v", got)
	}
	if _, wrote := w.reports["noexec"]; wrote {
		t.Fatal("non-exec policy rewritten")
	}
	// A failed listing leaves the set unknown too.
	c.mu.Lock()
	c.configError = errors.New("list failed")
	c.mu.Unlock()
	if err := c.RewriteExecStatuses(ctx); !errors.Is(err, errExecPoliciesNotListed) {
		t.Fatalf("after a failed listing: %v", err)
	}
	c.mu.Lock()
	c.configError = nil
	c.mu.Unlock()
	w.fail = true
	if err := c.RewriteExecStatuses(ctx); err == nil {
		t.Fatal("failed write reported as success")
	}
	w.fail = false
	if err := c.StopReporting(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.RewriteExecStatuses(ctx); !errors.Is(err, ErrReportingStopped) {
		t.Fatalf("after stop: %v", err)
	}
}
