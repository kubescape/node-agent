package igbackend

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// Without the exec fence, IG refuses an Audit to Strict revision of a live
// route (ErrSharedClassChange at Compile, before any command). The refusal
// is named like the fence's (ExecKeepsAuditError), so the status reports
// the same reason, and the last-good Audit route stays committed. A Strict
// to Audit refusal is not that refusal.
func TestSharedAuditToStrictClassChangeKeepsAudit(t *testing.T) {
	ctx := context.Background()
	refusal := fmt.Errorf("revision of route slot 1 changes the execution class: %w", fullruntime.ErrSharedClassChange)
	for _, tc := range []struct {
		name        string
		first, next sandboxpolicy.Plan
		keepsAudit  bool
	}{
		{"audit to strict", auditPlan(), singlePlan(), true},
		{"strict to audit", singlePlan(), auditPlan(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProductFixture(t)
			if r, err := f.backend.Replace(ctx, f.binding, tc.first); err != nil || !r.Committed {
				t.Fatalf("first publication: %+v %v", r, err)
			}
			s := f.node.sessions[0]
			s.compileErr = refusal
			r, err := f.backend.Replace(ctx, f.binding, tc.next)
			if err == nil || r.Committed {
				t.Fatalf("class change committed: %+v %v", r, err)
			}
			var kept *sandboxpolicy.ExecKeepsAuditError
			if errors.As(err, &kept) != tc.keepsAudit || !errors.Is(err, fullruntime.ErrSharedClassChange) {
				t.Fatalf("refusal %v: keeps-Audit %v, want %v", err, errors.As(err, &kept), tc.keepsAudit)
			}
			if tc.keepsAudit && !errors.Is(err, sandboxpolicy.ErrExecKeepsAudit) {
				t.Fatalf("refusal does not unwrap to ErrExecKeepsAudit: %v", err)
			}
			rec := f.backend.records[key(f.binding)]
			if rec == nil || rec.instance == nil || rec.revision != tc.first.Revision || rec.pending != 0 || len(s.removedAt) != 0 {
				t.Fatalf("last-good route not kept: %+v removed %v", rec, s.removedAt)
			}
		})
	}
}
