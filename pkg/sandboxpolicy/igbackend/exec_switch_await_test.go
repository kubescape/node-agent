package igbackend

import (
	"errors"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The soak's switch back to Strict retries only a refusal that can clear, and
// a later success never hides a refresh that failed for another cause.
func TestAwaitStrict(t *testing.T) {
	const uid = "uid-soak-1"
	live := "Audit to Strict not applied: the container has Audit history (1 live processes started by execs Audit let run unchecked or reported as would-deny; 0 untracked tasks; lasting Audit history (a root or mount change, a mapping-gate would-deny or an unchecked birth): no); restart the container to apply Strict"
	lasting := "lasting Audit history (a root or mount change, a mapping-gate would-deny or an unchecked birth): yes"
	unread := "switching exec from Audit to Strict did not commit; retried at the next refresh: the route's Audit history could not be read"
	refused := errors.New("refused")
	type step struct {
		ready *metav1.Condition // nil: the refresh writes no status
		err   error
	}
	cond := func(status metav1.ConditionStatus, reason, message string, generation int64) *metav1.Condition {
		return &metav1.Condition{Type: "Ready", Status: status, Reason: reason, Message: message, ObservedGeneration: generation}
	}
	refusal := func(reason, message string) step {
		return step{cond(metav1.ConditionFalse, reason, message, 3), refused}
	}
	committed := step{ready: cond(metav1.ConditionTrue, "Reconciled", "", 3)}
	for _, tc := range []struct {
		name  string
		first step
		want  map[string]int // nil: fails at the first refresh that is not a refusal that clears
	}{
		{"live Audit activity", refusal(sandboxpolicy.ExecModeSwitchRestartRequired, live), map[string]int{sandboxpolicy.ExecModeSwitchRestartRequired: 1}},
		{"draining", refusal(sandboxpolicy.ExecModeSwitchDraining, ""), map[string]int{sandboxpolicy.ExecModeSwitchDraining: 1}},
		{"unread history", refusal(sandboxpolicy.ExecModeSwitching, unread), map[string]int{sandboxpolicy.ExecModeSwitching: 1}},
		{"lasting history", refusal(sandboxpolicy.ExecModeSwitchRestartRequired, lasting), nil},
		{"another cause", refusal(sandboxpolicy.ExecModeSwitching, "switching exec from Audit to Strict did not commit: boom"), nil},
		{"another cause next to live activity", refusal(sandboxpolicy.ExecModeSwitchRestartRequired, live+"; switching exec from Audit to Strict did not commit: boom"), nil},
		{"unconfirmed", refusal("ProtectionUnconfirmed", live), nil},
		{"no status written", step{err: refused}, nil},
		{"older generation", step{cond(metav1.ConditionFalse, sandboxpolicy.ExecModeSwitchRestartRequired, live, 2), refused}, nil},
		{"error with Ready True", step{cond(metav1.ConditionTrue, "Reconciled", "", 3), refused}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &e2eStatusWriter{reports: map[string]*api.SandboxPolicyNodeStatus{}}
			write := func(c *metav1.Condition) {
				r := &api.SandboxPolicyNodeStatus{Status: &api.NodeStatus{}}
				r.Spec.PolicyRef.UID = uid
				r.Status.Conditions = []metav1.Condition{*c}
				require.NoError(t, w.WriteStatus(t.Context(), r))
			}
			write(cond(metav1.ConditionTrue, "Reconciled", "", 2)) // the committed Audit generation
			retries, calls := map[string]int{}, 0
			err := awaitStrict(w, uid, 3, retries, func(attempt int) error {
				calls = attempt
				s := committed
				if attempt == 1 {
					s = tc.first
				}
				if s.ready != nil {
					write(s.ready)
				}
				return s.err
			})
			if tc.want == nil {
				require.Error(t, err)
				require.Equal(t, 1, calls)
				require.Empty(t, retries)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, retries)
		})
	}

	t.Run("no status written after a refusal that clears", func(t *testing.T) {
		w := &e2eStatusWriter{reports: map[string]*api.SandboxPolicyNodeStatus{}}
		err := awaitStrict(w, uid, 3, map[string]int{}, func(attempt int) error {
			if attempt == 1 {
				r := &api.SandboxPolicyNodeStatus{Status: &api.NodeStatus{}}
				r.Spec.PolicyRef.UID = uid
				r.Status.Conditions = []metav1.Condition{*refusal(sandboxpolicy.ExecModeSwitchRestartRequired, live).ready}
				require.NoError(t, w.WriteStatus(t.Context(), r))
			}
			return refused
		})
		require.ErrorContains(t, err, "Ready written false")
	})
}
