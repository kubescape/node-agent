package igbackend

import (
	"context"
	"errors"
	"fmt"
	"testing"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// TestSwitchE2EReadyNeedsGeneration: a Ready=True condition left from
// generation 1 must not pass the switch tests' check after the edit to
// generation 2 (no new status written).
func TestSwitchE2EReadyNeedsGeneration(t *testing.T) {
	w := &e2eStatusWriter{reports: map[string]*api.SandboxPolicyNodeStatus{}}
	r := &api.SandboxPolicyNodeStatus{}
	r.Spec.PolicyRef.UID = types.UID("uid-k2")
	r.Status = &api.NodeStatus{Conditions: []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue, ObservedGeneration: 1}}}
	require.NoError(t, w.WriteStatus(context.Background(), r))
	h := &switchE2E{t: t, writer: w}

	h.ready("bind", "uid-k2", metav1.ConditionTrue, "", 1)
	require.Empty(t, h.failures, "the generation 1 condition at bind")
	h.ready("switched", "uid-k2", metav1.ConditionTrue, "", 2)
	require.Len(t, h.failures, 1, "a stale generation 1 condition passed for generation 2")
}

type closeStep struct {
	name  string
	err   error
	calls *[]string
}

func (c closeStep) Close(context.Context) error { *c.calls = append(*c.calls, c.name); return c.err }

type plainCloseStep struct{ closeStep }

func (c plainCloseStep) Close() error { return c.closeStep.Close(nil) }

// TestCloseSwitchE2EReportsEveryStep: a failed backend close (a stop error,
// which makes FullBackend.Close skip the engine) is a test error, the engine
// is then closed directly, and the source and runtime are still closed.
func TestCloseSwitchE2EReportsEveryStep(t *testing.T) {
	for _, tc := range []struct {
		name      string
		fullErr   error
		wantCalls []string
		wantErrs  int
	}{
		{"clean", nil, []string{"backend", "source", "runtime"}, 0},
		{"stop failure", errors.New("stop: injected"), []string{"backend", "engine", "source", "runtime"}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls, errs []string
			errorf := func(format string, args ...any) { errs = append(errs, fmt.Sprintf(format, args...)) }
			closeSwitchE2E(context.Background(), errorf,
				closeStep{"backend", tc.fullErr, &calls}, closeStep{"engine", nil, &calls},
				plainCloseStep{closeStep{"source", nil, &calls}}, plainCloseStep{closeStep{"runtime", nil, &calls}})
			require.Equal(t, tc.wantCalls, calls)
			require.Len(t, errs, tc.wantErrs, "%v", errs)
		})
	}
	var calls, errs []string
	errorf := func(format string, args ...any) { errs = append(errs, fmt.Sprintf(format, args...)) }
	fail := errors.New("injected")
	closeSwitchE2E(context.Background(), errorf,
		closeStep{"backend", fail, &calls}, closeStep{"engine", fail, &calls},
		plainCloseStep{closeStep{"source", fail, &calls}}, plainCloseStep{closeStep{"runtime", fail, &calls}})
	require.Equal(t, []string{"backend", "engine", "source", "runtime"}, calls)
	require.Len(t, errs, 4, "every failed step is reported: %v", errs)
}
