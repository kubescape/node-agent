package igbackend

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
)

// TestExecMultiPolicyE2EKernel: several exec policies on one container
// through the production controller on the shared product engine
// (SUB-10872), on a disposable containerd guest:
//
//  0. b (IG_EXEC_E2E_MODE: deny /tmp/x/true) binds alone; /tmp/y/true runs.
//  1. a (enforce: deny /tmp/y/true) is added: both run as one merged route
//     and both are Ready; each path's verdict names the policy and rule that
//     decided it (a/a-deny-y, b/b-deny-x). b audit: a Strict policy joins a
//     running Audit route, the live Audit to Strict switch of the merged
//     plan (refusals that can clear are retried, as awaitStrict).
//  2. a is removed while births loops run /tmp/y/true each turn and
//     /tmp/x/true every 100th turn. Each failed /tmp/y/true birth must be a
//     deny verdict of a/a-deny-y (a still bound), each /tmp/x/true birth a
//     verdict of b/b-deny-x, with exactly matching counts.
//     b enforce: the route republishes b alone in place; no birth of the
//     denied path ever runs (no gap), b stays Ready, and /tmp/y/true runs.
//     b audit: b alone is a Strict to Audit change of the merged route,
//     which is refused: the last-good merged revision stays enforced (a's
//     rule too) and b is not Ready.
//  3. c (enforce: deny /tmp/y/true) is added: merged again under the route's
//     ID; /tmp/y/true is denied with a verdict naming c.
//
// Environment: IG_EXEC_E2E=1, IG_EXEC_E2E_PODS, IG_EXEC_E2E_MODE (b's mode:
// enforce or audit); layout, image and digest as in
// TestExecRootContractE2EKernel. See docs/features/sandbox-policy-kernel-e2e.md.
func TestExecMultiPolicyE2EKernel(t *testing.T) {
	if !switchE2EEnabled() {
		t.Skip("explicit disposable containerd guest opt-in required")
	}
	bMode := api.PolicyMode(os.Getenv("IG_EXEC_E2E_MODE"))
	require.Contains(t, []api.PolicyMode{api.ModeEnforce, api.ModeAudit}, bMode)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	h := newSwitchE2E(t, ctx)
	pod := h.createPod("multi")
	create := func(name string, m api.PolicyMode, rule, path string) {
		p := &api.SandboxPolicy{TypeMeta: metav1.TypeMeta{APIVersion: api.SchemeGroupVersion.String(), Kind: "SandboxPolicy"},
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "rc", UID: types.UID("uid-" + name), Generation: 1},
			Spec: api.SandboxPolicySpec{PolicySpec: api.PolicySpec{Containers: []string{"*"}, Mode: m,
				Exec: &api.ExecSection{Default: api.ActionAllow, Rules: []api.ExecRule{{Rule: api.Rule{Name: rule, Action: api.ActionDeny}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{path}}}}}}}}}
		raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(p)
		require.NoError(t, err)
		_, err = h.policies.Create(ctx, &unstructured.Unstructured{Object: raw}, metav1.CreateOptions{})
		require.NoError(t, err)
	}
	// probe runs "go" (/tmp/x/true, then /tmp/y/true) and checks each path:
	// "enforce" (refused, deny verdict), "audit" (runs, would-deny verdict)
	// or "run" (runs, no deny verdict), and the deciding policy and rule.
	type want struct{ outcome, policy, rule string }
	probe := func(label string, x, y want) {
		mark := h.verdicts.count()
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
		for _, c := range []struct {
			path, line string
			want       want
		}{{"/tmp/x/true", "deny rc=0", x}, {"/tmp/y/true", "allow rc=0", y}} {
			ran := strings.Contains(out, c.line)
			var got *sandboxpolicy.Verdict
			for range 60 {
				for _, v := range h.verdicts.since(mark) {
					if v.TargetPath == c.path && v.CgroupID == pod.CgroupID && (v.Verdict == api.ActionDeny || v.WouldDeny) {
						got = &v
					}
				}
				if got != nil || c.want.outcome == "run" {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			desc := "no verdict"
			if got != nil {
				desc = fmt.Sprintf("verdict %s would_deny=%v policy %s rule %s reason %s", got.Verdict, got.WouldDeny, got.Policy.UID, got.Rule, got.Reason)
			}
			t.Logf("EXEC %s %s: ran=%v %s", label, c.path, ran, desc)
			switch c.want.outcome {
			case "enforce":
				if ran || got == nil || got.Verdict != api.ActionDeny {
					h.fail("%s %s: not enforced: ran=%v %s", label, c.path, ran, desc)
				}
			case "audit":
				if !ran || got == nil || !got.WouldDeny {
					h.fail("%s %s: not audited: ran=%v %s", label, c.path, ran, desc)
				}
			case "run":
				if !ran || got != nil {
					h.fail("%s %s: not allowed: ran=%v %s", label, c.path, ran, desc)
				}
			}
			if got != nil && (string(got.Policy.UID) != c.want.policy || got.Rule != c.want.rule) {
				h.fail("%s %s: attributed to %s/%s, want %s/%s", label, c.path, got.Policy.UID, got.Rule, c.want.policy, c.want.rule)
			}
		}
	}
	xOutcome := "enforce"
	if bMode == api.ModeAudit {
		xOutcome = "audit"
	}

	create("b", bMode, "b-deny-x", "/tmp/x/true")
	require.NoError(t, h.refresh("bind b"))
	h.ready("bind b", "uid-b", metav1.ConditionTrue, "", 1)
	probe("b first", want{xOutcome, "uid-b", "b-deny-x"}, want{"run", "", ""})

	create("a", api.ModeEnforce, "a-deny-y", "/tmp/y/true")
	if bMode == api.ModeAudit {
		retries := map[string]int{}
		h.switchToStrict("add a", "uid-a", 1, retries)
		t.Logf("SWITCH add a: refusals retried %v", retries)
	} else {
		require.NoError(t, h.refresh("bind a+b"))
	}
	h.ready("bind a+b", "uid-a", metav1.ConditionTrue, "", 1)
	h.ready("bind a+b", "uid-b", metav1.ConditionTrue, "", 1)
	probe("a+b", want{xOutcome, "uid-b", "b-deny-x"}, want{"enforce", "uid-a", "a-deny-y"})

	const loops = 2
	birthMark := h.verdicts.count()
	require.NoError(t, e2eSend(ctx, pod.PID, fmt.Sprintf("births %d 0.004", loops)))
	time.Sleep(2 * time.Second)
	h.delete("a")
	removeErr := h.refresh("remove a")
	time.Sleep(2 * time.Second)
	require.NoError(t, e2eSend(ctx, pod.PID, "stop"))
	var b births
	var err error
	require.True(t, waitFor(10*time.Second, func() bool {
		b, err = readBirths(pod, loops)
		return err == nil && b.stopped == loops
	}), "births loops did not stop: %+v %v", b, err)
	t.Logf("BIRTHS across the removal: %+v", b)
	if b.turns == 0 || b.refused+b.ran == 0 {
		h.fail("births: no denied-path exec ran: %+v", b)
	}
	if bMode == api.ModeEnforce && b.ran != 0 {
		h.fail("births: the denied path ran %d time(s) across the removal (gap)", b.ran)
	}
	if bMode == api.ModeAudit && b.refused != 0 {
		h.fail("births: b is audit, but its path was refused %d time(s) across the removal", b.refused)
	}
	// Every failed /tmp/y/true birth is a deny of a's rule while a was
	// bound (never a setup error), and every /tmp/x/true birth has b's
	// verdict: deny (refused) or would-deny (ran). The counts must match
	// exactly; a verdict of another policy or rule fails.
	var yDenied, xDecided int
	other := map[string]int{}
	waitFor(5*time.Second, func() bool {
		yDenied, xDecided, other = 0, 0, map[string]int{}
		for _, v := range h.verdicts.since(birthMark) {
			if v.CgroupID != pod.CgroupID || (v.Verdict != api.ActionDeny && !v.WouldDeny) {
				continue
			}
			switch who := string(v.Policy.UID) + "/" + v.Rule; {
			case v.TargetPath == "/tmp/y/true" && who == "uid-a/a-deny-y" && v.Verdict == api.ActionDeny && !v.WouldDeny:
				yDenied++
			case v.TargetPath == "/tmp/x/true" && who == "uid-b/b-deny-x" && v.WouldDeny == (bMode == api.ModeAudit) && (v.WouldDeny || v.Verdict == api.ActionDeny):
				// enforce: a deny; audit: a would-deny, never a deny.
				xDecided++
			default:
				other[v.TargetPath+" "+who]++
			}
		}
		return yDenied >= b.failed && xDecided >= b.refused+b.ran
	})
	t.Logf("BIRTHS verdicts: y denied by a %d (failed %d), x decided by b %d (refused+ran %d), other %v", yDenied, b.failed, xDecided, b.refused+b.ran, other)
	if b.failed == 0 || yDenied != b.failed || xDecided != b.refused+b.ran || len(other) != 0 {
		h.fail("births: verdicts do not match the counts: y denied %d, failed %d; x decided %d, refused+ran %d; other %v", yDenied, b.failed, xDecided, b.refused+b.ran, other)
	}
	if bMode == api.ModeEnforce && b.failed >= b.turns {
		h.fail("births: /tmp/y/true never ran after a was removed: %+v", b)
	}
	if bMode == api.ModeEnforce {
		require.NoError(t, removeErr)
		h.ready("remove a", "uid-b", metav1.ConditionTrue, "", 1)
		probe("b", want{xOutcome, "uid-b", "b-deny-x"}, want{"run", "", ""})
	} else {
		// b alone is Audit: a Strict to Audit change of a merged route,
		// which is not switched in place. The last-good merged Strict
		// revision stays (a's rule too) and b is not Ready.
		if removeErr == nil {
			h.fail("remove a: Strict to Audit on a merged route committed")
		}
		h.ready("remove a", "uid-b", metav1.ConditionFalse, "", 1)
		probe("kept a+b", want{xOutcome, "uid-b", "b-deny-x"}, want{"enforce", "uid-a", "a-deny-y"})
	}

	create("c", api.ModeEnforce, "c-deny-y", "/tmp/y/true")
	require.NoError(t, h.refresh("add c"))
	h.ready("add c", "uid-b", metav1.ConditionTrue, "", 1)
	h.ready("add c", "uid-c", metav1.ConditionTrue, "", 1)
	probe("b+c", want{xOutcome, "uid-b", "b-deny-x"}, want{"enforce", "uid-c", "c-deny-y"})
	if n := h.decodeErrors.Load(); n != 0 {
		h.fail("%d verdicts failed to decode", n)
	}
	h.done()
}

// TestExecMergeClassRuleE2EKernel: the merge's class rule on the shared
// product engine (SUB-10872). d (enforce, default allow, only an audit deny
// of /tmp/x/true) and e (audit, default deny, an allow of /tmp/y/true) merge
// into a Strict route whose only enforce rule is the class rule (an
// actor.container and a target path no exec has). IG admits it, both
// policies are Ready, and it decides nothing: /tmp/x/true runs with d's
// would-deny, /tmp/y/true runs. Environment as TestExecMultiPolicyE2EKernel
// (IG_EXEC_E2E_MODE is not read).
func TestExecMergeClassRuleE2EKernel(t *testing.T) {
	if !switchE2EEnabled() {
		t.Skip("explicit disposable containerd guest opt-in required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	h := newSwitchE2E(t, ctx)
	pod := h.createPod("class")
	create := func(name string, m api.PolicyMode, def api.Action, r api.ExecRule) {
		p := &api.SandboxPolicy{TypeMeta: metav1.TypeMeta{APIVersion: api.SchemeGroupVersion.String(), Kind: "SandboxPolicy"},
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "rc", UID: types.UID("uid-" + name), Generation: 1},
			Spec:       api.SandboxPolicySpec{PolicySpec: api.PolicySpec{Containers: []string{"*"}, Mode: m, Exec: &api.ExecSection{Default: def, Rules: []api.ExecRule{r}}}}}
		raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(p)
		require.NoError(t, err)
		_, err = h.policies.Create(ctx, &unstructured.Unstructured{Object: raw}, metav1.CreateOptions{})
		require.NoError(t, err)
	}
	create("d", api.ModeEnforce, api.ActionAllow, api.ExecRule{Rule: api.Rule{Name: "d-audit-x", Action: api.ActionDeny, Mode: api.RuleAudit}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/tmp/x/true"}}}})
	create("e", api.ModeAudit, api.ActionDeny, api.ExecRule{Rule: api.Rule{Name: "e-allow-y", Action: api.ActionAllow}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/tmp/y/true"}}}})
	require.NoError(t, h.refresh("bind d+e"))
	h.ready("bind d+e", "uid-d", metav1.ConditionTrue, "", 1)
	h.ready("bind d+e", "uid-e", metav1.ConditionTrue, "", 1)
	h.probe(pod, "d+e", "audit", "uid-d", 1)
	if n := h.decodeErrors.Load(); n != 0 {
		h.fail("%d verdicts failed to decode", n)
	}
	h.done()
}
