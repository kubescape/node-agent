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

// TestSourcePlaceholderE2EKernel: execs whose target path is unknown (a
// path past 255 bytes, a deleted file run through a symlink to its open fd)
// on the shared product engine (SUB-10908), one pod and one policy per case:
//   - strict-sources: an enforce sources-only policy whose profiles resolve
//     no exec rule (the placeholder rule) binds Strict (exec class 2 on
//     each unknown-target verdict) and is Ready. Both
//     execs run (rc 0): the placeholder's container conjunct is known
//     false, so the rule is known false without the path (SUB-10917; IG
//     before #112 left it UNKNOWN and Strict blocked both execs). Each is
//     reported as an allow with reason section_default (no rule matched),
//     with no deny, would-deny or uncertainty.
//   - strict-exec: the control, a plain exec section (default allow, one
//     deny rule of another path): its path deny rule is UNKNOWN without the
//     path, so both execs are blocked (rc 126) and each is reported as a
//     deny in enforce mode with reason operational_error.
//   - audit-sources: the sources-only policy in audit mode binds Audit
//     (exec class 1): both execs run and are reported as strict-sources are.
//
// In every case /tmp/x/true and /tmp/y/true (known paths that no rule
// denies) run, and the policy stays Ready. Environment as
// TestExecMultiPolicyE2EKernel (IG_EXEC_E2E_MODE is not read).
func TestSourcePlaceholderE2EKernel(t *testing.T) {
	if !switchE2EEnabled() {
		t.Skip("explicit disposable containerd guest opt-in required")
	}
	sources := []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}
	control := &api.ExecSection{Default: api.ActionAllow, Rules: []api.ExecRule{{Rule: api.Rule{Name: "deny-z", Action: api.ActionDeny}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/tmp/z/true"}}}}}}
	for _, tc := range []struct {
		name    string
		mode    api.PolicyMode
		exec    *api.ExecSection
		blocked bool
		class   uint32 // the route class of each unknown-target verdict: 2 Strict, 1 Audit
	}{
		{name: "strict-sources", mode: api.ModeEnforce, class: 2},
		{name: "strict-exec", mode: api.ModeEnforce, exec: control, blocked: true, class: 2},
		{name: "audit-sources", mode: api.ModeAudit, class: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			h := newSwitchE2E(t, ctx)
			pod := h.createPod("unknown-" + tc.name)
			spec := api.PolicySpec{Containers: []string{"*"}, Mode: tc.mode, Exec: tc.exec}
			if tc.exec == nil {
				spec.Sources = sources
			}
			p := &api.SandboxPolicy{TypeMeta: metav1.TypeMeta{APIVersion: api.SchemeGroupVersion.String(), Kind: "SandboxPolicy"},
				ObjectMeta: metav1.ObjectMeta{Name: "src", Namespace: "rc", UID: types.UID("uid-src"), Generation: 1},
				Spec:       api.SandboxPolicySpec{PolicySpec: spec}}
			raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(p)
			require.NoError(t, err)
			_, err = h.policies.Create(ctx, &unstructured.Unstructured{Object: raw}, metav1.CreateOptions{})
			require.NoError(t, err)
			require.NoError(t, h.refresh("bind"))
			h.ready("bind", "uid-src", metav1.ConditionTrue, "", 1)
			mark := h.verdicts.count()
			before, _ := os.ReadFile(fmt.Sprintf("/proc/%d/root/tmp/result", pod.PID))
			require.NoError(t, e2eSend(ctx, pod.PID, "unknown"))
			require.NoError(t, e2eSend(ctx, pod.PID, "go"))
			var out string
			for range 200 {
				data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/root/tmp/result", pod.PID))
				if out = strings.TrimPrefix(string(data), string(before)); strings.Count(out, "\n") >= 4 {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			t.Logf("EXEC %s: %q", tc.name, out)
			rc := "rc=0 "
			if tc.blocked {
				rc = "rc=126 "
			}
			for _, want := range []string{"long " + rc, "deleted " + rc, "deny rc=0", "allow rc=0"} {
				if !strings.Contains(out, want) {
					h.fail("%s: no %q in %q", tc.name, want, out)
				}
			}
			// The two unknown-target verdicts (no target path), reported
			// asynchronously: wait up to 3 s for them.
			var unknown []sandboxpolicy.Verdict
			for range 60 {
				unknown = unknown[:0]
				for _, v := range h.verdicts.since(mark) {
					if v.CgroupID == pod.CgroupID && v.TargetPath == "" {
						unknown = append(unknown, v)
					}
				}
				if len(unknown) >= 2 {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			class := func(v sandboxpolicy.Verdict) string {
				if v.ExecClass == nil {
					return "nil"
				}
				return fmt.Sprint(*v.ExecClass)
			}
			for _, v := range unknown {
				t.Logf("VERDICT %s: %s would_deny=%v mode %s reason %s rule %q policy %s class %s", tc.name, v.Verdict, v.WouldDeny, v.Mode, v.Reason, v.Rule, v.Policy.UID, class(v))
			}
			if len(unknown) != 2 {
				h.fail("%s: %d unknown-target verdicts, want 2", tc.name, len(unknown))
			}
			for _, v := range unknown {
				if v.ExecClass == nil || *v.ExecClass != tc.class {
					h.fail("%s: exec class %s, want %d", tc.name, class(v), tc.class)
				}
			}
			if tc.blocked {
				for _, v := range unknown {
					if v.Verdict != api.ActionDeny || v.Mode != api.RuleEnforce || v.Reason != "operational_error" || v.Policy.UID != "uid-src" {
						h.fail("%s: verdict %+v, want an enforce deny with reason operational_error of uid-src", tc.name, v)
					}
				}
			} else {
				for _, v := range unknown {
					if v.Verdict != api.ActionAllow || v.Reason != "section_default" || v.Policy.UID != "uid-src" {
						h.fail("%s: verdict %+v, want a decided allow with reason section_default of uid-src", tc.name, v)
					}
				}
				for _, v := range h.verdicts.since(mark) {
					if v.CgroupID == pod.CgroupID && (v.Verdict == api.ActionDeny || v.WouldDeny) {
						h.fail("%s: verdict %s would_deny=%v on %q (reason %s)", tc.name, v.Verdict, v.WouldDeny, v.TargetPath, v.Reason)
					}
				}
			}
			h.writer.forget("uid-src")
			require.NoError(t, h.refresh("after execs"))
			h.ready("after execs", "uid-src", metav1.ConditionTrue, "", 1)
			if n := h.decodeErrors.Load(); n != 0 {
				h.fail("%d verdicts failed to decode", n)
			}
			h.done()
		})
	}
}
