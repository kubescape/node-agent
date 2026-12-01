//go:build linux

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/retirement"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"golang.org/x/sys/unix"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
)

const (
	provisionTestNS      = "kubescape"
	provisionTestRelease = "ks"
	provisionTestPod     = "node-agent-abc"
	provisionTestDSUID   = "ds-uid"
)

var provisionTestRequest = retirement.RequestName(provisionTestNS, provisionTestRelease)

// provisionGateRig is a pod owned by its DaemonSet and an optional request.
type provisionGateRig struct {
	kube *kubefake.Clientset
	dyn  *dynamicfake.FakeDynamicClient
	env  map[string]string
	gate execFenceReclaimGate
}

func newProvisionGateRig(t *testing.T, mutateDS func(*appsv1.DaemonSet), request bool) *provisionGateRig {
	t.Helper()
	yes := true
	ds := &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: retirement.DaemonSetName, Namespace: provisionTestNS, UID: provisionTestDSUID}}
	if mutateDS != nil {
		mutateDS(ds)
	}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: provisionTestPod, Namespace: provisionTestNS, OwnerReferences: []metav1.OwnerReference{{
		Kind: "DaemonSet", APIVersion: "apps/v1", Name: retirement.DaemonSetName, UID: provisionTestDSUID, Controller: &yes}}}}
	var objects []runtime.Object
	if request {
		objects = append(objects, (retirement.Spec{ReleaseNamespace: provisionTestNS, ReleaseName: provisionTestRelease, ReleaseRevision: 3,
			NamespaceUID: "ns-uid", DaemonSetName: retirement.DaemonSetName, DaemonSetUID: provisionTestDSUID}).Object(provisionTestRequest))
	}
	r := &provisionGateRig{
		kube: kubefake.NewSimpleClientset(ds, pod),
		dyn: dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
			map[schema.GroupVersionResource]string{retirement.GVR: retirement.Kind + "List"}, objects...),
		env: map[string]string{retirement.EnvName: provisionTestRequest, retirement.EnvReleaseName: provisionTestRelease},
	}
	r.gate = execFenceReclaimGate{
		options: ServiceOptions{Kubernetes: r.kube, Dynamic: r.dyn, AgentNamespace: provisionTestNS, PodName: provisionTestPod, NodeName: "node-1"},
		getenv:  func(k string) string { return r.env[k] }, consumer: true,
	}
	return r
}

// -reclaim-retired is passed only when (a) no FenceRetirement request exists
// for this namespace/release, (b) the agent's own DaemonSet has no
// deletionTimestamp and (c) the retirement consumer runs for the release.
// Each condition false, and any API error, means no flag.
func TestExecFenceReclaimGate(t *testing.T) {
	now := metav1.Now()
	apiDown := func(verb, resource string) func(*provisionGateRig) {
		return func(r *provisionGateRig) {
			reactor := func(clienttesting.Action) (bool, runtime.Object, error) {
				return true, nil, apierrors.NewServiceUnavailable("api server unreachable")
			}
			r.kube.PrependReactor(verb, resource, reactor)
			r.dyn.PrependReactor(verb, resource, reactor)
		}
	}
	for _, tc := range []struct {
		name     string
		mutateDS func(*appsv1.DaemonSet)
		request  bool
		mutate   func(*provisionGateRig)
		want     bool
		why      string
	}{
		{name: "all hold", want: true},
		// (a)
		{name: "request exists", request: true, why: "request exists"},
		{name: "request read fails", mutate: apiDown("get", "fenceretirements"), why: "cannot read the FenceRetirement request"},
		{name: "request read times out", mutate: func(r *provisionGateRig) {
			r.dyn.PrependReactor("get", "fenceretirements", func(clienttesting.Action) (bool, runtime.Object, error) {
				return true, nil, context.DeadlineExceeded
			})
		}, why: "cannot read the FenceRetirement request"},
		// (b)
		{name: "daemonset deleting", mutateDS: func(ds *appsv1.DaemonSet) { ds.DeletionTimestamp = &now; ds.Finalizers = []string{"x"} }, why: "being deleted"},
		{name: "daemonset replaced", mutateDS: func(ds *appsv1.DaemonSet) { ds.UID = "other" }, why: "replaced"},
		{name: "daemonset gone", mutate: func(r *provisionGateRig) {
			if err := r.kube.AppsV1().DaemonSets(provisionTestNS).Delete(context.Background(), retirement.DaemonSetName, metav1.DeleteOptions{}); err != nil {
				t.Fatal(err)
			}
		}, why: "cannot read the agent's DaemonSet"},
		{name: "daemonset read fails", mutate: apiDown("get", "daemonsets"), why: "cannot read the agent's DaemonSet"},
		{name: "pod read fails", mutate: apiDown("get", "pods"), why: "cannot read the agent's pod"},
		{name: "pod without daemonset controller", mutate: func(r *provisionGateRig) {
			pod, err := r.kube.CoreV1().Pods(provisionTestNS).Get(context.Background(), provisionTestPod, metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			pod.OwnerReferences = nil
			if _, err := r.kube.CoreV1().Pods(provisionTestNS).Update(context.Background(), pod, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
		}, why: "no DaemonSet controller"},
		{name: "no pod identity", mutate: func(r *provisionGateRig) { r.gate.options.PodName = "" }, why: "pod identity"},
		// (c)
		{name: "no consumer configured", mutate: func(r *provisionGateRig) { r.env = nil }, why: "no fence retirement request is configured"},
		{name: "release only", mutate: func(r *provisionGateRig) { delete(r.env, retirement.EnvName) }, why: "no fence retirement request is configured"},
		{name: "build without consumer", mutate: func(r *provisionGateRig) { r.gate.consumer = false }, why: "no fence retirement consumer"},
		{name: "request name of another release", mutate: func(r *provisionGateRig) { r.env[retirement.EnvName] = "other.ks" }, why: "does not name this release"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newProvisionGateRig(t, tc.mutateDS, tc.request)
			if tc.mutate != nil {
				tc.mutate(r)
			}
			got, why := r.gate.reclaimRetired(t.Context())
			if got != tc.want || (tc.why == "") != (why == "") || !strings.Contains(why, tc.why) {
				t.Fatalf("reclaimRetired() = %v %q, want %v %q", got, why, tc.want, tc.why)
			}
		})
	}
}

// The flag reaches the command exactly when the gate passes; the
// diagnostics always do.
func TestProvisionExecFenceArgs(t *testing.T) {
	for _, request := range []bool{false, true} {
		r := newProvisionGateRig(t, nil, request)
		var gotPath string
		var gotArgs []string
		stubFenceProvisionCommand(t, func(_ context.Context, path string, args []string) ([]byte, []byte, error) {
			gotPath, gotArgs = path, args
			return []byte(`{"format":1,"outcome":"no-op","bootID":"b","recorded":true}` + "\n"), nil, nil
		})
		p := provisionExecFence(t.Context(), r.gate.options, r.gate)
		// -name=value: a value is never read as a flag.
		want := []string{"-node=node-1", "-namespace=" + provisionTestNS, "-release=" + provisionTestRelease}
		if !request {
			want = append(want, "-reclaim-retired")
		}
		if gotPath != "/usr/bin/fence-provision" || !slices.Equal(gotArgs, want) {
			t.Fatalf("request=%v: ran %s %v, want %v", request, gotPath, gotArgs, want)
		}
		if p == nil || p.err != nil || p.outcome.Outcome != fenceProvisionNoOp || p.reclaimRetired == request || (p.reclaimSkipped == "") != !request {
			t.Fatalf("request=%v: provision %+v", request, p)
		}
	}
	// A value that looks like a flag stays the flag's value.
	r := newProvisionGateRig(t, nil, true)
	r.env[retirement.EnvReleaseName] = "-reclaim-retired"
	var gotArgs []string
	stubFenceProvisionCommand(t, func(_ context.Context, _ string, args []string) ([]byte, []byte, error) {
		gotArgs = args
		return []byte(`{"format":1,"outcome":"no-op","bootID":"b","recorded":true}` + "\n"), nil, nil
	})
	provisionExecFence(t.Context(), r.gate.options, r.gate)
	if !slices.Equal(gotArgs, []string{"-node=node-1", "-namespace=" + provisionTestNS, "-release=-reclaim-retired"}) {
		t.Fatalf("ran with %v", gotArgs)
	}
}

func stubFenceProvisionCommand(t *testing.T, fn func(context.Context, string, []string) ([]byte, []byte, error)) {
	t.Helper()
	saved := fenceProvisionCommand
	fenceProvisionCommand = fn
	t.Cleanup(func() { fenceProvisionCommand = saved })
}

// writeScript writes an executable shell script standing in for the command.
func writeScript(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fence-provision")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

// A real child: every way it can fail (missing, timeout, crash, non-zero
// exit, garbage, no outcome) is recorded, never returned or fatal; a printed
// outcome, refusal included, is decoded.
func TestRunExecFenceProvisionChild(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	for _, tc := range []struct {
		name    string
		script  string
		path    string
		timeout time.Duration
		outcome string
		reason  string
		errPart string
	}{
		{name: "created", script: `echo '{"format":1,"outcome":"created","bootID":"b","birth":"aa","recorded":true}'`, outcome: fenceProvisionCreated},
		{name: "refusal exits zero", script: `echo 'diagnostic' >&2; echo '{"format":1,"outcome":"refused","reason":"pending-set","detail":"retained","recorded":true}'`,
			outcome: fenceProvisionRefused, reason: "pending-set"},
		{name: "unknown fields ignored", script: `echo '{"format":2,"outcome":"no-op","future":{"x":1}}'`, outcome: fenceProvisionNoOp},
		{name: "missing binary", path: "/nonexistent/fence-provision", errPart: "no such file"},
		{name: "timeout", script: `exec sleep 30`, timeout: 200 * time.Millisecond, errPart: "no outcome within 200ms"},
		{name: "crash", script: `echo '{"format":1,"outcome":"created"}'; kill -SEGV $$`, errPart: "signal: segmentation fault"},
		{name: "usage error", script: `echo 'flag provided but not defined' >&2; exit 2`, errPart: "exit status 2 (stderr: flag provided but not defined)"},
		{name: "unprinted outcome", script: `exit 3`, errPart: "exit status 3"},
		// IG exits 3 when it could not print its outcome: whatever reached
		// stdout is never decoded as a success.
		{name: "outcome print failed", script: `echo '{"format":1,"outcome":"created","bootID":"b","recorded":true}'; echo 'could not print the provisioning outcome' >&2; exit 3`,
			errPart: "exit status 3 (stderr: could not print the provisioning outcome)"},
		{name: "canceled is a refusal", script: `echo '{"format":1,"outcome":"refused","reason":"canceled","detail":"context deadline exceeded","recorded":true}'`,
			outcome: fenceProvisionRefused, reason: "canceled"},
		{name: "no output", script: `exit 0`, errPart: "printed no outcome"},
		{name: "garbage", script: `echo 'not json'`, errPart: "unreadable outcome"},
		{name: "unknown outcome", script: `echo '{"outcome":"maybe"}'`, errPart: `unknown outcome "maybe"`},
		{name: "refusal without reason", script: `echo '{"outcome":"refused"}'`, errPart: "without a reason"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := tc.path
			if path == "" {
				path = writeScript(t, tc.script)
			}
			timeout := tc.timeout
			if timeout == 0 {
				timeout = 10 * time.Second
			}
			start := time.Now()
			p := runExecFenceProvision(t.Context(), path, []string{"-node=n"}, timeout)
			if elapsed := time.Since(start); elapsed > timeout+execFenceProvisionWaitDelay+2*time.Second {
				t.Fatalf("took %s", elapsed)
			}
			if tc.errPart != "" {
				if p.err == nil || !strings.Contains(p.err.Error(), tc.errPart) || p.outcome != (fenceProvisionOutcome{}) {
					t.Fatalf("err %v outcome %+v, want an error containing %q", p.err, p.outcome, tc.errPart)
				}
				if !strings.HasPrefix(p.String(), "fence-provision failed: ") {
					t.Fatalf("summary %q", p.String())
				}
				return
			}
			if p.err != nil || p.outcome.Outcome != tc.outcome || p.outcome.Reason != tc.reason {
				t.Fatalf("err %v outcome %+v", p.err, p.outcome)
			}
			// Only IG's unsupported-node reasons are evidence of anything.
			if p.outcome.Outcome == fenceProvisionRefused && p.unsupported() != "" {
				t.Fatalf("refused %s counted as an unsupported node", p.outcome.Reason)
			}
		})
	}
}

// The output kept from a runaway child is capped.
func TestCappedBuffer(t *testing.T) {
	b := &cappedBuffer{limit: 4}
	for _, s := range []string{"ab", "cdef", "gh"} {
		if n, err := b.Write([]byte(s)); n != len(s) || err != nil {
			t.Fatalf("Write(%q) = %d, %v", s, n, err)
		}
	}
	if b.String() != "abcd" {
		t.Fatalf("kept %q", b.String())
	}
}

// Outcome → fallback class → exec-policy status. The provisioning outcome
// never decides the class: the designated open and the presence probes do
// (an unsupported outcome counts only once absence is proven, and a fence-*
// entry left on such a node stays orphaned). It only adds its cause. No row
// makes NewService fail, whatever the child did.
func TestExecFenceProvisionOutcomeStatus(t *testing.T) {
	refused := func(reason, detail string) *execFenceProvision {
		return &execFenceProvision{outcome: fenceProvisionOutcome{Format: 1, Outcome: fenceProvisionRefused, Reason: reason, Detail: detail}}
	}
	failed := func(err error) *execFenceProvision { return &execFenceProvision{err: err} }
	absentErr := fmt.Errorf("%w: enrolled fence parent is absent", rf.ErrGraphAbsent)
	notBPFFS := errors.New("enrolled fence parent is missing outside bpffs")
	tmpfsParent := filepath.Join(t.TempDir(), "sys/fs/bpf/kubescape")
	bpffsNotMounted := func() (bool, string) {
		return fenceSetsAbsent(tmpfsParent, func(string) (int64, error) { return unix.TMPFS_MAGIC, nil })
	}
	for _, tc := range []struct {
		name      string
		provision *execFenceProvision
		openErr   error
		absent    bool
		graphWhy  func() (bool, string)
		want      execFenceFallback // execFenceNoFallback: adopted
		ready     metav1.ConditionStatus
		degraded  string
		causePart string
	}{
		{name: "created, adopted", provision: &execFenceProvision{outcome: fenceProvisionOutcome{Outcome: fenceProvisionCreated}},
			want: execFenceNoFallback, ready: metav1.ConditionTrue},
		{name: "no-op, adopted", provision: &execFenceProvision{outcome: fenceProvisionOutcome{Outcome: fenceProvisionNoOp}},
			want: execFenceNoFallback, ready: metav1.ConditionTrue},
		{name: "unsupported arch, absent", provision: refused(fenceProvisionUnsupportedArch, "no embedded exec restart fence for linux/arm64"),
			openErr: errors.New("no object"), absent: true, want: execFenceUnavailable, ready: metav1.ConditionTrue, degraded: ExecFenceUnavailableReason,
			causePart: "unsupported node: no embedded exec restart fence for linux/arm64"},
		{name: "bpf lsm inactive, absent", provision: refused(fenceProvisionBPFLSMInactive, "BPF LSM is not active"),
			openErr: absentErr, absent: true, want: execFenceUnavailable, ready: metav1.ConditionTrue, degraded: ExecFenceUnavailableReason,
			causePart: "unsupported node: BPF LSM is not active"},
		{name: "cgroup v1 with a leftover fence-* entry stays orphaned", provision: refused(fenceProvisionCgroupV1, "v1/hybrid membership"),
			openErr: errors.New("refused"), absent: false, want: execFenceOrphaned, ready: metav1.ConditionFalse, degraded: ExecFenceOrphanedReason,
			causePart: "fence-provision refused cgroup-v1"},
		{name: "retired tombstone, no reclaim", provision: refused("retired", "exec restart fence retired"),
			openErr: fmt.Errorf("open: %w", rf.ErrRetired), want: execFenceRetiredFallback, ready: metav1.ConditionTrue,
			degraded: ExecFenceRetiredReason + "," + ExecFenceUnavailableReason, causePart: "fence-provision refused retired"},
		{name: "bpffs not mounted", provision: refused("graph-parent", "/sys/fs/bpf is not bpffs"),
			openErr: notBPFFS, graphWhy: bpffsNotMounted, want: execFenceOrphaned, ready: metav1.ConditionFalse, degraded: ExecFenceOrphanedReason,
			causePart: "is not bpffs"},
		{name: "pending set", provision: refused("pending-set", "no never-registered proof (retained; reboot required)"),
			openErr: errors.New("unreconciled fence ABI or pending set"), want: execFenceOrphaned, ready: metav1.ConditionFalse, degraded: ExecFenceOrphanedReason,
			causePart: "reboot required"},
		{name: "object skew after upgrade", provision: refused("unadoptable-graph", "manifest mismatch"),
			openErr: errors.New("fence graph does not match"), want: execFenceOrphaned, ready: metav1.ConditionFalse, degraded: ExecFenceOrphanedReason,
			causePart: "unadoptable-graph"},
		{name: "created but adoption refused", provision: &execFenceProvision{outcome: fenceProvisionOutcome{Outcome: fenceProvisionCreated}},
			openErr: errors.New("record mismatch"), want: execFenceOrphaned, ready: metav1.ConditionFalse, degraded: ExecFenceOrphanedReason,
			causePart: "fence-provision created"},
		{name: "child timed out, absent", provision: failed(errors.New("no outcome within 1m10s: signal: killed")),
			openErr: absentErr, absent: true, want: execFenceUnavailable, ready: metav1.ConditionTrue, degraded: ExecFenceUnavailableReason,
			causePart: "fence-provision failed: no outcome within"},
		{name: "child crashed, graph left", provision: failed(errors.New("signal: segmentation fault")),
			openErr: errors.New("refused"), want: execFenceOrphaned, ready: metav1.ConditionFalse, degraded: ExecFenceOrphanedReason,
			causePart: "segmentation fault"},
		{name: "child missing, absent", provision: failed(errors.New("fork/exec /usr/bin/fence-provision: no such file or directory")),
			openErr: absentErr, absent: true, want: execFenceUnavailable, ready: metav1.ConditionTrue, degraded: ExecFenceUnavailableReason,
			causePart: "no such file"},
		{name: "canceled, absent", provision: refused("canceled", "context deadline exceeded"),
			openErr: absentErr, absent: true, want: execFenceUnavailable, ready: metav1.ConditionTrue, degraded: ExecFenceUnavailableReason,
			causePart: "fence-provision refused canceled"},
		{name: "canceled, pending set left", provision: refused("canceled", "context deadline exceeded"),
			openErr: errors.New("unreconciled fence ABI or pending set"), want: execFenceOrphaned, ready: metav1.ConditionFalse, degraded: ExecFenceOrphanedReason,
			causePart: "fence-provision refused canceled"},
		{name: "exit 3, absent", provision: failed(errors.New("exit status 3 (stderr: could not print the provisioning outcome)")),
			openErr: absentErr, absent: true, want: execFenceUnavailable, ready: metav1.ConditionTrue, degraded: ExecFenceUnavailableReason,
			causePart: "fence-provision failed: exit status 3"},
		{name: "not run", openErr: absentErr, absent: true, want: execFenceUnavailable, ready: metav1.ConditionTrue, degraded: ExecFenceUnavailableReason,
			causePart: "not provisioned"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probes := fakeExecFenceProbes(tc.absent, "")
			if tc.graphWhy != nil {
				probes.graphAbsent = tc.graphWhy
			}
			probes.provision = tc.provision
			m := newExecFenceManagerProbed(t.Context(), "root", "proc", "cgroup", func(context.Context, string) (execFenceStartup, error) {
				if tc.openErr != nil {
					return nil, tc.openErr
				}
				return &startupFenceFake{calls: &[]string{}}, nil
			}, probes)
			fence, writer, _, err := wireExecFence(m, &fenceStatusCapture{})
			if err != nil || fence != m {
				t.Fatalf("NewService would fail: %v", err)
			}
			got, cause := m.Fallback()
			note := m.ProvisionNote()
			if note != tc.provision.String() || (note != "" && strings.Contains(cause, note)) {
				t.Fatalf("provision note %q, cause %q: want the summary %q, outside the cause", note, cause, tc.provision.String())
			}
			if got != tc.want || m.Adopted() != (tc.want == execFenceNoFallback) || !strings.Contains(cause+"; "+note, tc.causePart) {
				t.Fatalf("Fallback() = %v %q (note %q) adopted %v, want %v containing %q", got, cause, note, m.Adopted(), tc.want, tc.causePart)
			}
			if m.Adopted() {
				return
			}
			report := &api.SandboxPolicyNodeStatus{Status: &api.NodeStatus{AppliedGeneration: 5, Conditions: []metav1.Condition{
				{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Reconciled"},
			}}}
			inner := writer.(execFenceStatusWriter).inner.(*fenceStatusCapture)
			if err := writer.WriteStatus(context.Background(), report); err != nil {
				t.Fatal(err)
			}
			ready, _ := condition(inner.last.Status, "Ready")
			degraded, ok := condition(inner.last.Status, "Degraded")
			if ready.Status != tc.ready || !ok || degraded.Reason != tc.degraded || !strings.Contains(degraded.Message, tc.causePart) {
				t.Fatalf("Ready %+v Degraded %+v", ready, degraded)
			}
			// The provisioning summary comes last, after the guidance.
			// (An unsupported-node refusal's summary repeats the cause and is dropped.)
			if note != "" && !strings.HasPrefix(cause, execFenceUnsupportedCause) && (!strings.HasSuffix(degraded.Message, "; "+note) || (tc.want == execFenceOrphaned && !strings.HasSuffix(ready.Message, "; "+note))) {
				t.Fatalf("summary %q is not last: Ready %q Degraded %q", note, ready.Message, degraded.Message)
			}
		})
	}
}

// The unsupported-node message states the node's evidence once: the cause
// (the LSM list), not again as the refusal or the provisioning summary, and
// stays well under the status bound.
func TestExecFenceUnsupportedNodeMessageOnce(t *testing.T) {
	const detail = "sandbox policy enforcement is unavailable on this node: BPF LSM is not active (active LSMs: lockdown,capability,landlock,yama,apparmor,tomoyo,ipe,ima,evm); add bpf to the lsm= kernel parameter"
	probes := fakeExecFenceProbes(true, "")
	probes.provision = &execFenceProvision{outcome: fenceProvisionOutcome{Format: 1, Outcome: fenceProvisionRefused, Reason: fenceProvisionBPFLSMInactive,
		Detail: "exec restart fence is not supported on this node: BPF LSM is not active (lsm list \"lockdown,capability\")"}}
	probes.unsupported = func() string { return detail }
	absentErr := fmt.Errorf("%w: enrolled fence parent is absent: open fence ancestor \"kubescape\": no such file or directory", rf.ErrGraphAbsent)
	m := newExecFenceManagerProbed(t.Context(), "root", "proc", "cgroup", func(context.Context, string) (execFenceStartup, error) {
		return nil, absentErr
	}, probes)
	_, writer, _, err := wireExecFence(m, &fenceStatusCapture{})
	if err != nil {
		t.Fatal(err)
	}
	report := &api.SandboxPolicyNodeStatus{Status: &api.NodeStatus{AppliedGeneration: 5, Conditions: []metav1.Condition{
		{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Reconciled"},
	}}}
	if err := writer.WriteStatus(context.Background(), report); err != nil {
		t.Fatal(err)
	}
	degraded, ok := condition(writer.(execFenceStatusWriter).inner.(*fenceStatusCapture).last.Status, "Degraded")
	if !ok {
		t.Fatal("no Degraded condition")
	}
	want := "exec restart fence not adopted (unsupported node: " + detail + "); exec policies are enforced only while node-agent runs, with no restart protection"
	if degraded.Message != want {
		t.Fatalf("message %q, want %q", degraded.Message, want)
	}
	if n := strings.Count(degraded.Message, "lockdown,capability"); n != 1 || len(degraded.Message) >= api.MaxStatusDiagnosticLength {
		t.Fatalf("LSM list %d times in %d chars", n, len(degraded.Message))
	}
}

// The summary names the run, and an object skew.
func TestExecFenceProvisionString(t *testing.T) {
	var none *execFenceProvision
	if none.String() != "" || none.unsupported() != "" {
		t.Fatal("no run must add nothing")
	}
	p := &execFenceProvision{outcome: fenceProvisionOutcome{Outcome: fenceProvisionNoOp}, objectSkew: true}
	if s := p.String(); s != "fence-provision no-op (its fence object differs from node-agent's)" {
		t.Fatalf("summary %q", s)
	}
	p = &execFenceProvision{outcome: fenceProvisionOutcome{Outcome: fenceProvisionRefused, Reason: fenceProvisionCgroupV1}}
	if p.unsupported() != fenceProvisionCgroupV1 {
		t.Fatalf("unsupported %q", p.unsupported())
	}
	p.err = errors.New("x")
	if p.unsupported() != "" {
		t.Fatal("a failed run is no evidence")
	}
}

// A long provisioning summary is capped and goes after the operator guidance,
// so the status bound (api.MaxStatusDiagnosticLength) cuts the summary, never
// the guidance.
func TestExecFenceProvisionNoteLast(t *testing.T) {
	long := &execFenceProvision{outcome: fenceProvisionOutcome{Outcome: fenceProvisionRefused, Reason: "pending-set", Detail: strings.Repeat("é", 2000)}}
	if n := len([]rune(long.note())); n != execFenceProvisionNoteLimit || !strings.HasSuffix(long.note(), "...") || !strings.HasPrefix(long.note(), "fence-provision refused pending-set: ") {
		t.Fatalf("note of %d runes: %q", n, long.note())
	}
	short := &execFenceProvision{outcome: fenceProvisionOutcome{Outcome: fenceProvisionCreated}}
	if short.note() != short.String() {
		t.Fatalf("short note %q", short.note())
	}
	for _, tc := range []struct {
		name     string
		absent   bool
		want     execFenceFallback
		guidance string
	}{
		{"orphaned", false, execFenceOrphaned, "until the node reboots or the fence is retired"},
		{"unavailable", true, execFenceUnavailable, "with no restart protection"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probes := fakeExecFenceProbes(tc.absent, "")
			probes.provision = long
			m := newExecFenceManagerProbed(t.Context(), "root", "proc", "cgroup", func(context.Context, string) (execFenceStartup, error) {
				return nil, errors.New("refused")
			}, probes)
			if got, cause := m.Fallback(); got != tc.want || strings.Contains(cause, "fence-provision") {
				t.Fatalf("Fallback() = %v %q", got, cause)
			}
			_, writer, _, err := wireExecFence(m, &fenceStatusCapture{})
			if err != nil {
				t.Fatal(err)
			}
			report := &api.SandboxPolicyNodeStatus{Status: &api.NodeStatus{Conditions: []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Reconciled"}}}}
			if err := writer.WriteStatus(context.Background(), report); err != nil {
				t.Fatal(err)
			}
			inner := writer.(execFenceStatusWriter).inner.(*fenceStatusCapture)
			degraded, _ := condition(inner.last.Status, "Degraded")
			messages := []string{degraded.Message}
			if tc.want == execFenceOrphaned {
				ready, _ := condition(inner.last.Status, "Ready")
				messages = append(messages, ready.Message)
			}
			for _, msg := range messages {
				if !strings.Contains(msg, tc.guidance) || !strings.HasSuffix(msg, "; "+long.note()) || len([]rune(msg)) > api.MaxStatusDiagnosticLength {
					t.Fatalf("message (%d runes) %q", len([]rune(msg)), msg)
				}
			}
		})
	}
}
