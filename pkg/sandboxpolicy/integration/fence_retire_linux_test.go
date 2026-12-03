//go:build linux

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/retirement"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
)

// The IG call runs while ExecFenceManager.mu is held (so recheck, which IG
// runs under its graph lock, also runs under mu); only success sets the
// sticky flag.
func TestRetireByOwnerRunsRecheckUnderManagerLock(t *testing.T) {
	m, _, _ := testFenceManager()
	underLock := false
	recheck := func(context.Context) error {
		if m.mu.TryLock() {
			m.mu.Unlock()
			return errors.New("recheck ran without the manager lock")
		}
		underLock = true
		return nil
	}
	igCall := func(ctx context.Context, recheck func(context.Context) error) (retirement.Receipt, error) {
		if err := recheck(ctx); err != nil {
			return retirement.Receipt{}, err
		}
		return retirement.Receipt{BootID: "b"}, nil
	}
	failing := func(ctx context.Context, recheck func(context.Context) error) (retirement.Receipt, error) {
		_ = recheck(ctx)
		return retirement.Receipt{}, errors.New("readback not retired")
	}
	if _, err := m.RetireByOwner(t.Context(), failing, recheck); err == nil || m.Retired() {
		t.Fatalf("failed IG call set the flag: %v", err)
	}
	if _, err := m.RetireByOwner(t.Context(), nil, recheck); !errors.Is(err, errOwnerRetireNotBuilt) || m.Retired() {
		t.Fatalf("no owner-retire entry: %v", err)
	}
	if r, err := m.RetireByOwner(t.Context(), igCall, recheck); err != nil || r.BootID != "b" || !underLock || !m.Retired() {
		t.Fatalf("receipt %+v err %v underLock %v retired %v", r, err, underLock, m.Retired())
	}
	// Sticky: nothing in this process clears it.
	_, _ = m.ArmAndVerify()
	_ = m.Close()
	if !m.Retired() {
		t.Fatal("retired flag cleared")
	}
}

func TestRetiredFlagFromAdoptionRefusal(t *testing.T) {
	m, _, _ := testFenceManager()
	if m.Retired() || !m.Adopted() {
		t.Fatal("fresh manager retired or not adopted")
	}
	m.refusal = fmt.Errorf("register: %w", rf.ErrRetired)
	if !m.Retired() || m.Adopted() {
		t.Fatal("ErrRetired refusal is not the retired flag")
	}
	m.refusal = errors.New("other refusal")
	if m.Retired() {
		t.Fatal("another refusal counted as retired")
	}
}

type retiredProbe struct {
	fenceStatusProbe
	retired bool
}

func (p retiredProbe) Retired() bool { return p.retired }

func condition(s *api.NodeStatus, kind string) (metav1.Condition, bool) {
	for _, c := range s.Conditions {
		if c.Type == kind {
			return c, true
		}
	}
	return metav1.Condition{}, false
}

func hasRetiredReason(s *api.NodeStatus) bool {
	c, ok := condition(s, "Degraded")
	return ok && c.Status == metav1.ConditionTrue && strings.Contains(c.Reason, ExecFenceRetiredReason)
}

// (f) On a retired graph (an unclassified retired refusal) the product
// engine's Ready stands, with Degraded ExecFenceRetired and
// ExecFenceUnavailable.
func TestExecFenceStatusRetiredRefusalCarriesBothReasons(t *testing.T) {
	report := &api.SandboxPolicyNodeStatus{Status: &api.NodeStatus{AppliedGeneration: 3, Conditions: []metav1.Condition{
		{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Ready"},
	}}}
	inner := &fenceStatusCapture{}
	w := execFenceStatusWriter{inner: inner, fence: fenceStatusProbe{refusal: fmt.Errorf("register: %w", rf.ErrRetired)}}
	if err := w.WriteStatus(t.Context(), report); err != nil {
		t.Fatal(err)
	}
	ready, _ := condition(inner.last.Status, "Ready")
	if ready.Status != metav1.ConditionTrue || ready.Reason != "Ready" {
		t.Fatalf("ready %+v", ready)
	}
	if degraded, _ := condition(inner.last.Status, "Degraded"); !hasRetiredReason(inner.last.Status) ||
		degraded.Reason != ExecFenceRetiredReason+","+ExecFenceUnavailableReason || inner.last.Status.AppliedGeneration != 3 {
		t.Fatalf("degraded missing: %+v", inner.last.Status)
	}
	// Another refusal is not retirement.
	w.fence = fenceStatusProbe{refusal: errors.New("old ABI")}
	if err := w.WriteStatus(t.Context(), report); err != nil {
		t.Fatal(err)
	}
	if hasRetiredReason(inner.last.Status) {
		t.Fatal("non-retired refusal claimed retirement")
	}
	// A live retirement (flag, no refusal) keeps Ready and adds Degraded;
	// a policy without exec rules is untouched.
	w.fence = retiredProbe{retired: true}
	if err := w.WriteStatus(t.Context(), report); err != nil {
		t.Fatal(err)
	}
	if !hasRetiredReason(inner.last.Status) {
		t.Fatalf("live retirement not reported: %+v", inner.last.Status)
	}
	if err := w.WriteStatus(sandboxpolicy.WithPolicyExec(t.Context(), false), report); err != nil {
		t.Fatal(err)
	}
	if hasRetiredReason(inner.last.Status) {
		t.Fatal("non-exec policy marked")
	}
}

// tapWriter records the raw reports the controller produced and can fail
// or block writes of chosen policies.
type tapWriter struct {
	inner   sandboxpolicy.StatusWriter
	mu      sync.Mutex
	raw     map[string]*api.SandboxPolicyNodeStatus
	fail    map[types.UID]bool
	block   chan struct{}
	entered chan struct{}
}

func (w *tapWriter) WriteStatus(ctx context.Context, r *api.SandboxPolicyNodeStatus) error {
	w.mu.Lock()
	if w.raw == nil {
		w.raw = map[string]*api.SandboxPolicyNodeStatus{}
	}
	w.raw[r.Name] = r.DeepCopy()
	fail, block, entered := w.fail[r.Spec.PolicyRef.UID], w.block, w.entered
	w.mu.Unlock()
	if block != nil {
		entered <- struct{}{}
		<-block
	}
	if fail {
		return errors.New("status write failed")
	}
	return w.inner.WriteStatus(ctx, r)
}

type flagFence struct {
	fenceStatusProbe
	mu      sync.Mutex
	retired bool
}

func (f *flagFence) Retired() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.retired }
func (f *flagFence) set()          { f.mu.Lock(); f.retired = true; f.mu.Unlock() }

func storedStatus(t *testing.T, s *Service, name string) *api.NodeStatus {
	t.Helper()
	u, err := s.options.Dynamic.Resource(sandboxpolicy.NodeStatusGVR).Namespace("ns").Get(t.Context(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var stored api.SandboxPolicyNodeStatus
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &stored); err != nil {
		t.Fatal(err)
	}
	return stored.Status
}

func addExecPolicy(t *testing.T, s *Service, name string) {
	t.Helper()
	p := &unstructured.Unstructured{Object: map[string]any{"apiVersion": api.SchemeGroupVersion.String(), "kind": "SandboxPolicy",
		"metadata": map[string]any{"name": name, "namespace": "ns", "uid": name + "-uid", "generation": int64(1)},
		"spec":     map[string]any{"selector": map[string]any{"podSelector": map[string]any{}}, "mode": "enforce", "containers": []any{"app"}, "exec": map[string]any{"default": "deny"}}}}
	if _, err := s.options.Dynamic.Resource(sandboxpolicy.PolicyGVR).Namespace("ns").Create(t.Context(), p, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
}

// retiredService is testService whose controller writes through
// tap -> execFenceStatusWriter(fence) -> DynamicStatusWriter (#1182
// write-on-change and heartbeat).
func retiredService(t *testing.T) (*Service, *tapWriter, *flagFence) {
	t.Helper()
	s, b := testService(t)
	fence := &flagFence{}
	tap := &tapWriter{inner: execFenceStatusWriter{inner: &sandboxpolicy.DynamicStatusWriter{Client: s.options.Dynamic}, fence: fence}}
	controller, err := sandboxpolicy.NewController(s.options.Dynamic, b, nil, tap, sandboxpolicy.Options{Node: api.NodeReference{Name: "node", UID: "node-uid"}, AgentNamespace: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	s.Controller = controller
	s.snapshot = func(context.Context) ([]sandboxpolicy.Binding, error) {
		return []sandboxpolicy.Binding{serviceBinding()}, nil
	}
	return s, tap, fence
}

// (b) (c) and the #1182 heartbeat: after retirement, every write keeps
// ExecFenceRetired: a reconcile, a heartbeat of an unchanged report, and the
// first status of a policy created afterwards.
func TestExecFenceRetiredSurvivesReconcileHeartbeatAndNewPolicies(t *testing.T) {
	s, tap, fence := retiredService(t)
	s.refresh(t.Context())
	name := api.NodeStatusName("policy-uid", "node-uid")
	if hasRetiredReason(storedStatus(t, s, name)) {
		t.Fatal("retired before retirement")
	}
	fence.set()
	if err := s.Controller.RewriteExecStatuses(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !hasRetiredReason(storedStatus(t, s, name)) {
		t.Fatal("rewrite did not mark the policy")
	}
	// (c) reconcile.
	s.refresh(t.Context())
	if err := s.Controller.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !hasRetiredReason(storedStatus(t, s, name)) {
		t.Fatal("reconcile dropped ExecFenceRetired")
	}
	// Heartbeat: the controller's raw report (no Degraded) written a
	// heartbeat later still stores ExecFenceRetired.
	tap.mu.Lock()
	raw := tap.raw[name].DeepCopy()
	tap.mu.Unlock()
	if hasRetiredReason(raw.Status) {
		t.Fatal("test premise: the controller's own report carries the reason")
	}
	before := storedStatus(t, s, name).LastReported.Time
	for i := 1; i <= 3; i++ {
		raw.Status.LastReported = metav1.NewTime(before.Add(time.Duration(i) * (sandboxpolicy.StatusHeartbeat + time.Second)))
		if err := tap.WriteStatus(sandboxpolicy.WithPolicyExec(t.Context(), true), raw); err != nil {
			t.Fatal(err)
		}
		got := storedStatus(t, s, name)
		if !got.LastReported.Time.Equal(raw.Status.LastReported.Time) {
			t.Fatalf("heartbeat %d not written", i)
		}
		if !hasRetiredReason(got) {
			t.Fatalf("heartbeat %d rewrote the status back to non-Degraded: %+v", i, got.Conditions)
		}
	}
	// (b) a policy created after retirement: its first status carries it.
	addExecPolicy(t, s, "late")
	s.refresh(t.Context())
	if !hasRetiredReason(storedStatus(t, s, api.NodeStatusName("late-uid", "node-uid"))) {
		t.Fatal("new policy's first status lacks ExecFenceRetired")
	}
}

// RewriteExecStatuses through the real writer chain: a failed write is an
// error; after StopReporting it refuses.
func TestRewriteExecStatusesAllOrError(t *testing.T) {
	s, tap, fence := retiredService(t)
	s.refresh(t.Context())
	fence.set()
	tap.fail = map[types.UID]bool{"policy-uid": true}
	if err := s.Controller.RewriteExecStatuses(t.Context()); err == nil {
		t.Fatal("a failed write was reported as success")
	}
	tap.fail = nil
	if err := s.Controller.RewriteExecStatuses(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !hasRetiredReason(storedStatus(t, s, api.NodeStatusName("policy-uid", "node-uid"))) {
		t.Fatal("not marked")
	}
	if err := s.Controller.StopReporting(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := s.Controller.RewriteExecStatuses(t.Context()); !errors.Is(err, sandboxpolicy.ErrReportingStopped) {
		t.Fatalf("after stop: %v", err)
	}
}

const (
	rNS, rRelease, rName, rPod = "kubescape", "ks", "kubescape.ks", "node-agent-x"
)

func retireKube() *fake.Clientset {
	yes := true
	return fake.NewSimpleClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: rNS, UID: "ns-uid"}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: rPod, Namespace: rNS, OwnerReferences: []metav1.OwnerReference{
			{Kind: "DaemonSet", APIVersion: "apps/v1", Name: retirement.DaemonSetName, UID: "ds-uid", Controller: &yes}}}},
		&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: retirement.DaemonSetName, Namespace: rNS, UID: "ds-uid"}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: retirement.ReleaseConfigMapName(rRelease), Namespace: rNS},
			Data: map[string]string{retirement.ReleaseConfigMapKey: "2"}},
	)
}

func retireRequest() *unstructured.Unstructured {
	obj := retirement.Spec{ReleaseNamespace: rNS, ReleaseName: rRelease, ReleaseRevision: 2, NamespaceUID: "ns-uid",
		DaemonSetName: retirement.DaemonSetName, DaemonSetUID: "ds-uid"}.Object(rName)
	obj.SetUID("r-uid")
	obj.SetGeneration(1)
	return obj
}

type entryLog struct {
	mu      sync.Mutex
	entries []retirement.Entry
}

func (l *entryLog) WriteEntry(_ context.Context, _ string, e retirement.Entry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, e)
	return nil
}
func (l *entryLog) phases() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, e := range l.entries {
		out = append(out, e.Phase+"/"+e.Reason)
	}
	return out
}

// newRetireConsumer wires the real consumer to the real manager adapter and
// the real controller, as runFenceRetirement does.
func newRetireConsumer(t *testing.T, m *ExecFenceManager, statuses retirement.StatusRewriter, igCall func(context.Context, func(context.Context) error) (retirement.Receipt, error), objects ...runtime.Object) (*retirement.Consumer, *entryLog) {
	t.Helper()
	log := &entryLog{}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{retirement.GVR: retirement.Kind + "List"}, objects...)
	c, err := retirement.NewConsumer(retirement.Config{Name: rName, ReleaseName: rRelease, Namespace: rNS, PodName: rPod,
		NodeName: "node", NodeUID: "node-uid", Dynamic: dyn, Kube: retireKube(),
		Fence: managerFence{m: m, retire: igCall}, Statuses: statuses, Entries: log,
		GraphAbsent: func() bool { return false }, Sleep: func(context.Context, time.Duration) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	return c, log
}

func succeedingIG(calls *int) func(context.Context, func(context.Context) error) (retirement.Receipt, error) {
	return func(ctx context.Context, recheck func(context.Context) error) (retirement.Receipt, error) {
		*calls++
		if err := recheck(ctx); err != nil {
			return retirement.Receipt{}, err
		}
		return retirement.Receipt{Birth: [32]byte{1}, BootID: "boot"}, nil
	}
}

// (a) end to end: a failed exec-policy status write never yields Retired;
// after the retry succeeds, every policy is Degraded before the entry.
func TestRetireEntryWaitsForEveryPolicyStatus(t *testing.T) {
	s, tap, _ := retiredService(t)
	m, _, _ := testFenceManager()
	tap.inner = execFenceStatusWriter{inner: &sandboxpolicy.DynamicStatusWriter{Client: s.options.Dynamic}, fence: m}
	addExecPolicy(t, s, "second")
	s.refresh(t.Context())
	calls := 0
	c, log := newRetireConsumer(t, m, s.Controller, succeedingIG(&calls), retireRequest())
	tap.fail = map[types.UID]bool{"second-uid": true}
	c.Step(t.Context())
	c.Step(t.Context())
	for _, p := range log.phases() {
		if strings.HasPrefix(p, retirement.PhaseRetired) {
			t.Fatalf("Retired while a policy status write failed: %v", log.phases())
		}
	}
	if calls != 1 || !m.Retired() {
		t.Fatalf("IG calls %d retired %v", calls, m.Retired())
	}
	tap.fail = nil
	c.Step(t.Context())
	got := log.phases()
	if got[len(got)-1] != retirement.PhaseRetired+"/" || calls != 1 {
		t.Fatalf("entries %v calls %d", got, calls)
	}
	for _, uid := range []types.UID{"policy-uid", "second-uid"} {
		if !hasRetiredReason(storedStatus(t, s, api.NodeStatusName(uid, "node-uid"))) {
			t.Fatalf("%s not Degraded after Retired", uid)
		}
	}
}

// (g) A status writer that blocks does not block ArmAndVerify or Refence:
// no status write runs while the manager lock is held.
func TestBlockingStatusWriterDoesNotBlockFenceOperations(t *testing.T) {
	s, tap, _ := retiredService(t)
	m, _, b := testFenceManager()
	tap.inner = execFenceStatusWriter{inner: &sandboxpolicy.DynamicStatusWriter{Client: s.options.Dynamic}, fence: m}
	s.refresh(t.Context())
	calls := 0
	c, _ := newRetireConsumer(t, m, s.Controller, succeedingIG(&calls), retireRequest())
	tap.mu.Lock()
	tap.block, tap.entered = make(chan struct{}), make(chan struct{}, 8)
	tap.mu.Unlock()
	done := make(chan struct{})
	go func() { c.Step(t.Context()); close(done) }()
	select {
	case <-tap.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("status rewrite never started")
	}
	ops := make(chan error, 1)
	go func() {
		_, err := m.ArmAndVerify()
		if err == nil {
			err = m.Refence(t.Context(), b)
		}
		ops <- err
	}()
	select {
	case <-ops:
	case <-time.After(10 * time.Second):
		t.Fatal("ArmAndVerify/Refence blocked behind a status write")
	}
	tap.mu.Lock()
	close(tap.block)
	tap.block = nil
	tap.mu.Unlock()
	<-done
}

// (d) A restarted agent on a retired graph: refusal, the product engine runs
// without the fence (Ready stands, Degraded ExecFenceRetired and
// ExecFenceUnavailable), then Retired (AlreadyRetired) without any IG write.
func TestRestartOnRetiredGraph(t *testing.T) {
	var startup []string
	m := newExecFenceManager(t.Context(), "root", "proc", "cgroup", func(context.Context, string) (execFenceStartup, error) {
		return &startupFenceFake{calls: &startup, registerErr: rf.ErrRetired}, nil
	})
	if !errors.Is(m.Refusal(), rf.ErrRetired) || !m.Retired() || m.Adopted() {
		t.Fatalf("refusal %v", m.Refusal())
	}
	s, tap, _ := retiredService(t)
	tap.inner = execFenceStatusWriter{inner: &sandboxpolicy.DynamicStatusWriter{Client: s.options.Dynamic}, fence: m}
	s.refresh(t.Context())
	got := storedStatus(t, s, api.NodeStatusName("policy-uid", "node-uid"))
	ready, _ := condition(got, "Ready")
	degraded, _ := condition(got, "Degraded")
	if ready.Status != metav1.ConditionTrue || !hasRetiredReason(got) || !strings.Contains(degraded.Reason, ExecFenceUnavailableReason) ||
		!strings.Contains(degraded.Message, "retired by a previous uninstall") {
		t.Fatalf("restart status %+v", got.Conditions)
	}
	calls := 0
	c, log := newRetireConsumer(t, m, s.Controller, succeedingIG(&calls), retireRequest())
	c.Step(t.Context())
	if calls != 0 || strings.Join(log.phases(), ",") != retirement.PhaseRetired+"/"+retirement.ReasonAlreadyRetired {
		t.Fatalf("IG calls %d entries %v", calls, log.phases())
	}
}

// A crash or restart never calls the retire entry without a request, and
// the consumer starts only when the chart names the request.
func TestRestartWithoutRequestNeverRetires(t *testing.T) {
	m, _, _ := testFenceManager()
	calls := 0
	c, log := newRetireConsumer(t, m, &sandboxpolicy.Controller{}, succeedingIG(&calls))
	for range 3 {
		c.Step(t.Context())
	}
	if calls != 0 || len(log.phases()) != 0 || m.Retired() {
		t.Fatalf("calls %d entries %v", calls, log.phases())
	}

	s, _ := testService(t)
	var reported []error
	s.options.OnError = func(err error) { reported = append(reported, err) }
	s.execFence = m
	saved := fenceRetirementGetenv
	defer func() { fenceRetirementGetenv = saved }()
	fenceRetirementGetenv = func(string) string { return "" }
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	runFenceRetirement(ctx, s) // returns at once: not enabled
	if len(reported) != 0 {
		t.Fatalf("reported %v", reported)
	}
	env := map[string]string{retirement.EnvName: "other." + rRelease, retirement.EnvReleaseName: rRelease}
	fenceRetirementGetenv = func(k string) string { return env[k] }
	s.options.AgentNamespace, s.options.PodName, s.options.NodeName = rNS, rPod, "node"
	runFenceRetirement(ctx, s)
	if len(reported) != 1 {
		t.Fatalf("misconfiguration not reported: %v", reported)
	}
	if ownerRetire == nil && !errors.Is(reported[0], errOwnerRetireNotBuilt) {
		t.Fatalf("no fence support: %v", reported[0])
	}
	if m.Retired() {
		t.Fatal("retired")
	}
}

// NoGraph is decided from the enrolled root path IG uses.
func TestEnrolledGraphAbsent(t *testing.T) {
	saved := enrolledFenceRoot
	defer func() { enrolledFenceRoot = saved }()
	enrolledFenceRoot = t.TempDir()
	if enrolledGraphAbsent() {
		t.Fatal("existing root reported absent")
	}
	enrolledFenceRoot += "/missing"
	if !enrolledGraphAbsent() {
		t.Fatal("missing root reported present")
	}
	// Any other error is not evidence of absence. ENOTDIR (a path below a
	// regular file) is returned whatever the caller's privileges.
	file := t.TempDir() + "/file"
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	enrolledFenceRoot = file + "/root"
	if _, err := os.Lstat(enrolledFenceRoot); !errors.Is(err, syscall.ENOTDIR) || errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("test premise (ENOTDIR): %v", err)
	}
	if enrolledGraphAbsent() {
		t.Fatal("ENOTDIR reported as an absent graph")
	}
	// EACCES below an unsearchable directory, where the caller can get it:
	// root (CAP_DAC_OVERRIDE, as in CI) searches it and gets ENOENT.
	locked := t.TempDir()
	if err := os.Mkdir(locked+"/d", 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked+"/d", 0o700) })
	enrolledFenceRoot = locked + "/d/root"
	switch _, err := os.Lstat(enrolledFenceRoot); {
	case errors.Is(err, os.ErrPermission):
		if enrolledGraphAbsent() {
			t.Fatal("permission error reported as an absent graph")
		}
	case errors.Is(err, fs.ErrNotExist) && os.Geteuid() == 0:
		t.Log("running as root: the unsearchable directory is searchable, EACCES case covered by ENOTDIR above")
	default:
		t.Fatalf("test premise (EACCES as non-root): %v", err)
	}
	if saved != "/sys/fs/bpf/kubescape/fence-v3-enrolled-v1" {
		t.Fatalf("root %q drifted from IG enrolledHelperRoot", saved)
	}
}

// The consumer starts before the first policy listing (Start runs it before
// the first refresh): until the exec policies are listed and rewritten, the
// entry is never Retired.
func TestRetireBeforeFirstListingStaysPending(t *testing.T) {
	s, tap, _ := retiredService(t)
	m, _, _ := testFenceManager()
	tap.inner = execFenceStatusWriter{inner: &sandboxpolicy.DynamicStatusWriter{Client: s.options.Dynamic}, fence: m}
	calls := 0
	c, log := newRetireConsumer(t, m, s.Controller, succeedingIG(&calls), retireRequest())
	c.Step(t.Context())
	got := log.phases()
	if calls != 1 || got[len(got)-1] != retirement.PhaseObserved+"/"+retirement.ReasonStatusWritePending {
		t.Fatalf("before listing: calls %d entries %v", calls, got)
	}
	s.refresh(t.Context())
	c.Step(t.Context())
	got = log.phases()
	if got[len(got)-1] != retirement.PhaseRetired+"/" || !hasRetiredReason(storedStatus(t, s, api.NodeStatusName("policy-uid", "node-uid"))) {
		t.Fatalf("after listing: %v", got)
	}
}

// Adoption refused for another reason (graph present, not adoptable): exec
// policies report ExecFenceOrphaned, and the entry is still tried; IG's
// confirm checks the enrolled receipt. Once retired, the orphaned graph
// denies nothing: Ready stands, Degraded ExecFenceRetired.
func TestRetireTriedWhenAdoptionRefusedForAnotherReason(t *testing.T) {
	m := newExecFenceManagerProbed(t.Context(), "root", "proc", "cgroup", func(context.Context, string) (execFenceStartup, error) {
		return nil, errors.New("old ABI cannot be attested")
	}, fakeExecFenceProbes(false, ""))
	s, tap, _ := retiredService(t)
	tap.inner = execFenceStatusWriter{inner: &sandboxpolicy.DynamicStatusWriter{Client: s.options.Dynamic}, fence: m}
	s.refresh(t.Context())
	if ready, _ := condition(storedStatus(t, s, api.NodeStatusName("policy-uid", "node-uid")), "Ready"); ready.Reason != ExecFenceOrphanedReason {
		t.Fatalf("orphaned status %+v", ready)
	}
	calls := 0
	c, log := newRetireConsumer(t, m, s.Controller, succeedingIG(&calls), retireRequest())
	c.Step(t.Context())
	got := log.phases()
	if calls != 1 || got[len(got)-1] != retirement.PhaseRetired+"/" || !m.Retired() {
		t.Fatalf("calls %d entries %v", calls, got)
	}
	st := storedStatus(t, s, api.NodeStatusName("policy-uid", "node-uid"))
	if ready, _ := condition(st, "Ready"); ready.Status != metav1.ConditionTrue || !hasRetiredReason(st) {
		t.Fatalf("status %+v", st.Conditions)
	}
}
